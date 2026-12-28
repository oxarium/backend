//! Preview environments per branch (compute.md "Preview environments"):
//! created by the first deployment for a branch, with the variables of the
//! environment the project names, a database when production has one, and
//! what was added to production (addons.md "Previews"); removed when their
//! branch goes away or nothing happened for the project's `preview_ttl_days`.

use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::crypto::{Aad, sha256};
use crate::domain::EnvironmentKind;
use crate::error::{AppError, AppResult, ErrorCode, unique_violation};
use crate::repo::environments::EnvironmentRef;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::is_environment_name;

const NAME_MAX: usize = 40;
const BRANCH_MAX: usize = 255;

/// A git branch name as far as the control plane cares: printable, no
/// whitespace, none of the characters git refuses in a ref.
pub fn is_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= BRANCH_MAX
        && !branch.starts_with(['-', '/'])
        && !branch.ends_with(['/', '.'])
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains("@{")
        && branch.chars().all(|c| !c.is_control() && !matches!(c, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
}

fn short_hash(branch: &str) -> String {
    sha256(branch.as_bytes())[..3].iter().map(|b| format!("{b:02x}")).collect()
}

/// The environment name of a branch: its slug, or the slug cut and marked
/// with a hash of the branch when it is too long or `hashed` is asked for
/// (the plain name is taken by something else).
pub fn environment_name(branch: &str, hashed: bool) -> String {
    let mut slug = String::new();
    for c in branch.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let slug = slug.trim_end_matches('-');
    if !hashed && !slug.is_empty() && slug.len() <= NAME_MAX && slug != repo::environments::PRODUCTION_NAME {
        return slug.to_owned();
    }
    let hash = short_hash(branch);
    let head: String = slug.chars().take(NAME_MAX - hash.len() - 1).collect();
    let head = head.trim_end_matches('-');
    if head.is_empty() { format!("b-{hash}") } else { format!("{head}-{hash}") }
}

/// `409 preview_limit` when the project is at its limit: its workspace's
/// plan's with platform billing on (compute.md "Plan limits"), else the
/// instance's `PREVIEW_LIMIT`.
pub async fn ensure_room(conn: &mut PgConnection, state: &AppState, project_id: Uuid) -> AppResult<()> {
    let workspace_id: Uuid = sqlx::query_scalar("SELECT workspace_id FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_one(&mut *conn)
        .await?;
    let (limit, by_plan) = crate::platform::limits::preview_limit(conn, state, workspace_id).await?;
    let used = repo::previews::count(&mut *conn, project_id).await?;
    if used >= i64::from(limit) {
        let detail = if by_plan {
            crate::platform::limits::previews_text(limit, used)
        } else {
            crate::lang::pick(
                format!("A project has at most {limit} preview environments."),
                format!("Satu project paling banyak punya {limit} preview environment."),
            )
        };
        return Err(AppError::conflict(ErrorCode::PreviewLimit, detail));
    }
    Ok(())
}

/// The preview environment of `branch`, created when missing. Runs in its
/// own transaction (project first, then nothing else of the environment).
pub async fn find_or_create(
    state: &AppState,
    audit: &AuditCtx,
    production: &EnvironmentRef,
    branch: &str,
) -> AppResult<Uuid> {
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, production.project_id).await?.ok_or_else(AppError::not_found)?;
    if let Some(id) = repo::previews::of_branch(&mut *tx, production.project_id, branch).await? {
        return Ok(id);
    }
    if let Some(file) = repo::apps::compose_file_of(&mut *tx, production.project_id).await? {
        return Err(crate::service::app_builds::no_previews(&file));
    }
    ensure_room(&mut tx, state, production.project_id).await?;
    let mut created = None;
    for hashed in [false, true] {
        let name = environment_name(branch, hashed);
        if !is_environment_name(&name) {
            continue;
        }
        // A savepoint: a taken name must not abort the transaction.
        let mut attempt = sqlx::Connection::begin(&mut *tx).await?;
        match repo::previews::insert(&mut attempt, production.workspace_id, production.project_id, &name, branch).await
        {
            Ok(id) => {
                attempt.commit().await?;
                created = Some((id, name));
                break;
            }
            Err(err) if unique_violation(&err).is_some() => attempt.rollback().await?,
            Err(err) => return Err(err.into()),
        }
    }
    let Some((id, name)) = created else {
        return Err(AppError::conflict(ErrorCode::NameTaken, "An environment with this name already exists."));
    };
    let env = EnvironmentRef {
        id,
        project_id: production.project_id,
        workspace_id: production.workspace_id,
        project_name: production.project_name.clone(),
        name,
        kind: EnvironmentKind::Preview,
    };
    let created =
        crate::service::databases::on_environment_created(&mut tx, state, env.workspace_id, env.project_id, env.id)
            .await?;
    crate::service::enduser_auth::on_environment_created(&mut tx, state, env.workspace_id, env.project_id, env.id)
        .await?;
    // Variables: copied once, from the environment the project names.
    let settings = repo::settings::deploy_settings(&mut *tx, env.project_id).await?;
    let mut copied = 0;
    if let Some(from) = settings.and_then(|s| s.preview_variables_from) {
        for (key, key_id, blob, build) in repo::previews::user_variables(&mut *tx, from).await? {
            let plain = state.keyring.open(&key_id, &blob, Aad::Variable { environment_id: from, key: &key })?;
            let sealed = state.keyring.seal(&plain, Aad::Variable { environment_id: env.id, key: &key })?;
            repo::variables::upsert(&mut *tx, env.id, &key, &sealed, &audit.actor, Some(build)).await?;
            copied += 1;
        }
    }
    // A database when production has one (free tier, sleeps).
    let mut effects = created;
    let with_database = state.config.databases.enabled()
        && repo::databases::live_count(&mut *tx, None, None, Some(production.id)).await? > 0;
    if with_database {
        effects.merge(crate::service::databases::create_for_preview(&mut tx, state, audit, &env).await?);
    }
    effects.merge(crate::service::addons::for_preview(&mut tx, state, audit, env.project_id, env.id).await?);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "environment.created")
            .resource(Resource::new("environment", env.id, &env.name))
            .project(env.project_id)
            .meta(json!({
                "kind": "preview", "git_branch": branch, "auto_created": true,
                "variables_copied": copied, "database": with_database,
            })),
    )
    .await?;
    effects.commit(state, tx).await?;
    Ok(id)
}

/// Removes an auto-created preview with everything it has: instances,
/// database (backups follow retention), variables. `false`: not there, or
/// not an auto-created preview.
pub async fn remove(state: &AppState, audit: &AuditCtx, environment_id: Uuid, reason: &str) -> AppResult<bool> {
    let Some(env) = repo::environments::get_ref(&state.db, environment_id).await? else { return Ok(false) };
    if env.kind != EnvironmentKind::Preview || !repo::previews::is_auto_created(&state.db, env.id).await? {
        return Ok(false);
    }
    let mut tx = state.db.begin().await?;
    let mut effects = crate::service::compute::on_owner_deleting(&mut tx, None, None, Some(env.id)).await?;
    effects.merge(crate::service::databases::delete_for_environment(&mut tx, state, audit, env.id).await?);
    crate::analytics::erasure::record_drops(&mut tx, crate::analytics::erasure::Scope::Environment(env.id)).await?;
    repo::environments::delete(&mut *tx, env.id)
        .await
        .map_err(|err| crate::service::databases::map_owner_delete(err, "environment"))?;
    effects
        .merge(crate::service::databases::on_preview_deleted(&mut tx, state, env.workspace_id, env.project_id).await?);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "environment.deleted")
            .resource(Resource::new("environment", env.id, &env.name))
            .project(env.project_id)
            .meta(json!({ "kind": "preview", "auto_created": true, "reason": reason })),
    )
    .await?;
    effects.commit(state, tx).await?;
    Ok(true)
}

/// The branch is gone (pull request closed, branch deleted).
pub async fn remove_for_branch(state: &AppState, audit: &AuditCtx, project_id: Uuid, branch: &str) -> AppResult<bool> {
    match repo::previews::of_branch(&state.db, project_id, branch).await? {
        Some(id) => remove(state, audit, id, "branch_gone").await,
        None => Ok(false),
    }
}

/// Removes previews without a deployment or a request for their project's
/// `preview_ttl_days` (the minute job calls this).
pub async fn expire(state: &AppState) -> AppResult<usize> {
    let audit = AuditCtx::system();
    let mut removed = 0;
    for id in repo::previews::idle(&state.db, 20).await? {
        match remove(state, &audit, id, "idle").await {
            Ok(true) => removed += 1,
            Ok(false) => {}
            Err(err) => tracing::warn!(environment_id = %id, error = ?err, "removing an idle preview failed"),
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branches_become_environment_names() {
        assert_eq!(environment_name("feature/Login_Page", false), "feature-login-page");
        assert_eq!(environment_name("pr-12", false), "pr-12");
        assert_eq!(environment_name("--weird//name--", false), "weird-name");
        assert!(is_environment_name(&environment_name("feature/Login_Page", false)));
        // Too long, reserved, nothing usable, or asked for: cut and hashed.
        let long = "feature/a-very-long-branch-name-that-does-not-fit-in-forty";
        let name = environment_name(long, false);
        assert_eq!(name.len(), 40);
        assert!(name.starts_with("feature-a-very-long-branch-name-t"), "{name}");
        assert!(is_environment_name(&name));
        assert_ne!(name, environment_name(&format!("{long}-2"), false));
        assert!(environment_name("production", false).starts_with("production-"));
        assert!(environment_name("日本語", false).starts_with("b-"));
        let hashed = environment_name("pr-12", true);
        assert!(hashed.starts_with("pr-12-") && hashed.len() == 12, "{hashed}");
        assert_ne!(environment_name("a/b", true), environment_name("a-b", true));
    }

    #[test]
    fn branch_names_are_git_refs() {
        for ok in ["main", "feature/login", "dependabot/npm_and_yarn/x-1.2.3", "user@fix", "日本語"] {
            assert!(is_branch(ok), "{ok}");
        }
        for bad in [
            "", "-x", "/x", "x/", "x.", "a..b", "a//b", "a b", "a\nb", "a~1", "a^", "a:b", "a?", "a*", "a[", "a\\b",
            "a@{1}",
        ] {
            assert!(!is_branch(bad), "{bad}");
        }
        assert!(!is_branch(&"x".repeat(256)));
    }
}
