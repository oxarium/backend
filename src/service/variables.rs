//! Write-only, encrypted environment variables.
//!
//! Values are sealed with XChaCha20-Poly1305 (AAD = environment id + key)
//! before they reach the repository; no endpoint, log line or audit event
//! ever contains a value. Token-authenticated changes to production are held
//! for approval instead of being applied.

use serde::Deserialize;
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::apps::source::Source;
use crate::compute::config::of_a_compose_file;
use crate::crypto::{Aad, Keyring, Sealed};
use crate::domain::{Actor, ApprovalAction, EnvironmentKind};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::models::{Approval, Variable};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::approvals::{ComputeTarget, NewApproval};
use crate::repo::apps::VersionRow;
use crate::repo::compute::EnvRow;
use crate::repo::{self, audit::Resource, environments::EnvironmentRef};
use crate::service::AuditCtx;
use crate::service::environments::environment_access;
use crate::state::AppState;
use crate::validation::{VARIABLE_VALUE_MAX_BYTES, is_variable_key};

/// Deliberately no `Debug`: the value must never be formatted anywhere.
#[derive(Default, Deserialize)]
pub struct SetVariableRequest {
    /// Without one the variable keeps what it has, and only `build` changes.
    pub value: Option<String>,
    /// Whether builds see it too.
    pub build: Option<bool>,
}

pub enum Outcome<T> {
    Applied(T),
    HeldForApproval(Box<Approval>),
}

fn validate_key(key: &str) -> AppResult<()> {
    if is_variable_key(key) { Ok(()) } else { Err(AppError::field("key", "invalid_format")) }
}

pub fn variable_managed() -> AppError {
    AppError::conflict(ErrorCode::VariableManaged, "This variable is managed by the platform and cannot be changed.")
}

/// API tokens cannot change production directly.
fn needs_approval(caller: &Caller, env: &EnvironmentRef) -> bool {
    caller.principal.is_token() && env.kind == EnvironmentKind::Production
}

pub async fn list(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<Vec<Variable>> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::VariableRead, env.project_id)?;
    Ok(repo::variables::list(&state.db, env.id).await?)
}

pub async fn set(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    key: &str,
    req: SetVariableRequest,
) -> AppResult<Outcome<Variable>> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::VariableWrite, env.project_id)?;
    validate_key(key)?;
    let SetVariableRequest { value, build } = req;
    if value.is_none() && build.is_none() {
        return Err(AppError::field("value", "required"));
    }
    if value.as_ref().is_some_and(|value| value.len() > VARIABLE_VALUE_MAX_BYTES) {
        return Err(AppError::field("value", "too_long"));
    }
    let audit = AuditCtx::from_caller(caller);
    if repo::variables::is_managed(&state.db, env.id, key).await? {
        return Err(variable_managed());
    }

    if needs_approval(caller, &env) {
        let replaces_existing = repo::variables::exists(&state.db, env.id, key).await?;
        if value.is_none() && !replaces_existing {
            return Err(AppError::not_found());
        }
        let approval_id = Uuid::now_v7();
        let sealed =
            value.map(|value| state.keyring.seal(value.as_bytes(), Aad::ApprovalValue { approval_id })).transpose()?;
        let approval = request_approval(
            state,
            &audit,
            &env,
            NewApproval {
                id: approval_id,
                workspace_id: env.workspace_id,
                project_id: Some(env.project_id),
                environment_id: Some(env.id),
                action: ApprovalAction::VariableSet,
                key: Some(key),
                replaces_existing,
                value: sealed.as_ref(),
                requested_by: &audit.actor,
                reason: audit.reason.as_deref(),
                database: None,
                compute: build.map(seen_by_builds),
                billing: None,
                end_user: None,
            },
        )
        .await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }

    let sealed = value
        .map(|value| state.keyring.seal(value.as_bytes(), Aad::Variable { environment_id: env.id, key }))
        .transpose()?;
    let mut tx = state.db.begin().await?;
    let (variable, created) = write(&mut tx, env.id, key, sealed.as_ref(), &audit.actor, build).await?;
    let mut meta = json!({ "environment_id": env.id, "environment_name": env.name, "key": key, "created": created });
    if let Some(build) = build {
        meta["build"] = json!(build);
    }
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "variable.set")
            .resource(Resource { kind: "variable", id: None, name: key })
            .project(env.project_id)
            .meta(meta),
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Applied(variable))
}

/// What an approval says, and keeps, of whether builds are to see a variable.
fn seen_by_builds(build: bool) -> ComputeTarget {
    ComputeTarget {
        deployment_id: None,
        service_id: None,
        detail: if build { "builds see it" } else { "builds do not see it" }.to_owned(),
        params: json!({ "build": build }),
        fingerprint: None,
    }
}

/// Gives a user variable a value, or without one only says whether builds see it. Answers with it, and whether it is new.
pub async fn write(
    conn: &mut PgConnection,
    environment_id: Uuid,
    key: &str,
    sealed: Option<&Sealed>,
    by: &Actor,
    build: Option<bool>,
) -> AppResult<(Variable, bool)> {
    if let Some(sealed) = sealed {
        let written = repo::variables::upsert(&mut *conn, environment_id, key, sealed, by, build).await?;
        return written.ok_or_else(variable_managed);
    }
    let seen = build.ok_or_else(|| AppError::internal("a variable without a value and without a wish"))?;
    match repo::variables::set_build(&mut *conn, environment_id, key, seen).await? {
        Some(variable) => Ok((variable, false)),
        None if repo::variables::is_managed(&mut *conn, environment_id, key).await? => Err(variable_managed()),
        None => Err(AppError::not_found()),
    }
}

/// Sets a variable in the caller's transaction, as [`set`] does. `false`: it is the platform's.
pub async fn put(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    key: &str,
    value: &str,
) -> AppResult<bool> {
    let sealed = state.keyring.seal(value.as_bytes(), Aad::Variable { environment_id: env.id, key })?;
    let written = repo::variables::upsert(&mut *conn, env.id, key, &sealed, &audit.actor, None).await?;
    let Some((_, created)) = written else { return Ok(false) };
    audit_set(conn, audit, env, key, created).await?;
    Ok(true)
}

/// Gives the environment a variable that it does not have. `false`: it has one, and that stays,
/// whosever it is.
pub async fn add(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    key: &str,
    value: &str,
) -> AppResult<bool> {
    insert(conn, state, audit, env, key, value, false).await
}

/// The same with a random key that is made for this environment only: another one that begins with its variables
/// gets a key of its own.
pub async fn make(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    key: &str,
    value: &str,
) -> AppResult<bool> {
    insert(conn, state, audit, env, key, value, true).await
}

async fn insert(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    key: &str,
    value: &str,
    made: bool,
) -> AppResult<bool> {
    let sealed = state.keyring.seal(value.as_bytes(), Aad::Variable { environment_id: env.id, key })?;
    let added = repo::variables::add(&mut *conn, env.id, key, &sealed, &audit.actor, made).await?;
    if added {
        audit_set(conn, audit, env, key, true).await?;
    }
    Ok(added)
}

/// Whether anything in an environment is told one of its variables `keys`: a service of a compose file only those whose
/// names are in the file, one that somebody made beside it all of them.
pub async fn is_told(
    conn: &mut PgConnection,
    keyring: &Keyring,
    project_id: Uuid,
    environment_id: Uuid,
    keys: &[&str],
) -> AppResult<bool> {
    let services = repo::compute::services_of_project(&mut *conn, project_id).await?;
    if services.iter().any(|service| !of_a_compose_file(&service.config)) {
        return Ok(true);
    }
    let files = repo::apps::sources_of(conn, environment_id).await?;
    let names = |file: &VersionRow| match Source::open(keyring, &file.source) {
        Ok(source) => keys.iter().any(|key| source.compose.contains(key)),
        Err(_) => true,
    };
    Ok(!files.iter().any(|file| file.serves) || files.iter().any(names))
}

/// After the platform has given an environment variables of its own (`written`) while apps may run there: they count as
/// a change only when somebody is told one of them. Nobody starts an app again for what it never reads.
pub async fn count_if_told(
    conn: &mut PgConnection,
    keyring: &Keyring,
    project_id: Uuid,
    environment_id: Uuid,
    written: &[&str],
) -> AppResult<()> {
    if !written.is_empty() && !is_told(&mut *conn, keyring, project_id, environment_id, written).await? {
        repo::variables::uncount(conn, environment_id, written.len()).await?;
    }
    Ok(())
}

async fn audit_set(conn: &mut PgConnection, audit: &AuditCtx, env: &EnvRow, key: &str, created: bool) -> AppResult<()> {
    let event = audit
        .event(Some(env.workspace_id), "variable.set")
        .resource(Resource { kind: "variable", id: None, name: key })
        .project(env.project_id)
        .meta(json!({ "environment_id": env.id, "environment_name": env.name, "key": key, "created": created }));
    repo::audit::insert(conn, &event).await?;
    Ok(())
}

pub async fn delete(state: &AppState, caller: &Caller, environment_id: Uuid, key: &str) -> AppResult<Outcome<()>> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::VariableWrite, env.project_id)?;
    validate_key(key)?;
    let audit = AuditCtx::from_caller(caller);
    if repo::variables::is_managed(&state.db, env.id, key).await? {
        return Err(variable_managed());
    }

    if needs_approval(caller, &env) {
        if !repo::variables::exists(&state.db, env.id, key).await? {
            return Err(AppError::not_found());
        }
        let approval = request_approval(
            state,
            &audit,
            &env,
            NewApproval {
                id: Uuid::now_v7(),
                workspace_id: env.workspace_id,
                project_id: Some(env.project_id),
                environment_id: Some(env.id),
                action: ApprovalAction::VariableDelete,
                key: Some(key),
                replaces_existing: true,
                value: None,
                requested_by: &audit.actor,
                reason: audit.reason.as_deref(),
                database: None,
                compute: None,
                billing: None,
                end_user: None,
            },
        )
        .await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }

    let mut tx = state.db.begin().await?;
    if !repo::variables::delete(&mut *tx, env.id, key).await? {
        return Err(if repo::variables::is_managed(&mut *tx, env.id, key).await? {
            variable_managed()
        } else {
            AppError::not_found()
        });
    }
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "variable.deleted")
            .resource(Resource { kind: "variable", id: None, name: key })
            .project(env.project_id)
            .meta(json!({ "environment_id": env.id, "environment_name": env.name, "key": key })),
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Applied(()))
}

async fn request_approval(
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvironmentRef,
    new: NewApproval<'_>,
) -> AppResult<Approval> {
    let mut tx = state.db.begin().await?;
    let approval = repo::approvals::insert(&mut tx, &new).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "approval.requested")
            .resource(Resource::new("approval", approval.id, new.key.unwrap_or(new.action.as_str())))
            .project(env.project_id)
            .meta(json!({
                "approval_action": new.action,
                "environment_id": env.id,
                "environment_name": env.name,
                "key": new.key,
                "replaces_existing": new.replaces_existing,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(approval)
}
