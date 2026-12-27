use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::domain::EnvironmentKind;
use crate::error::{AppError, AppResult, ErrorCode, unique_violation};
use crate::models::Environment;
use crate::policy::{Access, Action, workspace_access};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource, environments::EnvironmentRef};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::state::AppState;
use crate::validation::is_environment_name;

#[derive(Debug, Default, Deserialize)]
pub struct EnvironmentNameRequest {
    pub name: Option<String>,
}

/// Loads an environment and the caller's access to it (404 if invisible).
pub async fn environment_access(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
) -> AppResult<(EnvironmentRef, Access)> {
    let env = repo::environments::get_ref(&state.db, environment_id).await?.ok_or_else(AppError::not_found)?;
    let access = workspace_access(&state.db, &caller.principal, env.workspace_id).await?;
    access.ensure_project_visible(env.project_id)?;
    Ok((env, access))
}

pub async fn list(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<Vec<Environment>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::EnvironmentRead, project.id)?;
    Ok(repo::environments::list(&state.db, project.id).await?)
}

/// Creates a preview environment.
pub async fn create(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    req: EnvironmentNameRequest,
) -> AppResult<Environment> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::EnvironmentWrite, project.id)?;
    let name = match req.name.as_deref() {
        None => return Err(AppError::field("name", "required")),
        Some(name) if !is_environment_name(name) => return Err(AppError::field("name", "invalid_format")),
        Some(name) => name.to_owned(),
    };
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, project.id).await?.ok_or_else(AppError::not_found)?;
    crate::service::previews::ensure_room(&mut tx, state, project.id).await?;
    let mut env =
        match repo::environments::insert(&mut *tx, project.workspace_id, project.id, &name, EnvironmentKind::Preview)
            .await
        {
            Ok(env) => env,
            Err(err) if unique_violation(&err).is_some() => {
                return Err(AppError::conflict(ErrorCode::NameTaken, "An environment with this name already exists."));
            }
            Err(err) => return Err(err.into()),
        };
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "environment.created")
            .resource(Resource::new("environment", env.id, &env.name))
            .project(project.id)
            .meta(json!({ "kind": env.kind })),
    )
    .await?;
    let mut effects =
        crate::service::databases::on_environment_created(&mut tx, state, project.workspace_id, project.id, env.id)
            .await?;
    crate::service::enduser_auth::on_environment_created(&mut tx, state, project.workspace_id, project.id, env.id)
        .await?;
    effects.merge(crate::service::addons::for_preview(&mut tx, state, &audit, project.id, env.id).await?);
    env.variables_count = repo::variables::count(&mut *tx, env.id).await?;
    effects.commit(state, tx).await?;
    Ok(env)
}

/// Deletes a preview environment; production is protected.
pub async fn delete(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<()> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::EnvironmentWrite, env.project_id)?;
    if env.kind == EnvironmentKind::Production {
        return Err(AppError::conflict(
            ErrorCode::ProductionProtected,
            "The production environment cannot be deleted.",
        ));
    }
    // An auto-created preview goes with its database (no confirmation).
    if crate::service::previews::remove(state, &AuditCtx::from_caller(caller), env.id, "deleted").await? {
        return Ok(());
    }
    let mut tx = state.db.begin().await?;
    // Its app instances leave their nodes with it.
    let mut effects = crate::service::compute::on_owner_deleting(&mut tx, None, None, Some(env.id)).await?;
    if repo::databases::live_count(&mut *tx, None, None, Some(env.id)).await? > 0 {
        return Err(crate::service::databases::has_databases("environment"));
    }
    effects.merge(crate::service::app_databases::end(&mut tx, None, Some(env.id)).await?);
    crate::analytics::erasure::record_drops(&mut tx, crate::analytics::erasure::Scope::Environment(env.id)).await?;
    repo::environments::delete(&mut *tx, env.id)
        .await
        .map_err(|err| crate::service::databases::map_owner_delete(err, "environment"))?;
    if env.kind == EnvironmentKind::Preview {
        effects.merge(
            crate::service::databases::on_preview_deleted(&mut tx, state, env.workspace_id, env.project_id).await?,
        );
    }
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "environment.deleted")
            .resource(Resource::new("environment", env.id, &env.name))
            .project(env.project_id)
            .meta(json!({ "kind": env.kind })),
    )
    .await?;
    effects.commit(state, tx).await?;
    Ok(())
}
