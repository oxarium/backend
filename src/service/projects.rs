use std::sync::Arc;

use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::apps::catalogue::{self, Catalogue};
use crate::domain::EnvironmentKind;
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode, unique_violation};
use crate::models::{InstalledApp, Project};
use crate::policy::{Access, Action, workspace_access};
use crate::principal::Caller;
use crate::repo::projects::{ProjectRow, ShownRow};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::workspaces::{ConfirmNameRequest, NameRequest, validate_name};
use crate::state::AppState;
use crate::validation::{Page, PageRequest, slugify};

/// Loads a project and the caller's access to its workspace (404 if either is invisible).
pub async fn project_access(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<(ProjectRow, Access)> {
    let project = repo::projects::get(&state.db, project_id).await?.ok_or_else(AppError::not_found)?;
    let access = access_to(state, caller, &project).await?;
    Ok((project, access))
}

async fn access_to(state: &AppState, caller: &Caller, project: &ProjectRow) -> AppResult<Access> {
    let access = workspace_access(&state.db, &caller.principal, project.workspace_id).await?;
    access.ensure_project_visible(project.id)?;
    Ok(access)
}

/// [`Access::ensure_project_visible`] for what has an id of its own, a deployment or a service, and may be a part of an
/// add-on: then it is seen with the project that this was added to.
pub async fn access_within(state: &AppState, access: Access, project_id: Uuid) -> AppResult<Access> {
    let Some(pinned) = access.project_filter().filter(|pinned| *pinned != project_id) else { return Ok(access) };
    if repo::projects::added_to(&state.db, project_id).await? != Some(pinned) {
        return Err(AppError::not_found());
    }
    Ok(access.within(project_id))
}

pub fn name_and_slug(name: Option<&str>) -> AppResult<(String, String)> {
    let name = validate_name(name)?;
    let slug = slugify(&name);
    if slug.is_empty() {
        return Err(AppError::field("name", "invalid_format"));
    }
    Ok((name, slug))
}

fn name_taken() -> AppError {
    AppError::conflict(ErrorCode::NameTaken, "A project with this name already exists in the workspace.")
}

/// The catalogue, when one of these projects is an app of it: it has their pictures. A picture that
/// cannot be had is left out, and nothing fails for it.
async fn pictures(state: &AppState, rows: &[ShownRow]) -> Option<Arc<Catalogue>> {
    if rows.iter().any(|row| row.app_slug.is_some()) { catalogue::list(state).await.ok() } else { None }
}

/// A project with the app that it is, on a server that has apps.
fn with_app(state: &AppState, row: ShownRow, catalogue: Option<&Catalogue>) -> Project {
    let ShownRow { project, is_app, app_slug: slug, app_name: name } = row;
    if !crate::apps::on(&state.config) {
        return project.into();
    }
    let app = is_app.then(|| InstalledApp {
        logo_url: slug.as_deref().and_then(|slug| Some(catalogue?.get(slug)?.logo_url())),
        slug,
        name: name.unwrap_or_else(|| project.name.clone()),
    });
    Project { app: Some(app), ..Project::from(project) }
}

/// A project as the API shows it.
pub async fn shown(state: &AppState, row: ShownRow) -> Project {
    let catalogue = pictures(state, std::slice::from_ref(&row)).await;
    with_app(state, row, catalogue.as_deref())
}

pub async fn list(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    page: PageRequest,
) -> AppResult<Page<Project>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::ProjectsList)?;
    let rows =
        repo::projects::list(&state.db, workspace_id, access.project_filter(), page.before, page.fetch_limit()).await?;
    let catalogue = pictures(state, &rows).await;
    let rows = rows.into_iter().map(|row| with_app(state, row, catalogue.as_deref())).collect();
    Ok(Page::from_rows(rows, page, |p: &Project| p.id))
}

/// Creates a project together with its `production` environment.
pub async fn create(state: &AppState, caller: &Caller, workspace_id: Uuid, req: NameRequest) -> AppResult<Project> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::ProjectCreate)?;
    crate::platform::prepaid::require_running(&state.db, workspace_id).await?;
    let (name, slug) = name_and_slug(req.name.as_deref())?;
    let mut tx = state.db.begin().await?;
    let audit = AuditCtx::from_caller(caller);
    let made = create_in(&mut tx, state, &audit, workspace_id, &name, &slug).await?;
    made.effects.commit(state, tx).await?;
    Ok(shown(state, made.project.into()).await)
}

/// A new project whose transaction goes on.
pub struct Made {
    pub project: ProjectRow,
    pub production_id: Uuid,
    pub effects: Effects,
}

/// Creates it in the caller's transaction, whose first lock is the one of the workspace.
pub async fn create_in(
    tx: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    workspace_id: Uuid,
    name: &str,
    slug: &str,
) -> AppResult<Made> {
    // The plan's projects (prd.md "Cloud plans"); the lock keeps the count true.
    repo::workspaces::lock(&mut *tx, workspace_id).await?.ok_or_else(AppError::not_found)?;
    crate::platform::limits::ensure_project_room(&mut *tx, state, workspace_id).await?;
    let project_ref = crate::crypto::new_project_ref()?;
    let project = match repo::projects::insert(&mut *tx, workspace_id, name, slug, &project_ref).await {
        Ok(p) => p,
        Err(err) if unique_violation(&err) == Some(repo::projects::SLUG_CONSTRAINT) => return Err(name_taken()),
        Err(err) => return Err(err.into()),
    };
    let production = repo::environments::insert(
        &mut *tx,
        workspace_id,
        project.id,
        repo::environments::PRODUCTION_NAME,
        EnvironmentKind::Production,
    )
    .await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "project.created")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({ "slug": project.slug, "production_environment_id": production.id })),
    )
    .await?;
    // A role in the Workspace DB and `WORKSPACE_DATABASE_URL` in production.
    let effects = crate::service::databases::on_project_created(&mut *tx, state, workspace_id, project.id).await?;
    // `OXARIUM_*` of end-user sign-in when the workspace has it on.
    crate::service::enduser_auth::on_environment_created(&mut *tx, state, workspace_id, project.id, production.id)
        .await?;
    Ok(Made { project, production_id: production.id, effects })
}

pub async fn get(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<Project> {
    let row = repo::projects::get_shown(&state.db, project_id).await?.ok_or_else(AppError::not_found)?;
    let access = access_to(state, caller, &row.project).await?;
    access.require_in_project(Action::ProjectRead, row.project.id)?;
    Ok(shown(state, row).await)
}

pub async fn rename(state: &AppState, caller: &Caller, project_id: Uuid, req: NameRequest) -> AppResult<Project> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectUpdate, project.id)?;
    let (name, slug) = name_and_slug(req.name.as_deref())?;
    let mut tx = state.db.begin().await?;
    let updated = match repo::projects::rename(&mut *tx, project.id, &name, &slug).await {
        Ok(Some(p)) => p,
        Ok(None) => return Err(AppError::not_found()),
        Err(err) if unique_violation(&err) == Some(repo::projects::SLUG_CONSTRAINT) => return Err(name_taken()),
        Err(err) => return Err(err.into()),
    };
    let (audit, now) = (AuditCtx::from_caller(caller), &updated.project);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "project.renamed")
            .resource(Resource::new("project", now.id, &now.name))
            .project(now.id)
            .meta(json!({ "from": project.name, "to": now.name, "slug": now.slug })),
    )
    .await?;
    tx.commit().await?;
    Ok(shown(state, updated).await)
}

pub async fn delete(state: &AppState, caller: &Caller, project_id: Uuid, req: ConfirmNameRequest) -> AppResult<()> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectDelete, project.id)?;
    if req.confirm_name.as_deref() != Some(project.name.as_str()) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            "Type the project name exactly to confirm deletion.",
        ));
    }
    let mut tx = state.db.begin().await?;
    let mut effects = crate::service::compute::on_owner_deleting(&mut tx, None, Some(project.id), None).await?;
    effects
        .merge(crate::service::databases::on_project_deleting(&mut tx, state, project.workspace_id, project.id).await?);
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "project.deleted")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({ "slug": project.slug })),
    )
    .await?;
    crate::analytics::erasure::record_drops(&mut tx, crate::analytics::erasure::Scope::Project(project.id)).await?;
    // Its accounts end too, in batches by the minute job (docs/auth-parity.md).
    crate::enduser::project_end::record(&mut tx, project.workspace_id, project.id).await?;
    repo::projects::delete(&mut *tx, project.id)
        .await
        .map_err(|err| crate::service::databases::map_owner_delete(err, "project"))?;
    effects.commit(state, tx).await?;
    // Tokens pinned to the project were deleted by the cascade.
    state.tokens.remove_where(|t| t.project_id == Some(project_id));
    Ok(())
}
