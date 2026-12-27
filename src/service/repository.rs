//! The repository that a project is deployed from (compute.md "GitHub", "Any other Git"): one that an installation of
//! the GitHub App reaches, or any other by its address. A project has one at the most, whichever kind it is.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::builds;
use crate::compute::model::SourceInput;
use crate::domain::Actor;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::projects::ProjectRow;
use crate::repo::{self, audit::Resource};
use crate::service::deployments::builds_unavailable;
use crate::service::projects::project_access;
use crate::service::{AuditCtx, git, github};
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct RepositoryLink {
    pub provider: &'static str,
    /// github only.
    pub installation_id: Option<i64>,
    pub repository: String,
    /// `None` (git only): the repository's own one, which the first build finds out.
    pub production_branch: Option<String>,
    pub previews: String,
    /// git only.
    pub git: Option<git::ByAddress>,
    pub linked_by: Actor,
    #[serde(with = "time::serde::rfc3339")]
    pub linked_at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
pub struct RepositoryLinked {
    #[serde(flatten)]
    pub link: RepositoryLink,
    /// git only, and only when this call has made it.
    pub webhook_secret: Option<String>,
}

/// It may hold a password: no `Debug`.
#[derive(Default, Deserialize)]
pub struct LinkRepositoryRequest {
    pub provider: Option<String>,
    pub installation_id: Option<i64>,
    pub repository: Option<String>,
    pub url: Option<String>,
    pub auth: Option<String>,
    pub username: Option<String>,
    pub token: Option<String>,
    pub production_branch: Option<String>,
    pub previews: Option<String>,
}

pub fn not_linked() -> AppError {
    AppError::conflict(ErrorCode::RepositoryNotLinked, "The project has no linked repository.")
}

pub async fn get_link(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<RepositoryLink> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ComputeRead, project.id)?;
    if let Some(row) = repo::github::link(&state.db, project.id).await? {
        return Ok(github::link_view(row));
    }
    let row = repo::git::of_project(&state.db, project.id).await?.ok_or_else(AppError::not_found)?;
    Ok(git::link_view(state, row))
}

/// `PUT /v1/projects/{id}/repository`: admins, humans only.
pub async fn put_link(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    req: LinkRepositoryRequest,
) -> AppResult<RepositoryLinked> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectSettingsWrite, project.id)?;
    let audit = AuditCtx::from_caller(caller);
    match req.provider.as_deref() {
        None | Some("github") => {
            let link = github::link(state, &audit, &project, req).await?;
            Ok(RepositoryLinked { link, webhook_secret: None })
        }
        Some("git") => git::link(state, &audit, &project, req).await,
        Some(_) => Err(AppError::field("provider", "invalid_value")),
    }
}

/// `DELETE /v1/projects/{id}/repository`. What runs stays, and what builds may end without its source.
pub async fn delete_link(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<()> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectSettingsWrite, project.id)?;
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, project.id).await?.ok_or_else(AppError::not_found)?;
    let gone = match repo::github::delete_link(&mut *tx, project.id).await? {
        Some(repository) => json!({ "provider": "github", "repository": repository }),
        None => match repo::git::delete(&mut *tx, project.id).await? {
            Some(url) => json!({ "provider": "git", "repository": git::shown(&url) }),
            None => return Ok(()),
        },
    };
    noted(&mut tx, &AuditCtx::from_caller(caller), &project, "repository.unlinked", gone).await?;
    tx.commit().await?;
    Ok(())
}

/// An entry in the workspace's history about the project's repository.
pub async fn noted(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    project: &ProjectRow,
    action: &'static str,
    meta: Value,
) -> AppResult<()> {
    let event = audit
        .event(Some(project.workspace_id), action)
        .resource(Resource::new("project", project.id, &project.name))
        .project(project.id)
        .meta(meta);
    repo::audit::insert(conn, &event).await?;
    Ok(())
}

/// A build of the linked repository, asked for through the API: what is kept of it, and what a list shows of it until
/// the builder has said which commit it took.
pub struct Asked {
    pub stored: Value,
    pub shown: Option<Value>,
}

pub async fn source(
    state: &AppState,
    project_id: Uuid,
    source: &SourceInput,
    errors: &mut Vec<FieldError>,
) -> AppResult<Asked> {
    if let Some(link) = repo::github::link(&state.db, project_id).await? {
        return Ok(Asked { stored: github::source(state, &link, source, errors).await?, shown: None });
    }
    let link = repo::git::of_project(&state.db, project_id).await?.ok_or_else(not_linked)?;
    if !builds::from_git(state).await? {
        return Err(builds_unavailable());
    }
    Ok(git::source(&link, source, errors))
}

/// `source` of the spec of a build that has this `stored` one. Once the builder has fetched it (`fetched`), nothing in
/// it opens the repository any more.
pub async fn clone_source(state: &AppState, stored: &Value, fetched: bool) -> AppResult<Value> {
    match git::link_of(stored) {
        Some(link) => git::clone_source(state, link, stored, fetched).await,
        None => github::clone_source(state, stored, fetched).await,
    }
}
