//! Registry pull credentials of a project (compute.md "Images and the
//! registry": external registries). Passwords are write-only: sealed on the
//! way in, opened only to ask the registry for a pull token.

use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::registry::is_registry_host;
use crate::crypto::Aad;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::state::AppState;

const MAX_PER_PROJECT: i64 = 20;
const USERNAME_MAX: usize = 256;
const PASSWORD_MAX: usize = 8192;

#[derive(Debug, Serialize)]
pub struct RegistryCredential {
    pub host: String,
    pub username: String,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Default, Deserialize)]
pub struct SetRegistryCredentialRequest {
    pub username: Option<String>,
    pub password: Option<String>,
}

impl std::fmt::Debug for SetRegistryCredentialRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetRegistryCredentialRequest").field("username", &self.username).finish_non_exhaustive()
    }
}

/// The host of a credential: what images name before the first `/`.
fn host_of(state: &AppState, raw: &str) -> AppResult<String> {
    if !is_registry_host(raw) {
        return Err(AppError::field("registry_host", "invalid_format"));
    }
    // The instance's own registry is reached with tokens it signs itself.
    if state.config.compute.registry_host.as_deref() == Some(raw) {
        return Err(AppError::field("registry_host", "invalid_value"));
    }
    Ok(raw.to_owned())
}

pub async fn list(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<Vec<RegistryCredential>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ComputeRead, project.id)?;
    Ok(repo::registry::credentials(&state.db, project.id)
        .await?
        .into_iter()
        .map(|c| RegistryCredential { host: c.host, username: c.username, updated_at: c.updated_at })
        .collect())
}

pub async fn set(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    host: &str,
    req: SetRegistryCredentialRequest,
) -> AppResult<()> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectSettingsWrite, project.id)?;
    let host = host_of(state, host)?;
    let mut errors = Vec::new();
    let plain = |v: &str| v.chars().all(|c| !c.is_control());
    match req.username.as_deref() {
        None | Some("") => errors.push(FieldError::new("username", "required")),
        Some(u) if u.len() > USERNAME_MAX => errors.push(FieldError::new("username", "too_long")),
        // Sent as HTTP Basic: the user name ends at the first colon.
        Some(u) if !plain(u) || u.contains(':') => errors.push(FieldError::new("username", "invalid_format")),
        Some(_) => {}
    }
    match req.password.as_deref() {
        None | Some("") => errors.push(FieldError::new("password", "required")),
        Some(p) if p.len() > PASSWORD_MAX => errors.push(FieldError::new("password", "too_long")),
        Some(p) if !plain(p) => errors.push(FieldError::new("password", "invalid_format")),
        Some(_) => {}
    }
    let (Some(username), Some(password), true) = (req.username, req.password, errors.is_empty()) else {
        return Err(AppError::validation(errors));
    };
    let sealed =
        state.keyring.seal(password.as_bytes(), Aad::RegistryCredential { project_id: project.id, host: &host })?;
    drop(password);
    let mut tx = state.db.begin().await?;
    // One writer per project: the count below holds.
    repo::projects::lock(&mut tx, project.id).await?.ok_or_else(AppError::not_found)?;
    if repo::registry::credential_count(&mut *tx, project.id, &host).await? >= MAX_PER_PROJECT {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            format!("A project keeps at most {MAX_PER_PROJECT} registry credentials."),
        ));
    }
    repo::registry::put_credential(&mut *tx, project.id, &host, &username, &sealed).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "registry_credential.set")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({ "host": host, "username": username })),
    )
    .await?;
    tx.commit().await?;
    state.compute.pulls.forget_project(project.id);
    Ok(())
}

pub async fn delete(state: &AppState, caller: &Caller, project_id: Uuid, host: &str) -> AppResult<()> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectSettingsWrite, project.id)?;
    if !is_registry_host(host) {
        return Err(AppError::not_found());
    }
    let mut tx = state.db.begin().await?;
    if !repo::registry::delete_credential(&mut *tx, project.id, host).await? {
        return Err(AppError::not_found());
    }
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "registry_credential.deleted")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({ "host": host })),
    )
    .await?;
    tx.commit().await?;
    state.compute.pulls.forget_project(project.id);
    Ok(())
}
