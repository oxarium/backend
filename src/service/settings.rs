//! Deploy settings of a project (compute.md "Permissions and approvals",
//! "Preview environments"): admins change them, humans only.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::{AppError, AppResult, FieldError};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::settings::DeploySettingsRow;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct DeploySettings {
    pub production_deploys: String,
    pub preview_variables_from: Option<Uuid>,
    pub preview_ttl_days: i32,
    /// Set by the instance.
    pub preview_limit: u32,
}

/// Absent keys stay as they are; `preview_variables_from: null` clears it.
#[derive(Debug, Default, Deserialize)]
pub struct UpdateDeploySettingsRequest {
    pub production_deploys: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub preview_variables_from: Option<Value>,
    pub preview_ttl_days: Option<i64>,
}

fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

fn view(state: &AppState, row: DeploySettingsRow) -> DeploySettings {
    DeploySettings {
        production_deploys: row.production_deploys,
        preview_variables_from: row.preview_variables_from,
        preview_ttl_days: row.preview_ttl_days,
        preview_limit: state.config.compute.preview_limit,
    }
}

pub async fn get(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<DeploySettings> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ComputeRead, project.id)?;
    let row = repo::settings::deploy_settings(&state.db, project.id).await?.ok_or_else(AppError::not_found)?;
    Ok(view(state, row))
}

pub async fn update(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    req: UpdateDeploySettingsRequest,
) -> AppResult<DeploySettings> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectSettingsWrite, project.id)?;
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, project.id).await?.ok_or_else(AppError::not_found)?;
    let before = repo::settings::deploy_settings(&mut *tx, project.id).await?.ok_or_else(AppError::not_found)?;
    let mut after = before.clone();
    let mut errors = Vec::new();
    match req.production_deploys.as_deref() {
        None => {}
        Some(mode @ ("auto" | "approval")) => after.production_deploys = mode.to_owned(),
        Some(_) => errors.push(FieldError::new("production_deploys", "invalid_value")),
    }
    match req.preview_ttl_days {
        None => {}
        Some(days @ 1..=90) => after.preview_ttl_days = i32::try_from(days).unwrap_or(7),
        Some(_) => errors.push(FieldError::new("preview_ttl_days", "out_of_range")),
    }
    match req.preview_variables_from {
        None => {}
        Some(Value::Null) => after.preview_variables_from = None,
        Some(Value::String(raw)) => match Uuid::parse_str(&raw) {
            // Of this project: variables never cross projects this way.
            Ok(id) if repo::settings::environment_in_project(&mut *tx, project.id, id).await? => {
                after.preview_variables_from = Some(id);
            }
            Ok(_) => errors.push(FieldError::new("preview_variables_from", "not_found")),
            Err(_) => errors.push(FieldError::new("preview_variables_from", "invalid_format")),
        },
        Some(_) => errors.push(FieldError::new("preview_variables_from", "invalid_format")),
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let mut changed = serde_json::Map::new();
    if after.production_deploys != before.production_deploys {
        changed.insert("production_deploys".into(), json!(after.production_deploys));
    }
    if after.preview_variables_from != before.preview_variables_from {
        changed.insert("preview_variables_from".into(), json!(after.preview_variables_from));
    }
    if after.preview_ttl_days != before.preview_ttl_days {
        changed.insert("preview_ttl_days".into(), json!(after.preview_ttl_days));
    }
    if !changed.is_empty() {
        repo::settings::set_deploy_settings(&mut *tx, project.id, &after).await?;
        let audit = AuditCtx::from_caller(caller);
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(Some(project.workspace_id), "deploy_settings.updated")
                .resource(Resource::new("project", project.id, &project.name))
                .project(project.id)
                .meta(Value::Object(changed)),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(view(state, after))
}
