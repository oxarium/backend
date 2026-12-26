//! Projects, environments and variables.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, FlatJson};
use crate::http::handlers::{PageQuery, path_id};
use crate::models::DataList;
use crate::service::environments::{self, EnvironmentNameRequest};
use crate::service::projects;
use crate::service::variables::{self, Outcome, SetVariableRequest};
use crate::service::workspaces::{ConfirmNameRequest, NameRequest};
use crate::state::AppState;
use crate::validation::Validator;

pub async fn list(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    Query(query): Query<PageQuery>,
) -> AppResult<impl IntoResponse> {
    let workspace_id = path_id(&workspace_id)?;
    let mut v = Validator::new();
    let page = query.parse(&mut v);
    v.finish()?;
    Ok(Json(projects::list(&state, &caller, workspace_id, page).await?))
}

pub async fn create(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    FlatJson(req): FlatJson<NameRequest>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(projects::create(&state, &caller, path_id(&workspace_id)?, req).await?)))
}

pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(projects::get(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn rename(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    FlatJson(req): FlatJson<NameRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(projects::rename(&state, &caller, path_id(&project_id)?, req).await?))
}

pub async fn delete(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<StatusCode> {
    caller.recent(&state).await?;
    projects::delete(&state, &caller, path_id(&project_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ environments

pub async fn list_environments(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: environments::list(&state, &caller, path_id(&project_id)?).await? }))
}

pub async fn create_environment(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<EnvironmentNameRequest>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(environments::create(&state, &caller, path_id(&project_id)?, req).await?)))
}

pub async fn delete_environment(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<StatusCode> {
    environments::delete(&state, &caller, path_id(&environment_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ variables

pub async fn list_variables(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: variables::list(&state, &caller, path_id(&environment_id)?).await? }))
}

/// `200` with the variable when applied, `202` with an approval when held.
pub async fn set_variable(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, key)): Path<(String, String)>,
    FlatJson(req): FlatJson<SetVariableRequest>,
) -> AppResult<Response> {
    Ok(match variables::set(&state, &caller, path_id(&environment_id)?, &key, req).await? {
        Outcome::Applied(variable) => Json(variable).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

/// `204` when deleted, `202` with an approval when held.
pub async fn delete_variable(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, key)): Path<(String, String)>,
) -> AppResult<Response> {
    Ok(match variables::delete(&state, &caller, path_id(&environment_id)?, &key).await? {
        Outcome::Applied(()) => StatusCode::NO_CONTENT.into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}
