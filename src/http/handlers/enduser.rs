//! Unified Auth, control-plane side (auth.md "Control-plane API"): sign-in
//! settings of workspaces and projects, secret keys of project backends.

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::path_id;
use crate::service::enduser_auth::{self as service, ProjectAuthUpdate, WorkspaceAuthUpdate};
use crate::service::variables::Outcome;
use crate::state::AppState;

pub async fn get_workspace(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::get_workspace(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn sender_dns(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::sender_dns(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn put_workspace(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<WorkspaceAuthUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::put_workspace(&state, &caller, path_id(&workspace_id)?, req).await?))
}

pub async fn get_project(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::get_project(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn patch_project(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<ProjectAuthUpdate>,
) -> AppResult<Response> {
    Ok(match service::patch_project(&state, &caller, path_id(&project_id)?, req).await? {
        Outcome::Applied(settings) => Json(settings).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

pub async fn rotate_secret_key(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    caller.recent(&state).await?;
    Ok(Json(service::rotate_secret_key(&state, &caller, path_id(&environment_id)?).await?))
}
