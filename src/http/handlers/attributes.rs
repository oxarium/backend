//! Attribute definitions (auth.md "User attributes", AT-01–AT-04).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use http::StatusCode;
use serde_json::Value;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::path_id;
use crate::service::attributes as service;
use crate::state::AppState;

pub async fn list_workspace(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::list_workspace(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn define_workspace(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    ApiJson(body): ApiJson<Value>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(service::define_workspace(&state, &caller, path_id(&workspace_id)?, body).await?)))
}

pub async fn list_project(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::list_project(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn define_project(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(body): ApiJson<Value>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(service::define_project(&state, &caller, path_id(&project_id)?, body).await?)))
}

pub async fn update(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(attribute_id): Path<String>,
    ApiJson(body): ApiJson<Value>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::update(&state, &caller, path_id(&attribute_id)?, body).await?))
}

pub async fn delete(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(attribute_id): Path<String>,
    ApiJson(body): ApiJson<Value>,
) -> AppResult<impl IntoResponse> {
    service::delete(&state, &caller, path_id(&attribute_id)?, body).await?;
    Ok(StatusCode::NO_CONTENT)
}
