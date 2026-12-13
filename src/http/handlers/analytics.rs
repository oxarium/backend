//! Analytics (`openapi.yaml` tag `analytics`).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::path_id;
use crate::service::analytics::{self as service, AnalyticsQuery, SettingsUpdate};
use crate::service::workspaces::ConfirmNameRequest;
use crate::state::AppState;

pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<AnalyticsQuery>,
) -> AppResult<impl IntoResponse> {
    let body = service::get(&state, &caller, path_id(&project_id)?, query).await?;
    Ok(([(http::header::CONTENT_TYPE, "application/json")], body))
}

pub async fn erase(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<impl IntoResponse> {
    service::erase(&state, &caller, path_id(&project_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn settings(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::settings(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn update_settings(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<SettingsUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::update_settings(&state, &caller, path_id(&project_id)?, req).await?))
}
