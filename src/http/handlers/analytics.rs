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

/// `POST /v1/environments/{id}/analytics/v2/{query,overview}` and
/// `GET …/realtime` (insights.md "Web analytics v2").
pub async fn v2_query(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    ApiJson(body): ApiJson<serde_json::Value>,
) -> AppResult<impl IntoResponse> {
    let answer = crate::service::analytics_v2::ask(&state, &caller, path_id(&environment_id)?, "query", body).await?;
    Ok(([(http::header::CONTENT_TYPE, "application/json")], answer))
}

pub async fn v2_overview(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    ApiJson(body): ApiJson<serde_json::Value>,
) -> AppResult<impl IntoResponse> {
    let answer =
        crate::service::analytics_v2::ask(&state, &caller, path_id(&environment_id)?, "overview", body).await?;
    Ok(([(http::header::CONTENT_TYPE, "application/json")], answer))
}

pub async fn v2_realtime(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let body = serde_json::Value::Object(serde_json::Map::new());
    let answer =
        crate::service::analytics_v2::ask(&state, &caller, path_id(&environment_id)?, "realtime", body).await?;
    Ok(([(http::header::CONTENT_TYPE, "application/json")], answer))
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
