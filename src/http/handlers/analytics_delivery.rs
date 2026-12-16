//! Analytics v2 settings, exports and the digest test (insights.md "Settings route",
//! "Exports", "Digests").

use axum::Json;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, Human};
use crate::http::handlers::path_id;
use crate::service::analytics_delivery::{self as service, ExportRequest, SettingsUpdate};
use crate::state::AppState;

pub async fn settings(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::settings(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn update_settings(
    State(state): State<AppState>,
    human: Human,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<SettingsUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::update_settings(&state, &human.caller, path_id(&project_id)?, req).await?))
}

pub async fn digest_test(
    State(state): State<AppState>,
    human: Human,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::analytics::digest::test(&state, &human.caller, &human.account, path_id(&project_id)?).await?))
}

pub async fn request_export(
    State(state): State<AppState>,
    human: Human,
    Path(environment_id): Path<String>,
    ApiJson(req): ApiJson<ExportRequest>,
) -> AppResult<impl IntoResponse> {
    let export = service::request_export(&state, &human.caller, path_id(&environment_id)?, req).await?;
    Ok((StatusCode::ACCEPTED, Json(export)))
}

pub async fn exports(
    State(state): State<AppState>,
    human: Human,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::exports(&state, &human.caller, path_id(&environment_id)?).await?))
}
