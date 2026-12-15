//! Analytics (`openapi.yaml` tag `analytics`).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, OperatorAuth};
use crate::http::handlers::path_id;
use crate::models::DataList;
use crate::service::analytics::{self as service, AnalyticsQuery, SettingsUpdate};
use crate::service::analytics_shards as shards;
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

/// `POST /v1/environments/{id}/analytics/v2/{kind}` (`query`, `overview`,
/// `funnel`, `retention`, `paths`) and `GET …/realtime` (insights.md "Web
/// analytics v2").
pub async fn v2_post(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, kind)): Path<(String, String)>,
    ApiJson(body): ApiJson<serde_json::Value>,
) -> AppResult<impl IntoResponse> {
    let kind = crate::service::analytics_v2::POST_KINDS
        .iter()
        .find(|k| **k == kind)
        .ok_or_else(crate::error::AppError::not_found)?;
    let answer = crate::service::analytics_v2::ask(&state, &caller, path_id(&environment_id)?, kind, body).await?;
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

// ------------------------------------------------- analytics v2 shards (operators)

pub async fn shards_list(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: shards::list(&state).await? }))
}

pub async fn shards_register(
    State(state): State<AppState>,
    op: OperatorAuth,
    ApiJson(body): ApiJson<shards::Register>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(shards::register(&state, &op.caller, body).await?)))
}

pub async fn shards_update(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(shard_id): Path<String>,
    ApiJson(body): ApiJson<shards::Change>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(shards::update(&state, &op.caller, path_id(&shard_id)?, body).await?))
}

pub async fn shards_delete(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(shard_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    shards::delete(&state, &op.caller, path_id(&shard_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn shards_rebuild(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(shard_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::ACCEPTED, Json(shards::rebuild(&state, &op.caller, path_id(&shard_id)?).await?)))
}

pub async fn shards_repin(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(shard_id): Path<String>,
    ApiJson(body): ApiJson<shards::Repin>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(shards::repin(&state, &op.caller, path_id(&shard_id)?, body).await?))
}

pub async fn placement(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(shards::placement(&state, path_id(&environment_id)?).await?))
}

pub async fn move_environment(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(environment_id): Path<String>,
    ApiJson(body): ApiJson<shards::MoveTo>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::ACCEPTED, Json(shards::start_move(&state, &op.caller, path_id(&environment_id)?, body).await?)))
}
