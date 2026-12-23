//! Webhooks (`openapi.yaml` tag `webhooks`).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, OptionalJson};
use crate::http::handlers::path_id;
use crate::service::webhooks::{self as service, DeliveryQuery, NewWebhook, RotateKey, WebhookUpdate};
use crate::state::AppState;

pub async fn list(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::list(&state, &caller, path_id(&environment_id)?).await?))
}

pub async fn create(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    ApiJson(req): ApiJson<NewWebhook>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(service::create(&state, &caller, path_id(&environment_id)?, req).await?)))
}

pub async fn update(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(webhook_id): Path<String>,
    ApiJson(req): ApiJson<WebhookUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::update(&state, &caller, path_id(&webhook_id)?, req).await?))
}

pub async fn delete(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(webhook_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    service::delete(&state, &caller, path_id(&webhook_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(webhook_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::test(&state, &caller, path_id(&webhook_id)?).await?))
}

pub async fn deliveries(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(webhook_id): Path<String>,
    Query(query): Query<DeliveryQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::deliveries(&state, &caller, path_id(&webhook_id)?, query).await?))
}

pub async fn redeliver(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(delivery_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::ACCEPTED, Json(service::redeliver(&state, &caller, path_id(&delivery_id)?).await?)))
}

pub async fn rotate_key(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    OptionalJson(req): OptionalJson<RotateKey>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::rotate_key(&state, &caller, path_id(&project_id)?, req).await?))
}
