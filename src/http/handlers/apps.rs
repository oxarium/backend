//! Apps from docker-compose files (contract openapi.yaml, tag `apps`): the check, the install, the
//! update.

use axum::Json;
use axum::extract::{Path, State};
use http::StatusCode;
use serde_json::{Value, json};

use crate::apps::views::AppCheck;
use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, OptionalJson};
use crate::http::handlers::path_id;
use crate::service::apps::{self, AppInstalled, AppRequest};
use crate::state::AppState;

pub async fn check(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<AppRequest>,
) -> AppResult<Json<AppCheck>> {
    apps::check(&state, &caller, path_id(&id)?, req).await.map(Json)
}

pub async fn install(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(id): Path<String>,
    ApiJson(req): ApiJson<AppRequest>,
) -> AppResult<(StatusCode, Json<AppInstalled>)> {
    let made = apps::install(&state, &caller, path_id(&id)?, req).await?;
    Ok((StatusCode::CREATED, Json(made)))
}

pub async fn update(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(id): Path<String>,
    OptionalJson(req): OptionalJson<AppRequest>,
) -> AppResult<(StatusCode, Json<Value>)> {
    let id = apps::update(&state, &caller, path_id(&id)?, req).await?;
    Ok((StatusCode::CREATED, Json(json!({ "deployment_id": id }))))
}
