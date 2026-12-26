//! Apps from docker-compose files (contract openapi.yaml, tag `apps`): the check, the install, and
//! what a project that is an app has beyond the others.

use axum::Json;
use axum::extract::{Path, State};
use http::StatusCode;
use serde_json::{Value, json};

use crate::apps::views::{AppCheck, AppSourceText, ProjectApp};
use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, OptionalJson};
use crate::http::handlers::path_id;
use crate::service::apps::{self, AppInstalled, AppRequest};
use crate::service::project_app;
use crate::service::workspaces::ConfirmNameRequest;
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

pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<ProjectApp>> {
    project_app::get(&state, &caller, path_id(&id)?).await.map(Json)
}

pub async fn source(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(id): Path<String>,
) -> AppResult<Json<AppSourceText>> {
    project_app::source(&state, &caller, path_id(&id)?).await.map(Json)
}

pub async fn delete_volume(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((id, volume_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<StatusCode> {
    project_app::delete_volume(&state, &caller, path_id(&id)?, path_id(&volume_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}
