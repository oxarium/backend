//! Sandboxes (contract sandboxes.md, openapi.yaml tag `sandboxes`), for the console and for a project's own code, whose
//! paths name no environment.

use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use axum::{Extension, Json};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, By};
use crate::http::handlers::commands::{WaitQuery, open_terminal};
use crate::http::handlers::path_id;
use crate::http::inflight::Slot;
use crate::http::middleware::RequestId;
use crate::http::to_end::Clock;
use crate::service::commands::wait_of;
use crate::service::sandbox_commands::{self, SandboxCommand};
use crate::service::sandbox_files as files;
use crate::service::sandbox_ports::{self, OpenRequest, Port};
use crate::service::sandbox_runs::{self, RunRequest};
use crate::service::sandboxes::{self, CreateRequest, ExtendRequest, Sandbox};
use crate::service::terminals::At;
use crate::state::AppState;
use crate::validation::Page;

/// The environment that a path names, if it does.
fn named(environment_id: Option<Path<String>>) -> AppResult<Option<Uuid>> {
    environment_id.map(|Path(id)| path_id(&id)).transpose()
}

/// `GET /v1/environments/{environment_id}/sandboxes`
pub async fn list(
    State(state): State<AppState>,
    By(who): By,
    environment_id: Option<Path<String>>,
    Query(query): Query<Vec<(String, String)>>,
) -> AppResult<Json<Page<Sandbox>>> {
    sandboxes::list(&state, &who, named(environment_id)?, &query).await.map(Json)
}

/// `POST /v1/environments/{environment_id}/sandboxes`
pub async fn create(
    State(state): State<AppState>,
    By(who): By,
    slot: Option<Extension<Slot>>,
    environment_id: Option<Path<String>>,
    ApiJson(request): ApiJson<CreateRequest>,
) -> AppResult<(StatusCode, Json<Sandbox>)> {
    let sandbox = sandboxes::create(&state, &who, named(environment_id)?, request, slot.as_deref()).await?;
    Ok((StatusCode::CREATED, Json(sandbox)))
}

/// `POST /v1/environments/{environment_id}/sandboxes/run`
pub async fn run(
    State(state): State<AppState>,
    By(who): By,
    slot: Option<Extension<Slot>>,
    environment_id: Option<Path<String>>,
    ApiJson(request): ApiJson<RunRequest>,
) -> AppResult<Response> {
    sandbox_runs::run(&state, &who, named(environment_id)?, request, slot.as_deref()).await
}

/// `GET /v1/sandboxes/{sandbox_id}`
pub async fn get(
    State(state): State<AppState>,
    By(who): By,
    Path(sandbox_id): Path<String>,
) -> AppResult<Json<Sandbox>> {
    sandboxes::get(&state, &who, path_id(&sandbox_id)?).await.map(Json)
}

/// `DELETE /v1/sandboxes/{sandbox_id}`
pub async fn end(State(state): State<AppState>, By(who): By, Path(sandbox_id): Path<String>) -> AppResult<StatusCode> {
    sandboxes::end(&state, &who, path_id(&sandbox_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/sandboxes/{sandbox_id}/extend`
pub async fn extend(
    State(state): State<AppState>,
    By(who): By,
    Path(sandbox_id): Path<String>,
    ApiJson(request): ApiJson<ExtendRequest>,
) -> AppResult<Json<Sandbox>> {
    sandboxes::extend(&state, &who, path_id(&sandbox_id)?, request).await.map(Json)
}

/// `POST /v1/sandboxes/{sandbox_id}/ports`
pub async fn open_port(
    State(state): State<AppState>,
    By(who): By,
    Path(sandbox_id): Path<String>,
    ApiJson(request): ApiJson<OpenRequest>,
) -> AppResult<Json<Port>> {
    sandbox_ports::open(&state, &who, path_id(&sandbox_id)?, request).await.map(Json)
}

/// `POST /v1/sandboxes/{sandbox_id}/commands`
pub async fn run_command(
    State(state): State<AppState>,
    By(who): By,
    slot: Option<Extension<Slot>>,
    Path(sandbox_id): Path<String>,
    ApiJson(request): ApiJson<sandbox_commands::CreateRequest>,
) -> AppResult<(StatusCode, Json<SandboxCommand>)> {
    let id = path_id(&sandbox_id)?;
    let command = sandbox_commands::create(&state, &who, id, request, slot.as_deref()).await?;
    Ok((StatusCode::CREATED, Json(command)))
}

/// `GET /v1/sandboxes/{sandbox_id}/commands/{command_id}`
pub async fn command(
    State(state): State<AppState>,
    By(who): By,
    slot: Option<Extension<Slot>>,
    Path((sandbox_id, command_id)): Path<(String, String)>,
    Query(query): Query<WaitQuery>,
) -> AppResult<Json<SandboxCommand>> {
    let of = (path_id(&sandbox_id)?, path_id(&command_id)?);
    let wait = wait_of(query.wait_s.as_deref())?;
    sandbox_commands::get(&state, &who, of, wait, slot.as_deref()).await.map(Json)
}

/// `GET /v1/sandboxes/{sandbox_id}/terminal`: a WebSocket.
pub async fn terminal(
    State(state): State<AppState>,
    By(who): By,
    Path(sandbox_id): Path<String>,
    request_id: Option<Extension<RequestId>>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> AppResult<Response> {
    let at = At::Sandbox(path_id(&sandbox_id)?);
    open_terminal(state, who, at, request_id, &headers, upgrade).await
}

#[derive(Debug, Deserialize)]
pub struct FileQuery {
    path: Option<String>,
}

/// `GET /v1/sandboxes/{sandbox_id}/files`
pub async fn get_file(
    State(state): State<AppState>,
    By(who): By,
    slot: Option<Extension<Slot>>,
    Path(sandbox_id): Path<String>,
    Query(FileQuery { path }): Query<FileQuery>,
) -> AppResult<Response> {
    files::get(&state, &who, path_id(&sandbox_id)?, path.as_deref(), slot.as_deref()).await
}

/// `PUT /v1/sandboxes/{sandbox_id}/files`
pub async fn put_file(
    State(state): State<AppState>,
    By(who): By,
    slot: Option<Extension<Slot>>,
    clock: Option<Extension<Clock>>,
    Path(sandbox_id): Path<String>,
    Query(FileQuery { path }): Query<FileQuery>,
    body: Body,
) -> AppResult<StatusCode> {
    let clock = clock.map(|Extension(clock)| clock);
    files::put(&state, &who, path_id(&sandbox_id)?, path.as_deref(), body, clock, slot.as_deref()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/sandboxes/{sandbox_id}/files`
pub async fn delete_file(
    State(state): State<AppState>,
    By(who): By,
    slot: Option<Extension<Slot>>,
    Path(sandbox_id): Path<String>,
    Query(FileQuery { path }): Query<FileQuery>,
) -> AppResult<StatusCode> {
    files::delete(&state, &who, path_id(&sandbox_id)?, path.as_deref(), slot.as_deref()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/sandboxes/{sandbox_id}/commands/{command_id}`
pub async fn end_command(
    State(state): State<AppState>,
    By(who): By,
    Path((sandbox_id, command_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    sandbox_commands::end(&state, &who, (path_id(&sandbox_id)?, path_id(&command_id)?)).await?;
    Ok(StatusCode::NO_CONTENT)
}
