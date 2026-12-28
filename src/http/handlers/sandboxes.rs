//! Sandboxes (contract sandboxes.md, openapi.yaml tag `sandboxes`).

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::commands::WaitQuery;
use crate::http::handlers::path_id;
use crate::http::inflight::Slot;
use crate::service::commands::wait_of;
use crate::service::sandbox_commands::{self, SandboxCommand};
use crate::service::sandboxes::{self, CreateRequest, ExtendRequest, Sandbox};
use crate::state::AppState;
use crate::validation::Page;

/// `GET /v1/environments/{environment_id}/sandboxes`
pub async fn list(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
) -> AppResult<Json<Page<Sandbox>>> {
    sandboxes::list(&state, &caller, path_id(&environment_id)?, &query).await.map(Json)
}

/// `POST /v1/environments/{environment_id}/sandboxes`
pub async fn create(
    State(state): State<AppState>,
    Auth(caller): Auth,
    slot: Option<Extension<Slot>>,
    Path(environment_id): Path<String>,
    ApiJson(request): ApiJson<CreateRequest>,
) -> AppResult<(StatusCode, Json<Sandbox>)> {
    let sandbox = sandboxes::create(&state, &caller, path_id(&environment_id)?, request, slot.as_deref()).await?;
    Ok((StatusCode::CREATED, Json(sandbox)))
}

/// `GET /v1/sandboxes/{sandbox_id}`
pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(sandbox_id): Path<String>,
) -> AppResult<Json<Sandbox>> {
    sandboxes::get(&state, &caller, path_id(&sandbox_id)?).await.map(Json)
}

/// `DELETE /v1/sandboxes/{sandbox_id}`
pub async fn end(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(sandbox_id): Path<String>,
) -> AppResult<StatusCode> {
    sandboxes::end(&state, &caller, path_id(&sandbox_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/sandboxes/{sandbox_id}/extend`
pub async fn extend(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(sandbox_id): Path<String>,
    ApiJson(request): ApiJson<ExtendRequest>,
) -> AppResult<Json<Sandbox>> {
    sandboxes::extend(&state, &caller, path_id(&sandbox_id)?, request).await.map(Json)
}

/// `POST /v1/sandboxes/{sandbox_id}/commands`
pub async fn run_command(
    State(state): State<AppState>,
    Auth(caller): Auth,
    slot: Option<Extension<Slot>>,
    Path(sandbox_id): Path<String>,
    ApiJson(request): ApiJson<sandbox_commands::CreateRequest>,
) -> AppResult<(StatusCode, Json<SandboxCommand>)> {
    let id = path_id(&sandbox_id)?;
    let command = sandbox_commands::create(&state, &caller, id, request, slot.as_deref()).await?;
    Ok((StatusCode::CREATED, Json(command)))
}

/// `GET /v1/sandboxes/{sandbox_id}/commands/{command_id}`
pub async fn command(
    State(state): State<AppState>,
    Auth(caller): Auth,
    slot: Option<Extension<Slot>>,
    Path((sandbox_id, command_id)): Path<(String, String)>,
    Query(query): Query<WaitQuery>,
) -> AppResult<Json<SandboxCommand>> {
    let of = (path_id(&sandbox_id)?, path_id(&command_id)?);
    let wait = wait_of(query.wait_s.as_deref())?;
    sandbox_commands::get(&state, &caller, of, wait, slot.as_deref()).await.map(Json)
}

/// `DELETE /v1/sandboxes/{sandbox_id}/commands/{command_id}`
pub async fn end_command(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((sandbox_id, command_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    sandbox_commands::end(&state, &caller, (path_id(&sandbox_id)?, path_id(&command_id)?)).await?;
    Ok(StatusCode::NO_CONTENT)
}
