//! Commands in the containers of a service (`contract/exec.md`).

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use http::StatusCode;
use serde::Deserialize;

use crate::compute::model::CreateCommandRequest;
use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::databases::ApprovalId;
use crate::http::handlers::path_id;
use crate::http::inflight::Slot;
use crate::service::commands;
use crate::service::variables::Outcome;
use crate::state::AppState;

/// `POST /v1/environments/{environment_id}/services/{service_id}/commands`
pub async fn create(
    State(state): State<AppState>,
    Auth(caller): Auth,
    approval: Option<ApprovalId>,
    slot: Option<Extension<Slot>>,
    Path((environment_id, service_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<CreateCommandRequest>,
) -> AppResult<Response> {
    let of = (path_id(&environment_id)?, path_id(&service_id)?);
    let approval = approval.map(|a| a.0);
    Ok(match commands::run(&state, &caller, of, approval, request, slot.as_deref()).await? {
        Outcome::Applied(command) => (StatusCode::CREATED, Json(command)).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    })
}

#[derive(Debug, Deserialize)]
pub struct WaitQuery {
    pub wait_s: Option<String>,
}

/// `GET /v1/environments/{environment_id}/services/{service_id}/commands/{command_id}`
pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    slot: Option<Extension<Slot>>,
    Path((environment_id, service_id, command_id)): Path<(String, String, String)>,
    Query(query): Query<WaitQuery>,
) -> AppResult<impl IntoResponse> {
    let of = (path_id(&environment_id)?, path_id(&service_id)?);
    let wait = commands::wait_of(query.wait_s.as_deref())?;
    Ok(Json(commands::get(&state, &caller, of, path_id(&command_id)?, wait, slot.as_deref()).await?))
}
