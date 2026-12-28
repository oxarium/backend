//! Commands and terminals in the containers of a service (`contract/exec.md`).

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use http::header::{CONNECTION, UPGRADE};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;
use tracing::Instrument;
use uuid::Uuid;

use crate::compute::model::CreateCommandRequest;
use crate::compute::terminal;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::http::extract::{ApiJson, Auth};
use crate::http::handlers::databases::{ApprovalId, origin_allowed};
use crate::http::handlers::path_id;
use crate::http::inflight::Slot;
use crate::http::middleware::RequestId;
use crate::service::commands;
use crate::service::sandboxes::Who;
use crate::service::terminals::{self, At, Opening};
use crate::service::variables::Outcome;
use crate::state::AppState;

/// What one read of a terminal's client takes at most. It is filled with zeros before each.
const READ: usize = 16 * 1024;
/// So much waits for it at most: the one piece that is on its way, and answers to its pings.
const WAITING_MAX: usize = 64 * 1024;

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

/// `GET /v1/environments/{environment_id}/services/{service_id}/terminal`: a WebSocket.
pub async fn terminal(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, service_id)): Path<(String, String)>,
    request_id: Option<Extension<RequestId>>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> AppResult<Response> {
    let at = At::Service { environment_id: path_id(&environment_id)?, service_id: path_id(&service_id)? };
    open_terminal(state, Who::Caller(caller), at, request_id, &headers, upgrade).await
}

/// Before the upgrade only what a program has to know. What a person has to read comes after it: a browser tells its
/// page nothing of a refusal before.
pub(super) async fn open_terminal(
    state: AppState,
    who: Who,
    at: At,
    request_id: Option<Extension<RequestId>>,
    headers: &HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> AppResult<Response> {
    // A page of somebody else must not open a terminal with a person's cookie.
    let by_cookie = matches!(&who, Who::Caller(caller) if !caller.principal.is_token());
    if by_cookie && !origin_allowed(headers, &state) {
        return Err(AppError::forbidden());
    }
    terminals::visible(&state, &who, at).await?;
    let upgrade = upgrade.ok().map(|upgrade| upgrade.protocols([terminal::SUBPROTOCOL]));
    let Some(upgrade) = upgrade.filter(|upgrade| upgrade.selected_protocol().is_some()) else {
        let why = format!("This is a WebSocket with the subprotocol `{}`.", terminal::SUBPROTOCOL);
        let refusal = AppError::new(StatusCode::UPGRADE_REQUIRED, ErrorCode::BadRequest, why);
        return Ok(([(CONNECTION, "upgrade"), (UPGRADE, "websocket")], refusal).into_response());
    };
    let (whose, most) = who.share();
    let terminals = &state.compute.exec.terminals;
    let place = match terminals.open.acquire_of(whose, most) {
        Some(place) => Ok(place),
        // They read that after the upgrade, as everything else. A program that goes on and on hears it before.
        None => Err(terminals.refused.acquire_of(whose, most).ok_or_else(|| AppError::rate_limited(60))?),
    };
    let opening = Opening {
        audit: who.audit(),
        place,
        request_id: request_id.map_or_else(|| Uuid::now_v7().simple().to_string(), |id| id.0.0),
        who,
        at,
    };
    // Each message goes out at once, and nothing of the next one is taken before.
    let upgrade = upgrade
        .read_buffer_size(READ)
        .write_buffer_size(0)
        .max_write_buffer_size(WAITING_MAX)
        .max_message_size(terminal::MESSAGE_MAX)
        .max_frame_size(terminal::MESSAGE_MAX);
    let request = tracing::Span::current();
    Ok(upgrade.on_upgrade(move |socket| terminals::serve(state, opening, socket).instrument(request)))
}
