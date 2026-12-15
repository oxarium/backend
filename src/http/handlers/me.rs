//! `/v1/me/*`: session-cookie only (the `Human` extractor rejects tokens).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;

use crate::error::AppResult;
use crate::http::cookies::{clear_session, with_cookie};
use crate::http::extract::{ApiJson, Human};
use crate::http::handlers::path_id;
use crate::models::DataList;
use crate::service::me::{self, ChangePasswordRequest, CodeRequest, DisableTotpRequest, UpdateMeRequest};
use crate::state::AppState;

pub async fn get(State(state): State<AppState>, human: Human) -> AppResult<impl IntoResponse> {
    Ok(Json(me::get(&state, &human.account).await?))
}

/// `DELETE /v1/me` (leaving.md "Account deletion"): clears the session cookie.
pub async fn delete(
    State(state): State<AppState>,
    human: Human,
    ApiJson(req): ApiJson<crate::service::leaving::DeleteAccountRequest>,
) -> AppResult<axum::response::Response> {
    crate::service::leaving::delete_account(&state, &human.account, &human.caller, req).await?;
    Ok(crate::http::cookies::with_cookie(
        axum::http::StatusCode::NO_CONTENT,
        crate::http::cookies::clear_session(&state.config),
    ))
}

pub async fn update(
    State(state): State<AppState>,
    human: Human,
    ApiJson(req): ApiJson<UpdateMeRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(me::update(&state, &human.account, req).await?))
}

pub async fn change_password(
    State(state): State<AppState>,
    human: Human,
    ApiJson(req): ApiJson<ChangePasswordRequest>,
) -> AppResult<StatusCode> {
    me::change_password(&state, &human.account, human.caller.ip, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn start_totp(State(state): State<AppState>, human: Human) -> AppResult<impl IntoResponse> {
    Ok(Json(me::start_totp(&state, &human.account).await?))
}

pub async fn enable_totp(
    State(state): State<AppState>,
    human: Human,
    ApiJson(req): ApiJson<CodeRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(me::enable_totp(&state, &human.account, human.caller.ip, req).await?))
}

pub async fn disable_totp(
    State(state): State<AppState>,
    human: Human,
    ApiJson(req): ApiJson<DisableTotpRequest>,
) -> AppResult<StatusCode> {
    me::disable_totp(&state, &human.account, human.caller.ip, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_sessions(State(state): State<AppState>, human: Human) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: me::list_sessions(&state, &human.account).await? }))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    human: Human,
    Path(session_id): Path<String>,
) -> AppResult<Response> {
    let current = me::revoke_session(&state, &human.account, human.caller.ip, path_id(&session_id)?).await?;
    let cookie = if current { clear_session(&state.config) } else { None };
    Ok(with_cookie(StatusCode::NO_CONTENT, cookie))
}
