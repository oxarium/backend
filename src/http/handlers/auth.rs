use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;

use crate::error::AppResult;
use crate::http::cookies::{clear_session, set_session, with_cookie};
use crate::http::extract::{ApiJson, Auth, Client, MaybeSession, OptionalJson};
use crate::service::auth::{self, LoginMfaRequest, LoginRequest, SetupRequest, SignedIn};
use crate::service::invitations::{self, AcceptInvitationRequest};
use crate::service::tokens;
use crate::state::AppState;

fn signed_in<T: serde::Serialize>(state: &AppState, status: StatusCode, out: SignedIn<T>) -> Response {
    let cookie = out.session_token.as_deref().and_then(|token| set_session(&state.config, token));
    with_cookie((status, Json(out.body)), cookie)
}

pub async fn setup(
    State(state): State<AppState>,
    Client(meta): Client,
    ApiJson(req): ApiJson<SetupRequest>,
) -> AppResult<Response> {
    let out = auth::setup(&state, &meta, req).await?;
    Ok(signed_in(&state, StatusCode::CREATED, out))
}

pub async fn login(
    State(state): State<AppState>,
    Client(meta): Client,
    session: MaybeSession,
    ApiJson(req): ApiJson<LoginRequest>,
) -> AppResult<Response> {
    let out = auth::login(&state, &meta, session.cookie.as_deref(), req).await?;
    Ok(signed_in(&state, StatusCode::OK, out))
}

pub async fn login_mfa(
    State(state): State<AppState>,
    Client(meta): Client,
    session: MaybeSession,
    ApiJson(req): ApiJson<LoginMfaRequest>,
) -> AppResult<Response> {
    let out = auth::login_mfa(&state, &meta, session.cookie.as_deref(), req).await?;
    Ok(signed_in(&state, StatusCode::OK, out))
}

pub async fn logout(State(state): State<AppState>, session: MaybeSession) -> AppResult<Response> {
    auth::logout(&state, session.cookie.as_deref()).await?;
    Ok(with_cookie(StatusCode::NO_CONTENT, clear_session(&state.config)))
}

/// `GET /v1/auth/token` (bearer only).
pub async fn token_info(State(state): State<AppState>, Auth(caller): Auth) -> AppResult<impl IntoResponse> {
    Ok(Json(tokens::describe_caller(&state, &caller).await?))
}

pub async fn preview_invitation(
    State(state): State<AppState>,
    Client(meta): Client,
    Path(token): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(invitations::preview(&state, &meta, &token).await?))
}

pub async fn accept_invitation(
    State(state): State<AppState>,
    Client(meta): Client,
    session: MaybeSession,
    Path(token): Path<String>,
    OptionalJson(req): OptionalJson<AcceptInvitationRequest>,
) -> AppResult<Response> {
    let out =
        invitations::accept(&state, &meta, session.account.as_ref(), session.cookie.as_deref(), &token, req).await?;
    Ok(signed_in(&state, StatusCode::OK, out))
}
