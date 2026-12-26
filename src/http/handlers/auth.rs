use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, LOCATION, SET_COOKIE};
use http::{HeaderMap, HeaderValue, StatusCode};

use crate::error::AppResult;
use crate::http::cookies::{clear_session, set_session, with_cookie};
use crate::http::extract::{ApiJson, Auth, Client, Human, MaybeSession, OptionalJson};
use crate::service::auth::{self, ConfirmRequest, LoginMfaRequest, LoginRequest, SetupRequest, SignedIn};
use crate::service::console_signin::{self, EmailLinkRequest, EmailLinkVerifyRequest, Outcome, Start};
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

/// `POST /v1/auth/confirm` (session only: API tokens cannot confirm).
pub async fn confirm(
    State(state): State<AppState>,
    Client(meta): Client,
    human: Human,
    ApiJson(req): ApiJson<ConfirmRequest>,
) -> AppResult<StatusCode> {
    auth::confirm(&state, &meta, &human.account, req).await?;
    Ok(StatusCode::NO_CONTENT)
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

// ------------------------------------------------- console sign-in (cloud edition)

/// A redirect that is never cached, with the given cookies.
fn redirect(status: StatusCode, location: &str, cookies: &[Option<HeaderValue>]) -> Response {
    let mut response = status.into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(location) {
        headers.insert(LOCATION, value);
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for cookie in cookies.iter().flatten() {
        headers.append(SET_COOKIE, cookie.clone());
    }
    response
}

/// The first pairs of a query: a provider sends fewer than ten.
fn query_map(query: Option<&str>) -> HashMap<String, String> {
    url::form_urlencoded::parse(query.unwrap_or("").as_bytes()).into_owned().take(32).collect()
}

/// `GET /v1/auth/oauth/{provider}/start?return_to=…`: `302` to the provider.
pub async fn oauth_start(
    State(state): State<AppState>,
    Client(meta): Client,
    Path(provider): Path<String>,
    RawQuery(query): RawQuery,
) -> AppResult<Response> {
    let q = query_map(query.as_deref());
    let started = console_signin::oauth_start(&state, &meta, &provider, q.get("return_to").map(String::as_str)).await?;
    Ok(match started {
        Start::Provider { location, state: raw_state } => {
            let cookie = console_signin::flow_cookie(&state.config, &raw_state, console_signin::FLOW_COOKIE_MAX_AGE);
            redirect(StatusCode::FOUND, &location, &[cookie])
        }
        Start::Failed(code) => redirect(StatusCode::SEE_OTHER, &format!("/login#error={code}"), &[]),
    })
}

/// `GET /v1/auth/oauth/{provider}/callback`: `303` to `return_to`, to the
/// second-factor page, or to `/login#error=<code>`.
pub async fn oauth_callback(
    State(state): State<AppState>,
    Client(meta): Client,
    session: MaybeSession,
    Path(provider): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> AppResult<Response> {
    let q = query_map(query.as_deref());
    let flow = crate::http::extract::session_cookie(&headers, console_signin::flow_cookie_name(&state.config));
    let outcome =
        console_signin::oauth_callback(&state, &meta, session.cookie.as_deref(), &provider, &q, flow.as_deref())
            .await?;
    let clear = console_signin::flow_cookie(&state.config, "", 0);
    Ok(match outcome {
        Outcome::SignedIn { session_token, return_to, .. } => {
            let cookie = set_session(&state.config, &session_token);
            redirect(StatusCode::SEE_OTHER, &return_to, &[clear, cookie])
        }
        Outcome::MfaRequired { ticket, .. } => {
            redirect(StatusCode::SEE_OTHER, &format!("/login/mfa#mfa_ticket={ticket}"), &[clear])
        }
        Outcome::Failed(code) => redirect(StatusCode::SEE_OTHER, &format!("/login#error={code}"), &[clear]),
    })
}

/// `POST /v1/auth/email-link`: always `202` for a valid address.
pub async fn email_link(
    State(state): State<AppState>,
    Client(meta): Client,
    ApiJson(req): ApiJson<EmailLinkRequest>,
) -> AppResult<Response> {
    console_signin::email_link(&state, &meta, req).await?;
    Ok(StatusCode::ACCEPTED.into_response())
}

/// `POST /v1/auth/email-link/verify`: like `/v1/auth/login`.
pub async fn email_link_verify(
    State(state): State<AppState>,
    Client(meta): Client,
    session: MaybeSession,
    ApiJson(req): ApiJson<EmailLinkVerifyRequest>,
) -> AppResult<Response> {
    let (body, session_token) =
        console_signin::email_link_verify(&state, &meta, session.cookie.as_deref(), req).await?;
    Ok(signed_in(&state, StatusCode::OK, SignedIn { body, session_token }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_query_is_not_kept_whole() {
        let names: String = (0..10_000).map(|n| format!("&{n:x}")).collect();
        let q = query_map(Some(&format!("code=a%20b&state=c{names}")));
        assert_eq!((q["code"].as_str(), q["state"].as_str(), q.len()), ("a b", "c", 32));
        assert!(query_map(None).is_empty());
    }
}
