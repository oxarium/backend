//! The GitHub App (`contract/compute.md` "GitHub").

use axum::Json;
use axum::extract::{Path, Query, Request, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use serde::Deserialize;

use crate::enduser::limits::address_key;
use crate::error::{AppError, AppResult};
use crate::http::bodies;
use crate::http::extract::{ApiJson, Auth, OperatorAuth, client_ip};
use crate::http::handlers::path_id;
use crate::service::github;
use crate::service::workspaces::ConfirmNameRequest;
use crate::state::AppState;

/// The hand-off page to GitHub: its own policy allows one form target and
/// one script, nothing else.
pub async fn manifest(State(state): State<AppState>, operator: OperatorAuth) -> AppResult<Response> {
    let (page, nonce) = github::manifest_page(&state, &operator.account).await?;
    let host = url::Url::parse(&state.config.compute.github_url)
        .ok()
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|| "https://github.com".to_owned());
    let policy = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; form-action {host}; frame-ancestors 'none'; base-uri 'none'"
    );
    Ok((
        [
            (CONTENT_TYPE, "text/html; charset=utf-8".to_owned()),
            (CACHE_CONTROL, "no-store".to_owned()),
            (CONTENT_SECURITY_POLICY, policy),
            (http::header::REFERRER_POLICY, "no-referrer".to_owned()),
        ],
        page,
    )
        .into_response())
}

pub async fn get_app(State(state): State<AppState>, _operator: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(github::get_app(&state).await?))
}

pub async fn register_app(
    State(state): State<AppState>,
    operator: OperatorAuth,
    ApiJson(req): ApiJson<github::RegisterAppRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(github::register_app(&state, &operator.account, &operator.caller, req).await?))
}

pub async fn delete_app(
    State(state): State<AppState>,
    operator: OperatorAuth,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<StatusCode> {
    github::delete_app(&state, &operator.caller, req.confirm_name.as_deref()).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn installations(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(github::installations(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn link_installation(
    State(state): State<AppState>,
    Auth(caller): Auth,
    ApiJson(req): ApiJson<github::LinkInstallationRequest>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(github::link_installation(&state, &caller, req).await?)))
}

fn installation_id(raw: &str) -> AppResult<i64> {
    raw.parse::<i64>().ok().filter(|id| *id > 0).ok_or_else(AppError::not_found)
}

pub async fn unlink_installation(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, installation)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    github::unlink_installation(&state, &caller, path_id(&workspace_id)?, installation_id(&installation)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
pub struct RepositoriesQuery {
    pub q: Option<String>,
    pub cursor: Option<String>,
}

pub async fn repositories(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, installation)): Path<(String, String)>,
    Query(query): Query<RepositoriesQuery>,
) -> AppResult<impl IntoResponse> {
    let found = github::repositories(
        &state,
        &caller,
        path_id(&workspace_id)?,
        installation_id(&installation)?,
        query.q.as_deref(),
        query.cursor.as_deref(),
    )
    .await?;
    Ok(Json(found))
}

pub async fn get_link(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(github::get_link(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn put_link(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<github::LinkRepositoryRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(github::put_link(&state, &caller, path_id(&project_id)?, req).await?))
}

pub async fn delete_link(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<StatusCode> {
    github::delete_link(&state, &caller, path_id(&project_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The longest of the header lines that a notice of GitHub's is read by: a longer one is not GitHub's.
const HEADER_MAX: usize = 256;

/// `POST /webhooks/github`: no session, no token; the signature is the
/// authentication. Anybody can send something here: what can be refused
/// without its body is, and the bytes of the others are counted for as long
/// as they are held.
pub async fn webhook(State(state): State<AppState>, req: Request) -> Result<StatusCode, Response> {
    let (parts, body) = req.into_parts();
    let text = |name: &str| {
        let value = parts.headers.get(name)?.to_str().ok()?;
        (value.len() <= HEADER_MAX).then(|| value.to_owned())
    };
    let [event, delivery, signature] = ["x-github-event", "x-github-delivery", "x-hub-signature-256"].map(text);
    let secret = github::webhook_secret(&state, signature.as_deref()).await.map_err(IntoResponse::into_response)?;
    let from = address_key(client_ip(&parts, &state));
    // The rest of the head is not kept while the body arrives.
    drop(parts);
    let read = state.bodies.read(body, github::WEBHOOK_BODY_MAX, from, bodies::DEADLINE).await;
    let (body, _held) = read.map_err(IntoResponse::into_response)?;
    github::webhook(&state, &secret, event.as_deref(), delivery.as_deref(), signature.as_deref(), &body)
        .await
        .map_err(IntoResponse::into_response)?;
    Ok(StatusCode::NO_CONTENT)
}
