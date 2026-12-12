//! The GitHub App (`contract/compute.md` "GitHub").

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;

use crate::error::{AppError, AppResult};
use crate::http::extract::{ApiJson, Auth, OperatorAuth};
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

/// `POST /webhooks/github`: no session, no token; the signature is the
/// authentication.
pub async fn webhook(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> AppResult<StatusCode> {
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    github::webhook(&state, text("x-github-event"), text("x-github-delivery"), text("x-hub-signature-256"), &body)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
