//! Alerts (OB-02): `/v1/workspaces/{id}/alerts…`, `/v1/alert-channels/…`,
//! the Telegram bot's webhook and the address confirmation link.

use axum::Json;
use axum::extract::{Path, Query, Request, State};
use axum::response::{Html, IntoResponse};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::alerts::links;
use crate::error::{AppError, AppResult};
use crate::http::extract::{ApiJson, Auth, read_body};
use crate::http::handlers::path_id;
use crate::service::alerts::{self as service, AlertsQuery, RulesUpdate};
use crate::state::AppState;

pub async fn list(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    Query(query): Query<AlertsQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::list(&state, &caller, path_id(&workspace_id)?, query).await?))
}

pub async fn acknowledge(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, alert_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::acknowledge(&state, &caller, path_id(&workspace_id)?, path_id(&alert_id)?).await?))
}

pub async fn rules(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(json!({ "data": service::rules(&state, &caller, path_id(&workspace_id)?).await? })))
}

pub async fn put_rules(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<RulesUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(json!({ "data": service::put_rules(&state, &caller, path_id(&workspace_id)?, req).await? })))
}

pub async fn channels(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::channels(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn create_channel(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
    ApiJson(req): ApiJson<Value>,
) -> AppResult<impl IntoResponse> {
    let channel = service::create_channel(&state, &caller, path_id(&workspace_id)?, req).await?;
    Ok((StatusCode::CREATED, Json(channel)))
}

pub async fn update_channel(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(channel_id): Path<String>,
    ApiJson(req): ApiJson<Value>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::update_channel(&state, &caller, path_id(&channel_id)?, req).await?))
}

pub async fn delete_channel(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(channel_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    service::delete_channel(&state, &caller, path_id(&channel_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn new_secret(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(channel_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::new_secret(&state, &caller, path_id(&channel_id)?).await?))
}

pub async fn test_channel(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(channel_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::test_channel(&state, &caller, path_id(&channel_id)?).await?))
}

/// `POST /webhooks/telegram`: an update for the bot, checked by
/// `X-Telegram-Bot-Api-Secret-Token`. Every checked update is answered 200
/// (Telegram retries anything else).
pub async fn telegram_webhook(State(state): State<AppState>, req: Request) -> AppResult<StatusCode> {
    let Some(cfg) = state.config.telegram.as_ref() else { return Err(AppError::not_found()) };
    let Some(secret) = cfg.webhook_secret.as_deref() else { return Err(AppError::not_found()) };
    let given = req.headers().get("x-telegram-bot-api-secret-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !crate::crypto::ct_eq_secret(given.as_bytes(), secret.as_bytes()) {
        return Err(AppError::unauthenticated());
    }
    if let Ok(update) = serde_json::from_slice::<Value>(&read_body(req).await?) {
        links::handle_update(&state, cfg, &update).await;
    }
    Ok(StatusCode::OK)
}

#[derive(Debug, Deserialize)]
pub struct ConfirmQuery {
    pub token: Option<String>,
}

/// `GET /alerts/confirm?token=`: the link sent to a listed address. Shows a
/// button and changes nothing: mail scanners open links on their own.
pub async fn confirm_page(
    State(state): State<AppState>,
    Query(q): Query<ConfirmQuery>,
) -> AppResult<impl IntoResponse> {
    let token = q.token.unwrap_or_default();
    let Some(name) = links::address_workspace(&state, &token).await? else { return Ok(invalid_link()) };
    // `address_workspace` only answers for a token of the opaque format
    // (URL-safe base64): it goes into the attribute as it is.
    let body = format!(
        "<p>Receive the Oxarium alerts of the workspace “{}” at this address?</p>\
         <form method=\"post\" action=\"confirm\"><input type=\"hidden\" name=\"token\" value=\"{token}\">\
         <button type=\"submit\">Receive alerts</button></form>\
         <p>If you did not expect this, close this page.</p>",
        escape(&name)
    );
    Ok(page(StatusCode::OK, &body))
}

/// `POST /alerts/confirm` (form `token=`): the button of the link's page.
pub async fn confirm(State(state): State<AppState>, req: Request) -> AppResult<impl IntoResponse> {
    let body = read_body(req).await?;
    let token = url::form_urlencoded::parse(&body).find(|(k, _)| k == "token").map(|(_, v)| v.into_owned());
    let workspace = links::confirm_address(&state, token.as_deref().unwrap_or("")).await?;
    Ok(match workspace {
        Some(name) => page(
            StatusCode::OK,
            &format!("<p>This address now receives the Oxarium alerts of the workspace “{}”.</p>", escape(&name)),
        ),
        None => invalid_link(),
    })
}

fn invalid_link() -> (StatusCode, [(http::HeaderName, &'static str); 3], Html<String>) {
    page(StatusCode::NOT_FOUND, "<p>This confirmation link is not valid (the channel may have been removed).</p>")
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn page(status: StatusCode, body: &str) -> (StatusCode, [(http::HeaderName, &'static str); 3], Html<String>) {
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Oxarium alerts</title></head>\
         <body style=\"font-family:system-ui,sans-serif;max-width:36rem;margin:4rem auto\">{body}</body></html>"
    );
    (
        status,
        [
            (http::header::CACHE_CONTROL, "no-store"),
            (http::header::REFERRER_POLICY, "no-referrer"),
            // No framing: the button must not be clickable from another page.
            (
                http::header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
        ],
        Html(html),
    )
}
