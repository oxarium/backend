//! The auth runtime (auth.md "The auth runtime", `[D 1]`): a second HTTP
//! listener of this binary (`AUTH_BIND_ADDR`), plain HTTP behind the HTTP
//! router, which terminates TLS for the sign-in hosts. The workspace is
//! chosen by `Host` = `<slug>.<AUTH_DOMAIN>`; any other host is `404`.
//!
//! Serves discovery and the public keys, the OIDC endpoints
//! ([`super::authorize`], [`super::token`]), the hosted pages
//! ([`super::signin`], [`super::account`]) and their stylesheet, billing's
//! server API and pages, and the analytics event endpoint.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::header::{CACHE_CONTROL, HOST};
use http::{HeaderValue, StatusCode};
use tower_http::catch_panic::CatchPanicLayer;

use crate::enduser::{Tenant, key_set, slug_of_host, tenant};
use crate::error::AppError;
use crate::state::AppState;

/// Every answer of the runtime (set by the envelope): nothing may frame it.
pub const CSP: &str = "default-src 'none'; frame-ancestors 'none'";
/// Public keys are cacheable for 10 minutes (auth.md "Endpoints").
const JWKS_CACHE: &str = "public, max-age=600";

pub fn router(state: AppState) -> Router {
    use crate::enduser::{account, authorize, signin, token};
    let form_limit = axum::extract::DefaultBodyLimit::max(crate::enduser::web::FORM_MAX);
    // Called by apps (browser-only public clients included): no cookies, so
    // any origin may call them.
    let api = Router::new()
        .route("/.well-known/openid-configuration", get(token::discovery))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/token", post(token::token))
        .route("/userinfo", get(token::userinfo).post(token::userinfo))
        .route("/revoke", post(token::revoke))
        .layer(axum::middleware::from_fn(open_cors));
    let pages = Router::new()
        .route("/authorize", get(authorize::authorize))
        .route("/consent", get(authorize::consent_page).post(authorize::consent_post))
        .route("/logout", get(authorize::logout).post(authorize::logout_post))
        .route("/signin", get(signin::signin_page))
        .route("/signin/password", post(signin::password))
        .route("/signin/email", post(signin::email_code))
        .route("/signin/code", post(signin::code))
        .route("/signin/link", get(signin::link_page).post(signin::link))
        .route("/signin/password/set", post(signin::set_password))
        .route("/signin/google", post(signin::google::start))
        .route("/signin/google/callback", get(signin::google::callback))
        .route("/signin/google/link", post(signin::google::link_password))
        .route("/signin/google/link/code", post(signin::google::link_code))
        .route("/signin/google/link/verify", post(signin::google::link_verify))
        .route("/account", get(account::account_page))
        .route("/account/profile", post(account::profile))
        .route("/account/email", post(account::email_start))
        .route("/account/email/verify", post(account::email_verify))
        .route("/account/password", post(account::password))
        .route("/account/reauth", post(account::reauth))
        .route("/account/reauth/code", post(account::reauth_code))
        .route("/account/reauth/verify", post(account::reauth_verify))
        .route("/account/sessions/revoke", post(account::revoke_session))
        .route("/account/consents/withdraw", post(account::withdraw))
        .route("/account/export", post(account::export))
        .route("/account/delete", post(account::delete))
        .route("/assets/signin.css", get(stylesheet))
        .route("/assets/accent/{file}", get(accent));
    Router::new()
        .merge(api)
        .merge(pages)
        .layer(form_limit)
        .route("/.well-known/oxarium-webhook-keys/{client_id}", get(webhook_keys))
        // GoTrue's calls of supabase-js, under `/auth/v1`.
        .merge(crate::enduser::gotrue::routes())
        // `/v1/me` and the server API of project backends.
        .merge(crate::enduser::api::routes())
        // Billing's server API, provider notifications and pay pages.
        .merge(crate::billing::runtime::routes(&state))
        .route(
            "/v1/events",
            axum::routing::post(track_event)
                .layer(axum::extract::DefaultBodyLimit::max(crate::analytics::track::BODY_MAX)),
        )
        .fallback(|| async { AppError::not_found().into_response() })
        .layer(from_fn_with_state(state.clone(), resolve_tenant))
        .layer(CatchPanicLayer::custom(|_| AppError::internal("handler panicked").into_response()))
        // Problem documents, request ids, the access log and the security
        // headers of the API (`CSP`, `X-Frame-Options: DENY`, `nosniff`,
        // `Referrer-Policy`, `Cache-Control: no-store` unless set).
        .layer(from_fn_with_state(state.clone(), crate::http::middleware::envelope))
        .with_state(state)
}

/// `POST /v1/events` (insights.md "API"): a custom analytics event from a
/// project's backend, with the environment's secret key. `202`, no body.
async fn track_event(
    State(state): State<AppState>,
    axum::Extension(tenant): axum::Extension<Arc<Tenant>>,
    headers: http::HeaderMap,
    crate::http::extract::JsonBytes(body): crate::http::extract::JsonBytes,
) -> Result<StatusCode, AppError> {
    let key = crate::http::extract::bearer(&headers).and_then(Result::ok);
    crate::analytics::track::track(&state, tenant.workspace_id, key, &body).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Finds the workspace of the `Host`; unknown hosts and workspaces without
/// sign-in are `404` (the same answer, nothing to enumerate).
async fn resolve_tenant(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let host = req.headers().get(HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if host.len() > 255 || !state.config.auth_enabled() {
        return AppError::not_found().into_response();
    }
    let Some(slug) = slug_of_host(&state.config, host) else {
        return AppError::not_found().into_response();
    };
    match tenant(&state, &slug).await {
        Ok(Some(found)) => {
            req.extensions_mut().insert(found);
            next.run(req).await
        }
        Ok(None) => AppError::not_found().into_response(),
        Err(err) => err.into_response(),
    }
}

/// `Access-Control-Allow-Origin: *` and the preflight of the endpoints
/// apps call directly (none of them reads a cookie).
async fn open_cors(req: Request, next: Next) -> Response {
    use http::header::{
        ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_MAX_AGE,
    };
    let preflight = req.method() == http::Method::OPTIONS;
    let mut response = if preflight { StatusCode::NO_CONTENT.into_response() } else { next.run(req).await };
    let headers = response.headers_mut();
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    if preflight {
        headers.insert(ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST"));
        headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("authorization, content-type"));
        headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    }
    response
}

/// Static for a day: the pages' stylesheet.
const ASSET_CACHE: &str = "public, max-age=86400";

async fn stylesheet() -> Response {
    css(crate::enduser::pages::STYLESHEET.to_owned())
}

/// `/assets/accent/<rrggbb>.css`: a project's accent colour.
async fn accent(Path(file): Path<String>) -> Response {
    match file.strip_suffix(".css").and_then(crate::enduser::pages::accent_stylesheet) {
        Some(body) => css(body),
        None => AppError::not_found().into_response(),
    }
}

fn css(body: String) -> Response {
    (
        StatusCode::OK,
        [
            (http::header::CONTENT_TYPE, HeaderValue::from_static("text/css; charset=utf-8")),
            (CACHE_CONTROL, HeaderValue::from_static(ASSET_CACHE)),
        ],
        body,
    )
        .into_response()
}

async fn jwks(State(state): State<AppState>, req: Request) -> Response {
    let Some(tenant) = req.extensions().get::<Arc<Tenant>>().cloned() else {
        return AppError::not_found().into_response();
    };
    match key_set(&state, tenant.workspace_id).await {
        Ok(keys) => (StatusCode::OK, [(CACHE_CONTROL, HeaderValue::from_static(JWKS_CACHE))], axum::Json(keys.jwks()))
            .into_response(),
        Err(err) => err.into_response(),
    }
}

/// `GET /.well-known/oxarium-webhook-keys/<client_id>` (auth.md "Keys"): the
/// project's webhook public keys, `{ keys: [{ key_id, public_key,
/// created_at }] }`, cacheable for 10 minutes. A project of another
/// workspace is `404`.
async fn webhook_keys(State(state): State<AppState>, Path(client_id): Path<String>, req: Request) -> Response {
    let Some(tenant) = req.extensions().get::<Arc<Tenant>>().cloned() else {
        return AppError::not_found().into_response();
    };
    if client_id.len() != 10 || !client_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return AppError::not_found().into_response();
    }
    let listed = async {
        let mut conn = state.db.acquire().await?;
        Ok::<_, AppError>(crate::repo::webhooks::listed_keys_by_ref(&mut conn, tenant.workspace_id, &client_id).await?)
    };
    match listed.await {
        Ok(Some(rows)) => {
            let keys: Vec<serde_json::Value> = rows
                .iter()
                .map(|row| {
                    let key = crate::webhooks::keys::PublicKey::of(row);
                    serde_json::json!({ "key_id": key.key_id, "public_key": key.public_key, "created_at": key.created_at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default() })
                })
                .collect();
            (
                StatusCode::OK,
                [(CACHE_CONTROL, HeaderValue::from_static(JWKS_CACHE))],
                axum::Json(serde_json::json!({ "keys": keys })),
            )
                .into_response()
        }
        Ok(None) => AppError::not_found().into_response(),
        Err(err) => err.into_response(),
    }
}
