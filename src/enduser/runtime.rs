//! The auth runtime (auth.md "The auth runtime", `[D 1]`): a second HTTP
//! listener of this binary (`AUTH_BIND_ADDR`), plain HTTP behind the HTTP
//! router, which terminates TLS for the sign-in hosts. The workspace is
//! chosen by `Host` = `<slug>.<AUTH_DOMAIN>`; any other host is `404`.
//!
//! This slice serves the public keys only (`/.well-known/jwks.json`).
//! Discovery, `/authorize`, `/token` and the sign-in pages come with the
//! runtime's access to the Workspace DB (see the README, "Unified Auth").

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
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
    Router::new()
        .route("/.well-known/jwks.json", get(jwks))
        .route("/.well-known/oxarium-webhook-keys/{client_id}", get(webhook_keys))
        // Billing's server API, provider notifications and pay pages.
        .merge(crate::billing::runtime::routes())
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
