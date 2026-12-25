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

use crate::enduser::{
    ApiHost, Tenant, api_label_of_host, api_preview, api_project, api_url, key_set, slug_of_host, tenant,
};
use uuid::Uuid;

use crate::enduser::limits::Flight;
use crate::error::{AppError, AppResult};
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
        // Every sign-in provider (auth.md "Sign-in providers"); the static
        // paths above and below win over `{key}`.
        .route("/signin/{key}", post(signin::provider::start))
        .route("/signin/{key}/callback", get(signin::provider::callback).post(signin::provider::callback_post))
        .route("/signin/{key}/start", get(signin::provider::app_start))
        .route("/signin/provider/link", post(signin::provider::link_password))
        .route("/signin/provider/link/code", post(signin::provider::link_code))
        .route("/signin/provider/link/verify", post(signin::provider::link_verify))
        .route("/signin/provider/link/app", post(signin::provider::link_app))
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
    let inner: Router = Router::new()
        .merge(api)
        .merge(pages)
        .layer(form_limit)
        .route("/.well-known/oxarium-webhook-keys/{client_id}", get(webhook_keys))
        .route("/.well-known/oxarium-webhook-keys/{client_id}/preview", get(preview_webhook_keys))
        // GoTrue's calls of supabase-js, under `/auth/v1`.
        .merge(crate::enduser::gotrue::routes())
        // GoTrue's admin calls: behind their own guard, without CORS.
        .merge(crate::enduser::gotrue::admin::routes(&state))
        // `/v1/me` and the server API of project backends.
        .merge(crate::enduser::api::routes())
        // Billing's server API, provider notifications and pay pages.
        .merge(crate::billing::runtime::routes(&state))
        .route(
            "/v1/events",
            axum::routing::post(track_event)
                .layer(axum::extract::DefaultBodyLimit::max(crate::analytics::track::BODY_MAX)),
        )
        // Matched routes only: the body is read, then the request flies.
        .route_layer(from_fn_with_state(state.clone(), whole_then_fly))
        .fallback(|| async { AppError::not_found().into_response() })
        .layer(from_fn_with_state(state.clone(), resolve_tenant))
        .layer(CatchPanicLayer::custom(|_| AppError::internal("handler panicked").into_response()))
        // Problem documents, request ids, the access log and the security
        // headers of the API (`CSP`, `X-Frame-Options: DENY`, `nosniff`,
        // `Referrer-Policy`, `Cache-Control: no-store` unless set).
        .layer(from_fn_with_state(state.clone(), crate::http::middleware::envelope))
        .with_state(state.clone());
    // On a project's API host the path's environment is decided once, before
    // routing: the router then sees the path below `/preview/<name>`.
    let routed = tower::Layer::layer(&from_fn_with_state(state, api_route), inner);
    Router::new().fallback_service(routed)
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
/// sign-in are `404` (the same answer, nothing to enumerate). Only `Host`
/// counts: no `X-Forwarded-Host`, and not the authority of an absolute URL
/// in the request line.
async fn resolve_tenant(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    if let Some(found) = req.extensions_mut().remove::<ApiLookup>() {
        return match found {
            ApiLookup::Found(api) => api_host(*api, req, next).await,
            ApiLookup::DataApiOff => data_api_off(&req),
            ApiLookup::Unknown => AppError::not_found().into_response(),
            ApiLookup::Failed(what) => AppError::internal(what).into_response(),
        };
    }
    let host = req.headers().get(HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if host.len() > 255 || !state.config.auth_enabled() {
        return AppError::not_found().into_response();
    }
    let Some(slug) = slug_of_host(&state.config, host) else {
        return AppError::not_found().into_response();
    };
    // GoTrue's calls are served on the project's API host only.
    if is_gotrue(req.uri().path()) {
        return AppError::not_found().into_response();
    }
    match tenant(&state, &slug).await {
        Ok(Some(found)) => {
            req.extensions_mut().insert(found);
            let (parts, body) = req.into_parts();
            let ip = crate::enduser::limits::address_key(crate::http::extract::client_ip(&parts, &state));
            let req = Request::from_parts(parts, body);
            // A preview's secret key sees only the accounts that signed in
            // at a preview, on every route: decided here, before any handler.
            match crate::enduser::api::preview_key(&state, req.headers(), ip).await {
                Ok(true) => crate::wsdb::preview_accounts_only(next.run(req)).await,
                Ok(false) => next.run(req).await,
                Err(err) => err.into_response(),
            }
        }
        Ok(None) => AppError::not_found().into_response(),
        Err(err) => err.into_response(),
    }
}

fn is_gotrue(path: &str) -> bool {
    path == "/auth/v1" || path.starts_with("/auth/v1/")
}

/// The Data API's paths, production's and a preview's (docs/data-api.md): `oxa-data` serves them
/// while a project has it on. The HTTP router sends one here only while it is off, or for an
/// environment without a database (compute/routes.rs `data_api_paths`).
fn is_data_api(path: &str) -> bool {
    let rest = match path.strip_prefix("/preview/") {
        Some(after) => after.find('/').map_or("", |slash| &after[slash..]),
        None => path,
    };
    rest == "/rest/v1" || rest.starts_with("/rest/v1/")
}

/// The `404` of [`is_data_api`]'s paths: PostgREST's shape, and like every answer of the Data API a
/// page of any origin may read it, so an app shows what is wrong and not a network error. It is the
/// same for every project, preview and key, there or not: nothing is looked up. The headers are
/// `oxa-data`'s (data/src/server.rs); a secret key never gets them (docs/data-api.md section 1).
fn data_api_off(req: &Request) -> Response {
    use http::header::{
        ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
        ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_METHOD, AUTHORIZATION,
    };
    let preflight = req.method() == http::Method::OPTIONS && req.headers().contains_key(ACCESS_CONTROL_REQUEST_METHOD);
    let mut response = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        let body = serde_json::json!({
            "code": "PGRST125",
            "message": "There is no Data API at this address",
            "details": "It is switched off for this project, or this environment has no database.",
            "hint": "An admin of the workspace switches it on in the project's settings.",
        });
        let mut response = (StatusCode::NOT_FOUND, axum::Json(body)).into_response();
        response.extensions_mut().insert(crate::http::middleware::ProtocolError);
        response
    };
    let secret = [req.headers().get("apikey"), req.headers().get(AUTHORIZATION)].into_iter().flatten().any(|value| {
        value.to_str().is_ok_and(|v| v.split_whitespace().any(|w| w.starts_with(crate::crypto::SECRET_KEY_PREFIX)))
    });
    if secret {
        return response;
    }
    let headers = response.headers_mut();
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("content-range, content-profile, preference-applied, location, retry-after"),
    );
    if preflight {
        headers.insert(ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, HEAD, POST, PATCH, PUT, DELETE"));
        headers.insert(
            ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(
                "authorization, apikey, content-type, prefer, range, range-unit, accept-profile, content-profile, \
                 x-client-info, *",
            ),
        );
        headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("7200"));
    }
    response
}

/// What [`api_route`] found for a request to a project's API host; answered
/// by [`resolve_tenant`], inside the access log and the problem documents.
#[derive(Clone)]
enum ApiLookup {
    Found(Box<ApiHost>),
    /// A path of the Data API while nothing serves it: its own `404` ([`data_api_off`]).
    DataApiOff,
    /// No such project, environment or path: `404`.
    Unknown,
    /// The lookup failed (logged).
    Failed(&'static str),
}

/// Before routing: on a project's API host (auth.md "The project's API
/// host") the label decides the project and `/preview/<name>` the
/// environment; nothing else does, not `X-Forwarded-Host`, not the
/// authority of an absolute URL in the request line. The router then sees
/// the path below the preview's. Only GoTrue's calls are served; everything
/// else is `404`, the Data API's paths with an answer of their own.
async fn api_route(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let host = req.headers().get(HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if host.len() <= 255
        && state.config.auth_enabled()
        && let Some(label) = api_label_of_host(&state.config, host)
    {
        // Owned: a request's body is not `Sync`, so no reference to it may
        // be held across the lookup.
        let (path, query) = (req.uri().path().to_owned(), req.uri().query().map(str::to_owned));
        let found = if is_data_api(&path) {
            ApiLookup::DataApiOff
        } else {
            match api_lookup(&state, &label, &path, query.as_deref()).await {
                Ok(Some((api, uri))) => {
                    *req.uri_mut() = uri;
                    ApiLookup::Found(Box::new(api))
                }
                Ok(None) => ApiLookup::Unknown,
                Err(err) => {
                    tracing::warn!(error = %err, "API host lookup failed");
                    ApiLookup::Failed("API host lookup failed")
                }
            }
        };
        req.extensions_mut().insert(found);
    }
    next.run(req).await
}

/// The project and environment of an API host request, and its URI below
/// the environment's prefix; `None` when nothing is served there.
pub(crate) async fn api_lookup(
    state: &AppState,
    label: &str,
    path: &str,
    query: Option<&str>,
) -> AppResult<Option<(ApiHost, http::Uri)>> {
    let Some(project) = api_project(state, label).await? else { return Ok(None) };
    let (preview, rest) = match path.strip_prefix("/preview/") {
        Some(after) => {
            let (name, rest) = after.split_once('/').unwrap_or((after, ""));
            let Some(environment_id) = api_preview(state, project.project_id, name).await? else { return Ok(None) };
            (Some((environment_id, name.to_owned())), format!("/{rest}"))
        }
        None => (None, path.to_owned()),
    };
    if !is_gotrue(&rest) {
        return Ok(None);
    }
    let Some(origin) = api_url(&state.config, &project.label) else { return Ok(None) };
    let uri = match query {
        Some(query) => format!("{rest}?{query}"),
        None => rest,
    };
    let Ok(uri) = uri.parse::<http::Uri>() else { return Ok(None) };
    let prefix = preview.as_ref().map_or_else(String::new, |(_, name)| format!("/preview/{name}"));
    let base = format!("{origin}{prefix}");
    let issuer = format!("{base}/auth/v1");
    Ok(Some((ApiHost { project, preview, base, prefix, issuer }, uri)))
}

/// A request [`api_route`] found a project for. No cookie is read or set
/// here.
async fn api_host(api: ApiHost, mut req: Request, next: Next) -> Response {
    req.headers_mut().remove(http::header::COOKIE);
    req.extensions_mut().insert(api.project.tenant.clone());
    req.extensions_mut().insert(api);
    let mut response = next.run(req).await;
    response.headers_mut().remove(http::header::SET_COOKIE);
    response
}

/// Enters a request into the requests in flight of its project (on its API
/// host) or of its workspace (on the workspace's own host), and of the
/// listener (auth.md "Limits"). Over the bound `503 overloaded` with
/// `Retry-After`.
fn fly(state: &AppState, workspace_id: Uuid, project_id: Option<Uuid>) -> Result<Flight, Response> {
    state.enduser.limits.fly(project_id.unwrap_or(workspace_id)).map_err(|limit| {
        crate::enduser::limit_tripped_at(state, workspace_id, project_id, limit);
        AppError::overloaded().into_response()
    })
}

/// The most any route of the listener reads, the largest of their own
/// limits (the server API's); proofs and notifications bring their own
/// ([`reads_later`]). A route's own smaller limit still applies when its
/// handler takes the body.
const BODY_MAX: usize = crate::http::bodies::SMALL_MAX;

/// Routes that look before they read: their handler checks what it can
/// without the body (a payment waiting for a proof, a known connection),
/// then reads it with [`Unread::read`].
fn reads_later(route: &str) -> bool {
    matches!(route, "/pay/{token}/proof" | "/webhooks/{connection_id}")
}

/// A request's place in flight and its body's bytes, both given back when
/// dropped with its answer.
pub struct Landed {
    _flight: Flight,
    _held: Option<crate::http::bodies::Held>,
}

/// A request whose body is still to be read, and whose place in flight is
/// still to be taken (a request extension of the routes of [`reads_later`]).
#[derive(Clone, Copy)]
pub struct Unread {
    ip: std::net::IpAddr,
    workspace_id: Uuid,
    project_id: Option<Uuid>,
}

impl Unread {
    /// The address the limits count.
    pub fn ip(&self) -> std::net::IpAddr {
        self.ip
    }

    /// Reads the body whole (at most `limit` within `deadline`), then takes
    /// the request's place in flight. Keep the [`Landed`] until the answer:
    /// it holds the place and the body's bytes.
    pub async fn read(
        &self,
        state: &AppState,
        body: axum::body::Body,
        limit: usize,
        deadline: std::time::Duration,
    ) -> Result<(axum::body::Bytes, Landed), Response> {
        let (bytes, held) =
            state.enduser.bodies.read(body, limit, self.ip, deadline).await.map_err(IntoResponse::into_response)?;
        let flight = fly(state, self.workspace_id, self.project_id)?;
        Ok((bytes, Landed { _flight: flight, _held: held }))
    }
}

/// A request takes its place in flight once its body is whole (auth.md
/// "Limits"): from then on only our own speed decides how long it holds it,
/// and no client holds one by sending slowly. A body that is still arriving
/// is counted apart ([`crate::http::bodies`]).
///
/// A request that may write then runs to its end in a task of its own,
/// with its place in flight and its body's bytes, even when its client goes
/// away ([`crate::http::to_end`]).
async fn whole_then_fly(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let writes = crate::http::to_end::writes(req.method());
    let (mut parts, body) = req.into_parts();
    let (workspace_id, project_id) = match parts.extensions.get::<ApiHost>() {
        Some(api) => (api.project.tenant.workspace_id, Some(api.project.project_id)),
        None => match parts.extensions.get::<Arc<Tenant>>() {
            Some(tenant) => (tenant.workspace_id, None),
            None => return AppError::not_found().into_response(),
        },
    };
    let ip = crate::enduser::limits::address_key(crate::http::extract::client_ip(&parts, &state));
    let unread = Unread { ip, workspace_id, project_id };
    if parts.extensions.get::<axum::extract::MatchedPath>().is_some_and(|m| reads_later(m.as_str())) {
        parts.extensions.insert(unread);
        let rest = next.run(Request::from_parts(parts, body));
        return if writes { crate::http::to_end::to_its_end(rest, ()).await } else { rest.await };
    }
    let (bytes, landed) = match unread.read(&state, body, BODY_MAX, crate::http::bodies::DEADLINE).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let rest = next.run(Request::from_parts(parts, axum::body::Body::from(bytes)));
    if writes { crate::http::to_end::to_its_end(rest, landed).await } else { rest.await }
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

pub(crate) async fn stylesheet() -> Response {
    css(crate::enduser::pages::STYLESHEET.to_owned())
}

/// `/assets/accent/<rrggbb>.css`: a project's accent colour.
pub(crate) async fn accent(Path(file): Path<String>) -> Response {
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
/// public keys of production's webhooks, `{ keys: [{ key_id, public_key,
/// created_at }] }`, cacheable for 10 minutes. A project of another
/// workspace is `404`.
async fn webhook_keys(state: State<AppState>, client_id: Path<String>, req: Request) -> Response {
    listed_webhook_keys(state, client_id, req, false).await
}

/// `GET /.well-known/oxarium-webhook-keys/<client_id>/preview`: the keys of
/// all the project's previews, and none of production's.
async fn preview_webhook_keys(state: State<AppState>, client_id: Path<String>, req: Request) -> Response {
    listed_webhook_keys(state, client_id, req, true).await
}

async fn listed_webhook_keys(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    req: Request,
    preview: bool,
) -> Response {
    let Some(tenant) = req.extensions().get::<Arc<Tenant>>().cloned() else {
        return AppError::not_found().into_response();
    };
    if client_id.len() != 10 || !client_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return AppError::not_found().into_response();
    }
    let listed = async {
        let mut conn = state.db.acquire().await?;
        Ok::<_, AppError>(
            crate::repo::webhooks::listed_keys_by_ref(&mut conn, tenant.workspace_id, &client_id, preview).await?,
        )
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
