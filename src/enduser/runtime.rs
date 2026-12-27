//! The auth runtime (auth.md "The auth runtime", `[D 1]`): a second HTTP
//! listener of this binary (`AUTH_BIND_ADDR`), plain HTTP behind the HTTP
//! router, which terminates TLS. `Host` decides what is served; any other
//! host is `404`:
//!
//! - `<slug>.<AUTH_DOMAIN>`, a workspace's sign-in host: the hosted pages
//!   ([`super::signin`], [`super::account`], [`super::authorize`]) and their
//!   assets, billing's pages; and until 0.1.0 what the next one has.
//! - `<label>.<APPS_DOMAIN>`, a project's API host: what is called and never
//!   looked at. GoTrue's calls ([`super::gotrue`]), the hosted sign-in's
//!   tokens and discovery ([`super::token`]), the server API of auth, billing
//!   and analytics, the public keys.

use std::sync::Arc;

use axum::extract::{Path, Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use http::header::{CACHE_CONTROL, HOST};
use http::{HeaderValue, StatusCode};
use tower_http::catch_panic::CatchPanicLayer;

use crate::enduser::{
    ApiHost, Tenant, api_label_of_host, api_preview, api_project, browser_key, key_set, slug_of_host, tenant,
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
    use crate::enduser::{account, authorize, not_me, signin, token};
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
    // The same with the project's issuer, on its API host (auth.md "The
    // hosted sign-in with the project's issuer"); its keys are GoTrue's route.
    let hosted = Router::new()
        .route("/auth/v1/.well-known/openid-configuration", get(token::discovery))
        .route("/auth/v1/oauth/token", post(token::token))
        .route("/auth/v1/oauth/userinfo", get(token::userinfo).post(token::userinfo))
        .route("/auth/v1/oauth/revoke", post(token::revoke));
    let pages = Router::new()
        .route("/authorize", get(authorize::authorize))
        .route("/oauth/authorize", get(authorize::project_authorize))
        .route("/consent", get(authorize::consent_page).post(authorize::consent_post))
        .route("/logout", get(authorize::logout).post(authorize::logout_post))
        .route("/signin", get(signin::signin_page))
        .route("/signin/password", post(signin::password))
        .route("/signin/email", post(signin::email_code))
        .route("/signin/code", post(signin::code))
        .route("/signin/link", get(signin::link_page).post(signin::link))
        .route("/not-me", get(not_me::page).post(not_me::press))
        .route("/signin/password/set", post(signin::set_password))
        .route("/signin/step", get(signin::step::page).post(signin::step::answer))
        .route("/signin/passkey", post(signin::passkey::answer))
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
        .route("/account/passkey", post(account::passkey::add))
        .route("/account/passkey/rename", post(account::passkey::rename))
        .route("/account/passkey/remove", post(account::passkey::remove))
        .route("/account/step", post(account::step::add))
        .route("/account/step/verify", post(account::step::verify))
        .route("/account/step/remove", post(account::step::remove))
        .route("/account/step/codes", post(account::step::codes))
        .route("/account/reauth", post(account::reauth))
        .route("/account/reauth/code", post(account::reauth_code))
        .route("/account/reauth/verify", post(account::reauth_verify))
        .route("/account/sessions/revoke", post(account::revoke_session))
        .route("/account/consents/withdraw", post(account::withdraw))
        .route("/account/export", post(account::export))
        .route("/account/delete", post(account::delete))
        .route("/assets/signin.css", get(stylesheet))
        .route("/assets/passkey.js", get(passkey_script))
        .route("/assets/accent/{file}", get(accent));
    let inner: Router = Router::new()
        .merge(api)
        .merge(hosted)
        .merge(pages)
        .layer(form_limit)
        .route(WEBHOOK_KEYS, get(own_webhook_keys))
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
    crate::enduser::api::ServerKey(key): crate::enduser::api::ServerKey,
    crate::http::extract::JsonBytes(body): crate::http::extract::JsonBytes,
) -> Result<StatusCode, AppError> {
    crate::analytics::track::track(&state, key.environment_id, &body).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Finds the workspace of the `Host`; unknown hosts and workspaces without
/// sign-in are `404` (the same answer, nothing to enumerate). Only `Host`
/// counts: no `X-Forwarded-Host`, and not the authority of an absolute URL
/// in the request line.
async fn resolve_tenant(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    if let Some(found) = req.extensions_mut().remove::<ApiLookup>() {
        return match found {
            ApiLookup::Found(api) => on_api_host(&state, *api, req, next).await,
            ApiLookup::Preflight => StatusCode::NO_CONTENT.into_response(),
            ApiLookup::DataApiOff => data_api_off(),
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
    let path = req.uri().path();
    if below_auth(path) || path == WEBHOOK_KEYS {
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

/// The public keys of the webhooks of an API host's environment.
const WEBHOOK_KEYS: &str = "/.well-known/oxarium-webhook-keys";

/// Whether a path is one of the calls below `/auth/v1`, which exist on a
/// project's API host only.
fn below_auth(path: &str) -> bool {
    path == "/auth/v1" || path.starts_with("/auth/v1/")
}

/// Whether a path is one of the server API's (auth, billing, analytics).
fn below_server_api(path: &str) -> bool {
    path.starts_with("/v1/")
}

/// Whether a path is one of GoTrue's admin calls
/// ([`crate::enduser::gotrue::admin`]). They are for an app's server: a page
/// is told nothing of them.
fn for_servers_only(path: &str) -> bool {
    path == "/auth/v1/invite" || path == "/auth/v1/admin" || path.starts_with("/auth/v1/admin/")
}

/// An API host's path in two: the preview it names, and the path at that
/// preview, or at production.
fn split_preview(path: &str) -> (Option<&str>, &str) {
    match path.strip_prefix("/preview/") {
        Some(after) => {
            let (name, rest) = after.split_at(after.find('/').unwrap_or(after.len()));
            (Some(name), rest)
        }
        None => (None, path),
    }
}

/// The Data API's paths, production's and a preview's (docs/data-api.md):
/// `oxa-data` serves them while a project has it on. The HTTP router sends
/// one here only while it is off, or for an environment without a database
/// (compute/routes.rs `data_api_paths`).
fn is_data_api(path: &str) -> bool {
    let rest = split_preview(path).1;
    rest == "/rest/v1" || rest.starts_with("/rest/v1/")
}

/// The `404` of [`is_data_api`]'s paths, in PostgREST's shape, so an app
/// shows what is wrong. It is the same for every project, preview and key,
/// there or not: nothing is looked up. [`api_route`] lets a page read it,
/// like every answer of an API host.
fn data_api_off() -> Response {
    let body = serde_json::json!({
        "code": "PGRST125",
        "message": "There is no Data API at this address",
        "details": "It is switched off for this project, or this environment has no database.",
        "hint": "An admin of the workspace switches it on in the project's settings.",
    });
    let mut response = (StatusCode::NOT_FOUND, axum::Json(body)).into_response();
    response.extensions_mut().insert(crate::http::middleware::ProtocolError);
    response
}

/// What [`api_route`] found for a request to a project's API host; answered
/// by [`resolve_tenant`], inside the access log and the problem documents.
#[derive(Clone)]
enum ApiLookup {
    Found(Box<ApiHost>),
    /// A page asks whether it may call: always, so nothing is looked up.
    Preflight,
    /// A path of the Data API while nothing serves it: its own `404`
    /// ([`data_api_off`]).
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
/// the path below the preview's.
///
/// Any page may call an API host. That is said here, around everything that
/// answers, so that a page can read a refusal and a failure too, whichever
/// layer they come from.
async fn api_route(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let host = req.headers().get(HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
    if host.len() > 255 || !state.config.auth_enabled() {
        return next.run(req).await;
    }
    let Some(label) = api_label_of_host(&state.config, host) else { return next.run(req).await };
    // Owned: a request's body is not `Sync`, so no reference to it may be
    // held across the lookup.
    let (path, query) = (req.uri().path().to_owned(), req.uri().query().map(str::to_owned));
    let open = !for_servers_only(split_preview(&path).1);
    let preflight = open && req.method() == http::Method::OPTIONS;
    let found = if preflight {
        ApiLookup::Preflight
    } else if is_data_api(&path) {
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
    let mut response = next.run(req).await;
    if open {
        open_to_pages(response.headers_mut(), preflight);
    }
    response
}

/// Any origin may call (no cookie is read or set on the API host), with
/// every method a route here has and any header: what supabase-js sends
/// today is named for browsers that do not know `*`, and `*` covers an
/// app's own (`global.headers`) and the next version's. supabase-js reads
/// the version header of errors. A preflight is good for two hours, so a
/// page pays for one and not for one per call.
fn open_to_pages(headers: &mut http::HeaderMap, preflight: bool) {
    use http::header::{
        ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
        ACCESS_CONTROL_EXPOSE_HEADERS, ACCESS_CONTROL_MAX_AGE,
    };
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(ACCESS_CONTROL_EXPOSE_HEADERS, HeaderValue::from_static("x-supabase-api-version"));
    if preflight {
        headers.insert(ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE"));
        headers.insert(
            ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(
                "apikey, authorization, content-type, x-client-info, x-supabase-api-version, x-retry-count, \
                 traceparent, tracestate, baggage, *",
            ),
        );
        headers.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("7200"));
    }
}

/// The project and environment of an API host request, and its URI below
/// the environment's prefix; `None` when nothing is served there.
pub(crate) async fn api_lookup(
    state: &AppState,
    label: &str,
    path: &str,
    query: Option<&str>,
) -> AppResult<Option<(ApiHost, http::Uri)>> {
    let (preview, rest) = split_preview(path);
    // No page is served here: they are the sign-in host's.
    if !below_auth(rest) && !below_server_api(rest) && rest != WEBHOOK_KEYS {
        return Ok(None);
    }
    let Some(project) = api_project(state, label).await? else { return Ok(None) };
    let preview = match preview {
        Some(name) => match api_preview(state, project.project_id, name).await? {
            Some(environment_id) => Some((environment_id, name.to_owned())),
            None => return Ok(None),
        },
        None => None,
    };
    let uri = match query {
        Some(query) => format!("{rest}?{query}"),
        None => rest.to_owned(),
    };
    let Ok(uri) = uri.parse::<http::Uri>() else { return Ok(None) };
    Ok(ApiHost::new(&state.config, project, preview).map(|api| (api, uri)))
}

/// A request [`api_route`] found a project for. No cookie is read or set
/// here, and a page that sends a secret key opens nothing with it. A
/// preview's calls of the server API see only the accounts that signed in at
/// a preview.
async fn on_api_host(state: &AppState, api: ApiHost, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let server_api = below_server_api(parts.uri.path());
    if browser_key::sent(state, &api, &parts) {
        return if server_api {
            AppError::unauthenticated().into_response()
        } else {
            crate::enduser::gotrue::key_from_a_browser(&parts.headers)
        };
    }
    parts.headers.remove(http::header::COOKIE);
    let previews_only = api.preview.is_some() && server_api;
    parts.extensions.insert(api.project.tenant.clone());
    parts.extensions.insert(api);
    let rest = next.run(Request::from_parts(parts, body));
    let mut response = if previews_only { crate::wsdb::preview_accounts_only(rest).await } else { rest.await };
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
    /// Bytes of its head, which stays with it until its answer.
    head: usize,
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
        let read = state.enduser.bodies.read_beside(self.head, body, limit, self.ip, deadline).await;
        let (bytes, held) = read.map_err(IntoResponse::into_response)?;
        Ok((bytes, self.land(state, held)?))
    }

    /// The same of a body that may be JSON: what its values will take counts with its bytes.
    pub async fn read_json(
        &self,
        state: &AppState,
        body: axum::body::Body,
        limit: usize,
        deadline: std::time::Duration,
    ) -> Result<(axum::body::Bytes, Landed), Response> {
        let bodies = &state.enduser.bodies;
        let read = bodies.read_beside(self.head, body, limit, self.ip, deadline).await;
        let (bytes, held) = read.map_err(IntoResponse::into_response)?;
        let held = bodies.with_values(held, self.head, &bytes, limit, self.ip).map_err(IntoResponse::into_response)?;
        Ok((bytes, self.land(state, held)?))
    }

    fn land(&self, state: &AppState, held: Option<crate::http::bodies::Held>) -> Result<Landed, Response> {
        Ok(Landed { _flight: fly(state, self.workspace_id, self.project_id)?, _held: held })
    }
}

/// When an answer may go out at the earliest (a response extension), where
/// its time would tell something ([`whole_then_fly`]).
#[derive(Clone, Copy)]
pub struct NotBefore(pub std::time::Instant);

/// A request takes its place in flight once its body is whole (auth.md
/// "Limits"): from then on only our own speed decides how long it holds it,
/// and no client holds one by sending slowly. A body that is still arriving
/// is counted apart ([`crate::http::bodies`]). An answer that has to wait
/// ([`NotBefore`]) has given its place back by then.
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
    let path = parts.uri.path_and_query().map_or(0, |p| p.as_str().len());
    let head = path + parts.headers.iter().map(|(name, value)| name.as_str().len() + value.len()).sum::<usize>();
    let unread = Unread { ip, workspace_id, project_id, head };
    if parts.extensions.get::<axum::extract::MatchedPath>().is_some_and(|m| reads_later(m.as_str())) {
        parts.extensions.insert(unread);
        let rest = next.run(Request::from_parts(parts, body));
        return if writes { crate::http::to_end::to_its_end(rest, ()).await } else { rest.await };
    }
    let (bytes, landed) = match unread.read_json(&state, body, BODY_MAX, crate::http::bodies::DEADLINE).await {
        Ok(read) => read,
        Err(response) => return response,
    };
    let rest = next.run(Request::from_parts(parts, axum::body::Body::from(bytes)));
    let mut response = if writes {
        crate::http::to_end::to_its_end(rest, landed).await
    } else {
        let response = rest.await;
        drop(landed);
        response
    };
    if let Some(NotBefore(earliest)) = response.extensions_mut().remove() {
        tokio::time::sleep_until(earliest.into()).await;
    }
    response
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

/// Static for a day: the pages' stylesheets and script.
const ASSET_CACHE: &str = "public, max-age=86400";

pub(crate) async fn stylesheet() -> Response {
    asset(CSS, crate::enduser::pages::STYLESHEET.to_owned())
}

/// `/assets/accent/<rrggbb>.css`: a project's accent colour.
pub(crate) async fn accent(Path(file): Path<String>) -> Response {
    match file.strip_suffix(".css").and_then(crate::enduser::pages::accent_stylesheet) {
        Some(body) => asset(CSS, body),
        None => AppError::not_found().into_response(),
    }
}

async fn passkey_script() -> Response {
    asset("text/javascript; charset=utf-8", crate::enduser::pages::PASSKEY_SCRIPT.to_owned())
}

const CSS: &str = "text/css; charset=utf-8";

fn asset(kind: &'static str, body: String) -> Response {
    (
        StatusCode::OK,
        [
            (http::header::CONTENT_TYPE, HeaderValue::from_static(kind)),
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

/// `GET /.well-known/oxarium-webhook-keys` on a project's API host (auth.md
/// "Keys"): the public keys that sign the webhooks of its production, or
/// below a preview's path those of its previews, `{ keys: [{ key_id,
/// public_key, created_at }] }`, cacheable for 10 minutes.
async fn own_webhook_keys(State(state): State<AppState>, Extension(api): Extension<ApiHost>) -> Response {
    let project = &api.project;
    listed_webhook_keys(&state, project.tenant.workspace_id, &project.project_ref, api.preview.is_some()).await
}

/// `GET /.well-known/oxarium-webhook-keys/<client_id>` on the sign-in host,
/// until 0.1.0: production's keys. A project of another workspace is `404`.
async fn webhook_keys(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    Extension(tenant): Extension<Arc<Tenant>>,
) -> Response {
    listed_webhook_keys(&state, tenant.workspace_id, &client_id, false).await
}

/// `GET /.well-known/oxarium-webhook-keys/<client_id>/preview`: the keys of
/// all the project's previews, and none of production's.
async fn preview_webhook_keys(
    State(state): State<AppState>,
    Path(client_id): Path<String>,
    Extension(tenant): Extension<Arc<Tenant>>,
) -> Response {
    listed_webhook_keys(&state, tenant.workspace_id, &client_id, true).await
}

async fn listed_webhook_keys(state: &AppState, workspace_id: Uuid, project_ref: &str, preview: bool) -> Response {
    if project_ref.len() != 10 || !project_ref.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return AppError::not_found().into_response();
    }
    let listed = async {
        let mut conn = state.db.acquire().await?;
        Ok::<_, AppError>(
            crate::repo::webhooks::listed_keys_by_ref(&mut conn, workspace_id, project_ref, preview).await?,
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
