//! `supabase-js` compatibility (auth.md "`supabase-js` compatibility"): the
//! part of GoTrue's API that `@supabase/supabase-js` v2 calls for email +
//! password, magic links and email codes, refresh, `getUser` and `signOut`,
//! under `/auth/v1` on the sign-in host.
//!
//! An adapter, not a second auth system: passwords go through
//! [`signin::check_password`], codes and links through [`signin::mail_code`]
//! and the codes table; a sign-in opens its session and gets its tokens
//! through [`session::complete`] (a PKCE link through an authorization code
//! the app redeems with [`token::redeem`]), refreshed by [`token::refresh`].
//! Every sign-in opens a session row like a browser's. No call reads a
//! cookie except the magic link's confirmation form.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, Request, State};
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use data_encoding::HEXLOWER;
use http::header::{CACHE_CONTROL, RETRY_AFTER};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::sha256;
use crate::domain::EnvironmentKind;
use crate::enduser::clients::Client;
use crate::enduser::connect;
use crate::enduser::ended::Ended;
use crate::enduser::factors::Writes;
use crate::enduser::flow::{new_token, token_hash};
use crate::enduser::mail::Purpose;
use crate::enduser::member::Waiting;
use crate::enduser::pages::{T, html_to, origin_of};
use crate::enduser::profile;
use crate::enduser::session::{self, ForApp, Proof, Refused};
use crate::enduser::signin::{self, CodeError, CodeRequest, PasswordOutcome};
use crate::enduser::store::{self, NewGrant, NewSession, PasswordWay, User, Way};
use crate::enduser::token::{self, Caller};
use crate::enduser::web::{self, Ctx, failure_page, message_page, pairs};
use crate::error::AppError;
use crate::params;
use crate::service::enduser_auth::Methods;
use crate::state::AppState;
use crate::wsdb::{Conn, Json, statement};

pub mod admin;
mod factors;
mod id_token;
pub mod oauth;
mod passkeys;
mod signup;
mod user;

/// The start of a `linkIdentity` code, which waits in `challenges` and
/// not among the grants (no base64url token has a dot).
pub(crate) const LINK_CODE: &str = "ln.";

/// Every token of the adapter carries these scopes.
pub(crate) const SCOPE: &str = "openid email profile offline_access attributes";
/// The GoTrue API version whose error shape (`code`) supabase-js reads.
const API_VERSION: &str = "2024-01-01";
/// Largest JSON body: room for `data` of 16 KiB
/// ([`token::USER_METADATA_MAX_BYTES`]) and the rest of a sign-up, so that
/// too much `data` is the contract's `422`, not a `413`.
const BODY_MAX: usize = 24 * 1024;
/// `flow` of the codes this adapter stores (never matched by the pages).
const FLOW_PREFIX: &str = "gotrue|";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/v1/token", post(token_grant))
        .route("/auth/v1/otp", post(otp))
        .route("/auth/v1/recover", post(recover))
        .route("/auth/v1/signup", post(signup::signup))
        .route("/auth/v1/resend", post(signup::resend))
        .route("/auth/v1/verify", get(link_page).post(verify_otp))
        .route("/auth/v1/verify/link", post(link))
        .route("/auth/v1/user", get(user).put(user::update_user))
        .route("/auth/v1/reauthenticate", get(user::reauthenticate))
        .route("/auth/v1/authorize", get(oauth::authorize))
        .route("/auth/v1/user/identities/authorize", get(oauth::link_authorize))
        .route("/auth/v1/user/identities/{id}", axum::routing::delete(user::unlink_identity))
        .route("/auth/v1/logout", post(logout))
        .route("/auth/v1/.well-known/jwks.json", get(jwks))
        .route("/auth/v1/settings", get(settings))
        .route("/auth/v1/health", get(health))
        // The link page's stylesheets: the sign-in host's `/assets` are not
        // served on the API host.
        .route("/auth/v1/assets/signin.css", get(crate::enduser::runtime::stylesheet))
        .route("/auth/v1/assets/accent/{file}", get(crate::enduser::runtime::accent))
        .merge(factors::routes())
        .merge(passkeys::routes())
        .layer(axum::extract::DefaultBodyLimit::max(BODY_MAX))
        .layer(from_fn(error_shape))
}

// ------------------------------------------------------------------ answers

/// A GoTrue error: `{ code, error_code, msg }`.
#[derive(Debug)]
pub(crate) struct Error {
    status: StatusCode,
    code: &'static str,
    msg: std::borrow::Cow<'static, str>,
    /// Seconds after which another try has a chance, where a `429` knows it.
    wait: Option<i64>,
}

impl Error {
    const fn new(status: StatusCode, code: &'static str, msg: &'static str) -> Self {
        Self { status, code, msg: std::borrow::Cow::Borrowed(msg), wait: None }
    }

    /// GoTrue's `error_code`.
    pub(crate) const fn code(&self) -> &'static str {
        self.code
    }

    /// `400 validation_failed` with a message made for the call (one that
    /// names what was refused).
    fn validation_owned(msg: String) -> Self {
        Self { msg: msg.into(), ..Self::validation("") }
    }

    const fn invalid_credentials() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_credentials", "Invalid login credentials")
    }

    const fn otp_expired() -> Self {
        Self::new(StatusCode::FORBIDDEN, "otp_expired", "Token has expired or is invalid")
    }

    const fn validation(msg: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "validation_failed", msg)
    }

    const fn bad_jwt() -> Self {
        Self::new(StatusCode::FORBIDDEN, "bad_jwt", "invalid JWT")
    }

    /// A ban of the person or of the project, on `/token`.
    const fn banned() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "user_banned", "User is banned")
    }

    /// The same for a bearer token's call (GoTrue `authenticateBearerToken`).
    const fn banned_bearer() -> Self {
        Self::new(StatusCode::FORBIDDEN, "user_banned", "User is banned")
    }

    /// What a page may not send at all: a secret key, or an admin call.
    const fn from_a_browser() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "no_authorization", "Secret keys and admin calls are for servers only")
    }

    const fn session_not_found() -> Self {
        Self::new(StatusCode::FORBIDDEN, "session_not_found", "Session from session_id claim in JWT does not exist")
    }

    const fn rate_limited() -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, "over_request_rate_limit", "Request rate limit reached")
    }

    const fn unavailable() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "overloaded", "Try again in a moment")
    }

    const fn not_in_preview() -> Self {
        Self::new(StatusCode::FORBIDDEN, "not_in_preview", "Not available at a preview")
    }

    /// The account has a second step that the session did not pass (auth.md
    /// "What needs `aal2`").
    const fn needs_step(msg: &'static str) -> Self {
        Self::new(StatusCode::FORBIDDEN, "insufficient_aal", msg)
    }

    const fn linking_needs_step() -> Self {
        Self::needs_step("AAL2 required to change the identities of a user with MFA enabled")
    }
}

impl From<AppError> for Error {
    fn from(err: AppError) -> Self {
        match err.status() {
            // GoTrue's answer when its sender's limit is reached.
            _ if err.code() == crate::error::ErrorCode::MailQuotaExceeded => {
                Self::new(StatusCode::TOO_MANY_REQUESTS, "over_email_send_rate_limit", "Email rate limit exceeded")
            }
            StatusCode::TOO_MANY_REQUESTS => Self::rate_limited(),
            StatusCode::SERVICE_UNAVAILABLE => Self::unavailable(),
            _ => {
                tracing::error!(error = %err, "supabase-js adapter failed");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "unexpected_failure", "Unexpected failure")
            }
        }
    }
}

impl From<crate::wsdb::DbError> for Error {
    fn from(err: crate::wsdb::DbError) -> Self {
        AppError::from(err).into()
    }
}

impl From<token::OAuthError> for Error {
    fn from(err: token::OAuthError) -> Self {
        if err.is_banned() {
            return Self::banned();
        }
        match err.parts() {
            (_, "slow_down") => Self::rate_limited(),
            (StatusCode::SERVICE_UNAVAILABLE, _) => Self::unavailable(),
            _ => Self::new(StatusCode::BAD_REQUEST, "refresh_token_not_found", "Invalid Refresh Token"),
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let mut response = error_answer(self.status, self.code, self.msg.into_owned(), None);
        match self.status {
            StatusCode::TOO_MANY_REQUESTS => {
                response.headers_mut().insert(RETRY_AFTER, HeaderValue::from(self.wait.unwrap_or(60)));
            }
            StatusCode::SERVICE_UNAVAILABLE => {
                response.headers_mut().insert(RETRY_AFTER, HeaderValue::from_static("2"));
            }
            _ => {}
        }
        response
    }
}

/// `Sb-Forwarded-For` with the secret key that is not one address.
pub(crate) fn invalid_forwarded_for() -> Response {
    Error::validation("Sb-Forwarded-For must be one IP address").into_response()
}

/// The answer to a page that sent a secret key, whatever it called.
pub(crate) fn key_from_a_browser(headers: &HeaderMap) -> Response {
    shaped(Error::from_a_browser().into_response(), dated(headers))
}

/// A JSON answer that the envelope leaves as it is, never cached.
fn answer(status: StatusCode, body: &impl Serialize) -> Response {
    let mut response = (status, axum::Json(body)).into_response();
    response.extensions_mut().insert(crate::http::middleware::ProtocolError);
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// What an error says, for [`error_shape`] to write in the shape the
/// request asked for; `extra`: fields both shapes carry (`weak_password`).
#[derive(Clone)]
struct Shape {
    code: &'static str,
    msg: String,
    extra: Option<Value>,
}

/// An error's answer, in GoTrue's shape before `2024-01-01`
/// (`{code: <status>, error_code, msg}`) until [`error_shape`] has seen
/// the request's version. Errors carry the version header, as GoTrue's.
fn error_answer(status: StatusCode, code: &'static str, msg: String, extra: Option<Value>) -> Response {
    let mut body = json!({ "code": status.as_u16(), "error_code": code, "msg": msg });
    if let (Some(Value::Object(more)), Some(map)) = (&extra, body.as_object_mut()) {
        map.extend(more.clone());
    }
    let mut response = answer(status, &body);
    response.headers_mut().insert("x-supabase-api-version", HeaderValue::from_static(API_VERSION));
    response.extensions_mut().insert(Shape { code, msg, extra });
    response
}

/// Whether a request's `X-Supabase-Api-Version` is `2024-01-01` or later:
/// then errors are `{code, message}` (GoTrue `DetermineClosestAPIVersion`;
/// a value that is no date counts as none).
fn dated(headers: &HeaderMap) -> bool {
    let Some(v) = headers.get("x-supabase-api-version").and_then(|v| v.to_str().ok()) else { return false };
    let v = v.trim();
    let part = |range: std::ops::Range<usize>| v.get(range).filter(|p| p.bytes().all(|b| b.is_ascii_digit()));
    let date = match (v.len(), part(0..4), v.get(4..5), part(5..7), v.get(7..8), part(8..10)) {
        (10, Some(y), Some("-"), Some(m), Some("-"), Some(d)) => (y.parse::<i32>(), m.parse::<u8>(), d.parse::<u8>()),
        _ => return false,
    };
    let (Ok(year), Ok(month), Ok(day)) = date else { return false };
    let Ok(month) = time::Month::try_from(month) else { return false };
    // A real day, and the strings of two real days compare as the days do.
    time::Date::from_calendar_date(year, month, day).is_ok() && v >= "2024-01-01"
}

/// Writes an error's body in the shape the request's version asks for.
pub(crate) async fn error_shape(req: Request, next: Next) -> Response {
    let dated = dated(req.headers());
    shaped(next.run(req).await, dated)
}

fn shaped(response: Response, dated: bool) -> Response {
    let Some(shape) = response.extensions().get::<Shape>().cloned().filter(|_| dated) else { return response };
    let mut body = json!({ "code": shape.code, "message": shape.msg });
    if let (Some(Value::Object(more)), Some(map)) = (shape.extra, body.as_object_mut()) {
        map.extend(more);
    }
    let (mut parts, _) = response.into_parts();
    parts.headers.remove(http::header::CONTENT_LENGTH);
    Response::from_parts(parts, axum::body::Body::from(body.to_string()))
}

/// A JSON answer whose body is already written.
fn answer_body(status: StatusCode, body: axum::body::Body) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    response.headers_mut().insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.extensions_mut().insert(crate::http::middleware::ProtocolError);
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn reply(result: Result<Value, Error>) -> Response {
    match result {
        Ok(body) => answer(StatusCode::OK, &body),
        Err(err) => err.into_response(),
    }
}

/// The answer of a call that has nothing to say: `204`.
fn done(result: Result<(), Error>) -> Response {
    match result {
        Ok(()) => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Err(err) => err.into_response(),
    }
}

// ------------------------------------------------------------------ requests

/// The project of the API host, when the `apikey` header is its
/// publishable key (its ref, whatever the host's label) or this
/// environment's own secret key. Another project's key is answered like an
/// unknown one; so is a secret key a browser sent.
async fn client(state: &AppState, ctx: &Ctx) -> Result<Arc<Client>, Error> {
    let unknown = || Error::new(StatusCode::UNAUTHORIZED, "invalid_api_key", "Invalid API key");
    let key = ctx.headers.get("apikey").and_then(|v| v.to_str().ok()).unwrap_or("");
    let Some(api) = &ctx.api else { return Err(unknown()) };
    // The publishable key, or this environment's own secret key from the
    // app's server ([`Ctx::server_key`]: none sent by a browser).
    if key != api.project.project_ref && ctx.server_key.is_none() {
        return Err(unknown());
    }
    let client = web::client_of(state, ctx, &api.project.project_ref).await?.ok_or_else(unknown)?;
    if client.row.project_id != api.project.project_id {
        return Err(unknown());
    }
    Ok(client)
}

fn methods(state: &AppState, ctx: &Ctx, client: &Client) -> Methods {
    client.methods(Methods::of(&state.config, &ctx.tenant.settings))
}

/// Whether the project's API creates accounts: its own `signup`, else the
/// workspace's (auth.md "Phase A client calls (A4)").
pub(crate) fn signup_open(ctx: &Ctx, client: &Client) -> bool {
    client.row.signup.as_deref().unwrap_or(ctx.tenant.settings.signup.as_str()) == "open"
}

/// Every provider GoTrue v2.200.0 lists in `GET /settings`, in its order
/// of the recording; those we do not serve are `false`.
const GOTRUE_PROVIDERS: &[&str] = &[
    "apple",
    "azure",
    "bitbucket",
    "discord",
    "facebook",
    "figma",
    "fly",
    "github",
    "gitlab",
    "google",
    "kakao",
    "keycloak",
    "linkedin",
    "linkedin_oidc",
    "notion",
    "slack",
    "slack_oidc",
    "snapchat",
    "spotify",
    "twitch",
    "twitter",
    "workos",
    "zoom",
];

/// A JSON answer without GoTrue's API version header: `/settings` and
/// `/health` carry none.
fn plain(status: StatusCode, body: &Value) -> Response {
    let mut response = (status, axum::Json(body)).into_response();
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `GET /auth/v1/settings` (`settings`): what this project's API allows.
async fn settings(State(state): State<AppState>, ctx: Ctx) -> Response {
    let client = match client(&state, &ctx).await {
        Ok(client) => client,
        Err(err) => return reply(Err(err)),
    };
    let m = methods(&state, &ctx, &client);
    // Each name GoTrue knows, `true` where its provider is on for this
    // project; on custom records, `custom:<slug>` as well.
    let disabled = &client.row.disabled_methods;
    let on: Vec<String> = crate::enduser::provider::Configured::all(&ctx.tenant)
        .into_iter()
        .map(|p| p.record.key.into_owned())
        .filter(|key| !disabled.contains(key) && (key != "google" || m.google))
        .collect();
    let mut external = serde_json::Map::new();
    for provider in GOTRUE_PROVIDERS {
        let key = crate::enduser::providers::from_gotrue(provider);
        external.insert((*provider).to_owned(), json!(key.is_some_and(|k| on.contains(&k))));
    }
    for key in on.iter().filter(|k| k.starts_with("custom-")) {
        external.insert(crate::enduser::providers::gotrue_name(key).into_owned(), json!(true));
    }
    external.insert("email".to_owned(), json!(m.email_code || m.password));
    external.insert("phone".to_owned(), json!(false));
    external.insert("anonymous_users".to_owned(), json!(client.row.anonymous));
    plain(
        StatusCode::OK,
        &json!({
            "external": external,
            "disable_signup": !signup_open(&ctx, &client),
            "mailer_autoconfirm": !client.row.confirm_email,
            "phone_autoconfirm": false,
            "sms_provider": "",
            "saml_enabled": false,
            "saml_private_key_next_configured": false,
            "passkeys_enabled": passkeys::site(&state, &ctx, &client).is_ok(),
        }),
    )
}

/// `GET /auth/v1/health`.
async fn health() -> Response {
    plain(
        StatusCode::OK,
        &json!({
            "name": "oxarium-auth",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Oxarium's sign-in API, compatible with GoTrue",
        }),
    )
}

fn body<B: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<B, Error> {
    serde_json::from_slice(raw).map_err(|_| Error::validation("The request body is not valid"))
}

fn query(raw: Option<&str>) -> HashMap<String, String> {
    pairs(raw.unwrap_or("").as_bytes()).unwrap_or_default()
}

/// The environment of the request: the API host's path decides it, and
/// nothing else does (not `Origin`, not `redirect_to`).
fn env_of(ctx: &Ctx) -> EnvironmentKind {
    ctx.api_env().unwrap_or(EnvironmentKind::Production)
}

/// Where a magic link ends: `redirect_to` when it is a redirect URI of the
/// path's environment; without one, the first registered URI that is
/// production's, else the environment's first `/auth/callback`.
pub(crate) fn redirect_of(ctx: &Ctx, client: &Client, asked: Option<&str>) -> Result<String, Error> {
    let preview = ctx.preview();
    if let Some(uri) = asked.filter(|u| !u.is_empty()) {
        if !client.redirect_in(uri, preview) {
            return Err(Error::validation("redirect_to is not one of the environment's redirect URIs"));
        }
        return Ok(uri.to_owned());
    }
    if preview.is_none()
        && let Some(uri) = client.row.redirect_uris.iter().find(|uri| client.redirect_in(uri, None))
    {
        return Ok(uri.clone());
    }
    client
        .automatic
        .redirect
        .iter()
        .find(|a| match preview {
            Some(environment) => a.place.environment_id == environment,
            None => a.place.kind == EnvironmentKind::Production,
        })
        .map(|a| a.uri.clone())
        .ok_or(Error::validation("The environment has no redirect URI"))
}

// ------------------------------------------------------------------ sessions

/// The OIDC answer of [`token`] as a GoTrue session of `user`.
fn gotrue_session(mut tokens: Value, user: &profile::User<'_>) -> Result<Value, AppError> {
    let expires_in = tokens["expires_in"].as_i64().unwrap_or(token::TOKEN_TTL_S);
    if let Some(map) = tokens.as_object_mut() {
        map.remove("id_token");
        map.remove("scope");
    }
    tokens["token_type"] = json!("bearer");
    tokens["expires_at"] = json!(OffsetDateTime::now_utc().unix_timestamp() + expires_in);
    tokens["user"] = user.value()?;
    Ok(tokens)
}

/// A sign-in of `user` through the adapter: a session (never handed out as
/// a cookie), the user's consent to the project, and an authorization code
/// for its tokens, which is returned.
#[allow(clippy::too_many_arguments)]
async fn open(
    ctx: &Ctx,
    conn: &mut Conn,
    client: &Client,
    user: &User,
    way: Way<'_>,
    env: EnvironmentKind,
    redirect_uri: &str,
    code_challenge: &str,
) -> Result<String, Error> {
    let session_id = Uuid::now_v7();
    let mut writes = Writes::default();
    store::enter(
        &mut writes,
        &NewSession {
            id: session_id,
            user_id: user.id,
            token_hash: &token_hash(&new_token()?),
            way,
            ip: ctx.raw_ip.map(|ip| ip.to_string()),
            user_agent: ctx.user_agent(),
            replaces: None,
            attempt: None,
            project_id: Some(client.row.project_id),
            step: None,
        },
    );
    writes.run(conn).await?;
    // The user typed their credentials into the app itself: that is the
    // consent (the first one announces the user to the project).
    let consented =
        store::consent(conn, &ctx.macs, user, client.row.project_id, SCOPE, crate::enduser::takes_new_accounts(client))
            .await?;
    if !consented.here {
        // A closed project takes no new account: as an unknown address.
        conn.execute("DELETE FROM auth_private.sessions WHERE id = $1", crate::params![session_id]).await?;
        return Err(Error::otp_expired());
    }
    if consented.banned {
        // A ban kept for this address came back with the new account.
        conn.execute("DELETE FROM auth_private.sessions WHERE id = $1", crate::params![session_id]).await?;
        return Err(Error::banned());
    }
    let code = new_token()?;
    let grant = NewGrant {
        code_hash: &ctx.bound_hash(&code),
        family_id: Uuid::now_v7(),
        client_id: client.id(),
        project_id: client.row.project_id,
        redirect_uri,
        code_challenge,
        user_id: user.id,
        session_id,
        scope: SCOPE,
        nonce: None,
        env: env.as_str(),
        step: None,
    };
    // None: the session has ended already.
    if store::create_grant(conn, &grant).await? { Ok(code) } else { Err(Error::otp_expired()) }
}

/// Signs the user of `proof` in and answers with a GoTrue session: one
/// write, no authorization code (session::complete).
async fn signed_in(
    state: &AppState,
    ctx: &Ctx,
    conn: &mut Conn,
    client: &Client,
    proof: Proof<'_>,
    env: EnvironmentKind,
) -> Result<Value, Error> {
    let password = proof.way.amr == "pwd";
    let open = crate::enduser::takes_new_accounts(client);
    match session::complete(state, ctx, conn, proof, ForApp { client, env, scope: SCOPE, open }).await {
        Ok(done) => Ok(gotrue_session(done.tokens, &done.granted.user())?),
        Err(Refused::Stale) => Err(Error::invalid_credentials()),
        // A closed project and a person without an account here: as an
        // unknown address.
        Err(Refused::Closed) if password => Err(Error::invalid_credentials()),
        Err(Refused::Closed) => Err(Error::otp_expired()),
        Err(Refused::Banned) => Err(Error::banned()),
        Err(Refused::Failed(err)) => Err(err.into()),
    }
}

fn caller(client: Arc<Client>) -> Caller {
    Caller { client, confidential: false }
}

// ------------------------------------------------------------------ /token

#[derive(Deserialize)]
struct TokenBody {
    email: Option<String>,
    password: Option<String>,
    refresh_token: Option<String>,
    auth_code: Option<String>,
    code_verifier: Option<String>,
}

/// `POST /auth/v1/token?grant_type=password|refresh_token|pkce|id_token`.
async fn token_grant(State(state): State<AppState>, ctx: Ctx, RawQuery(raw): RawQuery, raw_body: Bytes) -> Response {
    // The project's own secret key passes a blocked address (auth.md "Limits").
    if ctx.server_key.is_none() && state.enduser.limits.token_blocked(ctx.ip) {
        crate::enduser::limit_tripped(&state, ctx.tenant.workspace_id, "token_failures");
        return Error::rate_limited().into_response();
    }
    let grant = query(raw.as_deref()).remove("grant_type").unwrap_or_default();
    let result = async {
        if grant == "id_token" {
            // Its signature before the client is looked up (id_token.rs).
            return id_token::grant(&state, &ctx, body(&raw_body)?).await;
        }
        let client = client(&state, &ctx).await?;
        let b: TokenBody = body(&raw_body)?;
        match grant.as_str() {
            // GoTrue's password grant names `weak_password` (null: the
            // password meets the policy, else it would not be stored).
            "password" => password(&state, &ctx, &client, b).await.map(|mut session| {
                session["weak_password"] = Value::Null;
                session
            }),
            "refresh_token" => {
                let presented = b.refresh_token.unwrap_or_default();
                // A refresh token that fails is not counted: nobody guesses
                // 256 bits (auth.md "Limits").
                let (tokens, granted) = token::refresh(&state, &ctx, &caller(client), &presented).await?;
                Ok(gotrue_session(tokens, &granted.user())?)
            }
            "pkce" => {
                let (code, verifier) = (b.auth_code.unwrap_or_default(), b.code_verifier.unwrap_or_default());
                if code.starts_with(LINK_CODE) {
                    return link_exchange(&state, &ctx, &client, &code, &verifier).await;
                }
                let redeemed = token::redeem(&state, &ctx, &caller(Arc::clone(&client)), &code, None, &verifier).await;
                let (tokens, redeemed) = redeemed.map_err(|err| match Error::from(err) {
                    // Counted by `redeem` when it was a guess.
                    e if e.code == "refresh_token_not_found" => {
                        Error::new(StatusCode::BAD_REQUEST, "flow_state_not_found", "Invalid flow state")
                    }
                    e => e,
                })?;
                joined_inside(&state, &ctx, &client, redeemed.granted.profile.holder, &verifier).await?;
                let mut session = gotrue_session(tokens, &redeemed.granted.user())?;
                if let Some(Json(sealed)) = &redeemed.provider_tokens {
                    with_provider_tokens(&mut session, &opened_provider_tokens(&state, &ctx, &code, sealed)?);
                }
                Ok(session)
            }
            _ => Err(Error::validation("Unsupported grant_type")),
        }
    };
    reply(result.await)
}

/// The exchange of a `linkIdentity` code (auth.md "Phase A provider calls
/// (A6)"): only the browser that asked has the verifier. The code is spent
/// whatever follows; the identity is written for the account while the
/// session that asked lives and the account is not banned, and the answer
/// is a new session of the account.
async fn link_exchange(
    state: &AppState,
    ctx: &Ctx,
    client: &Client,
    code: &str,
    verifier: &str,
) -> Result<Value, Error> {
    let unknown = || Error::new(StatusCode::BAD_REQUEST, "flow_state_not_found", "Invalid flow state");
    let project = client.row.project_id;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let waiting = store::take_link(&mut conn, project, Some(&ctx.bound_hash(code)), None).await?.ok_or_else(unknown)?;
    let expected = data_encoding::BASE64URL_NOPAD.encode(&sha256(verifier.as_bytes()));
    let challenge = waiting.pkce_challenge.as_deref().unwrap_or("");
    if verifier.is_empty()
        || expected.len() != challenge.len()
        || !bool::from(expected.as_bytes().ct_eq(challenge.as_bytes()))
    {
        return Err(unknown());
    }
    let user = match store::link_identity(&mut conn, &waiting.identity(project), true).await? {
        store::Linking::Linked { user, tell } => {
            if tell && !user.email.is_empty() {
                let name = crate::enduser::provider::Configured::of(&ctx.tenant, &waiting.provider)
                    .map_or_else(|| waiting.provider.clone(), |c| c.record.name.to_string());
                let (lang, app) = (ctx.lang(None), &client.branding.app_name);
                crate::enduser::notices::way_added(state, &ctx.tenant, lang, &user.email, app, &name);
            }
            user
        }
        store::Linking::Taken => {
            let msg = "Identity is already linked to another user";
            return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "identity_already_exists", msg));
        }
        store::Linking::AddressTaken => {
            let msg = "Email address already exists in the system";
            return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "email_exists", msg));
        }
        store::Linking::NeedsStep => return Err(Error::linking_needs_step()),
        _ => return Err(Error::session_not_found()),
    };
    // A guest account that took the address: read it as it is now (its
    // sessions ended in the write).
    let user = match waiting.address {
        Some(_) => store::user_now(&mut conn, user.id, project).await?.ok_or_else(Error::session_not_found)?,
        None => user,
    };
    let proof = Proof { step_of: Some(waiting.session), ..Proof::of(&user, Way::oauth(&waiting.provider)) };
    signed_in(state, ctx, &mut conn, client, proof, env_of(ctx)).await
}

/// After a PKCE exchange: the grants of this host come from its mailed
/// links and its providers' flows, so the browser that asked has the mail
/// or came back from the provider. A sign-up's account
/// confirmed by it is confirmed inside and joins the address's person
/// (made when there is none), with its password (docs/auth-parity.md rule 2).
/// `holder` holds the account.
async fn joined_inside(
    state: &AppState,
    ctx: &Ctx,
    client: &Client,
    holder: Uuid,
    verifier: &str,
) -> Result<(), Error> {
    let project = client.row.project_id;
    // The browser that chose the password holds the verifier of its
    // sign-up's challenge; one of `resend` does not.
    let challenge = data_encoding::BASE64URL_NOPAD.encode(&sha256(verifier.as_bytes()));
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let Some(email) = store::confirmed_inside(&mut conn, project, holder, &challenge).await? else {
        return Ok(());
    };
    let person = store::user_by_verified_email(&mut conn, &ctx.macs, &email, true, "email", Some(project))
        .await?
        .ok_or(Error::otp_expired())?;
    if !person.active() {
        return Err(Error::banned());
    }
    match crate::enduser::member::join_waiting(&mut conn, project, person.id, &person.email).await? {
        Waiting::Banned | Waiting::Joined { banned: true } => Err(Error::banned()),
        _ => Ok(()),
    }
}

async fn password(state: &AppState, ctx: &Ctx, client: &Client, b: TokenBody) -> Result<Value, Error> {
    if !methods(state, ctx, client).password {
        return Err(Error::new(StatusCode::BAD_REQUEST, "email_provider_disabled", "Email logins are disabled"));
    }
    let password = b.password.unwrap_or_default();
    let email = b.email.as_deref().and_then(web::email).ok_or(Error::invalid_credentials())?;
    if password.is_empty() || password.len() > signin::PASSWORD_MAX * 4 {
        return Err(Error::invalid_credentials());
    }
    let project = Some(client.row.project_id);
    // A closed project does not offer the password of a person without an
    // account here: that address is unknown here (two hashes, as any).
    let open = crate::enduser::takes_new_accounts(client);
    let way = if open { PasswordWay::Api } else { PasswordWay::ApiClosed };
    match signin::check_password(state, ctx, &email, password, signin::Recheck::InTheWrite, project, way).await? {
        PasswordOutcome::Valid { user, rehash, guess, mut attempt, waits } => {
            let mut conn = connect(state, ctx.tenant.workspace_id).await?;
            // The person's own password goes first and takes over an
            // account that waits here for their address (auth.md "Sign-up",
            // rule 5); a stranger's sign-up ends as it joins (rule 3). Read
            // in the check's query: no round trip when none waits.
            if waits {
                match crate::enduser::member::join_waiting(&mut conn, client.row.project_id, user.id, &user.email)
                    .await?
                {
                    Waiting::Banned | Waiting::Joined { banned: true } => return Err(Error::banned()),
                    // The person's password was typed; the account may have
                    // brought one of its own along.
                    Waiting::Joined { banned: false } => attempt.project = None,
                    Waiting::None => {}
                }
            }
            let proof = Proof { attempt: Some(attempt), rehash, ..Proof::of(&user, "pwd") };
            let answer = signed_in(state, ctx, &mut conn, client, proof, env_of(ctx)).await;
            drop(guess);
            answer
        }
        PasswordOutcome::Wrong => Err(Error::invalid_credentials()),
        PasswordOutcome::TooMany => Err(Error::rate_limited()),
        PasswordOutcome::Inactive => Err(Error::banned()),
        PasswordOutcome::NotConfirmed => {
            Err(Error::new(StatusCode::BAD_REQUEST, "email_not_confirmed", "Email not confirmed"))
        }
    }
}

// ------------------------------------------------------------------ magic links and codes

/// What a code of the adapter continues (stored in the code's `flow`).
#[derive(Serialize, Deserialize)]
struct LinkFlow {
    /// Client id.
    c: String,
    /// Redirect URI.
    r: String,
    /// Environment of the redirect.
    e: String,
    /// PKCE challenge (S256), or none for an implicit link.
    #[serde(default)]
    ch: Option<String>,
    /// The user may be created.
    n: bool,
    /// The preview environment it was asked at; a code is unknown at any
    /// other address.
    #[serde(default)]
    p: Option<Uuid>,
    /// The waiting sign-up (`auth_private.challenges`) this mail confirms.
    #[serde(default)]
    s: Option<Uuid>,
    /// `recovery` for `resetPasswordForEmail`'s mail, `email_change` for
    /// one half of `updateUser({ email })`; none for the others.
    #[serde(default)]
    t: Option<String>,
    /// The address change's challenge this mail confirms.
    #[serde(default)]
    x: Option<Uuid>,
    /// Made by `generateLink`: the key's holder has it, so it is never
    /// proof. It signs in to the account of the address (`amr: admin_link`,
    /// `confirmed_by: key`) and joins nobody.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    a: bool,
}

impl LinkFlow {
    fn recovery(&self) -> bool {
        self.t.as_deref() == Some("recovery")
    }

    fn email_change(&self) -> bool {
        self.t.as_deref() == Some("email_change")
    }

    /// The `type` it is taken with ("`type` picks, the row decides"): a
    /// sign-up's with `signup` or `email`; a recovery's with `recovery` only;
    /// `signInWithOtp`'s with `email`, `magiclink` or `signup`.
    fn takes(&self, kind: &str) -> bool {
        if self.recovery() {
            return kind == "recovery";
        }
        if self.email_change() {
            return kind == "email_change";
        }
        match self.s {
            Some(_) => matches!(kind, "signup" | "email"),
            None => matches!(kind, "email" | "magiclink" | "signup" | "invite"),
        }
    }

    /// What the link's fragment says it was, and the session's `amr`.
    fn kind(&self) -> &'static str {
        if self.recovery() {
            "recovery"
        } else if self.email_change() {
            "email_change"
        } else if self.s.is_some() {
            "signup"
        } else {
            "magiclink"
        }
    }

    fn amr(&self) -> &'static str {
        if self.a {
            "admin_link"
        } else if self.recovery() {
            "recovery"
        } else {
            "otp"
        }
    }

    fn encode(&self) -> String {
        format!("{FLOW_PREFIX}{}", serde_json::to_string(self).unwrap_or_default())
    }

    fn decode(stored: &str) -> Option<Self> {
        serde_json::from_str(stored.strip_prefix(FLOW_PREFIX)?).ok()
    }

    fn env(&self) -> EnvironmentKind {
        EnvironmentKind::parse(&self.e).unwrap_or(EnvironmentKind::Production)
    }

    /// Made for the environment of this request.
    fn here(&self, ctx: &Ctx) -> bool {
        self.p == ctx.preview() && self.env() == env_of(ctx)
    }
}

#[derive(Deserialize)]
struct OtpBody {
    email: Option<String>,
    #[serde(default = "yes")]
    create_user: bool,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

const fn yes() -> bool {
    true
}

/// A PKCE challenge as supabase-js sends it: S256, base64url of 32 bytes.
fn challenge_of(b: &OtpBody) -> Result<Option<String>, Error> {
    pkce_of(b.code_challenge.as_deref(), b.code_challenge_method.as_deref())
}

/// [`challenge_of`] of any body.
fn pkce_of(challenge: Option<&str>, method: Option<&str>) -> Result<Option<String>, Error> {
    match (challenge, method) {
        (None | Some(""), _) => Ok(None),
        (Some(c), Some(m)) if m.eq_ignore_ascii_case("s256") => {
            let ok = c.len() == 43 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if ok { Ok(Some(c.to_owned())) } else { Err(Error::validation("code_challenge is not valid")) }
        }
        _ => Err(Error::validation("code_challenge_method must be s256")),
    }
}

/// `POST /auth/v1/otp?redirect_to=`: mails a code and a magic link; `{}`
/// whether or not one was sent.
async fn otp(State(state): State<AppState>, ctx: Ctx, RawQuery(raw): RawQuery, raw_body: Bytes) -> Response {
    let result = async {
        let client = client(&state, &ctx).await?;
        if !methods(&state, &ctx, &client).email_code {
            return Err(Error::new(StatusCode::BAD_REQUEST, "otp_disabled", "Signups not allowed for otp"));
        }
        let b: OtpBody = body(&raw_body)?;
        let email = b.email.as_deref().and_then(web::email).ok_or(Error::validation("Unable to validate email"))?;
        let q = query(raw.as_deref());
        let redirect = redirect_of(&ctx, &client, q.get("redirect_to").map(String::as_str))?;
        let flow = LinkFlow {
            c: client.id().to_owned(),
            r: redirect,
            e: env_of(&ctx).as_str().to_owned(),
            ch: challenge_of(&b)?,
            n: b.create_user && signup_open(&ctx, &client),
            p: ctx.preview(),
            s: None,
            t: None,
            x: None,
            a: false,
        };
        let lang = ctx.lang(None);
        let request = CodeRequest {
            code_id: Uuid::now_v7(),
            email: &email,
            purpose: Purpose::SignIn,
            flow: &flow.encode(),
            // Not bound to a browser (auth.md); no browser hash matches it.
            browser_hash: &token_hash(&new_token()?),
            // Without sign-up only an address with an account here, joined
            // or waiting, gets a code; the answer is the same (rule 6).
            allow_new: flow.n,
            link_minutes: store::CODE_MINUTES,
            project: Some(client.row.project_id),
            lang,
            app: &client.branding.app_name,
            link_path: "/auth/v1/verify",
            note: None,
        };
        // The limits count the call, also when no mail may go out, so
        // the second call answers the same for every address.
        match signin::mail_code(&state, &ctx, &request).await {
            Ok(store::CodeWritten::Limited) => Err(Error::new(
                StatusCode::TOO_MANY_REQUESTS,
                "over_email_send_rate_limit",
                "Email rate limit exceeded",
            )),
            Ok(_) => Ok(json!({})),
            Err(CodeError::Mail) => Err(Error::unavailable()),
            Err(CodeError::App(err)) => Err(err.into()),
        }
    };
    reply(result.await)
}

/// `POST /auth/v1/recover?redirect_to=` (`resetPasswordForEmail`): a
/// mailed sign-in, taken with `type: recovery` only (auth.md "Recovery").
/// It is proof: whoever uses it joins as with any mailed code, and for an
/// address whose sign-up waits it confirms the address and starts none of
/// the waiting passwords. `{}` for every address; `403 not_in_preview` at a
/// preview, whatever the address.
async fn recover(State(state): State<AppState>, ctx: Ctx, RawQuery(raw): RawQuery, raw_body: Bytes) -> Response {
    let result = async {
        let client = client(&state, &ctx).await?;
        if ctx.preview().is_some() {
            return Err(Error::new(StatusCode::FORBIDDEN, "not_in_preview", "Not available at a preview"));
        }
        if !methods(&state, &ctx, &client).password {
            return Err(Error::new(StatusCode::BAD_REQUEST, "email_provider_disabled", "Email logins are disabled"));
        }
        let b: OtpBody = body(&raw_body)?;
        let email = b.email.as_deref().and_then(web::email).ok_or(Error::validation("Unable to validate email"))?;
        let q = query(raw.as_deref());
        let redirect = redirect_of(&ctx, &client, q.get("redirect_to").map(String::as_str))?;
        match mail_reset(&state, &ctx, &client, &email, redirect, challenge_of(&b)?).await {
            Ok(store::CodeWritten::Limited) => Err(Error::new(
                StatusCode::TOO_MANY_REQUESTS,
                "over_email_send_rate_limit",
                "Email rate limit exceeded",
            )),
            Ok(_) => Ok(json!({})),
            Err(CodeError::Mail) => Err(Error::unavailable()),
            Err(CodeError::App(err)) => Err(err.into()),
        }
    };
    reply(result.await)
}

/// Whether the project offers passwords to its app (`client`).
pub(crate) fn offers_passwords(state: &AppState, ctx: &Ctx, client: &Client) -> bool {
    methods(state, ctx, client).password
}

/// Mails `email` the link to set a new password, as `resetPasswordForEmail`
/// (the console's password link too): only to an address with an account
/// of the project, under the address's limits; the link never leaves the
/// mail.
pub(crate) async fn mail_reset(
    state: &AppState,
    ctx: &Ctx,
    client: &Client,
    email: &str,
    redirect: String,
    challenge: Option<String>,
) -> Result<store::CodeWritten, CodeError> {
    let flow = LinkFlow {
        c: client.id().to_owned(),
        r: redirect,
        e: env_of(ctx).as_str().to_owned(),
        ch: challenge,
        n: false,
        p: ctx.preview(),
        s: None,
        t: Some("recovery".to_owned()),
        x: None,
        a: false,
    };
    let browser = new_token()?;
    let request = CodeRequest {
        code_id: Uuid::now_v7(),
        email,
        purpose: Purpose::Reset,
        flow: &flow.encode(),
        browser_hash: &token_hash(&browser),
        // Only an address with an account here, joined or waiting; nobody
        // else gets a mail (the call is counted all the same).
        allow_new: false,
        // A recovery link lives an hour (auth.md "Mails and their limits").
        link_minutes: 60,
        project: Some(client.row.project_id),
        lang: ctx.lang(None),
        app: &client.branding.app_name,
        link_path: "/auth/v1/verify",
        note: None,
    };
    signin::mail_code(state, ctx, &request).await
}

/// A live code of the adapter, with one attempt counted: by id (links) or
/// the newest of an address (codes).
#[derive(Deserialize)]
struct LiveCode {
    id: Uuid,
    email: String,
    code_hash: String,
    link_hash: String,
    flow: String,
}

/// One attempt at the live code `id` of the adapter (a link).
async fn attempt(conn: &mut Conn, id: Uuid) -> Result<Option<LiveCode>, Error> {
    let target = "SELECT id FROM auth_private.codes WHERE id = $1::uuid AND flow LIKE 'gotrue|%' \
                    AND consumed_at IS NULL AND expires_at > now()";
    Ok(conn.query_opt::<LiveCode>(&attempt_sql(target), params![id]).await?)
}

/// One attempt at the newest live typed code of `email` that was mailed
/// for this client, at this place (environment and preview) and for this
/// purpose (`recovery` → `password`, else `signin`): a newer code of
/// another project or purpose neither hides it nor takes its attempts. A
/// typed code lives ten minutes, whatever its link's lifetime.
/// `generated`: the codes of `generateLink` instead of the mailed ones: a
/// generated code neither ends nor hides a mailed one; each kind has its
/// own newest code and its own attempts.
async fn attempt_typed(
    conn: &mut Conn,
    ctx: &Ctx,
    client: &Client,
    (email, kind): (&str, &str),
    generated: bool,
) -> Result<Option<LiveCode>, Error> {
    // The code's own kind too (`t`), so that codes of one address for
    // different things neither hide one another nor use up each other's
    // attempts: an address change's, a recovery's, or none for a sign-in.
    let made_for = match kind {
        "email_change" | "recovery" => Some(kind),
        _ => None,
    };
    let place = json!({ "c": client.id(), "e": env_of(ctx).as_str(), "p": ctx.preview(), "t": made_for });
    let purpose = if kind == "recovery" { "password" } else { "signin" };
    // The JSON cast only where the prefix is ours: Postgres may evaluate
    // the conditions in any order.
    let target = "SELECT id FROM auth_private.codes \
                   WHERE email = $1::text AND purpose = $2::text AND flow LIKE 'gotrue|%' \
                     AND (CASE WHEN flow LIKE 'gotrue|%' THEN substr(flow, 8)::jsonb END) @> $3::jsonb \
                     AND coalesce((CASE WHEN flow LIKE 'gotrue|%' THEN substr(flow, 8)::jsonb ? 'a' END), false) \
                         = $4::boolean \
                     AND consumed_at IS NULL AND expires_at > now() AND created_at > now() - interval '10 minutes' \
                   ORDER BY created_at DESC LIMIT 1";
    Ok(conn.query_opt::<LiveCode>(&attempt_sql(target), params![email, purpose, place, generated]).await?)
}

fn attempt_sql(target: &str) -> String {
    format!(
        "UPDATE auth_private.codes SET attempts = attempts + 1 \
          WHERE id = ({target}) AND attempts < {} \
         RETURNING jsonb_build_object('id', id, 'email', email, 'code_hash', encode(code_hash, 'hex'), \
                                      'link_hash', encode(link_hash, 'hex'), 'flow', flow)",
        crate::enduser::limits::CODE_ATTEMPTS
    )
}

/// After a valid link or code: the person (created when allowed, or when
/// an account waits for the address in `project`), active. The code is
/// proof: an account of `project` that waits for the address joins them
/// ([`member::join_waiting`]).
async fn verified_user(
    state: &AppState,
    conn: &mut Conn,
    ctx: &Ctx,
    code: &LiveCode,
    flow: &LinkFlow,
    client: &Client,
) -> Result<User, Error> {
    let project = client.row.project_id;
    if !store::consume_code(conn, code.id).await? {
        return Err(Error::otp_expired());
    }
    // A generated address change proves only the side it was made for:
    // its half, as a mailed one.
    if flow.a && !flow.email_change() {
        return admin_link_user(conn, project, &code.email).await;
    }
    if flow.email_change() {
        return changed_address(state, ctx, conn, (code, flow), client).await;
    }
    // A sign-up's confirmation: outside (a typed code, a link), so the
    // account's address is confirmed and its waiting password starts, but
    // it joins no person (docs/auth-parity.md rule 2).
    if let Some(signup) = flow.s {
        // Contested: the session opens, neither password starts, and a mail
        // offers to set one; not when the link carries the PKCE challenge
        // of a sign-up of this account, whose exchange starts its own.
        let offer = store::signup_offer(conn, signup, flow.ch.as_deref()).await?;
        return match store::confirm_signup(conn, signup, project, &code.email).await? {
            Some(user) if user.active() => {
                if offer {
                    let (lang, app) = (ctx.lang(None), &client.branding.app_name);
                    crate::enduser::notices::set_a_password(state, &ctx.tenant, lang, &code.email, app);
                }
                Ok(user)
            }
            Some(_) => Err(Error::banned()),
            None => Err(Error::otp_expired()),
        };
    }
    // Whether a person may be made is asked now, not when the mail went out.
    let create = flow.n && signup_open(ctx, client);
    match store::user_by_verified_email(conn, &ctx.macs, &code.email, create, "email", Some(project)).await? {
        Some(user) if user.active() => {
            match crate::enduser::member::join_waiting(conn, project, user.id, &user.email).await? {
                Waiting::Banned | Waiting::Joined { banned: true } => Err(Error::banned()),
                _ => Ok(user),
            }
        }
        Some(_) => Err(Error::new(StatusCode::BAD_REQUEST, "user_banned", "User is banned")),
        None => Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "signup_disabled", "Signups not allowed")),
    }
}

/// A `generateLink` link or code: the account of the address in `project`,
/// never its person, so it joins nobody; its address counts as confirmed by
/// the project's key (`confirmed_by: key`, unless something stronger
/// vouched for it already).
async fn admin_link_user(conn: &mut Conn, project: Uuid, email: &str) -> Result<User, Error> {
    #[derive(Deserialize)]
    struct Found {
        holder: Uuid,
        acts: bool,
    }
    let sql = format!(
        "WITH c AS (UPDATE auth.consents c \
                       SET email_confirmed_at = coalesce(c.email_confirmed_at, now()), updated_at = now(), \
                           confirmed_by = CASE WHEN c.confirmed_by IS NULL OR c.confirmed_by = 'outside' \
                                               THEN 'key' ELSE c.confirmed_by END \
                     WHERE c.project_id = $1 AND c.email = $2 AND {consented} AND c.deleted_at IS NULL \
                    RETURNING c.*) \
         SELECT jsonb_build_object('holder', c.user_id, 'acts', {act}) FROM c",
        consented = crate::enduser::users::consented("c"),
        act = crate::enduser::users::may_act(None),
    );
    let found: Found = conn.query_opt(&sql, params![project, email]).await?.ok_or(Error::otp_expired())?;
    if !found.acts {
        return Err(Error::banned());
    }
    Ok(User {
        id: found.holder,
        email: email.to_owned(),
        email_verified: false,
        name: None,
        picture: None,
        status: "active".to_owned(),
    })
}

/// One half of `updateUser({ email })` confirmed (auth.md "`updateUser`"):
/// while the other waits, GoTrue's `200 { msg, code: "200" }`; with both,
/// the account takes the new address, confirmed outside, and leaves its
/// person, as `updateUserById` (docs/auth-parity.md). An address that a
/// person or an account here has changes nothing and nothing merges; the
/// answer is the same as while the other half waits.
async fn changed_address(
    state: &AppState,
    ctx: &Ctx,
    conn: &mut Conn,
    (code, flow): (&LiveCode, &LinkFlow),
    client: &Client,
) -> Result<User, Error> {
    let project = client.row.project_id;
    let id = flow.x.ok_or(Error::otp_expired())?;
    let half = store::confirm_change_half(conn, id, &code.email, project, flow.a).await?.ok_or(Error::otp_expired())?;
    let waits = || {
        let msg = "Confirmation link accepted. Please proceed to confirm link sent to the other email";
        Error::new(StatusCode::OK, "200", msg)
    };
    if half.banned {
        return Err(Error::banned());
    }
    if !half.ready {
        return Err(waits());
    }
    // A taken address: nothing changes and nothing merges; the answer is the
    // same, and the address hears why.
    let taken = || {
        let app = &client.branding.app_name;
        crate::enduser::notices::address_taken(state, &ctx.tenant, ctx.lang(None), &half.new_email, app);
        waits()
    };
    // A change by the key's generateLink counts only this project's
    // accounts and mails nobody: an answer that differed for an address
    // with a person would tell the key's holder that there is one (rule 6).
    // The account takes the address and leaves its person; nothing merges.
    if flow.a {
        if store::address_taken_here(conn, project, &half.new_email).await? {
            return Err(waits());
        }
    } else if store::address_taken(conn, project, &half.new_email).await? {
        return Err(taken());
    }
    // The leave commits with the address it is for: a change that fails
    // (another account took the address meanwhile) leaves the account with
    // its person.
    let holder = match crate::enduser::member::leave_open(conn, project, half.holder).await? {
        crate::enduser::member::Left::Holder(holder) => holder,
        crate::enduser::member::Left::Kept => half.holder,
        crate::enduser::member::Left::NoAccount => return Err(Error::otp_expired()),
    };
    let confirmed_by = if half.new_by_key { "key" } else { "outside" };
    match store::take_address(conn, project, holder, (&half.new_email, confirmed_by), client.id()).await {
        Ok(true) => conn.commit().await?,
        Ok(false) => {
            conn.rollback().await?;
            return Err(if flow.a { waits() } else { taken() });
        }
        Err(err) => {
            conn.rollback().await.ok();
            return Err(err.into());
        }
    }
    tracing::info!(%project, "an account took a new address");
    if let Some(old) = half.old_email.as_deref().filter(|old| *old != half.new_email) {
        let app = &client.branding.app_name;
        crate::enduser::notices::address_changed(state, &ctx.tenant, ctx.lang(None), old, app);
    }
    Ok(User {
        id: holder,
        email: half.new_email,
        email_verified: false,
        name: None,
        picture: None,
        status: "active".to_owned(),
    })
}

#[derive(Deserialize)]
struct VerifyBody {
    email: Option<String>,
    token: Option<String>,
    /// The mailed link's `token` (`verifyOtp({ token_hash, type })`).
    token_hash: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
}

/// `{ token_hash, type }`, nothing else (auth.md "`POST /verify`"): an address or a code beside the token does not pick
/// another account or flow. The client's `gotrue_meta_security` is no field of the request. Only names are read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenHashAlone {
    #[serde(rename = "token_hash")]
    _token_hash: IgnoredAny,
    #[serde(default, rename = "type")]
    _kind: IgnoredAny,
    #[serde(default, rename = "gotrue_meta_security")]
    _security: IgnoredAny,
}

/// `POST /auth/v1/verify` `{ email, token, type }`: the 6-digit code; or
/// `{ token_hash, type }`: the mailed link's token, which needs no PKCE
/// verifier and is then a confirmation outside (auth.md "`token_hash`").
async fn verify_otp(State(state): State<AppState>, ctx: Ctx, raw_body: Bytes) -> Response {
    let result = async {
        let client = client(&state, &ctx).await?;
        let b: VerifyBody = body(&raw_body)?;
        if !matches!(b.kind.as_deref(), Some("email" | "magiclink" | "signup" | "invite" | "recovery" | "email_change"))
        {
            return Err(Error::validation("Only email codes are supported"));
        }
        if let Some(token_hash) = b.token_hash.as_deref() {
            if serde_json::from_slice::<TokenHashAlone>(&raw_body).is_err() {
                return Err(Error::validation("token_hash is sent with type and nothing else"));
            }
            return by_token_hash(&state, &ctx, &client, token_hash, b.kind.as_deref().unwrap_or("")).await;
        }
        let email = b.email.as_deref().and_then(web::email).ok_or(Error::otp_expired())?;
        let code = b.token.as_deref().map(str::trim).unwrap_or("");
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::otp_expired());
        }
        let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
        let kind = b.kind.as_deref().unwrap_or("");
        // The newest mailed code and the newest generated one are both
        // tried, and a wrong code counts for both.
        let mailed = attempt_typed(&mut conn, &ctx, &client, (&email, kind), false).await?;
        let generated = attempt_typed(&mut conn, &ctx, &client, (&email, kind), true).await?;
        let fits = |live: &LiveCode| {
            let expected = HEXLOWER.encode(&ctx.macs.code_hash(live.id, code));
            bool::from(expected.as_bytes().ct_eq(live.code_hash.as_bytes()))
        };
        let live = match (mailed, generated) {
            (Some(m), _) if fits(&m) => m,
            (_, Some(g)) if fits(&g) => g,
            _ => return Err(Error::otp_expired()),
        };
        let flow =
            LinkFlow::decode(&live.flow).filter(|f| f.c == client.id() && f.here(&ctx)).ok_or(Error::otp_expired())?;
        if !flow.takes(b.kind.as_deref().unwrap_or("")) {
            return Err(Error::otp_expired());
        }
        let user = verified_user(&state, &mut conn, &ctx, &live, &flow, &client).await?;
        let proof = Proof::of(&user, flow.amr());
        signed_in(&state, &ctx, &mut conn, &client, proof, flow.env()).await
    };
    reply(result.await)
}

/// `verifyOtp({ token_hash, type })`: the link's token, used up as the link
/// page's form uses it, for this host's project only. No PKCE: outside.
async fn by_token_hash(state: &AppState, ctx: &Ctx, client: &Client, token: &str, kind: &str) -> Result<Value, Error> {
    let (code_id, secret) = signin::parse_link(token).ok_or(Error::otp_expired())?;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let live = attempt(&mut conn, code_id).await?.ok_or(Error::otp_expired())?;
    let expected = HEXLOWER.encode(&sha256(&secret));
    if !bool::from(expected.as_bytes().ct_eq(live.link_hash.as_bytes())) {
        return Err(Error::otp_expired());
    }
    let flow = LinkFlow::decode(&live.flow)
        .filter(|f| f.c == client.id() && f.here(ctx) && f.takes(kind))
        .ok_or(Error::otp_expired())?;
    let user = verified_user(state, &mut conn, ctx, &live, &flow, client).await?;
    let proof = Proof::of(&user, flow.amr());
    signed_in(state, ctx, &mut conn, client, proof, flow.env()).await
}

/// `GET /auth/v1/verify?token=…`: asks before using the link, so a mail
/// scanner that follows links does not burn it.
async fn link_page(State(state): State<AppState>, ctx: Ctx, RawQuery(raw): RawQuery) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let lang = ctx.lang(None);
    let q = query(raw.as_deref());
    let Some(link_token) = q.get("token").filter(|t| signin::parse_link(t).is_some()) else {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadCode);
    };
    // The form's POST ends in a redirect to the app: its origin goes into
    // `form-action` (read only: the link is not used here).
    let mut targets = Vec::new();
    if let Some((code_id, _)) = signin::parse_link(link_token)
        && let Ok(mut conn) = connect(&state, ctx.tenant.workspace_id).await
        && let Ok(Some(stored)) = store::code_flow(&mut conn, code_id).await
        && let Some(origin) = LinkFlow::decode(&stored).and_then(|f| crate::enduser::pages::form_target(&f.r))
    {
        targets.push(origin);
    }
    let mut page = ctx.page(lang);
    page.same_origin_referrer();
    let title = page.t(T::LinkTitle);
    let ask = page.t(T::LinkAsk);
    page.h1(title).p(ask);
    // No cookie on the API host: the POST is checked by its `Origin`.
    let prefix = ctx.api.as_ref().map_or("", |api| api.prefix.as_str());
    page.form(&format!("{prefix}/auth/v1/verify/link"), "", &[("token", link_token)]);
    page.button(page.t(T::Continue), None, false);
    page.end_form();
    let mut response = html_to(StatusCode::OK, page.render(title, &ctx.brand(None)), &targets);
    response.headers_mut().insert(http::header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    response
}

/// `POST /auth/v1/verify/link`: uses the link and sends the browser to the
/// app, with `?code=` (PKCE) or the tokens in the fragment (implicit).
async fn link(State(state): State<AppState>, ctx: Ctx, raw_body: Bytes) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let lang = ctx.lang(None);
    let Some(form) = web::form(&ctx.headers, &raw_body) else {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadRequest);
    };
    if !same_origin(&ctx) {
        return message_page(&ctx, None, lang, StatusCode::FORBIDDEN, T::Expired);
    }
    let bad = |status| message_page(&ctx, None, lang, status, T::BadCode);
    let Some((code_id, secret)) = form.get("token").and_then(|t| signin::parse_link(t)) else {
        return bad(StatusCode::UNAUTHORIZED);
    };
    let result = async {
        let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
        let live = attempt(&mut conn, code_id).await?.ok_or(Error::otp_expired())?;
        let expected = HEXLOWER.encode(&sha256(&secret));
        if !bool::from(expected.as_bytes().ct_eq(live.link_hash.as_bytes())) {
            return Err(Error::otp_expired());
        }
        let flow = LinkFlow::decode(&live.flow).filter(|f| f.here(&ctx)).ok_or(Error::otp_expired())?;
        let client = web::client_of(&state, &ctx, &flow.c).await?.ok_or(Error::otp_expired())?;
        // The host's project only; and it may have dropped the URI since
        // the mail was sent.
        let ours = ctx.api.as_ref().is_some_and(|api| api.project.project_id == client.row.project_id);
        if !ours || !client.redirect_in(&flow.r, ctx.preview()) {
            return Err(Error::otp_expired());
        }
        let user = verified_user(&state, &mut conn, &ctx, &live, &flow, &client).await?;
        let end = AppEnd {
            redirect: &flow.r,
            back_to: &flow.r,
            challenge: flow.ch.as_deref(),
            way: flow.amr().into(),
            provider_tokens: None,
        };
        app_end(&state, &ctx, &mut conn, &client, &user, &end, Some(flow.kind())).await
    };
    match result.await {
        Ok(location) => web::to_app(&ctx, lang, &location, &[]),
        Err(err) if err.status == StatusCode::SERVICE_UNAVAILABLE || err.status.is_server_error() => {
            failure_page(&ctx, lang, AppError::overloaded())
        }
        Err(err) if err.code == "200" => message_page(&ctx, None, lang, StatusCode::OK, T::ConfirmOther),
        Err(err) if err.code == "user_banned" || err.code == "signup_disabled" => {
            message_page(&ctx, None, lang, StatusCode::FORBIDDEN, T::CannotSignIn)
        }
        Err(_) => bad(StatusCode::UNAUTHORIZED),
    }
}

/// Where a sign-in that left the app ends at it: A4's mailed links and
/// A6's providers.
pub(crate) struct AppEnd<'a> {
    /// The redirect URI the code is bound to.
    pub redirect: &'a str,
    /// Where the browser goes: the same, with what the app added that the
    /// comparison left out (`sb_flow_id`).
    pub back_to: &'a str,
    /// The app's S256 challenge: a code in the query; else the tokens in
    /// the fragment.
    pub challenge: Option<&'a str>,
    pub way: Way<'a>,
    /// The provider's tokens for the app (`app_tokens`): kept sealed with
    /// the code until the exchange, or in the fragment.
    pub provider_tokens: Option<&'a crate::enduser::provider::ProviderTokens>,
}

/// Opens the session of `user` for the app of `ctx` (an API host's) and
/// gives the address of its end: `?code=` for PKCE, else
/// `#access_token=…&type=<kind>`.
pub(crate) async fn app_end(
    state: &AppState,
    ctx: &Ctx,
    conn: &mut Conn,
    client: &Client,
    user: &User,
    end: &AppEnd<'_>,
    kind: Option<&str>,
) -> Result<String, Error> {
    let location = match end.challenge {
        Some(challenge) => {
            let code = open(ctx, conn, client, user, end.way, env_of(ctx), end.redirect, challenge).await?;
            if let Some(tokens) = end.provider_tokens {
                let code_hash = ctx.bound_hash(&code);
                let plain = serde_json::to_vec(tokens).map_err(AppError::internal)?;
                let sealed = state.keyring.seal(&plain, provider_tokens_aad(ctx, &code_hash))?;
                store::keep_provider_tokens(conn, client.row.project_id, &code_hash, &sealed.key_id, &sealed.blob)
                    .await?;
            }
            web::redirect_with(end.back_to, &[("code", &code)])
        }
        None => {
            let proof = Proof::of(user, end.way);
            let mut session = signed_in(state, ctx, conn, client, proof, env_of(ctx)).await?;
            if let Some(tokens) = end.provider_tokens {
                with_provider_tokens(&mut session, tokens);
            }
            implicit_location(end.back_to, &session, kind)
        }
    };
    location.ok_or(Error::otp_expired())
}

/// What the provider's tokens kept with a code are sealed to: the code.
fn provider_tokens_aad<'a>(ctx: &Ctx, code_hash: &'a str) -> crate::crypto::Aad<'a> {
    crate::crypto::Aad::AuthProviderTokens { workspace_id: ctx.tenant.workspace_id, code_hash }
}

/// GoTrue's `provider_token` and `provider_refresh_token` of a session.
fn with_provider_tokens(session: &mut Value, tokens: &crate::enduser::provider::ProviderTokens) {
    if let Some(map) = session.as_object_mut() {
        if let Some(access) = &tokens.access {
            map.insert("provider_token".to_owned(), Value::String(access.clone()));
        }
        if let Some(refresh) = &tokens.refresh {
            map.insert("provider_refresh_token".to_owned(), Value::String(refresh.clone()));
        }
    }
}

/// The provider's tokens that came with a redeemed code, opened once.
fn opened_provider_tokens(
    state: &AppState,
    ctx: &Ctx,
    code: &str,
    sealed: &store::SealedTokens,
) -> Result<crate::enduser::provider::ProviderTokens, Error> {
    let code_hash = ctx.bound_hash(code);
    let blob =
        data_encoding::BASE64.decode(sealed.sealed.replace(['\n', '\r'], "").as_bytes()).map_err(AppError::internal)?;
    let opened = state.keyring.open(&sealed.key_id, &blob, provider_tokens_aad(ctx, &code_hash))?;
    Ok(serde_json::from_slice(&opened).map_err(AppError::internal)?)
}

/// An error for the app at `redirect`, in the query and in the fragment,
/// as auth-js reads both: `error`, `error_code` when there is one, and
/// `error_description`. Every value is ours, never a provider's text.
pub(crate) fn error_location(redirect: &str, error: &str, code: Option<&str>, description: &str) -> Option<String> {
    let mut url = url::Url::parse(redirect).ok()?;
    let mut pairs = vec![("error", error)];
    if let Some(code) = code {
        pairs.push(("error_code", code));
    }
    pairs.push(("error_description", description));
    url.query_pairs_mut().extend_pairs(pairs.iter().copied());
    let fragment = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs.iter().copied()).finish();
    url.set_fragment(Some(&fragment));
    Some(url.into())
}

/// A form POST of this host's own page. No cookie exists here, so this is
/// what keeps another site from using a link of its own in the user's
/// browser. `Sec-Fetch-Site` decides when the browser sends it (with
/// `no-referrer` a browser sends `Origin: null` even to its own origin);
/// only without it is `Origin` compared, which the page's `same-origin`
/// referrer policy makes real in older browsers. Neither header: refused.
fn same_origin(ctx: &Ctx) -> bool {
    let header = |name: &str| ctx.headers.get(name).and_then(|v| v.to_str().ok());
    if let Some(site) = header("sec-fetch-site") {
        return site == "same-origin";
    }
    header("origin").is_some_and(|origin| origin_of(ctx.base()).as_deref() == Some(origin))
}

/// `redirect_to#access_token=…` as GoTrue's implicit links answer; `type`
/// names a mailed link's kind, a provider's end has none.
fn implicit_location(redirect: &str, session: &Value, kind: Option<&str>) -> Option<String> {
    let mut url = url::Url::parse(redirect).ok()?;
    let text = |name: &str| match &session[name] {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let mut fragment = url::form_urlencoded::Serializer::new(String::new());
    fragment
        .append_pair("access_token", &text("access_token"))
        .append_pair("expires_at", &text("expires_at"))
        .append_pair("expires_in", &text("expires_in"))
        .append_pair("refresh_token", &text("refresh_token"))
        .append_pair("token_type", "bearer");
    for name in ["provider_token", "provider_refresh_token"] {
        if let Some(Value::String(value)) = session.get(name) {
            fragment.append_pair(name, value);
        }
    }
    if let Some(kind) = kind {
        fragment.append_pair("type", kind);
    }
    let fragment = fragment.finish();
    url.set_fragment(Some(&fragment));
    Some(url.into())
}

// ------------------------------------------------------------------ /user, /logout, keys

/// The access token of the request, of the `apikey`'s project.
async fn bearer(state: &AppState, ctx: &Ctx) -> Result<(Arc<Client>, token::AccessToken), Error> {
    let client = client(state, ctx).await?;
    let token = token::access_token(state, ctx).await?.ok_or(Error::bad_jwt())?;
    if token.client_id != client.id() {
        return Err(Error::bad_jwt());
    }
    Ok((client, token))
}

/// `GET /auth/v1/user`: the user, while the token's session lasts.
async fn user(State(state): State<AppState>, ctx: Ctx) -> Response {
    let result = async {
        let (client, token) = bearer(&state, &ctx).await?;
        let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
        let preview = ctx.preview().is_some();
        match store::gotrue_user(&mut conn, token.user_id, token.session_id, client.row.project_id, preview).await? {
            Some(found) if found.banned => Err(Error::banned_bearer()),
            Some(found) => Ok(found),
            None => Err(Error::session_not_found()),
        }
    };
    match result.await {
        Ok(found) => answer(StatusCode::OK, &found.user()),
        Err(err) => err.into_response(),
    }
}

/// `POST /auth/v1/logout?scope=local|global|others`, inside the project:
/// `local` ends the token's session; `global` revokes the user's refresh
/// tokens of this project and ends the sessions that held them and no other
/// project's; `others` the same except the token's session.
/// One statement for the three scopes: the refresh tokens of the account in
/// this project that go (`local`: the token's session's, `others`: all but
/// those, `global`: all; `$5` = `preview` keeps it to previews' tokens),
/// then the sessions that no other token hangs on: the token's own one
/// (`local`, `global`) and those that lost one. A session that another
/// project's or production's token hangs on stays.
/// `$1` is the token's `sub`, the account's id; the rows hold the person's.
/// It returns what it ended ([`crate::enduser::ended`]).
fn sign_out_sql() -> String {
    sign_out_sql_if("true")
}

/// What stands before any of these sign-outs in its run
/// ([`crate::enduser::ended::held_sql`]): `$1` the account's id, `$2` the
/// project, `$3` = `preview` for previews' tokens only.
pub(crate) fn sign_out_held_sql() -> String {
    let person = crate::enduser::users::person_of("$2::uuid", "$1::uuid");
    crate::enduser::ended::held_sql(&format!(
        "user_id = {person} AND project_id = $2::uuid AND ($3::text IS NULL OR env = $3::text)"
    ))
}

/// [`sign_out_sql`] that ends nothing unless `guard` (SQL) holds.
fn sign_out_sql_if(guard: &str) -> String {
    sign_out_sql_of(guard, "true")
}

/// [`sign_out_sql`] that ends this project's refresh tokens and the
/// sessions of this project only; a workspace session (`project_id` null,
/// the person's single sign-on) stays, whatever hung on it. For a project's
/// key (`updateUserById`): a leaked one reaches no other project. And for a
/// preview's address: its code holds what its visitors' sessions gave it,
/// and must not sign them out of production.
pub(crate) fn project_sign_out_sql() -> String {
    sign_out_sql_of("true", "s.project_id = $2::uuid")
}

fn sign_out_sql_of(guard: &str, sessions: &str) -> String {
    format!(
        "WITH who AS (SELECT {person} AS user_id), \
              gone AS (DELETE FROM auth_private.refresh_tokens \
                        WHERE {guard} AND user_id = (SELECT user_id FROM who) AND project_id = $2::uuid \
                          AND ($5::text IS NULL OR env = $5::text) \
                          AND CASE $4::text WHEN 'local' THEN session_id = $3::uuid \
                                            WHEN 'others' THEN session_id <> $3::uuid ELSE true END \
                        RETURNING id, session_id), \
              ended AS (DELETE FROM auth_private.sessions s \
                         WHERE s.user_id = (SELECT user_id FROM who) AND {sessions} \
                           AND (s.id IN (SELECT session_id FROM gone) OR ($4::text <> 'others' AND s.id = $3::uuid)) \
                           AND NOT EXISTS (SELECT 1 FROM auth_private.refresh_tokens t \
                                            WHERE t.session_id = s.id AND t.id NOT IN (SELECT id FROM gone)) \
                        RETURNING s.id, s.project_id) \
         SELECT {session} FROM ended e \
         UNION ALL \
         SELECT DISTINCT {token} FROM gone g WHERE g.session_id NOT IN (SELECT id FROM ended) LIMIT {told}",
        person = crate::enduser::users::person_of("$2::uuid", "$1::uuid"),
        told = crate::enduser::ended::TOLD_MAX,
        session = crate::enduser::ended::ended_row("e.id", "e.project_id", "NULL"),
        // Not the tokens' own kind: at production's address both ended.
        token = crate::enduser::ended::ended_row("g.session_id", "$2::uuid", "$5::text"),
    )
}

async fn logout(State(state): State<AppState>, ctx: Ctx, RawQuery(raw): RawQuery) -> Response {
    let result = async {
        let (client, token) = bearer(&state, &ctx).await?;
        let scope = query(raw.as_deref()).remove("scope").unwrap_or_else(|| "global".to_owned());
        let (user, project, sid) = (token.user_id, client.row.project_id, token.session_id);
        if !matches!(scope.as_str(), "local" | "global" | "others") {
            return Err(Error::validation("scope must be local, global or others"));
        }
        // Below a preview's path only previews' tokens go, and no single
        // sign-on; production's scopes reach the previews' too.
        let (sql, env) = match ctx.preview() {
            Some(_) => (project_sign_out_sql(), Some("preview")),
            None => (sign_out_sql(), None),
        };
        let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
        let results = conn
            .run(&[
                statement(&sign_out_held_sql(), params![user, project, env]),
                statement(&sql, params![user, project, sid, scope, env]),
            ])
            .await?;
        drop(conn);
        Ended::of(results.last())?.tell(&state, ctx.tenant.workspace_id).await;
        Ok(())
    };
    done(result.await)
}

/// `GET /auth/v1/.well-known/jwks.json`: the public keys of the address:
/// the project's production keys, or at a preview's the previews' key.
async fn jwks(State(state): State<AppState>, ctx: Ctx) -> Response {
    match ctx.keys(&state).await {
        Ok(keys) => {
            let mut response = (StatusCode::OK, axum::Json(keys.jwks())).into_response();
            response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=600"));
            response
        }
        Err(err) => err.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_flows_round_trip_and_stay_apart_from_the_pages() {
        let flow = LinkFlow {
            c: "abcdefghij".into(),
            r: "https://app.example.test/auth/callback".into(),
            e: "preview".into(),
            ch: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
            n: true,
            p: Some(Uuid::now_v7()),
            s: None,
            t: None,
            x: None,
            a: false,
        };
        let stored = flow.encode();
        assert!(stored.starts_with(FLOW_PREFIX));
        let back = LinkFlow::decode(&stored).expect("decodes");
        assert_eq!(back.env(), EnvironmentKind::Preview);
        assert_eq!(back.ch.as_deref(), flow.ch.as_deref());
        // A page code's flow is `<intent>|<sealed flow>`.
        assert!(LinkFlow::decode("signin|abc").is_none());
    }

    #[test]
    fn challenges_are_s256_only() {
        let with = |c: Option<&str>, m: Option<&str>| OtpBody {
            email: None,
            create_user: true,
            code_challenge: c.map(str::to_owned),
            code_challenge_method: m.map(str::to_owned),
        };
        let good = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(challenge_of(&with(None, None)).ok().flatten(), None);
        assert_eq!(challenge_of(&with(Some(good), Some("s256"))).ok().flatten().as_deref(), Some(good));
        assert!(challenge_of(&with(Some(good), Some("plain"))).is_err());
        assert!(challenge_of(&with(Some("short"), Some("S256"))).is_err());
    }

    #[test]
    fn implicit_links_put_the_tokens_in_the_fragment() {
        let session = json!({ "access_token": "a.b.c", "expires_at": 1700000600, "expires_in": 600,
                              "refresh_token": "r-1", "token_type": "bearer" });
        let location =
            implicit_location("https://app.example.test/auth/callback?x=1", &session, Some("magiclink")).expect("url");
        let url = url::Url::parse(&location).expect("parses");
        assert_eq!(url.query(), Some("x=1"));
        let fragment: HashMap<String, String> =
            url::form_urlencoded::parse(url.fragment().unwrap_or("").as_bytes()).into_owned().collect();
        assert_eq!(fragment["access_token"], "a.b.c");
        assert_eq!(fragment["expires_in"], "600");
        assert_eq!(fragment["type"], "magiclink");
    }
}
