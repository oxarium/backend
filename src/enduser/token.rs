//! `POST /token` (authorization code with PKCE, refresh token with
//! rotation), `GET|POST /userinfo`, `POST /revoke` (RFC 7009) and the
//! discovery document (auth.md "Endpoints", "Tokens"): on a project's API
//! host with that project's issuer, below `/auth/v1/oauth` ("The hosted
//! sign-in with the project's issuer"); on the sign-in host with the
//! workspace's, until 0.1.0.
//!
//! Codes and refresh tokens are 256-bit random values stored as SHA-256;
//! PKCE verifiers, secret keys and stored hashes are compared in constant
//! time. Every failure answers after the same minimum delay, so
//! `invalid_client` and `invalid_grant` look alike in timing.

use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use http::header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde::Serialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::{Aad, looks_like_secret_key, sha256};
use crate::domain::EnvironmentKind;
use crate::enduser::flow::{is_token, new_token};
use crate::enduser::keys::{KeySet, claims_valid};
use crate::enduser::moved::Theirs;
use crate::enduser::profile::{Factor, Fields, Metadata, Method};
use crate::enduser::runtime::NotBefore;
use crate::enduser::store::{self, Granted, NewRefresh, Redeemed};
use crate::enduser::web::{self, Ctx};
use crate::enduser::{browser_key, connect, limit_tripped};
use crate::error::AppError;
use crate::repo::enduser::SecretKeyOwner;
use crate::state::AppState;

/// ID and access tokens live 10 minutes (auth.md "Tokens").
pub const TOKEN_TTL_S: i64 = 600;
/// A refresh token used again within this long of its rotation gets the
/// same answer as its first use.
pub const REFRESH_GRACE_S: f64 = 30.0;
/// Failures answer no sooner than this after the request arrived.
const FAILURE_FLOOR: Duration = Duration::from_millis(250);
const CACHE: &str = "public, max-age=600";

/// An OAuth error answer (RFC 6749 5.2).
/// [`OAuthError::banned`]'s description.
const BANNED: &str = "the account may not sign in";

pub struct OAuthError {
    status: StatusCode,
    error: &'static str,
    description: &'static str,
    basic: bool,
}

impl OAuthError {
    fn new(status: StatusCode, error: &'static str, description: &'static str) -> Self {
        Self { status, error, description, basic: false }
    }

    fn invalid_grant() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_grant", "the code or token is not valid")
    }

    /// A valid refresh token of an account that may not sign in (a ban of
    /// the person or of the token's project).
    fn banned() -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_grant", BANNED)
    }

    /// Whether this is [`OAuthError::banned`]: GoTrue says `user_banned`.
    pub fn is_banned(&self) -> bool {
        self.description == BANNED
    }

    fn invalid_client() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed")
    }

    fn invalid_request(description: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", description)
    }

    fn unavailable() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "try again in a moment")
    }
}

impl OAuthError {
    /// The status and RFC 6749 error code, for adapters that answer in
    /// another shape.
    pub(crate) fn parts(&self) -> (StatusCode, &'static str) {
        (self.status, self.error)
    }
}

impl From<AppError> for OAuthError {
    fn from(err: AppError) -> Self {
        match err.status() {
            StatusCode::TOO_MANY_REQUESTS => Self::new(StatusCode::TOO_MANY_REQUESTS, "slow_down", "too many requests"),
            StatusCode::INTERNAL_SERVER_ERROR => {
                tracing::error!(error = %err, "token endpoint failed");
                Self::unavailable()
            }
            _ => Self::unavailable(),
        }
    }
}

impl From<crate::wsdb::DbError> for OAuthError {
    fn from(err: crate::wsdb::DbError) -> Self {
        AppError::from(err).into()
    }
}

impl IntoResponse for OAuthError {
    fn into_response(self) -> Response {
        let mut response =
            (self.status, Json(json!({ "error": self.error, "error_description": self.description }))).into_response();
        response.extensions_mut().insert(crate::http::middleware::ProtocolError);
        let headers = response.headers_mut();
        no_store(headers);
        if self.basic {
            headers.insert(WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"oxarium\""));
        }
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            headers.insert(http::header::RETRY_AFTER, HeaderValue::from_static("2"));
        }
        response
    }
}

fn no_store(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

// ------------------------------------------------------------------ discovery

/// `GET /.well-known/openid-configuration`: only what the runtime serves.
/// The pages and the cookie of the single sign-on are the sign-in host's,
/// whichever address the document is read at; a preview's document names the
/// preview there (RFC 6749 3.1: a client keeps that query).
pub async fn discovery(ctx: Ctx) -> Response {
    let (pages, issuer) = (&ctx.tenant.issuer, ctx.issuer());
    let (authorize, calls) = match &ctx.api {
        Some(api) => {
            let named = api.preview.as_ref().map(|(_, name)| format!("?preview={name}")).unwrap_or_default();
            (format!("/oauth/authorize{named}"), format!("{issuer}/oauth"))
        }
        None => ("/authorize".to_owned(), issuer.to_owned()),
    };
    let doc = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{pages}{authorize}"),
        "token_endpoint": format!("{calls}/token"),
        "userinfo_endpoint": format!("{calls}/userinfo"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "revocation_endpoint": format!("{calls}/revoke"),
        "end_session_endpoint": format!("{pages}/logout"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": crate::enduser::authorize::SCOPES,
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "prompt_values_supported": ["none", "login", "consent"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "amr", "sid", "email",
                             "email_verified", "name", "picture"],
        "ui_locales_supported": ["en", "id"],
        "authorization_response_iss_parameter_supported": true,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "claims_parameter_supported": false,
    });
    let mut response = (StatusCode::OK, Json(doc)).into_response();
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static(CACHE));
    response
}

// ------------------------------------------------------------------ minting

/// `aud` of the access tokens of a project's API host (GoTrue's).
pub const API_AUDIENCE: &str = "authenticated";

/// The `aal` claim of a chain that passed a second step, and of any other.
pub const AAL2: &str = "aal2";
pub const AAL1: &str = "aal1";

/// Whether `scope` names `one`.
fn has(scope: &str, one: &str) -> bool {
    scope.split(' ').any(|s| s == one)
}

/// The claims of an access token. Policies and backends written for GoTrue
/// read those from `role` on: the level, the methods with their times, the
/// second step, the address and number, and both metadata objects of the
/// account.
#[derive(Serialize)]
struct AccessClaims<'a> {
    iss: &'a str,
    sub: Uuid,
    aud: &'a str,
    client_id: &'a str,
    sid: Uuid,
    scope: &'a str,
    env: &'a str,
    iat: i64,
    exp: i64,
    jti: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    attrs: Option<&'a Metadata>,
    role: &'static str,
    aal: &'a str,
    amr: Vec<Method<'a>>,
    /// The account's second step, for policies that ask for `aal2` only from those who have one.
    #[serde(skip_serializing_if = "Option::is_none")]
    factors: Option<Vec<Factor<'a>>>,
    session_id: Uuid,
    email: &'a str,
    phone: &'a str,
    is_anonymous: bool,
    app_metadata: Fields<'a>,
    user_metadata: Fields<'a>,
}

/// The claims of an ID token (OpenID Connect Core 1.0, section 2).
#[derive(Serialize)]
struct IdClaims<'a> {
    iss: &'a str,
    sub: Uuid,
    aud: &'a str,
    iat: i64,
    exp: i64,
    auth_time: i64,
    aal: &'static str,
    amr: Vec<&'a str>,
    sid: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<&'a str>,
    #[serde(flatten)]
    person: PersonClaims<'a>,
}

/// The standard claims about the person that a scope releases (section
/// 5.4): `email` the address, `profile` the name and the picture, `null`
/// when there is none.
#[derive(Serialize)]
struct PersonClaims<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<Option<&'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    picture: Option<Option<&'a str>>,
}

impl<'a> PersonClaims<'a> {
    fn new(
        scope: &str,
        (email, verified): (&'a str, bool),
        name: &'a Option<String>,
        picture: &'a Option<String>,
    ) -> Self {
        let (with_email, with_profile) = (has(scope, "email"), has(scope, "profile"));
        Self {
            email: with_email.then_some(email),
            email_verified: with_email.then_some(verified),
            name: with_profile.then_some(name.as_deref()),
            picture: with_profile.then_some(picture.as_deref()),
        }
    }
}

/// The tokens of one answer.
pub(crate) fn mint(
    keys: &KeySet,
    ctx: &Ctx,
    g: &Granted,
    nonce: Option<&str>,
    refresh_token: Option<&str>,
) -> Result<Value, AppError> {
    let iat = OffsetDateTime::now_utc().unix_timestamp();
    let exp = iat + TOKEN_TTL_S;
    let (account, scope) = (&g.profile, g.scope.as_str());
    let email = account.email();
    let mut access = AccessClaims {
        iss: ctx.issuer(),
        sub: account.id,
        // On the project's API host GoTrue's audience, the same for everyone;
        // `client_id` still names the project.
        aud: if ctx.api.is_some() { API_AUDIENCE } else { &g.client_id },
        client_id: &g.client_id,
        sid: g.session_id,
        scope,
        env: &g.env,
        iat,
        exp,
        jti: Uuid::now_v7(),
        attrs: has(scope, "attributes").then_some(&g.attrs.0),
        role: "authenticated",
        aal: g.aal(),
        amr: g.methods(),
        factors: account.second_step()?,
        session_id: g.session_id,
        // The address and number only with the `email` scope (an OIDC client
        // may not have asked for it; a GoTrue client always has it).
        email: if has(scope, "email") { email } else { "" },
        phone: if has(scope, "email") { account.phone() } else { "" },
        is_anonymous: account.is_anonymous,
        app_metadata: account.app_metadata(Some(&g.way)),
        user_metadata: account.user_metadata(),
    };
    let mut claims = serde_json::to_vec(&access).map_err(AppError::internal)?;
    if keys.signer.token_len(claims.len()) > TOKEN_MAX_BYTES {
        // Only user_metadata may go (the user writes it; no basis for
        // access). app_metadata is never cut: a missing key would read
        // as "allowed".
        access.user_metadata = Fields::new();
        claims = serde_json::to_vec(&access).map_err(AppError::internal)?;
    }
    let id = IdClaims {
        iss: ctx.issuer(),
        sub: account.id,
        aud: &g.client_id,
        iat,
        exp,
        auth_time: g.way.auth_time.unix_timestamp(),
        aal: g.aal(),
        amr: g.references(),
        sid: g.session_id,
        nonce,
        // The workspace's issuer and key are the same for a preview.
        env: ctx.api.is_none().then_some(&g.env),
        // The account's address and its confirmation, as in the access token.
        person: PersonClaims::new(scope, (email, account.confirmed()), &account.name, &account.picture),
    };
    let mut answer = json!({
        "access_token": keys.signer.sign_json(&claims)?,
        "token_type": "Bearer",
        "expires_in": TOKEN_TTL_S,
        "id_token": keys.signer.sign(&id)?,
        "scope": scope,
    });
    if let Some(refresh) = refresh_token {
        answer["refresh_token"] = json!(refresh);
    }
    Ok(answer)
}

/// The longest access token (docs/auth-parity.md section 6).
pub const TOKEN_MAX_BYTES: usize = 4096;

/// What a user's own `user_metadata` may hold, as compact JSON (auth.md
/// "`updateUser`"); past it a write is refused (`422 validation_failed`),
/// unless the account had more ([`user_metadata_may_become`]).
/// The token carries it only while the whole token fits
/// [`TOKEN_MAX_BYTES`] (`mint`), and `{}` otherwise.
pub const USER_METADATA_MAX_BYTES: usize = 16 * 1024;

/// Whether `metadata` is within [`USER_METADATA_MAX_BYTES`].
/// Every write of `user_metadata` by the user asks it: sign-up, anonymous
/// sign-in, `updateUser`.
pub fn user_metadata_fits(metadata: &Value) -> bool {
    metadata.to_string().len() <= USER_METADATA_MAX_BYTES
}

/// Whether an account's `user_metadata` may become `new` bytes long. An
/// import brings more along than [`USER_METADATA_MAX_BYTES`]: that may shrink,
/// and stands in the way of no change of anything else. `stored`: how long
/// they are now, written as the new ones are.
pub fn user_metadata_may_become(new: usize, stored: impl FnOnce() -> usize) -> bool {
    new <= USER_METADATA_MAX_BYTES || new <= stored()
}

/// `app_metadata` past this is refused (docs/auth-parity.md section 4).
pub const APP_METADATA_MAX_BYTES: usize = 1024;

/// Whether `metadata` is short enough for an account's `app_metadata`, which every token carries whole.
pub fn app_metadata_fits(metadata: &Value) -> bool {
    metadata.to_string().len() <= APP_METADATA_MAX_BYTES
}

// ------------------------------------------------------------------ client authentication

/// Who called: the client, and whether it proved itself with its secret key.
pub(crate) struct Caller {
    pub client: std::sync::Arc<crate::enduser::clients::Client>,
    pub confidential: bool,
}

/// `client_secret_basic` (RFC 6749 2.3.1: form-encoded id and secret),
/// `client_secret_post`, or a public client with `client_id` only.
///
/// On a project's API host the only client is that project, its only secret
/// the key of the environment the path names, and a browser sends none.
async fn authenticate(
    state: &AppState,
    ctx: &Ctx,
    form: &std::collections::HashMap<String, String>,
) -> Result<Caller, OAuthError> {
    let basic = ctx.headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| {
        let (scheme, rest) = v.split_once(' ')?;
        scheme.eq_ignore_ascii_case("basic").then_some(rest.trim())
    });
    let (client_id, secret, used_basic) = match basic {
        Some(encoded) => {
            let decoded = BASE64.decode(encoded.as_bytes()).ok().and_then(|b| String::from_utf8(b).ok());
            let Some((id, secret)) = decoded.as_deref().and_then(|d| d.split_once(':')) else {
                return Err(OAuthError { basic: true, ..OAuthError::invalid_client() });
            };
            let decode =
                |v: &str| url::form_urlencoded::parse(format!("x={v}").as_bytes()).next().map(|(_, v)| v.into_owned());
            if form.contains_key("client_secret") {
                return Err(OAuthError::invalid_request("use one client authentication method"));
            }
            (decode(id).unwrap_or_default(), decode(secret), true)
        }
        None => (form.get("client_id").cloned().unwrap_or_default(), form.get("client_secret").cloned(), false),
    };
    if let (Some(api), Some(secret)) = (&ctx.api, &secret)
        && browser_key::from_browser(&ctx.headers)
    {
        browser_key::tell(state, api, secret, ctx.ip);
        return Err(OAuthError { basic: used_basic, ..OAuthError::invalid_client() });
    }
    // Whether a secret key is this client's, here.
    let own = |owner: &SecretKeyOwner| {
        owner.project_ref == client_id
            && match &ctx.api {
                Some(api) => api.owns(owner),
                None => owner.workspace_id == ctx.tenant.workspace_id,
            }
    };
    // A blocked address: only the project's own secret key, found valid in
    // the last hour, goes on (an app's server speaks for many people);
    // anything else is refused here, at no database (auth.md "Limits").
    if state.enduser.limits.token_blocked(ctx.ip) {
        let known = match secret.as_deref() {
            Some(secret) => crate::enduser::api::owner_at_blocked(state, secret).await?.is_some_and(|o| own(&o)),
            None => false,
        };
        if !known {
            crate::enduser::limit_tripped(state, ctx.tenant.workspace_id, "token_failures");
            return Err(OAuthError::new(StatusCode::TOO_MANY_REQUESTS, "slow_down", "too many failed requests"));
        }
    }
    // A wrong client or secret is a guess: counted against the address.
    let counted = |err: OAuthError| {
        state.enduser.limits.token_failed(ctx.ip);
        err
    };
    if let Some(body_id) = form.get("client_id")
        && used_basic
        && *body_id != client_id
    {
        return Err(OAuthError { basic: true, ..OAuthError::invalid_client() });
    }
    let fail = || counted(OAuthError { basic: used_basic, ..OAuthError::invalid_client() });
    // An API host has one client, its project.
    if client_id.is_empty() || ctx.api.as_ref().is_some_and(|api| api.project.project_ref != client_id) {
        return Err(fail());
    }
    let client = web::client_of(state, ctx, &client_id).await?.ok_or_else(fail)?;
    let Some(secret) = secret else { return Ok(Caller { client, confidential: false }) };
    if !looks_like_secret_key(&secret) {
        return Err(fail());
    }
    // The lookup is by hash; the owner must be this client.
    match crate::enduser::api::key_owner(state, &secret).await? {
        Some(owner) if own(&owner) => Ok(Caller { client, confidential: true }),
        _ => Err(fail()),
    }
}

/// The answer to a failure: no sooner than [`FAILURE_FLOOR`] after its
/// request arrived, so that its time tells nothing. A blocked address is told
/// at once.
fn refuse(started: Instant, err: OAuthError) -> Response {
    let blocked = err.status == StatusCode::TOO_MANY_REQUESTS;
    let mut response = err.into_response();
    if !blocked {
        response.extensions_mut().insert(NotBefore(started + FAILURE_FLOOR));
    }
    response
}

// ------------------------------------------------------------------ /token

fn success(answer: Value) -> Response {
    let mut response = (StatusCode::OK, Json(answer)).into_response();
    no_store(response.headers_mut());
    response
}

/// `POST /token`.
/// Only a wrong client or secret, an unknown code and a wrong
/// `code_verifier` count as failures of the address ([`authenticate`],
/// [`redeem`]); a refresh token that is unknown, expired, ended or reused
/// does not: nobody guesses 256 bits, and an app's server sends the tokens
/// of all its users from one address (auth.md "Limits"). One of another
/// server has fewer: these have a number of their own ([`theirs`]).
pub async fn token(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let started = Instant::now();
    match token_inner(&state, &ctx, &body).await {
        Ok(answer) => success(answer),
        Err(err) => refuse(started, err),
    }
}

async fn token_inner(state: &AppState, ctx: &Ctx, body: &[u8]) -> Result<Value, OAuthError> {
    let form = web::form(&ctx.headers, body).ok_or_else(|| OAuthError::invalid_request("a form body is required"))?;
    let caller = authenticate(state, ctx, &form).await?;
    match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => authorization_code(state, ctx, &caller, &form).await,
        Some("refresh_token") => {
            let token = form.get("refresh_token").map(String::as_str).unwrap_or("");
            refresh(state, ctx, &caller, token).await.map(|(answer, _)| answer)
        }
        _ => Err(OAuthError::new(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "authorization_code or refresh_token",
        )),
    }
}

/// RFC 7636 4.1: 43–128 characters of `[A-Za-z0-9-._~]`.
fn is_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

async fn authorization_code(
    state: &AppState,
    ctx: &Ctx,
    caller: &Caller,
    form: &std::collections::HashMap<String, String>,
) -> Result<Value, OAuthError> {
    let code = form.get("code").map(String::as_str).unwrap_or("");
    let redirect_uri =
        form.get("redirect_uri").ok_or_else(|| OAuthError::invalid_request("redirect_uri is required"))?;
    let verifier = form.get("code_verifier").map(String::as_str).unwrap_or("");
    redeem(state, ctx, caller, code, Some(redirect_uri), verifier).await.map(|(answer, _)| answer)
}

/// Uses an authorization code up and answers with its tokens and the grant.
/// The PKCE verifier must match; so must the redirect URI, unless `None`
/// (the `supabase-js` adapter's codes, whose redirect is not sent back).
pub(crate) async fn redeem(
    state: &AppState,
    ctx: &Ctx,
    caller: &Caller,
    code: &str,
    redirect_uri: Option<&str>,
    verifier: &str,
) -> Result<(Value, Box<Redeemed>), OAuthError> {
    // An unknown code and a wrong verifier are guesses: counted against the
    // address.
    let guess = || {
        state.enduser.limits.token_failed(ctx.ip);
        OAuthError::invalid_grant()
    };
    if !is_token(code) || !is_verifier(verifier) {
        return Err(guess());
    }
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let known = store::redeem_grant(&mut conn, &ctx.bound_hash(code), caller.client.id(), ctx.grant_env()).await?;
    let redeemed = match known {
        Ok(redeemed) => redeemed,
        Err(ended) => {
            // A code used again: the tokens issued from it are revoked.
            drop(conn);
            ended.tell(state, ctx.tenant.workspace_id).await;
            return Err(guess());
        }
    };
    let challenge = BASE64URL_NOPAD.encode(&sha256(verifier.as_bytes()));
    if !bool::from(redeemed.code_challenge.as_bytes().ct_eq(challenge.as_bytes())) {
        return Err(guess());
    }
    let granted = &redeemed.granted;
    let valid = !granted.expired
        && redirect_uri.is_none_or(|uri| redeemed.redirect_uri == uri)
        && granted.profile.active()
        && !granted.project_banned;
    if !valid {
        return Err(OAuthError::invalid_grant());
    }
    let answer = issue(state, ctx, &mut conn, &redeemed, caller.confidential).await?;
    Ok((answer, redeemed))
}

/// The tokens of a redeemed grant: a new refresh token family when
/// `offline_access` was granted, and the signed tokens.
async fn issue(
    state: &AppState,
    ctx: &Ctx,
    conn: &mut crate::wsdb::Conn,
    redeemed: &Redeemed,
    confidential: bool,
) -> Result<Value, OAuthError> {
    let keys = ctx.keys(state).await?;
    let granted = &redeemed.granted;
    let refresh = if has(&granted.scope, "offline_access") {
        let token = new_token()?;
        let stored = store::create_refresh(
            conn,
            &NewRefresh {
                id: Uuid::now_v7(),
                family_id: granted.family_id,
                token_hash: &ctx.bound_hash(&token),
                user_id: granted.profile.holder,
                session_id: granted.session_id,
                client_id: &granted.client_id,
                project_id: granted.project_id,
                scope: &granted.scope,
                env: &granted.env,
                confidential,
                step: Some(&granted.step),
            },
        )
        .await?;
        if !stored {
            return Err(OAuthError::invalid_grant());
        }
        Some(token)
    } else {
        None
    };
    Ok(mint(&keys, ctx, granted, redeemed.nonce.as_deref(), refresh.as_deref())?)
}

/// A token that is not one of ours: the project's users brought it from
/// the server where the app was before, to production.
async fn theirs(state: &AppState, ctx: &Ctx, caller: &Caller, token: &str) -> Result<Theirs, OAuthError> {
    if ctx.api_env() != Some(EnvironmentKind::Production) {
        return Err(OAuthError::invalid_grant());
    }
    let (workspace, project) = (ctx.tenant.workspace_id, caller.client.row.project_id);
    let theirs = Theirs::read(state, workspace, project, token).await?.ok_or_else(OAuthError::invalid_grant)?;
    if theirs.may_be_guessed() && ctx.server_key.is_none() && state.enduser.limits.moved_blocked(ctx.ip) {
        limit_tripped(state, workspace, "moved_tokens");
        // No `429`: at that one supabase-js forgets the session.
        return Err(OAuthError::unavailable());
    }
    Ok(theirs)
}

/// The refresh grant: the new tokens, and what they were made from. Two
/// round trips and one commit (auth.md "Cost per operation"): the token is
/// locked and read, then the rotation is written.
pub(crate) async fn refresh(
    state: &AppState,
    ctx: &Ctx,
    caller: &Caller,
    token: &str,
) -> Result<(Value, Granted), OAuthError> {
    let theirs = if is_token(token) { None } else { Some(theirs(state, ctx, caller, token).await?) };
    let keys = ctx.keys(state).await?;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let presented = match &theirs {
        None => store::lock_refresh(&mut conn, &ctx.bound_hash(token), ctx.grant_env()).await?,
        Some(theirs) => theirs.lock(state, &mut conn).await?,
    };
    let Some(presented) = presented else {
        conn.rollback().await?;
        if theirs.is_some_and(|theirs| theirs.may_be_guessed()) && ctx.server_key.is_none() {
            state.enduser.limits.moved_failed(ctx.ip);
        }
        return Err(OAuthError::invalid_grant());
    };
    let g = &presented.granted;
    // Another client's token, or a confidential client's token without its
    // key: nothing is revealed and nothing changes.
    if g.client_id != caller.client.id() || (presented.confidential && !caller.confidential) || g.expired {
        conn.rollback().await?;
        return Err(OAuthError::invalid_grant());
    }
    if !g.profile.active() {
        let refused = if g.profile.status == "banned" { OAuthError::banned() } else { OAuthError::invalid_grant() };
        let ended = store::revoke_family(&mut conn, g, true).await?;
        drop(conn);
        ended.tell(state, ctx.tenant.workspace_id).await;
        return Err(refused);
    }
    if g.project_banned {
        // Only this project's tokens end; the person stays signed in to others.
        let ended = store::revoke_family(&mut conn, g, false).await?;
        drop(conn);
        ended.tell(state, ctx.tenant.workspace_id).await;
        return Err(OAuthError::banned());
    }
    let aad = |id: Uuid| Aad::AuthRefreshReply { workspace_id: ctx.tenant.workspace_id, token_id: id };
    match presented.rotated_for {
        None => {
            let new_token = new_token()?;
            let new = NewRefresh {
                id: Uuid::now_v7(),
                family_id: g.family_id,
                token_hash: &ctx.bound_hash(&new_token),
                user_id: g.profile.holder,
                session_id: g.session_id,
                client_id: &g.client_id,
                project_id: g.project_id,
                scope: &g.scope,
                env: &g.env,
                confidential: presented.confidential,
                step: Some(&g.step),
            };
            // A refreshed ID token has no nonce (auth.md "Tokens").
            let answer = mint(&keys, ctx, g, None, Some(&new_token))?;
            let sealed = state.keyring.seal(answer.to_string().as_bytes(), aad(presented.id))?;
            store::rotate(&mut conn, presented.id, &new, &sealed.key_id, &sealed.blob).await?;
            Ok((answer, presented.granted))
        }
        Some(age) if age <= REFRESH_GRACE_S => {
            conn.rollback().await?;
            let (Some(key_id), Some(reply)) = (&presented.reply_key_id, &presented.reply) else {
                return Err(OAuthError::invalid_grant());
            };
            let blob = BASE64.decode(reply.replace(['\n', '\r'], "").as_bytes()).map_err(AppError::internal)?;
            let opened = state.keyring.open(key_id, &blob, aad(presented.id))?;
            Ok((serde_json::from_slice(&opened).map_err(AppError::internal)?, presented.granted))
        }
        Some(_) => {
            // Used again after the grace period: treated as theft.
            tracing::info!(workspace = %ctx.tenant.workspace_id, env = %g.env, "refresh token reused: its family ends");
            let ended = store::revoke_family(&mut conn, g, true).await?;
            drop(conn);
            ended.tell(state, ctx.tenant.workspace_id).await;
            Err(OAuthError::invalid_grant())
        }
    }
}

// ------------------------------------------------------------------ /revoke

/// `POST /revoke` (RFC 7009): the refresh token's family ends; `200`
/// whether or not the token was known.
pub async fn revoke(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let started = Instant::now();
    let result = async {
        let form =
            web::form(&ctx.headers, &body).ok_or_else(|| OAuthError::invalid_request("a form body is required"))?;
        let caller = authenticate(&state, &ctx, &form).await?;
        if let Some(token) = form.get("token").filter(|t| is_token(t)) {
            let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
            let ended = store::revoke(&mut conn, &ctx.bound_hash(token), caller.client.id(), ctx.grant_env()).await?;
            drop(conn);
            ended.tell(&state, ctx.tenant.workspace_id).await;
        }
        Ok::<_, OAuthError>(())
    };
    match result.await {
        Ok(()) => {
            let mut response = StatusCode::OK.into_response();
            no_store(response.headers_mut());
            response
        }
        Err(err) => refuse(started, err),
    }
}

// ------------------------------------------------------------------ /userinfo

fn unauthorized() -> Response {
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "invalid_token", "error_description": "the access token is not valid" })),
    )
        .into_response();
    response.extensions_mut().insert(crate::http::middleware::ProtocolError);
    response.headers_mut().insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer error=\"invalid_token\""));
    no_store(response.headers_mut());
    response
}

/// What a valid access token carries (an ID token is not accepted).
pub struct AccessToken {
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub client_id: String,
    pub scope: String,
    /// The `env` claim; empty when it has none, which counts as no
    /// production.
    pub env: String,
    /// The `aal` claim says `aal2`. It is as old as the token: whether the
    /// step still counts, the database knows.
    pub aal2: bool,
}

impl crate::repo::enduser::OfEnvironment for AccessToken {
    fn environment_kind(&self) -> &str {
        &self.env
    }
}

/// The access token of `Authorization: Bearer …`, when it is signed with the
/// keys of this address, of its issuer and not expired; `Ok(None)`
/// otherwise. Whether its session still lasts is the caller's question.
pub async fn access_token(state: &AppState, ctx: &Ctx) -> Result<Option<AccessToken>, AppError> {
    let Some(Ok(token)) = crate::http::extract::bearer(&ctx.headers) else { return Ok(None) };
    let keys = ctx.keys(state).await?;
    let Some(claims) = keys.verify(token) else { return Ok(None) };
    // An access token has `scope` and `sid`; an ID token has no `scope`.
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let (Some(sub), Some(sid), Some(scope), Some(aud), Some(client_id)) =
        (text("sub"), text("sid"), text("scope"), text("aud"), text("client_id"))
    else {
        return Ok(None);
    };
    let audience = if ctx.api.is_some() { API_AUDIENCE } else { client_id };
    if aud != audience {
        return Ok(None);
    }
    let ours = |iss: &str| crate::names::is_issuer(&state.config, iss, ctx.issuer());
    if !claims_valid(&claims, ours, None, OffsetDateTime::now_utc(), true) {
        return Ok(None);
    }
    let (Ok(user_id), Ok(session_id)) = (Uuid::try_parse(sub), Uuid::try_parse(sid)) else { return Ok(None) };
    let env = text("env").unwrap_or_default().to_owned();
    let aal2 = text("aal") == Some(AAL2);
    Ok(Some(AccessToken { user_id, session_id, client_id: client_id.to_owned(), scope: scope.to_owned(), env, aal2 }))
}

/// `GET|POST /userinfo` with `Authorization: Bearer <access token>`: the
/// standard claims of its scopes, while its session lasts.
pub async fn userinfo(State(state): State<AppState>, ctx: Ctx) -> Response {
    let token = match access_token(&state, &ctx).await {
        Ok(Some(token)) => token,
        Ok(None) => return unauthorized(),
        Err(err) => return OAuthError::from(err).into_response(),
    };
    let user = async {
        // The client's project, from the cache: a ban of it answers like an
        // ended session.
        let project = web::client_of(&state, &ctx, &token.client_id).await?.map(|c| c.row.project_id);
        let Some(project) = project else { return Ok(None) };
        let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
        Ok::<_, AppError>(store::userinfo(&mut conn, token.user_id, token.session_id, project).await?)
    };
    match user.await {
        Ok(Some(user)) => {
            #[derive(Serialize)]
            struct UserInfo<'a> {
                sub: Uuid,
                #[serde(flatten)]
                person: PersonClaims<'a>,
            }
            let address = (user.email.as_str(), user.email_verified);
            let person = PersonClaims::new(&token.scope, address, &user.name, &user.picture);
            let mut response = (StatusCode::OK, Json(UserInfo { sub: user.id, person })).into_response();
            no_store(response.headers_mut());
            response
        }
        Ok(None) => unauthorized(),
        Err(err) => OAuthError::from(err).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifiers() {
        assert!(is_verifier(&"a".repeat(43)));
        assert!(is_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assert!(!is_verifier(&"a".repeat(42)));
        assert!(!is_verifier(&"a".repeat(129)));
        assert!(!is_verifier(&format!("{}+", "a".repeat(43))));
        // RFC 7636 appendix B.
        let challenge = BASE64URL_NOPAD.encode(&sha256(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }
}
