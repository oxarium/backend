//! Console accounts in the cloud edition (auth.md): GitHub and Google
//! sign-in (OAuth 2.0 authorization code with PKCE S256) and one-time email
//! links. A first sign-in creates the account; every method still asks for
//! the second factor of an account that has one.
//!
//! - OAuth: the flow is kept server-side in `console_oauth_flows`, keyed by
//!   SHA-256 of `state`, with the verifier and nonce sealed; the raw state is
//!   in a `__Host-` cookie, so a flow started in one browser cannot finish in
//!   another. Ten minutes, used once.
//! - Email links: 32 random bytes, only their SHA-256 is stored; fifteen
//!   minutes, used once; a `GET` never signs in.
//!
//! Secrets, codes, tokens, state and verifiers are never logged.

use std::collections::HashMap;

use http::HeaderValue;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::config::{Config, OAuthClient};
use crate::crypto::{Aad, looks_like_opaque_token, new_opaque_token, sha256};
use crate::domain::Actor;
use crate::enduser::google::{self as google_oidc, GoogleError, Pending};
use crate::error::{AppError, AppResult};
use crate::mailer::{Mail, Priority};
use crate::models::{Account, LoginStatus};
use crate::outbound::{self, Request};
use crate::password::NO_PASSWORD;
use crate::repo::{self, accounts::AccountRow, audit::Resource};
use crate::service::auth::{create_session, revoke_presented_session};
use crate::service::{AuditCtx, ClientMeta};
use crate::state::AppState;
use crate::validation::{PERSON_NAME_MAX, Validator};

/// An OAuth flow lives this long between start and callback.
const FLOW_TTL_S: i64 = 600;
/// An email link lives this long.
const LINK_TTL_S: i64 = 900;
/// The longest `return_to` that is followed.
pub const RETURN_TO_MAX: usize = 512;

/// How console accounts may sign in on this instance (`Meta.sign_in_methods`).
pub fn methods(config: &Config) -> Vec<&'static str> {
    let mut methods = vec!["password"];
    if config.console.cloud() {
        if config.console.github.is_some() {
            methods.push("github");
        }
        if config.console.google.is_some() {
            methods.push("google");
        }
        if config.auth.mail.is_some() && config.auth.mail_from.is_some() {
            methods.push("email_link");
        }
    }
    methods
}

/// A path on the console: starts with `/`, not `//` or `/\`, at most 512
/// characters, no control characters; anything else is `/`.
pub fn sanitize_return_to(raw: Option<&str>) -> String {
    match raw {
        Some(path)
            if path.starts_with('/')
                && !path.starts_with("//")
                && !path.starts_with("/\\")
                && path.len() <= RETURN_TO_MAX
                && !path.chars().any(char::is_control) =>
        {
            path.to_owned()
        }
        _ => "/".to_owned(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    Github,
    Google,
}

impl Provider {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "github" => Some(Self::Github),
            "google" => Some(Self::Google),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Google => "google",
        }
    }

    fn client(self, config: &Config) -> Option<&OAuthClient> {
        match self {
            Self::Github => config.console.github.as_ref(),
            Self::Google => config.console.google.as_ref(),
        }
    }
}

/// The provider named in the path, configured, in the cloud edition;
/// `404 not_found` otherwise.
fn provider_of<'a>(state: &'a AppState, name: &str) -> AppResult<(Provider, &'a OAuthClient)> {
    if !state.config.console.cloud() {
        return Err(AppError::not_found());
    }
    let provider = Provider::parse(name).ok_or_else(AppError::not_found)?;
    let client = provider.client(&state.config).ok_or_else(AppError::not_found)?;
    Ok((provider, client))
}

fn redirect_uri(config: &Config, provider: Provider) -> String {
    format!("{}/v1/auth/oauth/{}/callback", config.public_dashboard_url, provider.as_str())
}

/// The cookie that binds an OAuth flow to the browser (raw `state`).
pub fn flow_cookie_name(config: &Config) -> &'static str {
    if config.cookie_secure { "__Host-oxa_oauth" } else { "oxa_oauth" }
}

/// `Set-Cookie` for the flow cookie; an empty value with `max_age` 0 clears it.
pub fn flow_cookie(config: &Config, value: &str, max_age: i64) -> Option<HeaderValue> {
    let secure = if config.cookie_secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}",
        flow_cookie_name(config)
    ))
    .ok()
}

pub const FLOW_COOKIE_MAX_AGE: i64 = FLOW_TTL_S;

#[derive(Serialize, Deserialize)]
struct FlowSecrets {
    #[serde(rename = "v")]
    verifier: String,
    #[serde(rename = "n")]
    nonce: String,
}

// ------------------------------------------------------------------ start

/// Where `start` sends the browser.
pub enum Start {
    /// To the provider; the raw state goes into the flow cookie.
    Provider { location: String, state: String },
    /// Back to the console's login page with an error code.
    Failed(&'static str),
}

pub async fn oauth_start(
    state: &AppState,
    meta: &ClientMeta,
    provider_name: &str,
    return_to: Option<&str>,
) -> AppResult<Start> {
    let (provider, client) = provider_of(state, provider_name)?;
    if let Some(ip) = meta.ip {
        state.limits.console_signin_ip.check(&ip)?;
    }
    let return_to = sanitize_return_to(return_to);
    let authorization_endpoint = match provider {
        Provider::Github => format!("{}/login/oauth/authorize", state.config.compute.github_url),
        Provider::Google => match google_oidc::provider(state).await {
            Ok(p) => p.authorization_endpoint.clone(),
            Err(err) => {
                tracing::warn!(error = %err, "google discovery failed (console sign-in)");
                return Ok(Start::Failed("oauth_failed"));
            }
        },
    };
    let Ok(mut target) = url::Url::parse(&authorization_endpoint) else { return Ok(Start::Failed("oauth_failed")) };

    let raw_state = new_opaque_token()?;
    let secrets = FlowSecrets { verifier: new_opaque_token()?, nonce: new_opaque_token()? };
    let state_hash = sha256(raw_state.as_bytes());
    let plain = serde_json::to_vec(&secrets).map_err(AppError::internal)?;
    let sealed = state.keyring.seal(&plain, Aad::ConsoleOAuthFlow { state_hash: &state_hash })?;
    sqlx::query(
        "INSERT INTO console_oauth_flows (state_hash, provider, sealed_key_id, sealed, return_to, expires_at) \
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
    )
    .bind(&state_hash[..])
    .bind(provider.as_str())
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .bind(&return_to)
    .bind(FLOW_TTL_S as f64)
    .execute(&state.db)
    .await?;

    {
        let mut q = target.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &client.client_id)
            .append_pair("redirect_uri", &redirect_uri(&state.config, provider))
            .append_pair("state", &raw_state)
            .append_pair("code_challenge", &google_oidc::challenge(&secrets.verifier))
            .append_pair("code_challenge_method", "S256");
        match provider {
            Provider::Github => {
                q.append_pair("scope", "read:user user:email");
            }
            Provider::Google => {
                q.append_pair("scope", "openid email profile").append_pair("nonce", &secrets.nonce);
            }
        }
    }
    Ok(Start::Provider { location: target.into(), state: raw_state })
}

// ------------------------------------------------------------------ callback

/// The end of a sign-in by any method.
pub enum Outcome {
    SignedIn {
        session_token: String,
        account: Box<Account>,
        return_to: String,
        created: bool,
    },
    MfaRequired {
        ticket: String,
        return_to: String,
        created: bool,
    },
    /// `/login#error=<code>`.
    Failed(&'static str),
}

/// What a provider vouches for.
struct Identity {
    subject: String,
    /// The provider's verified email (lower-case), if it has one.
    verified_email: Option<String>,
    name: Option<String>,
    /// GitHub's login.
    login: Option<String>,
}

pub async fn oauth_callback(
    state: &AppState,
    meta: &ClientMeta,
    presented_session: Option<&str>,
    provider_name: &str,
    query: &HashMap<String, String>,
    flow_cookie: Option<&str>,
) -> AppResult<Outcome> {
    let (provider, client) = provider_of(state, provider_name)?;
    if let Some(ip) = meta.ip {
        state.limits.console_signin_ip.check(&ip)?;
    }
    let failed = || -> AppResult<Outcome> { Ok(Outcome::Failed("oauth_failed")) };
    let given = query.get("state").map(String::as_str).unwrap_or("");
    let Some(cookie) = flow_cookie.filter(|c| looks_like_opaque_token(c)) else { return failed() };
    if !looks_like_opaque_token(given) || !bool::from(given.as_bytes().ct_eq(cookie.as_bytes())) {
        return failed();
    }
    let state_hash = sha256(given.as_bytes());
    // Used once: taken whatever happens next.
    let flow: Option<(String, Vec<u8>, String, bool)> = sqlx::query_as(
        "DELETE FROM console_oauth_flows WHERE state_hash = $1 AND provider = $2 \
         RETURNING sealed_key_id, sealed, return_to, expires_at > now()",
    )
    .bind(&state_hash[..])
    .bind(provider.as_str())
    .fetch_optional(&state.db)
    .await?;
    let Some((key_id, sealed, return_to, live)) = flow else { return failed() };
    if !live {
        return failed();
    }
    if let Some(error) = query.get("error") {
        return Ok(Outcome::Failed(if error == "access_denied" { "oauth_denied" } else { "oauth_failed" }));
    }
    let code = query.get("code").map(String::as_str).unwrap_or("");
    if code.is_empty() || code.len() > 2048 {
        return failed();
    }
    let secrets: FlowSecrets = match state
        .keyring
        .open(&key_id, &sealed, Aad::ConsoleOAuthFlow { state_hash: &state_hash })
        .ok()
        .and_then(|plain| serde_json::from_slice(&plain).ok())
    {
        Some(secrets) => secrets,
        None => return failed(),
    };
    let redirect = redirect_uri(&state.config, provider);
    let identity = match provider {
        Provider::Github => github_identity(state, client, &redirect, code, &secrets.verifier).await,
        Provider::Google => google_identity(state, client, &redirect, code, &secrets).await,
    };
    let identity = match identity {
        Ok(identity) => identity,
        Err(why) => {
            tracing::info!(provider = provider.as_str(), why, "console oauth sign-in failed");
            return failed();
        }
    };
    sign_in_identity(state, meta, presented_session, provider, identity, return_to).await
}

async fn google_identity(
    state: &AppState,
    client: &OAuthClient,
    redirect: &str,
    code: &str,
    secrets: &FlowSecrets,
) -> Result<Identity, &'static str> {
    let pending = Pending {
        state: String::new(),
        nonce: secrets.nonce.clone(),
        verifier: secrets.verifier.clone(),
        flow: String::new(),
        issued_at: 0,
    };
    let person = google_oidc::redeem(state, &client.client_id, &client.client_secret, redirect, code, &pending)
        .await
        .map_err(|err| match err {
        GoogleError::Unavailable(why) => {
            tracing::warn!(why, "google unavailable (console sign-in)");
            "google unavailable"
        }
        GoogleError::Rejected(why) => why,
    })?;
    Ok(Identity {
        subject: person.subject,
        verified_email: person.email_verified.then_some(person.email),
        name: person.name,
        login: None,
    })
}

async fn github_call(state: &AppState, request: Request<'_>) -> Result<Value, &'static str> {
    let request = request
        .header("accept", "application/json")
        .header("user-agent", "oxarium")
        .header("x-github-api-version", "2022-11-28");
    let response = outbound::fetch(state, request).await.map_err(|err| {
        tracing::warn!(error = %err, "a GitHub request failed (console sign-in)");
        "github unreachable"
    })?;
    if !response.status.is_success() {
        return Err("github answered an error");
    }
    response.json().ok_or("github answered no JSON")
}

async fn github_identity(
    state: &AppState,
    client: &OAuthClient,
    redirect: &str,
    code: &str,
    verifier: &str,
) -> Result<Identity, &'static str> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &client.client_id)
        .append_pair("client_secret", &client.client_secret)
        .append_pair("code", code)
        .append_pair("redirect_uri", redirect)
        .append_pair("code_verifier", verifier)
        .finish();
    let url = format!("{}/login/oauth/access_token", state.config.compute.github_url);
    let answer = github_call(state, Request::post(&url, "application/x-www-form-urlencoded", body)).await?;
    // GitHub answers a refused code with 200 and `error`.
    let token = answer.get("access_token").and_then(Value::as_str).filter(|t| !t.is_empty()).ok_or("code")?;
    let bearer = format!("Bearer {token}");
    let api = &state.config.compute.github_api_url;
    let user_url = format!("{api}/user");
    let user = github_call(state, Request::get(&user_url).header("authorization", bearer.clone())).await?;
    let subject = match user.get("id") {
        Some(Value::Number(n)) => n.to_string(),
        _ => return Err("no user id"),
    };
    let emails_url = format!("{api}/user/emails");
    let emails = github_call(state, Request::get(&emails_url).header("authorization", bearer)).await?;
    let verified_email = emails
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e.get("primary") == Some(&Value::Bool(true)) && e.get("verified") == Some(&Value::Bool(true)))
        .and_then(|e| e.get("email").and_then(Value::as_str))
        .and_then(normalized_email);
    let text = |name: &str| user.get(name).and_then(Value::as_str).map(str::to_owned);
    Ok(Identity { subject, verified_email, name: text("name"), login: text("login") })
}

fn normalized_email(raw: &str) -> Option<String> {
    let mut v = Validator::new();
    let email = v.email("email", Some(raw));
    v.finish().ok().map(|()| email)
}

/// The provider's name, else the GitHub login, else the email's local part.
fn account_name(name: Option<&str>, login: Option<&str>, email: &str) -> String {
    let usable = |v: &&str| !v.is_empty() && !v.chars().any(char::is_control);
    let pick = name
        .map(str::trim)
        .filter(usable)
        .or_else(|| login.map(str::trim).filter(usable))
        .unwrap_or_else(|| email.split('@').next().unwrap_or(email));
    let name: String = pick.chars().take(PERSON_NAME_MAX).collect();
    let name = name.trim().to_owned();
    if name.is_empty() { "user".to_owned() } else { name }
}

/// Whether a sign-in may create an account for `email`: sign-ups are open, or the address has
/// a pending workspace invitation (auth.md "Who may sign up").
async fn may_sign_up(conn: &mut PgConnection, config: &Config, email: &str) -> AppResult<bool> {
    if config.console.open_signups {
        return Ok(true);
    }
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM invitations WHERE email = $1 AND accepted_at IS NULL AND expires_at > now())",
    )
    .bind(email)
    .fetch_one(&mut *conn)
    .await?)
}

/// Creates a passwordless account for `email`, or finds the one a
/// concurrent sign-in just made. `(account, created)`.
async fn find_or_create(
    conn: &mut PgConnection,
    email: &str,
    name: &str,
    method: &'static str,
    meta: &ClientMeta,
) -> AppResult<(AccountRow, bool)> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO accounts (id, email, name, password_hash) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (email) DO NOTHING RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(email)
    .bind(name)
    .bind(NO_PASSWORD)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(id) = id else {
        let account = repo::accounts::find_by_email(&mut *conn, email)
            .await?
            .ok_or_else(|| AppError::internal("account vanished during sign-up"))?;
        return Ok((account, false));
    };
    let account =
        repo::accounts::find_by_id(&mut *conn, id).await?.ok_or_else(|| AppError::internal("new account vanished"))?;
    let audit = AuditCtx::new(Actor::account(account.id, &account.name), meta.ip);
    repo::audit::insert_for_account(
        &mut *conn,
        account.id,
        &audit
            .event(None, "account.created")
            .resource(Resource::new("account", account.id, &account.name))
            .meta(json!({ "method": method })),
    )
    .await?;
    Ok((account, true))
}

async fn sign_in_identity(
    state: &AppState,
    meta: &ClientMeta,
    presented_session: Option<&str>,
    provider: Provider,
    identity: Identity,
    return_to: String,
) -> AppResult<Outcome> {
    let mut tx = state.db.begin().await?;
    let known: Option<Uuid> =
        sqlx::query_scalar("SELECT account_id FROM account_identities WHERE provider = $1 AND subject = $2")
            .bind(provider.as_str())
            .bind(&identity.subject)
            .fetch_optional(&mut *tx)
            .await?;
    let (account, created) = match known {
        Some(id) => (
            repo::accounts::find_by_id(&mut *tx, id).await?.ok_or_else(|| AppError::internal("identity orphan"))?,
            false,
        ),
        None => {
            let Some(email) = identity.verified_email.as_deref() else {
                return Ok(Outcome::Failed("email_unverified"));
            };
            if repo::accounts::find_by_email(&mut *tx, email).await?.is_none()
                && !may_sign_up(&mut tx, &state.config, email).await?
            {
                return Ok(Outcome::Failed("signups_closed"));
            }
            let name = account_name(identity.name.as_deref(), identity.login.as_deref(), email);
            let (account, created) = find_or_create(&mut tx, email, &name, provider.as_str(), meta).await?;
            let linked = sqlx::query(
                "INSERT INTO account_identities (account_id, provider, subject, email) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(account.id)
            .bind(provider.as_str())
            .bind(&identity.subject)
            .bind(email)
            .execute(&mut *tx)
            .await?;
            if linked.rows_affected() != 1 {
                // The account has another identity of this provider (or a
                // concurrent sign-in linked this one): never replaced here.
                tracing::info!(account_id = %account.id, provider = provider.as_str(), "console identity not linked");
                return Ok(Outcome::Failed("oauth_failed"));
            }
            let audit = AuditCtx::new(Actor::account(account.id, &account.name), meta.ip);
            repo::audit::insert_for_account(
                &mut *tx,
                account.id,
                &audit.event(None, "account.identity_linked").meta(json!({ "provider": provider.as_str() })),
            )
            .await?;
            (account, created)
        }
    };
    finish(state, meta, presented_session, tx, account, provider.as_str(), return_to, created).await
}

/// A session, or a second-factor ticket for an account with TOTP on.
#[allow(clippy::too_many_arguments)]
async fn finish(
    state: &AppState,
    meta: &ClientMeta,
    presented_session: Option<&str>,
    mut tx: crate::pool::Tx,
    account: AccountRow,
    method: &'static str,
    return_to: String,
    created: bool,
) -> AppResult<Outcome> {
    if account.mfa_enabled {
        let ticket = new_opaque_token()?;
        repo::mfa::insert_ticket(&mut *tx, account.id, &sha256(ticket.as_bytes())).await?;
        tx.commit().await?;
        return Ok(Outcome::MfaRequired { ticket, return_to, created });
    }
    revoke_presented_session(state, &mut tx, presented_session).await?;
    let session_token = create_session(&mut tx, account.id, meta).await?;
    crate::analytics::server::console_session(state, account.id, created, meta).await;
    let audit = AuditCtx::new(Actor::account(account.id, &account.name), meta.ip);
    repo::audit::insert_for_account(
        &mut *tx,
        account.id,
        &audit.event(None, "account.login").meta(json!({ "method": method, "mfa": "none" })),
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::SignedIn {
        session_token,
        account: Box::new(account.to_model(state.config.require_mfa)),
        return_to,
        created,
    })
}

// ------------------------------------------------------------------ email link

#[derive(Debug, Default, Deserialize)]
pub struct EmailLinkRequest {
    pub email: Option<String>,
    pub return_to: Option<String>,
}

/// `POST /v1/auth/email-link`: the same `202` whether or not the account
/// exists.
pub async fn email_link(state: &AppState, meta: &ClientMeta, req: EmailLinkRequest) -> AppResult<()> {
    if !state.config.console.cloud() {
        return Err(AppError::not_found());
    }
    let mut v = Validator::new();
    let email = v.email("email", req.email.as_deref());
    v.finish()?;
    if let Some(ip) = meta.ip {
        state.limits.email_link_ip.check(&ip)?;
    }
    state.limits.email_link_address.check(&sha256(email.as_bytes()))?;
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else { return Ok(()) };
    // Invite-only: nothing is mailed to an address that could not sign in (same answer).
    if !state.config.console.open_signups {
        let mut conn = state.db.acquire().await?;
        let refused = repo::accounts::find_by_email(&mut *conn, &email).await?.is_none()
            && !may_sign_up(&mut conn, &state.config, &email).await?;
        conn.done();
        if refused {
            return Ok(());
        }
    }
    let return_to = sanitize_return_to(req.return_to.as_deref());
    let token = new_opaque_token()?;
    sqlx::query(
        "INSERT INTO console_email_links (token_hash, email, return_to, expires_at) \
         VALUES ($1, $2, $3, now() + make_interval(secs => $4))",
    )
    .bind(&sha256(token.as_bytes())[..])
    .bind(&email)
    .bind(&return_to)
    .bind(LINK_TTL_S as f64)
    .execute(&state.db)
    .await?;
    let link = format!("{}/login/email#token={token}", state.config.public_dashboard_url);
    let text = format!(
        "Open this link to sign in to Oxarium:\n\n{link}\n\nThe link works once, for 15 minutes. If you did not \
         ask for it, you can ignore this email."
    );
    let html = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\"><p>Open this link to sign in to \
         Oxarium:</p><p><a href=\"{link}\">Sign in to Oxarium</a></p><p>The link works once, for 15 minutes. If \
         you did not ask for it, you can ignore this email.</p></body></html>"
    );
    let mail = Mail {
        smtp: smtp.clone(),
        from: from.clone(),
        to: email,
        subject: "Your Oxarium sign-in link".to_owned(),
        text,
        html,
    };
    if state.mailer.send(mail, Priority::Code).is_err() {
        tracing::warn!("console sign-in link not queued (mail queue full)");
    }
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
pub struct EmailLinkVerifyRequest {
    pub token: Option<String>,
}

/// `EmailLinkResponse`: `LoginResponse` plus `return_to` and `created`.
#[derive(Debug, Serialize)]
pub struct EmailLinkResponse {
    pub status: LoginStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<Account>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa_ticket: Option<String>,
    pub return_to: String,
    pub created: bool,
}

/// `POST /v1/auth/email-link/verify`: `(body, session token)`.
pub async fn email_link_verify(
    state: &AppState,
    meta: &ClientMeta,
    presented_session: Option<&str>,
    req: EmailLinkVerifyRequest,
) -> AppResult<(EmailLinkResponse, Option<String>)> {
    if !state.config.console.cloud() {
        return Err(AppError::not_found());
    }
    let mut v = Validator::new();
    let token = v.required("token", req.token.as_deref()).unwrap_or_default().to_owned();
    if token.len() > 128 {
        v.error("token", "too_long");
    }
    v.finish()?;
    if let Some(ip) = meta.ip {
        state.limits.console_signin_ip.check(&ip)?;
    }
    if !looks_like_opaque_token(&token) {
        return Err(AppError::invalid_credentials());
    }
    let mut tx = state.db.begin().await?;
    let link: Option<(String, String)> = sqlx::query_as(
        "UPDATE console_email_links SET used_at = now() \
         WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING email, return_to",
    )
    .bind(&sha256(token.as_bytes())[..])
    .fetch_optional(&mut *tx)
    .await?;
    let Some((email, return_to)) = link else { return Err(AppError::invalid_credentials()) };
    let (account, created) = match repo::accounts::find_by_email(&mut *tx, &email).await? {
        Some(account) => (account, false),
        // The invitation may have gone since the link was sent: the same answer as a bad link.
        None if !may_sign_up(&mut tx, &state.config, &email).await? => return Err(AppError::invalid_credentials()),
        None => find_or_create(&mut tx, &email, &account_name(None, None, &email), "email_link", meta).await?,
    };
    match finish(state, meta, presented_session, tx, account, "email_link", return_to, created).await? {
        Outcome::SignedIn { session_token, account, return_to, created } => Ok((
            EmailLinkResponse {
                status: LoginStatus::Ok,
                account: Some(*account),
                mfa_ticket: None,
                return_to,
                created,
            },
            Some(session_token),
        )),
        Outcome::MfaRequired { ticket, return_to, created } => Ok((
            EmailLinkResponse {
                status: LoginStatus::MfaRequired,
                account: None,
                mfa_ticket: Some(ticket),
                return_to,
                created,
            },
            None,
        )),
        Outcome::Failed(_) => Err(AppError::invalid_credentials()),
    }
}

// ------------------------------------------------------------------ maintenance

/// Deletes expired OAuth flows and email links (the periodic job).
pub async fn purge_expired(db: &crate::pool::Db) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM console_oauth_flows WHERE expires_at <= now()").execute(db).await?;
    sqlx::query("DELETE FROM console_email_links WHERE expires_at <= now()").execute(db).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_to_is_a_console_path() {
        assert_eq!(sanitize_return_to(Some("/workspaces/1?tab=a#b")), "/workspaces/1?tab=a#b");
        for bad in ["//evil.com", "/\\evil.com", "https://evil.com", "evil", "", "/a\nb"] {
            assert_eq!(sanitize_return_to(Some(bad)), "/", "{bad:?}");
        }
        assert_eq!(sanitize_return_to(None), "/");
        assert_eq!(sanitize_return_to(Some(&format!("/{}", "a".repeat(511)))).len(), 512);
        assert_eq!(sanitize_return_to(Some(&format!("/{}", "a".repeat(512)))), "/");
    }

    #[test]
    fn names_fall_back_to_login_then_local_part() {
        assert_eq!(account_name(Some(" Ana Lima "), Some("ana"), "a@x.test"), "Ana Lima");
        assert_eq!(account_name(Some(""), Some("ana-gh"), "a@x.test"), "ana-gh");
        assert_eq!(account_name(None, None, "bob.k@x.test"), "bob.k");
        assert_eq!(account_name(Some(&"n".repeat(200)), None, "a@x.test").chars().count(), PERSON_NAME_MAX);
    }
}
