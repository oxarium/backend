//! First-run setup, login (password + optional TOTP / recovery code),
//! logout, and resolution of session cookies and API tokens to principals.

use std::net::IpAddr;

use serde::Deserialize;
use serde_json::json;
use sqlx::PgConnection;
use time::{Duration, OffsetDateTime};

use crate::crypto::{
    Aad, ct_eq_secret, looks_like_api_token, looks_like_opaque_token, new_opaque_token, normalize_recovery_code, sha256,
};
use crate::domain::{Actor, Role};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::models::{LoginResponse, LoginStatus, SetupResponse};
use crate::principal::{AccountPrincipal, Caller, Principal, TokenPrincipal};
use crate::repo::{self, accounts::AccountRow, audit::Resource};
use crate::service::{AuditCtx, ClientMeta};
use crate::state::{AppState, CachedSession};
use crate::totp;
use crate::validation::{self, NAME_MAX, PASSWORD_MIN, PERSON_NAME_MAX, Validator};

/// `last_seen_at` / `last_used_at` are written at most this often per session/token.
const TOUCH_INTERVAL: Duration = Duration::seconds(60);

/// A response body plus the session token to set as cookie.
pub struct SignedIn<T> {
    pub body: T,
    pub session_token: Option<String>,
}

/// Creates a session row and returns the cookie value (only its hash is stored).
pub async fn create_session(conn: &mut PgConnection, account_id: uuid::Uuid, meta: &ClientMeta) -> AppResult<String> {
    let token = new_opaque_token()?;
    let ip = meta.ip.map(|ip| ip.to_string());
    let user_agent = meta.user_agent.as_deref().map(|ua| truncate(ua, 256));
    if repo::admin_console::is_disabled(&mut *conn, account_id).await? {
        return Err(crate::service::admin_console::account_disabled());
    }
    repo::sessions::insert(&mut *conn, account_id, &sha256(token.as_bytes()), ip.as_deref(), user_agent.as_deref())
        .await?;
    Ok(token)
}

fn truncate(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Session rotation: a sign-in replaces whatever session the browser had.
pub(crate) async fn revoke_presented_session(
    state: &AppState,
    conn: &mut PgConnection,
    presented: Option<&str>,
) -> AppResult<()> {
    if let Some(old) = presented.filter(|v| looks_like_opaque_token(v)) {
        let hash = sha256(old.as_bytes());
        repo::sessions::delete_by_hash(&mut *conn, &hash).await?;
        state.sessions.remove(&hash);
    }
    Ok(())
}

// ------------------------------------------------------------------ setup

#[derive(Debug, Default, Deserialize)]
pub struct SetupRequest {
    pub setup_token: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
    pub password: Option<String>,
    pub workspace_name: Option<String>,
}

pub async fn setup(state: &AppState, meta: &ClientMeta, req: SetupRequest) -> AppResult<SignedIn<SetupResponse>> {
    if let Some(ip) = meta.ip {
        state.limits.setup_ip.check(&ip)?;
    }
    let already = || AppError::conflict(ErrorCode::AlreadySetUp, "This instance is already set up.");
    if state.setup.is_done() {
        return Err(already());
    }
    let expected = state.setup.token().ok_or_else(already)?;
    let provided = req.setup_token.as_deref().unwrap_or_default();
    if provided.len() > 128 || !ct_eq_secret(provided.as_bytes(), expected.as_bytes()) {
        return Err(AppError::new(
            http::StatusCode::FORBIDDEN,
            ErrorCode::SetupTokenInvalid,
            "The setup token is invalid.",
        ));
    }

    let mut v = Validator::new();
    let email = v.email("email", req.email.as_deref());
    let name = v.name("name", req.name.as_deref(), PERSON_NAME_MAX);
    let password = v.password("password", req.password.as_deref(), PASSWORD_MIN);
    let workspace_name = v.name("workspace_name", req.workspace_name.as_deref(), NAME_MAX);
    v.finish()?;

    let password_hash = state.passwords.hash(password).await?;
    let mut tx = state.db.begin().await?;
    if !repo::setup::claim(&mut *tx).await? {
        return Err(already());
    }
    let account = repo::accounts::insert(&mut *tx, &email, &name, &password_hash).await?;
    let workspace = repo::workspaces::insert(&mut tx, &workspace_name, &validation::slugify(&workspace_name)).await?;
    repo::members::insert(&mut *tx, workspace.id, account.id, Role::Owner).await?;
    // The setup account is the first instance operator.
    repo::operators::insert(&mut *tx, account.id, &Actor::system()).await?;
    let audit = AuditCtx::new(Actor::account(account.id, &account.name), meta.ip);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace.id), "workspace.created")
            .resource(Resource::new("workspace", workspace.id, &workspace.name))
            .meta(json!({ "slug": workspace.slug, "first_run_setup": true })),
    )
    .await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "operator.granted")
            .resource(Resource::new("account", account.id, &account.name))
            .meta(json!({ "first_run_setup": true })),
    )
    .await?;
    let account = repo::accounts::find_by_id(&mut *tx, account.id)
        .await?
        .ok_or_else(|| AppError::internal("setup account vanished"))?;
    let session_token = create_session(&mut tx, account.id, meta).await?;
    tx.commit().await?;
    crate::analytics::server::console_session(state, account.id, true, meta).await;
    state.setup.mark_done();
    tracing::info!(account_id = %account.id, workspace_id = %workspace.id, "first-run setup completed");

    Ok(SignedIn {
        body: SetupResponse {
            account: account.to_model(state.config.require_mfa),
            workspace: workspace.with_role(Role::Owner),
        },
        session_token: Some(session_token),
    })
}

// ------------------------------------------------------------------ login

#[derive(Debug, Default, Deserialize)]
pub struct LoginRequest {
    pub email: Option<String>,
    pub password: Option<String>,
}

pub async fn login(
    state: &AppState,
    meta: &ClientMeta,
    presented_session: Option<&str>,
    req: LoginRequest,
) -> AppResult<SignedIn<LoginResponse>> {
    let mut v = Validator::new();
    let email = v.email("email", req.email.as_deref());
    let password = v.password("password", req.password.as_deref(), 1);
    v.finish()?;

    if let Some(ip) = meta.ip {
        state.limits.login_ip.check(&ip)?;
    }
    state.limits.login_email.check(&sha256(email.as_bytes()))?;

    let account = repo::accounts::find_by_email(&state.db, &email).await?;
    // Unknown emails are verified against a dummy hash: same latency, same error.
    let verification =
        state.passwords.verify(password.clone(), account.as_ref().map(|a| a.password_hash.clone())).await?;
    let account = match account {
        Some(account) if verification.valid => account,
        Some(account) => {
            record_login_failure(state, &account, meta.ip, "invalid_password");
            return Err(AppError::invalid_credentials());
        }
        None => return Err(AppError::invalid_credentials()),
    };

    if verification.needs_rehash {
        let upgraded = state.passwords.hash(password).await?;
        repo::accounts::update_password_hash(&state.db, account.id, &upgraded).await?;
    }

    if account.mfa_enabled {
        let ticket = new_opaque_token()?;
        repo::mfa::insert_ticket(&state.db, account.id, &sha256(ticket.as_bytes())).await?;
        return Ok(SignedIn {
            body: LoginResponse { status: LoginStatus::MfaRequired, account: None, mfa_ticket: Some(ticket) },
            session_token: None,
        });
    }

    let mut tx = state.db.begin().await?;
    revoke_presented_session(state, &mut tx, presented_session).await?;
    let session_token = create_session(&mut tx, account.id, meta).await?;
    let audit = AuditCtx::new(Actor::account(account.id, &account.name), meta.ip);
    repo::audit::insert_for_account(
        &mut *tx,
        account.id,
        &audit.event(None, "account.login").meta(json!({ "mfa": "none" })),
    )
    .await?;
    tx.commit().await?;
    crate::analytics::server::console_session(state, account.id, false, meta).await;
    Ok(SignedIn {
        body: LoginResponse {
            status: LoginStatus::Ok,
            account: Some(account.to_model(state.config.require_mfa)),
            mfa_ticket: None,
        },
        session_token: Some(session_token),
    })
}

/// Written off the request path so a wrong password for an existing account
/// does not answer measurably slower than an unknown email.
fn record_login_failure(state: &AppState, account: &AccountRow, ip: Option<IpAddr>, reason: &'static str) {
    let db = state.db.clone();
    let audit = AuditCtx::new(Actor::account(account.id, &account.name), ip);
    let account_id = account.id;
    tokio::spawn(async move {
        let event = audit.event(None, "account.login_failed").meta(json!({ "reason": reason }));
        if let Err(err) = repo::audit::insert_for_account(&db, account_id, &event).await {
            tracing::error!(error = %err, "could not write account.login_failed audit event");
        }
    });
}

#[derive(Debug, Default, Deserialize)]
pub struct LoginMfaRequest {
    pub mfa_ticket: Option<String>,
    pub code: Option<String>,
}

/// Which second factor was used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecondFactor {
    Totp,
    RecoveryCode,
}

impl SecondFactor {
    fn as_str(self) -> &'static str {
        match self {
            SecondFactor::Totp => "totp",
            SecondFactor::RecoveryCode => "recovery_code",
        }
    }
}

/// Verifies a TOTP code (claiming its time step, so it cannot be replayed) or
/// consumes a recovery code. Must run inside the caller's transaction.
pub async fn check_second_factor(
    state: &AppState,
    conn: &mut PgConnection,
    account: &AccountRow,
    code: &str,
) -> AppResult<Option<SecondFactor>> {
    let code = code.trim();
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        let (Some(key_id), Some(sealed)) = (account.totp_key_id.as_deref(), account.totp_secret.as_deref()) else {
            return Ok(None);
        };
        let secret = state.keyring.open(key_id, sealed, Aad::TotpSecret { account_id: account.id })?;
        let secret: [u8; totp::SECRET_LEN] =
            secret.try_into().map_err(|_| AppError::internal("stored TOTP secret has the wrong length"))?;
        let Some(step) = totp::verify(secret, code, totp::now_unix())? else { return Ok(None) };
        let step = i64::try_from(step).map_err(AppError::internal)?;
        let claimed = repo::accounts::claim_totp_step(&mut *conn, account.id, step).await?;
        return Ok(claimed.then_some(SecondFactor::Totp));
    }
    let Some(normalized) = normalize_recovery_code(code) else { return Ok(None) };
    let used = repo::mfa::use_recovery_code(&mut *conn, account.id, &sha256(normalized.as_bytes())).await?;
    Ok(used.then_some(SecondFactor::RecoveryCode))
}

pub async fn login_mfa(
    state: &AppState,
    meta: &ClientMeta,
    presented_session: Option<&str>,
    req: LoginMfaRequest,
) -> AppResult<SignedIn<LoginResponse>> {
    let mut v = Validator::new();
    let ticket = v.required("mfa_ticket", req.mfa_ticket.as_deref()).unwrap_or_default().to_owned();
    let code = v.required("code", req.code.as_deref()).unwrap_or_default().to_owned();
    if !code.is_empty() && !(6..=32).contains(&code.chars().count()) {
        v.error("code", "invalid_format");
    }
    v.finish()?;
    if let Some(ip) = meta.ip {
        state.limits.login_ip.check(&ip)?;
    }
    if !looks_like_opaque_token(&ticket) {
        return Err(AppError::session_expired());
    }

    let mut tx = state.db.begin().await?;
    let Some(locked) = repo::mfa::lock_ticket(&mut tx, &sha256(ticket.as_bytes())).await? else {
        return Err(AppError::session_expired());
    };
    state.limits.mfa_account.check(&locked.account_id)?;
    let account =
        repo::accounts::find_by_id(&mut *tx, locked.account_id).await?.ok_or_else(AppError::session_expired)?;

    let Some(factor) = check_second_factor(state, &mut tx, &account, &code).await? else {
        repo::mfa::fail_ticket(&mut tx, locked.id).await?;
        let audit = AuditCtx::new(Actor::account(account.id, &account.name), meta.ip);
        repo::audit::insert_for_account(
            &mut *tx,
            account.id,
            &audit.event(None, "account.login_failed").meta(json!({ "reason": "invalid_mfa_code" })),
        )
        .await?;
        tx.commit().await?;
        return Err(AppError::mfa_invalid());
    };

    if !repo::mfa::consume_ticket(&mut *tx, locked.id).await? {
        return Err(AppError::session_expired());
    }
    revoke_presented_session(state, &mut tx, presented_session).await?;
    let session_token = create_session(&mut tx, account.id, meta).await?;
    let audit = AuditCtx::new(Actor::account(account.id, &account.name), meta.ip);
    repo::audit::insert_for_account(
        &mut *tx,
        account.id,
        &audit.event(None, "account.login").meta(json!({ "mfa": factor.as_str() })),
    )
    .await?;
    tx.commit().await?;
    crate::analytics::server::console_session(state, account.id, false, meta).await;
    Ok(SignedIn {
        body: LoginResponse {
            status: LoginStatus::Ok,
            account: Some(account.to_model(state.config.require_mfa)),
            mfa_ticket: None,
        },
        session_token: Some(session_token),
    })
}

/// Deletes the presented session (idempotent).
pub async fn logout(state: &AppState, presented_session: Option<&str>) -> AppResult<()> {
    if let Some(value) = presented_session.filter(|v| looks_like_opaque_token(v)) {
        let hash = sha256(value.as_bytes());
        repo::sessions::delete_by_hash(&state.db, &hash).await?;
        state.sessions.remove(&hash);
    }
    Ok(())
}

// ------------------------------------------------------------------ principal resolution

fn session_alive(cached: &CachedSession, now: OffsetDateTime) -> bool {
    cached.expires_at > now && cached.last_seen_at > now - Duration::days(i64::from(repo::sessions::IDLE_TTL_DAYS))
}

fn account_of(state: &AppState, row: repo::sessions::SessionLookup) -> AccountPrincipal {
    let require = state.config.require_mfa;
    AccountPrincipal {
        account_id: row.account_id,
        session_id: row.session_id,
        email: row.email,
        name: row.name,
        mfa_required: repo::accounts::mfa_required(require, row.mfa_enabled, row.operator, row.privileged),
        confirmed_at: row.confirmed_at,
    }
}

fn token_of(row: repo::tokens::TokenAuth) -> TokenPrincipal {
    TokenPrincipal {
        token_id: row.id,
        workspace_id: row.workspace_id,
        name: row.name,
        scopes: row.scopes.intersect(row.creator_role.grantable_scopes()),
        project_id: row.project_id,
        creator_id: row.created_by,
        creator_role: row.creator_role,
        expires_at: row.expires_at,
    }
}

/// The caller of something that stays open longer than a request, as they are now: `401` when their session or token
/// has ended. This does not count as use of the session.
pub async fn renewed(state: &AppState, caller: &Caller) -> AppResult<Caller> {
    let principal = match &caller.principal {
        Principal::Account(account) => {
            let row = repo::sessions::by_id(&state.db, account.session_id).await?;
            Principal::Account(account_of(state, row.ok_or_else(AppError::session_expired)?))
        }
        Principal::Token(token) => {
            let row = repo::tokens::by_id(&state.db, token.token_id).await?;
            Principal::Token(token_of(row.ok_or_else(AppError::unauthenticated)?))
        }
    };
    Ok(Caller { principal, ip: caller.ip })
}

/// Resolves a session cookie value to its account (`401 session_expired` otherwise).
pub async fn authenticate_session(state: &AppState, cookie_value: &str) -> AppResult<AccountPrincipal> {
    if !looks_like_opaque_token(cookie_value) {
        return Err(AppError::session_expired());
    }
    let hash = sha256(cookie_value.as_bytes());
    let now = OffsetDateTime::now_utc();
    let cached = match state.sessions.get(&hash) {
        Some(cached) => cached,
        None => {
            let epoch = state.sessions.epoch();
            let row = repo::sessions::lookup(&state.db, &hash).await?.ok_or_else(AppError::session_expired)?;
            let (last_seen_at, expires_at) = (row.last_seen_at, row.expires_at);
            let cached = CachedSession { principal: account_of(state, row), last_seen_at, expires_at };
            state.sessions.insert_if_epoch(epoch, hash, cached.clone());
            cached
        }
    };
    if !session_alive(&cached, now) {
        state.sessions.remove(&hash);
        return Err(AppError::session_expired());
    }
    if now - cached.last_seen_at > TOUCH_INTERVAL {
        state.sessions.update(&hash, CachedSession { last_seen_at: now, ..cached.clone() });
        let db = state.db.clone();
        let session_id = cached.principal.session_id;
        tokio::spawn(async move {
            if let Err(err) = repo::sessions::touch(&db, session_id).await {
                tracing::warn!(error = %err, "could not update session last_seen_at");
            }
        });
    }
    Ok(cached.principal)
}

// ------------------------------------------------------------------ recent sign-in

/// How long a sign-in or a confirmation counts, in minutes (README "Recent sign-in").
pub const RECENT_SIGN_IN_MINUTES: i32 = 10;

impl Caller {
    /// The guard of an action that outlives the session (README "Recent sign-in"), called at the
    /// start of the operation, before anything is read about its target: `403
    /// recent_sign_in_required` without a sign-in or a confirmation of this session in the last
    /// 10 minutes. API tokens cannot confirm; their handlers make these actions human-only for
    /// them or let them wait for an approval, and the approval is then guarded.
    pub async fn recent(&self, state: &AppState) -> AppResult<()> {
        match &self.principal {
            Principal::Account(account) => recent_sign_in(state, account).await,
            Principal::Token(_) => Ok(()),
        }
    }
}

/// The cached time may only refuse wrongly: before a refusal the row is read again.
pub async fn recent_sign_in(state: &AppState, account: &AccountPrincipal) -> AppResult<()> {
    if OffsetDateTime::now_utc() - account.confirmed_at < Duration::minutes(i64::from(RECENT_SIGN_IN_MINUTES)) {
        return Ok(());
    }
    if repo::sessions::confirmed_within(&state.db, account.session_id, RECENT_SIGN_IN_MINUTES).await? {
        return Ok(());
    }
    Err(AppError::recent_sign_in_required())
}

#[derive(Debug, Default, Deserialize)]
pub struct ConfirmRequest {
    pub code: Option<String>,
    pub password: Option<String>,
}

/// `POST /v1/auth/confirm`: a recent sign-in for this session. With two-step verification on, a
/// TOTP or recovery code (the password alone is refused); else the password; an account with
/// neither signs in again. Wrong answers count against the sign-in's limits and are audited.
pub async fn confirm(
    state: &AppState,
    meta: &ClientMeta,
    session: &AccountPrincipal,
    req: ConfirmRequest,
) -> AppResult<()> {
    let account =
        repo::accounts::find_by_id(&state.db, session.account_id).await?.ok_or_else(AppError::session_expired)?;
    let with = account.confirm_with();
    let mut v = Validator::new();
    match with {
        "totp" => {
            if req.password.is_some() {
                v.error("password", "not_allowed");
            }
            if let Some(code) = v.required("code", req.code.as_deref())
                && !(6..=32).contains(&code.chars().count())
            {
                v.error("code", "invalid_format");
            }
        }
        "password" => {
            if req.code.is_some() {
                v.error("code", "not_allowed");
            }
            v.password("password", req.password.as_deref(), 1);
        }
        _ => {
            return Err(AppError::new(
                http::StatusCode::FORBIDDEN,
                ErrorCode::Forbidden,
                "This account has neither a second factor nor a password: sign in again to confirm.",
            ));
        }
    }
    v.finish()?;
    if let Some(ip) = meta.ip {
        state.limits.login_ip.check(&ip)?;
    }
    let audit = AuditCtx::new(Actor::account(account.id, &account.name), meta.ip);
    // The password is checked before a connection is taken, as at sign-in: the hash queue can be
    // long and the pool is small, so waiting there must not hold a connection.
    if with == "password" {
        state.limits.login_email.check(&sha256(account.email.as_bytes()))?;
        let password = req.password.unwrap_or_default();
        // The same bounded hash queue as the sign-in.
        let verification = state.passwords.verify(password, Some(account.password_hash.clone())).await?;
        if !verification.valid {
            repo::audit::insert_for_account(
                &state.db,
                account.id,
                &audit.event(None, "account.confirm_failed").meta(json!({ "reason": "invalid_password" })),
            )
            .await?;
            return Err(AppError::invalid_credentials());
        }
    }
    let mut tx = state.db.begin().await?;
    let method = if with == "totp" {
        state.limits.mfa_account.check(&account.id)?;
        let code = req.code.unwrap_or_default();
        match check_second_factor(state, &mut tx, &account, &code).await? {
            Some(factor) => factor.as_str(),
            None => {
                repo::audit::insert_for_account(
                    &mut *tx,
                    account.id,
                    &audit.event(None, "account.confirm_failed").meta(json!({ "reason": "invalid_mfa_code" })),
                )
                .await?;
                tx.commit().await?;
                return Err(AppError::mfa_invalid());
            }
        }
    } else {
        "password"
    };
    repo::sessions::confirm(&mut *tx, session.session_id).await?.ok_or_else(AppError::session_expired)?;
    repo::audit::insert_for_account(
        &mut *tx,
        account.id,
        &audit.event(None, "account.confirmed").meta(json!({ "method": method })),
    )
    .await?;
    tx.commit().await?;
    // The next request reads the new time.
    let session_id = session.session_id;
    state.sessions.remove_where(|cached| cached.principal.session_id == session_id);
    Ok(())
}

/// Resolves a bearer token (`401 unauthenticated` otherwise). Effective scopes
/// are capped by the creator's current role.
pub async fn authenticate_token(state: &AppState, raw: &str, ip: Option<IpAddr>) -> AppResult<TokenPrincipal> {
    if !looks_like_api_token(raw) {
        return Err(AppError::unauthenticated());
    }
    let hash = sha256(raw.as_bytes());
    let now = OffsetDateTime::now_utc();
    if let Some(cached) = state.tokens.get(&hash) {
        if cached.expires_at.is_some_and(|exp| exp <= now) {
            state.tokens.remove(&hash);
            return Err(AppError::unauthenticated());
        }
        return Ok(cached);
    }
    let epoch = state.tokens.epoch();
    let row = repo::tokens::authenticate(&state.db, &hash).await?.ok_or_else(AppError::unauthenticated)?;
    let last_used_at = row.last_used_at;
    let principal = token_of(row);
    match last_used_at {
        None => {
            if repo::tokens::mark_first_use(&state.db, principal.token_id).await? {
                let audit = AuditCtx::new(Actor::token(principal.token_id, &principal.name), ip);
                let mut event = audit.event(Some(principal.workspace_id), "token.used_first").resource(Resource::new(
                    "token",
                    principal.token_id,
                    &principal.name,
                ));
                if let Some(project_id) = principal.project_id {
                    event = event.project(project_id);
                }
                repo::audit::insert(&state.db, &event).await?;
            }
        }
        Some(last) if now - last > TOUCH_INTERVAL => {
            let db = state.db.clone();
            let token_id = principal.token_id;
            tokio::spawn(async move {
                if let Err(err) = repo::tokens::touch(&db, token_id).await {
                    tracing::warn!(error = %err, "could not update token last_used_at");
                }
            });
        }
        Some(_) => {}
    }
    state.tokens.insert_if_epoch(epoch, hash, principal.clone());
    Ok(principal)
}
