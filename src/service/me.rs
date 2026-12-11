//! The signed-in account: profile, password, TOTP and sessions.
//! Only reachable with a session cookie (tokens are rejected by the handler).

use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::crypto::{Aad, new_recovery_code, normalize_recovery_code, random_array, sha256};
use crate::domain::Actor;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::models::{Account, MeResponse, RecoveryCodes, Session, TotpEnrollment};
use crate::principal::AccountPrincipal;
use crate::repo::{self, accounts::AccountRow};
use crate::service::AuditCtx;
use crate::service::auth::check_second_factor;
use crate::state::AppState;
use crate::totp;
use crate::validation::{PASSWORD_MIN, PERSON_NAME_MAX, Validator};

const RECOVERY_CODE_COUNT: usize = 10;

async fn load(state: &AppState, me: &AccountPrincipal) -> AppResult<AccountRow> {
    repo::accounts::find_by_id(&state.db, me.account_id).await?.ok_or_else(AppError::session_expired)
}

pub async fn get(state: &AppState, me: &AccountPrincipal) -> AppResult<MeResponse> {
    let account = load(state, me).await?;
    let workspaces = repo::workspaces::list_for_account(&state.db, me.account_id).await?;
    Ok(MeResponse { account: account.to_model(state.config.require_mfa), workspaces })
}

#[derive(Debug, Default, Deserialize)]
pub struct UpdateMeRequest {
    pub name: Option<String>,
}

pub async fn update(state: &AppState, me: &AccountPrincipal, req: UpdateMeRequest) -> AppResult<Account> {
    let mut v = Validator::new();
    let name = v.name("name", req.name.as_deref(), PERSON_NAME_MAX);
    v.finish()?;
    let account =
        repo::accounts::update_name(&state.db, me.account_id, &name).await?.ok_or_else(AppError::session_expired)?;
    // Cached principals carry the display name used for audit actors.
    let account_id = me.account_id;
    state.sessions.remove_where(|s| s.principal.account_id == account_id);
    Ok(account.to_model(state.config.require_mfa))
}

#[derive(Debug, Default, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: Option<String>,
    pub new_password: Option<String>,
}

/// Changes the password and revokes every other session of the account.
pub async fn change_password(
    state: &AppState,
    me: &AccountPrincipal,
    ip: Option<std::net::IpAddr>,
    req: ChangePasswordRequest,
) -> AppResult<()> {
    let mut v = Validator::new();
    let current = v.password("current_password", req.current_password.as_deref(), 1);
    let new = v.password("new_password", req.new_password.as_deref(), PASSWORD_MIN);
    v.finish()?;
    state.limits.sensitive_account.check(&me.account_id)?;

    let account = load(state, me).await?;
    if !state.passwords.verify(current, Some(account.password_hash.clone())).await?.valid {
        return Err(AppError::invalid_credentials());
    }
    let hash = state.passwords.hash(new).await?;

    let mut tx = state.db.begin().await?;
    repo::accounts::update_password_hash(&mut *tx, me.account_id, &hash).await?;
    let revoked = repo::sessions::delete_others(&mut *tx, me.account_id, me.session_id).await?;
    let audit = AuditCtx::new(Actor::account(me.account_id, &account.name), ip);
    repo::audit::insert_for_account(
        &mut *tx,
        me.account_id,
        &audit.event(None, "account.password_changed").meta(json!({ "other_sessions_revoked": revoked })),
    )
    .await?;
    tx.commit().await?;

    let (account_id, keep) = (me.account_id, me.session_id);
    state.sessions.remove_where(|s| s.principal.account_id == account_id && s.principal.session_id != keep);
    Ok(())
}

pub async fn start_totp(state: &AppState, me: &AccountPrincipal) -> AppResult<TotpEnrollment> {
    let account = load(state, me).await?;
    if account.mfa_enabled {
        return Err(AppError::conflict(ErrorCode::Conflict, "Two-factor authentication is already enabled."));
    }
    let secret = random_array::<{ totp::SECRET_LEN }>()?;
    let sealed = state.keyring.seal(&secret, Aad::TotpSecret { account_id: me.account_id })?;
    repo::accounts::set_pending_totp(&state.db, me.account_id, &sealed).await?;
    Ok(TotpEnrollment {
        secret: totp::encode_secret(&secret),
        otpauth_uri: totp::otpauth_uri(&state.config.totp_issuer, &account.email, &secret),
    })
}

#[derive(Debug, Default, Deserialize)]
pub struct CodeRequest {
    pub code: Option<String>,
}

pub async fn enable_totp(
    state: &AppState,
    me: &AccountPrincipal,
    ip: Option<std::net::IpAddr>,
    req: CodeRequest,
) -> AppResult<RecoveryCodes> {
    let mut v = Validator::new();
    let code = v.required("code", req.code.as_deref()).unwrap_or_default().to_owned();
    if !code.is_empty() && !(code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())) {
        v.error("code", "invalid_format");
    }
    v.finish()?;
    state.limits.sensitive_account.check(&me.account_id)?;

    let account = load(state, me).await?;
    if account.mfa_enabled {
        return Err(AppError::conflict(ErrorCode::Conflict, "Two-factor authentication is already enabled."));
    }
    let (Some(key_id), Some(sealed)) = (account.totp_pending_key_id.as_deref(), account.totp_pending_secret.as_deref())
    else {
        return Err(AppError::conflict(ErrorCode::Conflict, "Start TOTP enrollment first."));
    };
    let secret = state.keyring.open(key_id, sealed, Aad::TotpSecret { account_id: me.account_id })?;
    let secret: [u8; totp::SECRET_LEN] =
        secret.try_into().map_err(|_| AppError::internal("pending TOTP secret has the wrong length"))?;
    let step = totp::verify(secret, &code, totp::now_unix())?.ok_or_else(AppError::mfa_invalid)?;
    let step = i64::try_from(step).map_err(AppError::internal)?;

    let codes: Vec<String> = (0..RECOVERY_CODE_COUNT).map(|_| new_recovery_code()).collect::<AppResult<_>>()?;
    let hashes: Vec<[u8; 32]> = codes
        .iter()
        .filter_map(|c| normalize_recovery_code(c))
        .map(|normalized| sha256(normalized.as_bytes()))
        .collect();

    let mut tx = state.db.begin().await?;
    if !repo::accounts::activate_totp(&mut *tx, me.account_id, step).await? {
        return Err(AppError::conflict(ErrorCode::Conflict, "Enrollment changed, start again."));
    }
    repo::mfa::replace_recovery_codes(&mut tx, me.account_id, &hashes).await?;
    let audit = AuditCtx::new(Actor::account(me.account_id, &account.name), ip);
    repo::audit::insert_for_account(&mut *tx, me.account_id, &audit.event(None, "account.mfa_enabled")).await?;
    tx.commit().await?;
    // Cached principals carry `mfa_required`.
    let account_id = me.account_id;
    state.sessions.remove_where(|s| s.principal.account_id == account_id);
    Ok(RecoveryCodes { recovery_codes: codes })
}

#[derive(Debug, Default, Deserialize)]
pub struct DisableTotpRequest {
    pub password: Option<String>,
    pub code: Option<String>,
}

pub async fn disable_totp(
    state: &AppState,
    me: &AccountPrincipal,
    ip: Option<std::net::IpAddr>,
    req: DisableTotpRequest,
) -> AppResult<()> {
    let mut v = Validator::new();
    let password = v.password("password", req.password.as_deref(), 1);
    let code = v.required("code", req.code.as_deref()).unwrap_or_default().to_owned();
    if !code.is_empty() && !(6..=32).contains(&code.chars().count()) {
        v.error("code", "invalid_format");
    }
    v.finish()?;
    state.limits.sensitive_account.check(&me.account_id)?;

    let account = load(state, me).await?;
    if !account.mfa_enabled {
        return Err(AppError::conflict(ErrorCode::Conflict, "Two-factor authentication is not enabled."));
    }
    if !state.passwords.verify(password, Some(account.password_hash.clone())).await?.valid {
        return Err(AppError::invalid_credentials());
    }
    let mut tx = state.db.begin().await?;
    if check_second_factor(state, &mut tx, &account, &code).await?.is_none() {
        return Err(AppError::mfa_invalid());
    }
    repo::accounts::disable_totp(&mut *tx, me.account_id).await?;
    repo::mfa::delete_recovery_codes(&mut *tx, me.account_id).await?;
    let audit = AuditCtx::new(Actor::account(me.account_id, &account.name), ip);
    repo::audit::insert_for_account(&mut *tx, me.account_id, &audit.event(None, "account.mfa_disabled")).await?;
    tx.commit().await?;
    let account_id = me.account_id;
    state.sessions.remove_where(|s| s.principal.account_id == account_id);
    Ok(())
}

pub async fn list_sessions(state: &AppState, me: &AccountPrincipal) -> AppResult<Vec<Session>> {
    Ok(repo::sessions::list_active(&state.db, me.account_id, me.session_id).await?)
}

/// Revokes one of the caller's sessions; returns true when it was the current one.
pub async fn revoke_session(
    state: &AppState,
    me: &AccountPrincipal,
    ip: Option<std::net::IpAddr>,
    session_id: Uuid,
) -> AppResult<bool> {
    let mut tx = state.db.begin().await?;
    if !repo::sessions::delete_owned(&mut *tx, me.account_id, session_id).await? {
        return Err(AppError::not_found());
    }
    let current = session_id == me.session_id;
    let audit = AuditCtx::new(Actor::account(me.account_id, &me.name), ip);
    repo::audit::insert_for_account(
        &mut *tx,
        me.account_id,
        &audit.event(None, "account.session_revoked").meta(json!({ "session_id": session_id, "current": current })),
    )
    .await?;
    tx.commit().await?;
    state.sessions.remove_where(|s| s.principal.session_id == session_id);
    Ok(current)
}
