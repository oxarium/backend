//! API tokens: `oxt_` + 256 random bits, only a SHA-256 hash and a short
//! display prefix are stored. Scopes are capped by the creator's role.

use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::crypto::{API_TOKEN_DISPLAY_PREFIX_LEN, new_api_token, sha256};
use crate::domain::{Scope, ScopeSet};
use crate::error::{AppError, AppResult};
use crate::models::{ApiToken, ApiTokenCreated, TokenInfo};
use crate::policy::{Action, workspace_access};
use crate::principal::{AccountPrincipal, Caller};
use crate::repo::{self, audit::Resource, tokens::NewToken};
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::{NAME_MAX, Validator, parse_uuid};

/// Lifetime of a new token when the request names none.
pub const DEFAULT_EXPIRES_IN_DAYS: i64 = 30;
/// The longest lifetime a token may have.
pub const MAX_EXPIRES_IN_DAYS: i64 = 365;

#[derive(Debug, Default, Deserialize)]
pub struct CreateTokenRequest {
    pub name: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub project_id: Option<String>,
    pub expires_in_days: Option<i64>,
}

pub async fn list(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Vec<ApiToken>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::TokensManage)?;
    Ok(repo::tokens::list_active(&state.db, workspace_id).await?)
}

fn parse_scopes(v: &mut Validator, raw: Option<&[String]>) -> ScopeSet {
    let Some(raw) = raw else {
        v.error("scopes", "required");
        return ScopeSet::default();
    };
    if raw.is_empty() {
        v.error("scopes", "too_short");
    }
    let mut seen = std::collections::HashSet::new();
    let mut scopes = Vec::with_capacity(raw.len());
    for (i, s) in raw.iter().enumerate() {
        match Scope::parse(s) {
            Some(scope) if seen.insert(scope) => scopes.push(scope),
            Some(_) => v.error(&format!("scopes[{i}]"), "duplicate"),
            None => v.error(&format!("scopes[{i}]"), "invalid_value"),
        }
    }
    scopes.into_iter().collect()
}

pub async fn create(
    state: &AppState,
    creator: &AccountPrincipal,
    caller: &Caller,
    workspace_id: Uuid,
    req: CreateTokenRequest,
) -> AppResult<ApiTokenCreated> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::TokensManage)?;
    crate::platform::prepaid::require_active(&state.db, workspace_id).await?;

    let mut v = Validator::new();
    let name = v.name("name", req.name.as_deref(), NAME_MAX);
    let scopes = parse_scopes(&mut v, req.scopes.as_deref());
    let project_id = match req.project_id.as_deref() {
        None => None,
        Some(raw) => {
            let parsed = parse_uuid(raw);
            if parsed.is_none() {
                v.error("project_id", "invalid_format");
            }
            parsed
        }
    };
    // Every new token expires (#41): no value means the default, and there
    // is no "never". Tokens made before keep their `NULL` expiry.
    let expires_in_days = match req.expires_in_days {
        None => DEFAULT_EXPIRES_IN_DAYS,
        Some(days) if (1..=MAX_EXPIRES_IN_DAYS).contains(&days) => days,
        Some(_) => {
            v.error("expires_in_days", "out_of_range");
            DEFAULT_EXPIRES_IN_DAYS
        }
    };
    v.finish()?;

    if !scopes.is_subset_of(access.role.grantable_scopes()) {
        return Err(AppError::forbidden());
    }
    if let Some(project_id) = project_id {
        let in_workspace =
            repo::projects::get(&state.db, project_id).await?.is_some_and(|p| p.workspace_id == workspace_id);
        if !in_workspace {
            return Err(AppError::field("project_id", "not_found"));
        }
    }

    let secret = new_api_token()?;
    let prefix: String = secret.chars().take(API_TOKEN_DISPLAY_PREFIX_LEN).collect();
    let mut tx = state.db.begin().await?;
    let token = repo::tokens::insert(
        &mut *tx,
        &NewToken {
            workspace_id,
            name: &name,
            token_hash: &sha256(secret.as_bytes()),
            prefix: &prefix,
            scopes,
            project_id,
            expires_in_days: i32::try_from(expires_in_days).ok(),
            created_by: creator.account_id,
            created_by_name: &creator.name,
        },
    )
    .await?;
    let audit = AuditCtx::from_caller(caller);
    let mut event = audit
        .event(Some(workspace_id), "token.created")
        .resource(Resource::new("token", token.id, &token.name))
        .meta(json!({
            "prefix": token.prefix,
            "scopes": token.scopes,
            "project_id": token.project_id,
            "expires_at": token.expires_at.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()),
        }));
    if let Some(project_id) = project_id {
        event = event.project(project_id);
    }
    repo::audit::insert(&mut *tx, &event).await?;
    tx.commit().await?;
    Ok(ApiTokenCreated { token, secret })
}

pub async fn revoke(state: &AppState, caller: &Caller, workspace_id: Uuid, token_id: Uuid) -> AppResult<()> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::TokensManage)?;
    let mut tx = state.db.begin().await?;
    let name = repo::tokens::revoke(&mut *tx, workspace_id, token_id).await?.ok_or_else(AppError::not_found)?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit.event(Some(workspace_id), "token.revoked").resource(Resource::new("token", token_id, &name)),
    )
    .await?;
    tx.commit().await?;
    state.tokens.remove_where(|t| t.token_id == token_id);
    Ok(())
}

/// `GET /v1/auth/token`: the calling token and its workspace (bearer only;
/// session callers get `404`). Scopes are the effective ones (capped by the
/// creator's current role).
pub async fn describe_caller(state: &AppState, caller: &Caller) -> AppResult<TokenInfo> {
    let crate::principal::Principal::Token(token) = &caller.principal else {
        return Err(AppError::not_found());
    };
    let access = workspace_access(&state.db, &caller.principal, token.workspace_id).await?;
    access.require(Action::WorkspaceRead)?;
    let mut info =
        repo::tokens::get(&state.db, token.workspace_id, token.token_id).await?.ok_or_else(AppError::not_found)?;
    info.scopes = token.scopes;
    let workspace = repo::workspaces::get(&state.db, token.workspace_id).await?.ok_or_else(AppError::not_found)?;
    Ok(TokenInfo { token: info, workspace: workspace.with_role(access.role) })
}
