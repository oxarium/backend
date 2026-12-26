//! Authenticated callers.

use std::net::IpAddr;

use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{Actor, Role, ScopeSet};

#[derive(Clone, Debug)]
pub struct AccountPrincipal {
    pub account_id: Uuid,
    pub session_id: Uuid,
    pub email: String,
    pub name: String,
    /// WS-04: unsafe requests outside `/v1/auth/*` and `/v1/me/*` answer
    /// `403 mfa_setup_required` (computed at lookup, cached like the session).
    pub mfa_required: bool,
    /// The session's last sign-in or confirmation (README "Recent sign-in"), as cached: it may be
    /// older than the row, never newer.
    pub confirmed_at: OffsetDateTime,
}

#[derive(Clone, Debug)]
pub struct TokenPrincipal {
    pub token_id: Uuid,
    pub workspace_id: Uuid,
    pub name: String,
    /// Effective scopes: the token's scopes intersected with what the
    /// creator's *current* role may grant.
    pub scopes: ScopeSet,
    pub project_id: Option<Uuid>,
    pub creator_id: Uuid,
    pub creator_role: Role,
    pub expires_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug)]
pub enum Principal {
    Account(AccountPrincipal),
    Token(TokenPrincipal),
}

impl Principal {
    pub fn actor(&self) -> Actor {
        match self {
            Principal::Account(a) => Actor::account(a.account_id, &a.name),
            Principal::Token(t) => Actor::token(t.token_id, &t.name),
        }
    }

    /// The account behind it: for a token the one that made it.
    pub fn person(&self) -> Uuid {
        match self {
            Principal::Account(a) => a.account_id,
            Principal::Token(t) => t.creator_id,
        }
    }

    pub fn is_token(&self) -> bool {
        matches!(self, Principal::Token(_))
    }
}

/// The caller of an authenticated endpoint plus request metadata for audit.
#[derive(Clone, Debug)]
pub struct Caller {
    pub principal: Principal,
    pub ip: Option<IpAddr>,
}

impl Caller {
    pub fn actor(&self) -> Actor {
        self.principal.actor()
    }

    pub fn ip_string(&self) -> Option<String> {
        self.ip.map(|ip| ip.to_string())
    }
}
