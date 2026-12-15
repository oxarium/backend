//! Invitations: random 256-bit link token (only its SHA-256 stored), 7-day expiry.

use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::crypto::{looks_like_invitation_token, new_invitation_token, sha256};
use crate::domain::{Actor, Role};
use crate::error::{AppError, AppResult, ErrorCode, unique_violation};
use crate::models::{Invitation, InvitationCreated, InvitationPreview, Workspace};
use crate::policy::{Action, workspace_access};
use crate::principal::{AccountPrincipal, Caller};
use crate::repo::{self, audit::Resource};
use crate::service::auth::{SignedIn, create_session};
use crate::service::members::parse_role;
use crate::service::{AuditCtx, ClientMeta};
use crate::state::AppState;
use crate::validation::{PASSWORD_MIN, PERSON_NAME_MAX, Validator};

#[derive(Debug, Default, Deserialize)]
pub struct CreateInvitationRequest {
    pub email: Option<String>,
    pub role: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct AcceptInvitationRequest {
    pub name: Option<String>,
    pub password: Option<String>,
}

pub async fn list(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Vec<Invitation>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::MembersManage)?;
    Ok(repo::invitations::list_pending(&state.db, workspace_id).await?)
}

pub async fn create(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    req: CreateInvitationRequest,
) -> AppResult<InvitationCreated> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::MembersManage)?;
    crate::platform::prepaid::require_active(&state.db, workspace_id).await?;
    let mut v = Validator::new();
    let email = v.email("email", req.email.as_deref());
    let role = parse_role(&mut v, req.role.as_deref());
    v.finish()?;
    if role == Role::Owner {
        access.require(Action::OwnersManage)?;
    }

    let token = new_invitation_token()?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    if repo::members::email_is_member(&mut *tx, workspace_id, &email).await? {
        return Err(AppError::conflict(ErrorCode::EmailTaken, "This email already belongs to a member."));
    }
    repo::invitations::purge_expired_for(&mut tx, workspace_id, &email).await?;
    let row =
        match repo::invitations::insert(&mut *tx, workspace_id, &email, role, &sha256(token.as_bytes()), &audit.actor)
            .await
        {
            Ok(row) => row,
            Err(err) if unique_violation(&err).is_some() => {
                return Err(AppError::conflict(ErrorCode::Conflict, "This email already has a pending invitation."));
            }
            Err(err) => return Err(err.into()),
        };
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "member.invited")
            .resource(Resource::new("invitation", row.id, &row.email))
            .meta(json!({ "email": row.email, "role": row.role })),
    )
    .await?;
    tx.commit().await?;
    Ok(InvitationCreated {
        invitation: row.into(),
        accept_url: format!("{}/invite/{token}", state.config.public_dashboard_url),
    })
}

pub async fn revoke(state: &AppState, caller: &Caller, workspace_id: Uuid, invitation_id: Uuid) -> AppResult<()> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::MembersManage)?;
    let mut tx = state.db.begin().await?;
    let row = repo::invitations::delete_pending(&mut *tx, workspace_id, invitation_id)
        .await?
        .ok_or_else(AppError::not_found)?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "member.invitation_revoked")
            .resource(Resource::new("invitation", row.id, &row.email))
            .meta(json!({ "email": row.email, "role": row.role })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

fn hash_link_token(token: &str) -> AppResult<[u8; 32]> {
    if looks_like_invitation_token(token) { Ok(sha256(token.as_bytes())) } else { Err(AppError::not_found()) }
}

pub async fn preview(state: &AppState, meta: &ClientMeta, token: &str) -> AppResult<InvitationPreview> {
    if let Some(ip) = meta.ip {
        state.limits.invitation_ip.check(&ip)?;
    }
    let hash = hash_link_token(token)?;
    let invitation = repo::invitations::find_open(&state.db, &hash).await?.ok_or_else(AppError::not_found)?;
    let account_exists = repo::accounts::email_exists(&state.db, &invitation.email).await?;
    Ok(InvitationPreview {
        workspace_name: invitation.workspace_name,
        email: invitation.email,
        role: invitation.role,
        expires_at: invitation.expires_at,
        account_exists,
    })
}

/// Accepts an invitation:
/// - signed in as the invited email: joins;
/// - otherwise, if an account with that email exists: `409 sign_in_required`;
/// - otherwise: creates the account from `name` + `password`, joins, signs in.
pub async fn accept(
    state: &AppState,
    meta: &ClientMeta,
    session: Option<&AccountPrincipal>,
    presented_cookie: Option<&str>,
    token: &str,
    req: AcceptInvitationRequest,
) -> AppResult<SignedIn<Workspace>> {
    if let Some(ip) = meta.ip {
        state.limits.invitation_ip.check(&ip)?;
    }
    let hash = hash_link_token(token)?;
    let invitation = repo::invitations::find_open(&state.db, &hash).await?.ok_or_else(AppError::not_found)?;

    // Accepting is exempt from WS-04 (`/v1/invitations/*`): an account that
    // still has to turn on TOTP may join; its other changes stay blocked.
    if let Some(me) = session.filter(|s| s.email == invitation.email) {
        let mut tx = state.db.begin().await?;
        let locked = repo::invitations::lock_open(&mut tx, &hash).await?.ok_or_else(AppError::not_found)?;
        if !repo::members::insert(&mut *tx, locked.workspace_id, me.account_id, locked.role).await? {
            return Err(AppError::conflict(ErrorCode::Conflict, "You are already a member of this workspace."));
        }
        let workspace = join(&mut tx, &locked, Actor::account(me.account_id, &me.name), meta).await?;
        tx.commit().await?;
        state.forget_account_sessions(me.account_id);
        return Ok(SignedIn { body: workspace, session_token: None });
    }

    if repo::accounts::email_exists(&state.db, &invitation.email).await? {
        return Err(sign_in_required());
    }
    let mut v = Validator::new();
    let name = v.name("name", req.name.as_deref(), PERSON_NAME_MAX);
    let password = v.password("password", req.password.as_deref(), PASSWORD_MIN);
    v.finish()?;
    let password_hash = state.passwords.hash(password).await?;

    let mut tx = state.db.begin().await?;
    let locked = repo::invitations::lock_open(&mut tx, &hash).await?.ok_or_else(AppError::not_found)?;
    let account = match repo::accounts::insert(&mut *tx, &locked.email, &name, &password_hash).await {
        Ok(account) => account,
        Err(err) if unique_violation(&err).is_some() => return Err(sign_in_required()),
        Err(err) => return Err(err.into()),
    };
    repo::members::insert(&mut *tx, locked.workspace_id, account.id, locked.role).await?;
    let workspace = join(&mut tx, &locked, Actor::account(account.id, &account.name), meta).await?;
    if let Some(old) = presented_cookie.filter(|v| crate::crypto::looks_like_opaque_token(v)) {
        let old_hash = sha256(old.as_bytes());
        repo::sessions::delete_by_hash(&mut *tx, &old_hash).await?;
        state.sessions.remove(&old_hash);
    }
    let session_token = create_session(&mut tx, account.id, meta).await?;
    crate::analytics::server::console_session(state, account.id, true, meta).await;
    tx.commit().await?;
    Ok(SignedIn { body: workspace, session_token: Some(session_token) })
}

fn sign_in_required() -> AppError {
    AppError::conflict(ErrorCode::SignInRequired, "An account with this email exists; sign in to accept.")
}

async fn join(
    conn: &mut sqlx::PgConnection,
    invitation: &repo::invitations::OpenInvitation,
    actor: Actor,
    meta: &ClientMeta,
) -> AppResult<Workspace> {
    repo::invitations::mark_accepted(&mut *conn, invitation.id).await?;
    let audit = AuditCtx::new(actor, meta.ip);
    let account_id = audit.actor.id.unwrap_or_default();
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(invitation.workspace_id), "member.joined")
            .resource(Resource::new("member", account_id, &invitation.email))
            .meta(json!({ "role": invitation.role, "invitation_id": invitation.id })),
    )
    .await?;
    let row = repo::workspaces::get(&mut *conn, invitation.workspace_id).await?.ok_or_else(AppError::not_found)?;
    Ok(row.with_role(invitation.role))
}
