//! Members and role changes. Membership changes lock the workspace row so the
//! last-owner rule holds under concurrency.

use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::domain::Role;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::models::Member;
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::Validator;

#[derive(Debug, Default, Deserialize)]
pub struct RoleRequest {
    pub role: Option<String>,
}

/// Inviting or making an owner or admin gives another way in (README "Recent sign-in").
pub fn gives_admin(raw: Option<&str>) -> bool {
    raw.and_then(Role::parse).is_some_and(|r| matches!(r, Role::Owner | Role::Admin))
}

pub fn parse_role(v: &mut Validator, raw: Option<&str>) -> Role {
    match v.required("role", raw) {
        Some(raw) => Role::parse(raw).unwrap_or_else(|| {
            v.error("role", "invalid_value");
            Role::Viewer
        }),
        None => Role::Viewer,
    }
}

fn last_owner() -> AppError {
    AppError::conflict(ErrorCode::LastOwner, "A workspace must keep at least one owner.")
}

pub async fn list(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Vec<Member>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::MembersRead)?;
    Ok(repo::members::list(&state.db, workspace_id).await?)
}

pub async fn change_role(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    account_id: Uuid,
    req: RoleRequest,
) -> AppResult<Member> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::MembersManage)?;
    let mut v = Validator::new();
    let new_role = parse_role(&mut v, req.role.as_deref());
    v.finish()?;

    let mut tx = state.db.begin().await?;
    repo::workspaces::lock(&mut tx, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let target = repo::members::get(&mut *tx, workspace_id, account_id).await?.ok_or_else(AppError::not_found)?;
    if new_role == Role::Owner || target.role == Role::Owner {
        access.require(Action::OwnersManage)?;
    }
    if target.role == new_role {
        return Ok(target);
    }
    if target.role == Role::Owner && repo::members::count_owners(&mut *tx, workspace_id).await? <= 1 {
        return Err(last_owner());
    }
    repo::members::update_role(&mut *tx, workspace_id, account_id, new_role).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "member.role_changed")
            .resource(Resource::new("member", account_id, &target.email))
            .meta(json!({ "from": target.role, "to": new_role })),
    )
    .await?;
    tx.commit().await?;
    // Again after the commit: a lookup between the change and the commit
    // read the old role.
    crate::policy::forget_roles();
    // Tokens made by this member are capped by their (new) role.
    state.tokens.remove_where(|t| t.workspace_id == workspace_id && t.creator_id == account_id);
    state.forget_account_sessions(account_id);
    Ok(Member { role: new_role, ..target })
}

/// Removes a member, or lets the caller leave when `account_id` is theirs.
/// Tokens the member created in this workspace are revoked.
pub async fn remove(state: &AppState, caller: &Caller, workspace_id: Uuid, account_id: Uuid) -> AppResult<()> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    let leaving = access.account_id() == Some(account_id);
    if !leaving {
        access.require(Action::MembersManage)?;
    }

    let mut tx = state.db.begin().await?;
    repo::workspaces::lock(&mut tx, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let target = repo::members::get(&mut *tx, workspace_id, account_id).await?.ok_or_else(AppError::not_found)?;
    if !leaving && target.role == Role::Owner {
        access.require(Action::OwnersManage)?;
    }
    if target.role == Role::Owner && repo::members::count_owners(&mut *tx, workspace_id).await? <= 1 {
        return Err(last_owner());
    }
    repo::members::delete(&mut *tx, workspace_id, account_id).await?;
    let revoked = repo::tokens::revoke_by_creator(&mut *tx, workspace_id, account_id).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "member.removed")
            .resource(Resource::new("member", account_id, &target.email))
            .meta(json!({ "role": target.role, "left": leaving, "tokens_revoked": revoked.len() })),
    )
    .await?;
    tx.commit().await?;
    crate::policy::forget_roles();
    state.tokens.remove_where(|t| t.workspace_id == workspace_id && t.creator_id == account_id);
    Ok(())
}
