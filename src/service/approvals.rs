//! Approvals of token-requested production changes. Approve/reject lock the
//! approval row, re-check that it is still pending and unexpired, and apply
//! the change in the same transaction.

use std::time::Duration;

use serde::Deserialize;
use serde_json::json;
use tokio::sync::SemaphorePermit;
use uuid::Uuid;

use crate::crypto::Aad;
use crate::domain::{Actor, ApprovalAction, ApprovalStatus};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::models::Approval;
use crate::policy::{Access, Action, workspace_access};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::{NOTE_MAX, Page, PageRequest};

#[derive(Debug, Default, Deserialize)]
pub struct RejectRequest {
    pub note: Option<String>,
}

pub async fn list(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    status: Option<ApprovalStatus>,
    project_id: Option<Uuid>,
    page: PageRequest,
) -> AppResult<Page<Approval>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::ApprovalsRead)?;
    // `?project_id=` filters on the server; a token pinned to one project
    // sees nothing of another.
    let project = match (access.project_filter(), project_id) {
        (Some(pinned), Some(asked)) if pinned != asked => return Ok(Page { data: Vec::new(), next_cursor: None }),
        (pinned, asked) => pinned.or(asked),
    };
    let rows = repo::approvals::list(&state.db, workspace_id, project, status, page.before, page.fetch_limit()).await?;
    Ok(Page::from_rows(rows, page, |a| a.id))
}

async fn approval_access(state: &AppState, caller: &Caller, approval_id: Uuid) -> AppResult<(Approval, Access)> {
    let approval = repo::approvals::get(&state.db, approval_id).await?.ok_or_else(AppError::not_found)?;
    let access = workspace_access(&state.db, &caller.principal, approval.workspace_id).await?;
    visible(&access, approval.resource.project_id)?;
    Ok((approval, access))
}

/// A workspace-level approval (no project) is invisible to a token pinned to a project.
fn visible(access: &Access, project_id: Option<Uuid>) -> AppResult<()> {
    match (project_id, access.project_filter()) {
        (Some(project_id), _) => access.ensure_project_visible(project_id),
        (None, Some(_)) => Err(AppError::not_found()),
        (None, None) => Ok(()),
    }
}

fn require_for(access: &Access, action: Action, project_id: Option<Uuid>) -> AppResult<()> {
    visible(access, project_id)?;
    access.require(action)
}

pub async fn get(state: &AppState, caller: &Caller, approval_id: Uuid) -> AppResult<Approval> {
    let (approval, access) = approval_access(state, caller, approval_id).await?;
    require_for(&access, Action::ApprovalsRead, approval.resource.project_id)?;
    Ok(approval)
}

fn not_pending() -> AppError {
    AppError::conflict(ErrorCode::ApprovalNotPending, "This approval is no longer pending.")
}

/// How long a decision waits for its turn: as long as for a connection.
const TURN_WAIT: Duration = Duration::from_secs(15);

/// Money and bans are done on connections of their own while the approval stays locked. A few at a time, else each of
/// them would hold one connection and wait for another: who decides one takes a turn before anything is locked.
async fn turn(state: &AppState, action: ApprovalAction) -> AppResult<Option<SemaphorePermit<'_>>> {
    if !action.is_money() && !matches!(action, ApprovalAction::UserBan | ApprovalAction::UserUnban) {
        return Ok(None);
    }
    match tokio::time::timeout(TURN_WAIT, state.approving.acquire()).await {
        Ok(Ok(turn)) => Ok(Some(turn)),
        _ => Err(AppError::overloaded()),
    }
}

/// Locks the approval and checks it can still be decided. An approval that
/// expired but was not yet swept is expired here (with its audit event).
async fn lock_pending(state: &AppState, approval_id: Uuid) -> AppResult<(crate::pool::Tx, repo::approvals::Locked)> {
    let mut tx = state.db.begin().await?;
    let locked = repo::approvals::lock_for_decision(&mut tx, approval_id).await?.ok_or_else(AppError::not_found)?;
    if locked.status != ApprovalStatus::Pending {
        return Err(not_pending());
    }
    if locked.is_expired {
        repo::approvals::expire_due(&mut *tx, Some(approval_id)).await?;
        tx.commit().await?;
        return Err(not_pending());
    }
    Ok((tx, locked))
}

pub async fn approve(state: &AppState, caller: &Caller, approval_id: Uuid) -> AppResult<Approval> {
    let (approval, access) = approval_access(state, caller, approval_id).await?;
    require_for(&access, Action::ApprovalDecide, approval.resource.project_id)?;
    // Counted by what it approves (README "Recent sign-in").
    if approval.action.needs_recent_sign_in() {
        caller.recent(state).await?;
    }
    let audit = AuditCtx::from_caller(caller);
    // Those are in another database: looked at before anything is locked.
    let passkeys = match approval.action {
        ApprovalAction::AuthPasskeys => Some(crate::service::project_passkeys::look(state, &approval).await?),
        _ => None,
    };

    let own = turn(state, approval.action).await?;
    let (mut tx, locked) = lock_pending(state, approval_id).await?;
    if own.is_some() {
        tx.apart();
    }
    let requester =
        Actor::from_columns(&locked.requested_by_type, locked.requested_by_id, locked.requested_by_name.clone());
    let mut effects = crate::db::controller::Effects::default();
    // `data_api.update`: whether it switched the API on, for what follows the commit.
    let mut data_api = None;
    let applied = if locked.action.is_money() {
        // Runs as the approver (their role is checked again) on its own
        // connections, idempotently per approval, while this row stays locked.
        crate::service::billing::approvals::apply_approved(state, caller, &locked).await?
    } else {
        // It can be the one that an add-on runs in.
        let env = repo::environments::inside(&mut *tx, locked.environment()?).await?.ok_or_else(AppError::not_found)?;
        match locked.action {
            ApprovalAction::VariableSet => {
                let key = locked.key.as_deref().ok_or_else(|| AppError::internal("variable approval without key"))?;
                let build = locked.params.as_ref().and_then(|params| params["build"].as_bool());
                let sealed = match (locked.value_key_id.as_deref(), locked.value_sealed.as_deref()) {
                    (Some(key_id), Some(blob)) => {
                        let value = state.keyring.open(key_id, blob, Aad::ApprovalValue { approval_id })?;
                        Some(state.keyring.seal(&value, Aad::Variable { environment_id: env.id, key })?)
                    }
                    // Only whether builds see it.
                    _ => None,
                };
                let (_, created) =
                    crate::service::variables::write(&mut tx, env.id, key, sealed.as_ref(), &requester, build).await?;
                repo::audit::insert(
                    &mut *tx,
                    &audit
                        .event(Some(env.workspace_id), "variable.set")
                        .resource(Resource { kind: "variable", id: None, name: key })
                        .project(env.project_id)
                        .meta(json!({
                            "environment_id": env.id,
                            "environment_name": env.name,
                            "key": key,
                            "created": created,
                            "approval_id": approval_id,
                            "requested_by": requester,
                        })),
                )
                .await?;
                json!({ "created": created })
            }
            ApprovalAction::VariableDelete => {
                let key = locked.key.as_deref().ok_or_else(|| AppError::internal("variable approval without key"))?;
                let existed = repo::variables::delete(&mut *tx, env.id, key).await?;
                repo::audit::insert(
                    &mut *tx,
                    &audit
                        .event(Some(env.workspace_id), "variable.deleted")
                        .resource(Resource { kind: "variable", id: None, name: key })
                        .project(env.project_id)
                        .meta(json!({
                            "environment_id": env.id,
                            "environment_name": env.name,
                            "key": key,
                            "existed": existed,
                            "approval_id": approval_id,
                            "requested_by": requester,
                        })),
                )
                .await?;
                json!({ "existed": existed })
            }
            ApprovalAction::DeploymentRelease => {
                let (result, done) = crate::service::deployments::apply_approved(&mut tx, &locked).await?;
                effects = done;
                result
            }
            ApprovalAction::MigrationCutover => crate::service::imports::apply_approved(&mut tx, &locked).await?,
            ApprovalAction::UserBan | ApprovalAction::UserUnban => {
                crate::service::accounts::apply_approved(&mut tx, state, &audit, &locked, &requester).await?
            }
            ApprovalAction::AuthPasskeys => {
                let looked = passkeys.ok_or_else(|| AppError::internal("passkeys approval that nobody looked at"))?;
                crate::service::project_passkeys::apply_approved(&mut tx, &audit, &locked, &requester, looked).await?
            }
            ApprovalAction::DataApiUpdate => {
                let (turned_on, done) =
                    crate::service::data_api::apply_approved(&mut tx, state, &audit, &locked, &requester).await?;
                effects = done;
                data_api = Some(turned_on);
                json!({ "switched_on": turned_on })
            }
            ApprovalAction::AppBackup | ApprovalAction::AppBackupSettings => {
                let (result, done) =
                    crate::service::app_backups::apply_approved(&mut tx, state, &audit, &locked, &requester).await?;
                effects = done;
                result
            }
            ApprovalAction::AppRestore => {
                let (result, done) =
                    crate::service::app_restores::apply_approved(&mut tx, state, &audit, &locked, &requester).await?;
                effects = done;
                result
            }
            ApprovalAction::AddonAdd | ApprovalAction::AddonChange | ApprovalAction::AddonRemove => {
                let (result, done) =
                    crate::service::addons::apply_approved(&mut tx, state, &audit, &locked, &requester).await?;
                effects = done;
                result
            }
            action if action.is_compute() => {
                let (result, done) =
                    crate::service::compute::apply_approved(&mut tx, state, &audit, &locked, &requester).await?;
                effects = done;
                result
            }
            _ => {
                let (result, done) =
                    crate::service::databases::apply_approved(&mut tx, state, &audit, &locked, &requester).await?;
                effects = done;
                result
            }
        }
    };
    repo::approvals::decide(&mut *tx, approval_id, ApprovalStatus::Approved, &audit.actor, None).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(locked.workspace_id), "approval.approved")
            .resource(Resource::new("approval", approval_id, locked.subject()))
            .maybe_project(locked.project_id)
            .meta(json!({
                "approval_action": locked.action,
                "environment_id": locked.environment_id,
                "key": locked.key,
                "database_id": locked.database_id,
                "deployment_id": locked.deployment_id,
                "service_id": locked.service_id,
                "result": applied,
            })),
    )
    .await?;
    effects.commit(state, tx).await?;
    match locked.action {
        ApprovalAction::MigrationCutover => state.imports.kick(),
        ApprovalAction::AuthPasskeys => state.enduser.forget_workspace(locked.workspace_id),
        _ => {}
    }
    if let Some(turned_on) = data_api {
        crate::service::data_api::changed(state, turned_on).await;
    }
    repo::approvals::get(&state.db, approval_id).await?.ok_or_else(AppError::not_found)
}

pub async fn reject(state: &AppState, caller: &Caller, approval_id: Uuid, req: RejectRequest) -> AppResult<Approval> {
    let (approval, access) = approval_access(state, caller, approval_id).await?;
    require_for(&access, Action::ApprovalDecide, approval.resource.project_id)?;
    let note = req.note.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty());
    if note.as_ref().is_some_and(|n| n.chars().count() > NOTE_MAX) {
        return Err(AppError::field("note", "too_long"));
    }
    let audit = AuditCtx::from_caller(caller);
    let _turn = turn(state, approval.action).await?;
    let (mut tx, locked) = lock_pending(state, approval_id).await?;
    repo::approvals::decide(&mut *tx, approval_id, ApprovalStatus::Rejected, &audit.actor, note.as_deref()).await?;
    if locked.action == ApprovalAction::MigrationCutover {
        crate::service::imports::on_rejected(&mut tx, &locked).await?;
    }
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(locked.workspace_id), "approval.rejected")
            .resource(Resource::new("approval", approval_id, locked.subject()))
            .maybe_project(locked.project_id)
            .meta(json!({
                "approval_action": locked.action,
                "environment_id": locked.environment_id,
                "key": locked.key,
                "database_id": locked.database_id,
                "deployment_id": locked.deployment_id,
                "service_id": locked.service_id,
                "has_note": note.is_some(),
            })),
    )
    .await?;
    tx.commit().await?;
    if locked.action == ApprovalAction::DeploymentRelease {
        // The controller fails the deployment (`approval_rejected`).
        crate::compute::attention(state, &[locked.environment()?]).await;
    }
    repo::approvals::get(&state.db, approval_id).await?.ok_or_else(AppError::not_found)
}
