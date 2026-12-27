//! Write-only, encrypted environment variables.
//!
//! Values are sealed with XChaCha20-Poly1305 (AAD = environment id + key)
//! before they reach the repository; no endpoint, log line or audit event
//! ever contains a value. Token-authenticated changes to production are held
//! for approval instead of being applied.

use serde::Deserialize;
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::crypto::Aad;
use crate::domain::{ApprovalAction, EnvironmentKind};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::models::{Approval, Variable};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::compute::EnvRow;
use crate::repo::{self, approvals::NewApproval, audit::Resource, environments::EnvironmentRef};
use crate::service::AuditCtx;
use crate::service::environments::environment_access;
use crate::state::AppState;
use crate::validation::{VARIABLE_VALUE_MAX_BYTES, is_variable_key};

/// Deliberately no `Debug`: the value must never be formatted anywhere.
#[derive(Default, Deserialize)]
pub struct SetVariableRequest {
    pub value: Option<String>,
}

pub enum Outcome<T> {
    Applied(T),
    HeldForApproval(Box<Approval>),
}

fn validate_key(key: &str) -> AppResult<()> {
    if is_variable_key(key) { Ok(()) } else { Err(AppError::field("key", "invalid_format")) }
}

pub fn variable_managed() -> AppError {
    AppError::conflict(ErrorCode::VariableManaged, "This variable is managed by the platform and cannot be changed.")
}

/// API tokens cannot change production directly.
fn needs_approval(caller: &Caller, env: &EnvironmentRef) -> bool {
    caller.principal.is_token() && env.kind == EnvironmentKind::Production
}

pub async fn list(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<Vec<Variable>> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::VariableRead, env.project_id)?;
    Ok(repo::variables::list(&state.db, env.id).await?)
}

pub async fn set(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    key: &str,
    req: SetVariableRequest,
) -> AppResult<Outcome<Variable>> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::VariableWrite, env.project_id)?;
    validate_key(key)?;
    let value = req.value.ok_or_else(|| AppError::field("value", "required"))?;
    if value.len() > VARIABLE_VALUE_MAX_BYTES {
        return Err(AppError::field("value", "too_long"));
    }
    let audit = AuditCtx::from_caller(caller);
    if repo::variables::is_managed(&state.db, env.id, key).await? {
        return Err(variable_managed());
    }

    if needs_approval(caller, &env) {
        let replaces_existing = repo::variables::exists(&state.db, env.id, key).await?;
        let approval_id = Uuid::now_v7();
        let sealed = state.keyring.seal(value.as_bytes(), Aad::ApprovalValue { approval_id })?;
        drop(value);
        let approval = request_approval(
            state,
            &audit,
            &env,
            NewApproval {
                id: approval_id,
                workspace_id: env.workspace_id,
                project_id: Some(env.project_id),
                environment_id: Some(env.id),
                action: ApprovalAction::VariableSet,
                key: Some(key),
                replaces_existing,
                value: Some(&sealed),
                requested_by: &audit.actor,
                reason: audit.reason.as_deref(),
                database: None,
                compute: None,
                billing: None,
                end_user: None,
            },
        )
        .await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }

    let sealed = state.keyring.seal(value.as_bytes(), Aad::Variable { environment_id: env.id, key })?;
    drop(value);
    let mut tx = state.db.begin().await?;
    let (variable, created) =
        repo::variables::upsert(&mut *tx, env.id, key, &sealed, &audit.actor).await?.ok_or_else(variable_managed)?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "variable.set")
            .resource(Resource { kind: "variable", id: None, name: key })
            .project(env.project_id)
            .meta(json!({ "environment_id": env.id, "environment_name": env.name, "key": key, "created": created })),
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Applied(variable))
}

/// Sets a variable in the caller's transaction, as [`set`] does. `false`: it is the platform's.
pub async fn put(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    key: &str,
    value: &str,
) -> AppResult<bool> {
    let sealed = state.keyring.seal(value.as_bytes(), Aad::Variable { environment_id: env.id, key })?;
    let Some((_, created)) = repo::variables::upsert(&mut *conn, env.id, key, &sealed, &audit.actor).await? else {
        return Ok(false);
    };
    audit_set(conn, audit, env, key, created).await?;
    Ok(true)
}

/// Gives the environment a variable that it does not have. `false`: it has one, and that stays,
/// whosever it is.
pub async fn add(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    key: &str,
    value: &str,
) -> AppResult<bool> {
    insert(conn, state, audit, env, key, value, false).await
}

/// The same with a random key that is made for this environment only: another one that begins with its variables
/// gets a key of its own.
pub async fn make(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    key: &str,
    value: &str,
) -> AppResult<bool> {
    insert(conn, state, audit, env, key, value, true).await
}

async fn insert(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    key: &str,
    value: &str,
    made: bool,
) -> AppResult<bool> {
    let sealed = state.keyring.seal(value.as_bytes(), Aad::Variable { environment_id: env.id, key })?;
    let added = repo::variables::add(&mut *conn, env.id, key, &sealed, &audit.actor, made).await?;
    if added {
        audit_set(conn, audit, env, key, true).await?;
    }
    Ok(added)
}

async fn audit_set(conn: &mut PgConnection, audit: &AuditCtx, env: &EnvRow, key: &str, created: bool) -> AppResult<()> {
    let event = audit
        .event(Some(env.workspace_id), "variable.set")
        .resource(Resource { kind: "variable", id: None, name: key })
        .project(env.project_id)
        .meta(json!({ "environment_id": env.id, "environment_name": env.name, "key": key, "created": created }));
    repo::audit::insert(conn, &event).await?;
    Ok(())
}

pub async fn delete(state: &AppState, caller: &Caller, environment_id: Uuid, key: &str) -> AppResult<Outcome<()>> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::VariableWrite, env.project_id)?;
    validate_key(key)?;
    let audit = AuditCtx::from_caller(caller);
    if repo::variables::is_managed(&state.db, env.id, key).await? {
        return Err(variable_managed());
    }

    if needs_approval(caller, &env) {
        if !repo::variables::exists(&state.db, env.id, key).await? {
            return Err(AppError::not_found());
        }
        let approval = request_approval(
            state,
            &audit,
            &env,
            NewApproval {
                id: Uuid::now_v7(),
                workspace_id: env.workspace_id,
                project_id: Some(env.project_id),
                environment_id: Some(env.id),
                action: ApprovalAction::VariableDelete,
                key: Some(key),
                replaces_existing: true,
                value: None,
                requested_by: &audit.actor,
                reason: audit.reason.as_deref(),
                database: None,
                compute: None,
                billing: None,
                end_user: None,
            },
        )
        .await?;
        return Ok(Outcome::HeldForApproval(Box::new(approval)));
    }

    let mut tx = state.db.begin().await?;
    if !repo::variables::delete(&mut *tx, env.id, key).await? {
        return Err(if repo::variables::is_managed(&mut *tx, env.id, key).await? {
            variable_managed()
        } else {
            AppError::not_found()
        });
    }
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "variable.deleted")
            .resource(Resource { kind: "variable", id: None, name: key })
            .project(env.project_id)
            .meta(json!({ "environment_id": env.id, "environment_name": env.name, "key": key })),
    )
    .await?;
    tx.commit().await?;
    Ok(Outcome::Applied(()))
}

async fn request_approval(
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvironmentRef,
    new: NewApproval<'_>,
) -> AppResult<Approval> {
    let mut tx = state.db.begin().await?;
    let approval = repo::approvals::insert(&mut tx, &new).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "approval.requested")
            .resource(Resource::new("approval", approval.id, new.key.unwrap_or(new.action.as_str())))
            .project(env.project_id)
            .meta(json!({
                "approval_action": new.action,
                "environment_id": env.id,
                "environment_name": env.name,
                "key": new.key,
                "replaces_existing": new.replaces_existing,
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(approval)
}
