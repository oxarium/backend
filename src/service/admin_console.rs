//! The cloud admin console (contract admin.md): operators manage every customer's accounts,
//! projects, money and compute. Every route is behind `OperatorAuth` (404 to anyone else);
//! actions and opened details are audited as instance-level events.

use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{AppError, AppResult, ErrorCode};
use crate::principal::Caller;
use crate::repo;
use crate::repo::admin_console::{
    AccountFilter, AccountRow, ComputeFilter, ComputeInstance, ProjectFilter, ProjectRow, contains_pattern,
};
use crate::repo::audit::Resource;
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::{Page, PageRequest, Validator};

const REASON_MAX: usize = 500;
const Q_MAX: usize = 100;

fn optional_bool(v: &mut Validator, field: &str, raw: Option<&str>) -> Option<bool> {
    match raw {
        None => None,
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(_) => {
            v.error(field, "invalid_value");
            None
        }
    }
}

fn search(v: &mut Validator, raw: Option<&str>) -> Option<String> {
    raw.map(|q| contains_pattern(&v.name("q", Some(q), Q_MAX)))
}

/// The typed confirmation of a destructive action.
fn confirm(expected: &str, given: Option<&str>, what: &str) -> AppResult<()> {
    if given.map(str::trim) != Some(expected) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            format!("Type the {what} exactly to confirm."),
        ));
    }
    Ok(())
}

/// The operator behind a cookie-only admin request.
fn operator_id(caller: &Caller) -> Option<Uuid> {
    match &caller.principal {
        crate::principal::Principal::Account(a) => Some(a.account_id),
        crate::principal::Principal::Token(_) => None,
    }
}

/// `admin.viewed` for an opened customer detail, at most once an hour per operator and target.
async fn audit_viewed(state: &AppState, caller: &Caller, kind: &'static str, id: Uuid, name: &str) -> AppResult<()> {
    let Some(operator) = operator_id(caller) else { return Ok(()) };
    if repo::admin_console::viewed_recently(&state.db, operator, kind, id).await? {
        return Ok(());
    }
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(&state.db, &audit.event(None, "admin.viewed").resource(Resource::new(kind, id, name))).await?;
    Ok(())
}

// ------------------------------------------------------------------ accounts

#[derive(Debug, Deserialize)]
pub struct AccountListQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub q: Option<String>,
    pub status: Option<String>,
    pub operator: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminAccount {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub operator: bool,
    pub mfa_enabled: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub disabled_at: Option<OffsetDateTime>,
    pub workspaces: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<AccountRow> for AdminAccount {
    fn from(r: AccountRow) -> Self {
        Self {
            id: r.id,
            email: r.email,
            name: r.name,
            operator: r.operator,
            mfa_enabled: r.mfa_enabled,
            disabled_at: r.disabled_at,
            workspaces: r.workspaces,
            last_seen_at: r.last_seen_at,
            created_at: r.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AccountWorkspace {
    pub id: Uuid,
    pub name: String,
    pub role: String,
}

#[derive(Debug, Serialize)]
pub struct AdminAccountDetail {
    #[serde(flatten)]
    pub account: AdminAccount,
    pub workspaces_list: Vec<AccountWorkspace>,
    pub sessions: i64,
}

pub async fn list_accounts(state: &AppState, query: AccountListQuery) -> AppResult<Page<AdminAccount>> {
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let pattern = search(&mut v, query.q.as_deref());
    let disabled = match query.status.as_deref() {
        None => None,
        Some("active") => Some(false),
        Some("disabled") => Some(true),
        Some(_) => {
            v.error("status", "invalid_value");
            None
        }
    };
    let operator = optional_bool(&mut v, "operator", query.operator.as_deref());
    v.finish()?;
    let rows = repo::admin_console::list_accounts(
        &state.db,
        &AccountFilter {
            pattern: pattern.as_deref(),
            disabled,
            operator,
            before: page.before,
            limit: page.fetch_limit(),
        },
    )
    .await?;
    let page = Page::from_rows(rows, page, |r| r.id);
    Ok(Page { data: page.data.into_iter().map(AdminAccount::from).collect(), next_cursor: page.next_cursor })
}

async fn account(state: &AppState, id: Uuid) -> AppResult<AccountRow> {
    repo::admin_console::get_account(&state.db, id).await?.ok_or_else(AppError::not_found)
}

pub async fn get_account(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<AdminAccountDetail> {
    let row = account(state, id).await?;
    audit_viewed(state, caller, "account", id, &row.email).await?;
    let workspaces = repo::admin_console::account_workspaces(&state.db, id).await?;
    let sessions = repo::admin_console::live_sessions(&state.db, id).await?;
    Ok(AdminAccountDetail {
        account: row.into(),
        workspaces_list: workspaces
            .into_iter()
            .map(|w| AccountWorkspace { id: w.id, name: w.name, role: w.role })
            .collect(),
        sessions,
    })
}

#[derive(Debug, Deserialize)]
pub struct ReasonRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ConfirmReasonRequest {
    pub confirm_name: Option<String>,
    pub reason: Option<String>,
}

fn reason(raw: Option<&str>) -> AppResult<String> {
    let mut v = Validator::new();
    let reason = v.name("reason", raw, REASON_MAX);
    v.finish()?;
    Ok(reason)
}

/// Forgets this replica's cached sessions of an account (other replicas' expire within
/// `AUTH_CACHE_TTL`, and their lookups refuse a disabled account).
fn forget_sessions(state: &AppState, id: Uuid) {
    state.sessions.remove_where(|s| s.principal.account_id == id);
}

pub async fn disable_account(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    req: ConfirmReasonRequest,
) -> AppResult<AdminAccount> {
    let reason = reason(req.reason.as_deref())?;
    let row = account(state, id).await?;
    confirm(&row.email, req.confirm_name.as_deref(), "account's email")?;
    if operator_id(caller) == Some(id) {
        return Err(AppError::conflict(ErrorCode::Conflict, "You cannot disable your own account."));
    }
    if row.operator {
        return Err(AppError::conflict(
            ErrorCode::AccountIsOperator,
            "This account is an operator. Revoke the operator role first.",
        ));
    }
    let mut tx = state.db.begin().await?;
    if !repo::admin_console::set_disabled(&mut tx, id, true).await? {
        return Err(AppError::conflict(ErrorCode::Conflict, "The account is already disabled."));
    }
    let ended = repo::admin_console::end_sessions(&mut *tx, id).await?;
    let audit = AuditCtx::from_caller(caller);
    let mut event = audit
        .event(None, "admin.account.disabled")
        .resource(Resource::new("account", id, &row.email))
        .meta(json!({ "sessions_ended": ended }));
    event.reason = Some(&reason);
    repo::audit::insert(&mut *tx, &event).await?;
    tx.commit().await?;
    forget_sessions(state, id);
    state.tokens.remove_where(|t| t.creator_id == id);
    Ok(account(state, id).await?.into())
}

pub async fn enable_account(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    req: ReasonRequest,
) -> AppResult<AdminAccount> {
    let reason = reason(req.reason.as_deref())?;
    let row = account(state, id).await?;
    let mut tx = state.db.begin().await?;
    if !repo::admin_console::set_disabled(&mut tx, id, false).await? {
        return Err(AppError::conflict(ErrorCode::Conflict, "The account is not disabled."));
    }
    let audit = AuditCtx::from_caller(caller);
    let mut event = audit.event(None, "admin.account.enabled").resource(Resource::new("account", id, &row.email));
    event.reason = Some(&reason);
    repo::audit::insert(&mut *tx, &event).await?;
    tx.commit().await?;
    Ok(account(state, id).await?.into())
}

pub async fn sign_out_account(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<()> {
    let row = account(state, id).await?;
    let mut tx = state.db.begin().await?;
    let ended = repo::admin_console::end_sessions(&mut *tx, id).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "admin.account.signed_out")
            .resource(Resource::new("account", id, &row.email))
            .meta(json!({ "sessions_ended": ended })),
    )
    .await?;
    tx.commit().await?;
    forget_sessions(state, id);
    Ok(())
}

/// Sign-in of a disabled account (after its password and second factor were right).
pub fn account_disabled() -> AppError {
    AppError::new(
        StatusCode::FORBIDDEN,
        ErrorCode::AccountDisabled,
        "This account is disabled. Contact the platform's support.",
    )
}

// ------------------------------------------------------------------ projects

#[derive(Debug, Deserialize)]
pub struct ProjectListQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub q: Option<String>,
    pub workspace_id: Option<String>,
    pub suspended: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminRef {
    pub id: Uuid,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct AdminProject {
    pub id: Uuid,
    pub r#ref: String,
    pub name: String,
    pub workspace: AdminRef,
    pub environments: i64,
    pub services: i64,
    pub databases: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub suspended_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<ProjectRow> for AdminProject {
    fn from(r: ProjectRow) -> Self {
        Self {
            id: r.id,
            r#ref: r.r#ref,
            name: r.name,
            workspace: AdminRef { id: r.workspace_id, name: r.workspace_name },
            environments: r.environments,
            services: r.services,
            databases: r.databases,
            suspended_at: r.suspended_at,
            created_at: r.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AdminEnvironment {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub suspended_at: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize)]
pub struct AdminProjectDetail {
    #[serde(flatten)]
    pub project: AdminProject,
    pub environments_list: Vec<AdminEnvironment>,
    pub compute: Vec<AdminCompute>,
}

fn optional_uuid(v: &mut Validator, field: &str, raw: Option<&str>) -> Option<Uuid> {
    let raw = raw?;
    let id = Uuid::try_parse(raw).ok();
    if id.is_none() {
        v.error(field, "invalid_format");
    }
    id
}

pub async fn list_projects(state: &AppState, query: ProjectListQuery) -> AppResult<Page<AdminProject>> {
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let pattern = search(&mut v, query.q.as_deref());
    let workspace_id = optional_uuid(&mut v, "workspace_id", query.workspace_id.as_deref());
    let suspended = optional_bool(&mut v, "suspended", query.suspended.as_deref());
    v.finish()?;
    let rows = repo::admin_console::list_projects(
        &state.db,
        &ProjectFilter {
            pattern: pattern.as_deref(),
            workspace_id,
            suspended,
            before: page.before,
            limit: page.fetch_limit(),
        },
    )
    .await?;
    let page = Page::from_rows(rows, page, |r| r.id);
    Ok(Page { data: page.data.into_iter().map(AdminProject::from).collect(), next_cursor: page.next_cursor })
}

async fn project(state: &AppState, id: Uuid) -> AppResult<ProjectRow> {
    repo::admin_console::get_project(&state.db, id).await?.ok_or_else(AppError::not_found)
}

/// Compute rows shown inside a detail (at most this many).
const DETAIL_COMPUTE: i64 = 100;

pub async fn get_project(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<AdminProjectDetail> {
    let row = project(state, id).await?;
    audit_viewed(state, caller, "project", id, &row.name).await?;
    let environments = repo::admin_console::project_environments(&state.db, id).await?;
    let compute = compute_rows(
        state,
        &ComputeFilter {
            pattern: None,
            kind: None,
            workspace_id: None,
            project_id: Some(id),
            node_id: None,
            before: None,
            limit: DETAIL_COMPUTE,
        },
    )
    .await?;
    Ok(AdminProjectDetail {
        project: row.into(),
        environments_list: environments
            .into_iter()
            .map(|e| AdminEnvironment { id: e.id, name: e.name, kind: e.kind, suspended_at: e.suspended_at })
            .collect(),
        compute,
    })
}

pub async fn suspend_project(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    req: ConfirmReasonRequest,
) -> AppResult<AdminProject> {
    let reason = reason(req.reason.as_deref())?;
    let row = project(state, id).await?;
    confirm(&row.r#ref, req.confirm_name.as_deref(), "project's ref")?;
    set_suspended(state, caller, &row, true, &reason).await
}

pub async fn resume_project(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    req: ReasonRequest,
) -> AppResult<AdminProject> {
    let reason = reason(req.reason.as_deref())?;
    let row = project(state, id).await?;
    set_suspended(state, caller, &row, false, &reason).await
}

async fn set_suspended(
    state: &AppState,
    caller: &Caller,
    row: &ProjectRow,
    suspended: bool,
    reason: &str,
) -> AppResult<AdminProject> {
    let mut tx = state.db.begin().await?;
    if !repo::compute::set_project_suspended(&mut *tx, row.id, suspended).await? {
        let detail = if suspended { "The project is already suspended." } else { "The project is not suspended." };
        return Err(AppError::conflict(ErrorCode::Conflict, detail));
    }
    let action = if suspended { "admin.project.suspended" } else { "admin.project.resumed" };
    let audit = AuditCtx::from_caller(caller);
    let mut event = audit
        .event(None, action)
        .resource(Resource::new("project", row.id, &row.name))
        .meta(json!({ "workspace_id": row.workspace_id, "ref": row.r#ref }));
    event.reason = Some(reason);
    repo::audit::insert(&mut *tx, &event).await?;
    tx.commit().await?;
    // The routers answer `503 suspended` for its services (or serve them again).
    crate::compute::routes::changed(state).await;
    Ok(project(state, row.id).await?.into())
}

/// New deployments (and so builds) of a suspended project are refused.
pub fn project_suspended() -> AppError {
    AppError::conflict(ErrorCode::ProjectSuspended, "This project is suspended by the platform. Contact support.")
}

// ------------------------------------------------------------------ compute

#[derive(Debug, Deserialize)]
pub struct ComputeListQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub q: Option<String>,
    pub kind: Option<String>,
    pub workspace_id: Option<String>,
    pub node_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminComputeProject {
    pub id: Uuid,
    pub name: String,
    pub r#ref: String,
}

#[derive(Debug, Serialize)]
pub struct AdminNodeRef {
    pub id: Uuid,
    pub hostname: String,
    pub pool: String,
}

#[derive(Debug, Serialize)]
pub struct AdminComputeInstance {
    pub id: Uuid,
    pub state: String,
    pub node: AdminNodeRef,
}

#[derive(Debug, Serialize)]
pub struct AdminCompute {
    pub kind: String,
    pub id: Uuid,
    pub name: String,
    pub workspace: AdminRef,
    pub project: Option<AdminComputeProject>,
    pub environment: Option<AdminRef>,
    /// The catalog size (prd.md "Cloud plans"); null for one sized before the catalog.
    pub size: Option<String>,
    pub cpu_millis: Option<i64>,
    pub memory_bytes: Option<i64>,
    pub status: String,
    pub instances: Vec<AdminComputeInstance>,
}

pub async fn list_compute(state: &AppState, query: ComputeListQuery) -> AppResult<Page<AdminCompute>> {
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let pattern = search(&mut v, query.q.as_deref());
    let kind = match query.kind.as_deref() {
        None => None,
        Some(k @ ("service" | "database")) => Some(k),
        Some(_) => {
            v.error("kind", "invalid_value");
            None
        }
    };
    let workspace_id = optional_uuid(&mut v, "workspace_id", query.workspace_id.as_deref());
    let node_id = optional_uuid(&mut v, "node_id", query.node_id.as_deref());
    v.finish()?;
    let rows = compute_rows(
        state,
        &ComputeFilter {
            pattern: pattern.as_deref(),
            kind,
            workspace_id,
            project_id: None,
            node_id,
            before: page.before,
            limit: page.fetch_limit(),
        },
    )
    .await?;
    Ok(Page::from_rows(rows, page, |r| r.id))
}

async fn compute_rows(state: &AppState, filter: &ComputeFilter<'_>) -> AppResult<Vec<AdminCompute>> {
    let rows = repo::admin_console::list_compute(&state.db, filter).await?;
    let services: Vec<Uuid> = rows.iter().filter_map(|r| r.service_id).collect();
    let databases: Vec<Uuid> = rows.iter().filter(|r| r.kind == "database").map(|r| r.id).collect();
    let instances = repo::admin_console::compute_instances(&state.db, &services, &databases).await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let mine = |i: &&ComputeInstance| match r.service_id {
                Some(service) => i.service_id == Some(service) && i.environment_id == r.environment_id,
                None => i.database_id == Some(r.id),
            };
            AdminCompute {
                instances: instances
                    .iter()
                    .filter(mine)
                    .map(|i| AdminComputeInstance {
                        id: i.id,
                        state: i.state.clone(),
                        node: AdminNodeRef { id: i.node_id, hostname: i.hostname.clone(), pool: i.pool.clone() },
                    })
                    .collect(),
                kind: r.kind,
                id: r.id,
                name: r.name,
                workspace: AdminRef { id: r.workspace_id, name: r.workspace_name },
                project: match (r.project_id, r.project_name, r.project_ref) {
                    (Some(id), Some(name), Some(r#ref)) => Some(AdminComputeProject { id, name, r#ref }),
                    _ => None,
                },
                environment: r.environment_id.zip(r.environment_name).map(|(id, name)| AdminRef { id, name }),
                size: r.size,
                cpu_millis: r.cpu_millis,
                memory_bytes: r.memory_bytes,
                status: r.status,
            }
        })
        .collect())
}
