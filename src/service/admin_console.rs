//! The cloud admin console (contract admin.md): operators manage every customer's accounts,
//! projects, money and compute. Every route is behind `OperatorAuth` (404 to anyone else);
//! actions and opened details are audited as instance-level events.

use axum::body::Bytes;
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{AppError, AppResult, ErrorCode};
use crate::platform::service::Invoice;
use crate::principal::Caller;
use crate::repo;
use crate::repo::admin_console::{
    AccountFilter, AccountRow, ComputeFilter, ComputeInstance, InvoiceFilter, PaymentFilter, PaymentRow, ProjectFilter,
    ProjectRow, WorkspaceFilter, WorkspaceRow, contains_pattern,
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

// ------------------------------------------------------------------ workspaces

const PLANS: [&str; 5] = ["free", "pro", "team", "enterprise", "self_host"];
const WORKSPACE_STATUSES: [&str; 5] = ["pending_payment", "active", "grace", "suspended", "pending_deletion"];

#[derive(Debug, Deserialize)]
pub struct WorkspaceListQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub q: Option<String>,
    pub plan: Option<String>,
    pub status: Option<String>,
    pub paid: Option<String>,
    pub renewal_due: Option<String>,
    pub credit: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminOwner {
    pub id: Uuid,
    pub email: String,
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct AdminWorkspace {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub plan: String,
    pub status: String,
    pub owner: Option<AdminOwner>,
    pub members: i64,
    pub projects: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub period_end: Option<OffsetDateTime>,
    pub pending_plan: Option<String>,
    /// When a workspace pending deletion is purged (leaving.md); null otherwise.
    #[serde(with = "time::serde::rfc3339::option")]
    pub purge_at: Option<OffsetDateTime>,
    /// Without platform billing a workspace has no currency (platform-billing.md "Currencies").
    pub currency: Option<String>,
    /// In the workspace's currency, minor units.
    pub credit: i64,
    /// Deprecated copy of `credit` while the currency is IDR.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credit_idr: Option<i64>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn workspace_view(state: &AppState, r: WorkspaceRow) -> AdminWorkspace {
    AdminWorkspace {
        id: r.id,
        name: r.name,
        slug: r.slug,
        // Without platform billing every workspace is on `self_host` (platform-billing.md).
        plan: if state.config.platform.enabled { r.plan } else { "self_host".to_owned() },
        status: r.status,
        owner: match (r.owner_id, r.owner_email, r.owner_name) {
            (Some(id), Some(email), Some(name)) => Some(AdminOwner { id, email, name }),
            _ => None,
        },
        members: r.members,
        projects: r.projects,
        period_end: r.period_end,
        pending_plan: r.pending_plan,
        purge_at: r.purge_at,
        // A workspace made with platform billing off has none stored and is billed as IDR.
        credit_idr: (r.currency.as_deref().unwrap_or("IDR") == "IDR").then_some(r.credit_idr),
        currency: state.config.platform.enabled.then(|| r.currency.unwrap_or_else(|| "IDR".to_owned())),
        credit: r.credit_idr,
        created_at: r.created_at,
    }
}

#[derive(Debug, Serialize)]
pub struct AdminMember {
    pub account_id: Uuid,
    pub email: String,
    pub name: String,
    pub role: String,
    pub disabled: bool,
}

#[derive(Debug, Serialize)]
pub struct AdminWorkspaceDetail {
    #[serde(flatten)]
    pub workspace: AdminWorkspace,
    pub members_list: Vec<AdminMember>,
    pub projects_list: Vec<AdminProject>,
    pub invoices: Vec<Invoice>,
    pub payments: Vec<AdminPayment>,
    pub compute: Vec<AdminCompute>,
}

fn one_of(v: &mut Validator, field: &str, raw: Option<&str>, allowed: &[&'static str]) -> Option<&'static str> {
    let raw = raw?;
    let found = allowed.iter().find(|a| **a == raw).copied();
    if found.is_none() {
        v.error(field, "invalid_value");
    }
    found
}

pub async fn list_workspaces(state: &AppState, query: WorkspaceListQuery) -> AppResult<Page<AdminWorkspace>> {
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let pattern = search(&mut v, query.q.as_deref());
    let plan = one_of(&mut v, "plan", query.plan.as_deref(), &PLANS);
    let status = one_of(&mut v, "status", query.status.as_deref(), &WORKSPACE_STATUSES);
    let paid = optional_bool(&mut v, "paid", query.paid.as_deref()) == Some(true);
    let renewal_due = optional_bool(&mut v, "renewal_due", query.renewal_due.as_deref()) == Some(true);
    let credit = optional_bool(&mut v, "credit", query.credit.as_deref()) == Some(true);
    v.finish()?;
    // Platform billing off: every workspace is `self_host`, none is on another plan.
    let plan = match (state.config.platform.enabled, plan) {
        (false, Some("self_host")) | (_, None) => None,
        (false, Some(_)) | (true, Some("self_host")) => return Ok(Page { data: Vec::new(), next_cursor: None }),
        (true, Some(plan)) => Some(plan),
    };
    if paid && !state.config.platform.enabled {
        return Ok(Page { data: Vec::new(), next_cursor: None });
    }
    let rows = repo::admin_console::list_workspaces(
        &state.db,
        &WorkspaceFilter {
            pattern: pattern.as_deref(),
            plan,
            status,
            paid,
            renewal_due,
            credit,
            before: page.before,
            limit: page.fetch_limit(),
        },
    )
    .await?;
    let page = Page::from_rows(rows, page, |r| r.id);
    Ok(Page { data: page.data.into_iter().map(|r| workspace_view(state, r)).collect(), next_cursor: page.next_cursor })
}

/// Rows shown inside a workspace's detail (projects, invoices, payments).
const DETAIL_ROWS: i64 = 100;
const DETAIL_MONEY: i64 = 10;

pub async fn get_workspace(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<AdminWorkspaceDetail> {
    let row = repo::admin_console::get_workspace(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    audit_viewed(state, caller, "workspace", id, &row.name).await?;
    let members = repo::admin_console::workspace_members(&state.db, id).await?;
    let projects = repo::admin_console::list_projects(
        &state.db,
        &ProjectFilter { pattern: None, workspace_id: Some(id), suspended: None, before: None, limit: DETAIL_ROWS },
    )
    .await?;
    let invoices = repo::admin_console::list_invoices(
        &state.db,
        &InvoiceFilter { pattern: None, workspace_id: Some(id), before: None, limit: DETAIL_MONEY },
    )
    .await?;
    let payments = repo::admin_console::list_payments(
        &state.db,
        &PaymentFilter {
            states: None,
            kind: None,
            workspace_id: Some(id),
            review: false,
            before: None,
            limit: DETAIL_MONEY,
        },
    )
    .await?;
    let compute = compute_rows(
        state,
        &ComputeFilter {
            pattern: None,
            kind: None,
            workspace_id: Some(id),
            project_id: None,
            node_id: None,
            before: None,
            limit: DETAIL_COMPUTE,
        },
    )
    .await?;
    Ok(AdminWorkspaceDetail {
        workspace: workspace_view(state, row),
        members_list: members
            .into_iter()
            .map(|m| AdminMember {
                account_id: m.account_id,
                email: m.email,
                name: m.name,
                role: m.role,
                disabled: m.disabled,
            })
            .collect(),
        projects_list: projects.into_iter().map(AdminProject::from).collect(),
        invoices: invoices.into_iter().map(|i| i.invoice).collect(),
        payments: payments.into_iter().map(AdminPayment::from).collect(),
        compute,
    })
}

// ------------------------------------------------------------------ money

#[derive(Debug, Deserialize)]
pub struct InvoiceListQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub q: Option<String>,
    pub workspace_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminInvoice {
    #[serde(flatten)]
    pub invoice: Invoice,
    pub workspace: AdminRef,
}

pub async fn list_invoices(state: &AppState, query: InvoiceListQuery) -> AppResult<Page<AdminInvoice>> {
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let pattern = search(&mut v, query.q.as_deref());
    let workspace_id = optional_uuid(&mut v, "workspace_id", query.workspace_id.as_deref());
    v.finish()?;
    let rows = repo::admin_console::list_invoices(
        &state.db,
        &InvoiceFilter { pattern: pattern.as_deref(), workspace_id, before: page.before, limit: page.fetch_limit() },
    )
    .await?;
    let page = Page::from_rows(rows, page, |r| r.invoice.id);
    Ok(Page {
        data: page
            .data
            .into_iter()
            .map(|r| AdminInvoice {
                workspace: AdminRef { id: r.invoice.workspace_id, name: r.workspace_name },
                invoice: r.invoice,
            })
            .collect(),
        next_cursor: page.next_cursor,
    })
}

#[derive(Debug, Deserialize)]
pub struct PaymentListQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub status: Option<String>,
    pub kind: Option<String>,
    pub workspace_id: Option<String>,
    pub review: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminPayment {
    pub id: Uuid,
    pub workspace: AdminRef,
    pub kind: String,
    /// Minor units of `currency`.
    pub amount: i64,
    pub currency: String,
    /// Deprecated copy of `amount` while the currency is IDR.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_idr: Option<i64>,
    /// `pending`, `paid` or `expired`.
    pub status: &'static str,
    /// A manual transfer with a proof, waiting for an operator.
    pub review: bool,
    /// Paid a second time for the same due: added to the workspace's credit, not applied again.
    pub duplicate: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub paid_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

impl From<PaymentRow> for AdminPayment {
    fn from(r: PaymentRow) -> Self {
        let status = match r.state.as_str() {
            "open" => "pending",
            "applied" | "credited" => "paid",
            _ => "expired",
        };
        Self {
            id: r.id,
            workspace: AdminRef { id: r.workspace_id, name: r.workspace_name },
            kind: r.kind,
            amount: r.amount_idr,
            amount_idr: (r.currency == "IDR").then_some(r.amount_idr),
            currency: r.currency,
            review: r.review && status == "pending",
            duplicate: r.state == "credited",
            paid_at: if status == "paid" { r.settled_at } else { None },
            status,
            created_at: r.created_at,
            expires_at: r.expires_at,
        }
    }
}

pub async fn list_payments(state: &AppState, query: PaymentListQuery) -> AppResult<Page<AdminPayment>> {
    let mut v = Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    let states = one_of(&mut v, "status", query.status.as_deref(), &["pending", "paid", "expired"]).map(|s| match s {
        "pending" => vec!["open"],
        "paid" => vec!["applied", "credited"],
        _ => vec!["expired"],
    });
    let kind = one_of(&mut v, "kind", query.kind.as_deref(), &["creation", "renewal", "upgrade", "add_on", "credit"]);
    let workspace_id = optional_uuid(&mut v, "workspace_id", query.workspace_id.as_deref());
    let review = optional_bool(&mut v, "review", query.review.as_deref()) == Some(true);
    v.finish()?;
    let rows = repo::admin_console::list_payments(
        &state.db,
        &PaymentFilter { states, kind, workspace_id, review, before: page.before, limit: page.fetch_limit() },
    )
    .await?;
    let page = Page::from_rows(rows, page, |r| r.id);
    Ok(Page { data: page.data.into_iter().map(AdminPayment::from).collect(), next_cursor: page.next_cursor })
}

#[derive(Debug, Serialize)]
pub struct AdminPaymentDetail {
    #[serde(flatten)]
    pub payment: AdminPayment,
    pub plan: Option<String>,
    pub payer_email: Option<String>,
    pub reference: Option<String>,
    /// The amount plus the manual transfer's unique code; null for other providers.
    pub transfer_amount: Option<i64>,
    /// A transfer proof can be fetched.
    pub proof: bool,
}

/// One platform payment, with what the billing project knows of it (the payer, the reference,
/// the amount to transfer and whether a proof was uploaded). Audited as `admin.viewed`.
pub async fn get_payment(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<AdminPaymentDetail> {
    let row = repo::admin_console::get_payment(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    audit_viewed(state, caller, "platform_payment", id, &row.workspace_name).await?;
    let billing = billing_payment(state, &row.currency, id).await;
    let plan = row.plan.clone();
    Ok(AdminPaymentDetail {
        plan,
        payer_email: billing.as_ref().and_then(|b| b.customer_email.clone()),
        reference: billing.as_ref().map(|b| b.reference.clone()),
        transfer_amount: billing.as_ref().and_then(|b| b.unique_code.map(|_| b.payable())),
        proof: billing.as_ref().is_some_and(|b| !b.proofs.is_empty()),
        payment: AdminPayment::from(row),
    })
}

/// The billing project's own record of a platform payment; None when platform billing is off
/// or its billing project is not set up (the detail then shows what platform_payments holds).
async fn billing_payment(state: &AppState, currency: &str, id: Uuid) -> Option<crate::billing::payments::PaymentRow> {
    if !state.config.platform.enabled {
        return None;
    }
    let project = crate::platform::prepaid::billing_project(state, currency).await.ok()?;
    let mut conn = crate::billing::connect(state, project.workspace_id).await.ok()?;
    crate::billing::payments::get(&mut conn, id).await.ok().flatten().filter(|p| p.project_id == project.id)
}

/// The newest transfer proof of a platform payment, from its billing project. Audited as
/// `admin.viewed` with `metadata.proof` (the billing project also records `billing.proof_viewed`).
pub async fn payment_proof(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<(String, Bytes)> {
    if !state.config.platform.enabled {
        return Err(AppError::not_found());
    }
    let row = repo::admin_console::get_payment(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let project = crate::platform::prepaid::billing_project(state, &row.currency).await?;
    let proof = crate::service::billing::admin::proof_in(state, caller, &project, id).await?;
    repo::audit::insert(
        &state.db,
        &AuditCtx::from_caller(caller)
            .event(None, "admin.viewed")
            .resource(Resource::new("platform_payment", id, &row.workspace_name))
            .meta(json!({ "proof": true })),
    )
    .await?;
    Ok(proof)
}
