//! Plans, usage and invoices for people and operators (platform-billing.md "API"), and the
//! monthly invoice run.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::usage::{self, PlanRow, WorkspaceUsage};
use super::{BillingMonth, LOCK};
use crate::config::Config;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

/// People may choose these (the cloud picker); `enterprise` is set by operators and `team` is
/// hidden: kept for workspaces already on it, never offered (platform-billing.md "Plans").
pub const SELF_SERVE: &[&str] = &["free", "pro"];
const RANK: &[&str] = &["free", "pro", "team", "enterprise"];

fn rank(plan: &str) -> usize {
    RANK.iter().position(|p| *p == plan).unwrap_or(0)
}

#[derive(Debug, Serialize)]
pub struct DatabaseLimits {
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub quota_bytes: i64,
    pub sleep_after_s: Option<i32>,
    pub backup: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ComputeLimits {
    pub max_cpu_millis: i32,
    pub max_memory_bytes: i64,
    pub max_replicas: i32,
    pub sleep_after_s: Option<i32>,
    pub max_concurrent_requests: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct TierLimits {
    pub database: DatabaseLimits,
    pub compute: ComputeLimits,
}

/// The configured limits of a tier: the plan's limits are these, not a copy.
pub fn tier_limits(config: &Config, tier: &str) -> TierLimits {
    let paid = tier == "paid";
    let db = if paid { &config.databases.paid } else { &config.databases.free };
    let app = if paid { &config.compute.paid } else { &config.compute.free };
    TierLimits {
        database: DatabaseLimits {
            cpu_millis: db.cpu_millis,
            memory_bytes: db.memory_bytes,
            quota_bytes: db.quota_bytes,
            sleep_after_s: db.sleep_after_s,
            backup: if paid { "pitr" } else { "daily" },
        },
        compute: {
            let allowed = crate::limits::app(
                config,
                if paid { crate::domain::ServiceTier::Paid } else { crate::domain::ServiceTier::Free },
            );
            ComputeLimits {
                max_cpu_millis: allowed.max_cpu_millis,
                max_memory_bytes: allowed.max_memory_bytes,
                max_replicas: allowed.max_replicas,
                sleep_after_s: app.sleep_after_s,
                max_concurrent_requests: allowed.max_requests,
            }
        },
    }
}

#[derive(Debug, Serialize)]
pub struct Pending {
    pub plan: String,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
pub struct WorkspacePlan {
    pub workspace_id: Uuid,
    pub enabled: bool,
    pub plan: PlanRow,
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
    pub limits: TierLimits,
    pub pending: Option<Pending>,
    /// The plans an owner may choose, with prices (none when platform billing is off).
    pub choices: Vec<PlanRow>,
    /// `active`, `pending_payment`, `grace` or `suspended`.
    pub status: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub period_start: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub period_end: Option<OffsetDateTime>,
    /// `IDR` or `USD` (platform-billing.md "Currencies"); none with platform billing off.
    pub currency: Option<String>,
    /// Prepaid credit in the workspace's currency, minor units.
    pub credit: i64,
    /// Deprecated copy of `credit` while the currency is IDR.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credit_idr: Option<i64>,
    /// What must be paid now, with its open checkout.
    pub due: Option<super::prepaid::Due>,
}

async fn plan_view(state: &AppState, workspace_id: Uuid, now: OffsetDateTime) -> AppResult<WorkspacePlan> {
    let enabled = state.config.platform.enabled;
    type Row = (String, Option<OffsetDateTime>, Option<OffsetDateTime>, i64, String);
    let (status, period_start, period_end, credit, currency): Row = sqlx::query_as(
        "SELECT status, period_start, period_end, credit_idr, COALESCE(currency, 'IDR') FROM workspaces WHERE id = $1",
    )
    .bind(workspace_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(AppError::not_found)?;
    let due = if enabled { super::prepaid::due(state, workspace_id).await? } else { None };
    let periods = usage::periods(&state.db, workspace_id).await?;
    let current_name = usage::plan_at(&periods, now);
    let current = periods.iter().find(|p| p.starts_at <= now && p.ends_at.is_none_or(|end| end > now));
    let since = match current {
        Some(period) => period.starts_at,
        None => sqlx::query_scalar("SELECT created_at FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(AppError::not_found)?,
    };
    let all = if enabled { usage::plans(&state.db).await? } else { Vec::new() };
    let plan = match all.iter().find(|p| p.plan == current_name) {
        Some(plan) => plan.clone().in_currency(&currency),
        None => PlanRow::self_host(),
    };
    let choices =
        all.into_iter().filter(|p| SELF_SERVE.contains(&p.plan.as_str())).map(|p| p.in_currency(&currency)).collect();
    let pending = if enabled {
        periods.iter().find(|p| p.starts_at > now).map(|p| Pending { plan: p.plan.clone(), at: p.starts_at })
    } else {
        None
    };
    Ok(WorkspacePlan {
        workspace_id,
        enabled,
        limits: tier_limits(&state.config, &plan.tier),
        plan,
        since,
        pending,
        choices,
        status,
        period_start,
        period_end,
        credit_idr: super::prepaid::idr(credit, &currency).filter(|_| enabled),
        currency: enabled.then_some(currency),
        credit,
        due,
    })
}

/// The plans a new workspace may start on (`GET /v1/plans`).
#[derive(Debug, Serialize)]
pub struct PlanChoices {
    pub enabled: bool,
    pub data: Vec<PlanRow>,
}

pub async fn plan_choices(state: &AppState) -> AppResult<PlanChoices> {
    let enabled = state.config.platform.enabled;
    let data = if enabled {
        usage::plans(&state.db).await?.into_iter().filter(|p| SELF_SERVE.contains(&p.plan.as_str())).collect()
    } else {
        Vec::new()
    };
    Ok(PlanChoices { enabled, data })
}

/// The checkout of what is due now (`POST /v1/workspaces/{id}/plan/checkout`, owner).
pub async fn plan_checkout(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
) -> AppResult<super::prepaid::PlatformCheckout> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::PlanChange)?;
    if !state.config.platform.enabled {
        return Err(AppError::not_supported("platform billing"));
    }
    let crate::principal::Principal::Account(account) = &caller.principal else {
        return Err(AppError::forbidden());
    };
    super::prepaid::checkout_due(state, workspace_id, &account.email).await
}

pub async fn workspace_plan(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<WorkspacePlan> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::PlanRead)?;
    if state.config.platform.enabled {
        // A payment made a moment ago shows at once (before `now`, so a plan it starts is current).
        super::prepaid::refresh(state, workspace_id).await?;
    }
    plan_view(state, workspace_id, OffsetDateTime::now_utc()).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRequest {
    pub plan: Option<String>,
}

/// Ends what runs after `at` and starts `plan` there (no end).
pub(super) async fn start_plan_at(
    tx: &mut crate::pool::Tx,
    workspace_id: Uuid,
    plan: &str,
    at: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM workspace_plans WHERE workspace_id = $1 AND starts_at >= $2")
        .bind(workspace_id)
        .bind(at)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE workspace_plans SET ends_at = $2 WHERE workspace_id = $1 AND (ends_at IS NULL OR ends_at > $2)",
    )
    .bind(workspace_id)
    .bind(at)
    .execute(&mut **tx)
    .await?;
    sqlx::query("INSERT INTO workspace_plans (workspace_id, plan, starts_at) VALUES ($1, $2, $3)")
        .bind(workspace_id)
        .bind(plan)
        .bind(at)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Drops a pending change: the current plan runs on.
async fn withdraw_pending(
    tx: &mut crate::pool::Tx,
    workspace_id: Uuid,
    now: OffsetDateTime,
) -> Result<bool, sqlx::Error> {
    let dropped = sqlx::query("DELETE FROM workspace_plans WHERE workspace_id = $1 AND starts_at > $2")
        .bind(workspace_id)
        .bind(now)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    sqlx::query(
        "UPDATE workspace_plans SET ends_at = NULL WHERE workspace_id = $1 AND starts_at <= $2 AND ends_at > $2",
    )
    .bind(workspace_id)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(dropped > 0)
}

async fn lock_workspace(tx: &mut crate::pool::Tx, workspace_id: Uuid) -> AppResult<String> {
    sqlx::query_scalar("SELECT name FROM workspaces WHERE id = $1 FOR UPDATE")
        .bind(workspace_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(AppError::not_found)
}

/// The owner changes the plan (platform-billing.md "Prepaid plans"): an upgrade is paid first
/// (`true`: 202, the plan switches when `due.checkout` is paid); a downgrade applies at the
/// period's end (the start of next month without a paid period); choosing the current plan
/// withdraws a pending change of either kind.
pub async fn change_plan(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    req: PlanRequest,
) -> AppResult<(WorkspacePlan, bool)> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::PlanChange)?;
    if !state.config.platform.enabled {
        return Err(AppError::not_supported("platform billing"));
    }
    super::prepaid::require_active(&state.db, workspace_id).await?;
    let wanted =
        req.plan.as_deref().filter(|p| SELF_SERVE.contains(p)).ok_or_else(|| AppError::field("plan", "invalid"))?;
    let now = OffsetDateTime::now_utc();
    let mut tx = state.db.begin().await?;
    let name = lock_workspace(&mut tx, workspace_id).await?;
    let periods = usage::periods(&mut *tx, workspace_id).await?;
    let current = usage::plan_at(&periods, now).to_owned();
    if current == "enterprise" {
        return Err(AppError::new(
            http::StatusCode::FORBIDDEN,
            ErrorCode::Forbidden,
            "An enterprise plan is changed by the platform's operators.",
        ));
    }
    let audit = AuditCtx::from_caller(caller);
    let (pending_upgrade, period_end): (Option<String>, Option<OffsetDateTime>) =
        sqlx::query_as("SELECT pending_plan, period_end FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&mut *tx)
            .await?;
    let mut upgrade = false;
    let event = if wanted == current {
        let dropped_upgrade = pending_upgrade.is_some();
        if dropped_upgrade {
            sqlx::query("UPDATE workspaces SET pending_plan = NULL WHERE id = $1")
                .bind(workspace_id)
                .execute(&mut *tx)
                .await?;
        }
        if !withdraw_pending(&mut tx, workspace_id, now).await? && !dropped_upgrade {
            tx.commit().await?;
            return Ok((plan_view(state, workspace_id, now).await?, false));
        }
        audit
            .event(Some(workspace_id), "workspace.plan_change_scheduled")
            .meta(json!({ "plan": current, "withdrawn": true }))
    } else if rank(wanted) > rank(&current) {
        // Paid first: the upgrade waits for its payment ("Prepaid plans").
        let currency: String = sqlx::query_scalar("SELECT COALESCE(currency, 'IDR') FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&mut *tx)
            .await?;
        if state.config.platform.billing_project_for(&currency).is_none() {
            return Err(
                AppError::billing_not_ready().with_detail(format!("Paid plans are not available in {currency} yet."))
            );
        }
        withdraw_pending(&mut tx, workspace_id, now).await?;
        sqlx::query("UPDATE workspaces SET pending_plan = $2 WHERE id = $1")
            .bind(workspace_id)
            .bind(wanted)
            .execute(&mut *tx)
            .await?;
        upgrade = true;
        audit
            .event(Some(workspace_id), "workspace.payment_due")
            .meta(json!({ "purpose": "upgrade", "from": current, "to": wanted }))
    } else {
        // Going Free: the account's Free workspaces (prd.md "Cloud plans").
        if wanted == "free"
            && let crate::principal::Principal::Account(account) = &caller.principal
        {
            super::free::ensure_workspace_room(&mut tx, state, account.account_id, Some(workspace_id)).await?;
        }
        // A paid period runs to its end; without one, the next month.
        let at =
            period_end.filter(|end| *end > now).unwrap_or_else(|| BillingMonth::containing(now).next().starts_at());
        sqlx::query("UPDATE workspaces SET pending_plan = NULL WHERE id = $1")
            .bind(workspace_id)
            .execute(&mut *tx)
            .await?;
        start_plan_at(&mut tx, workspace_id, wanted, at).await?;
        audit
            .event(Some(workspace_id), "workspace.plan_change_scheduled")
            .meta(json!({ "from": current, "to": wanted, "at": at.unix_timestamp() }))
    };
    repo::audit::insert(&mut *tx, &event.resource(Resource::new("workspace", workspace_id, &name))).await?;
    tx.commit().await?;
    if upgrade {
        let crate::principal::Principal::Account(account) = &caller.principal else {
            return Err(AppError::forbidden());
        };
        super::prepaid::checkout_due(state, workspace_id, &account.email).await?;
        return Ok((plan_view(state, workspace_id, now).await?, true));
    }
    // An upgrade is in force now: resources follow it (compute.md "Plan limits").
    super::limits::plan_changed(state, workspace_id).await;
    Ok((plan_view(state, workspace_id, now).await?, false))
}

#[derive(Debug, Deserialize)]
pub struct UsageQuery {
    pub month: Option<String>,
}

pub async fn workspace_usage(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    query: UsageQuery,
) -> AppResult<WorkspaceUsage> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::PlanRead)?;
    let now = OffsetDateTime::now_utc();
    let month = match query.month.as_deref() {
        None => BillingMonth::containing(now),
        Some(text) => BillingMonth::parse(text)
            .filter(|m| *m <= BillingMonth::containing(now))
            .ok_or_else(|| AppError::field("month", "invalid_format"))?,
    };
    let mut conn = state.db.acquire().await?;
    let usage = usage::month(&mut conn, workspace_id, month, state.config.platform.enabled, now).await?;
    conn.done();
    Ok(usage)
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Invoice {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub number: String,
    pub month: String,
    pub status: String,
    /// The currency of `total` and the lines' `amount` (platform-billing.md "Prepaid plans").
    pub currency: String,
    pub total: i64,
    /// The IDR copy of `total`; null on a USD invoice.
    pub total_idr: Option<i64>,
    /// The platform payment it records; null on a monthly invoice.
    pub payment_id: Option<Uuid>,
    pub seller: Option<Value>,
    pub customer: Option<Value>,
    pub lines: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub issued_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub paid_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub voided_at: Option<OffsetDateTime>,
    pub void_reason: Option<String>,
}

const INVOICE_COLUMNS: &str = "id, workspace_id, number, month, status, currency, total, total_idr, payment_id, seller, customer, lines, \
     issued_at, paid_at, voided_at, void_reason";

pub async fn invoices(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Vec<Invoice>> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::PlatformInvoicesRead)?;
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {INVOICE_COLUMNS} FROM platform_invoices WHERE workspace_id = $1 ORDER BY issued_at DESC, id DESC"
    )))
    .bind(workspace_id)
    .fetch_all(&state.db)
    .await?)
}

pub(crate) async fn invoice_row(db: impl sqlx::PgExecutor<'_>, id: Uuid) -> AppResult<Invoice> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {INVOICE_COLUMNS} FROM platform_invoices WHERE id = $1")))
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or_else(AppError::not_found)
}

pub async fn invoice(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Invoice> {
    let row = invoice_row(&state.db, id).await?;
    // Not a member, or not admin+: as if it did not exist.
    let access =
        workspace_access(&state.db, &caller.principal, row.workspace_id).await.map_err(|_| AppError::not_found())?;
    access.require(Action::PlatformInvoicesRead).map_err(|_| AppError::not_found())?;
    Ok(row)
}

// ------------------------------------------------------------------ operators

pub async fn admin_plans(state: &AppState) -> AppResult<Vec<PlanRow>> {
    Ok(usage::plans(&state.db).await?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanUpdate {
    /// The price per currency; without it, `price_idr` (deprecated) changes only IDR.
    pub prices: Option<PricesUpdate>,
    pub price_idr: Option<i64>,
    pub price_per: String,
    pub included: serde_json::Map<String, Value>,
    pub unit_prices: serde_json::Map<String, Value>,
    /// US cents per unit; left out: unchanged.
    pub unit_prices_usd: Option<serde_json::Map<String, Value>>,
    pub fee_rate: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PricesUpdate {
    #[serde(rename = "IDR")]
    pub idr: Option<i64>,
    #[serde(rename = "USD")]
    pub usd: Option<i64>,
}

fn valid_amounts(map: &serde_json::Map<String, Value>, field: &str) -> AppResult<()> {
    let known = |meter: &str| usage::METERS.iter().any(|(name, _)| *name == meter);
    for (meter, value) in map {
        if !known(meter) || !value.as_f64().is_some_and(|v| v.is_finite() && v >= 0.0) {
            return Err(AppError::field(format!("{field}.{meter}"), "invalid"));
        }
    }
    Ok(())
}

pub async fn admin_update_plan(state: &AppState, caller: &Caller, plan: &str, req: PlanUpdate) -> AppResult<PlanRow> {
    if !RANK.contains(&plan) {
        return Err(AppError::not_found());
    }
    let (idr, usd) = match (&req.prices, req.price_idr) {
        (Some(p), _) => (p.idr, p.usd),
        (None, Some(idr)) => (Some(idr), None),
        (None, None) => return Err(AppError::field("prices", "required")),
    };
    if idr.is_some_and(|v| v < 0) {
        return Err(AppError::field("prices.IDR", "invalid"));
    }
    if usd.is_some_and(|v| v < 0) {
        return Err(AppError::field("prices.USD", "invalid"));
    }
    if req.price_per != "workspace" && req.price_per != "project" {
        return Err(AppError::field("price_per", "invalid"));
    }
    if !(0.0..=0.1).contains(&req.fee_rate) {
        return Err(AppError::field("fee_rate", "invalid"));
    }
    valid_amounts(&req.included, "included")?;
    valid_amounts(&req.unit_prices, "unit_prices")?;
    if let Some(usd) = &req.unit_prices_usd {
        valid_amounts(usd, "unit_prices_usd")?;
    }
    let mut tx = state.db.begin().await?;
    let row: PlanRow = sqlx::query_as(
        "UPDATE platform_plans SET price_idr = COALESCE($2, price_idr), price_per = $3, included = $4, \
                unit_prices = $5, fee_rate = $6, price_usd = COALESCE($7, price_usd), \
                unit_prices_usd = COALESCE($8, unit_prices_usd), updated_at = now() \
         WHERE plan = $1 \
         RETURNING plan, tier, price_idr, price_usd, price_per, included, unit_prices, unit_prices_usd, \
                   fee_rate::float8 AS fee_rate",
    )
    .bind(plan)
    .bind(idr)
    .bind(&req.price_per)
    .bind(Value::Object(req.included.clone()))
    .bind(Value::Object(req.unit_prices.clone()))
    .bind(req.fee_rate)
    .bind(usd)
    .bind(req.unit_prices_usd.clone().map(Value::Object))
    .fetch_one(&mut *tx)
    .await?;
    let row = row.priced();
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit.event(None, "platform.plan_updated").meta(json!({ "plan": plan, "to": &row })),
    )
    .await?;
    tx.commit().await?;
    Ok(row)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminCurrencyRequest {
    pub currency: Option<String>,
}

/// Operators change a workspace's currency at any time (platform-billing.md "Currencies").
pub async fn admin_set_currency(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    req: AdminCurrencyRequest,
) -> AppResult<WorkspacePlan> {
    if !state.config.platform.enabled {
        return Err(AppError::not_supported("platform billing"));
    }
    let asked = req.currency.as_deref().ok_or_else(|| AppError::field("currency", "required"))?;
    let currency = crate::service::workspaces::pick_currency(Some(asked), None)?;
    let mut tx = state.db.begin().await?;
    let name = lock_workspace(&mut tx, workspace_id).await?;
    let from: Option<String> = sqlx::query_scalar("SELECT currency FROM workspaces WHERE id = $1")
        .bind(workspace_id)
        .fetch_one(&mut *tx)
        .await?;
    if from.as_deref() != Some(currency) {
        let audit = AuditCtx::from_caller(caller);
        super::prepaid::change_currency(&mut tx, &audit, workspace_id, &name, from.as_deref(), currency).await?;
    }
    tx.commit().await?;
    plan_view(state, workspace_id, OffsetDateTime::now_utc()).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminPlanRequest {
    pub plan: Option<String>,
}

pub async fn admin_set_plan(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    req: AdminPlanRequest,
) -> AppResult<WorkspacePlan> {
    if !state.config.platform.enabled {
        return Err(AppError::not_supported("platform billing"));
    }
    let wanted = req.plan.as_deref().filter(|p| RANK.contains(p)).ok_or_else(|| AppError::field("plan", "invalid"))?;
    let now = OffsetDateTime::now_utc();
    let mut tx = state.db.begin().await?;
    let name = lock_workspace(&mut tx, workspace_id).await?;
    let from = usage::plan_at(&usage::periods(&mut *tx, workspace_id).await?, now).to_owned();
    start_plan_at(&mut tx, workspace_id, wanted, now).await?;
    if wanted == "enterprise" {
        // Billed by contract: no paid period, nothing pending, never renewed or suspended.
        sqlx::query(
            "UPDATE workspaces SET status = 'active', pending_until = NULL, pending_plan = NULL, period_start = NULL, \
                 period_end = NULL, renewal_notice = NULL, updated_at = now() WHERE id = $1",
        )
        .bind(workspace_id)
        .execute(&mut *tx)
        .await?;
    }
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "workspace.plan_changed")
            .resource(Resource::new("workspace", workspace_id, &name))
            .meta(json!({ "from": from, "to": wanted, "by_operator": true })),
    )
    .await?;
    tx.commit().await?;
    super::limits::plan_changed(state, workspace_id).await;
    plan_view(state, workspace_id, now).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoidRequest {
    pub reason: Option<String>,
}

pub async fn admin_void(state: &AppState, caller: &Caller, id: Uuid, req: VoidRequest) -> AppResult<Invoice> {
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty() && r.chars().count() <= 200)
        .ok_or_else(|| AppError::field("reason", "required"))?;
    let mut tx = state.db.begin().await?;
    let row: Option<Invoice> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE platform_invoices SET status = 'void', voided_at = now(), void_reason = $2 \
         WHERE id = $1 AND status = 'open' RETURNING {INVOICE_COLUMNS}"
    )))
    .bind(id)
    .bind(reason)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        invoice_row(&mut *tx, id).await?;
        return Err(AppError::conflict(ErrorCode::Conflict, "Only an open invoice can be voided."));
    };
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(row.workspace_id), "platform.invoice_voided")
            .resource(Resource::new("platform_invoice", row.id, &row.number))
            .meta(json!({ "reason": reason, "total_idr": row.total_idr })),
    )
    .await?;
    tx.commit().await?;
    Ok(row)
}

// ------------------------------------------------------------------ monthly run

/// On the first minutes of a month (WIB), one invoice per workspace for the month that ended
/// (none for Rp0). The first run after platform billing is turned on only remembers the month:
/// nothing is billed for the time before.
pub async fn invoice_due(state: &AppState, now: OffsetDateTime) -> Result<usize, sqlx::Error> {
    let target = BillingMonth::containing(now).previous();
    let done: Option<String> =
        sqlx::query_scalar("SELECT invoiced_month FROM platform_meter_state").fetch_one(&state.db).await?;
    if done.as_deref().and_then(BillingMonth::parse).is_some_and(|m| m >= target) {
        return Ok(0);
    }
    let mut tx = state.db.begin().await?;
    let locked: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)").bind(LOCK).fetch_one(&mut *tx).await?;
    if !locked {
        return Ok(0);
    }
    let done: Option<String> =
        sqlx::query_scalar("SELECT invoiced_month FROM platform_meter_state FOR UPDATE").fetch_one(&mut *tx).await?;
    let mut issued = 0;
    if let Some(done) = done.as_deref().and_then(BillingMonth::parse) {
        if done >= target {
            return Ok(0);
        }
        // Prepaid workspaces pay their plan before each period ("Prepaid plans"): no invoice
        // in arrears for them, and none for a workspace still waiting for its first payment.
        let workspaces: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, name FROM workspaces WHERE status <> 'pending_payment' AND period_start IS NULL \
             ORDER BY created_at",
        )
        .fetch_all(&mut *tx)
        .await?;
        let audit = AuditCtx::system();
        for (workspace_id, name) in workspaces {
            let month = usage::month(&mut tx, workspace_id, target, true, now).await?;
            if month.total_idr == 0 {
                continue;
            }
            issued += 1;
            let number = super::invoices::number(&mut tx, &target.to_string()).await?;
            let id = Uuid::now_v7();
            let inserted = sqlx::query(
                "INSERT INTO platform_invoices (id, workspace_id, workspace_name, number, month, total_idr, total, lines) \
                 VALUES ($1, $2, $3, $4, $5, $6, $6, $7) \
                 ON CONFLICT (workspace_id, month) WHERE payment_id IS NULL DO NOTHING",
            )
            .bind(id)
            .bind(workspace_id)
            .bind(&name)
            .bind(&number)
            .bind(target.to_string())
            .bind(month.total_idr)
            .bind(serde_json::to_value(&month.lines).unwrap_or(Value::Array(Vec::new())))
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if inserted == 0 {
                continue;
            }
            repo::audit::insert(
                &mut *tx,
                &audit
                    .event(Some(workspace_id), "platform.invoice_issued")
                    .resource(Resource::new("platform_invoice", id, &number))
                    .meta(json!({ "month": target.to_string(), "total_idr": month.total_idr })),
            )
            .await?;
        }
    }
    sqlx::query("UPDATE platform_meter_state SET invoiced_month = $1")
        .bind(target.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if issued > 0 {
        tracing::info!(month = %target, issued, "platform invoices issued");
    }
    Ok(issued)
}
