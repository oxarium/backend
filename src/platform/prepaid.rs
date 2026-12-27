//! Prepaid plans (contract platform-billing.md "Prepaid plans"): a paid plan is paid before
//! the period it covers. A workspace created on one is `pending_payment` until its first
//! payment is paid, and is deleted unpaid after [`PENDING_FOR`].
//!
//! Payments are ordinary `one_time` payments of the operator's `PLATFORM_BILLING_PROJECT`
//! (dogfood), created here with the amount the control plane computed. `platform_payments`
//! says what each pays (`due_key`): at most one open payment per due item, and an item is
//! applied once; a second paid payment for it becomes credit.

use serde::Serialize;
use serde_json::json;
use sqlx::PgConnection;
use time::{Date, Duration, OffsetDateTime};
use uuid::Uuid;

use super::WIB;
use crate::billing::model::{Mode, PaymentStatus, ProductKind};
use crate::billing::payments::{self, Grants, NewPayment};
use crate::crypto::sha256;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::billing::{checkout, connections, settings};
use crate::state::AppState;

/// An unpaid pending workspace is deleted this long after its creation.
pub const PENDING_FOR: Duration = Duration::hours(72);
/// The product of the platform project that platform payments name (created on first use).
pub const PRODUCT_KEY: &str = "oxarium_platform";
/// Paid platform payments are looked for this long after their checkout expired.
const LATE_PAY_WINDOW: Duration = Duration::days(7);

/// A checkout of a platform payment (openapi `PlatformCheckout`).
#[derive(Clone, Debug, Serialize)]
pub struct PlatformCheckout {
    pub purpose: String,
    pub checkout_url: String,
    /// Minor units of `currency` (platform-billing.md "Currencies").
    pub amount: i64,
    pub currency: String,
    /// Deprecated copy of `amount` while the currency is IDR.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_idr: Option<i64>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
}

/// What a workspace must pay now (openapi `WorkspacePlan.due`).
#[derive(Clone, Debug, Serialize)]
pub struct Due {
    pub purpose: String,
    pub plan: Option<String>,
    /// Minor units of `currency`.
    pub amount: i64,
    pub currency: String,
    /// Deprecated copy of `amount` while the currency is IDR.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_idr: Option<i64>,
    pub checkout: Option<PlatformCheckout>,
    #[serde(skip)]
    pub due_key: String,
    /// The part of `amount` that pays a negative credit balance (usage above the plan).
    #[serde(skip)]
    pub deficit: i64,
}

/// A platform payment's payer uploaded a transfer proof: it waits for an operator (admin.md
/// "Reviewing manual payments"). Not a platform payment: nothing happens. Never fails.
pub async fn awaiting_review(state: &AppState, payment_id: Uuid) {
    let marked = sqlx::query(
        "UPDATE platform_payments SET review_at = COALESCE(review_at, now()) WHERE payment_id = $1 AND status = 'open'",
    )
    .bind(payment_id)
    .execute(&state.db)
    .await;
    if let Err(err) = marked {
        tracing::warn!(error = %err, %payment_id, "marking a platform payment for review failed");
    }
}

/// The deprecated `amount_idr` copy: the amount while the currency is IDR.
pub fn idr(amount: i64, currency: &str) -> Option<i64> {
    (currency == "IDR").then_some(amount)
}

/// Whether any platform payment of the workspace was paid (its currency is then fixed).
pub async fn has_paid(db: impl sqlx::PgExecutor<'_>, workspace_id: Uuid) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM platform_payments WHERE workspace_id = $1 AND status IN ('applied', 'credited'))",
    )
    .bind(workspace_id)
    .fetch_one(db)
    .await?)
}

/// Sets the workspace's currency; open checkouts in another currency no longer count (they
/// expire here, and a late payment of one is left to operators, never applied or credited).
/// A transfer whose proof waits for review stays open: an operator still settles it.
pub async fn change_currency(
    tx: &mut crate::pool::Tx,
    audit: &AuditCtx,
    workspace_id: Uuid,
    name: &str,
    from: Option<&str>,
    to: &str,
) -> AppResult<()> {
    repo::workspaces::set_currency(&mut **tx, workspace_id, to).await?;
    sqlx::query(
        "UPDATE platform_payments SET status = 'expired' \
         WHERE workspace_id = $1 AND status = 'open' AND currency <> $2 AND review_at IS NULL",
    )
    .bind(workspace_id)
    .bind(to)
    .execute(&mut **tx)
    .await?;
    repo::audit::insert(
        &mut **tx,
        &audit
            .event(Some(workspace_id), "workspace.currency_changed")
            .resource(Resource::new("workspace", workspace_id, name))
            .meta(json!({ "from": from, "to": to })),
    )
    .await?;
    Ok(())
}

/// `409 payment_required` unless the workspace is paid for (pending workspaces hold nothing).
pub async fn require_active(db: &crate::pool::Db, workspace_id: Uuid) -> AppResult<()> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM workspaces WHERE id = $1").bind(workspace_id).fetch_optional(db).await?;
    match status.as_deref() {
        Some("pending_payment") => Err(AppError::conflict(
            ErrorCode::PaymentRequired,
            "This workspace waits for the payment of its plan. Pay it first.",
        )),
        Some("pending_deletion") => Err(pending_deletion()),
        _ => Ok(()),
    }
}

/// `409 workspace_pending_deletion` (leaving.md): a workspace scheduled for deletion starts
/// nothing new until it is restored.
pub fn pending_deletion() -> AppError {
    AppError::conflict(
        ErrorCode::WorkspacePendingDeletion,
        "This workspace is scheduled for deletion. Restore it first to change anything.",
    )
}

/// `409 workspace_pending_deletion` for a workspace scheduled for deletion; anything else passes.
pub async fn require_not_deleting(db: impl sqlx::PgExecutor<'_>, workspace_id: Uuid) -> AppResult<()> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM workspaces WHERE id = $1").bind(workspace_id).fetch_optional(db).await?;
    if status.as_deref() == Some("pending_deletion") { Err(pending_deletion()) } else { Ok(()) }
}

/// `409 payment_required` when nothing may start: a pending workspace, or one suspended for an
/// unpaid renewal (no new project, deployment or build; platform-billing.md "Prepaid plans").
pub async fn require_running(db: impl sqlx::PgExecutor<'_>, workspace_id: Uuid) -> AppResult<()> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM workspaces WHERE id = $1").bind(workspace_id).fetch_optional(db).await?;
    match status.as_deref() {
        Some("pending_payment") => Err(AppError::conflict(
            ErrorCode::PaymentRequired,
            "This workspace waits for the payment of its plan. Pay it first.",
        )),
        Some("suspended") => Err(AppError::conflict(
            ErrorCode::PaymentRequired,
            "This workspace is suspended until its plan is paid. Pay it to resume.",
        )),
        Some("pending_deletion") => Err(pending_deletion()),
        _ => Ok(()),
    }
}

/// A service's compute size and its monthly add-on price on a plan (`0` when included).
struct SizePrice {
    runtime_id: Uuid,
    environment_id: Uuid,
    price: i64,
    pending: Option<String>,
    pending_price: Option<i64>,
}

/// Every sized service of the workspace, oldest first, priced on `plan` (platform-billing.md
/// "Compute add-ons"). With `per_workspace`, a database above the Free size is the included
/// one, else the oldest such service.
async fn add_on_prices(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    plan: &str,
    currency: &str,
) -> AppResult<Vec<SizePrice>> {
    use crate::compute::sizes::{self, Availability};
    let catalog = sizes::catalog();
    let free = catalog.free().name.as_str();
    let rows: Vec<(Uuid, Uuid, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT r.id, r.environment_id, r.size, r.size_pending FROM service_runtimes r \
         JOIN projects p ON p.id = r.project_id \
         WHERE p.workspace_id = $1 AND (r.size IS NOT NULL OR r.size_pending IS NOT NULL) \
         ORDER BY r.created_at, r.id",
    )
    .bind(workspace_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut taken = catalog.per_workspace
        && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM databases WHERE workspace_id = $1 AND deleted_at IS NULL \
                 AND size IS NOT NULL AND size <> $2)",
        )
        .bind(workspace_id)
        .bind(free)
        .fetch_one(conn)
        .await?;
    let price = |name: &str, taken: bool| match catalog.availability(plan, name, taken) {
        Availability::AddOn => catalog.price(name, currency).unwrap_or(0),
        Availability::Included | Availability::NotAllowed => 0,
    };
    let mut out = Vec::with_capacity(rows.len());
    for (runtime_id, environment_id, size, pending) in rows {
        let current = size.as_deref().unwrap_or(free);
        out.push(SizePrice {
            runtime_id,
            environment_id,
            price: price(current, taken),
            pending_price: pending.as_deref().map(|name| price(name, taken)),
            pending,
        });
        taken |= catalog.per_workspace && catalog.above_free(current);
    }
    Ok(out)
}

/// `difference × days left / days in the period`, rounded up to whole Rupiah; a started day
/// counts as left.
pub fn prorated(difference: i64, start: OffsetDateTime, end: OffsetDateTime, now: OffsetDateTime) -> i64 {
    if difference <= 0 || end <= now {
        return 0;
    }
    let day = Duration::days(1).whole_seconds();
    let total = ((end - start).whole_seconds() + day / 2) / day;
    let left = ((end - now).whole_seconds() + day - 1) / day;
    if total <= 0 {
        return difference;
    }
    let left = left.min(total);
    // All positive here: rounding up is (a + b - 1) / b.
    let (product, total) = (i128::from(difference) * i128::from(left), i128::from(total));
    ((product + total - 1) / total).try_into().unwrap_or(i64::MAX)
}

/// The same day next month in WIB (the last day of a shorter month), at the same time.
pub fn add_month(at: OffsetDateTime) -> OffsetDateTime {
    let local = at.to_offset(WIB);
    let (year, month) = if local.month() == time::Month::December {
        (local.year() + 1, time::Month::January)
    } else {
        (local.year(), local.month().next())
    };
    let day = local.day().min(month.length(year));
    let date = Date::from_calendar_date(year, month, day).unwrap_or(local.date());
    local.replace_date(date).to_offset(time::UtcOffset::UTC)
}

pub(super) async fn plan_price(db: impl sqlx::PgExecutor<'_>, plan: &str, currency: &str) -> AppResult<i64> {
    let price: Option<i64> = sqlx::query_scalar(
        "SELECT CASE WHEN $2 = 'USD' THEN price_usd ELSE price_idr END FROM platform_plans WHERE plan = $1",
    )
    .bind(plan)
    .bind(currency)
    .fetch_optional(db)
    .await?;
    price.ok_or_else(|| AppError::internal("plan without a price row"))
}

/// Renewal reminders and the window in which the next period may be paid.
pub const RENEW_FROM: Duration = Duration::days(7);
/// After an unpaid period end: everything runs this long, then the workspace is suspended.
pub const GRACE: Duration = Duration::days(3);

/// The workspace columns that decide what is due.
#[derive(Clone, Debug, sqlx::FromRow)]
struct Billing {
    name: String,
    slug: String,
    status: String,
    pending_plan: Option<String>,
    period_start: Option<OffsetDateTime>,
    period_end: Option<OffsetDateTime>,
    renewal_notice: Option<String>,
    currency: String,
    credit_idr: i64,
    credit_due_since: Option<OffsetDateTime>,
}

macro_rules! billing_columns {
    () => {
        "name, slug, status, pending_plan, period_start, period_end, renewal_notice, COALESCE(currency, 'IDR') AS currency, \
         credit_idr, credit_due_since"
    };
}

/// The plan that runs after `at` (a downgrade scheduled for the period end counts).
async fn plan_after(conn: &mut PgConnection, workspace_id: Uuid, at: OffsetDateTime) -> AppResult<String> {
    let periods = super::usage::periods(conn, workspace_id).await?;
    Ok(super::usage::plan_at(&periods, at).to_owned())
}

/// The key of a renewal: one per period end.
fn renewal_key(workspace_id: Uuid, period_end: OffsetDateTime) -> String {
    format!("renewal:{workspace_id}:{}", period_end.unix_timestamp())
}

/// What `row` owes at `now`, without its checkout: the first period of a pending workspace,
/// or the next period from 7 days before the end (and while overdue). A renewal to a free
/// plan (a downgrade at the period end) owes nothing.
async fn due_of(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    row: &Billing,
    now: OffsetDateTime,
) -> AppResult<Option<Due>> {
    // Scheduled for deletion (leaving.md): nothing is due, and a late payment is credited
    // rather than bringing the workspace back.
    if row.status == "pending_deletion" {
        return Ok(None);
    }
    if row.status == "pending_payment" {
        let Some(plan) = row.pending_plan.clone() else { return Ok(None) };
        let amount = plan_price(&mut *conn, &plan, &row.currency).await?;
        return Ok(Some(Due {
            purpose: "creation".into(),
            due_key: format!("creation:{workspace_id}"),
            plan: Some(plan),
            amount,
            amount_idr: idr(amount, &row.currency),
            currency: row.currency.clone(),
            checkout: None,
            deficit: 0,
        }));
    }
    let current = plan_after(&mut *conn, workspace_id, now).await?;
    if current == "enterprise" {
        // Billed by contract: never renewed, upgraded or suspended here.
        return Ok(None);
    }
    // Once the period is overdue only its renewal is due; upgrades and add-ons wait for it.
    if row.period_end.is_some_and(|end| end <= now) {
        return renewal_due(conn, workspace_id, row, now).await;
    }
    // Usage drawn below zero as large as the plan's price is due at once (platform-billing.md
    // "Usage above the plan"); smaller deficits are owed with the renewal.
    let deficit = (-row.credit_idr).max(0);
    if deficit > 0 && deficit >= plan_price(&mut *conn, &current, &row.currency).await.unwrap_or(0) {
        let since = row.credit_due_since.map_or_else(|| "now".to_owned(), |at| at.unix_timestamp().to_string());
        return Ok(Some(Due {
            purpose: "usage".into(),
            due_key: format!("usage:{workspace_id}:{since}"),
            plan: None,
            amount: deficit,
            amount_idr: idr(deficit, &row.currency),
            currency: row.currency.clone(),
            checkout: None,
            deficit,
        }));
    }
    let period = row.period_end.map(|e| e.unix_timestamp().to_string()).unwrap_or_else(|| "none".into());
    let left = |difference: i64| match (row.period_start, row.period_end) {
        (Some(start), Some(end)) => prorated(difference, start, end, now),
        _ => difference.max(0),
    };
    if let Some(wanted) = row.pending_plan.clone() {
        // An upgrade, paid first: the price difference for the days left in the paid period,
        // or a full first month from a plan without one (free).
        let new_price = plan_price(&mut *conn, &wanted, &row.currency).await?;
        let amount = match (row.period_start, row.period_end) {
            (Some(start), Some(end)) if end > now => {
                let old_price = plan_price(&mut *conn, &current, &row.currency).await.unwrap_or(0);
                prorated(new_price - old_price, start, end, now)
            }
            _ => new_price,
        };
        if amount > 0 {
            return Ok(Some(Due {
                purpose: "upgrade".into(),
                due_key: format!("upgrade:{workspace_id}:{wanted}:{period}"),
                plan: Some(wanted),
                amount,
                amount_idr: idr(amount, &row.currency),
                currency: row.currency.clone(),
                checkout: None,
                deficit: 0,
            }));
        }
    }
    // Compute add-ons waiting for their payment: one payment for all of them.
    let mut amount = 0;
    let mut items = Vec::new();
    for size in add_on_prices(&mut *conn, workspace_id, &current, &row.currency).await? {
        if let (Some(pending), Some(price)) = (&size.pending, size.pending_price)
            && price > size.price
        {
            amount += left(price - size.price);
            items.push(format!("{}={pending}", size.runtime_id));
        }
    }
    if amount > 0 {
        return Ok(Some(Due {
            purpose: "add_on".into(),
            // The sizes paid for, hashed: billing's idempotency keys stay under 100 characters.
            due_key: format!(
                "add_on:{workspace_id}:{period}:{}",
                &data_encoding::HEXLOWER.encode(&sha256(items.join(",").as_bytes()))[..16]
            ),
            plan: None,
            amount,
            amount_idr: idr(amount, &row.currency),
            currency: row.currency.clone(),
            checkout: None,
            deficit: 0,
        }));
    }
    renewal_due(conn, workspace_id, row, now).await
}

/// The renewal of the paid period, from 7 days before its end: the next plan's price plus the
/// add-on price of every size in use. `None` when the next plan costs nothing.
async fn renewal_due(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    row: &Billing,
    now: OffsetDateTime,
) -> AppResult<Option<Due>> {
    let Some(end) = row.period_end else { return Ok(None) };
    if now < end - RENEW_FROM {
        return Ok(None);
    }
    let plan = plan_after(&mut *conn, workspace_id, end).await?;
    if plan == "enterprise" {
        return Ok(None);
    }
    let mut amount = plan_price(&mut *conn, &plan, &row.currency).await.unwrap_or(0);
    if amount > 0 {
        amount += add_on_prices(conn, workspace_id, &plan, &row.currency).await?.iter().map(|s| s.price).sum::<i64>();
    }
    if amount <= 0 {
        return Ok(None);
    }
    let deficit = (-row.credit_idr).max(0);
    amount += deficit;
    Ok(Some(Due {
        purpose: "renewal".into(),
        due_key: renewal_key(workspace_id, end),
        plan: Some(plan),
        amount,
        amount_idr: idr(amount, &row.currency),
        currency: row.currency.clone(),
        checkout: None,
        deficit,
    }))
}

async fn billing(conn: &mut PgConnection, workspace_id: Uuid) -> AppResult<Billing> {
    sqlx::query_as(concat!("SELECT ", billing_columns!(), " FROM workspaces WHERE id = $1"))
        .bind(workspace_id)
        .fetch_optional(conn)
        .await?
        .ok_or_else(AppError::not_found)
}

/// The due item of a workspace now, without its checkout.
async fn due_item(state: &AppState, workspace_id: Uuid) -> AppResult<Option<Due>> {
    let mut conn = state.db.acquire().await?;
    let row = billing(&mut conn, workspace_id).await?;
    let due = due_of(&mut conn, workspace_id, &row, OffsetDateTime::now_utc()).await?;
    conn.done();
    Ok(due)
}

/// What is due now with its open checkout, if any (for `WorkspacePlan.due`).
pub async fn due(state: &AppState, workspace_id: Uuid) -> AppResult<Option<Due>> {
    let Some(mut due) = due_item(state, workspace_id).await? else { return Ok(None) };
    let open: Option<(Uuid, i64, OffsetDateTime)> = sqlx::query_as(
        "SELECT payment_id, amount_idr, expires_at FROM platform_payments \
         WHERE due_key = $1 AND status = 'open' AND expires_at > now() AND currency = $2",
    )
    .bind(&due.due_key)
    .bind(&due.currency)
    .fetch_optional(&state.db)
    .await?;
    if let Some((payment_id, amount, expires_at)) = open {
        due.checkout = Some(PlatformCheckout {
            purpose: due.purpose.clone(),
            checkout_url: platform_checkout_url(state, &due.currency, payment_id).await?,
            amount,
            amount_idr: idr(amount, &due.currency),
            currency: due.currency.clone(),
            expires_at,
            plan: due.plan.clone(),
        });
    }
    Ok(Some(due))
}

/// Where the platform project's payments are paid.
struct Platform {
    project: repo::projects::ProjectRow,
    environment_id: Uuid,
    environment_kind: String,
    slug: String,
}

/// The billing project collecting `currency` (platform-billing.md "Currencies").
async fn platform(state: &AppState, currency: &str) -> AppResult<Platform> {
    platform_project_of(state, currency).await
}

/// The billing project that collects `currency` (for the operators' review).
pub async fn billing_project(state: &AppState, currency: &str) -> AppResult<repo::projects::ProjectRow> {
    Ok(platform(state, currency).await?.project)
}

async fn platform_project_of(state: &AppState, currency: &str) -> AppResult<Platform> {
    let named = state.config.platform.billing_project_for(currency).ok_or_else(|| {
        AppError::conflict(
            ErrorCode::BillingNotReady,
            format!("Paid plans are not available in {currency} yet: no platform billing project."),
        )
    })?;
    let project_id: Option<Uuid> = match Uuid::parse_str(named) {
        Ok(id) => Some(id),
        Err(_) => {
            let (workspace, project) = named.split_once('/').unwrap_or((named, ""));
            sqlx::query_scalar(
                "SELECT p.id FROM projects p JOIN workspaces w ON w.id = p.workspace_id \
                 WHERE w.slug = $1 AND p.slug = $2",
            )
            .bind(workspace)
            .bind(project)
            .fetch_optional(&state.db)
            .await?
        }
    };
    let project_id = project_id.ok_or_else(|| AppError::internal("PLATFORM_BILLING_PROJECT names no project"))?;
    let project = repo::projects::get(&state.db, project_id)
        .await?
        .ok_or_else(|| AppError::internal("PLATFORM_BILLING_PROJECT names no project"))?;
    let environments = repo::environments::list(&state.db, project_id).await?;
    let environment = environments
        .iter()
        .find(|e| e.kind.as_str() == "production")
        .or_else(|| environments.first())
        .ok_or_else(|| AppError::internal("the platform billing project has no environment"))?;
    let slug: String = sqlx::query_scalar("SELECT slug FROM workspaces WHERE id = $1")
        .bind(project.workspace_id)
        .fetch_one(&state.db)
        .await?;
    Ok(Platform {
        environment_id: environment.id,
        environment_kind: environment.kind.as_str().to_owned(),
        project,
        slug,
    })
}

async fn platform_checkout_url(state: &AppState, currency: &str, payment_id: Uuid) -> AppResult<String> {
    let platform = platform(state, currency).await?;
    checkout::checkout_url(state, &platform.slug, payment_id).await
}

/// The platform project's product that platform payments name; created on first use.
async fn product(state: &AppState, platform: &Platform) -> AppResult<repo::billing::ProductRow> {
    if let Some(product) = repo::billing::product_by_key(&state.db, platform.project.id, PRODUCT_KEY).await? {
        // `product_by_key` returns inactive products too; checkouts filter on `active`.
        return Ok(product);
    }
    let now = OffsetDateTime::now_utc();
    let row = repo::billing::ProductRow {
        id: Uuid::now_v7(),
        workspace_id: platform.project.workspace_id,
        project_id: platform.project.id,
        key: PRODUCT_KEY.into(),
        name: "Oxarium plan".into(),
        description: Some("Workspace plans, upgrades and credit (set by the control plane)".into()),
        kind: ProductKind::OneTime.as_str().into(),
        // Inactive: project checkouts refuse it; only the control plane names it, by id.
        active: false,
        archived_at: None,
        entitlement: None,
        access_days: None,
        grace_days: 0,
        ledger: None,
        price_version: 1,
        // A `one_time` product needs a price; each platform payment carries its own amount.
        amount: Some(1),
        interval: None,
        credit: None,
        rate_micros: None,
        min_amount: None,
        max_amount: None,
        created_at: now,
        updated_at: now,
    };
    match repo::billing::put_product(&state.db, &row).await {
        Ok(row) => Ok(row),
        // Another replica created it first; anything else is the error it was.
        Err(err) => repo::billing::product_by_key(&state.db, platform.project.id, PRODUCT_KEY)
            .await?
            .ok_or_else(|| AppError::internal(err)),
    }
}

/// The open checkout of what is due now, or a new one (`POST …/plan/checkout`, creation).
pub async fn checkout_due(state: &AppState, workspace_id: Uuid, payer_email: &str) -> AppResult<PlatformCheckout> {
    require_not_deleting(&state.db, workspace_id).await?;
    refresh(state, workspace_id).await?;
    let due = due(state, workspace_id)
        .await?
        .ok_or_else(|| AppError::conflict(ErrorCode::Conflict, "Nothing is due for this workspace."))?;
    if let Some(checkout) = due.checkout {
        return Ok(checkout);
    }
    create_payment(state, workspace_id, &due, payer_email).await
}

pub(super) async fn create_payment(
    state: &AppState,
    workspace_id: Uuid,
    due: &Due,
    payer_email: &str,
) -> AppResult<PlatformCheckout> {
    let platform = platform(state, &due.currency).await?;
    let product = product(state, &platform).await?;
    let config = settings::ensure(state, &platform.project).await?;
    if config.currency != due.currency {
        tracing::error!(project_id = %platform.project.id, billing = %config.currency, wanted = %due.currency,
            "the platform billing project of a currency bills another one");
        return Err(AppError::conflict(
            ErrorCode::BillingNotReady,
            format!("Paid plans are not available in {} yet.", due.currency),
        ));
    }
    let rows = connections::in_effect(state, platform.project.workspace_id, platform.project.id).await?;
    let mode: Mode = checkout::mode_for(&platform.environment_kind, config.allow_test_in_production, &rows)
        .ok_or_else(AppError::no_payment_connection)?;
    let slug: String =
        sqlx::query_scalar("SELECT slug FROM workspaces WHERE id = $1").bind(workspace_id).fetch_one(&state.db).await?;
    // Every earlier payment of this item is closed (expired), so the n-th attempt has its own
    // key: two clicks at once make one payment, a later retry a new one.
    let attempts: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_payments WHERE due_key = $1")
        .bind(&due.due_key)
        .fetch_one(&state.db)
        .await?;
    let key = format!("platform-{}-{attempts}", due.due_key);
    let metadata = json!({ "platform": { "workspace_id": workspace_id, "purpose": due.purpose, "plan": due.plan } });
    let success_url = format!("{}/w/{slug}", state.config.public_dashboard_url.trim_end_matches('/'));
    let hash_text = format!("{key}\n{}\n{}\n{}", due.amount, due.currency, payer_email);
    let request_hash = data_encoding::HEXLOWER.encode(&sha256(hash_text.as_bytes()));
    let grants =
        Grants { entitlement: None, access_days: None, interval: None, grace_days: 0, ledger: None, credit: None };
    let mut conn = crate::billing::connect(state, platform.project.workspace_id).await?;
    let (row, _replayed) = payments::create(
        &mut conn,
        &NewPayment {
            project_id: platform.project.id,
            environment_id: platform.environment_id,
            reference_prefix: &config.reference_prefix,
            mode,
            amount: due.amount,
            currency: &config.currency,
            product_id: product.id,
            product_key: &product.key,
            product_name: &product.name,
            kind: ProductKind::OneTime,
            price_version: product.price_version,
            grants: &grants,
            user_id: None,
            customer_email: Some(payer_email),
            customer_name: None,
            metadata: &metadata,
            success_url: Some(&success_url),
            cancel_url: Some(&success_url),
            idempotency_key: Some(&key),
            request_hash: &request_hash,
            max_open: checkout::MAX_OPEN_PER_USER,
            named_in: None,
        },
    )
    .await?;
    drop(conn);
    sqlx::query(
        "INSERT INTO platform_payments (payment_id, workspace_id, purpose, plan, due_key, amount_idr, expires_at, currency) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
    )
    .bind(row.id)
    .bind(workspace_id)
    .bind(&due.purpose)
    .bind(&due.plan)
    .bind(&due.due_key)
    .bind(row.amount)
    .bind(row.expires_at)
    .bind(&due.currency)
    .execute(&state.db)
    .await?;
    crate::billing::touch_open(state, platform.project.workspace_id).await;
    Ok(PlatformCheckout {
        purpose: due.purpose.clone(),
        checkout_url: checkout::checkout_url(state, &platform.slug, row.id).await?,
        amount: row.amount,
        amount_idr: idr(row.amount, &due.currency),
        currency: due.currency.clone(),
        expires_at: row.expires_at,
        plan: due.plan.clone(),
    })
}

/// A platform payment row.
#[derive(Clone, sqlx::FromRow)]
struct PaymentLink {
    payment_id: Uuid,
    workspace_id: Uuid,
    purpose: String,
    due_key: String,
    amount_idr: i64,
    expires_at: OffsetDateTime,
    /// The currency of `amount_idr` (the column keeps its first name).
    currency: String,
}

macro_rules! link_columns {
    () => {
        "payment_id, workspace_id, purpose, due_key, amount_idr, expires_at, currency"
    };
}

/// Looks at the workspace's open (and recently expired) payments and applies what is paid.
/// The console calls this through the plan and workspace reads, so a payment shows at once.
pub async fn refresh(state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    let links: Vec<PaymentLink> = sqlx::query_as(concat!(
        "SELECT ",
        link_columns!(),
        " FROM platform_payments WHERE workspace_id = $1 \
         AND (status = 'open' OR (status = 'expired' AND expires_at > now() - $2::interval))"
    ))
    .bind(workspace_id)
    .bind(format!("{} seconds", LATE_PAY_WINDOW.whole_seconds()))
    .fetch_all(&state.db)
    .await?;
    check_links(state, links).await
}

async fn check_links(state: &AppState, links: Vec<PaymentLink>) -> AppResult<()> {
    let mut paid = Vec::new();
    let mut closed = Vec::new();
    let mut reviewing = Vec::new();
    // Each currency's payments live in its own billing project.
    for currency in super::CURRENCIES {
        let mine: Vec<PaymentLink> = links.iter().filter(|l| l.currency == *currency).cloned().collect();
        if mine.is_empty() || state.config.platform.billing_project_for(currency).is_none() {
            continue;
        }
        let workspace_id = platform(state, currency).await?.project.workspace_id;
        let look = async {
            let mut conn = crate::billing::connect(state, workspace_id).await?;
            for link in mine {
                match payments::get(&mut conn, link.payment_id).await? {
                    Some(row) if row.status == PaymentStatus::Paid => paid.push(link),
                    // A transfer with its proof waits for an operator however long it takes.
                    Some(row) if row.status == PaymentStatus::AwaitingReview => reviewing.push(link.payment_id),
                    Some(row) if row.status.is_open() && link.expires_at > OffsetDateTime::now_utc() => {}
                    // Expired, failed, refunded or gone: the checkout no longer pays.
                    _ => closed.push(link.payment_id),
                }
            }
            AppResult::Ok(())
        };
        // What was read before its database gave no answer counts.
        crate::jobs::at_workspace("platform payments", workspace_id, look).await.transpose()?;
    }
    if !closed.is_empty() {
        sqlx::query(
            "UPDATE platform_payments SET status = 'expired', review_at = NULL WHERE payment_id = ANY($1) AND status = 'open'",
        )
        .bind(&closed)
        .execute(&state.db)
        .await?;
    }
    if !reviewing.is_empty() {
        // The proof upload marks it at once; this catches one whose mark was lost.
        sqlx::query(
            "UPDATE platform_payments SET review_at = now() WHERE payment_id = ANY($1) AND status = 'open' AND review_at IS NULL",
        )
        .bind(&reviewing)
        .execute(&state.db)
        .await?;
    }
    for link in paid {
        apply(state, &link).await?;
    }
    Ok(())
}

/// Applies a paid payment once: its due item if still due, otherwise as credit.
async fn apply(state: &AppState, link: &PaymentLink) -> AppResult<()> {
    let now = OffsetDateTime::now_utc();
    let mut tx = state.db.begin().await?;
    // The row lock makes concurrent appliers of one payment wait; the second sees it settled.
    let open: Option<String> = sqlx::query_scalar(
        "SELECT status FROM platform_payments WHERE payment_id = $1 AND status IN ('open', 'expired') FOR UPDATE",
    )
    .bind(link.payment_id)
    .fetch_optional(&mut *tx)
    .await?;
    if open.is_none() {
        return Ok(());
    }
    let workspace: Option<Billing> =
        sqlx::query_as(concat!("SELECT ", billing_columns!(), " FROM workspaces WHERE id = $1 FOR UPDATE"))
            .bind(link.workspace_id)
            .fetch_optional(&mut *tx)
            .await?;
    let applied_before: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM platform_payments WHERE due_key = $1 AND status = 'applied')")
            .bind(&link.due_key)
            .fetch_one(&mut *tx)
            .await?;
    let audit = AuditCtx::system();
    // Applied only to exactly what is due now (the row is locked, so it cannot move).
    let due = match &workspace {
        Some(row) if !applied_before => due_of(&mut tx, link.workspace_id, row, now).await?,
        _ => None,
    };
    let mut resumed = false;
    let mut resized = Vec::new();
    // What it bought, for its invoice (platform-billing.md "Prepaid plans").
    let mut line = None;
    // The same item in the workspace's present currency (an operator may have changed it).
    // Credit and usage payments add to the balance whatever is due (the else branch below).
    let due = due.filter(|d| d.due_key == link.due_key && d.currency == link.currency && d.purpose != "usage");
    let topup = matches!(link.purpose.as_str(), "credit" | "usage");
    if let (Some(row), Some(due)) = (&workspace, due.as_ref().filter(|d| d.purpose == "add_on")) {
        // Each pending size it paid for applies; the controller replaces the instances.
        let catalog = crate::compute::sizes::catalog();
        let current = plan_after(&mut tx, link.workspace_id, now).await?;
        let mut applied = Vec::new();
        for size in add_on_prices(&mut tx, link.workspace_id, &current, &row.currency).await? {
            let (Some(pending), Some(price)) = (&size.pending, size.pending_price) else { continue };
            let Some(spec) = catalog.get(pending).filter(|_| price > size.price) else { continue };
            sqlx::query(
                "UPDATE service_runtimes SET size = $2, size_pending = NULL, cpu_millis = $3, memory_bytes = $4, \
                     updated_at = now() WHERE id = $1 AND size_pending = $2",
            )
            .bind(size.runtime_id)
            .bind(pending)
            .bind(spec.cpu_millis)
            .bind(spec.memory_bytes)
            .execute(&mut *tx)
            .await?;
            resized.push(size.environment_id);
            applied.push(json!({ "service_runtime_id": size.runtime_id, "size": pending }));
        }
        settle(&mut tx, link.payment_id, "applied").await?;
        line = Some(super::invoices::Line {
            kind: "add_on",
            plan: None,
            description: match row.period_end {
                Some(end) => format!("Bigger compute sizes until {}", invoice_day(end)),
                None => "Bigger compute sizes".to_owned(),
            },
        });
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(Some(link.workspace_id), "workspace.paid")
                .resource(Resource::new("workspace", link.workspace_id, &row.name))
                .meta(json!({
                    "purpose": due.purpose,
                    "amount": link.amount_idr,
                    "currency": link.currency,
                    "payment_id": link.payment_id,
                    "sizes": applied,
                })),
        )
        .await?;
    } else if let (Some(row), Some(due)) = (&workspace, due) {
        let plan = due.plan.as_deref().unwrap_or("free");
        // A creation, an upgrade from free or a suspended workspace starts a period today; a
        // renewal on time continues from the current end; a prorated upgrade keeps the period.
        let (start, period_end) = match (due.purpose.as_str(), row.period_start, row.period_end) {
            ("renewal", _, Some(end)) if row.status != "suspended" => (end, add_month(end)),
            ("upgrade", Some(start), Some(end)) if end > now => (start, end),
            _ => (now, add_month(now)),
        };
        resumed = row.status == "suspended";
        sqlx::query(
            "UPDATE workspaces SET status = 'active', pending_until = NULL, pending_plan = NULL, \
                 period_start = $2, period_end = $3, \
                 renewal_notice = CASE WHEN period_end = $3 THEN renewal_notice END, updated_at = now() WHERE id = $1",
        )
        .bind(link.workspace_id)
        .bind(start)
        .bind(period_end)
        .execute(&mut *tx)
        .await?;
        if due.purpose != "renewal" {
            super::service::start_plan_at(&mut tx, link.workspace_id, plan, now).await?;
        }
        // What the renewal paid above the plan pays the negative balance it carried.
        let paid_above = (link.amount_idr - (due.amount - due.deficit)).max(0);
        if paid_above > 0 {
            sqlx::query("UPDATE workspaces SET credit_idr = credit_idr + $2 WHERE id = $1")
                .bind(link.workspace_id)
                .bind(paid_above)
                .execute(&mut *tx)
                .await?;
        }
        settle(&mut tx, link.payment_id, "applied").await?;
        let name = plan_name(plan);
        line = Some(if due.purpose == "upgrade" {
            super::invoices::Line {
                kind: "upgrade",
                plan: Some(plan.to_owned()),
                description: format!("Upgrade to {name}, {} – {}", invoice_day(now), invoice_day(period_end)),
            }
        } else {
            super::invoices::Line {
                kind: "plan",
                plan: Some(plan.to_owned()),
                description: format!("{name} plan, {} – {}", invoice_day(start), invoice_day(period_end)),
            }
        });
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(Some(link.workspace_id), "workspace.paid")
                .resource(Resource::new("workspace", link.workspace_id, &row.name))
                .meta(json!({
                    "purpose": due.purpose,
                    "plan": plan,
                    "amount": link.amount_idr,
                    "currency": link.currency,
                    "payment_id": link.payment_id,
                    "period_start": start.unix_timestamp(),
                    "period_end": period_end.unix_timestamp(),
                })),
        )
        .await?;
        if resumed {
            repo::audit::insert(
                &mut *tx,
                &audit.event(Some(link.workspace_id), "workspace.resumed").resource(Resource::new(
                    "workspace",
                    link.workspace_id,
                    &row.name,
                )),
            )
            .await?;
        }
    } else {
        // Paid twice, or for something no longer due: never applied twice. The money is the
        // workspace's credit (when it still exists); operators see it in the log and audit.
        // Credit is in the workspace's currency: a payment in another one is left to operators.
        let same_currency = workspace.as_ref().is_some_and(|w| w.currency == link.currency);
        if same_currency {
            // A top-up is the size `credit_low` measures against.
            sqlx::query(
                "UPDATE workspaces SET credit_idr = credit_idr + $2, \
                     credit_last_topup = CASE WHEN $3 THEN $2 ELSE credit_last_topup END, updated_at = now() \
                 WHERE id = $1",
            )
            .bind(link.workspace_id)
            .bind(link.amount_idr)
            .bind(link.purpose == "credit")
            .execute(&mut *tx)
            .await?;
            // Suspended for unpaid usage (its period still runs): back once nothing is owed.
            if let Some(row) = &workspace
                && row.status == "suspended"
                && row.credit_due_since.is_some()
                && row.period_end.is_none_or(|end| end > now)
                && row.credit_idr + link.amount_idr >= 0
            {
                sqlx::query("UPDATE workspaces SET status = 'active', credit_due_since = NULL WHERE id = $1")
                    .bind(link.workspace_id)
                    .execute(&mut *tx)
                    .await?;
                resumed = true;
                repo::audit::insert(
                    &mut *tx,
                    &audit.event(Some(link.workspace_id), "workspace.resumed").resource(Resource::new(
                        "workspace",
                        link.workspace_id,
                        &row.name,
                    )),
                )
                .await?;
            }
        }
        settle(&mut tx, link.payment_id, "credited").await?;
        if workspace.is_some() {
            line = Some(super::invoices::Line {
                kind: "credit",
                plan: None,
                description: match (link.purpose.as_str(), same_currency) {
                    (_, false) => format!("Payment in {}, settled by the operators", link.currency),
                    ("credit", true) => "Prepaid credit".to_owned(),
                    ("usage", true) => "Usage above the plan".to_owned(),
                    (_, true) => "Prepaid credit (paid for something no longer due)".to_owned(),
                },
            });
        }
        let meta = json!({
            "reason": match (&workspace, same_currency) {
                (None, _) => "workspace_gone",
                (Some(_), false) => "other_currency",
                (Some(_), true) if topup => "topup",
                (Some(_), true) => "not_due",
            },
            "purpose": link.purpose,
            "amount": link.amount_idr,
            "currency": link.currency,
            "payment_id": link.payment_id,
        });
        repo::audit::insert(
            &mut *tx,
            &audit.event(workspace.as_ref().map(|_| link.workspace_id), "workspace.credit_added").meta(meta.clone()),
        )
        .await?;
        if !(topup && same_currency) {
            tracing::warn!(workspace_id = %link.workspace_id, payment_id = %link.payment_id, %meta,
                "platform payment paid for nothing due: credited, operators should check");
        }
    }
    let bought = line.as_ref().and_then(|l| l.plan.clone());
    let invoice = match line {
        Some(line) => {
            super::invoices::issue(
                &mut tx,
                state,
                link.payment_id,
                link.workspace_id,
                link.amount_idr,
                &link.currency,
                line,
            )
            .await?
        }
        None => None,
    };
    tx.commit().await?;
    if let Some(invoice) = invoice {
        super::invoices::mail(state, invoice).await;
    }
    if workspace.is_some() {
        purchase_event(state, link, bought).await;
    }
    // A created workspace's plan starts now (compute.md "Plan limits").
    super::limits::plan_changed(state, link.workspace_id).await;
    if resumed {
        // Routes serve the workspace's services again.
        crate::compute::routes::changed(state).await;
    }
    resized.sort();
    resized.dedup();
    crate::compute::attention(state, &resized).await;
    Ok(())
}

/// The platform's own `purchase` in `PLATFORM_ANALYTICS_ENVIRONMENT` (insights.md "Payments
/// become events"), by the workspace's first owner: renewals are opened by the minute job, so
/// who opened a checkout is not what the platform knows.
async fn purchase_event(state: &AppState, link: &PaymentLink, plan: Option<String>) {
    let Some(environment_id) = crate::analytics::server::platform_environment(state).await else { return };
    let owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT account_id FROM memberships WHERE workspace_id = $1 AND role = 'owner' ORDER BY joined_at, account_id LIMIT 1",
    )
    .bind(link.workspace_id)
    .fetch_optional(&state.db)
    .await
    .unwrap_or_default();
    let mut props = serde_json::Map::new();
    props.insert("purpose".into(), json!(link.purpose));
    if let Some(plan) = plan {
        props.insert("plan".into(), json!(plan));
    }
    let event = crate::analytics::server::ServerEvent {
        environment_id,
        name: "purchase",
        source: "platform",
        user_id: owner.map(crate::analytics::server::account_user),
        revenue_minor: Some(link.amount_idr),
        currency: Some(link.currency.clone()),
        props,
        ..Default::default()
    };
    crate::analytics::server::send(state, event).await;
}

async fn settle(tx: &mut crate::pool::Tx, payment_id: Uuid, status: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE platform_payments SET status = $2, settled_at = now(), review_at = NULL WHERE payment_id = $1")
        .bind(payment_id)
        .bind(status)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

/// The once-a-minute job: applies paid platform payments, closes expired ones, and deletes
/// pending workspaces unpaid after [`PENDING_FOR`].
pub async fn tick(state: &AppState) -> AppResult<()> {
    // The platform's gateway keys from the environment (a no-op once in line).
    if let Err(err) = super::gateways::sync(state).await {
        tracing::warn!(error = ?err, "platform gateways not synced");
    }
    let links: Vec<PaymentLink> = sqlx::query_as(concat!(
        "SELECT ",
        link_columns!(),
        " FROM platform_payments \
         WHERE status = 'open' OR (status = 'expired' AND expires_at > now() - $1::interval) \
         ORDER BY created_at LIMIT 500"
    ))
    .bind(format!("{} seconds", LATE_PAY_WINDOW.whole_seconds()))
    .fetch_all(&state.db)
    .await?;
    check_links(state, links).await?;
    let now = OffsetDateTime::now_utc();
    expire_pending(state, now).await?;
    advance_periods(state, now).await?;
    Ok(())
}

/// The renewal steps in order: reminders 7 days and 1 day before the end, then grace, then
/// suspension. Each is mailed to the owners once (`workspaces.renewal_notice`).
const STEPS: [&str; 4] = ["d7", "d1", "grace", "suspended"];

fn step_rank(step: Option<&str>) -> Option<usize> {
    step.and_then(|s| STEPS.iter().position(|x| *x == s))
}

/// Renewal reminders, grace and suspension of prepaid workspaces (platform-billing.md
/// "Prepaid plans"); a period whose next plan is free just ends. Returns the steps taken.
pub async fn advance_periods(state: &AppState, now: OffsetDateTime) -> AppResult<usize> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM workspaces WHERE period_end IS NOT NULL AND status IN ('active', 'grace') \
         AND period_end <= $1 ORDER BY period_end LIMIT 500",
    )
    .bind(now + RENEW_FROM)
    .fetch_all(&state.db)
    .await?;
    let mut taken = 0;
    let mut suspended = false;
    for workspace_id in ids {
        let mut tx = state.db.begin().await?;
        let row: Option<Billing> =
            sqlx::query_as(concat!("SELECT ", billing_columns!(), " FROM workspaces WHERE id = $1 FOR UPDATE"))
                .bind(workspace_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(row) = row else { continue };
        let Some(end) = row.period_end else { continue };
        let Some(due) = renewal_due(&mut tx, workspace_id, &row, now).await? else {
            // The next plan is free (a downgrade at the period end): the paid period ends.
            if now >= end {
                sqlx::query(
                    "UPDATE workspaces SET status = 'active', period_start = NULL, period_end = NULL, \
                         renewal_notice = NULL, updated_at = now() WHERE id = $1",
                )
                .bind(workspace_id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                taken += 1;
            }
            continue;
        };
        let step = if now >= end + GRACE {
            "suspended"
        } else if now >= end {
            "grace"
        } else if now >= end - Duration::days(1) {
            "d1"
        } else {
            "d7"
        };
        if step_rank(row.renewal_notice.as_deref()) >= step_rank(Some(step)) {
            continue;
        }
        let status = match step {
            "grace" | "suspended" => step,
            _ => row.status.as_str(),
        };
        sqlx::query("UPDATE workspaces SET renewal_notice = $2, status = $3, updated_at = now() WHERE id = $1")
            .bind(workspace_id)
            .bind(step)
            .bind(status)
            .execute(&mut *tx)
            .await?;
        let action = match step {
            "grace" => "workspace.grace",
            "suspended" => "workspace.suspended",
            _ => "workspace.payment_due",
        };
        repo::audit::insert(
            &mut *tx,
            &AuditCtx::system()
                .event(Some(workspace_id), action)
                .resource(Resource::new("workspace", workspace_id, &row.name))
                .meta(json!({
                    "step": step,
                    "plan": due.plan,
                    "amount": due.amount,
                    "currency": due.currency,
                    "period_end": end.unix_timestamp(),
                })),
        )
        .await?;
        if step == "suspended" {
            // Operators hear of it (platform-billing.md "Operator notifications").
            crate::platform::notify::workspace_suspended(&mut tx, workspace_id).await?;
        }
        tx.commit().await?;
        mail_owners(state, workspace_id, &row, step, &due, end).await;
        taken += 1;
        suspended |= step == "suspended";
    }
    if suspended {
        // The routers answer `503 suspended` for its services.
        crate::compute::routes::changed(state).await;
    }
    Ok(taken)
}

pub(crate) fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// `Rp 60.000` or `US$ 20.00`: minor units shown in their currency.
pub fn money(amount: i64, currency: &str) -> String {
    let group = |whole: i64, sep: char| {
        let digits = whole.to_string();
        let mut out = String::new();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
                out.push(sep);
            }
            out.push(c);
        }
        out
    };
    match currency {
        "USD" => format!("US$ {}.{:02}", group(amount / 100, ','), amount % 100),
        _ => format!("Rp {}", group(amount, '.')),
    }
}

/// "15 Dec 2026" (WIB), as invoices name a period.
pub(crate) fn invoice_day(at: OffsetDateTime) -> String {
    let local = at.to_offset(WIB);
    format!("{} {} {}", local.day(), &local.month().to_string()[..3], local.year())
}

/// "Pro" for `pro`.
fn plan_name(plan: &str) -> String {
    let mut chars = plan.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

fn day(at: OffsetDateTime) -> String {
    let local = at.to_offset(WIB);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} WIB",
        local.year(),
        u8::from(local.month()),
        local.day(),
        local.hour(),
        local.minute()
    )
}

/// The renewal mail of `step` to the workspace's owners; without a sender the audit event is
/// the only notice.
async fn mail_owners(state: &AppState, workspace_id: Uuid, row: &Billing, step: &str, due: &Due, end: OffsetDateTime) {
    let (subject, paragraphs) = renewal_text(row, step, due, end, &state.config.public_dashboard_url);
    mail_to_owners(state, workspace_id, &subject, &paragraphs).await;
}

/// Mails the workspace's owners (plain text and the same paragraphs as HTML). Never fails:
/// without mail configured, or with a send refused, it logs and goes on.
pub async fn mail_to_owners(state: &AppState, workspace_id: Uuid, subject: &str, paragraphs: &[String]) {
    let html = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
        paragraphs.iter().map(|p| format!("<p>{}</p>", escape(p))).collect::<String>()
    );
    mail_html_to_owners(state, workspace_id, subject, &paragraphs.join("\n\n"), &html).await;
}

/// Mails the workspace's owners a text and an HTML body. Never fails, like [`mail_to_owners`].
pub async fn mail_html_to_owners(state: &AppState, workspace_id: Uuid, subject: &str, text: &str, html: &str) {
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else { return };
    let owners: Vec<String> = match sqlx::query_scalar(
        "SELECT a.email FROM memberships m JOIN accounts a ON a.id = m.account_id \
         WHERE m.workspace_id = $1 AND m.role = 'owner' ORDER BY a.email",
    )
    .bind(workspace_id)
    .fetch_all(&state.db)
    .await
    {
        Ok(owners) => owners,
        Err(err) => {
            tracing::warn!(error = %err, %workspace_id, "billing mail: owners not read");
            return;
        }
    };
    for to in owners {
        let mail = crate::mailer::Mail {
            smtp: smtp.clone(),
            from: from.clone(),
            to,
            subject: subject.to_owned(),
            text: text.to_owned(),
            html: html.to_owned(),
        };
        if state.mailer.send(mail, crate::mailer::Priority::Notice).is_err() {
            tracing::warn!(%workspace_id, subject, "billing mail not queued");
        }
    }
}

/// Subject and paragraphs of a renewal mail.
fn renewal_text(row: &Billing, step: &str, due: &Due, end: OffsetDateTime, console: &str) -> (String, Vec<String>) {
    let plan = due.plan.as_deref().unwrap_or("pro");
    let amount = money(due.amount, &due.currency);
    let link = format!("{}/w/{}", console.trim_end_matches('/'), row.slug);
    let name = &row.name;
    match step {
        "grace" => (
            format!("Payment overdue for {name}"),
            vec![
                format!(
                    "The {plan} plan of {name} ended on {} and the next month ({amount}) is not paid yet.",
                    day(end)
                ),
                format!(
                    "Everything keeps running until {}. After that its services stop; its data is kept.",
                    day(end + GRACE)
                ),
                format!("Pay here: {link}"),
            ],
        ),
        "suspended" => (
            format!("{name} is suspended"),
            vec![
                format!("The {plan} plan of {name} was not paid, so its services are stopped. Its data is kept."),
                format!("Pay {amount} to start a new month and resume it: {link}"),
            ],
        ),
        _ => (
            format!("{name}: your Oxarium plan renews on {}", day(end)),
            vec![
                format!("The next month of the {plan} plan of {name} costs {amount}, paid before {}.", day(end)),
                format!("Pay here: {link}"),
                "Plans are paid up front; nothing is charged automatically.".to_owned(),
            ],
        ),
    }
}

/// Deletes pending workspaces whose time to pay is over (they hold nothing).
pub async fn expire_pending(state: &AppState, now: OffsetDateTime) -> AppResult<usize> {
    let due: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM workspaces WHERE status = 'pending_payment' AND pending_until <= $1 LIMIT 100",
    )
    .bind(now)
    .fetch_all(&state.db)
    .await?;
    let mut deleted = 0;
    for workspace_id in due {
        // A payment made in the last minute still counts.
        refresh(state, workspace_id).await?;
        let mut tx = state.db.begin().await?;
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT name, slug FROM workspaces w WHERE id = $1 AND status = 'pending_payment' \
             AND pending_until <= $2 \
             AND NOT EXISTS (SELECT 1 FROM platform_payments pp WHERE pp.workspace_id = w.id \
                             AND pp.status = 'open' AND pp.review_at IS NOT NULL) \
             FOR UPDATE",
        )
        .bind(workspace_id)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((name, slug)) = row else { continue };
        // The audit log has no foreign keys: this event outlives the workspace.
        repo::audit::insert(
            &mut *tx,
            &AuditCtx::system()
                .event(Some(workspace_id), "workspace.expired_unpaid")
                .resource(Resource::new("workspace", workspace_id, &name))
                .meta(json!({ "slug": slug })),
        )
        .await?;
        repo::workspaces::delete(&mut *tx, workspace_id).await?;
        tx.commit().await?;
        deleted += 1;
    }
    if deleted > 0 {
        crate::policy::forget_roles();
        tracing::info!(deleted, "unpaid pending workspaces deleted");
    }
    Ok(deleted)
}

/// Marks a new workspace as waiting for its first payment of `plan`.
pub async fn mark_pending(
    tx: &mut crate::pool::Tx,
    workspace_id: Uuid,
    plan: &str,
    now: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE workspaces SET status = 'pending_payment', pending_plan = $2, pending_until = $3 WHERE id = $1")
        .bind(workspace_id)
        .bind(plan)
        .bind(now + PENDING_FOR)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn an_upgrade_pays_the_difference_for_the_days_left() {
        let start = datetime!(2026-12-01 00:00 UTC);
        let end = datetime!(2026-12-31 00:00 UTC);
        assert_eq!(prorated(300_000, start, end, start), 300_000, "the whole period");
        assert_eq!(prorated(300_000, start, end, datetime!(2026-12-16 00:00 UTC)), 150_000, "half of it");
        assert_eq!(prorated(100, start, end, datetime!(2026-12-30 12:00 UTC)), 4, "a started day counts, rounded up");
        assert_eq!(prorated(-5, start, end, start), 0, "no refund");
        assert_eq!(prorated(300_000, start, end, end), 0, "nothing left");
    }

    #[test]
    fn a_period_ends_on_the_same_day_next_month_in_wib() {
        assert_eq!(add_month(datetime!(2026-12-15 03:00 UTC)), datetime!(2027-01-15 03:00 UTC));
        // 31 Jan WIB → 28 Feb WIB.
        assert_eq!(add_month(datetime!(2027-01-31 10:00 UTC)), datetime!(2027-02-28 10:00 UTC));
        // 31 Dec 20:00 UTC is 1 Jan WIB: the period ends on 1 Feb WIB.
        assert_eq!(add_month(datetime!(2026-12-31 20:00 UTC)), datetime!(2027-01-31 20:00 UTC));
    }
}
