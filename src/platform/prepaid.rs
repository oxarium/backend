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
use sqlx::{Postgres, Transaction};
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
    pub amount_idr: i64,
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
    pub amount_idr: i64,
    pub checkout: Option<PlatformCheckout>,
    #[serde(skip)]
    pub due_key: String,
}

/// `409 payment_required` unless the workspace is paid for (pending workspaces hold nothing).
pub async fn require_active(db: &sqlx::PgPool, workspace_id: Uuid) -> AppResult<()> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM workspaces WHERE id = $1").bind(workspace_id).fetch_optional(db).await?;
    match status.as_deref() {
        Some("pending_payment") => Err(AppError::conflict(
            ErrorCode::PaymentRequired,
            "This workspace waits for the payment of its plan. Pay it first.",
        )),
        _ => Ok(()),
    }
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

async fn plan_price(db: &sqlx::PgPool, plan: &str) -> AppResult<i64> {
    let price: Option<i64> = sqlx::query_scalar("SELECT price_idr FROM platform_plans WHERE plan = $1")
        .bind(plan)
        .fetch_optional(db)
        .await?;
    price.ok_or_else(|| AppError::internal("plan without a price row"))
}

/// The due item of a workspace now, without its checkout.
async fn due_item(state: &AppState, workspace_id: Uuid) -> AppResult<Option<Due>> {
    let row: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT status, pending_plan FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_optional(&state.db)
            .await?;
    let Some((status, pending_plan)) = row else { return Err(AppError::not_found()) };
    if status == "pending_payment"
        && let Some(plan) = pending_plan
    {
        let amount = plan_price(&state.db, &plan).await?;
        return Ok(Some(Due {
            purpose: "creation".into(),
            due_key: format!("creation:{workspace_id}"),
            plan: Some(plan),
            amount_idr: amount,
            checkout: None,
        }));
    }
    Ok(None)
}

/// What is due now with its open checkout, if any (for `WorkspacePlan.due`).
pub async fn due(state: &AppState, workspace_id: Uuid) -> AppResult<Option<Due>> {
    let Some(mut due) = due_item(state, workspace_id).await? else { return Ok(None) };
    let open: Option<(Uuid, i64, OffsetDateTime)> = sqlx::query_as(
        "SELECT payment_id, amount_idr, expires_at FROM platform_payments \
         WHERE due_key = $1 AND status = 'open' AND expires_at > now()",
    )
    .bind(&due.due_key)
    .fetch_optional(&state.db)
    .await?;
    if let Some((payment_id, amount, expires_at)) = open {
        due.checkout = Some(PlatformCheckout {
            purpose: due.purpose.clone(),
            checkout_url: platform_checkout_url(state, payment_id).await?,
            amount_idr: amount,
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

async fn platform(state: &AppState) -> AppResult<Platform> {
    let named = state.config.platform.billing_project.as_deref().ok_or_else(|| {
        AppError::conflict(ErrorCode::BillingNotReady, "Paid plans are not available yet: no platform billing project.")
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

async fn platform_checkout_url(state: &AppState, payment_id: Uuid) -> AppResult<String> {
    let platform = platform(state).await?;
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
    refresh(state, workspace_id).await?;
    let due = due(state, workspace_id)
        .await?
        .ok_or_else(|| AppError::conflict(ErrorCode::Conflict, "Nothing is due for this workspace."))?;
    if let Some(checkout) = due.checkout {
        return Ok(checkout);
    }
    create_payment(state, workspace_id, &due, payer_email).await
}

async fn create_payment(
    state: &AppState,
    workspace_id: Uuid,
    due: &Due,
    payer_email: &str,
) -> AppResult<PlatformCheckout> {
    let platform = platform(state).await?;
    let product = product(state, &platform).await?;
    let config = settings::ensure(state, &platform.project).await?;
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
    let hash_text = format!("{key}\n{}\n{}", due.amount_idr, payer_email);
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
            amount: due.amount_idr,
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
        },
    )
    .await?;
    drop(conn);
    sqlx::query(
        "INSERT INTO platform_payments (payment_id, workspace_id, purpose, plan, due_key, amount_idr, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
    )
    .bind(row.id)
    .bind(workspace_id)
    .bind(&due.purpose)
    .bind(&due.plan)
    .bind(&due.due_key)
    .bind(row.amount)
    .bind(row.expires_at)
    .execute(&state.db)
    .await?;
    crate::billing::touch_open(state, platform.project.workspace_id).await;
    Ok(PlatformCheckout {
        purpose: due.purpose.clone(),
        checkout_url: checkout::checkout_url(state, &platform.slug, row.id).await?,
        amount_idr: row.amount,
        expires_at: row.expires_at,
        plan: due.plan.clone(),
    })
}

/// A platform payment row.
#[derive(sqlx::FromRow)]
struct PaymentLink {
    payment_id: Uuid,
    workspace_id: Uuid,
    purpose: String,
    plan: Option<String>,
    due_key: String,
    amount_idr: i64,
    expires_at: OffsetDateTime,
}

macro_rules! link_columns {
    () => {
        "payment_id, workspace_id, purpose, plan, due_key, amount_idr, expires_at"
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
    if links.is_empty() || state.config.platform.billing_project.is_none() {
        return Ok(());
    }
    let platform = platform(state).await?;
    let mut conn = crate::billing::connect(state, platform.project.workspace_id).await?;
    let mut paid = Vec::new();
    let mut closed = Vec::new();
    for link in links {
        match payments::get(&mut conn, link.payment_id).await? {
            Some(row) if row.status == PaymentStatus::Paid => paid.push(link),
            Some(row) if row.status.is_open() && link.expires_at > OffsetDateTime::now_utc() => {}
            // Expired, failed, refunded or gone: the checkout no longer pays.
            _ => closed.push(link.payment_id),
        }
    }
    drop(conn);
    if !closed.is_empty() {
        sqlx::query("UPDATE platform_payments SET status = 'expired' WHERE payment_id = ANY($1) AND status = 'open'")
            .bind(&closed)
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
    let workspace: Option<(String, String, Option<String>)> =
        sqlx::query_as("SELECT name, status, pending_plan FROM workspaces WHERE id = $1 FOR UPDATE")
            .bind(link.workspace_id)
            .fetch_optional(&mut *tx)
            .await?;
    let applied_before: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM platform_payments WHERE due_key = $1 AND status = 'applied')")
            .bind(&link.due_key)
            .fetch_one(&mut *tx)
            .await?;
    let audit = AuditCtx::system();
    let still_due = match &workspace {
        Some((_, status, pending_plan)) => {
            !applied_before
                && link.purpose == "creation"
                && status == "pending_payment"
                && pending_plan.as_deref() == link.plan.as_deref()
        }
        None => false,
    };
    if still_due {
        let (name, _, _) = workspace.clone().unwrap_or_default();
        let plan = link.plan.as_deref().unwrap_or("free");
        let period_end = add_month(now);
        sqlx::query(
            "UPDATE workspaces SET status = 'active', pending_until = NULL, pending_plan = NULL, \
                 period_start = $2, period_end = $3, updated_at = now() WHERE id = $1",
        )
        .bind(link.workspace_id)
        .bind(now)
        .bind(period_end)
        .execute(&mut *tx)
        .await?;
        super::service::start_plan_at(&mut tx, link.workspace_id, plan, now).await?;
        settle(&mut tx, link.payment_id, "applied").await?;
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(Some(link.workspace_id), "workspace.paid")
                .resource(Resource::new("workspace", link.workspace_id, &name))
                .meta(json!({
                    "purpose": link.purpose,
                    "plan": plan,
                    "amount_idr": link.amount_idr,
                    "payment_id": link.payment_id,
                    "period_end": period_end.unix_timestamp(),
                })),
        )
        .await?;
    } else {
        // Paid twice, or for something no longer due: never applied twice. The money is the
        // workspace's credit (when it still exists); operators see it in the log and audit.
        if workspace.is_some() {
            sqlx::query("UPDATE workspaces SET credit_idr = credit_idr + $2, updated_at = now() WHERE id = $1")
                .bind(link.workspace_id)
                .bind(link.amount_idr)
                .execute(&mut *tx)
                .await?;
        }
        settle(&mut tx, link.payment_id, "credited").await?;
        let meta = json!({
            "reason": if workspace.is_some() { "not_due" } else { "workspace_gone" },
            "purpose": link.purpose,
            "amount_idr": link.amount_idr,
            "payment_id": link.payment_id,
        });
        repo::audit::insert(
            &mut *tx,
            &audit.event(workspace.as_ref().map(|_| link.workspace_id), "workspace.credit_added").meta(meta.clone()),
        )
        .await?;
        tracing::warn!(workspace_id = %link.workspace_id, payment_id = %link.payment_id, %meta,
            "platform payment paid for nothing due: credited, operators should check");
    }
    tx.commit().await?;
    Ok(())
}

async fn settle(tx: &mut Transaction<'_, Postgres>, payment_id: Uuid, status: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE platform_payments SET status = $2, settled_at = now() WHERE payment_id = $1")
        .bind(payment_id)
        .bind(status)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

/// The once-a-minute job: applies paid platform payments, closes expired ones, and deletes
/// pending workspaces unpaid after [`PENDING_FOR`].
pub async fn tick(state: &AppState) -> AppResult<()> {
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
    expire_pending(state, OffsetDateTime::now_utc()).await?;
    Ok(())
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
            "SELECT name, slug FROM workspaces WHERE id = $1 AND status = 'pending_payment' \
             AND pending_until <= $2 FOR UPDATE",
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
    tx: &mut Transaction<'_, Postgres>,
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
    fn a_period_ends_on_the_same_day_next_month_in_wib() {
        assert_eq!(add_month(datetime!(2026-12-15 03:00 UTC)), datetime!(2027-01-15 03:00 UTC));
        // 31 Jan WIB → 28 Feb WIB.
        assert_eq!(add_month(datetime!(2027-01-31 10:00 UTC)), datetime!(2027-02-28 10:00 UTC));
        // 31 Dec 20:00 UTC is 1 Jan WIB: the period ends on 1 Feb WIB.
        assert_eq!(add_month(datetime!(2026-12-31 20:00 UTC)), datetime!(2027-01-31 20:00 UTC));
    }
}
