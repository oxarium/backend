//! Usage above the plan from prepaid credit (platform-billing.md "Usage above the plan",
//! owner's option B): top-ups, the hourly draw per meter, and the notices around zero.
//!
//! The balance is `workspaces.credit_idr`, in the workspace's currency's minor units. It may
//! go below zero: egress never stops. A negative balance is owed with the renewal, or due at
//! once when it reaches the plan's price (prepaid.rs).

use std::collections::BTreeMap;

use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use super::prepaid::{self, Due, PlatformCheckout};
use super::usage::{self, DRAWN};
use super::{BillingMonth, notify};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::state::AppState;

/// Top-up bounds per currency, minor units (USD: US$5 to US$1.000; IDR: Rp25.000 to Rp10.000.000).
pub fn topup_bounds(currency: &str) -> (i64, i64) {
    match currency {
        "USD" => (500, 100_000),
        _ => (25_000, 10_000_000),
    }
}

/// The share of the last top-up under which `credit_low` fires.
pub const LOW_SHARE: f64 = 0.2;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopUp {
    pub amount: Option<i64>,
}

/// Plans whose usage above the included amounts is drawn from credit.
const DRAWING_PLANS: &[&str] = &["pro", "team"];

/// `POST /v1/workspaces/{id}/credit/checkout`: a checkout that adds `amount` to the credit.
pub async fn topup_checkout(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    req: TopUp,
) -> AppResult<PlatformCheckout> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::PlanChange)?;
    if !state.config.platform.enabled {
        return Err(AppError::not_supported("platform billing"));
    }
    let crate::principal::Principal::Account(account) = &caller.principal else {
        return Err(AppError::forbidden());
    };
    prepaid::require_not_deleting(&state.db, workspace_id).await?;
    let currency: String = sqlx::query_scalar("SELECT COALESCE(currency, 'IDR') FROM workspaces WHERE id = $1")
        .bind(workspace_id)
        .fetch_one(&state.db)
        .await?;
    let (low, high) = topup_bounds(&currency);
    let amount = req.amount.filter(|a| (low..=high).contains(a)).ok_or_else(|| AppError::field("amount", "invalid"))?;
    let periods = usage::periods(&state.db, workspace_id).await?;
    let plan = usage::plan_at(&periods, OffsetDateTime::now_utc()).to_owned();
    if !DRAWING_PLANS.contains(&plan.as_str()) {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            "Credit pays for usage above a paid plan: this workspace's plan has none.",
        ));
    }
    // One payment per amount and minute: a double click makes one checkout.
    let minute = OffsetDateTime::now_utc().unix_timestamp() / 60;
    let due = Due {
        purpose: "credit".into(),
        plan: None,
        amount,
        amount_idr: prepaid::idr(amount, &currency),
        currency,
        checkout: None,
        due_key: format!("credit:{workspace_id}:{amount}:{minute}"),
        deficit: 0,
    };
    prepaid::create_payment(state, workspace_id, &due, &account.email).await
}

/// The hourly draw: for every workspace on a drawing plan, each drawn meter's charge for the
/// month so far minus what the month already drew. Runs at most once an hour (any replica);
/// the first two days of a month also settle the month before. Returns the workspaces drawn.
pub async fn draw(state: &AppState, now: OffsetDateTime) -> AppResult<usize> {
    if !state.config.platform.enabled {
        return Ok(0);
    }
    let mut tx = state.db.begin().await?;
    let last: Option<Option<OffsetDateTime>> =
        sqlx::query_scalar("SELECT credit_drawn_at FROM platform_meter_state FOR UPDATE SKIP LOCKED")
            .fetch_optional(&mut *tx)
            .await?;
    let Some(last) = last else { return Ok(0) };
    if last.is_some_and(|at| now - at < time::Duration::minutes(55)) {
        return Ok(0);
    }
    sqlx::query("UPDATE platform_meter_state SET credit_drawn_at = $1").bind(now).execute(&mut *tx).await?;
    tx.commit().await?;

    let month = BillingMonth::containing(now);
    let mut months = vec![month];
    if now.to_offset(super::WIB).day() <= 2 {
        months.push(month.previous());
    }
    let workspaces: Vec<Uuid> = sqlx::query_scalar(
        "SELECT w.id FROM workspaces w \
          WHERE w.status <> 'pending_deletion' AND EXISTS ( \
                SELECT 1 FROM workspace_plans wp WHERE wp.workspace_id = w.id AND wp.plan = ANY($1) \
                   AND wp.starts_at <= $2 AND (wp.ends_at IS NULL OR wp.ends_at > $3)) \
          ORDER BY w.id",
    )
    .bind(DRAWING_PLANS)
    .bind(now)
    .bind(month.previous().first_day().midnight().assume_offset(super::WIB))
    .fetch_all(&state.db)
    .await?;
    let mut drawn = 0;
    let mut suspended = false;
    for workspace_id in workspaces {
        for month in &months {
            match draw_month(state, workspace_id, *month, now).await {
                Ok(true) => drawn += 1,
                Ok(false) => {}
                Err(err) => tracing::warn!(%workspace_id, error = %err, "credit draw failed; the next hour catches up"),
            }
        }
        match below_zero(state, workspace_id, now).await {
            Ok(now_suspended) => suspended |= now_suspended,
            Err(err) => tracing::warn!(%workspace_id, error = %err, "credit notice failed"),
        }
    }
    if suspended {
        // The routers answer `503 suspended` for its services.
        crate::compute::routes::changed(state).await;
    }
    Ok(drawn)
}

/// Draws one month's difference for one workspace. `true` when something was drawn.
pub async fn draw_month(
    state: &AppState,
    workspace_id: Uuid,
    month: BillingMonth,
    now: OffsetDateTime,
) -> AppResult<bool> {
    let mut conn = state.db.acquire().await?;
    let view = usage::month(&mut conn, workspace_id, month, true, now).await?;
    let plans = usage::plans(&mut *conn).await?;
    let periods = usage::periods(&mut *conn, workspace_id).await?;
    conn.done();
    // The plan now, or for a past month the plan in force at its last moment.
    let end = month.last_day().next_day().unwrap_or(month.last_day()).midnight().assume_offset(super::WIB);
    let at = if now < end { now } else { end - time::Duration::seconds(1) };
    let plan_name = usage::plan_at(&periods, at).to_owned();
    if !DRAWING_PLANS.contains(&plan_name.as_str()) {
        return Ok(false);
    }
    let Some(plan) = plans.iter().find(|p| p.plan == plan_name) else { return Ok(false) };
    let wanted: BTreeMap<&str, i64> = view
        .meters
        .iter()
        .filter(|m| DRAWN.contains(&m.meter))
        // Billable against the drawing plan itself: the view prices a day by the plan at its start,
        // so the day a workspace moves to Pro would otherwise draw nothing.
        .map(|m| {
            let billable = usage::round3((m.quantity - plan.included_of(m.meter)).max(0.0));
            (m.meter, plan.unit_price_in(m.meter, &view.currency).map_or(0, |p| usage::rupiah(billable * p)))
        })
        .collect();
    let mut tx = state.db.begin().await?;
    let currency: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(currency, 'IDR') FROM workspaces WHERE id = $1 FOR UPDATE")
            .bind(workspace_id)
            .fetch_optional(&mut *tx)
            .await?;
    // The workspace's currency changed since the view: the next hour draws in the new one.
    if currency.as_deref() != Some(view.currency.as_str()) {
        return Ok(false);
    }
    let before: Vec<(String, i64)> =
        sqlx::query_as("SELECT meter, amount FROM credit_draws WHERE workspace_id = $1 AND month = $2")
            .bind(workspace_id)
            .bind(month.to_string())
            .fetch_all(&mut *tx)
            .await?;
    let before: BTreeMap<String, i64> = before.into_iter().collect();
    let mut total = 0;
    for (meter, amount) in &wanted {
        let had = before.get(*meter).copied().unwrap_or(0);
        if *amount <= had {
            continue;
        }
        total += amount - had;
        sqlx::query(
            "INSERT INTO credit_draws (workspace_id, month, meter, amount, currency) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (workspace_id, month, meter) DO UPDATE SET amount = EXCLUDED.amount, updated_at = now()",
        )
        .bind(workspace_id)
        .bind(month.to_string())
        .bind(meter)
        .bind(amount)
        .bind(&view.currency)
        .execute(&mut *tx)
        .await?;
    }
    if total > 0 {
        sqlx::query("UPDATE workspaces SET credit_idr = credit_idr - $2, updated_at = now() WHERE id = $1")
            .bind(workspace_id)
            .bind(total)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(total > 0)
}

/// Operators hear once each time a workspace's balance goes below zero; a top-up or payment
/// that brings it back ends the episode. A deficit as large as the plan's price is due at
/// once (prepaid.rs `usage`): the owners are mailed, and after the grace days the workspace
/// is suspended like an unpaid renewal. `true`: suspended now.
async fn below_zero(state: &AppState, workspace_id: Uuid, now: OffsetDateTime) -> AppResult<bool> {
    let row: Ws = sqlx::query_as(
        "SELECT credit_idr, credit_negative_since, credit_due_since, name, slug, status, \
                COALESCE(currency, 'IDR') AS currency FROM workspaces WHERE id = $1",
    )
    .bind(workspace_id)
    .fetch_one(&state.db)
    .await?;
    if row.credit_idr < 0 && row.credit_negative_since.is_none() {
        let mut tx = state.db.begin().await?;
        sqlx::query("UPDATE workspaces SET credit_negative_since = $2 WHERE id = $1 AND credit_negative_since IS NULL")
            .bind(workspace_id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        notify::enqueue(
            &mut *tx,
            &notify::Notice {
                kind: "credit_exhausted",
                dedupe_key: Some(format!("credit_exhausted:{workspace_id}:{}", now.unix_timestamp())),
                text: format!(
                    "Credit used up: {} ({}) is at {}.\nIts usage keeps running and is owed with the renewal.",
                    row.name,
                    row.slug,
                    prepaid::money(row.credit_idr, &row.currency)
                ),
                link: Some(format!("/admin/workspaces/{workspace_id}")),
                review: false,
            },
        )
        .await?;
        tx.commit().await?;
    } else if row.credit_idr >= 0 && row.credit_negative_since.is_some() {
        sqlx::query("UPDATE workspaces SET credit_negative_since = NULL, credit_due_since = NULL WHERE id = $1")
            .bind(workspace_id)
            .execute(&state.db)
            .await?;
        return Ok(false);
    }
    let periods = usage::periods(&state.db, workspace_id).await?;
    let plan = usage::plan_at(&periods, now).to_owned();
    let price = prepaid::plan_price(&state.db, &plan, &row.currency).await.unwrap_or(0);
    let deficit = (-row.credit_idr).max(0);
    let owed_now = deficit > 0 && deficit >= price;
    match row.credit_due_since {
        None if owed_now => {
            sqlx::query("UPDATE workspaces SET credit_due_since = $2 WHERE id = $1")
                .bind(workspace_id)
                .bind(now)
                .execute(&state.db)
                .await?;
            prepaid::mail_to_owners(
                state,
                workspace_id,
                &format!("Usage above the plan is due: {}", prepaid::money(deficit, &row.currency)),
                &[
                    format!(
                        "The workspace {} used {} more than its credit, as much as a month of its plan.",
                        row.name,
                        prepaid::money(deficit, &row.currency)
                    ),
                    format!(
                        "Please pay it from the workspace's Plan page within {} days; after that its apps stop \
                         serving until it is paid. Nothing is deleted.",
                        prepaid::GRACE.whole_days()
                    ),
                ],
            )
            .await;
        }
        Some(_) if !owed_now && row.status == "active" => {
            sqlx::query("UPDATE workspaces SET credit_due_since = NULL WHERE id = $1")
                .bind(workspace_id)
                .execute(&state.db)
                .await?;
        }
        Some(since) if owed_now && row.status == "active" && now >= since + prepaid::GRACE => {
            let mut tx = state.db.begin().await?;
            sqlx::query(
                "UPDATE workspaces SET status = 'suspended', updated_at = now() WHERE id = $1 AND status = 'active'",
            )
            .bind(workspace_id)
            .execute(&mut *tx)
            .await?;
            crate::repo::audit::insert(
                &mut *tx,
                &crate::service::AuditCtx::system()
                    .event(Some(workspace_id), "workspace.suspended")
                    .resource(crate::repo::audit::Resource::new("workspace", workspace_id, &row.name))
                    .meta(serde_json::json!({ "step": "usage", "amount": deficit, "currency": row.currency })),
            )
            .await?;
            notify::workspace_suspended(&mut tx, workspace_id).await?;
            tx.commit().await?;
            return Ok(true);
        }
        _ => {}
    }
    Ok(false)
}

#[derive(sqlx::FromRow)]
struct Ws {
    credit_idr: i64,
    credit_negative_since: Option<OffsetDateTime>,
    credit_due_since: Option<OffsetDateTime>,
    name: String,
    slug: String,
    status: String,
    currency: String,
}

/// New builds wait for credit: on a drawing plan, at a balance of zero or less after a
/// top-up was ever made or usage was ever drawn, `402 credit_exhausted`.
pub async fn require_credit(db: impl sqlx::PgExecutor<'_>, workspace_id: Uuid) -> AppResult<()> {
    let exhausted: bool = sqlx::query_scalar(
        "SELECT w.credit_idr <= 0 AND (w.credit_last_topup IS NOT NULL \
                OR EXISTS (SELECT 1 FROM credit_draws d WHERE d.workspace_id = w.id)) \
                AND EXISTS (SELECT 1 FROM workspace_plans wp WHERE wp.workspace_id = w.id AND wp.plan = ANY($2) \
                              AND wp.starts_at <= now() AND (wp.ends_at IS NULL OR wp.ends_at > now())) \
           FROM workspaces w WHERE w.id = $1",
    )
    .bind(workspace_id)
    .bind(DRAWING_PLANS)
    .fetch_optional(db)
    .await?
    .unwrap_or(false);
    if exhausted {
        return Err(AppError::new(
            http::StatusCode::PAYMENT_REQUIRED,
            ErrorCode::CreditExhausted,
            "The workspace's credit is used up: add credit to start new builds. Everything that runs keeps running.",
        ));
    }
    Ok(())
}
