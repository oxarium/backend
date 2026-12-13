//! Billing's timers (billing.md "Sizing"), run from [`crate::jobs`] once a
//! minute: reconciliation of open payments every five minutes, subscription
//! reminders and expiry every ten, the ledger integrity check and the
//! platform's volume metering every hour for workspaces with activity.
//!
//! Every pass claims its workspaces with one `UPDATE … RETURNING`, so two
//! replicas do not do the same work, and visits a bounded number of them.

use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::billing::model::PaymentStatus;
use crate::billing::payments::{self, Cause, PaymentRow};
use crate::billing::{access, connect, ledger};
use crate::error::AppResult;
use crate::params;
use crate::repo;
use crate::repo::audit::Resource;
use crate::service::AuditCtx;
use crate::service::billing::checkout;
use crate::state::AppState;

/// Workspaces one pass visits.
const WORKSPACES: i64 = 20;
/// Provider lookups per connection and pass (billing.md "Reconciliation").
const LOOKUPS: i64 = 50;

/// Once a minute.
pub async fn maintenance(state: &AppState) {
    state.billing.prune();
    if !state.config.billing_enabled() {
        return;
    }
    let tick = state.billing.tick();
    if let Err(err) = reconcile(state).await {
        tracing::warn!(error = %err, "payment reconciliation failed");
    }
    if tick.is_multiple_of(10)
        && let Err(err) = subscriptions(state).await
    {
        tracing::warn!(error = %err, "subscription timer failed");
    }
    if let Err(err) = meter(state).await {
        tracing::warn!(error = %err, "volume metering failed");
    }
    if state.config.billing.ledger
        && let Err(err) = integrity(state).await
    {
        tracing::warn!(error = %err, "ledger integrity check failed");
    }
}

/// Open payments: those past their time expire; the provider is asked
/// about the rest, oldest check first.
pub async fn reconcile(state: &AppState) -> AppResult<()> {
    for workspace_id in repo::billing::claim_reconciliation(&state.db, WORKSPACES).await? {
        if let Err(err) = reconcile_workspace(state, workspace_id).await {
            tracing::warn!(workspace = %workspace_id, error = %err, "reconciliation of a workspace failed");
        }
    }
    Ok(())
}

pub async fn reconcile_workspace(state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    let Some(workspace) = repo::workspaces::get(&state.db, workspace_id).await? else { return Ok(()) };
    let mut conn = connect(state, workspace_id).await?;
    // Nothing to ask anyone about: no method chosen, or a manual transfer.
    let lapsed: Vec<PaymentRow> = conn
        .query(
            "SELECT to_jsonb(p) FROM billing.payments p \
              WHERE p.status IN ('pending', 'awaiting_review') AND p.expires_at <= now() \
                AND p.provider_ref IS NULL \
              ORDER BY p.expires_at LIMIT 200",
            Vec::new(),
        )
        .await?;
    for payment in &lapsed {
        let mut cause = Cause::new("reconciliation");
        cause.detail = Some(if payment.status == PaymentStatus::AwaitingReview {
            "not reviewed in time"
        } else {
            "not paid in time"
        });
        payments::close(&mut conn, payment.id, PaymentStatus::Expired, &cause).await?;
    }
    let open: Vec<PaymentRow> = conn
        .query(
            "SELECT to_jsonb(p) FROM ( \
                 SELECT p.*, row_number() OVER (PARTITION BY p.connection_id \
                                                ORDER BY p.checked_at NULLS FIRST, p.id) AS n \
                   FROM billing.payments p \
                  WHERE p.status = 'pending' AND p.provider_ref IS NOT NULL \
                    AND (p.checked_at IS NULL OR p.checked_at < now() - interval '4 minutes')) p \
              WHERE p.n <= $1::bigint",
            params![LOOKUPS],
        )
        .await?;
    conn.execute("DELETE FROM billing.provider_events WHERE received_at < now() - interval '30 days'", Vec::new())
        .await?;
    drop(conn);
    let mut connections = std::collections::HashMap::new();
    for payment in &open {
        let Some(connection_id) = payment.connection_id else { continue };
        let connection = match connections.get(&connection_id) {
            Some(known) => known,
            None => {
                let found = repo::billing::connection(&state.db, connection_id).await?;
                connections.entry(connection_id).or_insert(found)
            }
        };
        let Some(connection) = connection else { continue };
        let Ok(_permit) = state.billing.provider_calls.acquire().await else { return Ok(()) };
        if let Err(err) =
            checkout::sync(state, workspace_id, &workspace.slug, connection, payment, "reconciliation").await
        {
            // One provider being down must not stop the others' payments.
            tracing::debug!(payment = %payment.id, error = %err, "provider lookup failed");
        }
    }
    Ok(())
}

/// Renewal reminders (seven days and one day before the end) and expiry
/// after the grace period.
pub async fn subscriptions(state: &AppState) -> AppResult<()> {
    for workspace_id in repo::billing::subscription_workspaces(&state.db, 500).await? {
        if let Err(err) = subscriptions_of(state, workspace_id).await {
            tracing::warn!(workspace = %workspace_id, error = %err, "subscription timer failed for a workspace");
        }
    }
    Ok(())
}

pub async fn subscriptions_of(state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    let mut conn = connect(state, workspace_id).await?;
    let due = access::due_reminders(&mut conn, 200).await?;
    let mut names = std::collections::HashMap::new();
    for row in &due {
        let name = match names.get(&row.product_id) {
            Some(known) => known,
            None => {
                let name = repo::billing::product(&state.db, row.product_id).await?.map(|p| p.name);
                names.entry(row.product_id).or_insert(name.unwrap_or_else(|| row.entitlement.clone()))
            }
        };
        let end = row.current_period_end.to_offset(time::UtcOffset::UTC).date();
        let subject = format!("Your {name} subscription ends on {end}");
        let body = format!(
            "Your {name} subscription is paid until {end}.\n\n\
             Renew it where you bought it to keep your access; if you do nothing, it ends then.\n"
        );
        access::remind(&mut conn, row, &subject, &body).await?;
    }
    let ended = access::expire_due(&mut conn).await?;
    if ended > 0 {
        tracing::info!(workspace = %workspace_id, count = ended, "subscriptions expired");
    }
    Ok(())
}

/// The check of billing.md "Integrity check", for workspaces with entries
/// since their last check: per ledger, entries and balances agree.
pub async fn integrity(state: &AppState) -> AppResult<()> {
    for workspace_id in repo::billing::claim_integrity(&state.db, WORKSPACES).await? {
        let failed = {
            let mut conn = match connect(state, workspace_id).await {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::warn!(workspace = %workspace_id, error = %err, "integrity check could not connect");
                    continue;
                }
            };
            ledger::integrity_failures(&mut conn).await?
        };
        let newly = repo::ledgers::record_integrity(&state.db, workspace_id, &failed).await?;
        for name in &newly {
            tracing::error!(workspace = %workspace_id, ledger = %name, "ledger integrity check failed");
            repo::audit::insert(
                &state.db,
                &AuditCtx::system()
                    .event(Some(workspace_id), "ledger.integrity_failed")
                    .resource(Resource::new("ledger", workspace_id, name))
                    .meta(json!({ "ledger": name })),
            )
            .await?;
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Volume {
    project_id: Uuid,
    environment_id: Uuid,
    day: String,
    mode: String,
    currency: String,
    paid_amount: i64,
    paid_count: i64,
    refunded_amount: i64,
}

/// Decision 14: copies the last days of every active workspace's daily
/// volume to the control plane (a day's row is replaced, so a second run
/// changes nothing).
pub async fn meter(state: &AppState) -> AppResult<()> {
    for workspace_id in repo::billing::claim_metering(&state.db, WORKSPACES).await? {
        let rows: Vec<Volume> = {
            let mut conn = match connect(state, workspace_id).await {
                Ok(conn) => conn,
                Err(err) => {
                    tracing::warn!(workspace = %workspace_id, error = %err, "metering could not connect");
                    continue;
                }
            };
            conn.query(
                "SELECT jsonb_build_object('project_id', d.project_id, 'environment_id', d.environment_id, \
                        'day', d.day, 'mode', d.mode, 'currency', d.currency, 'paid_amount', d.paid_amount, \
                        'paid_count', d.paid_count, 'refunded_amount', d.refunded_amount) \
                   FROM billing.revenue_daily d WHERE d.day >= (now() AT TIME ZONE 'UTC')::date - 3",
                Vec::new(),
            )
            .await?
        };
        for row in &rows {
            repo::billing::put_volume(
                &state.db,
                &repo::billing::VolumeRow {
                    workspace_id,
                    project_id: row.project_id,
                    environment_id: row.environment_id,
                    day: &row.day,
                    mode: &row.mode,
                    currency: &row.currency,
                    paid_amount: row.paid_amount,
                    paid_count: row.paid_count,
                    refunded_amount: row.refunded_amount,
                },
            )
            .await?;
        }
    }
    Ok(())
}
