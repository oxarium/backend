//! Billing's timers (billing.md "Sizing"), run from [`crate::jobs`] once a
//! minute: reconciliation of open payments every five minutes, subscription
//! reminders and expiry every ten, the ledger integrity check and the
//! platform's volume metering every hour for workspaces with activity.
//!
//! Every pass claims its workspaces with one `UPDATE … RETURNING`, so two
//! replicas do not do the same work, and visits a bounded number of them.

use std::time::Duration;

use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::billing::model::PaymentStatus;
use crate::billing::payments::{self, Cause, PaymentRow};
use crate::billing::{access, connect, ledger};
use crate::error::{AppError, AppResult};
use crate::jobs::at_workspace;
use crate::params;
use crate::repo;
use crate::repo::audit::Resource;
use crate::service::AuditCtx;
use crate::service::billing::checkout;
use crate::state::AppState;
use crate::wsdb::{self, statement};

/// Workspaces one pass visits.
const WORKSPACES: i64 = 20;
/// Provider lookups per connection and pass (billing.md "Reconciliation").
const LOOKUPS: i64 = 50;

/// A provider payment whose transaction id was not stored
/// (`checkout::is_unstored`).
const UNSTORED: &str = "p.status = 'pending' AND p.method IS NOT NULL AND p.provider_ref IS NULL \
                        AND p.unique_code IS NULL AND p.provider IS NOT NULL AND p.provider <> 'manual'";

/// Once a minute.
pub async fn maintenance(state: &AppState) {
    state.billing.prune();
    if !state.config.billing_enabled() {
        return;
    }
    let tick = state.billing.tick();
    match repo::billing::active_workspaces(&state.db, 500).await {
        Ok(workspaces) => {
            for workspace_id in workspaces {
                let relayed = at_workspace("billing events", workspace_id, relay_outbox(state, workspace_id)).await;
                if let Some(Err(err)) = relayed {
                    tracing::warn!(workspace = %workspace_id, error = %err, "billing outbox relay failed");
                }
                let sent = at_workspace("billing mail", workspace_id, send_mail(state, workspace_id)).await;
                if let Some(Err(err)) = sent {
                    tracing::warn!(workspace = %workspace_id, error = %err, "billing mail failed");
                }
            }
        }
        Err(err) => tracing::warn!(error = %err, "billing outbox relay failed"),
    }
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

#[derive(Deserialize)]
struct OutboxRow {
    id: Uuid,
    #[serde(rename = "type")]
    event_type: String,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
    /// As text until its turn comes: as values, the payloads of a batch
    /// could take many times what they are long.
    payload: Box<RawValue>,
    /// The person's accounts: project id → the id that project knows them by.
    #[serde(default)]
    accounts: std::collections::HashMap<Uuid, Uuid>,
}

/// The event as one project receives it (billing.md "A project names its own
/// accounts, and sees no others"): every `user_id` in it is that project's
/// account's id (`account`), null when the person has none there. A ledger entry
/// keeps its amounts only: no reason, reference, payment, project, actor,
/// or which project made it.
fn as_project_sees(payload: &Value, account: Option<Uuid>, project_id: Uuid) -> Value {
    let mut payload = payload.clone();
    if let Some(object) = payload.as_object_mut() {
        object.remove("origin_project_id");
        for (name, value) in object.iter_mut() {
            let Some(inner) = value.as_object_mut() else { continue };
            if inner.contains_key("user_id") {
                inner.insert("user_id".to_owned(), json!(account));
            }
            if name == "entry" {
                let made_here =
                    inner.get("project_id").and_then(Value::as_str) == Some(project_id.to_string().as_str());
                inner.retain(|key, _| ENTRY_FIELDS.contains(&key.as_str()));
                if !made_here {
                    for key in ["reason", "reference", "payment_id", "project_id", "actor"] {
                        inner.insert(key.to_owned(), Value::Null);
                    }
                }
            }
        }
    }
    payload
}

/// What a ledger event's entry may carry.
const ENTRY_FIELDS: &[&str] = &[
    "id",
    "ledger",
    "user_id",
    "direction",
    "amount",
    "balance_after",
    "created_at",
    "reason",
    "reference",
    "payment_id",
    "project_id",
    "actor",
];

/// How long a change waits for others before its relay runs.
const RELAY_DELAY: Duration = Duration::from_millis(500);

/// Events one relay moves.
const RELAY_BATCH: usize = 200;

/// Moves the workspace's billing events (`billing.outbox`, written in the
/// transaction of each change) into the webhook queue and deletes them.
/// A payment's or subscription's event goes to the endpoints of its
/// environment; an entry of a workspace ledger to every environment of the
/// workspace. The queue's commit comes first: after a crash in between the
/// rows are moved again, and the event id derived from the row and the
/// environment makes the second copy a no-op. Returns how many rows moved.
pub async fn relay_outbox(state: &AppState, workspace_id: Uuid) -> AppResult<usize> {
    let mut conn = connect(state, workspace_id).await?;
    conn.begin().await?;
    // `accounts`: the person's account id in each of their projects; for a
    // row under an ending's key (an account that ended), that account's id.
    let rows: Vec<OutboxRow> = conn
        .query(
            "SELECT jsonb_build_object('id', o.id, 'type', o.type, 'project_id', o.project_id, \
                                       'environment_id', o.environment_id, 'payload', o.payload, \
                                       'accounts', coalesce((SELECT jsonb_object_agg(ac.project_id, \
                                                                                     coalesce(ac.subject, ac.user_id)) \
                                                               FROM auth.consents ac WHERE ac.user_id = o.user_id), \
                                                             '{}'::jsonb) \
                                                 || coalesce((SELECT jsonb_object_agg(ea.project_id, ea.account_id) \
                                                                FROM auth_private.ended_accounts ea \
                                                               WHERE ea.key = o.user_id), '{}'::jsonb)) \
               FROM billing.outbox o ORDER BY o.created_at, o.id LIMIT $1::bigint FOR UPDATE SKIP LOCKED",
            params![RELAY_BATCH as i64],
        )
        .await?;
    if rows.is_empty() {
        conn.rollback().await?;
        return Ok(0);
    }
    let mut queue = state.db.begin().await?;
    let environments = if rows.iter().any(|row| row.environment_id.is_none() || row.project_id.is_none()) {
        repo::billing::workspace_environments(&mut *queue, workspace_id).await?
    } else {
        Vec::new()
    };
    for row in &rows {
        if !crate::webhooks::is_event_type(&row.event_type) {
            tracing::warn!(outbox_id = %row.id, "billing outbox row with an invalid type dropped");
            continue;
        }
        let payload: Value = serde_json::from_str(row.payload.get()).map_err(AppError::internal)?;
        let subject = payload.pointer("/payment/reference").and_then(Value::as_str);
        let origin = payload.get("origin_project_id").and_then(Value::as_str).and_then(|id| Uuid::try_parse(id).ok());
        let targets: Vec<(Uuid, Uuid)> = match (row.environment_id, row.project_id) {
            (Some(environment_id), Some(project_id)) => vec![(environment_id, project_id)],
            (Some(environment_id), None) => {
                environments.iter().filter(|(environment, _)| *environment == environment_id).copied().collect()
            }
            (None, _) => environments
                .iter()
                .filter(|(_, project_id)| row.project_id.is_none_or(|own| own == *project_id))
                // Only to projects with an account of the person, and not to
                // the project that made the entry itself.
                .filter(|(_, project_id)| row.accounts.contains_key(project_id))
                .filter(|(_, project_id)| origin != Some(*project_id))
                .copied()
                .collect(),
        };
        for (environment_id, project_id) in targets {
            let data = as_project_sees(&payload, row.accounts.get(&project_id).copied(), project_id);
            let event = crate::webhooks::NewEvent {
                id: Some(crate::webhooks::outbox::event_id_for(row.id, environment_id)),
                event_type: &row.event_type,
                environment_id,
                subject,
                data: &data,
            };
            crate::webhooks::enqueue(&mut queue, &event).await?;
        }
    }
    queue.commit().await?;
    let ids: Vec<String> = rows.iter().map(|row| row.id.to_string()).collect();
    conn.execute("DELETE FROM billing.outbox WHERE id = ANY(string_to_array($1, ',')::uuid[])", params![ids.join(",")])
        .await?;
    conn.commit().await?;
    Ok(rows.len())
}

/// Relays the workspace's events now, without making the caller wait:
/// called after a change, so that a webhook leaves within a second. The
/// minute pass picks up whatever this misses.
pub fn relay_soon(state: &AppState, workspace_id: Uuid) {
    if !state.billing.relay_claim(workspace_id) {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        // One relay for what a busy second writes, not one per change.
        tokio::time::sleep(RELAY_DELAY).await;
        state.billing.relay_release(workspace_id);
        loop {
            match at_workspace("billing events", workspace_id, relay_outbox(&state, workspace_id)).await {
                Some(Ok(RELAY_BATCH)) => {}
                Some(Ok(_)) => break,
                // The mail is in the same database.
                None => return,
                Some(Err(err)) => {
                    tracing::debug!(workspace = %workspace_id, error = %err, "billing outbox relay failed; the timer retries");
                    break;
                }
            }
        }
        // A receipt leaves with the payment's webhook, not a minute later.
        let sent = at_workspace("billing mail", workspace_id, send_mail(&state, workspace_id)).await;
        if let Some(Err(err)) = sent {
            tracing::debug!(workspace = %workspace_id, error = %err, "billing mail failed; the timer retries");
        }
    });
}

#[derive(Deserialize)]
struct MailRow {
    id: Uuid,
    recipient: String,
    subject: String,
    body_text: String,
}

/// Emails one pass hands to the mailer.
const MAIL_BATCH: i64 = 50;

/// Sends the workspace's queued billing emails (billing.md "Delivery of
/// these emails"): claimed by setting `sent_at` before they are handed to
/// the mailer, so each leaves at most once; what the mailer or the caps
/// refuse is released for the next pass. Returns how many were handed on.
pub async fn send_mail(state: &AppState, workspace_id: Uuid) -> AppResult<usize> {
    let mut conn = connect(state, workspace_id).await?;
    let dropped: Vec<Value> = conn
        .query(
            "WITH gone AS (DELETE FROM billing.mail_queue \
                            WHERE (sent_at IS NULL AND created_at < now() - interval '3 days') \
                               OR sent_at < now() - interval '30 days' \
                           RETURNING sent_at) \
             SELECT to_jsonb(count(*)) FROM gone WHERE sent_at IS NULL",
            Vec::new(),
        )
        .await?;
    if let Some(n) = dropped.first().and_then(Value::as_i64).filter(|n| *n > 0) {
        tracing::warn!(workspace = %workspace_id, count = n, "billing emails not sent within 3 days were dropped");
    }
    let settings = repo::enduser::settings(&state.db, workspace_id).await?;
    let Some(sender) = crate::enduser::mail::sender_for(state, workspace_id, settings.as_ref()) else {
        return Ok(0);
    };
    // The claim counts only once its answer is here: when that never comes, the mail waits for the next pass.
    let claimed = conn
        .run(&[
            statement("BEGIN", Vec::new()),
            statement(
                "UPDATE billing.mail_queue m SET sent_at = now() \
                  WHERE m.id IN (SELECT id FROM billing.mail_queue \
                                  WHERE sent_at IS NULL AND created_at >= now() - interval '3 days' \
                                  ORDER BY created_at, id LIMIT $1::bigint FOR UPDATE SKIP LOCKED) \
                 RETURNING jsonb_build_object('id', m.id, 'recipient', m.recipient, \
                                              'subject', m.subject, 'body_text', m.body_text)",
                params![MAIL_BATCH],
            ),
        ])
        .await?;
    conn.commit().await?;
    let rows: Vec<MailRow> = claimed.last().map(wsdb::rows).transpose()?.unwrap_or_default();
    let limits = &state.enduser.limits;
    let mut released = Vec::new();
    let mut sent = 0;
    for row in &rows {
        let capped = sender.instance && !limits.mail(workspace_id);
        let handed = !capped && {
            let paragraphs: Vec<&str> = row.body_text.split("\n\n").map(str::trim).filter(|p| !p.is_empty()).collect();
            let mail =
                crate::enduser::mail::plain_mail(&sender, &row.recipient, row.subject.clone(), &paragraphs, None);
            state.mailer.send(mail, crate::mailer::Priority::Notice).is_ok()
        };
        if handed {
            sent += 1;
        } else {
            released.push(row.id.to_string());
        }
    }
    if !released.is_empty() {
        conn.execute(
            "UPDATE billing.mail_queue SET sent_at = NULL WHERE id = ANY(string_to_array($1, ',')::uuid[])",
            params![released.join(",")],
        )
        .await?;
    }
    Ok(sent)
}

/// Open payments: those past their time expire; the provider is asked
/// about the rest, oldest check first.
pub async fn reconcile(state: &AppState) -> AppResult<()> {
    for workspace_id in repo::billing::claim_reconciliation(&state.db, WORKSPACES).await? {
        let work = reconcile_workspace(state, workspace_id);
        if let Some(Err(err)) = at_workspace("payment reconciliation", workspace_id, work).await {
            tracing::warn!(workspace = %workspace_id, error = %err, "reconciliation of a workspace failed");
        }
    }
    Ok(())
}

pub async fn reconcile_workspace(state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    let Some(workspace) = repo::workspaces::get(&state.db, workspace_id).await? else { return Ok(()) };
    let mut conn = connect(state, workspace_id).await?;
    // Nothing to ask anyone about: no method chosen, or a manual transfer.
    // A provider payment whose transaction id was not stored is not one of
    // them: the provider is asked first (below).
    let lapsed: Vec<PaymentRow> = conn
        .query(
            &format!(
                "SELECT to_jsonb(p) FROM billing.payments p \
                  WHERE p.status IN ('pending', 'awaiting_review') AND p.expires_at <= now() \
                    AND p.provider_ref IS NULL AND NOT ({UNSTORED}) \
                  ORDER BY p.expires_at LIMIT 200"
            ),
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
    let unstored: Vec<checkout::Unstored> = conn
        .query(
            &format!(
                "SELECT jsonb_build_object('payment', to_jsonb(p), \
                                           'abandoned', p.updated_at < now() - interval '15 minutes') \
                   FROM billing.payments p \
                  WHERE {UNSTORED} AND p.updated_at < now() - interval '2 minutes' \
                  ORDER BY p.updated_at LIMIT $1::bigint"
            ),
            params![LOOKUPS],
        )
        .await?;
    conn.execute("DELETE FROM billing.provider_events WHERE received_at < now() - interval '30 days'", Vec::new())
        .await?;
    drop(conn);
    let mut connections = std::collections::HashMap::new();
    for found in &unstored {
        let Some(connection_id) = found.payment.connection_id else { continue };
        let connection = match connections.get(&connection_id) {
            Some(known) => known,
            None => {
                let row = repo::billing::connection(&state.db, connection_id).await?;
                connections.entry(connection_id).or_insert(row)
            }
        };
        let Some(connection) = connection else { continue };
        let Ok(_permit) = state.billing.provider_calls.acquire().await else { return Ok(()) };
        if let Err(err) = checkout::recover_unstored(state, workspace_id, &workspace.slug, connection, found).await {
            tracing::warn!(payment = %found.payment.id, error = %err, "provider transaction not found by reference yet");
        }
    }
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
        let work = subscriptions_of(state, workspace_id);
        if let Some(Err(err)) = at_workspace("subscriptions", workspace_id, work).await {
            tracing::warn!(workspace = %workspace_id, error = %err, "subscription timer failed for a workspace");
        }
    }
    Ok(())
}

pub async fn subscriptions_of(state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    let mut conn = connect(state, workspace_id).await?;
    let due = access::due_reminders(&mut conn, 200).await?;
    let slug = match due.first() {
        Some(_) => repo::workspaces::get(&state.db, workspace_id).await?.map(|w| w.slug),
        None => None,
    };
    let mut products = std::collections::HashMap::new();
    let mut currencies = std::collections::HashMap::new();
    for row in &due {
        if let std::collections::hash_map::Entry::Vacant(slot) = products.entry(row.product_id) {
            slot.insert(repo::billing::product(&state.db, row.product_id).await?);
        }
        let product = products.get(&row.product_id).and_then(Option::as_ref);
        let name = product.map_or_else(|| row.entitlement.clone(), |p| p.name.clone());
        if let std::collections::hash_map::Entry::Vacant(slot) = currencies.entry(row.project_id) {
            let currency = match repo::projects::get(&state.db, row.project_id).await? {
                Some(project) => Some(crate::service::billing::settings::ensure(state, &project).await?.currency),
                None => None,
            };
            slot.insert(currency);
        }
        let renewable = product.filter(|p| p.active && p.kind == "subscription");
        let price = match (renewable.and_then(|p| p.amount), currencies.get(&row.project_id).cloned().flatten()) {
            (Some(amount), Some(currency)) => Some(format!("{currency} {amount}")),
            _ => None,
        };
        let link = match (&slug, &price) {
            (Some(slug), Some(_)) => checkout::renew_url(state, slug, row.id).await.ok(),
            _ => None,
        };
        let end = row.current_period_end.to_offset(time::UtcOffset::UTC).date();
        let subject = format!("Your {name} subscription ends on {end}");
        let body = match (price, link) {
            (Some(price), Some(link)) => format!(
                "Your {name} subscription is paid until {end}.\n\n\
                 Renewing it for the next period costs {price} (the current price). Renew here: {link}\n\n\
                 If you do nothing, it ends then.\n"
            ),
            _ => format!(
                "Your {name} subscription is paid until {end}.\n\n\
                 It can no longer be renewed here; if you do nothing, it ends then.\n"
            ),
        };
        access::remind(&mut conn, row, &subject, &body).await?;
    }
    let ended = access::expire_due(&mut conn).await?;
    if ended > 0 {
        tracing::info!(workspace = %workspace_id, count = ended, "subscriptions expired");
    }
    drop(conn);
    if !due.is_empty() {
        send_mail(state, workspace_id).await?;
    }
    Ok(())
}

/// The check of billing.md "Integrity check", for workspaces with entries
/// since their last check: per ledger, entries and balances agree.
pub async fn integrity(state: &AppState) -> AppResult<()> {
    for workspace_id in repo::billing::claim_integrity(&state.db, WORKSPACES).await? {
        let work = integrity_of(state, workspace_id);
        if let Some(Err(err)) = at_workspace("ledger integrity", workspace_id, work).await {
            tracing::warn!(workspace = %workspace_id, error = %err, "a workspace's ledgers could not be checked");
        }
    }
    Ok(())
}

async fn integrity_of(state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    let failed = {
        let mut conn = connect(state, workspace_id).await?;
        let previews = crate::db::migrations::PREVIEW_LEDGERS;
        let previews =
            matches!(repo::enduser::workspace_database(&state.db, workspace_id, previews).await?, Some((_, _, true)));
        ledger::integrity_failures(&mut conn, previews).await?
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
        let work = meter_of(state, workspace_id);
        if let Some(Err(err)) = at_workspace("payment volume", workspace_id, work).await {
            tracing::warn!(workspace = %workspace_id, error = %err, "volume metering of a workspace failed");
        }
    }
    Ok(())
}

async fn meter_of(state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    let rows: Vec<Volume> = connect(state, workspace_id)
        .await?
        .query(
            "SELECT jsonb_build_object('project_id', d.project_id, 'environment_id', d.environment_id, \
                    'day', d.day, 'mode', d.mode, 'currency', d.currency, 'paid_amount', d.paid_amount, \
                    'paid_count', d.paid_count, 'refunded_amount', d.refunded_amount) \
               FROM billing.revenue_daily d WHERE d.day >= (now() AT TIME ZONE 'UTC')::date - 3",
            Vec::new(),
        )
        .await?;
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
    Ok(())
}
