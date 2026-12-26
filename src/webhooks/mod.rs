//! Signed webhooks to project backends (auth.md "Webhooks", AU-07), built
//! once and reused by billing (iteration 6). Nothing in here knows about
//! users or payments: a caller hands over an event type, a `data` JSON and
//! the environment it concerns.
//!
//! The interface (also in the README, "Webhooks"):
//!
//! - [`enqueue`] inside the caller's control-plane transaction: stores the
//!   event and one delivery per enabled endpoint of the environment that
//!   subscribes to the type (or `*`). Nothing is stored when no endpoint
//!   wants it. Commit wakes the delivery worker of every replica (NOTIFY).
//! - [`outbox::relay`] moves rows of a Workspace DB outbox table (written in
//!   the same transaction as the change there) into [`enqueue`] and deletes
//!   them, in one go per batch.
//! - [`spawn_worker`] runs the delivery worker (one per replica; deliveries
//!   are claimed with `SKIP LOCKED` and a lease, so replicas never send the
//!   same attempt twice while it runs).
//!
//! Delivery is at least once: `2xx` within 10 s is success; otherwise
//! retries after 10 s, 1 min, 5 min, 30 min, 2 h, 6 h, 12 h and 24 h, then
//! `failed`. An endpoint that saw nothing but failures for 3 days is
//! disabled (`disabled_reason: failing`) and the event is audited.

pub mod keys;
pub mod outbox;
pub mod send;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::webhooks::{AttemptRow, Outcome};
use crate::state::AppState;

/// Endpoints per environment (`limits.webhooks_per_environment`).
pub const MAX_PER_ENVIRONMENT: i64 = 5;
/// Delay before each retry, in seconds (auth.md: 8 retries).
pub const RETRY_SCHEDULE_S: [i64; 8] = [10, 60, 300, 1_800, 7_200, 21_600, 43_200, 86_400];
/// An endpoint failing for this long is disabled.
pub const DISABLE_AFTER_S: i64 = 3 * 24 * 3600;
/// Events and their deliveries are kept this long.
pub const RETENTION_DAYS: i32 = 30;
/// One attempt: connect, send, and the response head and body.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
/// A claimed attempt is retried by anyone after this lease.
const LEASE_S: i64 = 60;
/// Attempts in flight per replica (bounded memory and sockets).
const CONCURRENCY: usize = 32;
/// Attempts one endpoint may have in flight on a replica (auth.md
/// "Fairness"): a slow endpoint holds at most this many of the slots.
const PER_ENDPOINT: usize = 4;
/// The worker re-reads the queue at least this often.
const IDLE_WAKE: Duration = Duration::from_secs(30);
/// Longest event type (`user.created`, `payment.succeeded`).
const TYPE_MAX: usize = 64;
/// Largest serialized body.
pub const BODY_MAX: usize = 64 * 1024;

/// Per-replica state of the delivery worker.
pub struct Webhooks {
    kick: Notify,
    permits: Arc<Semaphore>,
    /// Attempts running on this replica, per endpoint.
    in_flight: Arc<std::sync::Mutex<HashMap<Uuid, usize>>>,
}

impl Default for Webhooks {
    fn default() -> Self {
        Self { kick: Notify::new(), permits: Arc::new(Semaphore::new(CONCURRENCY)), in_flight: Arc::default() }
    }
}

impl Webhooks {
    /// Wakes the worker (an event was queued; a NOTIFY from another replica).
    pub fn kick(&self) {
        self.kick.notify_one();
    }

    /// Attempts running on this replica.
    pub fn in_flight(&self) -> usize {
        CONCURRENCY - self.permits.available_permits()
    }
}

/// One event for the environment's endpoints.
pub struct NewEvent<'a, D = Value> {
    /// A stable id when the caller may hand the same event over twice (the
    /// outbox relay); `None`: a new one. A second event with the same id is
    /// dropped.
    pub id: Option<Uuid>,
    /// `<area>.<what>`, lower case: `user.created`, later `payment.succeeded`.
    pub event_type: &'a str,
    pub environment_id: Uuid,
    /// What the event is about, for delivery lists (an email, a payment
    /// reference); at most 320 characters.
    pub subject: Option<&'a str>,
    /// The body's `data`, a JSON object.
    pub data: &'a D,
}

/// The public form of an event id (`X-Event-Id`, the body's `id`).
pub fn event_id(id: Uuid) -> String {
    format!("evt_{}", id.simple())
}

/// Whether `t` is an event type: dot-separated lower-case words.
pub fn is_event_type(t: &str) -> bool {
    t.len() <= TYPE_MAX
        && t.contains('.')
        && t.split('.').all(|w| {
            w.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                && w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

/// The body every attempt sends (auth.md "Format").
#[derive(Serialize)]
struct Body<'a, D> {
    created_at: String,
    data: &'a D,
    environment: &'a str,
    id: String,
    project_id: Uuid,
    #[serde(rename = "type")]
    event_type: &'a str,
    workspace_id: Uuid,
}

fn body<D: Serialize>(
    id: Uuid,
    event_type: &str,
    created_at: OffsetDateTime,
    scope: &repo::webhooks::EventScope,
    data: &D,
) -> AppResult<String> {
    let body = Body {
        created_at: created_at.format(&time::format_description::well_known::Rfc3339).map_err(AppError::internal)?,
        data,
        environment: &scope.kind,
        id: event_id(id),
        project_id: scope.project_id,
        event_type,
        workspace_id: scope.workspace_id,
    };
    serde_json::to_string(&body).map_err(AppError::internal)
}

/// Queues `event` in the caller's transaction (see the module docs). Returns
/// the event id when at least one endpoint will receive it. Two statements,
/// both on indexes; nothing waits on the network. An event whose body would
/// be longer than [`BODY_MAX`] is left out, so that it holds up no other.
pub async fn enqueue<D: Serialize>(conn: &mut PgConnection, event: &NewEvent<'_, D>) -> AppResult<Option<Uuid>> {
    if !is_event_type(event.event_type) {
        return Err(AppError::internal("invalid webhook event type"));
    }
    let subject = event.subject.map(|s| s.chars().take(320).collect::<String>());
    let Some(scope) = repo::webhooks::event_scope(&mut *conn, event.environment_id).await? else {
        return Ok(None);
    };
    let id = event.id.unwrap_or_else(Uuid::now_v7);
    let now = OffsetDateTime::now_utc();
    let text = body(id, event.event_type, now, &scope, event.data)?;
    if text.len() > BODY_MAX {
        tracing::warn!(event_id = %id, event_type = event.event_type, bytes = text.len(), "webhook event dropped: too long");
        return Ok(None);
    }
    let row = repo::webhooks::EventRow {
        id,
        event_type: event.event_type,
        environment_id: event.environment_id,
        project_id: scope.project_id,
        subject: subject.as_deref(),
        body: &text,
        created_at: now,
    };
    let queued = repo::webhooks::insert_event(conn, &row).await?;
    if queued == 0 {
        return Ok(None);
    }
    repo::webhooks::notify(&mut *conn).await?;
    Ok(Some(id))
}

/// Stores a `webhook.test` event for one endpoint and its (not yet due)
/// delivery; [`attempt_now`] sends it.
pub async fn queue_test(conn: &mut PgConnection, endpoint_id: Uuid, environment_id: Uuid) -> AppResult<Uuid> {
    let scope = repo::webhooks::event_scope(&mut *conn, environment_id).await?.ok_or_else(AppError::not_found)?;
    let id = Uuid::now_v7();
    let now = OffsetDateTime::now_utc();
    let text = body(id, "webhook.test", now, &scope, &json!({}))?;
    repo::webhooks::insert_bare_event(&mut *conn, id, "webhook.test", environment_id, scope.project_id, &text, now)
        .await?;
    let delivery = Uuid::now_v7();
    repo::webhooks::insert_delivery(&mut *conn, delivery, endpoint_id, id, None).await?;
    Ok(delivery)
}

/// When the next attempt is due after `attempts` failed ones (`None`: out
/// of retries).
pub fn retry_at(attempts: i32, now: OffsetDateTime) -> Option<OffsetDateTime> {
    let index = usize::try_from(attempts).ok()?.checked_sub(1)?;
    RETRY_SCHEDULE_S.get(index).map(|s| now + time::Duration::seconds(*s))
}

/// Sends one attempt and records it. `retries`: whether a failure is
/// retried on the schedule (a test event is not).
async fn attempt(state: &AppState, row: AttemptRow, retries: bool) -> AppResult<()> {
    let result = send::deliver(state, &row).await;
    let made = row.attempts + 1;
    let now = OffsetDateTime::now_utc();
    let outcome = Outcome {
        delivered: result.delivered,
        response_status: result.status,
        duration_ms: result.duration_ms,
        error: result.error,
        retry_at: if retries { retry_at(made, now) } else { None },
    };
    let mut tx = state.db.begin().await?;
    let disabled = repo::webhooks::record_attempt(&mut tx, row.id, row.endpoint_id, &outcome, DISABLE_AFTER_S).await?;
    let mut tell = None;
    if disabled {
        if let Some(env) = repo::environments::get_ref(&mut *tx, row.environment_id).await? {
            let admins = repo::webhooks::workspace_admin_emails(&mut *tx, env.workspace_id).await?;
            tell = Some((admins, env.name.clone()));
            let ctx = crate::service::AuditCtx::system();
            let event = ctx
                .event(Some(env.workspace_id), "webhook.disabled")
                .resource(repo::audit::Resource::new("webhook", row.endpoint_id, &env.name))
                .project(env.project_id)
                .meta(json!({ "reason": "failing", "environment_id": env.id }));
            repo::audit::insert(&mut *tx, &event).await?;
        }
        tracing::warn!(webhook_id = %row.endpoint_id, "webhook endpoint disabled after 3 days of failures");
    }
    tx.commit().await?;
    if let Some((admins, environment)) = tell {
        let project = repo::projects::get(&state.db, row.project_id).await?.map(|p| p.name).unwrap_or_default();
        tell_admins_disabled(state, &admins, &project, &environment, &row.url, row.endpoint_id);
    }
    Ok(())
}

/// The text of the "endpoint disabled" email.
pub fn disabled_text(project: &str, environment: &str, url: &str) -> (String, Vec<String>) {
    (
        format!("Webhook endpoint disabled: {project} ({environment})"),
        vec![
            format!("The webhook endpoint {url} of {project} ({environment}) failed every delivery for 3 days, so it was disabled."),
            "Events are no longer sent to it. Fix the endpoint, then enable it again in the dashboard (Project settings, Webhooks); deliveries from the last 30 days can be sent again from there.".to_owned(),
        ],
    )
}

/// auth.md "Delivery": the workspace's admins are told by email, from the
/// instance's sender; without one the audit event is the only notice.
fn tell_admins_disabled(state: &AppState, admins: &[String], project: &str, environment: &str, url: &str, id: Uuid) {
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else { return };
    let (subject, paragraphs) = disabled_text(project, environment, url);
    let html = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
        paragraphs.iter().map(|p| format!("<p>{}</p>", crate::enduser::pages::esc(p))).collect::<String>()
    );
    for to in admins {
        let mail = crate::mailer::Mail {
            smtp: smtp.clone(),
            from: from.clone(),
            to: to.clone(),
            subject: subject.clone(),
            text: paragraphs.join("\n\n"),
            html: html.clone(),
        };
        if state.mailer.send(mail, crate::mailer::Priority::Notice).is_err() {
            tracing::warn!(webhook_id = %id, "webhook disabled notice not queued");
        }
    }
}

/// Sends a delivery at once, outside the queue (`POST …/test`): no retries.
pub async fn attempt_now(state: &AppState, delivery_id: Uuid) -> AppResult<()> {
    let row = repo::webhooks::attempt_row(&state.db, delivery_id).await?.ok_or_else(AppError::not_found)?;
    attempt(state, row, false).await
}

/// One pass: claims what is due (up to the free attempt slots) and starts
/// the attempts. Returns how many were claimed.
pub async fn run_due(state: &AppState) -> AppResult<usize> {
    let permits = state.webhooks.permits.clone();
    let free = permits.available_permits();
    if free == 0 {
        return Ok(0);
    }
    let mut conn = state.db.acquire().await?;
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    let running: Vec<(Uuid, i32)> = {
        let in_flight = state.webhooks.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        in_flight.iter().map(|(id, n)| (*id, i32::try_from(*n).unwrap_or(i32::MAX))).collect()
    };
    let per_endpoint = i32::try_from(PER_ENDPOINT).unwrap_or(4);
    let claimed =
        repo::webhooks::claim_due(&mut tx, i64::try_from(free).unwrap_or(1), LEASE_S, per_endpoint, &running).await?;
    tx.commit().await?;
    conn.done();
    let count = claimed.len();
    for row in claimed {
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            break; // the lease brings it back
        };
        let state = state.clone();
        let running = Running::start(&state.webhooks.in_flight, row.endpoint_id);
        tokio::spawn(async move {
            let id = row.id;
            if let Err(err) = attempt(&state, row, true).await {
                tracing::warn!(delivery_id = %id, error = %err, "webhook attempt not recorded; retried after the lease");
            }
            drop(running);
            drop(permit);
            state.webhooks.kick();
        });
    }
    Ok(count)
}

/// Counts one attempt of an endpoint as in flight until dropped.
struct Running {
    map: Arc<std::sync::Mutex<HashMap<Uuid, usize>>>,
    endpoint: Uuid,
}

impl Running {
    fn start(map: &Arc<std::sync::Mutex<HashMap<Uuid, usize>>>, endpoint: Uuid) -> Self {
        *map.lock().unwrap_or_else(std::sync::PoisonError::into_inner).entry(endpoint).or_default() += 1;
        Self { map: map.clone(), endpoint }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.endpoint) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.endpoint);
            }
        }
    }
}

/// The delivery worker: event-driven (enqueue NOTIFY, finished attempts),
/// otherwise asleep until the next due retry (at most 30 s).
pub async fn run_worker(state: AppState) {
    loop {
        // The queue's reads in a background turn; the attempts run in tasks of their own.
        let turn = state.turns.take("webhook queue").await;
        let claimed = match run_due(&state).await {
            Ok(n) => n,
            Err(err) => {
                tracing::warn!(error = %err, "webhook queue pass failed");
                0
            }
        };
        let wait = if claimed > 0 && state.webhooks.permits.available_permits() > 0 {
            Duration::ZERO
        } else {
            match repo::webhooks::next_due_in(&state.db).await {
                Ok(Some(s)) => {
                    Duration::from_secs_f64(s.clamp(0.0, IDLE_WAKE.as_secs_f64())).max(Duration::from_millis(50))
                }
                Ok(None) => IDLE_WAKE,
                Err(_) => Duration::from_secs(5),
            }
        };
        drop(turn);
        tokio::select! {
            () = state.webhooks.kick.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}

pub fn spawn_worker(state: &AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run_worker(state.clone()))
}

/// Maintenance: drops events older than 30 days and retired keys.
pub async fn maintenance(state: &AppState) {
    match repo::webhooks::purge(&state.db, RETENTION_DAYS).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(count = n, "old webhook events purged"),
        Err(err) => tracing::warn!(error = %err, "webhook purge failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_types() {
        for ok in ["user.created", "payment.succeeded", "webhook.test", "ledger.entry_2"] {
            assert!(is_event_type(ok), "{ok}");
        }
        for bad in ["user", "User.created", "user..created", ".x", "user.created.", "user.Created", "a.1b", ""] {
            assert!(!is_event_type(bad), "{bad}");
        }
    }

    #[test]
    fn retry_schedule() {
        let now = OffsetDateTime::UNIX_EPOCH;
        assert_eq!(retry_at(0, now), None);
        assert_eq!(retry_at(1, now), Some(now + time::Duration::seconds(10)));
        assert_eq!(retry_at(2, now), Some(now + time::Duration::minutes(1)));
        assert_eq!(retry_at(8, now), Some(now + time::Duration::hours(24)));
        assert_eq!(retry_at(9, now), None, "8 retries, then failed");
    }
}
