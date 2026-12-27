//! Webhook endpoints, signing keys, events and deliveries
//! ([`crate::webhooks`]). Every hot statement has an index in
//! `0017_webhooks.sql`.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;

pub const WEBHOOKS_CHANNEL: &str = "oxarium_webhooks";

// ------------------------------------------------------------------ endpoints

#[derive(Clone, Debug, FromRow)]
pub struct EndpointRow {
    pub id: Uuid,
    pub environment_id: Uuid,
    pub url: String,
    pub events: Vec<String>,
    pub enabled: bool,
    pub disabled_reason: Option<String>,
    pub failing_since: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    /// The newest delivery's status and time (lists).
    pub last_status: Option<String>,
    pub last_at: Option<OffsetDateTime>,
}

const ENDPOINT_COLUMNS: &str = "w.id, w.environment_id, w.url, w.events, w.enabled, w.disabled_reason, \
     w.failing_since, w.created_at, l.status AS last_status, l.at AS last_at";
const LAST_DELIVERY: &str = "LEFT JOIN LATERAL (SELECT d.status, coalesce(d.last_attempt_at, d.created_at) AS at \
     FROM webhook_deliveries d WHERE d.endpoint_id = w.id ORDER BY d.created_at DESC, d.id DESC LIMIT 1) l ON true";

pub async fn list_endpoints(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<EndpointRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {ENDPOINT_COLUMNS} FROM webhook_endpoints w {LAST_DELIVERY} \
         WHERE w.environment_id = $1 ORDER BY w.created_at, w.id"
    )))
    .bind(environment_id)
    .fetch_all(db)
    .await
}

pub async fn get_endpoint(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<EndpointRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {ENDPOINT_COLUMNS} FROM webhook_endpoints w {LAST_DELIVERY} WHERE w.id = $1"
    )))
    .bind(id)
    .fetch_optional(db)
    .await
}

pub async fn count_endpoints(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM webhook_endpoints WHERE environment_id = $1")
        .bind(environment_id)
        .fetch_one(db)
        .await
}

pub async fn insert_endpoint(
    db: impl PgExecutor<'_>,
    id: Uuid,
    environment_id: Uuid,
    url: &str,
    events: &[String],
    enabled: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO webhook_endpoints (id, environment_id, url, events, enabled, disabled_reason) \
         VALUES ($1, $2, $3, $4, $5, CASE WHEN $5 THEN NULL ELSE 'by_user' END)",
    )
    .bind(id)
    .bind(environment_id)
    .bind(url)
    .bind(events)
    .bind(enabled)
    .execute(db)
    .await
    .map(|_| ())
}

/// Stores url, events and enabled; turning an endpoint on clears its
/// failure state, turning it off records `by_user`.
pub async fn update_endpoint(
    db: impl PgExecutor<'_>,
    id: Uuid,
    url: &str,
    events: &[String],
    enabled: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE webhook_endpoints SET url = $2, events = $3, \
           disabled_reason = CASE WHEN $4 THEN NULL WHEN enabled THEN 'by_user' ELSE disabled_reason END, \
           failing_since = CASE WHEN $4 AND NOT enabled THEN NULL ELSE failing_since END, \
           enabled = $4, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(url)
    .bind(events)
    .bind(enabled)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn delete_endpoint(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM webhook_endpoints WHERE id = $1").bind(id).execute(db).await?;
    Ok(done.rows_affected() > 0)
}

/// Serializes changes to one environment's endpoints (the limit check).
pub async fn lock_environment(conn: &mut PgConnection, environment_id: Uuid) -> Result<bool, sqlx::Error> {
    let found: Option<Uuid> = sqlx::query_scalar("SELECT id FROM environments WHERE id = $1 FOR UPDATE")
        .bind(environment_id)
        .fetch_optional(conn)
        .await?;
    Ok(found.is_some())
}

// ------------------------------------------------------------------ signing keys

#[derive(Clone, Debug, FromRow)]
pub struct SigningKeyRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub key_id: String,
    pub public_key: Vec<u8>,
    pub sealed_key_id: String,
    pub sealed_private: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub retires_at: Option<OffsetDateTime>,
    /// Signs the events of all the project's previews, not production's.
    pub preview: bool,
}

const KEY_COLUMNS: &str =
    "id, project_id, key_id, public_key, sealed_key_id, sealed_private, created_at, retires_at, preview";

/// Keys of one kind still listed (current first, then retiring ones).
pub async fn listed_keys(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    preview: bool,
) -> Result<Vec<SigningKeyRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {KEY_COLUMNS} FROM webhook_signing_keys \
         WHERE project_id = $1 AND preview = $2 AND (retires_at IS NULL OR retires_at > now()) \
         ORDER BY retires_at IS NOT NULL, created_at DESC"
    )))
    .bind(project_id)
    .bind(preview)
    .fetch_all(db)
    .await
}

/// The key of one kind that signs now.
pub async fn current_key(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    preview: bool,
) -> Result<Option<SigningKeyRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {KEY_COLUMNS} FROM webhook_signing_keys WHERE project_id = $1 AND preview = $2 \
         AND retires_at IS NULL ORDER BY created_at DESC LIMIT 1"
    )))
    .bind(project_id)
    .bind(preview)
    .fetch_optional(db)
    .await
}

pub async fn insert_key(
    db: impl PgExecutor<'_>,
    id: Uuid,
    project_id: Uuid,
    key_id: &str,
    public_key: &[u8],
    sealed: &Sealed,
    preview: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO webhook_signing_keys (id, project_id, key_id, public_key, sealed_key_id, sealed_private, preview) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(project_id)
    .bind(key_id)
    .bind(public_key)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .bind(preview)
    .execute(db)
    .await
    .map(|_| ())
}

/// Marks the project's current keys of one kind as retiring at `at`.
pub async fn retire_keys(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    preview: bool,
    at: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE webhook_signing_keys SET retires_at = $2 \
         WHERE project_id = $1 AND preview = $3 AND retires_at IS NULL",
    )
    .bind(project_id)
    .bind(at)
    .bind(preview)
    .execute(db)
    .await
    .map(|_| ())
}

/// The listed keys of a project addressed by its ref inside a workspace
/// (the well-known document of the sign-in host); `None`: no such project.
pub async fn listed_keys_by_ref(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    project_ref: &str,
    preview: bool,
) -> Result<Option<Vec<SigningKeyRow>>, sqlx::Error> {
    let project: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM projects WHERE workspace_id = $1 AND ref = $2 AND addon_of IS NULL")
            .bind(workspace_id)
            .bind(project_ref)
            .fetch_optional(&mut *conn)
            .await?;
    match project {
        Some(id) => Ok(Some(listed_keys(conn, id, preview).await?)),
        None => Ok(None),
    }
}

// ------------------------------------------------------------------ events and deliveries

/// What an environment is (the event body's envelope).
#[derive(Clone, Debug, FromRow)]
pub struct EventScope {
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub kind: String,
}

pub async fn event_scope(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<EventScope>, sqlx::Error> {
    sqlx::query_as(
        "SELECT e.project_id, p.workspace_id, e.kind FROM environments e JOIN projects p ON p.id = e.project_id \
         WHERE e.id = $1",
    )
    .bind(environment_id)
    .fetch_optional(db)
    .await
}

/// Stores the event and one delivery per enabled endpoint of the
/// environment that subscribes to `type` (or `*`), due now, in one
/// statement. Nothing is stored when no endpoint wants it. Returns the
/// number of deliveries.
/// An event as stored.
pub struct EventRow<'a> {
    pub id: Uuid,
    pub event_type: &'a str,
    pub environment_id: Uuid,
    pub project_id: Uuid,
    pub subject: Option<&'a str>,
    pub body: &'a str,
    pub created_at: OffsetDateTime,
}

pub async fn insert_event(conn: &mut PgConnection, event: &EventRow<'_>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "WITH targets AS ( \
           SELECT w.id FROM webhook_endpoints w WHERE w.environment_id = $3 AND w.enabled \
             AND (w.events @> ARRAY['*'] OR w.events @> ARRAY[$2])), \
         event AS ( \
           INSERT INTO webhook_events (id, type, environment_id, project_id, subject, body, created_at) \
           SELECT $1, $2, $3, $4, $5, $6, $7 WHERE EXISTS (SELECT 1 FROM targets) \
           ON CONFLICT (id) DO NOTHING RETURNING id), \
         queued AS ( \
           INSERT INTO webhook_deliveries (id, endpoint_id, event_id, next_attempt_at) \
           SELECT uuidv7(), t.id, event.id, now() FROM targets t CROSS JOIN event RETURNING 1) \
         SELECT count(*) FROM queued",
    )
    .bind(event.id)
    .bind(event.event_type)
    .bind(event.environment_id)
    .bind(event.project_id)
    .bind(event.subject)
    .bind(event.body)
    .bind(event.created_at)
    .fetch_one(conn)
    .await
}

/// Queues a delivery of `event_id` to one endpoint (test, redelivery).
pub async fn insert_delivery(
    db: impl PgExecutor<'_>,
    id: Uuid,
    endpoint_id: Uuid,
    event_id: Uuid,
    due: Option<OffsetDateTime>,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO webhook_deliveries (id, endpoint_id, event_id, next_attempt_at) VALUES ($1, $2, $3, $4)")
        .bind(id)
        .bind(endpoint_id)
        .bind(event_id)
        .bind(due)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn insert_bare_event(
    db: impl PgExecutor<'_>,
    id: Uuid,
    event_type: &str,
    environment_id: Uuid,
    project_id: Uuid,
    body: &str,
    created_at: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO webhook_events (id, type, environment_id, project_id, body, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(event_type)
    .bind(environment_id)
    .bind(project_id)
    .bind(body)
    .bind(created_at)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn notify(db: impl PgExecutor<'_>) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, '')").bind(WEBHOOKS_CHANNEL).execute(db).await.map(|_| ())
}

/// One claimed attempt: everything needed to send it.
#[derive(Clone, Debug, FromRow)]
pub struct AttemptRow {
    pub id: Uuid,
    pub endpoint_id: Uuid,
    pub event_id: Uuid,
    pub attempts: i32,
    pub url: String,
    pub environment_id: Uuid,
    pub project_id: Uuid,
    pub body: String,
    /// The event is a preview's: the previews' key signs it. An environment
    /// that is gone counts as a preview.
    pub preview: bool,
}

/// `preview` of an attempt row, from the event's environment.
const EVENT_IS_PREVIEW: &str =
    "coalesce((SELECT k.kind <> 'production' FROM environments k WHERE k.id = e.environment_id), true) AS preview";

/// Claims up to `limit` due deliveries of enabled endpoints: their due time
/// becomes `lease` from now, so another replica (or this one after a crash)
/// retries them only when the attempt did not finish.
///
/// Fair between endpoints (auth.md "Fairness"): an endpoint gets at most
/// `per_endpoint` attempts in flight on this replica, counting
/// `in_flight` (endpoint, attempts running here); its other due deliveries
/// wait while every other endpoint's are claimed, oldest first.
pub async fn claim_due(
    conn: &mut PgConnection,
    limit: i64,
    lease_s: i64,
    per_endpoint: i32,
    in_flight: &[(Uuid, i32)],
) -> Result<Vec<AttemptRow>, sqlx::Error> {
    let (busy, running): (Vec<Uuid>, Vec<i32>) = in_flight.iter().copied().unzip();
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH busy AS (SELECT * FROM unnest($3::uuid[], $4::int[]) AS b(endpoint_id, running)), \
         ranked AS ( \
           SELECT d.id, d.next_attempt_at, coalesce(b.running, 0) AS running, \
                  row_number() OVER (PARTITION BY d.endpoint_id ORDER BY d.next_attempt_at, d.id) AS n \
           FROM webhook_deliveries d JOIN webhook_endpoints w ON w.id = d.endpoint_id \
           LEFT JOIN busy b ON b.endpoint_id = d.endpoint_id \
           WHERE d.status = 'retrying' AND d.next_attempt_at <= now() AND w.enabled), \
         due AS ( \
           SELECT d.id FROM webhook_deliveries d JOIN ranked r ON r.id = d.id \
           WHERE r.n <= $5 - r.running \
           ORDER BY r.next_attempt_at LIMIT $1 FOR UPDATE OF d SKIP LOCKED), \
         claimed AS ( \
           UPDATE webhook_deliveries d SET next_attempt_at = now() + make_interval(secs => $2) \
           FROM due WHERE d.id = due.id RETURNING d.id, d.endpoint_id, d.event_id, d.attempts) \
         SELECT c.id, c.endpoint_id, c.event_id, c.attempts, w.url, w.environment_id, e.project_id, e.body, \
                {EVENT_IS_PREVIEW} \
         FROM claimed c JOIN webhook_endpoints w ON w.id = c.endpoint_id JOIN webhook_events e ON e.id = c.event_id"
    )))
    .bind(limit)
    .bind(lease_s as f64)
    .bind(busy)
    .bind(running)
    .bind(per_endpoint)
    .fetch_all(conn)
    .await
}

/// The attempt data of one delivery (sent outside the queue).
pub async fn attempt_row(db: impl PgExecutor<'_>, delivery_id: Uuid) -> Result<Option<AttemptRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT d.id, d.endpoint_id, d.event_id, d.attempts, w.url, w.environment_id, e.project_id, e.body, \
                {EVENT_IS_PREVIEW} \
         FROM webhook_deliveries d JOIN webhook_endpoints w ON w.id = d.endpoint_id \
         JOIN webhook_events e ON e.id = d.event_id WHERE d.id = $1"
    )))
    .bind(delivery_id)
    .fetch_optional(db)
    .await
}

/// Seconds until the next delivery [`claim_due`] would take is due (`None`:
/// nothing queued). Negative when one is overdue. Only enabled endpoints
/// count, as in the claim: a retry it would never take must not keep the
/// worker awake.
pub async fn next_due_in(db: impl PgExecutor<'_>) -> Result<Option<f64>, sqlx::Error> {
    // Not `greatest(0, …)`: greatest ignores NULL, so an empty queue would
    // read as due now and the worker would poll every 50 ms forever.
    sqlx::query_scalar(
        "SELECT extract(epoch FROM min(d.next_attempt_at) - now())::float8 \
         FROM webhook_deliveries d JOIN webhook_endpoints w ON w.id = d.endpoint_id \
         WHERE d.status = 'retrying' AND w.enabled",
    )
    .fetch_one(db)
    .await
}

/// The outcome of one attempt.
pub struct Outcome<'a> {
    pub delivered: bool,
    pub response_status: Option<i32>,
    pub duration_ms: i32,
    pub error: Option<&'a str>,
    /// When not delivered: the next due time, or `None` when out of attempts.
    pub retry_at: Option<OffsetDateTime>,
}

/// Records an attempt and the endpoint's failure state; returns whether the
/// endpoint had failed for longer than `disable_after_s` and was disabled
/// now. The endpoint row is locked first, so concurrent attempts of one
/// endpoint record one after the other: once it is disabled, nothing of it
/// stays queued.
pub async fn record_attempt(
    conn: &mut PgConnection,
    delivery_id: Uuid,
    endpoint_id: Uuid,
    outcome: &Outcome<'_>,
    disable_after_s: i64,
) -> Result<bool, sqlx::Error> {
    let (disabled, enabled) = if outcome.delivered {
        sqlx::query("UPDATE webhook_endpoints SET failing_since = NULL WHERE id = $1 AND failing_since IS NOT NULL")
            .bind(endpoint_id)
            .execute(&mut *conn)
            .await?;
        (false, true)
    } else {
        let row: Option<(bool, bool)> = sqlx::query_as(
            "WITH old AS ( \
               SELECT enabled AND failing_since IS NOT NULL \
                      AND failing_since <= now() - make_interval(secs => $2) AS trip \
               FROM webhook_endpoints WHERE id = $1 FOR UPDATE) \
             UPDATE webhook_endpoints w SET failing_since = coalesce(w.failing_since, now()), \
               enabled = w.enabled AND NOT old.trip, \
               disabled_reason = CASE WHEN old.trip THEN 'failing' ELSE w.disabled_reason END, \
               updated_at = CASE WHEN old.trip THEN now() ELSE w.updated_at END \
             FROM old WHERE w.id = $1 RETURNING old.trip, w.enabled",
        )
        .bind(endpoint_id)
        .bind(disable_after_s as f64)
        .fetch_optional(&mut *conn)
        .await?;
        row.unwrap_or((false, false))
    };
    let status = if outcome.delivered {
        "delivered"
    } else if outcome.retry_at.is_some() && enabled {
        "retrying"
    } else {
        "failed"
    };
    sqlx::query(
        "UPDATE webhook_deliveries SET status = $2, attempts = attempts + 1, last_attempt_at = now(), \
           next_attempt_at = $3, response_status = $4, duration_ms = $5, error = $6 WHERE id = $1",
    )
    .bind(delivery_id)
    .bind(status)
    .bind(if status == "retrying" { outcome.retry_at } else { None })
    .bind(outcome.response_status)
    .bind(outcome.duration_ms)
    .bind(outcome.error)
    .execute(&mut *conn)
    .await?;
    if disabled {
        // What was still queued for it will not be sent.
        sqlx::query(
            "UPDATE webhook_deliveries SET status = 'failed', next_attempt_at = NULL \
             WHERE endpoint_id = $1 AND status = 'retrying'",
        )
        .bind(endpoint_id)
        .execute(&mut *conn)
        .await?;
    }
    Ok(disabled)
}

#[derive(Clone, Debug, FromRow)]
pub struct DeliveryRow {
    pub id: Uuid,
    pub endpoint_id: Uuid,
    pub event_id: Uuid,
    pub event_type: String,
    pub subject: Option<String>,
    pub status: String,
    pub attempts: i32,
    pub response_status: Option<i32>,
    pub duration_ms: Option<i32>,
    pub error: Option<String>,
    pub created_at: OffsetDateTime,
    pub last_attempt_at: Option<OffsetDateTime>,
    pub next_attempt_at: Option<OffsetDateTime>,
}

const DELIVERY_COLUMNS: &str = "d.id, d.endpoint_id, d.event_id, e.type AS event_type, e.subject, d.status, \
     d.attempts, d.response_status, d.duration_ms, d.error, d.created_at, d.last_attempt_at, d.next_attempt_at";

pub async fn get_delivery(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<DeliveryRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {DELIVERY_COLUMNS} FROM webhook_deliveries d JOIN webhook_events e ON e.id = d.event_id \
         WHERE d.id = $1"
    )))
    .bind(id)
    .fetch_optional(db)
    .await
}

/// An endpoint's deliveries of the last 30 days, newest first, after the
/// delivery `before` (the cursor).
pub async fn list_deliveries(
    db: impl PgExecutor<'_>,
    endpoint_id: Uuid,
    status: Option<&str>,
    event_type: Option<&str>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<DeliveryRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {DELIVERY_COLUMNS} FROM webhook_deliveries d JOIN webhook_events e ON e.id = d.event_id \
         WHERE d.endpoint_id = $1 AND ($2::text IS NULL OR d.status = $2) AND ($3::text IS NULL OR e.type = $3) \
           AND ($4::uuid IS NULL OR (d.created_at, d.id) < \
                (SELECT c.created_at, c.id FROM webhook_deliveries c WHERE c.id = $4)) \
           AND d.created_at > now() - interval '30 days' \
         ORDER BY d.created_at DESC, d.id DESC LIMIT $5"
    )))
    .bind(endpoint_id)
    .bind(status)
    .bind(event_type)
    .bind(before)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Deliveries of a project's events with this subject whose type starts
/// with `area` (`payment.`), newest first: what a payment's detail shows.
pub async fn deliveries_of_subject(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    subject: &str,
    area: &str,
    limit: i64,
) -> Result<Vec<DeliveryRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {DELIVERY_COLUMNS} FROM webhook_events e JOIN webhook_deliveries d ON d.event_id = e.id \
         WHERE e.project_id = $1 AND e.subject = $2 AND starts_with(e.type, $3) \
         ORDER BY d.created_at DESC, d.id DESC LIMIT $4"
    )))
    .bind(project_id)
    .bind(subject)
    .bind(area)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Drops events (and with them their deliveries) older than `days`, and
/// signing keys an hour after they retired.
pub async fn purge(db: &crate::pool::Db, days: i32) -> Result<u64, sqlx::Error> {
    let events = sqlx::query("DELETE FROM webhook_events WHERE created_at < now() - make_interval(days => $1)")
        .bind(days)
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM webhook_signing_keys WHERE retires_at < now() - interval '1 hour'").execute(db).await?;
    Ok(events.rows_affected())
}

/// Addresses of the workspace's owners and admins (auth.md "Delivery": they
/// are told when an endpoint is disabled).
pub async fn workspace_admin_emails(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT a.email FROM memberships m JOIN accounts a ON a.id = m.account_id \
          WHERE m.workspace_id = $1 AND m.role IN ('owner', 'admin') ORDER BY a.email LIMIT 20",
    )
    .bind(workspace_id)
    .fetch_all(db)
    .await
}
