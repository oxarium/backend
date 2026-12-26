//! Alerts (OB-02, contract insights.md "Alerts"): ten fixed rules, one
//! alert per (rule, target) while its condition holds, one message to the
//! workspace's channels when it fires and one when it resolves. Two alerts
//! of one fault are one message ([`one_message`]).
//!
//! Cheap on a small box: one pass a minute (a single transaction holding an
//! advisory lock, so one replica evaluates), and at once, two seconds after
//! an event that may change an answer (`poke`: deployment ended, database
//! failed, webhook endpoint turned off, ledger check failed). Every condition
//! is one indexed query; nothing is kept per project.

pub mod address;
pub mod links;
pub mod message;
pub mod telegram;

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::http::inflight::{PassGate, starved};
use crate::mailer::{Mail, Priority};
use crate::state::AppState;

/// A rule as the API shows it.
pub struct Rule {
    pub name: &'static str,
    /// Cannot be turned off.
    pub locked: bool,
    /// Adjustable numbers: name, default, lowest, highest.
    pub thresholds: &'static [(&'static str, f64, f64, f64)],
    /// Resolves only after its condition has been gone this long.
    quiet: Option<Duration>,
    /// Resolved by a person (acknowledge), never by the pass.
    manual: bool,
    /// The condition: rows of `Condition`.
    sql: &'static str,
}

const TEN_MINUTES: Duration = Duration::from_secs(600);

pub static RULES: [Rule; 10] = [
    Rule { name: "deploy_failed", locked: false, thresholds: &[], quiet: None, manual: false, sql: DEPLOY_FAILED },
    Rule {
        name: "error_spike",
        locked: false,
        thresholds: &[("error_rate", 0.05, 0.001, 1.0), ("min_errors", 20.0, 1.0, 1_000_000.0)],
        quiet: Some(TEN_MINUTES),
        manual: false,
        sql: ERROR_SPIKE,
    },
    Rule { name: "webhook_failing", locked: false, thresholds: &[], quiet: None, manual: false, sql: WEBHOOK_FAILING },
    Rule {
        name: "crash_loop",
        locked: false,
        thresholds: &[],
        quiet: Some(TEN_MINUTES),
        manual: false,
        sql: CRASH_LOOP,
    },
    Rule { name: "database_failed", locked: false, thresholds: &[], quiet: None, manual: false, sql: DATABASE_FAILED },
    Rule {
        name: "sign_in_unavailable",
        locked: false,
        thresholds: &[],
        quiet: None,
        manual: false,
        sql: SIGN_IN_UNAVAILABLE,
    },
    Rule {
        name: "payment_connection_error",
        locked: false,
        thresholds: &[],
        quiet: None,
        manual: false,
        sql: PAYMENT_CONNECTION_ERROR,
    },
    Rule {
        name: "domain_certificate",
        locked: false,
        thresholds: &[],
        quiet: None,
        manual: false,
        sql: DOMAIN_CERTIFICATE,
    },
    Rule {
        name: "ledger_integrity_failed",
        locked: true,
        thresholds: &[],
        quiet: None,
        manual: true,
        sql: LEDGER_INTEGRITY,
    },
    Rule { name: "credit_low", locked: false, thresholds: &[], quiet: None, manual: false, sql: CREDIT_LOW },
];

pub fn rule(name: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.name == name)
}

/// A target whose condition holds now.
#[derive(Clone, Debug, sqlx::FromRow)]
struct Condition {
    workspace_id: Uuid,
    key: String,
    target_type: String,
    target_id: String,
    target_name: String,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
    summary: String,
    details: Value,
    /// Since when it holds, for a rule that knows it: the alert begins there, not with the pass.
    #[sqlx(default)]
    since: Option<OffsetDateTime>,
}

// Environment-scoped rules look at production only: preview environments
// alert nobody by default.

/// The latest finished deployment of a production environment failed (in
/// the last 7 days); the next `ready` one resolves it.
const DEPLOY_FAILED: &str = "\
SELECT p.workspace_id, e.id::text AS key, 'deployment' AS target_type, d.id::text AS target_id,
       p.name || ' #' || d.number AS target_name, p.id AS project_id, e.id AS environment_id,
       format('Deployment #%s of %s failed', d.number, p.name) AS summary,
       jsonb_build_object('deployment_id', d.id, 'number', d.number, 'reason', d.status_message) AS details
  FROM environments e
  JOIN projects p ON p.id = e.project_id
  CROSS JOIN LATERAL (
       SELECT id, number, status, status_message, finished_at FROM deployments
        WHERE environment_id = e.id AND status IN ('ready', 'failed')
        ORDER BY id DESC LIMIT 1) d
 WHERE e.kind = 'production' AND d.status = 'failed' AND d.finished_at > now() - interval '7 days'";

/// 5xx of the last 5 minutes per production service; the thresholds are the
/// workspace's (`error_spike_holds`).
const ERROR_SPIKE: &str = "\
SELECT s.workspace_id, r.id::text AS key, 'service' AS target_type, s.id::text AS target_id,
       s.name AS target_name, s.project_id, r.environment_id,
       format('%s answered %s%% 5xx (%s of %s requests) in 5 minutes', s.name,
              round(100.0 * sum(m.errors_5xx) / greatest(sum(m.requests), 1)), sum(m.errors_5xx), sum(m.requests))
         AS summary,
       jsonb_build_object('requests', sum(m.requests), 'errors_5xx', sum(m.errors_5xx), 'minutes', 5) AS details
  FROM service_metrics m
  JOIN service_runtimes r ON r.id = m.runtime_id
  JOIN environments e ON e.id = r.environment_id AND e.kind = 'production'
  JOIN services s ON s.id = r.service_id
 WHERE m.step_s = 60 AND m.bucket > now() - interval '5 minutes'
 GROUP BY s.workspace_id, r.id, s.id, s.name, s.project_id, r.environment_id
HAVING sum(m.errors_5xx) > 0";

/// Restarts of a production service's instances in the last 10 minutes.
const CRASH_LOOP: &str = "\
SELECT s.workspace_id, r.id::text AS key, 'service' AS target_type, s.id::text AS target_id,
       s.name AS target_name, s.project_id, r.environment_id,
       format('%s restarted %s times in 10 minutes', s.name, sum(m.restarts)) AS summary,
       jsonb_build_object('restarts', sum(m.restarts), 'minutes', 10) AS details
  FROM service_metrics m
  JOIN service_runtimes r ON r.id = m.runtime_id
  JOIN environments e ON e.id = r.environment_id AND e.kind = 'production'
  JOIN services s ON s.id = r.service_id
 WHERE m.step_s = 60 AND m.bucket > now() - interval '10 minutes'
 GROUP BY s.workspace_id, r.id, s.id, s.name, s.project_id, r.environment_id
HAVING sum(m.restarts) >= 5";

/// Turned off for failing, or its last 10 deliveries failed. Named by its
/// origin only: a URL's path or query may carry a secret.
const WEBHOOK_FAILING: &str = "\
SELECT e.workspace_id, w.id::text AS key, 'webhook' AS target_type, w.id::text AS target_id,
       coalesce(substring(w.url from '^[a-z]+://[^/?#@]+'), 'webhook endpoint') AS target_name,
       e.project_id, e.id AS environment_id,
       CASE WHEN NOT w.enabled
            THEN format('Webhook endpoint %s was turned off after failing deliveries',
                        coalesce(substring(w.url from '^[a-z]+://[^/?#@]+'), ''))
            ELSE format('The last 10 deliveries to %s failed', coalesce(substring(w.url from '^[a-z]+://[^/?#@]+'), ''))
       END AS summary,
       jsonb_build_object('endpoint_id', w.id, 'disabled', NOT w.enabled, 'failing_since', w.failing_since) AS details
  FROM webhook_endpoints w
  JOIN environments e ON e.id = w.environment_id AND e.kind = 'production'
 WHERE (NOT w.enabled AND w.disabled_reason = 'failing')
    OR (w.failing_since IS NOT NULL AND 10 = (
          SELECT count(*) FILTER (WHERE x.status <> 'delivered' AND x.attempts > 0)
            FROM (SELECT status, attempts FROM webhook_deliveries d
                   WHERE d.endpoint_id = w.id ORDER BY created_at DESC, id DESC LIMIT 10) x))";

/// Failed; or awake without a base backup for 26 hours; or its changes have
/// not reached the backup storage for 15 minutes while archiving fails (one
/// failed upload is tried again within a minute and alerts nobody). The last
/// one for paid databases and for every database of a one-server install,
/// whose `system` node nobody else watches. Without backup storage there is no
/// backup to miss, and a storage that came later has 26 hours for its first one.
/// Backups on the server itself: at once when the disk has no room for the next one, also with
/// fewer kept (the agent has tried both), until one succeeds, asleep or not.
const DATABASE_FAILED: &str = "\
SELECT d.workspace_id, d.id::text AS key, 'database' AS target_type, d.id::text AS target_id,
       d.ref AS target_name, d.project_id, d.environment_id,
       CASE WHEN d.status::text = 'failed' AND users.name IS NOT NULL
                 THEN format('Database %s, where the end users of %s sign in, failed (%s)', d.ref, users.name,
                             coalesce(d.status_message, 'unknown'))
            WHEN d.status::text = 'failed'
                 THEN format('Database %s failed (%s)', d.ref, coalesce(d.status_message, 'unknown'))
            WHEN a.failing
                 THEN format('Database %s cannot write its changes to the backup storage', d.ref)
            WHEN a.no_room
                 THEN format('The server''s disk has no room for a backup of database %s; %s', d.ref,
                             coalesce(to_char(b.last AT TIME ZONE 'UTC', '\"the last good one is from\" YYYY-MM-DD HH24:MI \"UTC\"'),
                                      'it has none yet'))
            ELSE format('Database %s has no backup newer than 26 hours', d.ref)
       END AS summary,
       jsonb_build_object('status', d.status::text, 'reason', d.status_message, 'last_backup_at', b.last,
                          'last_archived_wal_at', a.last, 'backup_no_room', a.no_room) AS details
  FROM databases d
  LEFT JOIN environments e ON e.id = d.environment_id
  LEFT JOIN instances i ON i.id = d.instance_id
  LEFT JOIN nodes n ON n.id = i.node_id
  LEFT JOIN LATERAL (SELECT max(finished_at) AS last FROM database_backups WHERE database_id = d.id) b ON true
  LEFT JOIN LATERAL (SELECT w.name FROM workspace_auth s JOIN workspaces w ON w.id = s.workspace_id
                      WHERE s.workspace_id = d.workspace_id AND s.enabled AND d.kind = 'workspace') users ON true
  CROSS JOIN LATERAL (
       SELECT w.last, i.postgres->>'archive_failing' = 'true' AND (d.tier::text = 'paid' OR n.pool::text = 'system')
                      AND coalesce(w.last, d.backup_since, d.created_at) < now() - interval '15 minutes' AS failing,
              coalesce(i.postgres->>'backup_no_room' = 'true' AND jsonb_typeof(i.spec->'backup') = 'object', false) AS no_room
         FROM (SELECT (i.postgres->>'last_archived_wal_at')::timestamptz AS last) w) a
 WHERE d.deleted_at IS NULL AND d.status::text NOT IN ('archived', 'deleting')
   AND (e.id IS NULL OR e.kind = 'production')
   AND (d.status::text = 'failed'
        OR (d.status::text = 'ready' AND i.state = 'running' AND jsonb_typeof(i.spec->'backup') = 'object'
            AND d.created_at < now() - interval '26 hours'
            AND coalesce(b.last, d.backup_since, d.created_at) < now() - interval '26 hours')
        OR (d.status::text = 'ready' AND i.state = 'running' AND a.failing)
        OR (d.status::text = 'ready' AND a.no_room))";

const PAYMENT_CONNECTION_ERROR: &str = "\
SELECT c.workspace_id, c.id::text AS key, 'payment_connection' AS target_type, c.id::text AS target_id,
       c.provider || ' (' || c.mode || ')' AS target_name, c.project_id, NULL::uuid AS environment_id,
       format('The %s payment connection (%s) reports an error', c.provider, c.mode) AS summary,
       jsonb_build_object('provider', c.provider, 'mode', c.mode, 'message', c.status_message) AS details
  FROM billing_connections c
 WHERE c.status = 'error' AND c.enabled";

/// Prepaid credit at or below 20 % of the last top-up (platform-billing.md "Usage above the
/// plan"); a top-up resolves it. Amounts are minor units of the workspace's currency.
const CREDIT_LOW: &str = "\
SELECT w.id AS workspace_id, w.id::text AS key, 'workspace' AS target_type, w.id::text AS target_id,
       w.name AS target_name, NULL::uuid AS project_id, NULL::uuid AS environment_id,
       CASE WHEN w.credit_idr <= 0 THEN format('The credit of %s is used up', w.name)
            ELSE format('The credit of %s is low', w.name) END AS summary,
       jsonb_build_object('balance', w.credit_idr, 'last_topup', w.credit_last_topup,
                          'currency', COALESCE(w.currency, 'IDR')) AS details
  FROM workspaces w
 WHERE w.credit_last_topup IS NOT NULL AND w.status <> 'pending_deletion'
   AND w.credit_idr <= w.credit_last_topup / 5";

/// Fewer than 10 days left (renewal starts at 30, so this means renewals
/// have been failing for weeks).
const DOMAIN_CERTIFICATE: &str = "\
SELECT d.workspace_id, d.id::text AS key, 'domain' AS target_type, d.id::text AS target_id,
       d.hostname AS target_name, d.project_id, d.environment_id,
       format('The certificate of %s expires in %s days', d.hostname,
              greatest(0, extract(day from c.not_after - now())::int)) AS summary,
       jsonb_build_object('not_after', c.not_after) AS details
  FROM domains d
  JOIN certificates c ON c.id = d.certificate_id
 WHERE c.not_after < now() + interval '10 days'";

/// Failed, and not acknowledged since that check.
const LEDGER_INTEGRITY: &str = "\
SELECT l.workspace_id, l.id::text AS key, 'ledger' AS target_type, l.id::text AS target_id,
       l.name AS target_name, l.project_id, NULL::uuid AS environment_id,
       format('The ledger %s does not add up: its balances differ from its entries', l.name) AS summary,
       jsonb_build_object('checked_at', l.integrity_checked_at) AS details
  FROM ledgers l
 WHERE l.integrity_status = 'failed'
   AND NOT EXISTS (SELECT 1 FROM alerts a
                    WHERE a.rule = 'ledger_integrity_failed' AND a.key = l.id::text AND a.status = 'resolved'
                      AND a.resolved_at > coalesce(l.integrity_checked_at, '-infinity'))";

/// Nobody could sign in to a workspace's apps for five minutes, because its database does not
/// answer ([`crate::reach`]). An open one ends when the database answers, not when somebody begins
/// to restore or move it.
const SIGN_IN_UNAVAILABLE: &str = "\
SELECT d.workspace_id, d.id::text AS key, 'database' AS target_type, d.id::text AS target_id,
       d.ref AS target_name, NULL::uuid AS project_id, NULL::uuid AS environment_id,
       format('End users of %s cannot sign in: %s', w.name,
              CASE WHEN x.away THEN 'its database is being restored or moved'
                   WHEN d.status = 'failed' THEN 'its database has failed'
                   WHEN r.reason = 'router' THEN 'the part of Oxarium that leads to the databases is not running'
                   WHEN r.reason = 'refused' THEN 'its database refuses the connection'
                   ELSE 'its database does not answer' END) AS summary,
       jsonb_build_object('reason', CASE WHEN d.status = 'failed' THEN 'database' ELSE r.reason END) AS details,
       r.since
  FROM databases d
  JOIN workspace_auth a ON a.workspace_id = d.workspace_id AND a.enabled
  JOIN workspaces w ON w.id = d.workspace_id
  LEFT JOIN database_reach r ON r.database_id = d.id
 CROSS JOIN LATERAL (SELECT d.op IS NOT NULL OR d.status NOT IN ('ready', 'failed')
                            OR d.maintenance->>'reason' IS NOT DISTINCT FROM 'node_lost' AS away) x
 WHERE d.kind = 'workspace' AND d.deleted_at IS NULL AND d.status NOT IN ('archived', 'deleting')
   AND (r.answers IS FALSE AND r.since < now() - interval '5 minutes' AND NOT x.away
        OR r.answers IS NOT TRUE
            AND EXISTS (SELECT 1 FROM alerts o
                         WHERE o.rule = 'sign_in_unavailable' AND o.key = d.id::text AND o.status = 'firing'))";

// ------------------------------------------------------------------ settings

/// A workspace's switch and thresholds of one rule (defaults filled in).
#[derive(Clone, Debug)]
pub struct Setting {
    pub enabled: bool,
    pub thresholds: serde_json::Map<String, Value>,
}

impl Setting {
    pub fn of(rule: &Rule, stored: Option<(bool, Value)>) -> Self {
        let (enabled, stored) = stored.unwrap_or((true, Value::Null));
        let thresholds = rule
            .thresholds
            .iter()
            .map(|&(name, default, _, _)| {
                let value = stored.get(name).and_then(Value::as_f64).unwrap_or(default);
                (name.to_owned(), json!(value))
            })
            .collect();
        Self { enabled: enabled || rule.locked, thresholds }
    }

    fn number(&self, name: &str) -> f64 {
        self.thresholds.get(name).and_then(Value::as_f64).unwrap_or(0.0)
    }
}

type Settings = HashMap<(Uuid, String), (bool, Value)>;

async fn settings(conn: &mut PgConnection) -> Result<Settings, sqlx::Error> {
    let rows: Vec<(Uuid, String, bool, Value)> =
        sqlx::query_as("SELECT workspace_id, rule, enabled, thresholds FROM alert_rule_settings")
            .fetch_all(conn)
            .await?;
    Ok(rows.into_iter().map(|(w, rule, enabled, t)| ((w, rule), (enabled, t))).collect())
}

/// Whether a condition row of `rule` counts in its workspace.
fn holds(rule: &Rule, c: &Condition, settings: &Settings) -> bool {
    let setting = Setting::of(rule, settings.get(&(c.workspace_id, rule.name.to_owned())).cloned());
    if !setting.enabled {
        return false;
    }
    if rule.name == "error_spike" {
        let requests = c.details["requests"].as_f64().unwrap_or(0.0);
        let errors = c.details["errors_5xx"].as_f64().unwrap_or(0.0);
        return errors >= setting.number("min_errors") && errors >= setting.number("error_rate") * requests;
    }
    true
}

// ------------------------------------------------------------------ the pass

/// An alert that fired (new) or resolved in a pass: one message each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub alert_id: Uuid,
    pub fired: bool,
    pub to: Audience,
}

/// The channels that hear of a change ([`one_message`]), of those that want its rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Audience {
    Everyone,
    /// Not those that want this rule too: they heard of the same fault by it.
    Without(&'static str),
    /// Only those: what they heard of is over, and this is not.
    Only(&'static str),
}

impl Audience {
    fn without(covered_by: Option<&str>) -> Self {
        covered_by.and_then(rule).map_or(Self::Everyone, |r| Self::Without(r.name))
    }
}

const LOCK: i64 = 0x0A1E_0B02;

/// Evaluates every rule once; the alerts that fired or resolved.
pub async fn pass(state: &AppState) -> Result<Vec<Change>, sqlx::Error> {
    let mut tx = state.db.begin().await?;
    let mine: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)").bind(LOCK).fetch_one(&mut *tx).await?;
    if !mine {
        return Ok(Vec::new());
    }
    let settings = settings(&mut tx).await?;
    let mut changes = Vec::new();
    for rule in &RULES {
        let rows: Vec<Condition> = sqlx::query_as(rule.sql).fetch_all(&mut *tx).await?;
        let holding: Vec<Condition> = rows.into_iter().filter(|c| holds(rule, c, &settings)).collect();
        reconcile(&mut tx, rule, &holding, &mut changes).await?;
    }
    one_message(&mut tx, &mut changes).await?;
    tx.commit().await?;
    Ok(changes)
}

async fn reconcile(
    conn: &mut PgConnection,
    rule: &Rule,
    holding: &[Condition],
    changes: &mut Vec<Change>,
) -> Result<(), sqlx::Error> {
    let open: Vec<(Uuid, String, Option<OffsetDateTime>)> =
        sqlx::query_as("SELECT id, key, clear_since FROM alerts WHERE rule = $1 AND status = 'firing'")
            .bind(rule.name)
            .fetch_all(&mut *conn)
            .await?;
    let mut seen = HashSet::new();
    for c in holding {
        if !seen.insert(c.key.as_str()) {
            continue;
        }
        if let Some((id, _, _)) = open.iter().find(|(_, key, _)| *key == c.key) {
            // Still firing: keep what it names current, and the quiet clock off.
            sqlx::query(
                "UPDATE alerts SET target_id = $2, target_name = $3, summary = $4, details = $5, clear_since = NULL \
                  WHERE id = $1 AND (clear_since IS NOT NULL OR target_id <> $2 OR target_name <> $3 OR summary <> $4)",
            )
            .bind(id)
            .bind(&c.target_id)
            .bind(&c.target_name)
            .bind(&c.summary)
            .bind(&c.details)
            .execute(&mut *conn)
            .await?;
            continue;
        }
        // Fired again within 30 minutes of resolving: the same alert, no
        // second message.
        let reused: Option<Uuid> = sqlx::query_scalar(
            "UPDATE alerts SET status = 'firing', resolved_at = NULL, clear_since = NULL, target_id = $3, \
                    target_name = $4, summary = $5, details = $6 \
              WHERE id = (SELECT id FROM alerts WHERE rule = $1 AND key = $2 AND status = 'resolved' \
                             AND resolved_at > now() - interval '30 minutes' \
                           ORDER BY resolved_at DESC LIMIT 1) \
             RETURNING id",
        )
        .bind(rule.name)
        .bind(&c.key)
        .bind(&c.target_id)
        .bind(&c.target_name)
        .bind(&c.summary)
        .bind(&c.details)
        .fetch_optional(&mut *conn)
        .await?;
        if reused.is_some() {
            continue;
        }
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO alerts (id, workspace_id, rule, key, target_type, target_id, target_name, project_id, \
                                 environment_id, status, summary, details, started_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'firing', $10, $11, COALESCE($12, now()))",
        )
        .bind(id)
        .bind(c.workspace_id)
        .bind(rule.name)
        .bind(&c.key)
        .bind(&c.target_type)
        .bind(&c.target_id)
        .bind(&c.target_name)
        .bind(c.project_id)
        .bind(c.environment_id)
        .bind(&c.summary)
        .bind(&c.details)
        .bind(c.since)
        .execute(&mut *conn)
        .await?;
        changes.push(Change { alert_id: id, fired: true, to: Audience::Everyone });
    }
    if rule.manual {
        return Ok(());
    }
    let now = OffsetDateTime::now_utc();
    for (id, key, clear_since) in &open {
        if seen.contains(key.as_str()) {
            continue;
        }
        if let Some(quiet) = rule.quiet {
            match clear_since {
                None => {
                    sqlx::query("UPDATE alerts SET clear_since = now() WHERE id = $1")
                        .bind(id)
                        .execute(&mut *conn)
                        .await?;
                    continue;
                }
                Some(since) if now - *since < quiet => continue,
                Some(_) => {}
            }
        }
        let covered_by: Option<String> = sqlx::query_scalar(
            "UPDATE alerts SET status = 'resolved', resolved_at = now(), clear_since = NULL WHERE id = $1 \
             RETURNING covered_by",
        )
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
        changes.push(Change { alert_id: *id, fired: false, to: Audience::without(covered_by.as_deref()) });
    }
    Ok(())
}

/// Those of `$1` that fired of the rule `$2` while an open alert tells of the same fault of the same
/// database. An open `database_failed` does when it began with this fault: one that began with a
/// missing backup told of something else.
const COVER: &str = "\
UPDATE alerts a SET covered_by = o.rule FROM alerts o
 WHERE a.id = ANY($1) AND a.rule = $2
   AND o.workspace_id = a.workspace_id AND o.key = a.key AND o.status = 'firing' AND o.covered_by IS NULL
   AND CASE a.rule
       WHEN 'database_failed' THEN o.rule = 'sign_in_unavailable' AND a.details->>'status' = 'failed'
       WHEN 'sign_in_unavailable' THEN o.rule = 'database_failed' AND o.details->>'status' = 'failed'
                                       AND o.started_at > a.started_at - interval '2 minutes'
       ELSE false END
 RETURNING a.id, a.covered_by";

/// Those whose other alert has been over for a while, and that are still open: when a database is
/// back, the two do not end in the same pass.
const UNCOVER: &str = "\
WITH alone AS (
    SELECT a.id, a.covered_by FROM alerts a
     WHERE a.status = 'firing' AND a.covered_by IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM alerts o
                        WHERE o.rule = a.covered_by AND o.workspace_id = a.workspace_id AND o.key = a.key
                          AND (o.status = 'firing' OR o.resolved_at > now() - interval '2 minutes')))
UPDATE alerts a SET covered_by = NULL FROM alone WHERE a.id = alone.id
 RETURNING a.id, alone.covered_by";

/// One fault, one message. A Workspace DB that failed fires `database_failed` at once, and
/// `sign_in_unavailable` when nobody could sign in for five minutes; one that is silent first, the
/// other way around. The console shows both. The later one is told only to channels that do not
/// hear of the first, and to the others when the first is over and this one is not.
async fn one_message(conn: &mut PgConnection, changes: &mut Vec<Change>) -> Result<(), sqlx::Error> {
    let fired: Vec<Uuid> = changes.iter().filter(|c| c.fired).map(|c| c.alert_id).collect();
    if !fired.is_empty() {
        // When both fire now, the one that says what it means for people is told.
        for rule in ["database_failed", "sign_in_unavailable"] {
            let covered: Vec<(Uuid, String)> =
                sqlx::query_as(COVER).bind(&fired).bind(rule).fetch_all(&mut *conn).await?;
            for (id, by) in &covered {
                for change in changes.iter_mut().filter(|c| c.alert_id == *id) {
                    change.to = Audience::without(Some(by.as_str()));
                }
            }
        }
    }
    let alone: Vec<(Uuid, String)> = sqlx::query_as(UNCOVER).fetch_all(&mut *conn).await?;
    for (alert_id, by) in &alone {
        if let Some(by) = rule(by) {
            changes.push(Change { alert_id: *alert_id, fired: true, to: Audience::Only(by.name) });
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ the loop

static POKE: LazyLock<Notify> = LazyLock::new(Notify::new);

/// Something happened that may fire or resolve an alert: evaluate soon.
pub fn poke() {
    POKE.notify_one();
}

const EVERY: Duration = Duration::from_secs(60);
/// After a poke: the event's transaction commits first.
const SETTLE: Duration = Duration::from_secs(2);

pub fn spawn(state: &AppState) -> Vec<tokio::task::JoinHandle<()>> {
    let mut tasks = vec![tokio::spawn(run(state.clone()))];
    if let Some(cfg) = state.config.telegram.clone() {
        match cfg.webhook_secret.clone() {
            Some(secret) => {
                let state = state.clone();
                tasks.push(tokio::spawn(async move {
                    let base = state
                        .config
                        .compute
                        .public_api_url
                        .clone()
                        .unwrap_or(state.config.public_dashboard_url.clone());
                    let url = format!("{}/webhooks/telegram", base.trim_end_matches('/'));
                    if let Err(e) = telegram::set_webhook(&state, &cfg, &url, &secret).await {
                        tracing::warn!(error = %e, "telegram webhook not set");
                    }
                }));
            }
            None => tasks.push(tokio::spawn(links::poll(state.clone(), cfg))),
        }
    }
    tasks
}

async fn run(state: AppState) {
    let gate = PassGate::default();
    loop {
        tokio::select! {
            () = POKE.notified() => tokio::time::sleep(SETTLE).await,
            () = tokio::time::sleep(EVERY) => {}
        }
        let Some(turn) = gate.enter(&state, "alerts pass").await else { continue };
        let passed = pass(&state).await;
        drop(turn);
        match passed {
            // Its own turn for the reads and records; the first message to Telegram
            // ends it (`turns::outside`).
            Ok(changes) => {
                let _turn = state.turns.take("alert messages").await;
                notify(&state, &changes).await;
            }
            Err(e) => {
                let err = crate::error::AppError::from(e);
                if !starved(&err, "alerts") {
                    tracing::warn!(error = %err, "alert pass failed");
                }
            }
        }
    }
}

// ------------------------------------------------------------------ messages

#[derive(sqlx::FromRow)]
struct Outgoing {
    id: Uuid,
    workspace_id: Uuid,
    workspace_name: String,
    workspace_slug: String,
    rule: String,
    project_id: Option<Uuid>,
    project_name: Option<String>,
    summary: String,
    started_at: OffsetDateTime,
    resolved_at: Option<OffsetDateTime>,
}

/// A channel that receives messages.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Target {
    pub id: Uuid,
    pub workspace_id: Uuid,
    #[sqlx(rename = "type")]
    pub kind: String,
    pub rules: Option<Vec<String>>,
    pub project_ids: Option<Vec<Uuid>>,
    pub telegram_chat_id: Option<i64>,
}

impl Target {
    fn wants(&self, rule: &str, project_id: Option<Uuid>) -> bool {
        self.rules.as_ref().is_none_or(|rules| rules.iter().any(|r| r == rule))
            && match (&self.project_ids, project_id) {
                (Some(ids), Some(project)) => ids.contains(&project),
                // Workspace-level targets go to every channel.
                _ => true,
            }
    }

    fn hears(&self, to: Audience, o: &Outgoing) -> bool {
        self.wants(&o.rule, o.project_id)
            && match to {
                Audience::Everyone => true,
                Audience::Without(other) => !self.wants(other, o.project_id),
                Audience::Only(other) => self.wants(other, o.project_id),
            }
    }
}

fn utc(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!("{}-{:02}-{:02} {:02}:{:02} UTC", t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute())
}

/// Subject and text of one change. Never a secret, a variable or a log line:
/// only what the alert row holds.
fn message(state: &AppState, o: &Outgoing) -> (String, String) {
    let (word, mark) = if o.resolved_at.is_some() { ("Resolved", "✅") } else { ("Firing", "🔴") };
    let subject = format!("[Oxarium] {word}: {}", o.summary);
    let mut text = format!("{mark} {word}: {}\nWorkspace: {}", o.summary, o.workspace_name);
    if let Some(project) = &o.project_name {
        text.push_str(&format!(" · Project: {project}"));
    }
    match o.resolved_at {
        Some(end) => text.push_str(&format!("\nFrom {} to {}", utc(o.started_at), utc(end))),
        None => text.push_str(&format!("\nSince {}", utc(o.started_at))),
    }
    let dashboard = state.config.public_dashboard_url.trim_end_matches('/');
    text.push_str(&format!("\n{dashboard}/w/{}/alerts", o.workspace_slug));
    (subject, text)
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Sends one message for each change to the channels that want it.
pub async fn notify(state: &AppState, changes: &[Change]) {
    if changes.is_empty() {
        return;
    }
    if let Err(e) = notify_inner(state, changes).await {
        tracing::warn!(error = %e, "alert messages not sent");
    }
}

async fn notify_inner(state: &AppState, changes: &[Change]) -> Result<(), sqlx::Error> {
    let ids: Vec<Uuid> = changes.iter().map(|c| c.alert_id).collect();
    let outgoing: Vec<Outgoing> = sqlx::query_as(
        "SELECT a.id, a.workspace_id, w.name AS workspace_name, w.slug AS workspace_slug, a.rule, a.project_id, \
                p.name AS project_name, a.summary, a.started_at, a.resolved_at \
           FROM alerts a JOIN workspaces w ON w.id = a.workspace_id LEFT JOIN projects p ON p.id = a.project_id \
          WHERE a.id = ANY($1)",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?;
    let workspaces: Vec<Uuid> = outgoing.iter().map(|o| o.workspace_id).collect::<HashSet<_>>().into_iter().collect();
    let channels: Vec<Target> = sqlx::query_as(
        "SELECT id, workspace_id, type, rules, project_ids, telegram_chat_id FROM alert_channels \
          WHERE workspace_id = ANY($1) AND enabled AND status <> 'pending'",
    )
    .bind(&workspaces)
    .fetch_all(&state.db)
    .await?;
    for (change, o) in changes.iter().filter_map(|c| Some((c, outgoing.iter().find(|o| o.id == c.alert_id)?))) {
        let (subject, text) = message(state, o);
        for channel in channels.iter().filter(|c| c.workspace_id == o.workspace_id && c.hears(change.to, o)) {
            let result = deliver(state, channel, &subject, &text).await;
            record(state, channel.id, &result).await;
        }
    }
    Ok(())
}

/// The outcome of one send.
pub enum Delivery {
    Delivered,
    /// The channel needs a new link (the bot left the chat).
    Gone(String),
    Failed(String),
}

/// Email recipients of a channel: its confirmed addresses, or the
/// workspace's owners and admins.
async fn recipients(state: &AppState, channel: &Target) -> Result<Vec<String>, sqlx::Error> {
    let listed: Option<Option<Vec<String>>> = sqlx::query_scalar("SELECT addresses FROM alert_channels WHERE id = $1")
        .bind(channel.id)
        .fetch_optional(&state.db)
        .await?;
    match listed.flatten() {
        Some(_) => {
            sqlx::query_scalar(
                "SELECT address FROM alert_channel_addresses WHERE channel_id = $1 AND confirmed_at IS NOT NULL \
                  ORDER BY address",
            )
            .bind(channel.id)
            .fetch_all(&state.db)
            .await
        }
        None => {
            sqlx::query_scalar(
                "SELECT a.email FROM memberships m JOIN accounts a ON a.id = m.account_id \
                  WHERE m.workspace_id = $1 AND m.role::text IN ('owner', 'admin') ORDER BY a.email",
            )
            .bind(channel.workspace_id)
            .fetch_all(&state.db)
            .await
        }
    }
}

pub async fn deliver(state: &AppState, channel: &Target, subject: &str, text: &str) -> Delivery {
    match channel.kind.as_str() {
        "telegram" => {
            let (Some(cfg), Some(chat)) = (state.config.telegram.as_ref(), channel.telegram_chat_id) else {
                return Delivery::Failed("This installation has no Telegram bot.".into());
            };
            match telegram::send_message(state, cfg, chat, text).await {
                Ok(()) => Delivery::Delivered,
                Err(telegram::SendError::Gone(why)) => Delivery::Gone(why),
                Err(telegram::SendError::Failed(why)) => Delivery::Failed(why),
                Err(err @ telegram::SendError::RateLimited(_)) => Delivery::Failed(err.to_string()),
            }
        }
        _ => {
            let auth = &state.config.auth;
            let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else {
                return Delivery::Failed("This installation has no mail sender.".into());
            };
            let to = match recipients(state, channel).await {
                Ok(to) if to.is_empty() => return Delivery::Failed("No confirmed address yet.".into()),
                Ok(to) => to,
                Err(_) => return Delivery::Failed("The recipients could not be read.".into()),
            };
            let html = format!(
                "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
                text.lines().map(|l| format!("<p>{}</p>", escape(l))).collect::<String>()
            );
            for address in to {
                let mail = Mail {
                    smtp: smtp.clone(),
                    from: from.clone(),
                    to: address,
                    subject: subject.to_owned(),
                    text: text.to_owned(),
                    html: html.clone(),
                };
                if state.mailer.send(mail, Priority::Notice).is_err() {
                    return Delivery::Failed("The mail queue is full; try again later.".into());
                }
            }
            Delivery::Delivered
        }
    }
}

/// A channel's health after a send: `failing` once the chat is gone or
/// after 3 failures in a row.
pub async fn record(state: &AppState, channel_id: Uuid, result: &Delivery) {
    let sql = match result {
        Delivery::Delivered => {
            "UPDATE alert_channels SET failures = 0, status = 'active' \
              WHERE id = $1 AND (failures <> 0 OR status <> 'active')"
        }
        Delivery::Gone(_) => "UPDATE alert_channels SET failures = failures + 1, status = 'failing' WHERE id = $1",
        Delivery::Failed(_) => {
            "UPDATE alert_channels SET failures = failures + 1, \
                    status = CASE WHEN failures + 1 >= 3 THEN 'failing' ELSE status END WHERE id = $1"
        }
    };
    if let Err(e) = sqlx::query(sql).bind(channel_id).execute(&state.db).await {
        tracing::warn!(error = %e, %channel_id, "alert channel health not recorded");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_fill_in_and_locked_rules_stay_on() {
        let [_, spike, _, crash, _, _, _, _, ledger, credit] = &RULES;
        assert_eq!((spike.name, crash.name, ledger.name), ("error_spike", "crash_loop", "ledger_integrity_failed"));
        assert_eq!(credit.name, "credit_low");
        let s = Setting::of(spike, Some((true, json!({ "min_errors": 5 }))));
        assert_eq!(Value::Object(s.thresholds), json!({ "error_rate": 0.05, "min_errors": 5.0 }));
        assert!(Setting::of(ledger, Some((false, json!({})))).enabled);
        assert!(!Setting::of(crash, Some((false, json!({})))).enabled);
    }

    #[test]
    fn channels_filter_by_rule_and_project() {
        let p = Uuid::now_v7();
        let mut t = Target {
            id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            kind: "email".into(),
            rules: None,
            project_ids: None,
            telegram_chat_id: None,
        };
        assert!(t.wants("deploy_failed", Some(p)));
        t.rules = Some(vec!["crash_loop".into()]);
        assert!(!t.wants("deploy_failed", Some(p)));
        t.rules = None;
        t.project_ids = Some(vec![Uuid::now_v7()]);
        assert!(!t.wants("deploy_failed", Some(p)));
        assert!(t.wants("ledger_integrity_failed", None));
    }
}
