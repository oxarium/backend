//! Alerts (OB-02, contract insights.md "Alerts"): fourteen fixed rules, one
//! alert per (rule, target) while its condition holds, one message to the
//! workspace's channels when it fires and one when it resolves. Two alerts
//! of one fault are one message ([`one_message`]). And news that is no fault,
//! for the channels that want it ([`news`]).
//!
//! Cheap on a small box: one pass a minute (a single transaction holding an
//! advisory lock, so one replica evaluates), and at once, two seconds after
//! an event that may change an answer (`poke`: deployment ended, database
//! failed, webhook endpoint turned off, ledger check failed). Every condition
//! is one indexed query; nothing is kept per project.

pub mod address;
pub mod links;
pub mod message;
mod news;
pub mod queue;
pub mod send;
pub mod telegram;
mod tell;

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use tokio::sync::Notify;
use uuid::Uuid;

use crate::config::Config;
use crate::http::inflight::{PassGate, starved};
use crate::state::AppState;

pub use tell::{link, tell};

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

pub static RULES: [Rule; 14] = [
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
    Rule {
        name: "cron_failed",
        locked: false,
        thresholds: &[],
        quiet: Some(TEN_MINUTES),
        manual: false,
        sql: CRON_FAILED,
    },
    Rule { name: "app_backup_late", locked: false, thresholds: &[], quiet: None, manual: false, sql: APP_BACKUP_LATE },
    Rule {
        name: "app_backup_damaged",
        locked: false,
        thresholds: &[],
        quiet: None,
        manual: false,
        sql: APP_BACKUP_DAMAGED,
    },
    Rule {
        name: "server_disk_low",
        locked: false,
        thresholds: &[("used", 0.85, 0.5, 0.98)],
        quiet: Some(TEN_MINUTES),
        manual: false,
        sql: SERVER_DISK_LOW,
    },
    Rule { name: "credit_low", locked: false, thresholds: &[], quiet: None, manual: false, sql: CREDIT_LOW },
];

impl Rule {
    /// Whether this installation has what the rule is about.
    pub fn applies(&self, config: &Config) -> bool {
        match self.name {
            "credit_low" => config.platform.enabled,
            "sign_in_unavailable" => config.auth_enabled(),
            "server_disk_low" => !config.platform.enabled,
            "app_backup_late" | "app_backup_damaged" => crate::apps::on(config),
            _ => true,
        }
    }
}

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
    /// Whether its alert is open, for a rule that ends one later than it begins one ([`holds`]).
    #[sqlx(default)]
    open: bool,
    /// It holds for nothing but a backup of the last nights that is not there ([`CATCHES_UP`]).
    #[sqlx(default)]
    missed: bool,
}

// Environment-scoped rules look at production only: preview environments
// alert nobody by default.

// What an add-on does happened in the project and the environment that it was added to.

/// The latest finished deployment of a production environment failed (in
/// the last 7 days); the next `ready` one resolves it. A first one that only asks something has not failed: what to run
/// of a repository, or a value. Whoever has started it sees the question.
const DEPLOY_FAILED: &str = "\
SELECT p.workspace_id, e.id::text AS key, 'deployment' AS target_type, d.id::text AS target_id,
       p.name || ' #' || d.number AS target_name, coalesce(q.id, p.id) AS project_id,
       coalesce(o.id, e.id) AS environment_id,
       format('Deployment #%s of %s failed', d.number, concat(p.name, ' in ' || q.name)) AS summary,
       jsonb_build_object('deployment_id', d.id, 'number', d.number, 'reason', d.status_message) AS details
  FROM environments e
  JOIN projects p ON p.id = e.project_id
  LEFT JOIN environments o ON o.id = p.addon_of
  LEFT JOIN projects q ON q.id = o.project_id
  CROSS JOIN LATERAL (
       SELECT id, number, status, status_message, finished_at,
              choice IS NOT NULL OR (status_message IN ('config_invalid', 'build_env_missed')
                                     AND coalesce(jsonb_array_length(needs->'variables'), 0) > 0) AS asks
         FROM deployments
        WHERE environment_id = e.id AND status IN ('ready', 'failed')
        ORDER BY id DESC LIMIT 1) d
 WHERE e.kind = 'production' AND d.status = 'failed' AND d.finished_at > now() - interval '7 days'
   AND NOT (d.asks AND e.active_deployment_id IS NULL)";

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
       s.name AS target_name, coalesce(o.project_id, s.project_id) AS project_id,
       coalesce(o.id, r.environment_id) AS environment_id,
       format('%s restarted %s times in 10 minutes', s.name, sum(m.restarts)) AS summary,
       jsonb_build_object('restarts', sum(m.restarts), 'minutes', 10) AS details
  FROM service_metrics m
  JOIN service_runtimes r ON r.id = m.runtime_id
  JOIN environments e ON e.id = r.environment_id AND e.kind = 'production'
  JOIN services s ON s.id = r.service_id
  JOIN projects p ON p.id = s.project_id
  LEFT JOIN environments o ON o.id = p.addon_of
 WHERE m.step_s = 60 AND m.bucket > now() - interval '10 minutes'
 GROUP BY s.workspace_id, r.id, s.id, s.name, s.project_id, r.environment_id, o.id, o.project_id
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
/// backup to miss, and a storage that came later has 26 hours for its first one; after a
/// start, a night in which the server was off is made up for first.
/// A sleeping database with nothing new leaves its nights out, and its agent says up to when the
/// last backup holds everything: the hours count from there, or they would be over at every waking.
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
                          'last_archived_wal_at', a.last, 'backup_no_room', a.no_room) AS details,
       d.status::text <> 'failed' AND a.failing IS NOT TRUE AND NOT a.no_room AS missed,
       EXISTS (SELECT 1 FROM alerts o WHERE o.rule = 'database_failed' AND o.key = d.id::text AND o.status = 'firing')
         AS open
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
              coalesce(i.postgres->>'backup_no_room' = 'true' AND jsonb_typeof(i.spec->'backup') = 'object', false) AS no_room,
              CASE WHEN b.last IS NOT NULL THEN (i.postgres->>'backup_unchanged_at')::timestamptz END AS unchanged
         FROM (SELECT (i.postgres->>'last_archived_wal_at')::timestamptz AS last) w) a
 WHERE d.deleted_at IS NULL AND d.status::text NOT IN ('archived', 'deleting')
   AND (e.id IS NULL OR e.kind = 'production')
   AND (d.status::text = 'failed'
        OR (d.status::text = 'ready' AND i.state = 'running' AND jsonb_typeof(i.spec->'backup') = 'object'
            AND d.created_at < now() - interval '26 hours'
            AND coalesce(greatest(b.last, a.unchanged), d.backup_since, d.created_at) < now() - interval '26 hours')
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

/// The last run of a cron job of production that has ended did not succeed; the next one that does
/// resolves it. One that ended more than a day ago begins no alert: a job that nobody has looked at
/// for a year is not news on the day of an update.
const CRON_FAILED: &str = "\
SELECT s.workspace_id, r.id::text AS key, 'service' AS target_type, s.id::text AS target_id,
       s.name AS target_name, s.project_id, r.environment_id,
       CASE WHEN c.state = 'timeout' THEN format('The cron job %s ran out of time', s.name)
            WHEN c.started_at IS NULL THEN format('The cron job %s did not start', s.name)
            WHEN c.exit_code IS NOT NULL THEN format('The cron job %s failed with exit code %s', s.name, c.exit_code)
            ELSE format('The cron job %s was stopped before it ended', s.name) END AS summary,
       jsonb_build_object('scheduled_for', c.scheduled_for, 'finished_at', c.finished_at, 'state', c.state,
                          'exit_code', c.exit_code) AS details
  FROM services s
  JOIN service_runtimes r ON r.service_id = s.id
  JOIN environments e ON e.id = r.environment_id AND e.kind = 'production'
 CROSS JOIN LATERAL (
       SELECT x.state, x.exit_code, x.scheduled_for, x.started_at, x.finished_at FROM cron_runs x
        WHERE x.runtime_id = r.id AND x.state IN ('succeeded', 'failed', 'timeout')
        ORDER BY x.scheduled_for DESC LIMIT 1) c
 WHERE s.kind = 'cron' AND c.state <> 'succeeded'
   AND (c.finished_at > now() - interval '1 day'
        OR EXISTS (SELECT 1 FROM alerts o
                    WHERE o.rule = 'cron_failed' AND o.key = r.id::text AND o.status = 'firing'))";

/// The apps that are backed up, where there is a storage for it, and the projects whose own services have disks: since
/// when, and whether the server that does it is away. That is the one with their disks, and for an app without disks
/// the one with its database. What went with a lost server is not late: its app says so itself.
macro_rules! backed_up_apps {
    () => {
        "
  FROM (SELECT environment_id FROM service_volumes UNION SELECT environment_id FROM app_databases) a
  JOIN environments e ON e.id = a.environment_id AND e.kind = 'production'
  JOIN projects p ON p.id = e.project_id
  LEFT JOIN environments oe ON oe.id = p.addon_of
  LEFT JOIN projects op ON op.id = oe.project_id
 CROSS JOIN LATERAL (SELECT coalesce(op.id, p.id) AS project_id, coalesce(oe.id, e.id) AS environment_id,
                            concat(p.name, ' in ' || op.name) AS name) at
  JOIN platform_installation i ON i.bucket_since IS NOT NULL AND i.superseded_at IS NULL
 CROSS JOIN LATERAL (
       SELECT min(h.since) AS since, bool_or(h.away) AS away
         FROM (SELECT v.backed_up_since AS since, n.health <> 'healthy' AS away
                 FROM service_volumes v JOIN nodes n ON n.id = v.node_id
                WHERE v.environment_id = e.id AND v.backed_up AND v.deleted_at IS NULL AND v.lost_at IS NULL
                UNION ALL
               SELECT x.backed_up_since, n.health <> 'healthy'
                 FROM app_databases x JOIN databases b ON b.id = x.database_id
                 JOIN instances t ON t.id = b.instance_id JOIN nodes n ON n.id = t.node_id
                WHERE x.environment_id = e.id AND x.locked_at IS NULL AND x.told > 0
                  AND NOT EXISTS (SELECT 1 FROM service_volumes v
                                   WHERE v.environment_id = e.id AND v.deleted_at IS NULL
                                     AND (v.lost_at IS NOT NULL OR (v.backed_up AND v.node_id IS NOT NULL)))) h
       HAVING count(*) > 0) d"
    };
}

/// Two nights without a good backup, the second one with all of its tries: a night that fails is tried again
/// for five hours. One whose key is in no backup of the platform is lost with the server, so it is no good
/// one; where the platform was never backed up at all, those who run it hear of that.
const APP_BACKUP_LATE: &str = concat!(
    "\
SELECT p.workspace_id, e.id::text AS key, 'app' AS target_type, at.project_id::text AS target_id,
       at.name AS target_name, at.project_id, at.environment_id,
       concat(at.name, ' has had no good backup for two days.',
              CASE WHEN g.last IS NOT NULL
                   THEN to_char(g.last AT TIME ZONE 'UTC', '\" The last one is from\" YYYY-MM-DD HH24:MI \"UTC.\"')
                   WHEN l.state IS DISTINCT FROM 'done' THEN ' It has none yet.' END,
              CASE WHEN l.state = 'done' AND NOT l.safe
                   THEN ' No backup of Oxarium itself has the key of its newest one.'
                   WHEN d.away THEN ' Its server does not answer.'
                   WHEN l.state IN ('waiting', 'running') THEN ' One is on its way.'
                   WHEN l.word = 'storage_unreachable' THEN ' The storage does not answer.'
                   WHEN l.word = 'storage_refused' THEN ' The storage does not accept the key.'
                   WHEN l.word = 'no_room' THEN ' There is no room for it.'
                   WHEN l.state = 'failed' THEN ' The last try failed.' END) AS summary,
       jsonb_build_object('last_backup_at', g.last, 'problem', l.word) AS details, true AS missed,
       EXISTS (SELECT 1 FROM alerts o WHERE o.rule = 'app_backup_late' AND o.key = e.id::text AND o.status = 'firing')
         AS open",
    backed_up_apps!(),
    "
 CROSS JOIN (SELECT EXISTS (SELECT 1 FROM platform_backups WHERE object_key IS NOT NULL) AS is_saved) o
 CROSS JOIN LATERAL (SELECT max(b.finished_at) AS last FROM app_backup_sets s JOIN app_backups b ON b.set_id = s.id
                      WHERE s.environment_id = e.id AND b.state = 'done'
                        AND (s.key_saved_at IS NOT NULL OR NOT o.is_saved)) g
  LEFT JOIN LATERAL (SELECT b.state, substring(b.error FROM '^[a-z_]+(?=:|$)') AS word,
                            s.key_saved_at IS NOT NULL OR NOT o.is_saved AS safe
                       FROM app_backup_sets s JOIN app_backups b ON b.set_id = s.id
                      WHERE s.environment_id = e.id ORDER BY b.id DESC LIMIT 1) l ON true
 WHERE greatest(d.since, i.bucket_since, g.last) < now() - interval '54 hours'"
);

/// A check has found something of a backup that is not as it was stored, and there is no good one in a newer
/// set yet. That one is made at once.
const APP_BACKUP_DAMAGED: &str = concat!(
    "\
SELECT p.workspace_id, e.id::text AS key, 'app' AS target_type, at.project_id::text AS target_id,
       at.name AS target_name, at.project_id, at.environment_id,
       format('The backups of %s are damaged: the storage has lost or changed a part of them. Everything is backed '
              'up once more.', at.name) AS summary,
       jsonb_build_object('checked_at', c.checked_at, 'places', jsonb_array_length(c.damaged)) AS details,
       c.checked_at AS since",
    backed_up_apps!(),
    "
 CROSS JOIN LATERAL (SELECT s.checked_at, s.damaged FROM app_backup_sets s
                      WHERE s.environment_id = e.id AND s.damaged IS NOT NULL
                        AND NOT EXISTS (SELECT 1 FROM app_backup_sets n JOIN app_backups b ON b.set_id = n.id
                                         WHERE n.environment_id = e.id AND n.id > s.id AND b.state = 'done')
                      ORDER BY s.id DESC LIMIT 1) c"
);

/// How full a server of a self-hosted installation is, for the workspaces of those who run it; the
/// threshold is the workspace's ([`holds`]). In the cloud no workspace has servers of its own.
const SERVER_DISK_LOW: &str = "\
SELECT m.workspace_id, m.workspace_id::text || '/' || n.id::text AS key, 'server' AS target_type, n.id::text AS target_id,
       n.hostname AS target_name, NULL::uuid AS project_id, NULL::uuid AS environment_id,
       format('The disk of the server %s is %s%% full, %s left', n.hostname, round(100 * u.used / (u.used + u.free)),
              pg_size_pretty(u.free)) AS summary,
       jsonb_build_object('used', round(u.used / (u.used + u.free), 4), 'bytes_left', u.free) AS details,
       EXISTS (SELECT 1 FROM alerts o
                WHERE o.rule = 'server_disk_low' AND o.key = m.workspace_id::text || '/' || n.id::text
                   AND o.status = 'firing')
         AS open
  FROM nodes n
 CROSS JOIN LATERAL (SELECT (n.usage->>'disk_bytes_used')::numeric AS used,
                            (n.usage->>'disk_bytes_available')::numeric AS free) u
 CROSS JOIN (SELECT DISTINCT o.workspace_id FROM memberships o JOIN operators p ON p.account_id = o.account_id
              WHERE o.role::text = 'owner') m
 WHERE n.status <> 'removed' AND u.used + u.free > 0";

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
    if rule.name == "server_disk_low" {
        // Five points below, so that an alert does not come and go with every build.
        let until = setting.number("used") - if c.open { 0.05 } else { 0.0 };
        return c.details["used"].as_f64().is_some_and(|used| used >= until);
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

/// Evaluates every rule once; the alerts that fired or resolved. Their messages wait in the queue.
pub async fn pass(state: &AppState) -> Result<Vec<Change>, sqlx::Error> {
    look(state, true).await
}

/// `nights`: whether it is time to ask for the backups of the last nights ([`CATCHES_UP`]).
pub async fn look(state: &AppState, nights: bool) -> Result<Vec<Change>, sqlx::Error> {
    let mut tx = state.db.begin().await?;
    let mine: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)").bind(LOCK).fetch_one(&mut *tx).await?;
    if !mine {
        return Ok(Vec::new());
    }
    let settings = settings(&mut tx).await?;
    let mut changes = Vec::new();
    for rule in &RULES {
        // What does not apply here, or not any more, holds nowhere. Not kept prepared: these are the largest
        // statements of the console, once a minute, and the server process would hold the plan of each.
        let rows: Vec<Condition> = if rule.applies(&state.config) {
            sqlx::query_as(rule.sql).persistent(false).fetch_all(&mut *tx).await?
        } else {
            Vec::new()
        };
        // One that is open does not end because the console has started again.
        let counts = |c: &Condition| nights || !c.missed || c.open;
        let holding: Vec<Condition> = rows.into_iter().filter(|c| counts(c) && holds(rule, c, &settings)).collect();
        reconcile(&mut tx, rule, &holding, &mut changes).await?;
    }
    one_message(&mut tx, &mut changes).await?;
    let news = news::take(&mut tx, &state.config).await?;
    let told = tell(&mut tx, &state.config, &changes, news).await?;
    tx.commit().await?;
    if told > 0 {
        state.alerts.kick();
    }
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
/// A server that was off over a weekend makes the backups of its nights first.
const CATCHES_UP: Duration = Duration::from_secs(3 * 3600);

pub fn spawn(state: &AppState) -> Vec<tokio::task::JoinHandle<()>> {
    let mut tasks = vec![tokio::spawn(run(state.clone())), tokio::spawn(queue::run(state.clone()))];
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
    let (gate, since) = (PassGate::default(), Instant::now());
    loop {
        tokio::select! {
            () = POKE.notified() => tokio::time::sleep(SETTLE).await,
            () = tokio::time::sleep(EVERY) => {}
        }
        let Some(turn) = gate.enter(&state, "alerts pass").await else { continue };
        let passed = look(&state, since.elapsed() > CATCHES_UP).await;
        drop(turn);
        if let Err(e) = passed {
            let err = crate::error::AppError::from(e);
            if !starved(&err, "alerts") {
                tracing::warn!(error = %err, "alert pass failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_fill_in_and_locked_rules_stay_on() {
        let [_, spike, _, crash, _, _, _, _, ledger, cron, _, _, disk, credit] = &RULES;
        assert_eq!((spike.name, crash.name, ledger.name), ("error_spike", "crash_loop", "ledger_integrity_failed"));
        assert_eq!((cron.name, disk.name, credit.name), ("cron_failed", "server_disk_low", "credit_low"));
        let s = Setting::of(spike, Some((true, json!({ "min_errors": 5 }))));
        assert_eq!(Value::Object(s.thresholds), json!({ "error_rate": 0.05, "min_errors": 5.0 }));
        assert!(Setting::of(ledger, Some((false, json!({})))).enabled);
        assert!(!Setting::of(crash, Some((false, json!({})))).enabled);
    }

    #[test]
    fn a_disk_alert_ends_five_points_below() {
        let [.., disk, _] = &RULES;
        let full = |used: f64, open: bool, setting: Option<Value>| {
            let workspace_id = Uuid::nil();
            let c = Condition {
                workspace_id,
                key: String::new(),
                target_type: "server".into(),
                target_id: String::new(),
                target_name: "home".into(),
                project_id: None,
                environment_id: None,
                summary: String::new(),
                details: json!({ "used": used }),
                since: None,
                open,
                missed: false,
            };
            let stored = setting.map(|t| ((workspace_id, disk.name.to_owned()), (true, t)));
            holds(disk, &c, &stored.into_iter().collect())
        };
        assert!(!full(0.84, false, None) && full(0.85, false, None));
        assert!(full(0.84, true, None) && full(0.81, true, None) && !full(0.79, true, None));
        let strict = || Some(json!({ "used": 0.6 }));
        assert!(full(0.61, false, strict()) && full(0.56, true, strict()) && !full(0.54, true, strict()));
    }
}
