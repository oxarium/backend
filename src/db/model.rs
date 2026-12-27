//! Database resources of the public and admin API (openapi.yaml v0.3.0).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::db::spec;
use crate::domain::{Actor, DatabaseKind, DatabaseTier};
use crate::repo::databases::{BackupRow, DatabaseRow, SessionRow, UserProject};

#[derive(Clone, Debug, Serialize)]
pub struct Connection {
    pub host: &'static str,
    pub port: u16,
    pub database: &'static str,
    pub users: BTreeMap<String, String>,
    /// Workspace DB: the project of each role in `users` (empty for a project DB).
    pub user_projects: BTreeMap<String, UserProject>,
    pub variables: Vec<String>,
    /// Logins whose previous password still works after a rotation, by the key of `users`, and
    /// until when at the latest (RFC 3339).
    pub previous_until: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BackupInfo {
    pub mode: &'static str,
    pub retention_days: i32,
    /// The plan's windows (database.md "Retention by plan"); null with
    /// platform billing off.
    pub pitr_days: Option<i32>,
    pub download_days: Option<i32>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub earliest_restore_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub latest_restore_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_backup_at: Option<OffsetDateTime>,
    pub healthy: bool,
    /// The last failure to delete backups past the retention; `None` after
    /// a success (#33).
    #[serde(with = "time::serde::rfc3339::option")]
    pub retention_failed_at: Option<OffsetDateTime>,
    pub retention_error: Option<String>,
    /// Bytes under the backup prefix at the last daily count.
    pub storage_bytes: Option<i64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Database {
    pub id: Uuid,
    #[serde(rename = "ref")]
    pub db_ref: String,
    pub kind: DatabaseKind,
    pub workspace_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    /// The compute size (database.md "Compute sizes"); null with platform billing off.
    pub size: Option<String>,
    pub tier: DatabaseTier,
    pub status: String,
    pub status_message: Option<String>,
    pub postgres_version: String,
    pub size_bytes: Option<i64>,
    pub quota_bytes: i64,
    pub connections: Option<i64>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_active_at: Option<OffsetDateTime>,
    pub sleep_after_s: Option<i32>,
    pub statement_timeout_ms: i32,
    pub extensions: Vec<String>,
    pub connection: Connection,
    pub backup: BackupInfo,
    /// The database this one was restored from (restore into a new database).
    pub restored_from: Option<Value>,
    /// In a crash loop: when the agent starts the server next.
    #[serde(with = "time::serde::rfc3339::option")]
    pub restart_at: Option<OffsetDateTime>,
    /// Unused free database: archived then unless a client connects (#44).
    #[serde(with = "time::serde::rfc3339::option")]
    pub reap_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub archived_at: Option<OffsetDateTime>,
    /// UTC hour (and weekday) for planned work (#35).
    pub maintenance_window: Option<super::window::Window>,
    /// Planned work not finished (#35).
    pub maintenance: Option<Value>,
    /// Traffic-control rules, deny entries as hashes (#37).
    pub traffic: Option<Value>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize)]
pub struct AdminDatabase {
    #[serde(flatten)]
    pub database: Database,
    pub workspace_name: Option<String>,
    pub project_name: Option<String>,
    pub environment_name: Option<String>,
    pub node_id: Option<Uuid>,
    pub node_hostname: Option<String>,
    pub instance_id: Option<Uuid>,
    pub memory_bytes: i64,
}

#[derive(Debug, Default, Deserialize)]
struct ReportedPostgres {
    size_bytes: Option<i64>,
    connections: Option<i64>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    last_active_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    last_archived_wal_at: Option<OffsetDateTime>,
    #[serde(default)]
    archive_failing: bool,
    /// The storage on the server's disk had no room for the last base backup.
    #[serde(default)]
    backup_no_room: bool,
    /// Up to when the last one holds everything: asleep with nothing new, the next was left out.
    #[serde(default, with = "time::serde::rfc3339::option")]
    backup_unchanged_at: Option<OffsetDateTime>,
    #[serde(default)]
    over_quota: bool,
    #[serde(default)]
    retention_failures: i64,
    #[serde(default, with = "time::serde::rfc3339::option")]
    retention_failed_at: Option<OffsetDateTime>,
    #[serde(default)]
    retention_error: Option<String>,
    #[serde(default)]
    crash_loop: bool,
    #[serde(default)]
    disk_high: bool,
    /// The server's disk, not the quota: read-only until there is room (`over_quota` too).
    #[serde(default)]
    disk_full: bool,
    #[serde(default, with = "time::serde::rfc3339::option")]
    restart_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    wal_tail_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    wal_tail_commit_at: Option<OffsetDateTime>,
    #[serde(default)]
    wal_tail_commit_xid: Option<String>,
}

fn reported(row: &DatabaseRow) -> ReportedPostgres {
    row.inst_postgres.as_ref().and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default()
}

/// `earliest_restore_at` / `latest_restore_at` of a database: pitr ends at
/// the later of the last archived WAL and the agent's WAL tail time
/// (database.md "WAL tail time").
///
/// With the plan's windows (platform billing on), every database restores to
/// a point in time (Free archives its WAL every 300 s) and the window starts
/// no earlier than `pitr_days` ago (database.md "Retention by plan").
pub fn restore_window(row: &DatabaseRow) -> (Option<OffsetDateTime>, Option<OffsetDateTime>) {
    let r = reported(row);
    let latest = match (row.tier, row.pitr_days) {
        (DatabaseTier::Paid, _) | (DatabaseTier::Free, Some(_)) => {
            r.last_archived_wal_at.max(r.wal_tail_at).or(row.last_backup_at)
        }
        (DatabaseTier::Free, None) => row.last_backup_at,
    };
    let earliest = match row.pitr_days {
        Some(days) => crate::db::windows::earliest(
            row.earliest_backup_at,
            crate::db::windows::Windows { pitr_days: i64::from(days), download_days: 0 },
            OffsetDateTime::now_utc(),
        ),
        None => row.earliest_backup_at,
    };
    (earliest, latest)
}

/// `mode` and the restore window as clients see them: `off` and none without backup storage, where
/// what another bucket held before is out of reach.
pub fn shown_backups(
    row: &DatabaseRow,
    config: &crate::config::Config,
) -> (&'static str, (Option<OffsetDateTime>, Option<OffsetDateTime>)) {
    match config.databases.backup {
        Some(_) => (spec::backup_mode(row.tier), restore_window(row)),
        None => ("off", (None, None)),
    }
}

/// The time a point-in-time restore to `at` replays to, when it is not `at`:
/// a target after the newest stored commit but within the WAL tail time is
/// that commit, the same data (Postgres fails a recovery whose WAL ends
/// before a commit later than the target; database.md "A target after the
/// last commit").
pub fn effective_time(row: &DatabaseRow, at: OffsetDateTime) -> Option<OffsetDateTime> {
    if row.tier != DatabaseTier::Paid {
        return None;
    }
    let r = reported(row);
    match (r.wal_tail_commit_at, r.wal_tail_at) {
        (Some(commit), Some(tail)) if commit < at && at <= tail => Some(commit),
        _ => None,
    }
}

/// The transaction id of the commit [`effective_time`] replays to: recovery
/// stops right after it, since a time target equal to the last commit is
/// never reached either (fleet-protocol.md `init.target.xid`).
pub fn effective_xid(row: &DatabaseRow, at: OffsetDateTime) -> Option<String> {
    effective_time(row, at)?;
    reported(row)
        .wal_tail_commit_xid
        .filter(|x| !x.is_empty() && x.len() <= 10 && x.bytes().all(|b| b.is_ascii_digit()))
}

/// Login names (`<login>.<ref>`) per role; Workspace DBs list their project roles.
pub fn users(row: &DatabaseRow, roles: &[String]) -> BTreeMap<String, String> {
    roles
        .iter()
        .filter(|role| match row.kind {
            DatabaseKind::Project => !role.starts_with("project_"),
            DatabaseKind::Workspace => role.starts_with("project_"),
            // Each app has a login of its own, and nobody else gets in.
            DatabaseKind::Apps => false,
        })
        .map(|role| (role.clone(), format!("{role}.{}", row.db_ref)))
        .collect()
}

/// The variables that say to an environment where the database is.
pub fn managed_variables(row: &DatabaseRow) -> Vec<String> {
    let own: &[&str] = match row.kind {
        DatabaseKind::Project => &["DATABASE_URL", "DATABASE_MIGRATION_URL"],
        DatabaseKind::Workspace => &["WORKSPACE_DATABASE_URL"],
        DatabaseKind::Apps => &[],
    };
    own.iter().map(|name| (*name).to_owned()).chain(row.names.keys().cloned()).collect()
}

/// The quota as clients see it: on a self-hosted server, which sets none, the size of the
/// serving node's data disk from its last usage (self-host.md "No plans, no plan limits"); before
/// the first usage, the row's.
pub fn shown_quota(row: &DatabaseRow, config: &crate::config::Config) -> i64 {
    match crate::limits::database(config, row.tier).quota_bytes {
        None => row.node_disk_bytes.filter(|b| *b > 0).unwrap_or(row.quota_bytes),
        Some(_) => row.quota_bytes,
    }
}

/// Status as clients see it: `sleeping` comes from the serving instance;
/// `over_quota` / `archive_failing` from its report.
pub fn present(row: &DatabaseRow, config: &crate::config::Config) -> Database {
    let pg = reported(row);
    let mut status = row.status.clone();
    if status == "ready" && row.inst_state.as_deref() == Some("sleeping") {
        status = "sleeping".to_owned();
    }
    // A crash loop (#39) shows as failed while the agent reports it.
    let crash_loop = pg.crash_loop && matches!(status.as_str(), "ready" | "sleeping" | "failed");
    if crash_loop && row.status_message.is_none() {
        status = "failed".to_owned();
    }
    let status_message = row.status_message.clone().or_else(|| match status.as_str() {
        _ if crash_loop => Some("crash_loop".to_owned()),
        "ready" | "sleeping" if pg.disk_full => Some("disk_full".to_owned()),
        "ready" | "sleeping" if pg.over_quota => Some("over_quota".to_owned()),
        "ready" | "sleeping" if pg.disk_high => Some("disk_high".to_owned()),
        "ready" | "sleeping" if pg.archive_failing => Some("archive_failing".to_owned()),
        _ => None,
    });
    let (mode, (earliest, latest)) = shown_backups(row, config);
    let now = OffsetDateTime::now_utc();
    let recent = |t: Option<OffsetDateTime>| t.is_some_and(|t| t > now - time::Duration::hours(36));
    let backed_up = row.last_backup_at.map(|at| pg.backup_unchanged_at.map_or(at, |unchanged| at.max(unchanged)));
    let healthy = config.databases.backup.is_some()
        && !pg.archive_failing
        && !pg.backup_no_room
        && pg.retention_failures < 2
        && (recent(backed_up) || recent(Some(row.created_at)));
    Database {
        id: row.id,
        db_ref: row.db_ref.clone(),
        kind: row.kind,
        workspace_id: row.workspace_id,
        project_id: row.project_id,
        environment_id: row.environment_id,
        size: row.size.clone(),
        tier: row.tier,
        status,
        status_message,
        postgres_version: row.postgres_version.clone(),
        size_bytes: pg.size_bytes,
        quota_bytes: shown_quota(row, config),
        connections: pg.connections,
        // The control plane's record outlives the instance (#44).
        last_active_at: pg.last_active_at.max(row.last_client_at),
        sleep_after_s: row.sleep_after_s,
        statement_timeout_ms: row.statement_timeout_ms,
        extensions: row.extensions.clone(),
        connection: Connection {
            host: spec::HOST,
            port: spec::PORT,
            database: spec::DATABASE_NAME,
            users: users(row, &row.roles),
            user_projects: match row.kind {
                DatabaseKind::Workspace => row.user_projects.0.clone(),
                DatabaseKind::Project | DatabaseKind::Apps => BTreeMap::new(),
            },
            variables: managed_variables(row),
            previous_until: {
                let users = users(row, &row.roles);
                row.previous_until
                    .0
                    .iter()
                    .filter(|(role, _)| users.contains_key(*role))
                    .map(|(r, u)| (r.clone(), u.clone()))
                    .collect()
            },
        },
        backup: BackupInfo {
            mode,
            retention_days: row.download_days.unwrap_or(spec::RETENTION_DAYS),
            pitr_days: row.pitr_days,
            download_days: row.download_days,
            earliest_restore_at: earliest,
            latest_restore_at: latest,
            last_backup_at: row.last_backup_at,
            healthy,
            retention_failed_at: pg.retention_failed_at.filter(|_| pg.retention_failures > 0),
            retention_error: pg.retention_error.clone().filter(|_| pg.retention_failures > 0),
            storage_bytes: row.backup_storage_bytes,
        },
        restored_from: row.restored_from.clone(),
        restart_at: pg.restart_at.filter(|_| crash_loop),
        reap_at: row.reap_at,
        archived_at: row.archived_at,
        maintenance_window: super::window::window_of(row),
        maintenance: super::window::shown(row),
        traffic: row.traffic.clone(),
        created_at: row.created_at,
    }
}

pub fn present_admin(row: &DatabaseRow, config: &crate::config::Config) -> AdminDatabase {
    AdminDatabase {
        database: present(row, config),
        workspace_name: row.workspace_name.clone(),
        project_name: row.project_name.clone(),
        environment_name: row.environment_name.clone(),
        node_id: row.inst_node_id,
        node_hostname: row.node_hostname.clone(),
        instance_id: row.instance_id,
        memory_bytes: row.memory_bytes,
    }
}

#[derive(Debug, Serialize)]
pub struct Backup {
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: OffsetDateTime,
    pub size_bytes: i64,
}

impl From<BackupRow> for Backup {
    fn from(b: BackupRow) -> Self {
        Self { name: b.name, started_at: b.started_at, finished_at: b.finished_at, size_bytes: b.size_bytes }
    }
}

#[derive(Debug, Serialize)]
pub struct BackupList {
    pub data: Vec<Backup>,
    pub mode: &'static str,
    #[serde(with = "time::serde::rfc3339::option")]
    pub earliest_restore_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub latest_restore_at: Option<OffsetDateTime>,
    /// The last restore verification (iteration 8).
    pub verification: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct Extension {
    pub name: &'static str,
    pub installed: bool,
    pub version: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DbSession {
    pub id: Uuid,
    pub username: String,
    pub role: String,
    pub created_by: Actor,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

impl DbSession {
    pub fn from_row(row: SessionRow, db_ref: &str) -> Self {
        Self {
            id: row.id,
            username: format!("{}.{db_ref}", row.login),
            role: row.role,
            created_by: Actor::from_columns(&row.created_by_type, row.created_by_id, row.created_by_name),
            created_at: row.created_at,
            expires_at: row.expires_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DbSessionCreated {
    #[serde(flatten)]
    pub session: DbSession,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Grant {
    pub schema: String,
    pub table: String,
    pub privileges: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct WorkspaceDatabaseAccess {
    pub project_id: Uuid,
    pub project_name: String,
    pub role: String,
    pub grants: Value,
}

// ------------------------------------------------------------------ requests

#[derive(Debug, Default, Deserialize)]
pub struct UpdateDatabaseRequest {
    pub statement_timeout_ms: Option<i64>,
    /// `Some(None)`: cleared (#35).
    #[serde(default, deserialize_with = "double_option_value")]
    pub maintenance_window: Option<Option<Value>>,
    /// `Some(None)`: removed (#37).
    #[serde(default, deserialize_with = "double_option_value")]
    pub traffic: Option<Option<Value>>,
    /// Self-hosted servers, operators only (database.md "Self-hosted servers").
    pub memory_bytes: Option<i64>,
    pub tier: Option<String>,
    /// Self-hosted servers, operators only, as `memory_bytes`. `Some(None)`: never sleeps.
    #[serde(default, deserialize_with = "double_option")]
    pub sleep_after_s: Option<Option<i64>>,
}

/// `POST /v1/databases/{id}/connection/reveal`: exactly one of the two.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevealCredentialsRequest {
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub project_id: Option<Uuid>,
}

/// One user's password and URL; never logged, answered with `no-store`.
#[derive(Serialize)]
pub struct RevealedCredentials {
    pub role: String,
    pub user: String,
    pub password: String,
    pub url: String,
    pub project_id: Option<Uuid>,
}

impl std::fmt::Debug for RevealedCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevealedCredentials")
            .field("role", &self.role)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// An operator's planned work (#35).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceRequest {
    pub kind: String,
    #[serde(default)]
    pub urgent: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

fn double_option_value<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<Value>>, D::Error> {
    Option::<Value>::deserialize(d).map(|v| Some(v.filter(|v| !v.is_null())))
}

#[derive(Debug, Default, Deserialize)]
pub struct RestoreRequest {
    pub target: Option<Value>,
    pub confirm_name: Option<String>,
}

/// Restore into a new database (#30).
#[derive(Debug, Default, Deserialize)]
pub struct RestoreNewRequest {
    pub target: Option<Value>,
    pub environment_name: Option<String>,
    pub tier: Option<String>,
    // `confirm_name` is accepted and ignored: nothing is lost.
}

#[derive(Debug, Default, Deserialize)]
pub struct RotateCredentialsRequest {
    pub role: Option<String>,
    /// The password leaked: no `previous` (database.md "A rotation does not interrupt the app").
    pub immediately: Option<bool>,
}

/// `POST /v1/projects/{id}/workspace-database/rotate-preview` (the body is optional).
#[derive(Debug, Default, Deserialize)]
pub struct RotatePreviewLoginRequest {
    pub immediately: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct QueryRequest {
    pub sql: Option<String>,
    pub read_only: Option<bool>,
    pub max_rows: Option<i64>,
    pub timeout_ms: Option<i64>,
}

#[derive(Default, Deserialize)]
pub struct MigrationFilesRequest {
    #[serde(default, deserialize_with = "crate::compute::model::migration_files")]
    pub files: Option<Vec<crate::compute::model::MigrationFileInput>>,
}

#[derive(Debug, Serialize)]
pub struct MigrationResult {
    /// Names applied by this request, in order.
    pub applied: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AppliedMigration {
    pub name: String,
    pub sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    pub applied_at: OffsetDateTime,
    pub deployment_id: Option<Uuid>,
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateDbSessionRequest {
    pub role: Option<String>,
    pub ttl_s: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct GrantInput {
    pub schema: Option<String>,
    pub table: Option<String>,
    pub privileges: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PutAccessRequest {
    pub grants: Option<Vec<GrantInput>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminUpdateDatabaseRequest {
    pub tier: Option<String>,
    pub memory_bytes: Option<i64>,
    /// `Some(None)` = explicit null (never sleep).
    #[serde(default, deserialize_with = "double_option")]
    pub sleep_after_s: Option<Option<i64>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct MoveDatabaseRequest {
    #[serde(default)]
    pub node_id: Option<Uuid>,
    #[serde(default)]
    pub force: bool,
}

fn double_option<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::<i64>::deserialize(d).map(Some)
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminListQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub node_id: Option<String>,
    pub tier: Option<String>,
    pub status: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminDatabasePage {
    pub data: Vec<AdminDatabase>,
    pub next_cursor: Option<String>,
}
