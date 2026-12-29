//! Managed databases: rows, credentials, sessions, volumes, backups, system
//! migrations, router reports and the routes snapshot.
//!
//! Lock order (migration 0004): database rows (`lock`), then node rows
//! (`repo::fleet::lock_nodes`), then instance/volume/operation rows, then
//! `fleet_state` (routes generation) last.

use futures_util::stream::BoxStream;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::db::scram::ScramKeys;
use crate::domain::{Actor, DatabaseKind, DatabaseTier};

pub const ROUTES_CHANNEL: &str = "oxarium_routes";

// ------------------------------------------------------------------ rows

/// A database with what clients see of its serving instance.
#[derive(Clone, Debug, FromRow)]
pub struct DatabaseRow {
    pub id: Uuid,
    #[sqlx(rename = "ref")]
    pub db_ref: String,
    #[sqlx(try_from = "String")]
    pub kind: DatabaseKind,
    pub workspace_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    #[sqlx(try_from = "String")]
    pub tier: DatabaseTier,
    pub status: String,
    pub status_message: Option<String>,
    pub postgres_version: String,
    pub image: String,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub quota_bytes: i64,
    pub sleep_after_s: Option<i32>,
    pub statement_timeout_ms: i32,
    pub extensions: Vec<String>,
    pub instance_id: Option<Uuid>,
    pub target_instance_id: Option<Uuid>,
    pub op: Option<String>,
    pub op_params: Option<Value>,
    pub op_started_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub purge_after: Option<OffsetDateTime>,
    // Serving instance and its node.
    pub inst_state: Option<String>,
    pub inst_node_id: Option<Uuid>,
    pub inst_address: Option<String>,
    pub inst_postgres: Option<Value>,
    pub node_hostname: Option<String>,
    pub node_health: Option<String>,
    pub node_status: Option<String>,
    /// The serving node's data disk (used + available) from its last usage report.
    pub node_disk_bytes: Option<i64>,
    // Backup catalogue.
    pub earliest_backup_at: Option<OffsetDateTime>,
    pub last_backup_at: Option<OffsetDateTime>,
    pub backup_storage_bytes: Option<i64>,
    /// The compute size (database.md "Compute sizes"); null with platform billing off.
    pub size: Option<String>,
    /// The plan's backup windows, as last written by the controller (database.md
    /// "Retention by plan"); null = the tier rules.
    pub pitr_days: Option<i32>,
    pub download_days: Option<i32>,
    /// Plan limits: the use above which a database larger than its plan's disk
    /// is read-only (database.md "Plan limits"); null = its quota.
    pub write_limit_bytes: Option<i64>,
    /// `{ database_id, ref, target }` of a database restored from another.
    pub restored_from: Option<Value>,
    /// Unused free databases (#44): the latest client connection, the
    /// warning's archive time, and the archive.
    pub last_client_at: Option<OffsetDateTime>,
    pub reap_at: Option<OffsetDateTime>,
    pub archived_at: Option<OffsetDateTime>,
    pub archived_arch: Option<String>,
    /// `{"weekday", "hour"}` (#35).
    pub maintenance_window: Option<Value>,
    /// Planned work not finished (#35, [`crate::db::window`]).
    pub maintenance: Option<Value>,
    /// Traffic-control rules (#37, [`crate::db::traffic`]).
    pub traffic: Option<Value>,
    // Names.
    pub workspace_name: Option<String>,
    pub project_name: Option<String>,
    pub environment_name: Option<String>,
    pub environment_kind: Option<String>,
    /// Role names with credentials (`app`, `migration`, `readonly`, `project_*`).
    pub roles: Vec<String>,
    /// Workspace DB: each project role's project (`{"<role>": {"project_id", "project_name"}}`).
    pub user_projects: sqlx::types::Json<std::collections::BTreeMap<String, UserProject>>,
    /// Of a project's: the names that its code has for the parts of the address, and the part that each takes
    /// ([`crate::compute::needs::Names`]). The environment has them as variables.
    pub names: sqlx::types::Json<std::collections::BTreeMap<String, String>>,
    /// Of a project's: its app's login has the rights of the owner (database.md "The app's own login").
    pub app_as_owner: bool,
    /// Roles whose previous password still works (role → its end, RFC 3339).
    pub previous_until: sqlx::types::Json<std::collections::BTreeMap<String, String>>,
}

/// The project a Workspace DB role belongs to (database.md "What `Database.connection` shows").
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct UserProject {
    pub project_id: Uuid,
    pub project_name: String,
}

impl DatabaseRow {
    pub fn is_production(&self) -> bool {
        self.environment_kind.as_deref() == Some("production")
    }
}

macro_rules! database_select {
    () => {
        "SELECT d.id, d.ref, d.kind, d.workspace_id, d.project_id, d.environment_id, d.tier, d.status, \
                d.status_message, d.postgres_version, d.image, d.cpu_millis, d.memory_bytes, d.quota_bytes, \
                d.sleep_after_s, d.statement_timeout_ms, d.extensions, d.instance_id, d.target_instance_id, d.op, \
                d.op_params, d.op_started_at, d.created_at, d.purge_after, d.backup_storage_bytes, d.restored_from, \
                d.size, d.pitr_days, d.download_days, d.write_limit_bytes, \
                d.last_client_at, d.reap_at, d.archived_at, d.archived_arch, d.maintenance_window, d.maintenance, \
                d.traffic, d.names, d.app_as_owner, \
                i.state AS inst_state, i.node_id AS inst_node_id, i.address AS inst_address, \
                i.postgres AS inst_postgres, n.hostname AS node_hostname, n.health AS node_health, \
                n.status AS node_status, \
                ((n.usage->>'disk_bytes_used')::numeric + (n.usage->>'disk_bytes_available')::numeric)::bigint \
                    AS node_disk_bytes, \
                b.earliest AS earliest_backup_at, b.latest AS last_backup_at, \
                w.name AS workspace_name, p.name AS project_name, e.name AS environment_name, \
                e.kind AS environment_kind, \
                ARRAY(SELECT c.role FROM database_credentials c WHERE c.database_id = d.id AND c.role <> 'platform' \
                        AND c.role !~ '_preview$' AND c.role NOT IN ('authenticator', 'oxa_service') \
                        ORDER BY c.role) AS roles, \
                COALESCE((SELECT jsonb_object_agg(c.role, jsonb_build_object('project_id', c.project_id, \
                                                                            'project_name', cp.name)) \
                          FROM database_credentials c JOIN projects cp ON cp.id = c.project_id \
                          WHERE c.database_id = d.id AND c.role <> 'platform' AND c.role !~ '_preview$'), \
                         '{}'::jsonb) AS user_projects, \
                COALESCE((SELECT jsonb_object_agg(c.role, to_char(c.previous_until AT TIME ZONE 'UTC', \
                                                                  'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')) \
                          FROM database_credentials c \
                          WHERE c.database_id = d.id AND c.previous_until > now()), \
                         '{}'::jsonb) AS previous_until \
         FROM databases d \
         LEFT JOIN instances i ON i.id = d.instance_id \
         LEFT JOIN nodes n ON n.id = i.node_id \
         LEFT JOIN LATERAL (SELECT min(started_at) AS earliest, max(finished_at) AS latest \
                            FROM database_backups WHERE database_id = d.id) b ON true \
         LEFT JOIN workspaces w ON w.id = d.workspace_id \
         LEFT JOIN projects p ON p.id = d.project_id \
         LEFT JOIN environments e ON e.id = d.environment_id "
    };
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<DatabaseRow>, sqlx::Error> {
    sqlx::query_as(concat!(database_select!(), "WHERE d.id = $1")).bind(id).fetch_optional(db).await
}

pub async fn for_environment(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Option<DatabaseRow>, sqlx::Error> {
    sqlx::query_as(concat!(database_select!(), "WHERE d.environment_id = $1 AND d.status <> 'deleting'"))
        .bind(environment_id)
        .fetch_optional(db)
        .await
}

pub async fn list_for_project(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<DatabaseRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        database_select!(),
        "WHERE d.project_id = $1 AND d.status <> 'deleting' ORDER BY e.kind DESC, e.name, d.id"
    ))
    .bind(project_id)
    .fetch_all(db)
    .await
}

pub async fn workspace_database(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
) -> Result<Option<DatabaseRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        database_select!(),
        "WHERE d.workspace_id = $1 AND d.kind = 'workspace' AND d.status <> 'deleting'"
    ))
    .bind(workspace_id)
    .fetch_optional(db)
    .await
}

pub struct AdminFilter {
    pub node_id: Option<Uuid>,
    pub tier: Option<DatabaseTier>,
    /// Stored status (`sleeping` sets `sleeping` instead).
    pub status: Option<String>,
    pub sleeping: bool,
    /// Keyset cursor (newest first).
    pub before: Option<Uuid>,
    pub limit: i64,
}

pub async fn list_admin(db: impl PgExecutor<'_>, f: &AdminFilter) -> Result<Vec<DatabaseRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        database_select!(),
        "WHERE ($1::uuid IS NULL OR i.node_id = $1) AND ($2::text IS NULL OR d.tier = $2) \
           AND ($3::text IS NULL OR d.status = $3) AND (NOT $4 OR (d.status = 'ready' AND i.state = 'sleeping')) \
           AND ($5::uuid IS NULL OR d.id < $5) AND d.status <> 'deleting' \
         ORDER BY d.id DESC LIMIT $6"
    ))
    .bind(f.node_id)
    .bind(f.tier.map(|t| t.as_str()))
    .bind(f.status.as_deref())
    .bind(f.sleeping)
    .bind(f.before)
    .bind(f.limit)
    .fetch_all(db)
    .await
}

/// Locks database rows in id order (first in the lock order).
pub async fn lock(conn: &mut PgConnection, ids: &[Uuid]) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM databases WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE")
        .bind(ids)
        .fetch_all(conn)
        .await
}

/// Locks one database and returns it as of the lock.
pub async fn lock_one(conn: &mut PgConnection, id: Uuid) -> Result<Option<DatabaseRow>, sqlx::Error> {
    if lock(conn, &[id]).await?.is_empty() {
        return Ok(None);
    }
    get(&mut *conn, id).await
}

pub struct NewDatabase<'a> {
    pub id: Uuid,
    pub db_ref: &'a str,
    pub kind: DatabaseKind,
    pub workspace_id: Uuid,
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    pub tier: DatabaseTier,
    pub image: &'a str,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub quota_bytes: i64,
    pub sleep_after_s: Option<i32>,
    pub backup_key: &'a Sealed,
    pub created_by: &'a Actor,
}

pub async fn insert(db: impl PgExecutor<'_>, d: &NewDatabase<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO databases (id, ref, kind, workspace_id, project_id, environment_id, tier, image, cpu_millis, \
                                memory_bytes, quota_bytes, sleep_after_s, backup_key_id, backup_key_sealed, \
                                created_by_type, created_by_id, created_by_name, app_as_owner) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $3 = 'project')",
    )
    .bind(d.id)
    .bind(d.db_ref)
    .bind(d.kind.as_str())
    .bind(d.workspace_id)
    .bind(d.project_id)
    .bind(d.environment_id)
    .bind(d.tier.as_str())
    .bind(d.image)
    .bind(d.cpu_millis)
    .bind(d.memory_bytes)
    .bind(d.quota_bytes)
    .bind(d.sleep_after_s)
    .bind(&d.backup_key.key_id)
    .bind(&d.backup_key.blob)
    .bind(d.created_by.kind.as_str())
    .bind(d.created_by.id)
    .bind(&d.created_by.name)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn set_names(
    db: impl PgExecutor<'_>,
    id: Uuid,
    names: &std::collections::BTreeMap<String, String>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET names = $2 WHERE id = $1")
        .bind(id)
        .bind(sqlx::types::Json(names))
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_app_as_owner(db: impl PgExecutor<'_>, id: Uuid, owns: bool) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET app_as_owner = $2 WHERE id = $1")
        .bind(id)
        .bind(owns)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_restored_from(db: impl PgExecutor<'_>, id: Uuid, from: &Value) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET restored_from = $2 WHERE id = $1")
        .bind(id)
        .bind(from)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn backup_key(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<(String, Vec<u8>)>, sqlx::Error> {
    sqlx::query_as("SELECT backup_key_id, backup_key_sealed FROM databases WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await
}

/// A database's sealed backup encryption key.
#[derive(FromRow)]
pub struct BackupKey {
    pub id: Uuid,
    pub backup_key_id: String,
    pub backup_key_sealed: Vec<u8>,
    /// Whether it has a base backup of its own.
    pub backed_up: bool,
}

pub async fn backup_keys(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<Vec<BackupKey>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, backup_key_id, backup_key_sealed, \
                EXISTS (SELECT 1 FROM database_backups b WHERE b.database_id = d.id) AS backed_up \
           FROM databases d WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(db)
    .await
}

pub async fn set_status(
    db: impl PgExecutor<'_>,
    id: Uuid,
    status: &str,
    message: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET status = $2, status_message = $3, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(status)
        .bind(message)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_message(db: impl PgExecutor<'_>, id: Uuid, message: Option<&str>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET status_message = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(message)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_statement_timeout(db: impl PgExecutor<'_>, id: Uuid, ms: i32) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET statement_timeout_ms = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(ms)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_extensions(db: impl PgExecutor<'_>, id: Uuid, extensions: &[String]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET extensions = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(extensions)
        .execute(db)
        .await
        .map(|_| ())
}

pub struct Sizing {
    pub tier: DatabaseTier,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub quota_bytes: i64,
    pub sleep_after_s: Option<i32>,
}

pub async fn set_sizing(db: impl PgExecutor<'_>, id: Uuid, s: &Sizing) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE databases SET tier = $2, cpu_millis = $3, memory_bytes = $4, quota_bytes = $5, sleep_after_s = $6, \
                updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(s.tier.as_str())
    .bind(s.cpu_millis)
    .bind(s.memory_bytes)
    .bind(s.quota_bytes)
    .bind(s.sleep_after_s)
    .execute(db)
    .await
    .map(|_| ())
}

/// The plan's size and write limit of a database (database.md "Plan limits").
pub async fn set_plan_fields(
    db: impl PgExecutor<'_>,
    id: Uuid,
    size: Option<&str>,
    write_limit_bytes: Option<i64>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET size = $2, write_limit_bytes = $3, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(size)
        .bind(write_limit_bytes)
        .execute(db)
        .await
        .map(|_| ())
}

/// Starts a restore or move (`op`), or clears it (`None`).
pub async fn set_op(
    db: impl PgExecutor<'_>,
    id: Uuid,
    status: &str,
    op: Option<&str>,
    params: Option<&Value>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE databases SET status = $2, status_message = NULL, op = $3, op_params = $4, \
                op_started_at = CASE WHEN $3::text IS NULL THEN NULL ELSE now() END, \
                target_instance_id = CASE WHEN $3::text IS NULL THEN NULL ELSE target_instance_id END, \
                updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(op)
    .bind(params)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn set_op_params(db: impl PgExecutor<'_>, id: Uuid, params: &Value) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET op_params = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(params)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_instances(
    db: impl PgExecutor<'_>,
    id: Uuid,
    instance_id: Option<Uuid>,
    target_instance_id: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET instance_id = $2, target_instance_id = $3, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(instance_id)
        .bind(target_instance_id)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn mark_deleting(db: impl PgExecutor<'_>, id: Uuid, retention_days: i32) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE databases SET status = 'deleting', status_message = NULL, op = NULL, op_params = NULL, \
                op_started_at = NULL, instance_id = NULL, target_instance_id = NULL, deleted_at = now(), \
                purge_after = now() + make_interval(days => $2), updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(retention_days)
    .execute(db)
    .await
    .map(|_| ())
}

/// Live databases of an environment / project / workspace (deletion guards).
pub async fn live_count(
    db: impl PgExecutor<'_>,
    workspace_id: Option<Uuid>,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM databases WHERE status <> 'deleting' \
           AND ($1::uuid IS NULL OR workspace_id = $1) AND ($2::uuid IS NULL OR project_id = $2) \
           AND ($3::uuid IS NULL OR environment_id = $3)",
    )
    .bind(workspace_id)
    .bind(project_id)
    .bind(environment_id)
    .fetch_one(db)
    .await
}

/// `(project_id, environment_id)` of every environment in a workspace.
pub async fn workspace_environments(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as("SELECT project_id, id FROM environments WHERE workspace_id = $1 ORDER BY project_id, id")
        .bind(workspace_id)
        .fetch_all(db)
        .await
}

/// Those that an add-on is inside have nothing in the Workspace DB.
pub async fn workspace_projects(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM projects WHERE workspace_id = $1 AND addon_of IS NULL ORDER BY id")
        .bind(workspace_id)
        .fetch_all(db)
        .await
}

/// Whether every instance of a database runs on a node whose agent knows the preview login.
/// Without instances yet: `true`, as the spec of an instance is built for its node (an older
/// agent gets no `preview_verifier`, so previews then fail closed instead of reading with
/// production's password).
pub async fn preview_logins_ready(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<bool, sqlx::Error> {
    let versions: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT n.agent_version FROM instances i JOIN nodes n ON n.id = i.node_id WHERE i.database_id = $1",
    )
    .bind(database_id)
    .fetch_all(db)
    .await?;
    Ok(versions.iter().all(|v| crate::fleet::agent_knows(v.as_deref(), crate::fleet::PREVIEW_VERIFIER_SINCE)))
}

/// A project's environments of one kind (preview or not).
pub async fn project_environments_of(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    preview: bool,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM environments WHERE project_id = $1 AND (kind = 'preview') = $2 ORDER BY id")
        .bind(project_id)
        .bind(preview)
        .fetch_all(db)
        .await
}

/// Projects of a live Workspace DB that have preview environments and no preview login yet
/// (they existed before previews had one, or the node's agent did not know it yet):
/// (database, workspace, project).
pub async fn previews_without_login(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.workspace_id, c.project_id FROM database_credentials c \
           JOIN databases d ON d.id = c.database_id AND d.kind = 'workspace' AND d.status <> 'deleting' \
          WHERE c.project_id IS NOT NULL AND c.role !~ '_preview$' \
            AND EXISTS (SELECT 1 FROM environments e WHERE e.project_id = c.project_id AND e.kind = 'preview') \
            AND NOT EXISTS (SELECT 1 FROM database_credentials x \
                             WHERE x.database_id = c.database_id AND x.project_id = c.project_id \
                               AND x.role ~ '_preview$') \
          ORDER BY d.id, c.project_id",
    )
    .fetch_all(db)
    .await
}

/// The live Workspace DB of a workspace, locked (hooks on project and
/// environment changes).
pub async fn lock_workspace_database(conn: &mut PgConnection, workspace_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM databases WHERE workspace_id = $1 AND kind = 'workspace' AND status <> 'deleting' \
         FOR NO KEY UPDATE",
    )
    .bind(workspace_id)
    .fetch_optional(conn)
    .await
}

/// A credential's sealed password (to write managed variables).
pub async fn credential_password(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    role: &str,
) -> Result<Option<(String, Vec<u8>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT password_key_id, password_sealed FROM database_credentials WHERE database_id = $1 AND role = $2",
    )
    .bind(database_id)
    .bind(role)
    .fetch_optional(db)
    .await
}

pub async fn project_role(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    project_id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT role FROM database_credentials WHERE database_id = $1 AND project_id = $2 AND role !~ '_preview$'",
    )
    .bind(database_id)
    .bind(project_id)
    .fetch_optional(db)
    .await
}

/// A project's preview login in the Workspace DB and when its password was set.
pub async fn preview_login(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    project_id: Uuid,
) -> Result<Option<(String, OffsetDateTime)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT role, rotated_at FROM database_credentials \
          WHERE database_id = $1 AND project_id = $2 AND role ~ '_preview$'",
    )
    .bind(database_id)
    .bind(project_id)
    .fetch_optional(db)
    .await
}

pub async fn delete_credentials(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM database_credentials WHERE database_id = $1")
        .bind(database_id)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn instances_on_node(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM instances WHERE node_id = $1 AND kind = 'postgres'")
        .bind(node_id)
        .fetch_one(db)
        .await
}

/// Deleted databases whose backups are due for pruning.
/// A database whose backup storage is due for its daily count (#33).
#[derive(Debug, Clone, FromRow)]
pub struct StorageDue {
    pub id: Uuid,
    #[sqlx(rename = "ref")]
    pub db_ref: String,
    pub workspace_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    /// The database's size at its serving instance's last report.
    pub size_bytes: Option<i64>,
    pub alerted: bool,
}

/// Ready databases not counted for a day, oldest count first.
pub async fn backup_storage_due(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<StorageDue>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.ref, d.workspace_id, d.project_id, (i.postgres->>'size_bytes')::bigint AS size_bytes, \
                d.backup_storage_alerted AS alerted \
         FROM databases d LEFT JOIN instances i ON i.id = d.instance_id \
         WHERE d.status = 'ready' AND (d.backup_storage_at IS NULL OR d.backup_storage_at < now() - interval '1 day') \
         ORDER BY d.backup_storage_at NULLS FIRST LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Records a count: `bytes` (`None`: too many objects to count), and
/// whether the high-storage event stands raised.
pub async fn set_backup_storage(
    db: impl PgExecutor<'_>,
    id: Uuid,
    bytes: Option<i64>,
    alerted: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE databases SET backup_storage_bytes = COALESCE($2, backup_storage_bytes), \
                backup_storage_at = now(), backup_storage_alerted = $3 WHERE id = $1",
    )
    .bind(id)
    .bind(bytes)
    .bind(alerted)
    .execute(db)
    .await
    .map(|_| ())
}

/// Deleted databases past their retention. Without the storage (`storage: false`) only those that
/// never had a backup: the others wait until theirs can be deleted.
pub async fn due_for_purge(db: impl PgExecutor<'_>, storage: bool, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM databases d WHERE status = 'deleting' AND purge_after <= now() \
            AND ($1 OR NOT EXISTS (SELECT 1 FROM database_backups b WHERE b.database_id = d.id)) \
          ORDER BY purge_after LIMIT $2",
    )
    .bind(storage)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Removes every trace of a pruned database.
pub async fn purge(conn: &mut PgConnection, id: Uuid) -> Result<(), sqlx::Error> {
    for sql in [
        "DELETE FROM database_backups WHERE database_id = $1",
        "DELETE FROM database_system_migrations WHERE database_id = $1",
        "DELETE FROM database_router_stats WHERE database_id = $1",
        "DELETE FROM databases WHERE id = $1 AND status = 'deleting'",
    ] {
        sqlx::query(sql).bind(id).execute(&mut *conn).await?;
    }
    Ok(())
}

// ------------------------------------------------------------------ credentials

#[derive(Clone, Debug, FromRow)]
pub struct CredentialRow {
    pub role: String,
    pub project_id: Option<Uuid>,
    pub grants: Value,
    pub password_key_id: String,
    pub password_sealed: Vec<u8>,
    pub iterations: i32,
    pub salt: Vec<u8>,
    pub stored_key: Vec<u8>,
    pub server_key: Vec<u8>,
    pub project_name: Option<String>,
}

impl CredentialRow {
    pub fn verifier(&self) -> String {
        crate::db::scram::verifier(
            u32::try_from(self.iterations).unwrap_or(4096),
            &self.salt,
            &self.stored_key,
            &self.server_key,
        )
    }
}

pub async fn credentials(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<Vec<CredentialRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT c.role, c.project_id, c.grants, c.password_key_id, c.password_sealed, c.iterations, c.salt, \
                c.stored_key, c.server_key, p.name AS project_name \
         FROM database_credentials c LEFT JOIN projects p ON p.id = c.project_id \
         WHERE c.database_id = $1 ORDER BY c.role",
    )
    .bind(database_id)
    .fetch_all(db)
    .await
}

pub struct NewCredential<'a> {
    pub database_id: Uuid,
    pub role: &'a str,
    pub project_id: Option<Uuid>,
    pub password: &'a Sealed,
    pub client_key: &'a Sealed,
    pub keys: &'a ScramKeys,
}

/// Inserts or replaces (rotation) a role's credentials.
pub async fn upsert_credential(db: impl PgExecutor<'_>, c: &NewCredential<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO database_credentials (database_id, role, project_id, password_key_id, password_sealed, \
                                           client_key_key_id, client_key_sealed, iterations, salt, stored_key, \
                                           server_key) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
         ON CONFLICT (database_id, role) DO UPDATE SET \
           password_key_id = EXCLUDED.password_key_id, password_sealed = EXCLUDED.password_sealed, \
           client_key_key_id = EXCLUDED.client_key_key_id, client_key_sealed = EXCLUDED.client_key_sealed, \
           iterations = EXCLUDED.iterations, salt = EXCLUDED.salt, stored_key = EXCLUDED.stored_key, \
           server_key = EXCLUDED.server_key, rotated_at = now()",
    )
    .bind(c.database_id)
    .bind(c.role)
    .bind(c.project_id)
    .bind(&c.password.key_id)
    .bind(&c.password.blob)
    .bind(&c.client_key.key_id)
    .bind(&c.client_key.blob)
    .bind(i32::try_from(c.keys.iterations).unwrap_or(4096))
    .bind(&c.keys.salt)
    .bind(c.keys.stored_key.as_slice())
    .bind(c.keys.server_key.as_slice())
    .execute(db)
    .await
    .map(|_| ())
}

/// A role's salt and iterations, and whether its previous password still works, with the row
/// locked for the rotation. `None`: the role has no credentials yet.
pub async fn lock_credential(
    conn: &mut PgConnection,
    database_id: Uuid,
    role: &str,
) -> Result<Option<(i32, Vec<u8>, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT iterations, salt, coalesce(previous_until > now(), false) FROM database_credentials \
         WHERE database_id = $1 AND role = $2 FOR UPDATE",
    )
    .bind(database_id)
    .bind(role)
    .fetch_optional(conn)
    .await
}

/// Replaces a role's credentials (a rotation). `keep_until`: the current keys move to
/// `previous` until then (the right-hand sides read the row as it was); `None` drops them, and
/// any older previous, at once. The old password itself is overwritten either way.
pub async fn rotate_credential(
    db: impl PgExecutor<'_>,
    c: &NewCredential<'_>,
    keep_until: Option<OffsetDateTime>,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE database_credentials SET \
           previous_client_key_key_id = CASE WHEN $10::timestamptz IS NULL THEN NULL ELSE client_key_key_id END, \
           previous_client_key_sealed = CASE WHEN $10::timestamptz IS NULL THEN NULL ELSE client_key_sealed END, \
           previous_stored_key = CASE WHEN $10::timestamptz IS NULL THEN NULL ELSE stored_key END, \
           previous_server_key = CASE WHEN $10::timestamptz IS NULL THEN NULL ELSE server_key END, \
           previous_until = $10::timestamptz, \
           previous_waits = CASE WHEN $10::timestamptz IS NULL THEN NULL ELSE '{}'::jsonb END, \
           password_key_id = $3, password_sealed = $4, client_key_key_id = $5, client_key_sealed = $6, \
           iterations = $7, salt = $8, stored_key = $9, server_key = $11, rotated_at = now() \
         WHERE database_id = $1 AND role = $2",
    )
    .bind(c.database_id)
    .bind(c.role)
    .bind(&c.password.key_id)
    .bind(&c.password.blob)
    .bind(&c.client_key.key_id)
    .bind(&c.client_key.blob)
    .bind(i32::try_from(c.keys.iterations).unwrap_or(4096))
    .bind(&c.keys.salt)
    .bind(c.keys.stored_key.as_slice())
    .bind(keep_until)
    .bind(c.keys.server_key.as_slice())
    .execute(db)
    .await
    .map(|r| r.rows_affected() == 1)
}

/// The environments a rotation waits for, each with its `variables_version` as now (the
/// first that holds the new value): written after the managed variables.
pub async fn set_previous_waits(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    role: &str,
    environment_ids: &[Uuid],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE database_credentials SET previous_waits = coalesce(( \
             SELECT jsonb_object_agg(v.environment_id::text, v.variables) FROM environment_versions v \
             WHERE v.environment_id = ANY($3)), '{}'::jsonb) \
         WHERE database_id = $1 AND role = $2 AND previous_until IS NOT NULL",
    )
    .bind(database_id)
    .bind(role)
    .bind(environment_ids)
    .execute(db)
    .await
    .map(|_| ())
}

/// Ends the previous keys whose time is up, or which nothing runs with any more: no instance,
/// service runtime (what a sleeping service wakes with) or open deployment of the environments
/// the rotation waits for took a `variables_version` older than the new value's. A release
/// command, a cron run and a one-off are instances too. A deployment that has not taken its
/// variables yet takes the new ones. Answers the databases whose routes change.
pub async fn end_previous(db: impl PgExecutor<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE database_credentials c SET previous_client_key_key_id = NULL, previous_client_key_sealed = NULL, \
                previous_stored_key = NULL, previous_server_key = NULL, previous_until = NULL, previous_waits = NULL \
         WHERE c.previous_until IS NOT NULL AND (c.previous_until <= now() OR NOT EXISTS ( \
             SELECT 1 FROM jsonb_each_text(c.previous_waits) w (environment_id, version) \
             WHERE EXISTS (SELECT 1 FROM instances i JOIN deployments d ON d.id = i.deployment_id \
                           WHERE i.environment_id = w.environment_id::uuid \
                             AND coalesce(d.variables_version, -1) < w.version::bigint) \
                OR EXISTS (SELECT 1 FROM service_runtimes r \
                           WHERE r.environment_id = w.environment_id::uuid AND r.deployment_id IS NOT NULL \
                             AND r.variables_version < w.version::bigint) \
                OR EXISTS (SELECT 1 FROM deployments d \
                           WHERE d.environment_id = w.environment_id::uuid \
                             AND d.status NOT IN ('ready', 'failed', 'canceled', 'superseded') \
                             AND d.variables_version < w.version::bigint))) \
         RETURNING c.database_id",
    )
    .fetch_all(db)
    .await
}

/// The earliest end of a previous password that waits for this environment's restart.
pub async fn previous_until_of_environment(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Option<OffsetDateTime>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT min(previous_until) FROM database_credentials \
         WHERE previous_until > now() AND previous_waits ? $1::uuid::text",
    )
    .bind(environment_id)
    .fetch_one(db)
    .await
}

pub async fn delete_project_credential(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    project_id: Uuid,
) -> Result<Option<String>, sqlx::Error> {
    // The project role and its preview login go together; the answer is the project role.
    let roles: Vec<String> = sqlx::query_scalar(
        "DELETE FROM database_credentials WHERE database_id = $1 AND project_id = $2 RETURNING role",
    )
    .bind(database_id)
    .bind(project_id)
    .fetch_all(db)
    .await?;
    Ok(roles.into_iter().find(|r| !r.ends_with("_preview")))
}

pub async fn set_grants(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    project_id: Uuid,
    grants: &Value,
) -> Result<bool, sqlx::Error> {
    // The preview login's grants are derived from these by the node (SELECT only).
    let done = sqlx::query(
        "UPDATE database_credentials SET grants = $3 WHERE database_id = $1 AND project_id = $2 \
          AND role !~ '_preview$'",
    )
    .bind(database_id)
    .bind(project_id)
    .bind(grants)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

// ------------------------------------------------------------------ sessions (temporary logins)

#[derive(Clone, Debug, FromRow)]
pub struct SessionRow {
    pub id: Uuid,
    pub login: String,
    pub role: String,
    pub created_by_type: String,
    pub created_by_id: Option<Uuid>,
    pub created_by_name: String,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

pub async fn list_sessions(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<Vec<SessionRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, login, role, created_by_type, created_by_id, created_by_name, created_at, expires_at \
         FROM database_sessions WHERE database_id = $1 AND expires_at > now() ORDER BY id",
    )
    .bind(database_id)
    .fetch_all(db)
    .await
}

pub struct NewSession<'a> {
    pub id: Uuid,
    pub database_id: Uuid,
    pub login: &'a str,
    pub role: &'a str,
    pub keys: &'a ScramKeys,
    pub created_by: &'a Actor,
    pub ttl_s: i32,
}

pub async fn insert_session(db: impl PgExecutor<'_>, s: &NewSession<'_>) -> Result<SessionRow, sqlx::Error> {
    sqlx::query_as(
        "INSERT INTO database_sessions (id, database_id, login, role, iterations, salt, stored_key, server_key, \
                                        created_by_type, created_by_id, created_by_name, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now() + make_interval(secs => $12)) \
         RETURNING id, login, role, created_by_type, created_by_id, created_by_name, created_at, expires_at",
    )
    .bind(s.id)
    .bind(s.database_id)
    .bind(s.login)
    .bind(s.role)
    .bind(i32::try_from(s.keys.iterations).unwrap_or(4096))
    .bind(&s.keys.salt)
    .bind(s.keys.stored_key.as_slice())
    .bind(s.keys.server_key.as_slice())
    .bind(s.created_by.kind.as_str())
    .bind(s.created_by.id)
    .bind(&s.created_by.name)
    .bind(f64::from(s.ttl_s))
    .fetch_one(db)
    .await
}

pub async fn get_session(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    id: Uuid,
) -> Result<Option<SessionRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, login, role, created_by_type, created_by_id, created_by_name, created_at, expires_at \
         FROM database_sessions WHERE database_id = $1 AND id = $2 AND expires_at > now()",
    )
    .bind(database_id)
    .bind(id)
    .fetch_optional(db)
    .await
}

pub async fn delete_session(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    id: Uuid,
) -> Result<Option<SessionRow>, sqlx::Error> {
    sqlx::query_as(
        "DELETE FROM database_sessions WHERE database_id = $1 AND id = $2 AND expires_at > now() \
         RETURNING id, login, role, created_by_type, created_by_id, created_by_name, created_at, expires_at",
    )
    .bind(database_id)
    .bind(id)
    .fetch_optional(db)
    .await
}

pub async fn delete_sessions_of(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<u64, sqlx::Error> {
    let done =
        sqlx::query("DELETE FROM database_sessions WHERE database_id = $1").bind(database_id).execute(db).await?;
    Ok(done.rows_affected())
}

/// Drops expired temporary logins; returns how many.
pub async fn delete_expired_sessions(db: impl PgExecutor<'_>) -> Result<u64, sqlx::Error> {
    let done = sqlx::query("DELETE FROM database_sessions WHERE expires_at <= now()").execute(db).await?;
    Ok(done.rows_affected())
}

// ------------------------------------------------------------------ routes generation

/// Bumps the routes generation and queues the NOTIFY. Run in its own short
/// transaction after the changes committed ([`crate::db::routes::changed`],
/// the controller's pass): the single row would otherwise be held across
/// the callers' transactions and serialize them.
pub async fn bump_routes(conn: &mut PgConnection) -> Result<i64, sqlx::Error> {
    let generation: i64 = sqlx::query_scalar(
        "UPDATE fleet_state SET routes_generation = routes_generation + 1 RETURNING routes_generation",
    )
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query("SELECT pg_notify($1, $2)").bind(ROUTES_CHANNEL).bind(generation.to_string()).execute(conn).await?;
    Ok(generation)
}

pub async fn routes_generation(db: impl PgExecutor<'_>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT routes_generation FROM fleet_state").fetch_one(db).await
}

/// Whether the snapshot of the current generation carries `roles.platform`.
pub async fn routes_platform(db: impl PgExecutor<'_>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT routes_platform FROM fleet_state").fetch_one(db).await
}

/// The latest reported version of every DB router instance on a node that
/// is not removed (`None`: it has not reported yet).
pub async fn db_router_versions(db: impl PgExecutor<'_>, identity: &str) -> Result<Vec<Option<String>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT r.router_version FROM instances i \
         JOIN system_workloads w ON w.id = i.workload_id JOIN nodes n ON n.id = i.node_id \
         LEFT JOIN router_reports r ON r.instance_id = i.id \
         WHERE w.spec->>'identity' = $1 AND n.status <> 'removed'",
    )
    .bind(identity)
    .fetch_all(db)
    .await
}

/// Whether every router that an app could be led to has its port for connections with TLS open.
pub async fn routers_have_tls(db: impl PgExecutor<'_>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(bool_and(COALESCE(r.pg_tls, false)), false) FROM instances i \
         JOIN system_workloads w ON w.id = i.workload_id AND w.spec->>'identity' = 'db-router' \
         JOIN nodes n ON n.id = i.node_id AND n.status <> 'removed' AND n.health <> 'down' \
         LEFT JOIN router_reports r ON r.instance_id = i.id",
    )
    .fetch_one(db)
    .await
}

/// The names that the project of an environment has for the port of its database.
pub async fn names_of_the_port(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT n.key FROM databases d, jsonb_each_text(d.names) n \
         WHERE d.environment_id = $1 AND d.status <> 'deleting' AND n.value = 'port'",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// The latest version one router instance reported.
pub async fn router_version(db: impl PgExecutor<'_>, instance_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT router_version FROM router_reports WHERE instance_id = $1")
        .bind(instance_id)
        .fetch_optional(db)
        .await
}

/// Sets the `platform` gate; when it changes, the routes generation is
/// bumped in the same statement (returned), so routers see the change.
pub async fn set_routes_platform(conn: &mut PgConnection, platform: bool) -> Result<Option<i64>, sqlx::Error> {
    let generation: Option<i64> = sqlx::query_scalar(
        "UPDATE fleet_state SET routes_platform = $1, routes_generation = routes_generation + 1 \
         WHERE routes_platform IS DISTINCT FROM $1 RETURNING routes_generation",
    )
    .bind(platform)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(generation) = generation {
        sqlx::query("SELECT pg_notify($1, $2)").bind(ROUTES_CHANNEL).bind(generation.to_string()).execute(conn).await?;
    }
    Ok(generation)
}

/// Whether the snapshot of the current generation carries the Data API's two roles and `pool.data`.
pub async fn routes_data(db: impl PgExecutor<'_>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT routes_data FROM fleet_state").fetch_one(db).await
}

/// Sets the Data API gate; when it changes, the routes generation is bumped in the same statement
/// (returned), so routers see the change.
pub async fn set_routes_data(conn: &mut PgConnection, data: bool) -> Result<Option<i64>, sqlx::Error> {
    let generation: Option<i64> = sqlx::query_scalar(
        "UPDATE fleet_state SET routes_data = $1, routes_generation = routes_generation + 1 \
         WHERE routes_data IS DISTINCT FROM $1 RETURNING routes_generation",
    )
    .bind(data)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(generation) = generation {
        sqlx::query("SELECT pg_notify($1, $2)").bind(ROUTES_CHANNEL).bind(generation.to_string()).execute(conn).await?;
    }
    Ok(generation)
}

pub async fn scram_mock(db: impl PgExecutor<'_>) -> Result<Option<(String, Vec<u8>)>, sqlx::Error> {
    let row: (Option<String>, Option<Vec<u8>>) =
        sqlx::query_as("SELECT scram_mock_key_id, scram_mock_sealed FROM fleet_state").fetch_one(db).await?;
    Ok(row.0.zip(row.1))
}

/// Stores the SCRAM mock secret unless another replica was first.
pub async fn init_scram_mock(db: impl PgExecutor<'_>, sealed: &Sealed) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE fleet_state SET scram_mock_key_id = $1, scram_mock_sealed = $2 WHERE scram_mock_key_id IS NULL")
        .bind(&sealed.key_id)
        .bind(&sealed.blob)
        .execute(db)
        .await
        .map(|_| ())
}

// ------------------------------------------------------------------ routes snapshot

/// One row per (database, credential) for the routes snapshot, ordered by
/// database: read as a stream so the snapshot is written while rows arrive.
#[derive(FromRow)]
pub struct RouteRow {
    pub id: Uuid,
    #[sqlx(rename = "ref")]
    pub db_ref: String,
    pub kind: String,
    pub status: String,
    pub tier: String,
    pub instance_id: Option<Uuid>,
    pub node_id: Option<Uuid>,
    pub address: Option<String>,
    pub overlay_address: Option<String>,
    pub role: Option<String>,
    pub client_key_key_id: Option<String>,
    pub client_key_sealed: Option<Vec<u8>>,
    pub iterations: Option<i32>,
    pub salt: Option<Vec<u8>>,
    pub stored_key: Option<Vec<u8>>,
    pub server_key: Option<Vec<u8>>,
    /// During a rotation (until `previous_until`, read at build time).
    pub previous_client_key_key_id: Option<String>,
    pub previous_client_key_sealed: Option<Vec<u8>>,
    pub previous_stored_key: Option<Vec<u8>>,
    pub previous_server_key: Option<Vec<u8>>,
    pub previous_until: Option<OffsetDateTime>,
    pub traffic: Option<Value>,
    /// The serving node's CPUs, and `max_connections` of the running server as its agent
    /// reported it: a self-hosted database's pool follows them (`crate::limits::database_pool`).
    pub node_cpu_millis: Option<i64>,
    pub running_max_connections: Option<i64>,
}

pub fn route_rows(conn: &mut PgConnection) -> BoxStream<'_, Result<RouteRow, sqlx::Error>> {
    sqlx::query_as(
        "SELECT d.id, d.ref, d.kind, \
                CASE WHEN d.status = 'ready' AND i.state = 'sleeping' THEN 'sleeping' ELSE d.status END AS status, \
                d.tier, d.instance_id, i.node_id, i.address, n.overlay_address, \
                c.role, c.client_key_key_id, c.client_key_sealed, c.iterations, c.salt, c.stored_key, c.server_key, \
                p.client_key_key_id AS previous_client_key_key_id, p.client_key_sealed AS previous_client_key_sealed, \
                p.stored_key AS previous_stored_key, p.server_key AS previous_server_key, \
                p.until AS previous_until, d.traffic, n.cpu_millis AS node_cpu_millis, \
                (i.postgres->>'max_connections')::bigint AS running_max_connections \
         FROM databases d LEFT JOIN instances i ON i.id = d.instance_id LEFT JOIN nodes n ON n.id = i.node_id \
         LEFT JOIN database_credentials c ON c.database_id = d.id \
         LEFT JOIN LATERAL (SELECT c.previous_client_key_key_id AS client_key_key_id, \
                                   c.previous_client_key_sealed AS client_key_sealed, \
                                   c.previous_stored_key AS stored_key, c.previous_server_key AS server_key, \
                                   c.previous_until AS until \
                            WHERE c.previous_until > now()) p ON true \
         WHERE d.status <> 'deleting' \
           AND NOT EXISTS (SELECT 1 FROM workspaces w WHERE w.id = d.workspace_id AND w.status = 'pending_deletion') \
         ORDER BY d.id, c.role",
    )
    .fetch(conn)
}

#[derive(FromRow)]
pub struct RouteSessionRow {
    pub database_id: Uuid,
    pub login: String,
    pub role: String,
    pub iterations: i32,
    pub salt: Vec<u8>,
    pub stored_key: Vec<u8>,
    pub server_key: Vec<u8>,
    pub expires_at: OffsetDateTime,
}

pub async fn route_sessions(conn: &mut PgConnection) -> Result<Vec<RouteSessionRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT database_id, login, role, iterations, salt, stored_key, server_key, expires_at \
         FROM database_sessions WHERE expires_at > now() ORDER BY database_id, login",
    )
    .fetch_all(conn)
    .await
}

// ------------------------------------------------------------------ routers

/// The generation of an instance (`i`) that serves: the reported one when it runs. Until then the
/// one before it does, which its agent stops only after the new one has run for a moment.
macro_rules! serving_generation {
    () => {
        "coalesce(i.state_generation, 0) - (i.state <> 'running')::int"
    };
}

/// The `control` listener of a node with a DB router that serves.
#[derive(Clone, Debug, FromRow)]
pub struct RouterEndpoint {
    /// Newest first. While a router is replaced there are two: both listen on the port
    /// (`SO_REUSEPORT`), and either may answer.
    pub instance_ids: Vec<Uuid>,
    /// Of each instance, the generation that serves.
    pub generations: Vec<i64>,
    pub advertise_address: String,
}

impl RouterEndpoint {
    pub fn generation(&self, instance: Uuid) -> Option<i64> {
        self.instance_ids.iter().zip(&self.generations).find(|(id, _)| **id == instance).map(|(_, g)| *g)
    }
}

/// An instance with an earlier generation serves also while the new one is on its way.
pub async fn serving_routers(db: impl PgExecutor<'_>) -> Result<Vec<RouterEndpoint>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT array_agg(i.id ORDER BY i.id DESC) AS instance_ids, array_agg((",
        serving_generation!(),
        ")::bigint ORDER BY i.id DESC) AS generations, n.advertise_address FROM instances i \
         JOIN system_workloads w ON w.id = i.workload_id JOIN nodes n ON n.id = i.node_id \
         WHERE w.spec->>'identity' = 'db-router' AND n.status <> 'removed' AND n.health IN ('healthy', 'suspect') \
         GROUP BY n.id HAVING bool_or(i.state = 'running' OR i.created_at < i.generation_since) ORDER BY n.id",
    ))
    .fetch_all(db)
    .await
}

/// Those of these instances that are still placed, each with the generation that serves.
pub async fn serving_generations(db: impl PgExecutor<'_>, instances: &[Uuid]) -> Result<Vec<(Uuid, i64)>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT i.id, (", serving_generation!(), ")::bigint FROM instances i WHERE i.id = ANY($1)"))
        .bind(instances)
        .fetch_all(db)
        .await
}

/// Overlay addresses (`/32`) of nodes with a placed DB router (`ingress_from`).
pub async fn router_overlay_addresses(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT n.overlay_address || '/32' FROM instances i \
         JOIN system_workloads w ON w.id = i.workload_id JOIN nodes n ON n.id = i.node_id \
         WHERE w.spec->>'identity' = 'db-router' AND n.status <> 'removed' ORDER BY 1",
    )
    .fetch_all(db)
    .await
}

/// CPU and memory placed per node (containers and databases).
pub async fn node_usage(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, i64, i64)>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT node_id, sum(cpu_millis)::bigint, sum(memory_bytes)::bigint FROM ",
        placed_instances!(),
        " i GROUP BY node_id"
    ))
    .fetch_all(db)
    .await
}

/// The CPU architecture each node reported when it joined (`x86_64`,
/// `aarch64`); nodes that did not report one are left out.
pub async fn node_arches(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as("SELECT id, arch FROM nodes WHERE arch IS NOT NULL").fetch_all(db).await
}

/// Nodes whose reported disk is at [`crate::repo::fleet::DISK_FULL`] or
/// more: no new database there (blog #10). With how full it is in percent,
/// rounded up as `df` does.
pub async fn disk_full_nodes(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, i32)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, ceil(100 * used / size)::int FROM (SELECT id, (usage->>'disk_bytes_used')::numeric AS used, \
                NULLIF((usage->>'disk_bytes_used')::numeric + (usage->>'disk_bytes_available')::numeric, 0) AS size \
             FROM nodes WHERE status <> 'removed') disks \
          WHERE used >= $1 * size",
    )
    .bind(crate::repo::fleet::DISK_FULL)
    .fetch_all(db)
    .await
}

/// Nodes with postgres instances.
pub async fn postgres_nodes(db: impl PgExecutor<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT DISTINCT node_id FROM instances WHERE kind = 'postgres' ORDER BY node_id")
        .fetch_all(db)
        .await
}

/// Sets `ingress_from` in every postgres spec that differs; returns the
/// nodes whose instances changed (their rows must be locked).
pub async fn set_all_ingress(conn: &mut PgConnection, ingress: &[String]) -> Result<Vec<Uuid>, sqlx::Error> {
    let value = serde_json::to_value(ingress).unwrap_or(Value::Array(Vec::new()));
    sqlx::query_scalar(
        "WITH u AS (UPDATE instances SET spec = jsonb_set(spec, '{ingress_from}', $1), \
                           generation = generation + 1, generation_since = now() \
                    WHERE kind = 'postgres' AND spec->'ingress_from' IS DISTINCT FROM $1 RETURNING node_id) \
         SELECT DISTINCT node_id FROM u ORDER BY node_id",
    )
    .bind(value)
    .fetch_all(conn)
    .await
}

pub async fn stored_ingress(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT db_ingress FROM fleet_state").fetch_one(db).await
}

pub async fn set_stored_ingress(db: impl PgExecutor<'_>, ingress: &[String]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE fleet_state SET db_ingress = $1").bind(ingress).execute(db).await.map(|_| ())
}

/// Identity of an instance's workload and its node (service certificates).
pub async fn instance_identity(
    db: impl PgExecutor<'_>,
    instance_id: Uuid,
) -> Result<Option<(Uuid, Option<String>, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.node_id, w.spec->>'identity', n.status FROM instances i \
         JOIN system_workloads w ON w.id = i.workload_id JOIN nodes n ON n.id = i.node_id WHERE i.id = $1",
    )
    .bind(instance_id)
    .fetch_optional(db)
    .await
}

pub struct RouterStat<'a> {
    pub db_ref: &'a str,
    pub clients: i32,
    pub server_connections: i32,
    pub waiting: i32,
    pub wakes: i32,
    pub p50: Option<i32>,
    pub p95: Option<i32>,
    pub max: Option<i32>,
    pub errors: i32,
    /// #42: `{count, p50_ms, p99_ms, p999_ms, max_ms}`.
    pub transactions: Option<Value>,
    pub queue_wait: Option<Value>,
    pub bytes_to_client: i64,
    /// #37: `{rejected, warned, denied}`.
    pub traffic: Option<Value>,
}

/// Returns whether this version is news of this instance: its first report, or another version.
pub async fn record_router_report(
    conn: &mut PgConnection,
    instance_id: Uuid,
    node_id: Uuid,
    version: &str,
    pg_tls: bool,
    stats: &[RouterStat<'_>],
) -> Result<bool, sqlx::Error> {
    let new_version: bool = sqlx::query_scalar(
        "WITH before AS (SELECT router_version FROM router_reports WHERE instance_id = $1) \
         INSERT INTO router_reports (instance_id, node_id, router_version, databases, pg_tls) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (instance_id) DO UPDATE SET node_id = EXCLUDED.node_id, \
           router_version = EXCLUDED.router_version, databases = EXCLUDED.databases, pg_tls = EXCLUDED.pg_tls, \
           reported_at = now() \
         RETURNING router_version IS DISTINCT FROM (SELECT b.router_version FROM before b)",
    )
    .bind(instance_id)
    .bind(node_id)
    .bind(version)
    .bind(i32::try_from(stats.len()).unwrap_or(i32::MAX))
    .bind(pg_tls)
    .fetch_one(&mut *conn)
    .await?;
    if stats.is_empty() {
        return Ok(new_version);
    }
    let refs: Vec<&str> = stats.iter().map(|s| s.db_ref).collect();
    let col = |f: fn(&RouterStat<'_>) -> i32| stats.iter().map(f).collect::<Vec<i32>>();
    let opt = |f: fn(&RouterStat<'_>) -> Option<i32>| stats.iter().map(f).collect::<Vec<Option<i32>>>();
    sqlx::query(
        "INSERT INTO database_router_stats (database_id, router_instance_id, reported_at, clients, \
                                            server_connections, waiting, wakes, wake_p50_ms, wake_p95_ms, \
                                            wake_max_ms, errors, transactions, queue_wait, bytes_to_client, traffic) \
         SELECT d.id, $1, now(), r.clients, r.server_connections, r.waiting, r.wakes, r.p50, r.p95, r.max, r.errors, \
                r.transactions, r.queue_wait, r.bytes_to_client, r.traffic \
         FROM UNNEST($2::text[], $3::int[], $4::int[], $5::int[], $6::int[], $7::int[], $8::int[], $9::int[], \
                     $10::int[], $11::jsonb[], $12::jsonb[], $13::bigint[], $14::jsonb[]) \
              AS r(ref, clients, server_connections, waiting, wakes, p50, p95, max, errors, transactions, queue_wait, \
                   bytes_to_client, traffic) \
         JOIN databases d ON d.ref = r.ref \
         ON CONFLICT (database_id, router_instance_id) DO UPDATE SET reported_at = now(), \
           clients = EXCLUDED.clients, server_connections = EXCLUDED.server_connections, \
           waiting = EXCLUDED.waiting, wakes = EXCLUDED.wakes, wake_p50_ms = EXCLUDED.wake_p50_ms, \
           wake_p95_ms = EXCLUDED.wake_p95_ms, wake_max_ms = EXCLUDED.wake_max_ms, errors = EXCLUDED.errors, \
           transactions = EXCLUDED.transactions, queue_wait = EXCLUDED.queue_wait, \
           bytes_to_client = EXCLUDED.bytes_to_client, traffic = EXCLUDED.traffic",
    )
    .bind(instance_id)
    .bind(&refs)
    .bind(col(|s| s.clients))
    .bind(col(|s| s.server_connections))
    .bind(col(|s| s.waiting))
    .bind(col(|s| s.wakes))
    .bind(opt(|s| s.p50))
    .bind(opt(|s| s.p95))
    .bind(opt(|s| s.max))
    .bind(col(|s| s.errors))
    .bind(stats.iter().map(|s| s.transactions.clone()).collect::<Vec<Option<Value>>>())
    .bind(stats.iter().map(|s| s.queue_wait.clone()).collect::<Vec<Option<Value>>>())
    .bind(stats.iter().map(|s| s.bytes_to_client).collect::<Vec<i64>>())
    .bind(stats.iter().map(|s| s.traffic.clone()).collect::<Vec<Option<Value>>>())
    .execute(conn)
    .await?;
    Ok(new_version)
}

// ------------------------------------------------------------------ instances and volumes

#[derive(Clone, Debug, FromRow)]
pub struct DbInstanceRow {
    pub id: Uuid,
    pub node_id: Uuid,
    pub volume_id: Uuid,
    pub generation: i64,
    pub desired_state: String,
    pub state: String,
    pub state_generation: Option<i64>,
    pub message: Option<String>,
    pub address: Option<String>,
    pub spec: Value,
    pub postgres: Option<Value>,
    pub created_at: OffsetDateTime,
    pub generation_since: OffsetDateTime,
}

/// The databases with an instance on a node.
pub async fn on_node(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT database_id FROM instances WHERE node_id = $1 AND database_id IS NOT NULL ORDER BY 1",
    )
    .bind(node_id)
    .fetch_all(db)
    .await
}

/// Databases with an instance whose spec backs up somewhere else than `place` (`db::spec::place`;
/// `None`: nowhere) under `databases_prefix`.
pub async fn backed_up_elsewhere(
    db: impl PgExecutor<'_>,
    place: Option<&Value>,
    databases_prefix: &str,
    limit: i64,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT d.id FROM databases d WHERE d.status <> 'deleting' AND EXISTS (\
           SELECT 1 FROM instances i WHERE i.database_id = d.id AND i.spec #> '{backup,storage}' IS DISTINCT FROM \
             $1::jsonb || jsonb_build_object('prefix', $2 || d.id::text || '/')) \
         ORDER BY d.id LIMIT $3",
    )
    .bind(place)
    .bind(databases_prefix)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// A database with backups in the storage that a bucket replaced on this server.
#[derive(Debug, FromRow)]
pub struct BackedUpHere {
    pub id: Uuid,
    /// Deleted for good.
    pub purged: bool,
    /// Its first backup in the bucket.
    pub first: Option<String>,
    pub first_at: Option<OffsetDateTime>,
}

/// What is known of the databases `held`; one that nobody here knows is not among them.
pub async fn backed_up_here(db: impl PgExecutor<'_>, held: &[Uuid]) -> Result<Vec<BackedUpHere>, sqlx::Error> {
    sqlx::query_as(
        "SELECT h.id, d.id IS NULL AS purged, b.name AS first, b.finished_at AS first_at \
           FROM UNNEST($1) AS h(id) LEFT JOIN databases d ON d.id = h.id LEFT JOIN LATERAL ( \
             SELECT name, finished_at FROM database_backups \
              WHERE database_id = d.id AND started_at >= d.backup_since ORDER BY finished_at LIMIT 1) b ON true \
          WHERE d.id IS NOT NULL OR EXISTS (SELECT 1 FROM audit_events a WHERE a.workspace_id IS NULL \
                  AND a.action = 'database.purged' AND a.resource_id = h.id::text)",
    )
    .bind(held)
    .fetch_all(db)
    .await
}

/// Its backups go to another place from now on.
pub async fn backup_place_changed(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET backup_since = now() WHERE id = $1").bind(id).execute(db).await?;
    Ok(())
}

pub async fn instances_of(conn: &mut PgConnection, database_id: Uuid) -> Result<Vec<DbInstanceRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, node_id, volume_id, generation, desired_state, state, state_generation, message, address, spec, \
                postgres, created_at, generation_since \
         FROM instances WHERE database_id = $1 ORDER BY id",
    )
    .bind(database_id)
    .fetch_all(conn)
    .await
}

pub struct NewDbInstance<'a> {
    pub id: Uuid,
    pub database_id: Uuid,
    pub node_id: Uuid,
    pub volume_id: Uuid,
    pub spec: &'a Value,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub quota_bytes: i64,
}

/// Creates the volume and the instance (node rows must be locked).
pub async fn insert_instance(conn: &mut PgConnection, i: &NewDbInstance<'_>) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO volumes (id, database_id, node_id, instance_id, quota_bytes) VALUES ($1, $2, $3, $4, $5)")
        .bind(i.volume_id)
        .bind(i.database_id)
        .bind(i.node_id)
        .bind(i.id)
        .bind(i.quota_bytes)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO instances (id, workload_id, database_id, volume_id, node_id, kind, generation, spec, \
                                cpu_millis, memory_bytes) \
         VALUES ($1, NULL, $2, $3, $4, 'postgres', 1, $5, $6, $7)",
    )
    .bind(i.id)
    .bind(i.database_id)
    .bind(i.volume_id)
    .bind(i.node_id)
    .bind(i.spec)
    .bind(i.cpu_millis)
    .bind(i.memory_bytes)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Removes an instance (its node must be locked): the volume is released
/// and deleted after `keep_volume_h` hours; open operations on it fail.
pub async fn remove_instance(conn: &mut PgConnection, id: Uuid, keep_volume_h: i32) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE operations SET state = 'failed', message = 'instance removed', updated_at = now(), \
                completed_at = now(), handled_at = now() \
         WHERE state IN ('pending', 'running') AND params->>'instance_id' = $1::text",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM instances WHERE id = $1").bind(id).execute(&mut *conn).await?;
    sqlx::query(
        "UPDATE volumes SET instance_id = NULL, status = 'released', \
                delete_after = now() + make_interval(hours => $2) \
         WHERE instance_id = $1 AND status = 'attached'",
    )
    .bind(id)
    .bind(keep_volume_h)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Replaces an instance's spec (bumping its generation when it changed).
pub async fn set_instance_spec(
    conn: &mut PgConnection,
    id: Uuid,
    spec: &Value,
    cpu_millis: i64,
    memory_bytes: i64,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE instances SET spec = $2, cpu_millis = $3, memory_bytes = $4, generation = generation + 1, \
                generation_since = now() \
         WHERE id = $1 AND (spec IS DISTINCT FROM $2 OR cpu_millis <> $3 OR memory_bytes <> $4)",
    )
    .bind(id)
    .bind(spec)
    .bind(cpu_millis)
    .bind(memory_bytes)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn set_desired_state(conn: &mut PgConnection, id: Uuid, desired: &str) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE instances SET desired_state = $2, generation = generation + 1, generation_since = now() \
         WHERE id = $1 AND desired_state <> $2",
    )
    .bind(id)
    .bind(desired)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Volumes released long enough ago, on nodes that still exist.
pub async fn volumes_due(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT v.id, v.node_id FROM volumes v JOIN nodes n ON n.id = v.node_id \
         WHERE v.status = 'released' AND v.delete_after <= now() AND n.status <> 'removed' \
         ORDER BY v.delete_after LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

pub async fn set_volume_deleting(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE volumes SET status = 'deleting', delete_after = now() WHERE id = $1 AND status = 'released'")
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn volume_deleted(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM volumes WHERE id = $1 AND instance_id IS NULL").bind(id).execute(db).await.map(|_| ())
}

pub async fn volume_delete_failed(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE volumes SET status = 'released', delete_after = now() + interval '1 hour' \
         WHERE id = $1 AND status = 'deleting'",
    )
    .bind(id)
    .execute(db)
    .await
    .map(|_| ())
}

pub struct VolumeReport<'a> {
    pub id: Uuid,
    pub driver: &'a str,
    pub bytes_used: i64,
}

/// Usage of the node's own volumes (from agent reports).
pub async fn record_volume_reports(
    conn: &mut PgConnection,
    node_id: Uuid,
    reports: &[VolumeReport<'_>],
) -> Result<(), sqlx::Error> {
    if reports.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = reports.iter().map(|r| r.id).collect();
    let drivers: Vec<&str> = reports.iter().map(|r| r.driver).collect();
    let used: Vec<i64> = reports.iter().map(|r| r.bytes_used).collect();
    sqlx::query(
        "UPDATE volumes v SET driver = r.driver, bytes_used = r.bytes_used, reported_at = now() \
         FROM UNNEST($2::uuid[], $3::text[], $4::bigint[]) AS r(id, driver, bytes_used) \
         WHERE v.id = r.id AND v.node_id = $1",
    )
    .bind(node_id)
    .bind(&ids)
    .bind(&drivers)
    .bind(&used)
    .execute(conn)
    .await
    .map(|_| ())
}

// ------------------------------------------------------------------ reported postgres state and backups

pub struct PostgresReport<'a> {
    pub instance_id: Uuid,
    pub postgres: &'a Value,
}

/// What changed in a postgres report block that the control plane acts on.
#[derive(Debug, Clone, Copy, FromRow)]
pub struct ReportChange {
    pub instance_id: Uuid,
    pub oom_before: i64,
    pub oom_after: i64,
    pub retention_before: i64,
    pub retention_after: i64,
    pub crash_before: bool,
    pub crash_after: bool,
    pub disk_high_before: bool,
    pub disk_high_after: bool,
    pub disk_full_before: bool,
    pub disk_full_after: bool,
    /// `max_connections` of the running server: a change moves the database's route pool.
    pub max_connections_before: Option<i64>,
    pub max_connections_after: Option<i64>,
    /// One of the apps in it came, went, or is now ready or not.
    pub apps_changed: bool,
}

/// Stores each postgres instance's report block. Returns, for every block
/// that changed, the counters the control plane raises events on (OOM kills,
/// consecutive retention failures) before and after.
pub async fn record_postgres_reports(
    conn: &mut PgConnection,
    node_id: Uuid,
    reports: &[PostgresReport<'_>],
) -> Result<Vec<ReportChange>, sqlx::Error> {
    if reports.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = reports.iter().map(|r| r.instance_id).collect();
    let blocks: Vec<&Value> = reports.iter().map(|r| r.postgres).collect();
    sqlx::query_as(
        "UPDATE instances i SET postgres = r.postgres \
         FROM UNNEST($2::uuid[], $3::jsonb[]) AS r(id, postgres) \
         WHERE i.id = r.id AND i.node_id = $1 AND i.kind = 'postgres' AND i.postgres IS DISTINCT FROM r.postgres \
         RETURNING new.id AS instance_id, \
                   COALESCE((old.postgres->>'oom_kills')::bigint, 0) AS oom_before, \
                   COALESCE((new.postgres->>'oom_kills')::bigint, 0) AS oom_after, \
                   COALESCE((old.postgres->>'retention_failures')::bigint, 0) AS retention_before, \
                   COALESCE((new.postgres->>'retention_failures')::bigint, 0) AS retention_after, \
                   COALESCE((old.postgres->>'crash_loop')::boolean, false) AS crash_before, \
                   COALESCE((new.postgres->>'crash_loop')::boolean, false) AS crash_after, \
                   COALESCE((old.postgres->>'disk_high')::boolean, false) AS disk_high_before, \
                   COALESCE((new.postgres->>'disk_high')::boolean, false) AS disk_high_after, \
                   COALESCE((old.postgres->>'disk_full')::boolean, false) AS disk_full_before, \
                   COALESCE((new.postgres->>'disk_full')::boolean, false) AS disk_full_after, \
                   (old.postgres->>'max_connections')::bigint AS max_connections_before, \
                   (new.postgres->>'max_connections')::bigint AS max_connections_after, \
                   jsonb_path_query_array(old.postgres, '$.apps[*].state') \
                     IS DISTINCT FROM jsonb_path_query_array(new.postgres, '$.apps[*].state') AS apps_changed",
    )
    .bind(node_id)
    .bind(&ids)
    .bind(&blocks)
    .fetch_all(conn)
    .await
}

/// The database an instance serves: (id, workspace, project, ref).
pub async fn served_by(
    db: impl PgExecutor<'_>,
    instance_id: Uuid,
) -> Result<Option<(Uuid, Option<Uuid>, Option<Uuid>, String)>, sqlx::Error> {
    sqlx::query_as("SELECT id, workspace_id, project_id, ref FROM databases WHERE instance_id = $1")
        .bind(instance_id)
        .fetch_optional(db)
        .await
}

pub struct BackupEntry<'a> {
    pub instance_id: Uuid,
    pub name: &'a str,
    pub started_at: OffsetDateTime,
    pub finished_at: OffsetDateTime,
    pub size_bytes: i64,
}

/// Replaces the backup catalogues of the databases served by `instances`
/// (on `node_id`) with what they reported, in one statement. Instances that
/// serve no database (a restore target, a stopped source) are ignored;
/// unchanged rows are not rewritten. Returns whether a database made from
/// another's backups now has its first of its own.
pub async fn replace_backups(
    conn: &mut PgConnection,
    node_id: Uuid,
    instances: &[Uuid],
    backups: &[BackupEntry<'_>],
) -> Result<bool, sqlx::Error> {
    if instances.is_empty() {
        return Ok(false);
    }
    let owners: Vec<Uuid> = backups.iter().map(|b| b.instance_id).collect();
    let names: Vec<&str> = backups.iter().map(|b| b.name).collect();
    let started: Vec<OffsetDateTime> = backups.iter().map(|b| b.started_at).collect();
    let finished: Vec<OffsetDateTime> = backups.iter().map(|b| b.finished_at).collect();
    let sizes: Vec<i64> = backups.iter().map(|b| b.size_bytes).collect();
    sqlx::query_scalar(
        "WITH d AS (SELECT d.id AS database_id, i.id AS instance_id, \
                           i.spec#>>'{init,from_prefix}' NOT LIKE '%' || d.id || '/' AS from_another \
                      FROM databases d \
                    JOIN instances i ON i.id = d.instance_id WHERE i.id = ANY($1) AND i.node_id = $2), \
              r AS (SELECT * FROM UNNEST($3::uuid[], $4::text[], $5::timestamptz[], $6::timestamptz[], $7::bigint[]) \
                    AS t(instance_id, name, started_at, finished_at, size_bytes)), \
              gone AS (DELETE FROM database_backups b USING d WHERE b.database_id = d.database_id \
                       AND NOT EXISTS (SELECT 1 FROM r WHERE r.instance_id = d.instance_id AND r.name = b.name)), \
              kept AS (INSERT INTO database_backups AS b (database_id, name, started_at, finished_at, size_bytes) \
                       SELECT d.database_id, r.name, r.started_at, r.finished_at, r.size_bytes \
                         FROM r JOIN d USING (instance_id) \
                       ON CONFLICT (database_id, name) DO UPDATE SET started_at = EXCLUDED.started_at, \
                         finished_at = EXCLUDED.finished_at, size_bytes = EXCLUDED.size_bytes \
                       WHERE (b.started_at, b.finished_at, b.size_bytes) \
                         IS DISTINCT FROM (EXCLUDED.started_at, EXCLUDED.finished_at, EXCLUDED.size_bytes)) \
         SELECT EXISTS (SELECT 1 FROM r JOIN d USING (instance_id) WHERE d.from_another \
                           AND NOT EXISTS (SELECT 1 FROM database_backups b WHERE b.database_id = d.database_id))",
    )
    .bind(instances)
    .bind(node_id)
    .bind(&owners)
    .bind(&names)
    .bind(&started)
    .bind(&finished)
    .bind(&sizes)
    .fetch_one(conn)
    .await
}

#[derive(Clone, Debug, FromRow)]
pub struct BackupRow {
    pub name: String,
    pub started_at: OffsetDateTime,
    pub finished_at: OffsetDateTime,
    pub size_bytes: i64,
}

pub async fn backups(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<Vec<BackupRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT name, started_at, finished_at, size_bytes FROM database_backups WHERE database_id = $1 \
         ORDER BY started_at DESC",
    )
    .bind(database_id)
    .fetch_all(db)
    .await
}

// ------------------------------------------------------------------ operations

/// Queues a database operation on `node_id` (node locked by the caller);
/// `false` if one of the same kind is already open for the database/volume.
#[allow(clippy::too_many_arguments)]
pub async fn insert_operation(
    conn: &mut PgConnection,
    node_id: Uuid,
    database_id: Option<Uuid>,
    volume_id: Option<Uuid>,
    kind: &str,
    params: &Value,
    by: &Actor,
    deadline_s: i64,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO operations (id, node_id, instance_id, kind, params, deadline, created_by_type, created_by_id, \
                                 created_by_name, database_id, volume_id) \
         VALUES ($1, $2, ($5->>'instance_id')::uuid, $3, $5, now() + make_interval(secs => $6), $7, $8, $9, $4, $10) \
         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(node_id)
    .bind(kind)
    .bind(database_id)
    .bind(params)
    .bind(deadline_s as f64)
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .bind(volume_id)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn open_operation(db: impl PgExecutor<'_>, database_id: Uuid, kind: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM operations WHERE database_id = $1 AND kind = $2 \
                        AND state IN ('pending', 'running'))",
    )
    .bind(database_id)
    .bind(kind)
    .fetch_one(db)
    .await
}

#[derive(Clone, Debug, FromRow)]
pub struct FinishedOperation {
    pub id: Uuid,
    pub kind: String,
    pub state: String,
    pub database_id: Option<Uuid>,
    pub volume_id: Option<Uuid>,
    pub params: Value,
    pub message: Option<String>,
}

/// Final results the database controller has not acted on yet (only the
/// controller, under the scheduler lock, reads and marks them).
pub async fn unhandled_operations(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<FinishedOperation>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, kind, state, database_id, volume_id, params, message FROM operations \
         WHERE handled_at IS NULL AND state IN ('succeeded', 'failed') \
           AND kind NOT IN ('instance.restart', 'instance.run', 'image.prune', 'disks.backup', 'disks.restore', \
                            'disks.check') \
         ORDER BY id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

pub async fn mark_handled(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE operations SET handled_at = now() WHERE id = ANY($1)").bind(ids).execute(db).await.map(|_| ())
}

pub async fn record_system_migration(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    name: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO database_system_migrations (database_id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(database_id)
        .bind(name)
        .execute(db)
        .await
        .map(|_| ())
}

/// The database came back from its backups, which may end before a system
/// migration recorded here: all go out again, and each looks in the database
/// whether it is there.
pub async fn forget_system_migrations(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM database_system_migrations WHERE database_id = $1")
        .bind(database_id)
        .execute(db)
        .await
        .map(|_| ())
}

/// Ready databases with a running serving instance that miss a system
/// migration and have no open or recently failed one.
#[derive(Clone, Debug, FromRow)]
pub struct MigrationCandidate {
    pub id: Uuid,
    #[sqlx(try_from = "String")]
    pub kind: DatabaseKind,
    pub instance_id: Uuid,
    pub node_id: Uuid,
    /// The workspace has end-user sign-in enabled (Workspace DBs only).
    pub auth: bool,
    /// The instance was restored from backups.
    pub restored: bool,
    pub applied: Vec<String>,
}

/// Sleeping Workspace DBs of workspaces with sign-in on that still miss system
/// migrations (`auth_total` for such a database): the controller migrates
/// only running databases, so these wait for a wake. (workspace, ref).
pub async fn asleep_unmigrated_workspace_dbs(
    db: impl PgExecutor<'_>,
    auth_total: i64,
    limit: i64,
) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.workspace_id, d.ref FROM databases d JOIN instances i ON i.id = d.instance_id \
           JOIN nodes n ON n.id = i.node_id \
           JOIN workspace_auth a ON a.workspace_id = d.workspace_id AND a.enabled \
          WHERE d.kind = 'workspace' AND d.status = 'ready' AND d.op IS NULL AND i.state = 'sleeping' \
            AND n.health = 'healthy' \
            AND (SELECT count(*) FROM database_system_migrations m WHERE m.database_id = d.id) < $1 \
          ORDER BY d.id LIMIT $2",
    )
    .bind(auth_total)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Why a Workspace DB cannot serve sign-in yet, for the log: (ref, status,
/// instance state, system migrations applied).
pub async fn workspace_database_state(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
) -> Result<Option<(String, String, Option<String>, i64)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.ref, d.status, i.state, \
                (SELECT count(*) FROM database_system_migrations m WHERE m.database_id = d.id) \
           FROM databases d LEFT JOIN instances i ON i.id = d.instance_id \
          WHERE d.workspace_id = $1 AND d.kind = 'workspace' AND d.status <> 'deleting'",
    )
    .bind(workspace_id)
    .fetch_optional(db)
    .await
}

pub async fn migration_candidates(
    db: impl PgExecutor<'_>,
    project_total: i64,
    workspace_total: i64,
    auth_total: i64,
    limit: i64,
) -> Result<Vec<MigrationCandidate>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.kind, i.id AS instance_id, i.node_id, a.workspace_id IS NOT NULL AS auth, \
                COALESCE(i.spec->'init'->>'mode' = 'restore', false) AS restored, \
                COALESCE((SELECT array_agg(name ORDER BY name) FROM database_system_migrations m \
                          WHERE m.database_id = d.id), '{}') AS applied \
         FROM databases d JOIN instances i ON i.id = d.instance_id JOIN nodes n ON n.id = i.node_id \
         LEFT JOIN workspace_auth a ON a.workspace_id = d.workspace_id AND a.enabled AND d.kind = 'workspace' \
         WHERE d.status = 'ready' AND d.op IS NULL AND i.state = 'running' AND i.state_generation = i.generation \
           AND n.health = 'healthy' AND d.kind <> 'apps' \
           AND (SELECT count(*) FROM database_system_migrations m WHERE m.database_id = d.id) \
               < CASE WHEN d.kind <> 'workspace' THEN $1 WHEN a.workspace_id IS NOT NULL THEN $3 ELSE $2 END \
           AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.database_id = d.id \
                             AND o.kind = 'postgres.system_migration' \
                             AND (o.state IN ('pending', 'running') \
                                  OR (o.state = 'failed' AND o.completed_at > now() - interval '5 minutes'))) \
         ORDER BY d.id LIMIT $4",
    )
    .bind(project_total)
    .bind(workspace_total)
    .bind(auth_total)
    .bind(limit)
    .fetch_all(db)
    .await
}

// ------------------------------------------------------------------ controller candidates

/// Databases the controller can move forward now, after `after` in id
/// order: operations in flight,
/// nodes going away, and instances whose reported state is current (not
/// those still waiting for their node, so a burst of creations does not
/// make every pass revisit thousands of waiting databases).
pub async fn attention(db: impl PgExecutor<'_>, after: Option<Uuid>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT d.id FROM databases d \
         LEFT JOIN instances i ON i.id = d.instance_id LEFT JOIN nodes n ON n.id = i.node_id \
         WHERE d.status <> 'deleting' AND ($1::uuid IS NULL OR d.id > $1) AND ( \
             d.op IS NOT NULL OR d.status IN ('restoring', 'moving') \
             OR (d.status IN ('provisioning', 'ready') \
                 AND (i.id IS NULL OR n.health = 'down' OR n.status IN ('draining', 'removed'))) \
             OR (d.status = 'provisioning' AND i.state_generation = i.generation) \
             OR (d.status = 'ready' AND i.state = 'failed' AND i.state_generation = i.generation) \
             OR (d.status = 'failed' AND i.state IN ('running', 'sleeping') AND i.state_generation = i.generation \
                 AND (d.status_message IS NULL OR d.status_message = 'node_down' \
                      OR (d.kind = 'apps' AND d.status_message IN ('provision_failed', 'image_pull_failed')))) \
             OR (d.maintenance->>'reason' = 'node_lost' \
                 AND NOT coalesce((d.maintenance->>'started')::boolean, false))) \
         ORDER BY d.id LIMIT $2",
    )
    .bind(after)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Databases moving away from `node_id` (drains move one at a time).
pub async fn moving_from(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM databases d JOIN instances i ON i.id = d.instance_id \
         WHERE d.op = 'move' AND i.node_id = $1",
    )
    .bind(node_id)
    .fetch_one(db)
    .await
}

/// Every live database (spec refresh after the router set changed).
pub async fn all_live(db: impl PgExecutor<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM databases WHERE status <> 'deleting' ORDER BY id").fetch_all(db).await
}

/// Databases of an environment that are not being deleted.
pub async fn live_of_environment(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM databases WHERE environment_id = $1 AND status <> 'deleting' ORDER BY id")
        .bind(environment_id)
        .fetch_all(db)
        .await
}

// ------------------------------------------------------------------ unused free databases (#44)

/// Keeps the latest client connection the agents report, per database
/// (`connections > 0` counts as now): a move or restore does not reset it.
///
/// A report holds its node's row by now, and a change of a database holds the database's while it
/// waits for the node's (the lock order of migration 0004): a database that is being changed is
/// passed over, or the two would wait for each other. The next report brings its time again.
pub async fn record_client_activity(
    conn: &mut PgConnection,
    node_id: Uuid,
    activity: &[(Uuid, OffsetDateTime)],
) -> Result<(), sqlx::Error> {
    if activity.is_empty() {
        return Ok(());
    }
    let (ids, times): (Vec<Uuid>, Vec<OffsetDateTime>) = activity.iter().copied().unzip();
    sqlx::query(
        "WITH seen AS ( \
             SELECT d.id, a.at FROM unnest($1::uuid[], $2::timestamptz[]) AS a(instance_id, at) \
               JOIN instances i ON i.id = a.instance_id AND i.node_id = $3 \
               JOIN databases d ON d.id = i.database_id \
              WHERE a.at <= now() + interval '5 minutes' \
                AND (d.last_client_at IS NULL OR d.last_client_at < a.at) \
                FOR NO KEY UPDATE OF d SKIP LOCKED) \
         UPDATE databases d SET last_client_at = seen.at FROM seen WHERE d.id = seen.id",
    )
    .bind(&ids)
    .bind(&times)
    .bind(node_id)
    .execute(conn)
    .await
    .map(|_| ())
}

#[derive(Debug, FromRow)]
pub struct ReapCandidate {
    pub id: Uuid,
    #[sqlx(rename = "ref")]
    pub db_ref: String,
    pub workspace_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub last_client_at: Option<OffsetDateTime>,
}

/// Free project databases, ready and without a warning, that nobody used:
/// no client since `activity_since` for `unused_days`, or none for
/// `idle_days`.
pub async fn reap_candidates(
    db: impl PgExecutor<'_>,
    unused_days: i32,
    idle_days: i32,
    limit: i64,
) -> Result<Vec<ReapCandidate>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.ref, d.workspace_id, d.project_id, d.last_client_at FROM databases d \
          WHERE d.tier = 'free' AND d.kind = 'project' AND d.status = 'ready' AND d.op IS NULL \
            AND d.reap_at IS NULL AND d.instance_id IS NOT NULL \
            AND ((d.last_client_at IS NULL AND d.activity_since < now() - make_interval(days => $1)) \
                 OR d.last_client_at < now() - make_interval(days => $2)) \
          ORDER BY d.id LIMIT $3",
    )
    .bind(unused_days)
    .bind(idle_days)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Sets the warning's archive time once (`false`: the row changed meanwhile).
pub async fn set_reap_at(db: impl PgExecutor<'_>, id: Uuid, at: OffsetDateTime) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE databases SET reap_at = $2, updated_at = now() WHERE id = $1 AND reap_at IS NULL AND status = 'ready'",
    )
    .bind(id)
    .bind(at)
    .execute(db)
    .await
    .map(|r| r.rows_affected() == 1)
}

#[derive(Debug, FromRow)]
pub struct WarnedDatabase {
    pub id: Uuid,
    #[sqlx(rename = "ref")]
    pub db_ref: String,
    pub workspace_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub reap_at: OffsetDateTime,
    /// A client connected after the warning.
    pub used: bool,
}

/// Warned databases whose archive time has come or that a client used
/// since the warning (`grace_days` before `reap_at`).
pub async fn reap_due(
    db: impl PgExecutor<'_>,
    grace_days: i32,
    limit: i64,
) -> Result<Vec<WarnedDatabase>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.ref, d.workspace_id, d.project_id, d.reap_at, \
                COALESCE(d.last_client_at > d.reap_at - make_interval(days => $1), false) AS used \
           FROM databases d \
          WHERE d.reap_at IS NOT NULL AND d.status = 'ready' AND d.op IS NULL \
            AND (d.reap_at <= now() OR d.last_client_at > d.reap_at - make_interval(days => $1)) \
          ORDER BY d.reap_at LIMIT $2",
    )
    .bind(grace_days)
    .bind(limit)
    .fetch_all(db)
    .await
}

pub async fn clear_reap(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET reap_at = NULL, updated_at = now() WHERE id = $1")
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}

/// The archive is done: no instance, `archived`, the writer's architecture.
pub async fn set_archived(db: impl PgExecutor<'_>, id: Uuid, arch: Option<&str>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE databases SET status = 'archived', status_message = NULL, op = NULL, op_params = NULL, \
                op_started_at = NULL, instance_id = NULL, target_instance_id = NULL, reap_at = NULL, \
                archived_at = now(), archived_arch = COALESCE($2, archived_arch), updated_at = now() \
          WHERE id = $1",
    )
    .bind(id)
    .bind(arch)
    .execute(db)
    .await
    .map(|_| ())
}

/// Unarchived: running again, and its activity clock starts over (someone
/// asked for it: the full unused period before any new warning).
pub async fn set_unarchived(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE databases SET archived_at = NULL, activity_since = now(), last_client_at = NULL, updated_at = now() \
          WHERE id = $1",
    )
    .bind(id)
    .execute(db)
    .await
    .map(|_| ())
}

/// State of the newest `postgres.backup` of the database queued at or after
/// `since` (the archive's final backup).
pub async fn backup_state_since(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    since: OffsetDateTime,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT state FROM operations WHERE database_id = $1 AND kind = 'postgres.backup' AND created_at >= $2 \
          ORDER BY created_at DESC LIMIT 1",
    )
    .bind(database_id)
    .bind(since)
    .fetch_optional(db)
    .await
}

/// Owners of a workspace with their email (the archive warning).
pub async fn workspace_owner_emails(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT a.email FROM memberships m JOIN accounts a ON a.id = m.account_id \
          WHERE m.workspace_id = $1 AND m.role = 'owner' ORDER BY a.email LIMIT 20",
    )
    .bind(workspace_id)
    .fetch_all(db)
    .await
}

/// Sets or clears a database's maintenance window (#35).
pub async fn set_maintenance_window(
    db: impl PgExecutor<'_>,
    id: Uuid,
    window: Option<&Value>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET maintenance_window = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(window)
        .execute(db)
        .await?;
    Ok(())
}

/// Sets or clears a database's planned work (#35).
pub async fn set_maintenance(
    db: impl PgExecutor<'_>,
    id: Uuid,
    maintenance: Option<&Value>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET maintenance = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(maintenance)
        .execute(db)
        .await?;
    Ok(())
}

/// The image an image update moves a database to (#35).
pub async fn set_image(db: impl PgExecutor<'_>, id: Uuid, image: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET image = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(image)
        .execute(db)
        .await?;
    Ok(())
}

/// Databases with planned work not started yet (#35).
pub async fn maintenance_pending(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM databases \
          WHERE maintenance IS NOT NULL AND NOT coalesce((maintenance->>'started')::boolean, false) \
          ORDER BY id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Sets or clears a database's traffic-control rules (#37).
pub async fn set_traffic(db: impl PgExecutor<'_>, id: Uuid, traffic: Option<&Value>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET traffic = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(traffic)
        .execute(db)
        .await?;
    Ok(())
}

/// Audit events of a database that annotate its graphs (#34), oldest first.
pub async fn annotation_events(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    workspace_id: Option<Uuid>,
    actions: &[&str],
    since: OffsetDateTime,
    limit: i64,
) -> Result<Vec<(OffsetDateTime, String, Value)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT occurred_at, action, metadata FROM ( \
           SELECT occurred_at, action, metadata, id FROM audit_events \
            WHERE workspace_id IS NOT DISTINCT FROM $2 AND resource_type = 'database' AND resource_id = $1 \
              AND action = ANY($3) AND occurred_at >= $4 \
            ORDER BY id DESC LIMIT $5) e ORDER BY id",
    )
    .bind(database_id.to_string())
    .bind(workspace_id)
    .bind(actions)
    .bind(since)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Wakes of a database since `since` (#34), oldest first.
pub async fn wake_events(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    since: OffsetDateTime,
    limit: i64,
) -> Result<Vec<OffsetDateTime>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT at FROM (SELECT at FROM database_events WHERE database_id = $1 AND kind = 'wake' AND at >= $2 \
                         ORDER BY at DESC LIMIT $3) e ORDER BY at",
    )
    .bind(database_id)
    .bind(since)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Drops database events older than 30 days (#34).
pub async fn purge_database_events(db: impl PgExecutor<'_>) -> Result<u64, sqlx::Error> {
    sqlx::query("DELETE FROM database_events WHERE at < now() - interval '30 days'")
        .execute(db)
        .await
        .map(|r| r.rows_affected())
}

/// The next database a node-loss restore takes (#43): paid first, then free;
/// in each the workspace databases first, which every app's sign-ins wait for;
/// then the oldest.
pub async fn node_lost_next(db: impl PgExecutor<'_>) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM databases \
          WHERE maintenance->>'reason' = 'node_lost' AND NOT coalesce((maintenance->>'started')::boolean, false) \
            AND status <> 'deleting' \
          ORDER BY (tier = 'paid') DESC, (kind = 'workspace') DESC, created_at, id LIMIT 1",
    )
    .fetch_optional(db)
    .await
}

/// Nodes a node-loss restore is running on (one at a time per node, #43).
pub async fn node_lost_targets(db: impl PgExecutor<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT i.node_id FROM databases d JOIN instances i ON i.id = d.target_instance_id \
          WHERE d.op = 'move' AND d.op_params->>'reason' = 'node_lost'",
    )
    .fetch_all(db)
    .await
}

/// Node-loss restores started and not yet placed (#43).
pub async fn node_lost_unplaced(db: impl PgExecutor<'_>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM databases \
          WHERE op = 'move' AND op_params->>'reason' = 'node_lost' AND target_instance_id IS NULL",
    )
    .fetch_one(db)
    .await
}

/// Databases on `node_id` a node-loss restore takes, in restore order.
pub async fn on_node_for_restore(
    db: impl PgExecutor<'_>,
    node_id: Uuid,
) -> Result<Vec<(Uuid, String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.ref, d.tier FROM databases d JOIN instances i ON i.id = d.instance_id \
          WHERE i.node_id = $1 AND d.status NOT IN ('deleting', 'archived') AND d.op IS NULL \
          ORDER BY (d.tier = 'paid') DESC, (d.kind = 'workspace') DESC, d.created_at, d.id",
    )
    .bind(node_id)
    .fetch_all(db)
    .await
}

// ------------------------------------------------------- restore verification

/// An unfinished restore verification with its copy's state (iteration 8).
#[derive(Debug, FromRow)]
pub struct OpenVerification {
    pub id: Uuid,
    pub database_id: Uuid,
    pub instance_id: Option<Uuid>,
    pub node_id: Option<Uuid>,
    pub started_at: OffsetDateTime,
    /// The copy is gone (removed elsewhere, its node removed).
    pub instance_gone: bool,
    /// The copy reported its current generation as `failed`.
    pub instance_failed: bool,
    pub instance_message: Option<String>,
    /// The agent's `verification` block.
    pub block: Option<Value>,
}

pub async fn open_verifications(conn: &mut PgConnection) -> Result<Vec<OpenVerification>, sqlx::Error> {
    sqlx::query_as(
        "SELECT v.id, v.database_id, v.instance_id, v.node_id, v.started_at, \
                (v.instance_id IS NOT NULL AND i.id IS NULL) AS instance_gone, \
                coalesce(i.state = 'failed' AND i.state_generation = i.generation, false) AS instance_failed, \
                i.message AS instance_message, i.postgres->'verification' AS block \
           FROM database_verifications v LEFT JOIN instances i ON i.id = v.instance_id \
          WHERE v.result = 'running' ORDER BY v.started_at, v.id",
    )
    .fetch_all(conn)
    .await
}

/// Queues the scheduled verifications that are due (paid, ready, a backup a
/// day old, none in the last `every_days`); returns how many.
pub async fn queue_due_verifications(conn: &mut PgConnection, every_days: i32, limit: i64) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "INSERT INTO database_verifications (database_id, reason) \
         SELECT d.id, 'scheduled' FROM databases d \
          WHERE d.tier = 'paid' AND d.status = 'ready' AND d.op IS NULL AND d.instance_id IS NOT NULL \
            AND (SELECT min(b.finished_at) FROM database_backups b WHERE b.database_id = d.id) \
                <= now() - interval '1 day' \
            AND NOT EXISTS (SELECT 1 FROM database_verifications v WHERE v.database_id = d.id \
                             AND (v.result = 'running' OR v.started_at > now() - make_interval(days => $1))) \
          ORDER BY (SELECT max(v.started_at) FROM database_verifications v WHERE v.database_id = d.id) \
                   NULLS FIRST, d.id \
          LIMIT $2 \
         ON CONFLICT DO NOTHING",
    )
    .bind(every_days)
    .bind(limit)
    .execute(conn)
    .await
    .map(|r| r.rows_affected())
}

/// An operator's verification; `None` when one is already running.
pub async fn request_verification(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
) -> Result<Option<VerificationRow>, sqlx::Error> {
    sqlx::query_as(
        "INSERT INTO database_verifications (database_id, reason) VALUES ($1, 'operator') ON CONFLICT DO NOTHING \
         RETURNING result, started_at, finished_at, detail",
    )
    .bind(database_id)
    .fetch_optional(db)
    .await
}

pub async fn set_verification_placed(
    db: impl PgExecutor<'_>,
    id: Uuid,
    instance_id: Uuid,
    node_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE database_verifications SET instance_id = $2, node_id = $3 WHERE id = $1")
        .bind(id)
        .bind(instance_id)
        .bind(node_id)
        .execute(db)
        .await
        .map(|_| ())
}

/// Ends a verification and keeps the database's last 20.
pub async fn finish_verification(
    conn: &mut PgConnection,
    id: Uuid,
    database_id: Uuid,
    result: &str,
    detail: &Value,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE database_verifications SET result = $2, detail = $3, finished_at = now() \
          WHERE id = $1 AND result = 'running'",
    )
    .bind(id)
    .bind(result)
    .bind(detail)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM database_verifications WHERE database_id = $1 AND result <> 'running' AND id NOT IN \
           (SELECT id FROM database_verifications WHERE database_id = $1 ORDER BY started_at DESC, id DESC LIMIT 20)",
    )
    .bind(database_id)
    .execute(conn)
    .await
    .map(|_| ())
}

#[derive(Debug, FromRow)]
pub struct VerificationRow {
    pub result: String,
    pub started_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
    pub detail: Value,
}

pub async fn latest_verification(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
) -> Result<Option<VerificationRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT result, started_at, finished_at, detail FROM database_verifications WHERE database_id = $1 \
          ORDER BY started_at DESC, id DESC LIMIT 1",
    )
    .bind(database_id)
    .fetch_optional(db)
    .await
}

// ------------------------------------------------------------------ metrics

/// One agent sample: `(instance_id, cpu_millis, memory_bytes, connections, size_bytes)`.
pub type AgentSample = (Uuid, Option<i64>, Option<i64>, Option<i64>, Option<i64>);

/// Agent samples of serving instances, into their database's minute (OB-01).
pub async fn record_agent_metrics(
    conn: &mut PgConnection,
    node_id: Uuid,
    samples: &[AgentSample],
) -> Result<(), sqlx::Error> {
    if samples.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = samples.iter().map(|s| s.0).collect();
    let cpu: Vec<Option<i64>> = samples.iter().map(|s| s.1).collect();
    let memory: Vec<Option<i64>> = samples.iter().map(|s| s.2).collect();
    let connections: Vec<Option<i64>> = samples.iter().map(|s| s.3).collect();
    let size: Vec<Option<i64>> = samples.iter().map(|s| s.4).collect();
    sqlx::query(
        "INSERT INTO database_metrics AS m (database_id, step_s, bucket, cpu_sum, cpu_n, memory_bytes, connections, \
                                            size_bytes) \
         SELECT d.id, 60, date_trunc('minute', now()), coalesce(s.cpu, 0), (s.cpu IS NOT NULL)::int, s.memory, \
                s.connections, s.size \
           FROM unnest($2::uuid[], $3::bigint[], $4::bigint[], $5::bigint[], $6::bigint[]) \
                AS s(instance_id, cpu, memory, connections, size) \
           JOIN instances i ON i.id = s.instance_id AND i.node_id = $1 \
           JOIN databases d ON d.instance_id = i.id \
         ON CONFLICT (database_id, step_s, bucket) DO UPDATE SET \
                cpu_sum = m.cpu_sum + EXCLUDED.cpu_sum, cpu_n = m.cpu_n + EXCLUDED.cpu_n, \
                memory_bytes = greatest(m.memory_bytes, EXCLUDED.memory_bytes), \
                connections = greatest(m.connections, EXCLUDED.connections), \
                size_bytes = greatest(m.size_bytes, EXCLUDED.size_bytes)",
    )
    .bind(node_id)
    .bind(&ids)
    .bind(&cpu)
    .bind(&memory)
    .bind(&connections)
    .bind(&size)
    .execute(conn)
    .await
    .map(|_| ())
}

/// A DB router's counts since its last report, into each database's minute
/// (OB-01): `(db_ref, transactions, wakes, wake_p95_ms)`.
pub async fn record_router_metrics(
    conn: &mut PgConnection,
    counts: &[(&str, i64, i64, Option<i64>)],
) -> Result<(), sqlx::Error> {
    let counts: Vec<_> = counts.iter().filter(|c| c.1 > 0 || c.2 > 0).collect();
    if counts.is_empty() {
        return Ok(());
    }
    let refs: Vec<&str> = counts.iter().map(|c| c.0).collect();
    let transactions: Vec<i64> = counts.iter().map(|c| c.1).collect();
    let wakes: Vec<i64> = counts.iter().map(|c| c.2).collect();
    let p95: Vec<Option<i64>> = counts.iter().map(|c| c.3).collect();
    sqlx::query(
        "INSERT INTO database_metrics AS m (database_id, step_s, bucket, transactions, wakes, wake_p95_ms) \
         SELECT d.id, 60, date_trunc('minute', now()), s.transactions, s.wakes, s.p95 \
           FROM unnest($1::text[], $2::bigint[], $3::bigint[], $4::bigint[]) AS s(ref, transactions, wakes, p95) \
           JOIN databases d ON d.ref = s.ref \
         ON CONFLICT (database_id, step_s, bucket) DO UPDATE SET \
                transactions = m.transactions + EXCLUDED.transactions, wakes = m.wakes + EXCLUDED.wakes, \
                wake_p95_ms = greatest(m.wake_p95_ms, EXCLUDED.wake_p95_ms)",
    )
    .bind(&refs)
    .bind(&transactions)
    .bind(&wakes)
    .bind(&p95)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Rolls the finished minutes of the last 3 hours up into hours (idempotent)
/// and deletes rows past their retention (60 s: a day, 3600 s: 30 days).
pub async fn roll_up_metrics(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO database_metrics AS m (database_id, step_s, bucket, cpu_sum, cpu_n, memory_bytes, connections, \
                                            size_bytes, transactions, wakes, wake_p95_ms) \
         SELECT database_id, 3600, date_trunc('hour', bucket), sum(cpu_sum), sum(cpu_n), max(memory_bytes), \
                max(connections), max(size_bytes), sum(transactions), sum(wakes), max(wake_p95_ms) \
           FROM database_metrics \
          WHERE step_s = 60 AND bucket >= date_trunc('hour', now()) - interval '3 hours' \
            AND bucket < date_trunc('hour', now()) \
          GROUP BY database_id, date_trunc('hour', bucket) \
         ON CONFLICT (database_id, step_s, bucket) DO UPDATE SET \
                cpu_sum = EXCLUDED.cpu_sum, cpu_n = EXCLUDED.cpu_n, memory_bytes = EXCLUDED.memory_bytes, \
                connections = EXCLUDED.connections, size_bytes = EXCLUDED.size_bytes, \
                transactions = EXCLUDED.transactions, wakes = EXCLUDED.wakes, wake_p95_ms = EXCLUDED.wake_p95_ms",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM database_metrics WHERE (step_s = 60 AND bucket < now() - interval '1 day') \
            OR (step_s = 3600 AND bucket < now() - interval '30 days')",
    )
    .execute(conn)
    .await
    .map(|_| ())
}

/// One aggregated bucket of a database's series.
#[derive(Debug, FromRow)]
pub struct MetricsBucket {
    pub bucket: OffsetDateTime,
    pub cpu_sum: Option<f64>,
    pub cpu_n: Option<i64>,
    pub memory_bytes: Option<i64>,
    pub connections: Option<i64>,
    pub size_bytes: Option<i64>,
    pub transactions: Option<i64>,
    pub wakes: Option<i64>,
    pub wake_p95_ms: Option<i64>,
}

/// A database's buckets of `step_s` from `from` on. With `use_hours`, hour
/// rows serve the hours already rolled up and minutes the rest.
pub async fn metrics_buckets(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    step_s: i32,
    from: OffsetDateTime,
    use_hours: bool,
) -> Result<Vec<MetricsBucket>, sqlx::Error> {
    sqlx::query_as(
        "WITH cut AS (SELECT CASE WHEN $4 THEN coalesce(max(bucket) + interval '1 hour', $3) ELSE $3 END AS c \
                        FROM database_metrics WHERE database_id = $1 AND step_s = 3600 AND bucket >= $3), \
              src AS (SELECT bucket AS b, cpu_sum, cpu_n, memory_bytes, connections, size_bytes, transactions, \
                             wakes, wake_p95_ms \
                        FROM database_metrics, cut \
                       WHERE $4 AND database_id = $1 AND step_s = 3600 AND bucket >= $3 AND bucket < cut.c \
                      UNION ALL \
                      SELECT date_bin(make_interval(secs => $2), bucket, TIMESTAMPTZ 'epoch'), cpu_sum, cpu_n, \
                             memory_bytes, connections, size_bytes, transactions, wakes, wake_p95_ms \
                        FROM database_metrics, cut \
                       WHERE database_id = $1 AND step_s = 60 AND bucket >= greatest(cut.c, $3)) \
         SELECT b AS bucket, sum(cpu_sum) AS cpu_sum, sum(cpu_n)::bigint AS cpu_n, max(memory_bytes) AS memory_bytes, \
                max(connections) AS connections, max(size_bytes) AS size_bytes, \
                sum(transactions)::bigint AS transactions, sum(wakes)::bigint AS wakes, \
                max(wake_p95_ms) AS wake_p95_ms \
           FROM src GROUP BY b ORDER BY b",
    )
    .bind(database_id)
    .bind(step_s)
    .bind(from)
    .bind(use_hours)
    .fetch_all(db)
    .await
}

/// State changes of a database since `since`, with the last one before it
/// first (where the first span starts), oldest first.
pub async fn state_events(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
    since: OffsetDateTime,
) -> Result<Vec<(OffsetDateTime, String)>, sqlx::Error> {
    sqlx::query_as(
        "(SELECT at, detail->>'state' FROM database_events WHERE database_id = $1 AND kind = 'state' AND at < $2 \
           ORDER BY at DESC LIMIT 1) \
         UNION ALL \
         (SELECT at, detail->>'state' FROM database_events WHERE database_id = $1 AND kind = 'state' AND at >= $2 \
           ORDER BY at LIMIT 2000)",
    )
    .bind(database_id)
    .bind(since)
    .fetch_all(db)
    .await
}

/// The same windows for every database not deleted (a self-hosted server); the count changed.
pub async fn set_all_windows(db: &crate::pool::Db, windows: crate::db::windows::Windows) -> Result<u64, sqlx::Error> {
    let days = |d: i64| i32::try_from(d).ok();
    sqlx::query(
        "UPDATE databases SET pitr_days = $1, download_days = $2 WHERE deleted_at IS NULL \
                 AND (pitr_days IS DISTINCT FROM $1 OR download_days IS DISTINCT FROM $2)",
    )
    .bind(days(windows.pitr_days))
    .bind(days(windows.download_days))
    .execute(db)
    .await
    .map(|r| r.rows_affected())
}

/// The plan's backup windows (database.md "Retention by plan"); `None` = the tier rules.
pub async fn set_windows(
    conn: &mut PgConnection,
    id: Uuid,
    windows: Option<crate::db::windows::Windows>,
) -> Result<(), sqlx::Error> {
    let days = |d: i64| i32::try_from(d).ok();
    sqlx::query(
        "UPDATE databases SET pitr_days = $2, download_days = $3 WHERE id = $1 AND pitr_days IS DISTINCT FROM $2 \
                 OR id = $1 AND download_days IS DISTINCT FROM $3",
    )
    .bind(id)
    .bind(windows.and_then(|w| days(w.pitr_days)))
    .bind(windows.and_then(|w| days(w.download_days)))
    .execute(conn)
    .await
    .map(|_| ())
}
