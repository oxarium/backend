//! The Data API's setting (`project_data_api`, docs/data-api.md section 3) and what the control
//! plane reads about the project's databases for it.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

/// The setting of one project. [`DataApiRow::defaults`] for a project that never had a row.
#[derive(Debug, Clone, PartialEq, FromRow)]
pub struct DataApiRow {
    pub project_id: Uuid,
    pub enabled: bool,
    pub enabled_at: Option<OffsetDateTime>,
    pub enabled_by_type: Option<String>,
    pub enabled_by_id: Option<Uuid>,
    pub enabled_by_name: Option<String>,
    pub schemas: Vec<String>,
    pub auto_rls: bool,
    pub server_bypasses_rls: Option<bool>,
    pub max_rows: i32,
    pub anon_exact_count: bool,
    /// How long a statement of a visitor, of a signed-in user and with the secret key may run.
    pub anon_timeout_ms: i32,
    pub user_timeout_ms: i32,
    pub server_timeout_ms: i32,
    /// `/realtime/v1` is served too, while the API is on.
    pub realtime: bool,
    /// Of its channels only the private ones, whose policies say who is in.
    pub realtime_private_only: bool,
}

impl DataApiRow {
    pub fn defaults(project_id: Uuid) -> Self {
        Self {
            project_id,
            enabled: false,
            enabled_at: None,
            enabled_by_type: None,
            enabled_by_id: None,
            enabled_by_name: None,
            schemas: vec!["public".to_owned()],
            auto_rls: true,
            server_bypasses_rls: None,
            max_rows: 1000,
            anon_exact_count: true,
            anon_timeout_ms: 3000,
            user_timeout_ms: 8000,
            server_timeout_ms: 8000,
            realtime: false,
            realtime_private_only: false,
        }
    }
}

const COLUMNS: &str = "project_id, enabled, enabled_at, enabled_by_type, enabled_by_id, enabled_by_name, schemas, \
                       auto_rls, server_bypasses_rls, max_rows, anon_exact_count, anon_timeout_ms, user_timeout_ms, \
                       server_timeout_ms, realtime, realtime_private_only";

/// NOTIFY channel of `GET /agent/v1/data/projects` (payload: the new generation).
pub const GENERATION_CHANNEL: &str = "oxarium_data_generation";

/// Moves `data_generation`: the held `/agent/v1/data/projects` long-polls answer.
pub async fn bump_generation(db: impl PgExecutor<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH g AS (UPDATE fleet_state SET data_generation = data_generation + 1 RETURNING data_generation) \
         SELECT pg_notify($1, data_generation::text) FROM g",
    )
    .bind(GENERATION_CHANNEL)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn get(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<DataApiRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLUMNS} FROM project_data_api WHERE project_id = $1")))
        .bind(project_id)
        .fetch_optional(db)
        .await
}

/// The setting, or the defaults.
pub async fn get_or_default(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<DataApiRow, sqlx::Error> {
    Ok(get(db, project_id).await?.unwrap_or_else(|| DataApiRow::defaults(project_id)))
}

pub async fn put(conn: &mut PgConnection, row: &DataApiRow) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO project_data_api (project_id, enabled, enabled_at, enabled_by_type, enabled_by_id, enabled_by_name, \
                                       schemas, auto_rls, server_bypasses_rls, max_rows, anon_exact_count, \
                                       anon_timeout_ms, user_timeout_ms, server_timeout_ms, realtime, \
                                       realtime_private_only) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
         ON CONFLICT (project_id) DO UPDATE SET \
           enabled = EXCLUDED.enabled, enabled_at = EXCLUDED.enabled_at, enabled_by_type = EXCLUDED.enabled_by_type, \
           enabled_by_id = EXCLUDED.enabled_by_id, enabled_by_name = EXCLUDED.enabled_by_name, \
           schemas = EXCLUDED.schemas, auto_rls = EXCLUDED.auto_rls, \
           server_bypasses_rls = EXCLUDED.server_bypasses_rls, max_rows = EXCLUDED.max_rows, \
           anon_exact_count = EXCLUDED.anon_exact_count, anon_timeout_ms = EXCLUDED.anon_timeout_ms, \
           user_timeout_ms = EXCLUDED.user_timeout_ms, server_timeout_ms = EXCLUDED.server_timeout_ms, \
           realtime = EXCLUDED.realtime, realtime_private_only = EXCLUDED.realtime_private_only, updated_at = now()",
    )
    .bind(row.project_id)
    .bind(row.enabled)
    .bind(row.enabled_at)
    .bind(&row.enabled_by_type)
    .bind(row.enabled_by_id)
    .bind(&row.enabled_by_name)
    .bind(&row.schemas)
    .bind(row.auto_rls)
    .bind(row.server_bypasses_rls)
    .bind(row.max_rows)
    .bind(row.anon_exact_count)
    .bind(row.anon_timeout_ms)
    .bind(row.user_timeout_ms)
    .bind(row.server_timeout_ms)
    .bind(row.realtime)
    .bind(row.realtime_private_only)
    .execute(conn)
    .await
    .map(|_| ())
}

/// The project's own databases (production's and the previews'), not deleted, by id.
pub async fn project_databases(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM databases WHERE project_id = $1 AND kind = 'project' AND deleted_at IS NULL \
           AND status <> 'deleting' ORDER BY id",
    )
    .bind(project_id)
    .fetch_all(db)
    .await
}

/// Takes the Data API's two logins of a database away: they are minted again, new, when its spec is
/// built next with the API on (a switch-on, a restore), and stay away while it is off.
pub async fn delete_logins(conn: &mut PgConnection, database_id: Uuid) -> Result<u64, sqlx::Error> {
    sqlx::query("DELETE FROM database_credentials WHERE database_id = $1 AND role IN ('authenticator', 'oxa_service')")
        .bind(database_id)
        .execute(conn)
        .await
        .map(|r| r.rows_affected())
}

/// The servers of the project's database instances and their agent versions: (hostname, version).
pub async fn node_versions(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
) -> Result<Vec<(String, Option<String>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT DISTINCT n.hostname, n.agent_version FROM databases d \
           JOIN instances i ON i.database_id = d.id \
           JOIN nodes n ON n.id = i.node_id \
          WHERE d.project_id = $1 AND d.kind = 'project' AND d.deleted_at IS NULL AND d.status <> 'deleting' \
          ORDER BY n.hostname",
    )
    .bind(project_id)
    .fetch_all(db)
    .await
}

/// One environment of the project with its database and what the serving instance reports.
#[derive(Debug, FromRow)]
pub struct EnvironmentState {
    pub environment_id: Uuid,
    pub name: String,
    pub kind: String,
    pub database_id: Option<Uuid>,
    pub db_ref: Option<String>,
    /// `postgres.data_api.state` of the serving instance.
    pub state: Option<String>,
    pub error: Option<String>,
    /// The database is ready and its instance sleeps.
    pub asleep: bool,
    /// What oxa-data reported in the last 60 s about a database it cannot serve as it is set up.
    pub serve_error: Option<String>,
    /// Why no node runs the Data API's service: its workload's `unschedulable_reason` while it has
    /// no instance.
    pub unplaced: Option<String>,
    /// A preview that is suspended: its address is not served.
    pub suspended: bool,
    /// A running instance of the Data API's service has the database: the snapshot it serves with
    /// (0117) is the newest, which holds every database that is served, or at least the first one
    /// that holds this database.
    pub held: bool,
}

pub async fn environments(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<EnvironmentState>, sqlx::Error> {
    sqlx::query_as(
        "SELECT e.id AS environment_id, e.name, e.kind::text AS kind, d.id AS database_id, d.ref AS db_ref, \
                i.postgres -> 'data_api' ->> 'state' AS state, i.postgres -> 'data_api' ->> 'error' AS error, \
                coalesce(d.status = 'ready' AND i.state = 'sleeping', false) AS asleep, x.error AS serve_error, \
                (SELECT w.unschedulable_reason FROM system_workloads w WHERE w.name = $2 \
                    AND NOT EXISTS (SELECT 1 FROM instances p WHERE p.workload_id = w.id)) AS unplaced, \
                e.suspended_at IS NOT NULL AS suspended, \
                EXISTS (SELECT 1 FROM data_api_holders h JOIN instances p ON p.id = h.instance_id \
                          CROSS JOIN fleet_state f LEFT JOIN data_api_served s ON s.database_id = d.id \
                         WHERE p.state = 'running' AND p.address IS NOT NULL \
                           AND h.generation BETWEEN LEAST(s.generation, f.data_generation) AND f.data_generation) \
                    AS held \
           FROM environments e \
           LEFT JOIN databases d ON d.environment_id = e.id AND d.kind = 'project' AND d.deleted_at IS NULL \
           LEFT JOIN instances i ON i.id = d.instance_id \
           LEFT JOIN data_api_errors x ON x.database_id = d.id AND x.seen_at > now() - interval '60 seconds' \
          WHERE e.project_id = $1 \
          ORDER BY e.kind <> 'production', e.name, e.id",
    )
    .bind(project_id)
    .bind(crate::db::DATA_WORKLOAD)
    .fetch_all(db)
    .await
}

/// Notes which databases the snapshot of `generation` holds, each with the first one that did
/// ([`EnvironmentState::held`]). A snapshot that was built late takes nothing from a newer one.
pub async fn note_served(db: impl PgExecutor<'_>, databases: &[Uuid], generation: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH gone AS (DELETE FROM data_api_served WHERE database_id <> ALL($1) AND generation < $2) \
         INSERT INTO data_api_served (database_id, generation) SELECT d, $2 FROM unnest($1) AS d \
         ON CONFLICT (database_id) DO NOTHING",
    )
    .bind(databases)
    .bind(generation)
    .execute(db)
    .await
    .map(|_| ())
}

/// Notes the generation of the snapshot that a `data` instance serves with (0: none yet). Nothing
/// is written while that stays the same, not even a lock: each asks about once a minute.
pub async fn note_holder(db: impl PgExecutor<'_>, instance_id: Uuid, generation: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO data_api_holders (instance_id, generation) SELECT $1, $2 \
          WHERE NOT EXISTS (SELECT 1 FROM data_api_holders WHERE instance_id = $1 AND generation = $2) \
         ON CONFLICT (instance_id) DO UPDATE SET generation = EXCLUDED.generation",
    )
    .bind(instance_id)
    .bind(generation)
    .execute(db)
    .await
    .map(|_| ())
}

/// The project's API host label while its host is served (the workspace's sign-in is on, the
/// project is not suspended): its `api_label`, else its ref.
pub async fn api_label(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT coalesce(p.api_label, p.ref) FROM projects p \
           JOIN workspace_auth a ON a.workspace_id = p.workspace_id AND a.enabled \
          WHERE p.id = $1 AND p.suspended_at IS NULL",
    )
    .bind(project_id)
    .fetch_optional(db)
    .await
}
