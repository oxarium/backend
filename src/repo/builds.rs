//! Builds (`builds`) and their `build` instances.

use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::ServiceKind;

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct BuildRow {
    pub deployment_id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub source: Value,
    pub state: String,
    pub location: Option<String>,
    pub instance_id: Option<Uuid>,
    pub node_id: Option<Uuid>,
    pub artifacts_key: Option<String>,
    pub report: Option<Value>,
    pub instance_state: Option<String>,
    /// What its instance may use, while there is one.
    pub memory_bytes: Option<i64>,
    pub disk_bytes: Option<i64>,
    /// With this much memory it ran out once, and began again.
    pub short_of_bytes: Option<i64>,
    pub queued_at: Option<OffsetDateTime>,
    pub started_at: Option<OffsetDateTime>,
    /// The deployment's status, the commit it shows, and whether somebody has to say yes before it is released.
    pub status: String,
    pub git: Option<Value>,
    pub needs_approval: bool,
    /// The API token that asked for it.
    pub token_id: Option<Uuid>,
}

pub struct NewBuild<'a> {
    pub deployment_id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub source: &'a Value,
    pub by_token: bool,
    pub queued: bool,
}

pub async fn insert(db: impl PgExecutor<'_>, b: &NewBuild<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO builds (deployment_id, workspace_id, project_id, environment_id, source, by_token, state, queued_at) \
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $7 THEN 'queued' ELSE 'awaiting_upload' END, \
                 CASE WHEN $7 THEN now() END)",
    )
    .bind(b.deployment_id)
    .bind(b.workspace_id)
    .bind(b.project_id)
    .bind(b.environment_id)
    .bind(b.source)
    .bind(b.by_token)
    .bind(b.queued)
    .execute(db)
    .await
    .map(|_| ())
}

/// Builds tokens started in the workspace within the last hour, and when
/// the oldest of them leaves the window (seconds from now).
pub async fn by_tokens_last_hour(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
) -> Result<(i64, Option<f64>), sqlx::Error> {
    sqlx::query_as(
        "SELECT count(*), EXTRACT(EPOCH FROM (min(created_at) + interval '1 hour' - now()))::float8 FROM builds \
         WHERE workspace_id = $1 AND by_token AND created_at > now() - interval '1 hour'",
    )
    .bind(workspace_id)
    .fetch_one(db)
    .await
}

pub async fn lock(conn: &mut PgConnection, deployment_id: Uuid) -> Result<Option<BuildRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT b.deployment_id, b.workspace_id, b.project_id, b.environment_id, b.source, b.state, \
                b.location, b.instance_id, b.node_id, b.artifacts_key, b.report, b.instance_state, \
                i.memory_bytes, (i.spec->'resources'->>'disk_bytes')::bigint AS disk_bytes, \
                b.short_of_bytes, b.queued_at, b.started_at, d.status, d.git, d.needs_approval, \
                CASE d.created_by_type WHEN 'token' THEN d.created_by_id END AS token_id \
         FROM builds b JOIN deployments d ON d.id = b.deployment_id LEFT JOIN instances i ON i.id = b.instance_id \
         WHERE b.deployment_id = $1 FOR UPDATE OF b",
    )
    .bind(deployment_id)
    .fetch_optional(&mut *conn)
    .await
}

/// Builds that wait for a node or run, oldest first.
pub async fn open(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT deployment_id, environment_id FROM builds WHERE state IN ('queued', 'building') \
         ORDER BY created_at LIMIT 200",
    )
    .fetch_all(db)
    .await
}

pub async fn set_queued(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE builds SET state = 'queued', queued_at = now() WHERE deployment_id = $1 AND state = 'awaiting_upload'",
    )
    .bind(deployment_id)
    .execute(db)
    .await
    .map(|r| r.rows_affected() == 1)
}

/// A service of a project as an environment has it, or as it would have it.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct ServiceThere {
    pub id: Uuid,
    pub name: String,
    #[sqlx(try_from = "String")]
    pub kind: ServiceKind,
    pub config: Value,
    /// The first label of its default hostname.
    pub label: String,
    /// None: it does not run there yet.
    pub public: Option<bool>,
}

pub async fn services_there(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<ServiceThere>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.id, s.name, s.kind, s.config, coalesce(r.label, free_app_label(s.id, e.id, 0)) AS label, r.public \
           FROM environments e JOIN services s ON s.project_id = e.project_id \
           LEFT JOIN service_runtimes r ON r.environment_id = e.id AND r.service_id = s.id \
          WHERE e.id = $1 ORDER BY s.name",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// A node in service that builds could run on ([`crate::compute::builders`]).
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Place {
    pub id: Uuid,
    pub pool: String,
    pub agent_version: Option<String>,
    pub healthy: bool,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    /// What it had free for one more instance at its last report, which can be nothing. `None`: it has not said it yet.
    pub available_bytes: Option<i64>,
    /// How full its disk was then.
    pub disk_used: Option<i64>,
    pub disk_free: Option<i64>,
    /// The builds it runs now.
    pub running: i64,
}

/// The nodes for builds first, then those that run the console and the apps.
pub async fn nodes(db: impl PgExecutor<'_>) -> Result<Vec<Place>, sqlx::Error> {
    sqlx::query_as(
        "SELECT n.id, n.pool, n.agent_version, n.health = 'healthy' AS healthy, n.cpu_millis, n.memory_bytes, \
                CASE WHEN (n.usage->>'memory_bytes_used')::bigint > 0 \
                     THEN (n.usage->>'memory_bytes_available')::bigint END AS available_bytes, \
                (n.usage->>'disk_bytes_used')::bigint AS disk_used, \
                (n.usage->>'disk_bytes_available')::bigint AS disk_free, \
                (SELECT count(*) FROM instances i WHERE i.node_id = n.id AND i.kind = 'build') AS running \
         FROM nodes n WHERE n.status = 'ready' AND n.pool IN ('builder', 'system') \
         ORDER BY (n.pool = 'builder') DESC, running, n.id",
    )
    .fetch_all(db)
    .await
}

/// Whether a build has ended since then that had begun.
pub async fn one_ended_since(db: impl PgExecutor<'_>, at: OffsetDateTime) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM builds WHERE finished_at > $1 AND started_at IS NOT NULL)")
        .bind(at)
        .fetch_one(db)
        .await
}

pub struct NewInstance<'a> {
    pub id: Uuid,
    pub node_id: Uuid,
    pub spec: &'a Value,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
}

pub async fn insert_instance(db: impl PgExecutor<'_>, i: &NewInstance<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO instances (id, workload_id, node_id, kind, generation, spec, cpu_millis, memory_bytes) \
         VALUES ($1, NULL, $2, 'build', 1, $3, $4, $5)",
    )
    .bind(i.id)
    .bind(i.node_id)
    .bind(i.spec)
    .bind(i.cpu_millis)
    .bind(i.memory_bytes)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn delete_instance(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM instances WHERE id = $1 AND kind = 'build'").bind(id).execute(db).await.map(|_| ())
}

/// The builds that run for these environments, and the nodes that hold them.
pub async fn placed_for(db: impl PgExecutor<'_>, environments: &[Uuid]) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.id, i.node_id FROM builds b JOIN instances i ON i.id = b.instance_id \
         WHERE b.environment_id = ANY($1) ORDER BY i.node_id, i.id",
    )
    .bind(environments)
    .fetch_all(db)
    .await
}

/// The nodes with builds that belong to no deployment any more.
pub async fn with_strays(db: impl PgExecutor<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT i.node_id FROM instances i WHERE i.kind = 'build' \
           AND NOT EXISTS (SELECT 1 FROM builds b WHERE b.instance_id = i.id)",
    )
    .fetch_all(db)
    .await
}

/// Those builds leave these nodes. Returns how many there were.
pub async fn delete_strays(db: impl PgExecutor<'_>, nodes: &[Uuid]) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "DELETE FROM instances i WHERE i.kind = 'build' AND i.node_id = ANY($1) \
           AND NOT EXISTS (SELECT 1 FROM builds b WHERE b.instance_id = i.id)",
    )
    .bind(nodes)
    .execute(db)
    .await
    .map(|r| r.rows_affected())
}

/// The node that runs a build.
pub async fn node_of(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT node_id FROM builds WHERE deployment_id = $1")
        .bind(deployment_id)
        .fetch_optional(db)
        .await
        .map(Option::flatten)
}

/// `artifacts_key`: where the builder puts what it leaves behind. `None`: its node brings it.
pub async fn set_building(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    instance_id: Uuid,
    node_id: Uuid,
    location: &str,
    artifacts_key: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE builds SET state = 'building', instance_id = $2, node_id = $3, location = $4, artifacts_key = $5, \
                           started_at = now() WHERE deployment_id = $1",
    )
    .bind(deployment_id)
    .bind(instance_id)
    .bind(node_id)
    .bind(location)
    .bind(artifacts_key)
    .execute(db)
    .await
    .map(|_| ())
}

/// What a build has left behind, brought by the node that runs it. `false`: that node runs no such build.
pub async fn put_artifacts(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    node_id: Uuid,
    packed: &[u8],
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE builds SET artifacts = $3 \
         WHERE deployment_id = $1 AND node_id = $2 AND state = 'building' AND artifacts_key IS NULL",
    )
    .bind(deployment_id)
    .bind(node_id)
    .bind(packed)
    .execute(db)
    .await
    .map(|r| r.rows_affected() == 1)
}

pub async fn artifacts(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT artifacts FROM builds WHERE deployment_id = $1")
        .bind(deployment_id)
        .fetch_optional(db)
        .await
        .map(Option::flatten)
}

/// The commit that a deployment shows.
pub async fn set_git(db: impl PgExecutor<'_>, deployment_id: Uuid, git: &Value) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET git = $2 WHERE id = $1")
        .bind(deployment_id)
        .bind(git)
        .execute(db)
        .await
        .map(|_| ())
}

/// Puts a build that runs back to its beginning: something that it needs is there now.
pub async fn begin_again(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE builds SET state = 'queued', queued_at = now(), location = NULL, instance_id = NULL, node_id = NULL, \
                           artifacts_key = NULL, artifacts = NULL, report = NULL, instance_state = NULL, \
                           started_at = NULL WHERE deployment_id = $1",
    )
    .bind(deployment_id)
    .execute(db)
    .await
    .map(|_| ())
}

/// A build ran out of memory with this much.
pub async fn set_short_of(db: impl PgExecutor<'_>, deployment_id: Uuid, bytes: i64) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE builds SET short_of_bytes = $2 WHERE deployment_id = $1")
        .bind(deployment_id)
        .bind(bytes)
        .execute(db)
        .await
        .map(|_| ())
}

/// Whether one of the last twenty builds of a project ran out of the memory that builds get at first.
pub async fn ran_short(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT coalesce(bool_or(short_of_bytes IS NOT NULL), false) \
           FROM (SELECT short_of_bytes FROM builds WHERE project_id = $1 AND finished_at IS NOT NULL \
                  ORDER BY created_at DESC LIMIT 20) last",
    )
    .bind(project_id)
    .fetch_one(db)
    .await
}

/// From now on the build is one of this compose file of its repository.
pub async fn set_compose_file(db: impl PgExecutor<'_>, deployment_id: Uuid, file: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE builds SET source = source || jsonb_build_object('compose_file', $2::text) WHERE deployment_id = $1",
    )
    .bind(deployment_id)
    .bind(file)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn finish(db: impl PgExecutor<'_>, deployment_id: Uuid, state: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE builds SET state = $2, finished_at = now(), artifacts = NULL WHERE deployment_id = $1")
        .bind(deployment_id)
        .bind(state)
        .execute(db)
        .await
        .map(|_| ())
}

/// The agent's `build` block of an instance the node runs; `true` when a
/// build took it.
pub async fn record_report(
    db: impl PgExecutor<'_>,
    node_id: Uuid,
    instance_id: Uuid,
    instance_state: &str,
    report: Option<&Value>,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE builds SET report = COALESCE($4, report), instance_state = $3 \
         WHERE instance_id = $1 AND node_id = $2 AND state = 'building' \
           AND (instance_state IS DISTINCT FROM $3 OR ($4::jsonb IS NOT NULL AND report IS DISTINCT FROM $4))",
    )
    .bind(instance_id)
    .bind(node_id)
    .bind(instance_state)
    .bind(report)
    .execute(db)
    .await
    .map(|r| r.rows_affected() == 1)
}

/// The console says of a build what its builder would: it has not come to run.
pub async fn report_failure(db: impl PgExecutor<'_>, instance_id: Uuid, report: &Value) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE builds SET report = $2 WHERE instance_id = $1 AND state = 'building'")
        .bind(instance_id)
        .bind(report)
        .execute(db)
        .await
        .map(|_| ())
}

/// What a node's `build` instances need injected into their specs.
#[derive(Debug, sqlx::FromRow)]
pub struct InstanceBuild {
    pub instance_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub source: Value,
    pub artifacts_key: Option<String>,
    pub report: Option<Value>,
    /// The API token that asked for it.
    pub token_id: Option<Uuid>,
}

pub async fn of_instances(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<Vec<InstanceBuild>, sqlx::Error> {
    sqlx::query_as(
        "SELECT b.instance_id, b.project_id, b.environment_id, b.source, b.artifacts_key, b.report, \
                CASE d.created_by_type WHEN 'token' THEN d.created_by_id END AS token_id \
         FROM builds b JOIN deployments d ON d.id = b.deployment_id \
         WHERE b.instance_id = ANY($1) AND b.state = 'building'",
    )
    .bind(ids)
    .fetch_all(db)
    .await
}

/// Marks a `building` deployment as built or failed (`None`: it is no
/// longer building).
pub async fn close_deployment(
    conn: &mut PgConnection,
    deployment_id: Uuid,
    failure: Option<(&str, &str)>,
) -> Result<bool, sqlx::Error> {
    let done = match failure {
        Some((message, detail)) => {
            sqlx::query(
                "UPDATE deployments SET status = 'failed', status_message = $2, status_detail = left($3, 2000), \
                                        finished_at = now() \
                 WHERE id = $1 AND status IN ('queued', 'building')",
            )
            .bind(deployment_id)
            .bind(message)
            .bind(detail)
            .execute(&mut *conn)
            .await?
        }
        None => {
            sqlx::query("UPDATE deployments SET status = 'queued' WHERE id = $1 AND status = 'building'")
                .bind(deployment_id)
                .execute(&mut *conn)
                .await?
        }
    };
    Ok(done.rows_affected() == 1)
}

pub async fn set_deployment_building(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query("UPDATE deployments SET status = 'building', started_at = COALESCE(started_at, now()) WHERE id = $1 AND status = 'queued'")
        .bind(deployment_id)
        .execute(db)
        .await
        .map(|r| r.rows_affected() == 1)
}

pub async fn set_deployment_queued(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query("UPDATE deployments SET status = 'queued' WHERE id = $1 AND status = 'awaiting_upload'")
        .bind(deployment_id)
        .execute(db)
        .await
        .map(|r| r.rows_affected() == 1)
}

/// `true` while the deployment's build has not produced images. A build
/// that reported `done` has, while its instance still exports the cache.
pub async fn pending(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM builds WHERE deployment_id = $1            AND (state IN ('awaiting_upload', 'queued')                 OR (state = 'building' AND (report->>'phase' IS DISTINCT FROM 'done' OR report->>'failure' IS NOT NULL))))",
    )
    .bind(deployment_id)
    .fetch_one(db)
    .await
}

/// The size an upload build's archive must have.
pub async fn source_size(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar("SELECT (source->>'size_bytes')::bigint FROM builds WHERE deployment_id = $1")
        .bind(deployment_id)
        .fetch_optional(db)
        .await
        .map(Option::flatten)
}

/// A service's image came out of this deployment's own build.
pub async fn mark_built(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    service_id: Uuid,
    duration_ms: Option<i64>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployment_services SET state = 'succeeded', duration_ms = $3 WHERE deployment_id = $1 AND service_id = $2")
        .bind(deployment_id)
        .bind(service_id)
        .bind(duration_ms)
        .execute(db)
        .await
        .map(|_| ())
}
