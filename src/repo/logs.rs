//! The index of log chunks (`log_chunks`) and who instances belong to.

use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

/// What an instance's output is attributed to.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Owner {
    pub environment_id: Uuid,
    pub service_id: Option<Uuid>,
    pub deployment_id: Option<Uuid>,
    pub kind: String,
    pub one_off: bool,
}

impl Owner {
    pub fn source(&self) -> &'static str {
        match (self.kind.as_str(), self.one_off) {
            ("build", _) => "build",
            (_, true) => "release",
            _ => "runtime",
        }
    }
}

/// The owner of an app or `build` instance on `node_id`, also for a day
/// after the instance was removed. A build instance carries no environment
/// of its own: its build names the deployment its output belongs to.
/// Anything else on the node (system workloads, databases) has no owner.
pub async fn owner(db: impl PgExecutor<'_>, node_id: Uuid, instance_id: Uuid) -> Result<Option<Owner>, sqlx::Error> {
    sqlx::query_as(
        "SELECT environment_id, service_id, deployment_id, kind, one_off FROM instances \
         WHERE id = $1 AND node_id = $2 AND environment_id IS NOT NULL \
         UNION ALL \
         SELECT b.environment_id, NULL::uuid, b.deployment_id, i.kind, false \
         FROM instances i JOIN builds b ON b.instance_id = i.id \
         WHERE i.id = $1 AND i.node_id = $2 AND i.kind = 'build' \
         UNION ALL \
         SELECT environment_id, service_id, deployment_id, kind, one_off FROM removed_instances \
         WHERE id = $1 AND node_id = $2 LIMIT 1",
    )
    .bind(instance_id)
    .bind(node_id)
    .fetch_optional(db)
    .await
}

pub async fn unconfirmed(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM log_chunks WHERE node_id = $1 AND confirmed_at IS NULL \
         AND created_at > now() - interval '1 hour'",
    )
    .bind(node_id)
    .fetch_one(db)
    .await
}

pub struct NewChunk<'a> {
    pub id: Uuid,
    pub environment_id: Uuid,
    pub service_id: Option<Uuid>,
    pub deployment_id: Option<Uuid>,
    pub instance_id: Option<Uuid>,
    pub node_id: Option<Uuid>,
    pub source: &'a str,
    pub object_key: &'a str,
    pub first_ts: OffsetDateTime,
    pub last_ts: OffsetDateTime,
    pub lines: i32,
    pub bytes: i64,
    pub dropped_lines: i32,
    pub confirmed: bool,
}

pub async fn insert(db: impl PgExecutor<'_>, c: &NewChunk<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO log_chunks (id, environment_id, service_id, deployment_id, instance_id, node_id, source, \
         object_key, first_ts, last_ts, lines, bytes, dropped_lines, confirmed_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, CASE WHEN $14 THEN now() END)",
    )
    .bind(c.id)
    .bind(c.environment_id)
    .bind(c.service_id)
    .bind(c.deployment_id)
    .bind(c.instance_id)
    .bind(c.node_id)
    .bind(c.source)
    .bind(c.object_key)
    .bind(c.first_ts)
    .bind(c.last_ts)
    .bind(c.lines)
    .bind(c.bytes)
    .bind(c.dropped_lines)
    .bind(c.confirmed)
    .execute(db)
    .await
    .map(|_| ())
}

/// Marks the node's own chunks as uploaded.
pub async fn confirm(db: impl PgExecutor<'_>, node_id: Uuid, ids: &[Uuid]) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "UPDATE log_chunks SET confirmed_at = now() WHERE id = ANY($1) AND node_id = $2 AND confirmed_at IS NULL",
    )
    .bind(ids)
    .bind(node_id)
    .execute(db)
    .await
    .map(|r| r.rows_affected())
}

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct ChunkRow {
    pub id: Uuid,
    pub service_id: Option<Uuid>,
    pub deployment_id: Option<Uuid>,
    pub instance_id: Option<Uuid>,
    pub source: String,
    pub object_key: String,
    pub first_ts: OffsetDateTime,
    pub last_ts: OffsetDateTime,
    /// The object's length.
    pub bytes: i64,
}

/// Which chunks a scan reads.
#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub environment_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    pub deployment_id: Option<Uuid>,
    pub instance_id: Option<Uuid>,
    /// What apps print (`false`: a deployment's own output). None: both.
    pub runtime: Option<bool>,
    pub since: Option<OffsetDateTime>,
    pub until: Option<OffsetDateTime>,
}

/// The next chunks in scan order: newest end first (`forward = false`) or
/// oldest start first, from the position `(ts, id)`; `inclusive` keeps the
/// chunk at the position itself.
pub async fn next_chunks(
    db: impl PgExecutor<'_>,
    f: &Filter,
    forward: bool,
    position: Option<(OffsetDateTime, Uuid)>,
    inclusive: bool,
    limit: i64,
) -> Result<Vec<ChunkRow>, sqlx::Error> {
    macro_rules! sql {
        ($key:literal, $cmp:literal, $order:literal) => {
            concat!(
                "SELECT id, service_id, deployment_id, instance_id, source, object_key, first_ts, last_ts, bytes ",
                "FROM log_chunks WHERE confirmed_at IS NOT NULL ",
                "AND ($1::uuid IS NULL OR environment_id = $1) AND ($2::uuid IS NULL OR service_id = $2) ",
                "AND ($3::uuid IS NULL OR deployment_id = $3) AND ($4::uuid IS NULL OR instance_id = $4) ",
                "AND ($5::boolean IS NULL OR (source = 'runtime') = $5) ",
                "AND ($6::timestamptz IS NULL OR last_ts >= $6) AND ($7::timestamptz IS NULL OR first_ts <= $7) ",
                "AND ($8::timestamptz IS NULL OR (",
                $key,
                ", id) ",
                $cmp,
                " ($8, $9)) ",
                "ORDER BY ",
                $key,
                " ",
                $order,
                ", id ",
                $order,
                " LIMIT $10"
            )
        };
    }
    let sql = match (forward, inclusive) {
        (true, true) => sql!("first_ts", ">=", "ASC"),
        (true, false) => sql!("first_ts", ">", "ASC"),
        (false, true) => sql!("last_ts", "<=", "DESC"),
        (false, false) => sql!("last_ts", "<", "DESC"),
    };
    sqlx::query_as(sql)
        .bind(f.environment_id)
        .bind(f.service_id)
        .bind(f.deployment_id)
        .bind(f.instance_id)
        .bind(f.runtime)
        .bind(f.since)
        .bind(f.until)
        .bind(position.map(|p| p.0))
        .bind(position.map_or(Uuid::nil(), |p| p.1))
        .bind(limit)
        .fetch_all(db)
        .await
}

/// Chunks past their retention: runtime output older than `days`, output of
/// deployments that are gone, and uploads never confirmed within a day.
pub async fn expired(db: impl PgExecutor<'_>, days: i32, limit: i64) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT c.id, c.object_key FROM log_chunks c \
         WHERE (c.source = 'runtime' AND c.last_ts < now() - make_interval(days => $1)) \
            OR (c.source <> 'runtime' AND NOT EXISTS (SELECT 1 FROM deployments d WHERE d.id = c.deployment_id)) \
            OR (c.confirmed_at IS NULL AND c.created_at < now() - interval '1 day') \
         ORDER BY c.created_at LIMIT $2",
    )
    .bind(days)
    .bind(limit)
    .fetch_all(db)
    .await
}

pub async fn delete(conn: &mut PgConnection, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM log_chunks WHERE id = ANY($1)").bind(ids).execute(&mut *conn).await?;
    sqlx::query("DELETE FROM removed_instances WHERE removed_at < now() - interval '1 day'")
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// App instances of the environments on `node_id` (live tail).
pub async fn instances_on_node(
    db: impl PgExecutor<'_>,
    node_id: Uuid,
    environments: &[Uuid],
) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, environment_id FROM instances WHERE node_id = $1 AND environment_id = ANY($2) ORDER BY id",
    )
    .bind(node_id)
    .bind(environments)
    .fetch_all(db)
    .await
}

pub async fn nodes_of_environment(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT DISTINCT node_id FROM instances WHERE environment_id = $1 ORDER BY node_id")
        .bind(environment_id)
        .fetch_all(db)
        .await
}

/// `(service id, name)` of a project's services.
pub async fn service_names(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as("SELECT id, name FROM services WHERE project_id = $1").bind(project_id).fetch_all(db).await
}
