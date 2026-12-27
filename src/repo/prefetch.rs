//! Image prefetch (iteration 8): what runs in a pool, the digest of the list
//! each node was last sent (migration 0058), and the images that releases of
//! apps wait for (migration 0124).
//!
//! Lock order: a node before its rows of `awaited_images`. Whoever writes
//! them holds it: the controller and the node's own reports.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

/// A Postgres or app instance of a pool.
#[derive(Clone, Debug, FromRow)]
pub struct PoolImage {
    pub node_id: Uuid,
    pub image: String,
    /// `postgres` or `app`.
    pub kind: String,
    pub deployment_id: Option<Uuid>,
    pub since: OffsetDateTime,
}

/// Postgres instances and container instances (apps of a deployment and
/// system workloads; not builds) on the pool's nodes that are not removed.
pub async fn pool_images(conn: &mut PgConnection, pool: &str) -> Result<Vec<PoolImage>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.node_id, i.spec->>'image' AS image, \
                CASE WHEN i.kind = 'postgres' THEN 'postgres' ELSE 'app' END AS kind, \
                CASE WHEN i.kind = 'container' THEN (i.spec->'service'->>'deployment_id')::uuid END AS deployment_id, \
                i.generation_since AS since \
         FROM instances i JOIN nodes n ON n.id = i.node_id \
         WHERE n.pool = $1 AND n.status <> 'removed' AND i.spec->>'image' IS NOT NULL \
           AND i.kind IN ('postgres', 'container')",
    )
    .bind(pool)
    .fetch_all(conn)
    .await
}

/// An image that a release starts, and what its server says of it.
#[derive(Clone, Debug, FromRow)]
pub struct AwaitedImage {
    pub image: String,
    pub asked_at: OffsetDateTime,
    pub held_at: Option<OffsetDateTime>,
    /// What the registry says, after several tries.
    pub failed: Option<String>,
}

/// A release starts these images, each named once, on `node`, in this order. `held`: which of them run there. What
/// another node was asked for before does not count here.
pub async fn await_images(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    node: Uuid,
    images: &[&str],
    held: &[bool],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO awaited_images (deployment_id, node_id, image, held_at, place) \
         SELECT $1, $2, t.image, CASE WHEN t.held THEN now() END, t.place::int \
         FROM UNNEST($3::text[], $4::bool[]) WITH ORDINALITY AS t(image, held, place) \
         ON CONFLICT (deployment_id, image) DO UPDATE \
            SET node_id = EXCLUDED.node_id, asked_at = now(), held_at = EXCLUDED.held_at, failed = NULL \
            WHERE awaited_images.node_id <> EXCLUDED.node_id",
    )
    .bind(deployment_id)
    .bind(node)
    .bind(images)
    .bind(held)
    .execute(db)
    .await
    .map(|_| ())
}

/// What a release has asked `node` for.
pub async fn awaited_by(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    node: Uuid,
) -> Result<Vec<AwaitedImage>, sqlx::Error> {
    sqlx::query_as(
        "SELECT image, asked_at, held_at, failed FROM awaited_images \
         WHERE deployment_id = $1 AND node_id = $2 ORDER BY place, image",
    )
    .bind(deployment_id)
    .bind(node)
    .fetch_all(db)
    .await
}

/// At most `limit` of the images that releases have still to start on a node, each with the newest deployment that
/// does: first those that it does not hold yet. An update asks for its images before its disks are backed up, and that
/// is before it is released.
pub async fn awaited_on(db: impl PgExecutor<'_>, node: Uuid, limit: usize) -> Result<Vec<(String, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.image, (array_agg(a.deployment_id ORDER BY a.deployment_id DESC))[1] FROM awaited_images a \
           JOIN deployments d ON d.id = a.deployment_id AND d.status IN ('planned', 'migrating', 'releasing') \
         WHERE a.node_id = $1 \
           AND EXISTS (SELECT 1 FROM deployment_services s \
                       WHERE s.deployment_id = a.deployment_id AND s.image = a.image AND s.phase = 'pending') \
         GROUP BY a.image ORDER BY bool_and(a.held_at IS NOT NULL), min(a.place), a.image LIMIT $2",
    )
    .bind(node)
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(db)
    .await
}

/// What a node, locked by the caller, says of images: it holds one, or what stands in the way. Answers with
/// the environments whose releases have waited for that.
pub async fn record_awaited(
    db: impl PgExecutor<'_>,
    node: Uuid,
    images: &[&str],
    failed: &[Option<&str>],
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "WITH r AS (SELECT * FROM UNNEST($2::text[], $3::text[]) AS t(image, failed)), \
              u AS (UPDATE awaited_images a \
                    SET failed = r.failed, held_at = CASE WHEN r.failed IS NULL THEN now() END \
                    FROM r WHERE a.node_id = $1 AND a.image = r.image \
                      AND (a.failed IS DISTINCT FROM r.failed OR (r.failed IS NULL AND a.held_at IS NULL)) \
                    RETURNING a.deployment_id) \
         SELECT DISTINCT d.environment_id FROM u JOIN deployments d ON d.id = u.deployment_id",
    )
    .bind(node)
    .bind(images)
    .bind(failed)
    .fetch_all(db)
    .await
}

/// The nodes that a release has asked for images.
pub async fn asked_by(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT DISTINCT node_id FROM awaited_images WHERE deployment_id = $1")
        .bind(deployment_id)
        .fetch_all(db)
        .await
}

/// A release is over. The caller holds the nodes that it has asked.
pub async fn forget_awaited(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM awaited_images WHERE deployment_id = $1").bind(deployment_id).execute(db).await.map(|_| ())
}

/// Nodes of a pool that are not removed, with the digest they were last sent.
pub async fn pool_nodes(conn: &mut PgConnection, pool: &str) -> Result<Vec<(Uuid, Option<String>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT n.id, p.digest FROM nodes n LEFT JOIN node_prefetch p ON p.node_id = n.id \
         WHERE n.pool = $1 AND n.status <> 'removed' ORDER BY n.id",
    )
    .bind(pool)
    .fetch_all(conn)
    .await
}

pub async fn set_digests(conn: &mut PgConnection, nodes: &[Uuid], digests: &[String]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO node_prefetch (node_id, digest) SELECT * FROM unnest($1::uuid[], $2::text[]) \
         ON CONFLICT (node_id) DO UPDATE SET digest = EXCLUDED.digest",
    )
    .bind(nodes)
    .bind(digests)
    .execute(conn)
    .await
    .map(|_| ())
}
