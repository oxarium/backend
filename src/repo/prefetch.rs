//! Image prefetch (iteration 8): what runs in a pool, and the digest of
//! the list each node was last sent (migration 0058).

use sqlx::{FromRow, PgConnection};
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

/// The images of an app that its release has still to start on this node, those first that wait for the
/// fewest others. All of its containers run on one: that of its disks or of its containers, and before
/// there are any the only one there is.
pub async fn awaited_images(conn: &mut PgConnection, node: Uuid) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT s.image FROM deployments d JOIN deployment_services s ON s.deployment_id = d.id \
         WHERE d.status NOT IN ('ready', 'failed', 'canceled', 'superseded') AND d.status = 'releasing' \
           AND d.app_source_id IS NOT NULL AND s.phase = 'pending' AND s.image IS NOT NULL \
           AND COALESCE( \
                 (SELECT v.node_id FROM service_volumes v \
                  WHERE v.environment_id = d.environment_id AND v.deleted_at IS NULL \
                    AND v.node_id IS NOT NULL LIMIT 1), \
                 (SELECT i.node_id FROM instances i \
                  WHERE i.environment_id = d.environment_id AND i.spec->'stack' IS NOT NULL LIMIT 1), \
                 (SELECT n.id FROM nodes n \
                  WHERE n.pool IN ('system', 'compute') AND n.status <> 'removed' AND NOT EXISTS ( \
                      SELECT FROM nodes o \
                      WHERE o.pool IN ('system', 'compute') AND o.status <> 'removed' AND o.id <> n.id)) \
               ) = $1 \
         GROUP BY s.image \
         ORDER BY min(jsonb_array_length(COALESCE(s.config->'compose'->'waits_for', '[]'))), s.image",
    )
    .bind(node)
    .fetch_all(conn)
    .await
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
