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

/// Postgres instances and app instances (those of a deployment) on the
/// pool's nodes that are not removed.
pub async fn pool_images(conn: &mut PgConnection, pool: &str) -> Result<Vec<PoolImage>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.node_id, i.spec->>'image' AS image, \
                CASE WHEN i.kind = 'postgres' THEN 'postgres' ELSE 'app' END AS kind, \
                CASE WHEN i.kind = 'container' THEN (i.spec->'service'->>'deployment_id')::uuid END AS deployment_id, \
                i.generation_since AS since \
         FROM instances i JOIN nodes n ON n.id = i.node_id \
         WHERE n.pool = $1 AND n.status <> 'removed' AND i.spec->>'image' IS NOT NULL \
           AND (i.kind = 'postgres' OR (i.kind = 'container' AND i.spec->'service'->>'deployment_id' IS NOT NULL))",
    )
    .bind(pool)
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
