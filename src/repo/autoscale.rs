//! Pool autoscaler state (iteration 8): `provider_nodes` and
//! `autoscale_pools` (migration 0057).

use sqlx::{FromRow, PgConnection};
use uuid::Uuid;

/// Takes the autoscaler's transaction lock; `false` when another control
/// plane replica holds it.
pub async fn try_lock(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtext('oxarium.autoscaler'))").fetch_one(conn).await
}

/// `requested` machines whose node has joined (by its join token).
pub async fn link_joined(conn: &mut PgConnection) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "UPDATE provider_nodes p SET status = 'joined', node_id = n.id, updated_at = now() \
         FROM nodes n WHERE p.status = 'requested' AND n.join_token_id = p.join_token_id AND n.status <> 'removed'",
    )
    .execute(conn)
    .await
    .map(|r| r.rows_affected())
}

#[derive(Debug, FromRow)]
pub struct Expired {
    pub id: Uuid,
    pub pool: String,
    pub provider_id: Option<String>,
}

/// Requests without a joined node after `minutes`: `expired`.
pub async fn expire(conn: &mut PgConnection, minutes: i32) -> Result<Vec<Expired>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE provider_nodes SET status = 'expired', error = 'the node did not join in time', updated_at = now() \
         WHERE status = 'requested' AND created_at < now() - make_interval(mins => $1) \
         RETURNING id, pool, provider_id",
    )
    .bind(minutes)
    .fetch_all(conn)
    .await
}

/// `idle_since` of joined machines: set while nothing is placed, cleared otherwise.
pub async fn track_idle(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE provider_nodes p SET idle_since = CASE \
             WHEN EXISTS (SELECT 1 FROM instances i WHERE i.node_id = p.node_id) THEN NULL \
             ELSE COALESCE(p.idle_since, now()) END \
         WHERE p.status = 'joined'",
    )
    .execute(conn)
    .await
    .map(|_| ())
}

/// Records which pools show `add_node` now; returns those that have shown
/// it for at least `minutes`.
pub async fn track_signals(
    conn: &mut PgConnection,
    signalling: &[String],
    minutes: i32,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query(
        "INSERT INTO autoscale_pools (pool, add_node_since) SELECT p, now() FROM unnest($1::text[]) p \
         ON CONFLICT (pool) DO UPDATE SET add_node_since = COALESCE(autoscale_pools.add_node_since, now())",
    )
    .bind(signalling)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE autoscale_pools SET add_node_since = NULL WHERE NOT (pool = ANY($1))")
        .bind(signalling)
        .execute(&mut *conn)
        .await?;
    sqlx::query_scalar(
        "SELECT pool FROM autoscale_pools WHERE add_node_since <= now() - make_interval(mins => $1) ORDER BY pool",
    )
    .bind(minutes)
    .fetch_all(conn)
    .await
}

/// Per pool: open requests, and whether one failed or expired within `minutes`.
pub async fn pool_state(conn: &mut PgConnection, pool: &str, minutes: i32) -> Result<(i64, bool), sqlx::Error> {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE status = 'requested'), \
                count(*) FILTER (WHERE status IN ('failed', 'expired') \
                                 AND updated_at > now() - make_interval(mins => $2)) > 0 \
         FROM provider_nodes WHERE pool = $1",
    )
    .bind(pool)
    .bind(minutes)
    .fetch_one(conn)
    .await
}

pub struct NewRequest<'a> {
    pub id: Uuid,
    pub pool: &'a str,
    pub size: &'a str,
    pub spot: bool,
    pub driver: &'a str,
    pub join_token_id: Uuid,
}

pub async fn insert_request(conn: &mut PgConnection, r: &NewRequest<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO provider_nodes (id, pool, size, spot, driver, join_token_id, status) \
         VALUES ($1, $2, $3, $4, $5, $6, 'requested')",
    )
    .bind(r.id)
    .bind(r.pool)
    .bind(r.size)
    .bind(r.spot)
    .bind(r.driver)
    .bind(r.join_token_id)
    .execute(conn)
    .await
    .map(|_| ())
}

pub async fn set_provider_id(conn: &mut PgConnection, id: Uuid, provider_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE provider_nodes SET provider_id = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(provider_id)
        .execute(conn)
        .await
        .map(|_| ())
}

/// A request the driver refused: `failed`; returns its join token.
pub async fn fail_request(conn: &mut PgConnection, id: Uuid, error: &str) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE provider_nodes SET status = 'failed', error = $2, updated_at = now() \
         WHERE id = $1 AND status = 'requested' RETURNING join_token_id",
    )
    .bind(id)
    .bind(error)
    .fetch_optional(conn)
    .await
}

#[derive(Debug, FromRow)]
pub struct IdleNode {
    pub id: Uuid,
    pub node_id: Uuid,
    pub hostname: String,
    pub placeable_memory_bytes: i64,
}

/// The longest-idle joined machine of `pool`, idle for `minutes`, on a
/// ready node.
pub async fn idle_candidate(
    conn: &mut PgConnection,
    pool: &str,
    minutes: i32,
) -> Result<Option<IdleNode>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.id, n.id AS node_id, n.hostname, n.placeable_memory_bytes \
           FROM provider_nodes p JOIN nodes n ON n.id = p.node_id \
         WHERE p.pool = $1 AND p.status = 'joined' AND n.status = 'ready' \
           AND p.idle_since <= now() - make_interval(mins => $2) \
         ORDER BY p.idle_since, p.id LIMIT 1",
    )
    .bind(pool)
    .bind(minutes)
    .fetch_optional(conn)
    .await
}

pub async fn set_status(conn: &mut PgConnection, id: Uuid, status: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE provider_nodes SET status = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(conn)
        .await
        .map(|_| ())
}

/// Releasing machines an operator took back (the node is no longer
/// draining): `joined` again, idle from now.
pub async fn cancel_releases(conn: &mut PgConnection) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "UPDATE provider_nodes p SET status = 'joined', idle_since = NULL, updated_at = now() FROM nodes n \
         WHERE p.status = 'releasing' AND n.id = p.node_id AND n.status IN ('ready', 'cordoned')",
    )
    .execute(conn)
    .await
    .map(|r| r.rows_affected())
}

#[derive(Debug, FromRow)]
pub struct Releasable {
    pub id: Uuid,
    pub node_id: Uuid,
    pub provider_id: Option<String>,
}

/// Releasing machines whose node is drained (or already removed).
pub async fn releasable(conn: &mut PgConnection) -> Result<Vec<Releasable>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.id, p.node_id, p.provider_id FROM provider_nodes p JOIN nodes n ON n.id = p.node_id \
         WHERE p.status = 'releasing' \
           AND (n.status = 'removed' OR (n.status = 'draining' \
                AND NOT EXISTS (SELECT 1 FROM instances i WHERE i.node_id = n.id)))",
    )
    .fetch_all(conn)
    .await
}
