//! Analytics v2 shards and placements (insights.md "Shards"): which
//! `oxa-analytics` instance owns each environment's events.

use serde_json::Value;
use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone, FromRow)]
pub struct ShardRow {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub region: String,
    pub state: String,
    pub capacity_bytes: i64,
    pub capacity_events_s: i32,
    pub token_key_id: Option<String>,
    pub token_sealed: Option<Vec<u8>>,
    pub tls_sha256: Option<String>,
    pub health: Value,
    pub last_seen_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

macro_rules! shard_columns {
    () => {
        "id, name, url, region, state, capacity_bytes, capacity_events_s, token_key_id, token_sealed, tls_sha256, \
         health, last_seen_at, created_at"
    };
}

pub async fn shards(db: impl PgExecutor<'_>) -> Result<Vec<ShardRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", shard_columns!(), " FROM analytics_shards ORDER BY created_at, name"))
        .fetch_all(db)
        .await
}

pub async fn shard(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ShardRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", shard_columns!(), " FROM analytics_shards WHERE id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

pub struct NewShard<'a> {
    pub id: Uuid,
    pub name: &'a str,
    pub url: &'a str,
    pub region: &'a str,
    pub capacity_bytes: i64,
    pub capacity_events_s: i32,
    pub token: Option<(&'a str, &'a [u8])>,
    pub tls_sha256: Option<&'a str>,
}

/// `false`: the name or URL is taken.
pub async fn insert(db: impl PgExecutor<'_>, s: &NewShard<'_>) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO analytics_shards (id, name, url, region, capacity_bytes, capacity_events_s, token_key_id, token_sealed, \
           tls_sha256) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING",
    )
    .bind(s.id)
    .bind(s.name)
    .bind(s.url)
    .bind(s.region)
    .bind(s.capacity_bytes)
    .bind(s.capacity_events_s)
    .bind(s.token.map(|t| t.0))
    .bind(s.token.map(|t| t.1))
    .bind(s.tls_sha256)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// The shard this replica was configured with (`ANALYTICS_V2_SHARD`, self-host):
/// created, or brought up to date, under its name. Returns its id.
pub async fn upsert_configured(db: impl PgExecutor<'_>, s: &NewShard<'_>) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO analytics_shards (id, name, url, region, capacity_bytes, capacity_events_s, token_key_id, token_sealed, \
           tls_sha256) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (name) DO UPDATE SET url = EXCLUDED.url, token_key_id = EXCLUDED.token_key_id, \
           token_sealed = EXCLUDED.token_sealed, tls_sha256 = EXCLUDED.tls_sha256, \
           state = CASE WHEN analytics_shards.state = 'retired' THEN 'active' ELSE analytics_shards.state END \
         RETURNING id",
    )
    .bind(s.id)
    .bind(s.name)
    .bind(s.url)
    .bind(s.region)
    .bind(s.capacity_bytes)
    .bind(s.capacity_events_s)
    .bind(s.token.map(|t| t.0))
    .bind(s.token.map(|t| t.1))
    .bind(s.tls_sha256)
    .fetch_one(db)
    .await
}

pub async fn update(
    db: impl PgExecutor<'_>,
    id: Uuid,
    state: Option<&str>,
    capacity_bytes: Option<i64>,
    capacity_events_s: Option<i32>,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE analytics_shards SET state = coalesce($2, state), capacity_bytes = coalesce($3, capacity_bytes), \
           capacity_events_s = coalesce($4, capacity_events_s) WHERE id = $1",
    )
    .bind(id)
    .bind(state)
    .bind(capacity_bytes)
    .bind(capacity_events_s)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Pins the shard's certificate (`None`: no pin, so no `https://` calls).
pub async fn set_pin(db: impl PgExecutor<'_>, id: Uuid, pin: Option<&str>) -> Result<bool, sqlx::Error> {
    let done =
        sqlx::query("UPDATE analytics_shards SET tls_sha256 = $2 WHERE id = $1").bind(id).bind(pin).execute(db).await?;
    Ok(done.rows_affected() == 1)
}

/// (environment, owner, move target) of these environments; absent ones have no placement.
pub async fn placements_of(
    db: impl PgExecutor<'_>,
    environments: &[Uuid],
) -> Result<Vec<(Uuid, Uuid, Option<Uuid>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT environment_id, shard_id, target_shard_id FROM analytics_placements WHERE environment_id = ANY($1)",
    )
    .bind(environments)
    .fetch_all(db)
    .await
}

/// Ends moves untouched for `after_s` seconds (their replica stopped
/// mid-move): the source owns the environment again. Returns (environment,
/// source, target) of each; one replica gets each.
pub async fn abort_stale_moves(
    db: impl PgExecutor<'_>,
    after_s: i64,
) -> Result<Vec<(Uuid, Uuid, Option<Uuid>)>, sqlx::Error> {
    sqlx::query_as(
        "WITH stale AS ( \
           SELECT environment_id, shard_id, target_shard_id FROM analytics_placements \
           WHERE state = 'moving' AND updated_at < now() - make_interval(secs => $1) FOR UPDATE SKIP LOCKED) \
         UPDATE analytics_placements p SET state = 'active', target_shard_id = NULL, phase = NULL, updated_at = now() \
         FROM stale WHERE p.environment_id = stale.environment_id \
         RETURNING stale.environment_id, stale.shard_id, stale.target_shard_id",
    )
    .bind(after_s as f64)
    .fetch_all(db)
    .await
}

/// A health answer (`None`: no answer); a `down` shard that answers is `active` again.
pub async fn record_health(db: impl PgExecutor<'_>, id: Uuid, health: Option<&Value>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE analytics_shards SET health = coalesce($2, health), \
           last_seen_at = CASE WHEN $2 IS NULL THEN last_seen_at ELSE now() END, \
           state = CASE WHEN $2 IS NOT NULL AND state = 'down' THEN 'active' ELSE state END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(health)
    .execute(db)
    .await
    .map(|_| ())
}

/// Marks shards unseen for `after_s` seconds `down`; returns them (id, name).
pub async fn mark_down(db: impl PgExecutor<'_>, after_s: i64) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE analytics_shards SET state = 'down' \
         WHERE state IN ('active', 'draining') AND coalesce(last_seen_at, created_at) < now() - make_interval(secs => $1) \
         RETURNING id, name",
    )
    .bind(after_s as f64)
    .fetch_all(db)
    .await
}

/// Deletes a shard that owns nothing; `false` when it still does (or is gone).
pub async fn delete(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM analytics_shards s WHERE s.id = $1 \
           AND NOT EXISTS (SELECT 1 FROM analytics_placements p WHERE p.shard_id = s.id OR p.target_shard_id = s.id)",
    )
    .bind(id)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

// ---------------------------------------------------------------- placements

#[derive(Debug, Clone, FromRow)]
pub struct PlacementRow {
    pub environment_id: Uuid,
    pub shard_id: Uuid,
    pub state: String,
    pub target_shard_id: Option<Uuid>,
    pub phase: Option<String>,
    pub version: i64,
    pub updated_at: OffsetDateTime,
}

macro_rules! placement_columns {
    () => {
        "environment_id, shard_id, state, target_shard_id, phase, version, updated_at"
    };
}

pub async fn placement(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<PlacementRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", placement_columns!(), " FROM analytics_placements WHERE environment_id = $1"))
        .bind(environment_id)
        .fetch_optional(db)
        .await
}

/// Placements changed at or after `since` (all with `None`).
pub async fn placements_since(
    db: impl PgExecutor<'_>,
    since: Option<OffsetDateTime>,
) -> Result<Vec<(Uuid, Uuid, OffsetDateTime)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT environment_id, shard_id, updated_at FROM analytics_placements \
         WHERE $1::timestamptz IS NULL OR updated_at >= $1",
    )
    .bind(since)
    .fetch_all(db)
    .await
}

/// Places an environment on the active shard with the lowest load (the
/// larger of disk over capacity and events per second over capacity; then
/// the fewest environments), unless it is placed. Returns its shard; `None`:
/// no active shard.
pub async fn place(db: &crate::pool::Db, environment_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query(
        "INSERT INTO analytics_placements (environment_id, shard_id) \
         SELECT $1, s.id FROM analytics_shards s WHERE s.state = 'active' \
           AND EXISTS (SELECT 1 FROM environments e WHERE e.id = $1) \
         ORDER BY greatest(coalesce((s.health->>'disk_bytes')::float8, 0) / s.capacity_bytes, \
                           coalesce((s.health->>'events_per_s')::float8, 0) / s.capacity_events_s), \
                  (SELECT count(*) FROM analytics_placements p WHERE p.shard_id = s.id), s.created_at \
         LIMIT 1 \
         ON CONFLICT (environment_id) DO NOTHING",
    )
    .bind(environment_id)
    .execute(db)
    .await?;
    sqlx::query_scalar("SELECT shard_id FROM analytics_placements WHERE environment_id = $1")
        .bind(environment_id)
        .fetch_optional(db)
        .await
}

/// Environments per shard.
pub async fn counts(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, i64)>, sqlx::Error> {
    sqlx::query_as("SELECT shard_id, count(*) FROM analytics_placements GROUP BY shard_id").fetch_all(db).await
}

/// Starts a move: `false` when the environment is unplaced, already moving,
/// or already on `target`.
pub async fn begin_move(db: impl PgExecutor<'_>, environment_id: Uuid, target: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE analytics_placements SET state = 'moving', target_shard_id = $2, phase = 'copying', updated_at = now() \
         WHERE environment_id = $1 AND state = 'active' AND shard_id <> $2",
    )
    .bind(environment_id)
    .bind(target)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn set_phase(db: impl PgExecutor<'_>, environment_id: Uuid, phase: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE analytics_placements SET phase = $2, updated_at = now() WHERE environment_id = $1 AND state = 'moving'",
    )
    .bind(environment_id)
    .bind(phase)
    .execute(db)
    .await
    .map(|_| ())
}

/// The flip: the target owns the environment from now on.
pub async fn flip(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE analytics_placements SET shard_id = target_shard_id, state = 'active', target_shard_id = NULL, \
           phase = NULL, version = version + 1, updated_at = now() \
         WHERE environment_id = $1 AND state = 'moving'",
    )
    .bind(environment_id)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// A move that failed before its flip: nothing changes.
pub async fn abort_move(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE analytics_placements SET state = 'active', target_shard_id = NULL, phase = NULL, updated_at = now() \
         WHERE environment_id = $1 AND state = 'moving'",
    )
    .bind(environment_id)
    .execute(db)
    .await
    .map(|_| ())
}

/// Places the environment on `target` outright (a rebuild after its shard died).
pub async fn replace(db: impl PgExecutor<'_>, environment_id: Uuid, target: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE analytics_placements SET shard_id = $2, state = 'active', target_shard_id = NULL, phase = NULL, \
           version = version + 1, updated_at = now() WHERE environment_id = $1",
    )
    .bind(environment_id)
    .bind(target)
    .execute(db)
    .await
    .map(|_| ())
}

/// Environments placed on a shard.
pub async fn environments_on(db: impl PgExecutor<'_>, shard_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT environment_id FROM analytics_placements WHERE shard_id = $1 ORDER BY environment_id")
        .bind(shard_id)
        .fetch_all(db)
        .await
}
