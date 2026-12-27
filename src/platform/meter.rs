//! The hourly usage sample (platform-billing.md "Meters"): one replica, one transaction,
//! one `INSERT … SELECT` per meter into `platform_usage`. It reads the state the control plane
//! already keeps (instance states and memory limits, reported database sizes, cumulative byte
//! counters) and holds nothing in memory.

use time::{Duration, OffsetDateTime};

use super::{LOCK, WIB, WORKSPACE_LEVEL};

/// Samples run at most this often.
pub const EVERY: Duration = Duration::hours(1);
/// The time one sample may count: after a longer gap (control plane down) the rest is not
/// counted, so nobody pays for a guess.
pub const MAX_HOURS: f64 = 2.0;
/// Usage rows are kept this long.
pub const KEEP_DAYS: i64 = 400;

const GIB: f64 = 1_073_741_824.0;

const UPSERT: &str = "ON CONFLICT (workspace_id, day, meter, project_id) \
                      DO UPDATE SET quantity = platform_usage.quantity + excluded.quantity";

/// Runs a sample if one is due and this replica gets the lock. `Ok(Some(hours))`: sampled,
/// counting that many hours (0 on the very first sample, which only sets the cursor and the
/// counters' starting values).
pub async fn sample(db: &crate::pool::Db, now: OffsetDateTime) -> Result<Option<f64>, sqlx::Error> {
    let mut tx = db.begin().await?;
    let locked: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)").bind(LOCK).fetch_one(&mut *tx).await?;
    if !locked {
        return Ok(None);
    }
    let last: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT sampled_at FROM platform_meter_state FOR UPDATE").fetch_one(&mut *tx).await?;
    if last.is_some_and(|last| now - last < EVERY) {
        return Ok(None);
    }
    let hours = last.map_or(0.0, |last| ((now - last).as_seconds_f64() / 3600.0).clamp(0.0, MAX_HOURS));
    let day = now.to_offset(WIB).date();
    let nil = WORKSPACE_LEVEL;

    if hours > 0.0 {
        // Memory limit of running service instances (builds and system workloads are not a
        // workspace's). An add-on's are of the project that it was added to.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO platform_usage (workspace_id, project_id, day, meter, quantity) \
             SELECT p.workspace_id, COALESCE(o.project_id, p.id), $1, 'compute', \
                    sum(i.memory_bytes)::float8 / {GIB} * $2 \
             FROM instances i JOIN environments e ON e.id = i.environment_id JOIN projects p ON p.id = e.project_id \
             LEFT JOIN environments o ON o.id = p.addon_of \
             WHERE i.kind = 'container' AND i.service_id IS NOT NULL AND i.state = 'running' \
             GROUP BY p.workspace_id, COALESCE(o.project_id, p.id) {UPSERT}"
        )))
        .bind(day)
        .bind(hours)
        .execute(&mut *tx)
        .await?;
        // Running Postgres instances; a sleeping database has none running.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO platform_usage (workspace_id, project_id, day, meter, quantity) \
             SELECT d.workspace_id, COALESCE(d.project_id, $3), $1, 'database_compute', \
                    sum(i.memory_bytes)::float8 / {GIB} * $2 \
             FROM instances i JOIN databases d ON d.id = i.database_id \
             WHERE i.kind = 'postgres' AND i.state = 'running' \
             GROUP BY d.workspace_id, COALESCE(d.project_id, $3) {UPSERT}"
        )))
        .bind(day)
        .bind(hours)
        .bind(nil)
        .execute(&mut *tx)
        .await?;
        // The size each live database last reported (the larger copy during a move).
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO platform_usage (workspace_id, project_id, day, meter, quantity) \
             SELECT d.workspace_id, COALESCE(d.project_id, $3), $1, 'database_storage', \
                    sum(s.size)::float8 / {GIB} * $2 / 24 \
             FROM databases d \
             JOIN LATERAL (SELECT max((i.postgres->>'size_bytes')::bigint) AS size FROM instances i \
                           WHERE i.database_id = d.id AND i.kind = 'postgres') s ON s.size IS NOT NULL \
             WHERE d.deleted_at IS NULL \
             GROUP BY d.workspace_id, COALESCE(d.project_id, $3) {UPSERT}"
        )))
        .bind(day)
        .bind(hours)
        .bind(nil)
        .execute(&mut *tx)
        .await?;
        // Projects that exist, for per-project plan prices.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO platform_usage (workspace_id, project_id, day, meter, quantity) \
             SELECT p.workspace_id, p.id, $1, 'projects', $2 / 24 FROM projects p WHERE p.addon_of IS NULL {UPSERT}"
        )))
        .bind(day)
        .bind(hours)
        .execute(&mut *tx)
        .await?;
    }

    // Bytes sent to clients: deltas of the routers' cumulative counters. On the first sample
    // every counter only sets its starting value; later, a counter not seen before (a new
    // service or router) counts from zero, and one that went down (a restart) counts its value.
    let first = last.is_none();
    for (source, current) in [
        (
            "http",
            "SELECT s.runtime_id::text AS key, s.bytes_to_client AS value, p.workspace_id, p.id AS project_id \
             FROM http_service_stats s JOIN service_runtimes r ON r.id = s.runtime_id \
             JOIN projects p ON p.id = r.project_id",
        ),
        (
            "database",
            "SELECT s.database_id::text || ':' || s.router_instance_id::text AS key, s.bytes_to_client AS value, \
                    d.workspace_id, COALESCE(d.project_id, '00000000-0000-0000-0000-000000000000'::uuid) AS project_id \
             FROM database_router_stats s JOIN databases d ON d.id = s.database_id",
        ),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "WITH cur AS ({current}), \
             delta AS ( \
               SELECT cur.workspace_id, cur.project_id, \
                      CASE WHEN c.last IS NULL THEN CASE WHEN $3 THEN 0 ELSE cur.value END \
                           WHEN cur.value < c.last THEN cur.value \
                           ELSE cur.value - c.last END AS bytes \
               FROM cur LEFT JOIN platform_meter_counters c ON c.source = $2 AND c.key = cur.key), \
             saved AS ( \
               INSERT INTO platform_meter_counters (source, key, last) SELECT $2, key, value FROM cur \
               ON CONFLICT (source, key) DO UPDATE SET last = excluded.last) \
             INSERT INTO platform_usage (workspace_id, project_id, day, meter, quantity) \
             SELECT workspace_id, project_id, $1, 'egress', sum(bytes)::float8 / {GIB} FROM delta \
             GROUP BY workspace_id, project_id HAVING sum(bytes) > 0 {UPSERT}"
        )))
        .bind(day)
        .bind(source)
        .bind(first)
        .execute(&mut *tx)
        .await?;
    }
    // Counters of services and routers that are gone.
    sqlx::query(
        "DELETE FROM platform_meter_counters c WHERE \
         (c.source = 'http' AND NOT EXISTS (SELECT 1 FROM http_service_stats s WHERE s.runtime_id::text = c.key)) \
         OR (c.source = 'database' AND NOT EXISTS (SELECT 1 FROM database_router_stats s \
             WHERE s.database_id::text || ':' || s.router_instance_id::text = c.key))",
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query("DELETE FROM platform_usage WHERE day < $1")
        .bind(day - Duration::days(KEEP_DAYS))
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE platform_meter_state SET sampled_at = $1").bind(now).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Some(hours))
}
