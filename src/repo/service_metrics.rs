//! Service metrics (OB-01, insights.md "Services, as built"): HTTP router
//! counters and restarts per runtime (`service_metrics`), CPU and memory per
//! app instance (`service_usage`), state changes (`service_events`). Set-based
//! upserts; nothing is kept in memory.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::repo::compute::HttpStat;

/// A router report's counters, into each runtime's minute (unknown runtimes
/// are ignored). Latencies keep the worst report of the minute.
pub async fn record_router(conn: &mut PgConnection, stats: &[HttpStat]) -> Result<(), sqlx::Error> {
    let stats: Vec<&HttpStat> = stats.iter().filter(|s| s.requests > 0 || s.wakes > 0).collect();
    if stats.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO service_metrics AS m (runtime_id, step_s, bucket, requests, errors_5xx, latency_p50_ms, \
                                           latency_p95_ms, bytes_out, wakes) \
         SELECT t.id, 60, date_trunc('minute', now()), t.requests, t.s5, t.p50, t.p95, t.bytes_out, t.wakes \
           FROM UNNEST($1::uuid[], $2::bigint[], $3::bigint[], $4::int[], $5::int[], $6::bigint[], $7::bigint[]) \
                AS t(id, requests, s5, p50, p95, bytes_out, wakes) \
           JOIN service_runtimes r ON r.id = t.id \
         ON CONFLICT (runtime_id, step_s, bucket) DO UPDATE SET \
                requests = m.requests + EXCLUDED.requests, errors_5xx = m.errors_5xx + EXCLUDED.errors_5xx, \
                latency_p50_ms = greatest(m.latency_p50_ms, EXCLUDED.latency_p50_ms), \
                latency_p95_ms = greatest(m.latency_p95_ms, EXCLUDED.latency_p95_ms), \
                bytes_out = m.bytes_out + EXCLUDED.bytes_out, wakes = m.wakes + EXCLUDED.wakes",
    )
    .bind(stats.iter().map(|s| s.runtime_id).collect::<Vec<Uuid>>())
    .bind(stats.iter().map(|s| s.requests).collect::<Vec<i64>>())
    .bind(stats.iter().map(|s| s.status[3]).collect::<Vec<i64>>())
    .bind(stats.iter().map(|s| s.latency_p50_ms).collect::<Vec<Option<i32>>>())
    .bind(stats.iter().map(|s| s.latency_p95_ms).collect::<Vec<Option<i32>>>())
    .bind(stats.iter().map(|s| s.bytes_out).collect::<Vec<i64>>())
    .bind(stats.iter().map(|s| s.wakes).collect::<Vec<i64>>())
    .execute(conn)
    .await
    .map(|_| ())
}

/// An app instance of a node as stored before its report is applied.
#[derive(Debug, FromRow)]
pub struct AppBefore {
    pub instance_id: Uuid,
    pub runtime_id: Uuid,
    pub state: String,
    pub restarts: i32,
}

/// The app instances among `ids` that run on `node_id`, with their runtime.
pub async fn app_instances(
    conn: &mut PgConnection,
    node_id: Uuid,
    ids: &[Uuid],
) -> Result<Vec<AppBefore>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as(
        "SELECT i.id AS instance_id, r.id AS runtime_id, i.state, i.restarts \
           FROM instances i \
           JOIN service_runtimes r ON r.service_id = i.service_id AND r.environment_id = i.environment_id \
          WHERE i.node_id = $1 AND i.id = ANY($2) AND i.service_id IS NOT NULL",
    )
    .bind(node_id)
    .bind(ids)
    .fetch_all(conn)
    .await
}

/// What a report says about one app instance.
pub struct AppAfter<'a> {
    pub instance_id: Uuid,
    pub state: &'a str,
    pub restarts: i32,
    pub cpu_millis: Option<i64>,
    pub memory_bytes: Option<i64>,
}

/// Usage samples of one report, column by column.
#[derive(Default)]
struct Usage {
    runtimes: Vec<Uuid>,
    instances: Vec<Uuid>,
    cpu: Vec<Option<i64>>,
    memory: Vec<Option<i64>>,
}

/// Usage samples, restarts (the counter's increase) and state changes of
/// a report's app instances, into their runtime's minute.
pub async fn record_app_reports(
    conn: &mut PgConnection,
    before: &[AppBefore],
    after: &[AppAfter<'_>],
) -> Result<(), sqlx::Error> {
    let mut usage = Usage::default();
    let mut restarts: (Vec<Uuid>, Vec<i64>) = Default::default();
    let mut events: (Vec<Uuid>, Vec<&str>) = Default::default();
    for b in before {
        let Some(a) = after.iter().find(|a| a.instance_id == b.instance_id) else { continue };
        let positive = |v: Option<i64>| v.filter(|v| *v >= 0);
        let (cpu, memory) = (positive(a.cpu_millis), positive(a.memory_bytes));
        if a.state == "running" && (cpu.is_some() || memory.is_some()) {
            usage.runtimes.push(b.runtime_id);
            usage.instances.push(b.instance_id);
            usage.cpu.push(cpu);
            usage.memory.push(memory);
        }
        if a.restarts > b.restarts {
            restarts.0.push(b.runtime_id);
            restarts.1.push(i64::from(a.restarts - b.restarts));
        }
        if a.state != b.state {
            events.0.push(b.runtime_id);
            events.1.push(a.state);
        }
    }
    if !usage.runtimes.is_empty() {
        sqlx::query(
            "INSERT INTO service_usage AS u (runtime_id, instance_id, step_s, bucket, cpu_sum, cpu_n, memory_bytes) \
             SELECT s.runtime_id, s.instance_id, 60, date_trunc('minute', now()), coalesce(s.cpu, 0), \
                    (s.cpu IS NOT NULL)::int, s.memory \
               FROM UNNEST($1::uuid[], $2::uuid[], $3::bigint[], $4::bigint[]) AS s(runtime_id, instance_id, cpu, memory) \
             ON CONFLICT (runtime_id, step_s, bucket, instance_id) DO UPDATE SET \
                    cpu_sum = u.cpu_sum + EXCLUDED.cpu_sum, cpu_n = u.cpu_n + EXCLUDED.cpu_n, \
                    memory_bytes = greatest(u.memory_bytes, EXCLUDED.memory_bytes)",
        )
        .bind(&usage.runtimes)
        .bind(&usage.instances)
        .bind(&usage.cpu)
        .bind(&usage.memory)
        .execute(&mut *conn)
        .await?;
    }
    if !restarts.0.is_empty() {
        sqlx::query(
            "INSERT INTO service_metrics AS m (runtime_id, step_s, bucket, restarts) \
             SELECT s.runtime_id, 60, date_trunc('minute', now()), sum(s.n) \
               FROM UNNEST($1::uuid[], $2::bigint[]) AS s(runtime_id, n) GROUP BY s.runtime_id \
             ON CONFLICT (runtime_id, step_s, bucket) DO UPDATE SET restarts = m.restarts + EXCLUDED.restarts",
        )
        .bind(&restarts.0)
        .bind(&restarts.1)
        .execute(&mut *conn)
        .await?;
    }
    if !events.0.is_empty() {
        sqlx::query("INSERT INTO service_events (runtime_id, state) SELECT * FROM UNNEST($1::uuid[], $2::text[])")
            .bind(&events.0)
            .bind(&events.1)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// Rolls the finished minutes of the last 3 hours up into hours (idempotent)
/// and deletes rows past their retention (60 s: a day, 3600 s and state
/// changes: 30 days).
pub async fn roll_up(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO service_metrics AS m (runtime_id, step_s, bucket, requests, errors_5xx, latency_p50_ms, \
                                           latency_p95_ms, bytes_out, wakes, restarts) \
         SELECT runtime_id, 3600, date_trunc('hour', bucket), sum(requests), sum(errors_5xx), max(latency_p50_ms), \
                max(latency_p95_ms), sum(bytes_out), sum(wakes), sum(restarts) \
           FROM service_metrics \
          WHERE step_s = 60 AND bucket >= date_trunc('hour', now()) - interval '3 hours' \
            AND bucket < date_trunc('hour', now()) \
          GROUP BY runtime_id, date_trunc('hour', bucket) \
         ON CONFLICT (runtime_id, step_s, bucket) DO UPDATE SET \
                requests = EXCLUDED.requests, errors_5xx = EXCLUDED.errors_5xx, \
                latency_p50_ms = EXCLUDED.latency_p50_ms, latency_p95_ms = EXCLUDED.latency_p95_ms, \
                bytes_out = EXCLUDED.bytes_out, wakes = EXCLUDED.wakes, restarts = EXCLUDED.restarts",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO service_usage AS u (runtime_id, instance_id, step_s, bucket, cpu_sum, cpu_n, memory_bytes) \
         SELECT runtime_id, instance_id, 3600, date_trunc('hour', bucket), sum(cpu_sum), sum(cpu_n), max(memory_bytes) \
           FROM service_usage \
          WHERE step_s = 60 AND bucket >= date_trunc('hour', now()) - interval '3 hours' \
            AND bucket < date_trunc('hour', now()) \
          GROUP BY runtime_id, instance_id, date_trunc('hour', bucket) \
         ON CONFLICT (runtime_id, step_s, bucket, instance_id) DO UPDATE SET \
                cpu_sum = EXCLUDED.cpu_sum, cpu_n = EXCLUDED.cpu_n, memory_bytes = EXCLUDED.memory_bytes",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM service_metrics WHERE (step_s = 60 AND bucket < now() - interval '1 day') \
            OR (step_s = 3600 AND bucket < now() - interval '30 days')",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM service_usage WHERE (step_s = 60 AND bucket < now() - interval '1 day') \
            OR (step_s = 3600 AND bucket < now() - interval '30 days')",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM service_events WHERE at < now() - interval '30 days'").execute(conn).await.map(|_| ())
}

/// One aggregated bucket of a service's series.
#[derive(Debug, FromRow)]
pub struct Bucket {
    pub bucket: OffsetDateTime,
    pub requests: Option<i64>,
    pub errors_5xx: Option<i64>,
    pub latency_p50_ms: Option<i32>,
    pub latency_p95_ms: Option<i32>,
    pub bytes_out: Option<i64>,
    pub wakes: Option<i64>,
    pub restarts: Option<i64>,
    /// Mean CPU of each replica, summed over the replicas.
    pub cpu_millis: Option<f64>,
    /// Peak memory of each replica, summed over the replicas.
    pub memory_bytes: Option<i64>,
}

/// A runtime's buckets of `step_s` from `from` on. With `use_hours`, hour
/// rows serve the hours already rolled up and minutes the rest.
pub async fn buckets(
    db: impl PgExecutor<'_>,
    runtime_id: Uuid,
    step_s: i32,
    from: OffsetDateTime,
    use_hours: bool,
) -> Result<Vec<Bucket>, sqlx::Error> {
    sqlx::query_as(
        "WITH cut AS (SELECT CASE WHEN $4 THEN coalesce(max(bucket) + interval '1 hour', $3) ELSE $3 END AS c \
                        FROM service_metrics WHERE runtime_id = $1 AND step_s = 3600 AND bucket >= $3), \
              ucut AS (SELECT CASE WHEN $4 THEN coalesce(max(bucket) + interval '1 hour', $3) ELSE $3 END AS c \
                         FROM service_usage WHERE runtime_id = $1 AND step_s = 3600 AND bucket >= $3), \
              m AS (SELECT bucket AS b, requests, errors_5xx, latency_p50_ms, latency_p95_ms, bytes_out, wakes, restarts \
                      FROM service_metrics, cut \
                     WHERE $4 AND runtime_id = $1 AND step_s = 3600 AND bucket >= $3 AND bucket < cut.c \
                    UNION ALL \
                    SELECT date_bin(make_interval(secs => $2), bucket, TIMESTAMPTZ 'epoch'), requests, errors_5xx, \
                           latency_p50_ms, latency_p95_ms, bytes_out, wakes, restarts \
                      FROM service_metrics, cut \
                     WHERE runtime_id = $1 AND step_s = 60 AND bucket >= greatest(cut.c, $3)), \
              mb AS (SELECT b, sum(requests)::bigint AS requests, sum(errors_5xx)::bigint AS errors_5xx, \
                            max(latency_p50_ms) AS latency_p50_ms, max(latency_p95_ms) AS latency_p95_ms, \
                            sum(bytes_out)::bigint AS bytes_out, sum(wakes)::bigint AS wakes, \
                            sum(restarts)::bigint AS restarts \
                       FROM m GROUP BY b), \
              u AS (SELECT bucket AS b, instance_id, cpu_sum, cpu_n, memory_bytes \
                      FROM service_usage, ucut \
                     WHERE $4 AND runtime_id = $1 AND step_s = 3600 AND bucket >= $3 AND bucket < ucut.c \
                    UNION ALL \
                    SELECT date_bin(make_interval(secs => $2), bucket, TIMESTAMPTZ 'epoch'), instance_id, cpu_sum, \
                           cpu_n, memory_bytes \
                      FROM service_usage, ucut \
                     WHERE runtime_id = $1 AND step_s = 60 AND bucket >= greatest(ucut.c, $3)), \
              per AS (SELECT b, sum(cpu_sum) / nullif(sum(cpu_n), 0) AS cpu, max(memory_bytes) AS memory \
                        FROM u GROUP BY b, instance_id), \
              ub AS (SELECT b, sum(cpu) AS cpu_millis, sum(memory)::bigint AS memory_bytes FROM per GROUP BY b) \
         SELECT coalesce(mb.b, ub.b) AS bucket, mb.requests, mb.errors_5xx, mb.latency_p50_ms, mb.latency_p95_ms, \
                mb.bytes_out, mb.wakes, mb.restarts, ub.cpu_millis, ub.memory_bytes \
           FROM mb FULL JOIN ub ON ub.b = mb.b ORDER BY 1",
    )
    .bind(runtime_id)
    .bind(step_s)
    .bind(from)
    .bind(use_hours)
    .fetch_all(db)
    .await
}

/// State changes of a runtime's instances since `since`, with the last one
/// before it first (where the first span starts), oldest first.
pub async fn state_events(
    db: impl PgExecutor<'_>,
    runtime_id: Uuid,
    since: OffsetDateTime,
) -> Result<Vec<(OffsetDateTime, String)>, sqlx::Error> {
    sqlx::query_as(
        "(SELECT at, state FROM service_events WHERE runtime_id = $1 AND at < $2 ORDER BY at DESC LIMIT 1) \
         UNION ALL \
         (SELECT at, state FROM service_events WHERE runtime_id = $1 AND at >= $2 ORDER BY at LIMIT 2000)",
    )
    .bind(runtime_id)
    .bind(since)
    .fetch_all(db)
    .await
}
