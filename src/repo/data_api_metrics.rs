//! What the Data API's service counted (insights.md "The Data API, as built"): requests, errors and how
//! many answers took how long, one row per database and minute in which a request came. Set-based
//! upserts; nothing is kept in memory.

use futures_util::stream::BoxStream;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

/// What one report counted for a database.
#[derive(Debug, PartialEq)]
pub struct Counted {
    pub db_ref: String,
    pub requests: i64,
    pub errors_4xx: i64,
    pub errors_5xx: i64,
    /// How many answers fell in each latency step; the zeros at its end may be missing.
    pub latency: Vec<i32>,
}

/// Adds a report to this minute's rows; every instance adds its own. A database that is not known is
/// passed over, and so is a second entry of the same one. Written in the databases' order, so that two
/// reports at once cannot end in a deadlock.
pub async fn record(db: impl PgExecutor<'_>, counted: &[Counted]) -> Result<(), sqlx::Error> {
    if counted.is_empty() {
        return Ok(());
    }
    // An array of arrays has to be rectangular: each list goes as the text of its own.
    let latency = |c: &Counted| {
        let counts: Vec<String> = c.latency.iter().map(i32::to_string).collect();
        format!("{{{}}}", counts.join(","))
    };
    sqlx::query(
        "INSERT INTO data_api_metrics AS m (database_id, step_s, bucket, requests, errors_4xx, errors_5xx, latency) \
         SELECT DISTINCT ON (d.id) d.id, 60, date_trunc('minute', now()), t.requests, t.errors_4xx, t.errors_5xx, \
                t.latency::integer[] \
           FROM unnest($1::text[], $2::bigint[], $3::bigint[], $4::bigint[], $5::text[]) WITH ORDINALITY \
                AS t(ref, requests, errors_4xx, errors_5xx, latency, n) \
           JOIN databases d ON d.ref = t.ref AND d.deleted_at IS NULL \
          ORDER BY d.id, t.n \
         ON CONFLICT (database_id, step_s, bucket) DO UPDATE SET \
                requests = m.requests + EXCLUDED.requests, errors_4xx = m.errors_4xx + EXCLUDED.errors_4xx, \
                errors_5xx = m.errors_5xx + EXCLUDED.errors_5xx, \
                latency = coalesce((SELECT array_agg(least(coalesce(s.a, 0)::bigint + coalesce(s.b, 0), \
                                                           2147483647)::integer ORDER BY s.step) \
                                      FROM unnest(m.latency, EXCLUDED.latency) WITH ORDINALITY AS s(a, b, step)), '{}')",
    )
    .bind(counted.iter().map(|c| c.db_ref.as_str()).collect::<Vec<&str>>())
    .bind(counted.iter().map(|c| c.requests).collect::<Vec<i64>>())
    .bind(counted.iter().map(|c| c.errors_4xx).collect::<Vec<i64>>())
    .bind(counted.iter().map(|c| c.errors_5xx).collect::<Vec<i64>>())
    .bind(counted.iter().map(latency).collect::<Vec<String>>())
    .execute(db)
    .await
    .map(|_| ())
}

/// Rolls the finished minutes of the last 3 hours up into hours (idempotent) and deletes rows past
/// their retention (60 s: a day, 3600 s: 30 days).
pub async fn roll_up(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH minutes AS (\
           SELECT database_id, date_trunc('hour', bucket) AS hour, requests, errors_4xx, errors_5xx, latency \
             FROM data_api_metrics \
            WHERE step_s = 60 AND bucket >= date_trunc('hour', now()) - interval '3 hours' \
              AND bucket < date_trunc('hour', now())), \
         steps AS (\
           SELECT database_id, hour, step, least(sum(answers), 2147483647)::integer AS answers \
             FROM minutes, unnest(latency) WITH ORDINALITY AS s(answers, step) GROUP BY database_id, hour, step), \
         latencies AS (\
           SELECT database_id, hour, array_agg(answers ORDER BY step) AS latency FROM steps GROUP BY database_id, hour) \
         INSERT INTO data_api_metrics AS m (database_id, step_s, bucket, requests, errors_4xx, errors_5xx, latency) \
         SELECT i.database_id, 3600, i.hour, sum(i.requests), sum(i.errors_4xx), sum(i.errors_5xx), \
                coalesce(l.latency, '{}') \
           FROM minutes i LEFT JOIN latencies l ON l.database_id = i.database_id AND l.hour = i.hour \
          GROUP BY i.database_id, i.hour, l.latency \
         ON CONFLICT (database_id, step_s, bucket) DO UPDATE SET \
                requests = EXCLUDED.requests, errors_4xx = EXCLUDED.errors_4xx, errors_5xx = EXCLUDED.errors_5xx, \
                latency = EXCLUDED.latency",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM data_api_metrics WHERE (step_s = 60 AND bucket < now() - interval '1 day') \
            OR (step_s = 3600 AND bucket < now() - interval '30 days')",
    )
    .execute(conn)
    .await
    .map(|_| ())
}

/// The database of one of the project's environments: `None` when the environment is not the
/// project's, `Some(None)` when it has no database.
pub async fn environment_database(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    environment_id: Uuid,
) -> Result<Option<Option<Uuid>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT d.id FROM environments e \
           LEFT JOIN databases d ON d.environment_id = e.id AND d.kind = 'project' AND d.deleted_at IS NULL \
          WHERE e.id = $1 AND e.project_id = $2",
    )
    .bind(environment_id)
    .bind(project_id)
    .fetch_optional(db)
    .await
}

/// What was counted in one minute or hour.
#[derive(Debug, FromRow)]
pub struct Row {
    pub bucket: OffsetDateTime,
    pub requests: i64,
    pub errors_4xx: i64,
    pub errors_5xx: i64,
    pub latency: Vec<i32>,
}

/// A database's rows from `from` on, the oldest first. With `use_hours`, hour rows serve the hours
/// already rolled up and minutes the rest.
pub fn rows(
    conn: &mut PgConnection,
    database_id: Uuid,
    from: OffsetDateTime,
    use_hours: bool,
) -> BoxStream<'_, Result<Row, sqlx::Error>> {
    sqlx::query_as(
        "WITH cut AS (SELECT CASE WHEN $3 THEN coalesce(max(bucket) + interval '1 hour', $2) ELSE $2 END AS c \
                        FROM data_api_metrics WHERE database_id = $1 AND step_s = 3600 AND bucket >= $2) \
         SELECT bucket, requests, errors_4xx, errors_5xx, latency FROM data_api_metrics \
          WHERE $3 AND database_id = $1 AND step_s = 3600 AND bucket >= $2 \
         UNION ALL \
         SELECT bucket, requests, errors_4xx, errors_5xx, latency FROM data_api_metrics, cut \
          WHERE database_id = $1 AND step_s = 60 AND bucket >= cut.c \
          ORDER BY bucket",
    )
    .bind(database_id)
    .bind(from)
    .bind(use_hours)
    .fetch(conn)
}
