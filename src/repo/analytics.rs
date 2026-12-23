//! Web analytics counters (insights.md "Storage"): settings, the rollups,
//! the day's uniqueness table and the daily salt. Every write of the ingest
//! path is one set-based statement over the arrays of a batch.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

pub const DEFAULT_TIME_ZONE: &str = "Asia/Jakarta";

// ---------------------------------------------------------------- settings

#[derive(Debug, FromRow)]
pub struct SettingsRow {
    pub enabled: bool,
    pub time_zone: String,
    pub excluded_paths: Vec<String>,
    pub receiving: bool,
}

impl Default for SettingsRow {
    fn default() -> Self {
        Self { enabled: false, time_zone: DEFAULT_TIME_ZONE.to_owned(), excluded_paths: Vec::new(), receiving: false }
    }
}

pub async fn settings(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<SettingsRow, sqlx::Error> {
    let row: Option<SettingsRow> = sqlx::query_as(
        "SELECT enabled, time_zone, excluded_paths, first_event_at IS NOT NULL AS receiving \
         FROM analytics_settings WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(db)
    .await?;
    Ok(row.unwrap_or_default())
}

pub async fn put_settings(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    enabled: bool,
    time_zone: &str,
    excluded_paths: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO analytics_settings AS s (project_id, enabled, time_zone, excluded_paths) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (project_id) DO UPDATE SET enabled = EXCLUDED.enabled, time_zone = EXCLUDED.time_zone, \
           excluded_paths = EXCLUDED.excluded_paths, updated_at = now()",
    )
    .bind(project_id)
    .bind(enabled)
    .bind(time_zone)
    .bind(excluded_paths)
    .execute(db)
    .await
    .map(|_| ())
}

/// Whether Postgres knows the time zone by this name.
pub async fn is_time_zone(db: impl PgExecutor<'_>, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1)").bind(name).fetch_one(db).await
}

/// What the ingest path knows about the environment events belong to.
#[derive(Debug, FromRow)]
pub struct TargetRow {
    /// The id the caller asked for (a service runtime or an environment).
    pub key: Uuid,
    pub environment_id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub enabled: bool,
    pub excluded_paths: Vec<String>,
    pub receiving: bool,
    /// The time zone's offset from UTC right now, in seconds.
    pub offset_s: i32,
    pub preview: bool,
}

const TARGET_COLUMNS: &str = "e.id AS environment_id, e.project_id, e.workspace_id, COALESCE(s.enabled, false) AS enabled, \
     COALESCE(s.excluded_paths, '{}') AS excluded_paths, COALESCE(s.first_event_at IS NOT NULL, false) AS receiving, \
     EXTRACT(epoch FROM (now() AT TIME ZONE COALESCE(s.time_zone, 'Asia/Jakarta')) - (now() AT TIME ZONE 'UTC'))::int \
       AS offset_s, e.kind = 'preview' AS preview";

/// Targets of service runtimes (the ids of an HTTP router report).
pub async fn targets_of_runtimes(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<Vec<TargetRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT r.id AS key, {TARGET_COLUMNS} FROM service_runtimes r \
         JOIN environments e ON e.id = r.environment_id \
         LEFT JOIN analytics_settings s ON s.project_id = e.project_id WHERE r.id = ANY($1)"
    )))
    .bind(ids)
    .fetch_all(db)
    .await
}

pub async fn target_of_environment(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<TargetRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT e.id AS key, {TARGET_COLUMNS} FROM environments e \
         LEFT JOIN analytics_settings s ON s.project_id = e.project_id WHERE e.id = $1"
    )))
    .bind(id)
    .fetch_optional(db)
    .await
}

/// Marks projects as receiving (their first counted event).
pub async fn mark_receiving(db: impl PgExecutor<'_>, project_ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE analytics_settings SET first_event_at = now() WHERE project_id = ANY($1) AND first_event_at IS NULL",
    )
    .bind(project_ids)
    .execute(db)
    .await
    .map(|_| ())
}

// ------------------------------------------------------------------ ingest

/// Custom event names the projects have used.
pub async fn event_names(db: impl PgExecutor<'_>, project_ids: &[Uuid]) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as("SELECT project_id, name FROM analytics_event_names WHERE project_id = ANY($1)")
        .bind(project_ids)
        .fetch_all(db)
        .await
}

/// Adds names while the project has fewer than `max`; returns the ones it
/// now has among `names` (a concurrent writer may have added some).
pub async fn admit_event_names(
    conn: &mut PgConnection,
    project_id: Uuid,
    names: &[&str],
    max: i64,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query(
        "INSERT INTO analytics_event_names (project_id, name) \
         SELECT $1, t.name FROM UNNEST($2::text[]) WITH ORDINALITY AS t(name, i) \
         WHERE EXISTS (SELECT 1 FROM projects WHERE id = $1) AND t.i <= $3 - \
               (SELECT count(*) FROM analytics_event_names WHERE project_id = $1) \
         ORDER BY t.name ON CONFLICT DO NOTHING",
    )
    .bind(project_id)
    .bind(names)
    .bind(max)
    .execute(&mut *conn)
    .await?;
    sqlx::query_scalar("SELECT name FROM analytics_event_names WHERE project_id = $1 AND name = ANY($2)")
        .bind(project_id)
        .bind(names)
        .fetch_all(conn)
        .await
}

/// `seen_rows` of the given environment days (missing: no row yet).
pub async fn day_rows(
    db: impl PgExecutor<'_>,
    environments: &[Uuid],
    days: &[Date],
) -> Result<Vec<(Uuid, Date, i32)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.environment_id, d.day, d.seen_rows FROM UNNEST($1::uuid[], $2::date[]) AS t(env, day) \
         JOIN analytics_days d ON d.environment_id = t.env AND d.day = t.day",
    )
    .bind(environments)
    .bind(days)
    .fetch_all(db)
    .await
}

/// Positions (0-based) of the given keys that already have a daily row.
pub async fn existing_keys(
    db: impl PgExecutor<'_>,
    environments: &[Uuid],
    days: &[Date],
    dimensions: &[i16],
    keys: &[&str],
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT t.i - 1 FROM UNNEST($1::uuid[], $2::date[], $3::smallint[], $4::text[]) WITH ORDINALITY \
              AS t(env, day, dim, key, i) \
         JOIN analytics_daily d ON d.environment_id = t.env AND d.day = t.day AND d.dimension = t.dim \
              AND d.key = t.key",
    )
    .bind(environments)
    .bind(days)
    .bind(dimensions)
    .bind(keys)
    .fetch_all(db)
    .await
}

/// How many keys each given (environment, day, dimension) holds.
pub async fn key_counts(
    db: impl PgExecutor<'_>,
    environments: &[Uuid],
    days: &[Date],
    dimensions: &[i16],
) -> Result<Vec<(i64, i64)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT t.i - 1, (SELECT count(*) FROM analytics_daily d WHERE d.environment_id = t.env AND d.day = t.day \
                          AND d.dimension = t.dim) \
         FROM UNNEST($1::uuid[], $2::date[], $3::smallint[]) WITH ORDINALITY AS t(env, day, dim, i)",
    )
    .bind(environments)
    .bind(days)
    .bind(dimensions)
    .fetch_all(db)
    .await
}

/// Upserts one row per visitor of the batch and returns, for each, the time
/// of their previous event of the day (`None`: first sight today).
pub async fn touch_visitors(
    db: impl PgExecutor<'_>,
    environments: &[Uuid],
    days: &[Date],
    hashes: &[i64],
    last_at: &[OffsetDateTime],
) -> Result<Vec<(Uuid, Date, i64, Option<OffsetDateTime>)>, sqlx::Error> {
    sqlx::query_as(
        "INSERT INTO analytics_seen AS s (environment_id, day, hash, last_at) \
         SELECT t.env, t.day, t.hash, t.last_at \
         FROM UNNEST($1::uuid[], $2::date[], $3::bigint[], $4::timestamptz[]) AS t(env, day, hash, last_at) \
         ORDER BY t.env, t.day, t.hash \
         ON CONFLICT (environment_id, day, hash) DO UPDATE SET last_at = GREATEST(s.last_at, EXCLUDED.last_at) \
         RETURNING new.environment_id, new.day, new.hash, old.last_at",
    )
    .bind(environments)
    .bind(days)
    .bind(hashes)
    .bind(last_at)
    .fetch_all(db)
    .await
}

/// Inserts (visitor, dimension, key) marks and returns the new ones.
pub async fn mark_seen(
    db: impl PgExecutor<'_>,
    environments: &[Uuid],
    days: &[Date],
    hashes: &[i64],
) -> Result<Vec<(Uuid, Date, i64)>, sqlx::Error> {
    sqlx::query_as(
        "INSERT INTO analytics_seen (environment_id, day, hash) \
         SELECT t.env, t.day, t.hash FROM UNNEST($1::uuid[], $2::date[], $3::bigint[]) AS t(env, day, hash) \
         ORDER BY t.env, t.day, t.hash \
         ON CONFLICT (environment_id, day, hash) DO NOTHING RETURNING environment_id, day, hash",
    )
    .bind(environments)
    .bind(days)
    .bind(hashes)
    .fetch_all(db)
    .await
}

/// The increments of one batch, one entry per (environment, hour, dimension, key).
#[derive(Debug, Default)]
pub struct Increments<'a> {
    pub environments: Vec<Uuid>,
    pub hours: Vec<OffsetDateTime>,
    pub days: Vec<Date>,
    pub dimensions: Vec<i16>,
    pub keys: Vec<&'a str>,
    pub pageviews: Vec<i64>,
    pub visits: Vec<i64>,
    pub visitors: Vec<i64>,
    pub active_visitors: Vec<i64>,
}

impl Increments<'_> {
    pub fn len(&self) -> usize {
        self.environments.len()
    }

    pub fn is_empty(&self) -> bool {
        self.environments.is_empty()
    }
}

/// Adds a batch to the hourly and the daily rollup (environments deleted in
/// the meantime are skipped).
pub async fn add(db: impl PgExecutor<'_>, inc: &Increments<'_>) -> Result<(), sqlx::Error> {
    if inc.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "WITH inc AS MATERIALIZED ( \
           SELECT t.* FROM UNNEST($1::uuid[], $2::timestamptz[], $3::date[], $4::smallint[], $5::text[], \
                                  $6::bigint[], $7::bigint[], $8::bigint[], $9::bigint[]) \
                AS t(env, hour, day, dim, key, pv, visits, visitors, active) \
           JOIN environments e ON e.id = t.env), \
         hourly AS ( \
           INSERT INTO analytics_hourly AS a (environment_id, hour, dimension, key, pageviews, visits, visitors, \
                                              active_visitors) \
           SELECT env, hour, dim, key, sum(pv), sum(visits), sum(visitors), sum(active) FROM inc \
           GROUP BY env, hour, dim, key ORDER BY env, hour, dim, key \
           ON CONFLICT (environment_id, hour, dimension, key) DO UPDATE SET \
             pageviews = a.pageviews + EXCLUDED.pageviews, visits = a.visits + EXCLUDED.visits, \
             visitors = a.visitors + EXCLUDED.visitors, \
             active_visitors = a.active_visitors + EXCLUDED.active_visitors) \
         INSERT INTO analytics_daily AS a (environment_id, day, dimension, key, pageviews, visits, visitors) \
         SELECT env, day, dim, key, sum(pv), sum(visits), sum(visitors) FROM inc \
         GROUP BY env, day, dim, key ORDER BY env, day, dim, key \
         ON CONFLICT (environment_id, day, dimension, key) DO UPDATE SET \
           pageviews = a.pageviews + EXCLUDED.pageviews, visits = a.visits + EXCLUDED.visits, \
           visitors = a.visitors + EXCLUDED.visitors",
    )
    .bind(&inc.environments)
    .bind(&inc.hours)
    .bind(&inc.days)
    .bind(&inc.dimensions)
    .bind(&inc.keys)
    .bind(&inc.pageviews)
    .bind(&inc.visits)
    .bind(&inc.visitors)
    .bind(&inc.active_visitors)
    .execute(db)
    .await
    .map(|_| ())
}

/// Adds to the day rows: new `analytics_seen` rows, the estimate flag and
/// dropped events.
pub async fn add_days(
    db: impl PgExecutor<'_>,
    environments: &[Uuid],
    days: &[Date],
    seen_rows: &[i32],
    estimated: &[bool],
    dropped: &[i64],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO analytics_days AS d (environment_id, day, seen_rows, estimated, dropped) \
         SELECT t.env, t.day, t.seen, t.estimated, t.dropped \
         FROM UNNEST($1::uuid[], $2::date[], $3::int[], $4::bool[], $5::bigint[]) \
              AS t(env, day, seen, estimated, dropped) \
         JOIN environments e ON e.id = t.env ORDER BY t.env, t.day \
         ON CONFLICT (environment_id, day) DO UPDATE SET seen_rows = d.seen_rows + EXCLUDED.seen_rows, \
           estimated = d.estimated OR EXCLUDED.estimated, dropped = d.dropped + EXCLUDED.dropped",
    )
    .bind(environments)
    .bind(days)
    .bind(seen_rows)
    .bind(estimated)
    .bind(dropped)
    .execute(db)
    .await
    .map(|_| ())
}

// --------------------------------------------------------------- retention

/// Deletes what is past its retention, one statement per table; returns the
/// rows removed.
pub async fn purge(db: &crate::pool::Db, hourly_hours: i32, daily_days: i32) -> Result<u64, sqlx::Error> {
    let mut removed = 0;
    removed += sqlx::query("DELETE FROM analytics_hourly WHERE hour < now() - make_interval(hours => $1)")
        .bind(hourly_hours)
        .execute(db)
        .await?
        .rows_affected();
    removed += sqlx::query("DELETE FROM analytics_daily WHERE day < current_date - $1::int")
        .bind(daily_days)
        .execute(db)
        .await?
        .rows_affected();
    removed += sqlx::query("DELETE FROM analytics_days WHERE day < current_date - $1::int")
        .bind(daily_days)
        .execute(db)
        .await?
        .rows_affected();
    // Two days: a day is still open somewhere on earth for 26 hours after
    // it ended in UTC.
    removed +=
        sqlx::query("DELETE FROM analytics_seen WHERE day < current_date - 2").execute(db).await?.rows_affected();
    Ok(removed)
}

/// Erases a project's counts (its settings stay).
pub async fn erase(conn: &mut PgConnection, project_id: Uuid) -> Result<(), sqlx::Error> {
    for table in ["analytics_hourly", "analytics_daily", "analytics_days", "analytics_seen"] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE environment_id IN (SELECT id FROM environments WHERE project_id = $1)"
        )))
        .bind(project_id)
        .execute(&mut *conn)
        .await?;
    }
    sqlx::query("DELETE FROM analytics_event_names WHERE project_id = $1").bind(project_id).execute(&mut *conn).await?;
    sqlx::query("UPDATE analytics_settings SET first_event_at = NULL WHERE project_id = $1")
        .bind(project_id)
        .execute(conn)
        .await
        .map(|_| ())
}

// -------------------------------------------------------------------- salt

/// The salt of the current day in Asia/Jakarta, created on first use.
/// Salts older than 48 hours are deleted in the same call.
pub async fn salt_of_today(conn: &mut PgConnection, fresh: &[u8; 32]) -> Result<(Date, Vec<u8>), sqlx::Error> {
    sqlx::query("DELETE FROM analytics_salts WHERE day < (now() AT TIME ZONE 'Asia/Jakarta')::date - 2")
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO analytics_salts (day, salt) VALUES ((now() AT TIME ZONE 'Asia/Jakarta')::date, $1) \
         ON CONFLICT (day) DO NOTHING",
    )
    .bind(&fresh[..])
    .execute(&mut *conn)
    .await?;
    sqlx::query_as("SELECT day, salt FROM analytics_salts WHERE day = (now() AT TIME ZONE 'Asia/Jakarta')::date")
        .fetch_one(conn)
        .await
}

// ------------------------------------------------------------------- query

#[derive(Debug, Default, Clone, Copy, FromRow)]
pub struct Totals {
    pub visitors: i64,
    pub pageviews: i64,
    pub visits: i64,
}

#[derive(Debug, FromRow)]
pub struct SeriesRow {
    pub at: OffsetDateTime,
    pub visitors: i64,
    pub pageviews: i64,
}

#[derive(Debug, FromRow)]
pub struct BreakdownRow {
    pub dimension: i16,
    pub key: String,
    pub visitors: i64,
    pub pageviews: i64,
}

/// Dimensions the API lists (path, referrer, utm_campaign, event).
const LISTED: &str = "1, 2, 4, 5";

/// The last `hours` hours, oldest first, in the time zone's hour grid.
pub async fn hourly_series(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    time_zone: &str,
    hours: i32,
) -> Result<Vec<SeriesRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT g.hour AS at, COALESCE(a.active_visitors, 0) AS visitors, COALESCE(a.pageviews, 0) AS pageviews \
         FROM generate_series(date_trunc('hour', now(), $2) - make_interval(hours => $3 - 1), \
                              date_trunc('hour', now(), $2), interval '1 hour') AS g(hour) \
         LEFT JOIN analytics_hourly a ON a.environment_id = $1 AND a.hour = g.hour AND a.dimension = 0 AND a.key = '' \
         ORDER BY g.hour",
    )
    .bind(environment_id)
    .bind(time_zone)
    .bind(hours)
    .fetch_all(db)
    .await
}

/// Totals of the last `hours` hours and of the same time before them.
pub async fn hourly_totals(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    time_zone: &str,
    hours: i32,
) -> Result<(Totals, Totals), sqlx::Error> {
    let row: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "WITH b AS (SELECT date_trunc('hour', now(), $2) - make_interval(hours => $3 - 1) AS start) \
         SELECT COALESCE(sum(a.visitors) FILTER (WHERE a.hour >= b.start), 0)::bigint, \
                COALESCE(sum(a.pageviews) FILTER (WHERE a.hour >= b.start), 0)::bigint, \
                COALESCE(sum(a.visits) FILTER (WHERE a.hour >= b.start), 0)::bigint, \
                COALESCE(sum(a.visitors) FILTER (WHERE a.hour < b.start), 0)::bigint, \
                COALESCE(sum(a.pageviews) FILTER (WHERE a.hour < b.start), 0)::bigint, \
                COALESCE(sum(a.visits) FILTER (WHERE a.hour < b.start), 0)::bigint \
         FROM b LEFT JOIN analytics_hourly a ON a.environment_id = $1 AND a.dimension = 0 AND a.key = '' \
              AND a.hour >= b.start - make_interval(hours => $3)",
    )
    .bind(environment_id)
    .bind(time_zone)
    .bind(hours)
    .fetch_one(db)
    .await?;
    Ok((
        Totals { visitors: row.0, pageviews: row.1, visits: row.2 },
        Totals { visitors: row.3, pageviews: row.4, visits: row.5 },
    ))
}

/// The top `limit` keys of each listed dimension over the last `hours` hours.
pub async fn hourly_breakdown(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    time_zone: &str,
    hours: i32,
    limit: i64,
) -> Result<Vec<BreakdownRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT dimension, key, visitors, pageviews FROM ( \
           SELECT dimension, key, sum(visitors)::bigint AS visitors, sum(pageviews)::bigint AS pageviews, \
                  row_number() OVER (PARTITION BY dimension ORDER BY sum(visitors) DESC, sum(pageviews) DESC, key) \
                    AS rank \
           FROM analytics_hourly WHERE environment_id = $1 \
             AND hour >= date_trunc('hour', now(), $2) - make_interval(hours => $3 - 1) \
             AND dimension IN ({LISTED}) GROUP BY dimension, key) t \
         WHERE rank <= $4 ORDER BY dimension, rank"
    )))
    .bind(environment_id)
    .bind(time_zone)
    .bind(hours)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// The last `days` days (today included) in the time zone, oldest first;
/// `at` is the day's first instant.
pub async fn daily_series(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    time_zone: &str,
    days: i32,
) -> Result<Vec<SeriesRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT (g.day::date)::timestamp AT TIME ZONE $2 AS at, COALESCE(a.visitors, 0) AS visitors, \
                COALESCE(a.pageviews, 0) AS pageviews \
         FROM generate_series((now() AT TIME ZONE $2)::date - ($3 - 1), (now() AT TIME ZONE $2)::date, \
                              interval '1 day') AS g(day) \
         LEFT JOIN analytics_daily a ON a.environment_id = $1 AND a.day = g.day::date AND a.dimension = 0 \
              AND a.key = '' \
         ORDER BY g.day",
    )
    .bind(environment_id)
    .bind(time_zone)
    .bind(days)
    .fetch_all(db)
    .await
}

/// Totals of the last `days` days and of the `days` before them, and
/// whether a day of the range is an estimate.
pub async fn daily_totals(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    time_zone: &str,
    days: i32,
) -> Result<(Totals, Totals, bool), sqlx::Error> {
    let row: (i64, i64, i64, i64, i64, i64, bool) = sqlx::query_as(
        "WITH b AS (SELECT (now() AT TIME ZONE $2)::date - ($3 - 1) AS start) \
         SELECT COALESCE(sum(a.visitors) FILTER (WHERE a.day >= b.start), 0)::bigint, \
                COALESCE(sum(a.pageviews) FILTER (WHERE a.day >= b.start), 0)::bigint, \
                COALESCE(sum(a.visits) FILTER (WHERE a.day >= b.start), 0)::bigint, \
                COALESCE(sum(a.visitors) FILTER (WHERE a.day < b.start), 0)::bigint, \
                COALESCE(sum(a.pageviews) FILTER (WHERE a.day < b.start), 0)::bigint, \
                COALESCE(sum(a.visits) FILTER (WHERE a.day < b.start), 0)::bigint, \
                EXISTS (SELECT 1 FROM analytics_days d WHERE d.environment_id = $1 AND d.day >= b.start \
                        AND d.estimated) \
         FROM b LEFT JOIN analytics_daily a ON a.environment_id = $1 AND a.dimension = 0 AND a.key = '' \
              AND a.day >= b.start - $3 \
         GROUP BY b.start",
    )
    .bind(environment_id)
    .bind(time_zone)
    .bind(days)
    .fetch_one(db)
    .await?;
    Ok((
        Totals { visitors: row.0, pageviews: row.1, visits: row.2 },
        Totals { visitors: row.3, pageviews: row.4, visits: row.5 },
        row.6,
    ))
}

/// The top `limit` keys of each listed dimension over the last `days` days.
pub async fn daily_breakdown(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    time_zone: &str,
    days: i32,
    limit: i64,
) -> Result<Vec<BreakdownRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT dimension, key, visitors, pageviews FROM ( \
           SELECT dimension, key, sum(visitors)::bigint AS visitors, sum(pageviews)::bigint AS pageviews, \
                  row_number() OVER (PARTITION BY dimension ORDER BY sum(visitors) DESC, sum(pageviews) DESC, key) \
                    AS rank \
           FROM analytics_daily WHERE environment_id = $1 AND day >= (now() AT TIME ZONE $2)::date - ($3 - 1) \
             AND dimension IN ({LISTED}) GROUP BY dimension, key) t \
         WHERE rank <= $4 ORDER BY dimension, rank"
    )))
    .bind(environment_id)
    .bind(time_zone)
    .bind(days)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Whether one of the last 2 days of the environment is an estimate (the
/// `24h` range).
pub async fn recently_estimated(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM analytics_days WHERE environment_id = $1 AND day >= current_date - 2 \
                        AND estimated)",
    )
    .bind(environment_id)
    .fetch_one(db)
    .await
}

/// The project's production environment.
pub async fn production_environment(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM environments WHERE project_id = $1 AND kind = 'production' ORDER BY id LIMIT 1")
        .bind(project_id)
        .fetch_optional(db)
        .await
}
