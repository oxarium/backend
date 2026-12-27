//! Rollups (order 27; owner: the overview may lag 5–10 minutes): what the
//! overview reads instead of every event. Realtime is answered from memory
//! (live.rs). Overview answers say `estimated: true` and `refreshed_at`.
//!
//! - **`rollup_hours`**, per environment, UTC hour, dimension and value: a
//!   HyperLogLog sketch of the visitors ([`Sketch`], about ±1.6 %), and the
//!   page views, events and newest event, exact. Dimension `''` is every row;
//!   `path` only page views; `goal` only goal events; the others every row by
//!   the event's own value, as the general query groups events.
//! - **`rollup_sessions`**: sessions by the hour of their first event, and by
//!   their first source and entry page, exact: sessions, bounces, page views
//!   and seconds. A session gets here once it is idle for [`SESSION_IDLE`];
//!   until then its parts per flush wait in **`rollup_session_parts`**, and
//!   answers merge them.
//!
//! Written in the flush's transaction, from the rows it writes, so the
//! overview is as of the last flush (`OXA_ANALYTICS_FLUSH_SECS`, 5 minutes):
//! it reads no staged row and no event, and its answers are kept until the
//! next flush. An hour's rows of several flushes are merged once it is over.
//!
//! **What is estimated:** visitors (the sketch), and the edges: a span takes
//! the hours whose middle lies inside it (spans of whole days in a time zone
//! a whole number of hours from UTC are exact), and a session counts whole,
//! in the hour it started; an event arriving after its session was over
//! (late, out of order) counts as another session.
//!
//! **Kept in step:** a rewrite (erasure) builds the days it touched again,
//! an environment opened here (an import) is built again from its files,
//! retention and drops delete. An environment with an erasure still pending
//! is answered exactly. At start, everything is built again from the files
//! when the rollups are older than this code or this DuckDB (the sketch
//! hashes with DuckDB's `hash`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use duckdb::{Connection, params};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::journeys::db_err;
use crate::query::{Failed, Span};
pub use oxa_rollup::{Period, Sessions, Sketch, hours};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS rollup_hours (environment_id VARCHAR NOT NULL, bucket BIGINT NOT NULL,
  dim VARCHAR NOT NULL, value VARCHAR, visitors BLOB NOT NULL, pageviews BIGINT NOT NULL, events BIGINT NOT NULL,
  newest BIGINT);
DROP TABLE IF EXISTS rollup_minutes;
CREATE TABLE IF NOT EXISTS rollup_session_parts (environment_id VARCHAR NOT NULL, session_id UBIGINT NOT NULL,
  first_at TIMESTAMPTZ NOT NULL, last_at TIMESTAMPTZ NOT NULL, pv BIGINT NOT NULL, eng BIGINT NOT NULL,
  source VARCHAR, source_at TIMESTAMPTZ, first_pv_at TIMESTAMPTZ, pv_eng BIGINT NOT NULL, entry_page VARCHAR,
  entry_at TIMESTAMPTZ);
CREATE TABLE IF NOT EXISTS rollup_sessions (environment_id VARCHAR NOT NULL, bucket BIGINT NOT NULL,
  dim VARCHAR NOT NULL, value VARCHAR, sessions BIGINT NOT NULL, bounced BIGINT NOT NULL, pv BIGINT NOT NULL,
  dur DOUBLE NOT NULL);
CREATE TABLE IF NOT EXISTS rollup_built (version INTEGER NOT NULL, duckdb VARCHAR NOT NULL);
";

/// Bumped when what the rollups hold changes: everything is built again at start.
const VERSION: i32 = 2;

const HOUR_DIMS: [&str; 9] =
    ["", "path", "referrer_source", "utm_campaign", "country", "device", "browser", "os", "goal"];
/// Session dimensions: every session, its first source, its entry page.
const SESSION_DIMS: [&str; 3] = ["", "referrer_source", "entry_page"];
/// Goal events: not page views, engagement or vitals (query.rs `Dim::Goal`).
const GOAL: &str = "name NOT IN ('pageview', 'engagement', 'vitals')";
/// A session idle this long is over (a new event starts another, event.rs).
const SESSION_IDLE: &str = "INTERVAL 31 MINUTE";

const HOUR_US: i64 = 3_600_000_000;

/// `idx` and `rho` of `h` (a UBIGINT hash) in SQL: the top 12 bits, and the
/// position of the first 1 in the other 52.
const REGISTERS: &str = "(h >> 52)::INTEGER AS idx, max(CASE WHEN (h & 4503599627370495) = 0 THEN 53 \
     ELSE 52 - floor(log2((h & 4503599627370495)::DOUBLE))::INTEGER END) AS rho";

// ---------------------------------------------------------------------------
// Building

/// `CASE` giving each dimension's value of an event (`''`: none).
fn value_of(dims: &[&str]) -> String {
    let mut value = String::from("CASE d.dim WHEN 'goal' THEN name");
    for d in dims.iter().filter(|d| !d.is_empty() && **d != "goal") {
        value.push_str(&format!(" WHEN '{d}' THEN CAST(\"{d}\" AS VARCHAR)"));
    }
    value.push_str(" END");
    value
}

/// The rows of `src` per environment, `unit` and dimension value: `x`.
fn grains(src: &str, unit: &str, dims: &[&str]) -> String {
    let values: Vec<String> = dims.iter().map(|d| format!("('{d}')")).collect();
    format!(
        "WITH x AS (SELECT environment_id::VARCHAR AS env, epoch_us(date_trunc('{unit}', \"at\")) AS bucket, \
         d.dim AS dim, {} AS value, visitor_id, weight, name, \"at\" FROM {src} CROSS JOIN (VALUES {}) d(dim) \
         WHERE (d.dim <> 'path' OR name = 'pageview') AND (d.dim <> 'goal' OR coalesce({GOAL}, false)))",
        value_of(dims),
        values.join(", ")
    )
}

type Key = (String, i64, String, Option<String>);

#[derive(Default)]
struct Row {
    sketch: Sketch,
    pageviews: i64,
    events: i64,
    newest: Option<i64>,
}

/// Sketches and sums of the rows of `src`, per environment, bucket, dimension and value.
fn sketch_rows(conn: &Connection, src: &str, unit: &str, dims: &[&str]) -> Result<HashMap<Key, Row>, String> {
    let e = |err: duckdb::Error| format!("rollups: {err}");
    let x = grains(src, unit, dims);
    let mut out: HashMap<Key, Row> = HashMap::new();
    let mut stmt = conn
        .prepare(&format!(
            "{x} SELECT env, bucket, dim, value, coalesce(sum(weight) FILTER (WHERE name = 'pageview'), 0)::BIGINT, \
             coalesce(sum(weight) FILTER (WHERE {GOAL}), 0)::BIGINT, epoch_us(max(\"at\")) FROM x GROUP BY ALL"
        ))
        .map_err(e)?;
    let mut rows = stmt.query([]).map_err(e)?;
    while let Some(r) = rows.next().map_err(e)? {
        let key = (r.get(0).map_err(e)?, r.get(1).map_err(e)?, r.get(2).map_err(e)?, r.get(3).map_err(e)?);
        let row = out.entry(key).or_default();
        row.pageviews += r.get::<_, i64>(4).map_err(e)?;
        row.events += r.get::<_, i64>(5).map_err(e)?;
        row.newest = row.newest.max(r.get(6).map_err(e)?);
    }
    let mut stmt = conn
        .prepare(&format!(
            "{x}, h AS (SELECT env, bucket, dim, value, hash(visitor_id) AS h FROM x WHERE visitor_id IS NOT NULL) \
             SELECT env, bucket, dim, value, {REGISTERS} FROM h GROUP BY ALL"
        ))
        .map_err(e)?;
    let mut rows = stmt.query([]).map_err(e)?;
    while let Some(r) = rows.next().map_err(e)? {
        let key = (r.get(0).map_err(e)?, r.get(1).map_err(e)?, r.get(2).map_err(e)?, r.get(3).map_err(e)?);
        let (idx, rho): (i32, i32) = (r.get(4).map_err(e)?, r.get(5).map_err(e)?);
        out.entry(key).or_default().sketch.add(
            u16::try_from(idx).map_err(|_| "rollups: register index")?,
            u8::try_from(rho).map_err(|_| "rollups: register value")?,
        );
    }
    Ok(out)
}

fn insert(conn: &Connection, table: &str, rows: HashMap<Key, Row>) -> Result<(), String> {
    let e = |err: duckdb::Error| format!("rollups: {err}");
    let mut stmt = conn
        .prepare(&format!(
            "INSERT INTO {table} (environment_id, bucket, dim, value, visitors, pageviews, events, newest) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        ))
        .map_err(e)?;
    for ((env, bucket, dim, value), mut row) in rows {
        stmt.execute(params![env, bucket, dim, value, row.sketch.blob(), row.pageviews, row.events, row.newest])
            .map_err(e)?;
    }
    Ok(())
}

/// One part per session of the rows of `src`.
fn session_parts(src: &str) -> String {
    format!(
        "SELECT environment_id::VARCHAR AS environment_id, session_id, min(\"at\") AS first_at, \
         max(\"at\") AS last_at, coalesce(sum(weight) FILTER (WHERE name = 'pageview'), 0)::BIGINT AS pv, \
         coalesce(sum(engaged_ms), 0)::BIGINT AS eng, arg_min(CAST(referrer_source AS VARCHAR), \"at\") AS source, \
         min(\"at\") FILTER (WHERE referrer_source IS NOT NULL) AS source_at, \
         min(\"at\") FILTER (WHERE name = 'pageview') AS first_pv_at, \
         coalesce(sum(engaged_ms) FILTER (WHERE name = 'pageview'), 0)::BIGINT AS pv_eng, \
         arg_min(path, \"at\") FILTER (WHERE name = 'pageview') AS entry_page, \
         min(\"at\") FILTER (WHERE name = 'pageview' AND path IS NOT NULL) AS entry_at \
         FROM {src} WHERE session_id IS NOT NULL GROUP BY ALL"
    )
}

/// Sessions of `parts` (a relation of parts): their parts merged.
fn merged_sessions(parts: &str) -> String {
    format!(
        "SELECT environment_id, session_id, min(first_at) AS first_at, max(last_at) AS last_at, sum(pv) AS pv, \
         sum(eng) AS eng, arg_min(source, source_at) AS source, min(first_pv_at) AS first_pv_at, \
         sum(pv_eng) AS pv_eng, arg_min(entry_page, entry_at) AS entry_page FROM {parts} GROUP BY ALL"
    )
}

/// Rows per session dimension of `sessions` (merged): its value, bucket (`bucket`, an
/// expression of `first_at`), and whether it bounced.
fn session_dims(sessions: &str, bucket: &str) -> String {
    let dims: Vec<String> = SESSION_DIMS.iter().map(|d| format!("('{d}')")).collect();
    format!(
        "SELECT environment_id, {bucket} AS bucket, d.dim AS dim, \
         CASE d.dim WHEN 'referrer_source' THEN source WHEN 'entry_page' THEN entry_page END AS value, \
         CASE WHEN d.dim = 'entry_page' THEN pv <= 1 AND pv_eng < 10000 ELSE pv <= 1 AND eng < 10000 END AS bounced, \
         pv, epoch(last_at) - epoch(first_at) AS dur \
         FROM ({sessions}) CROSS JOIN (VALUES {}) d(dim) WHERE d.dim <> 'entry_page' OR first_pv_at IS NOT NULL",
        dims.join(", ")
    )
}

/// Adds the rows of `src` (a relation of event rows) to the rollups, then
/// moves the sessions now over out of their parts and merges the hours that
/// are over. In the flush's transaction.
pub fn add(conn: &Connection, src: &str) -> Result<(), String> {
    let e = |err: duckdb::Error| format!("rollups: {err}");
    insert(conn, "rollup_hours", sketch_rows(conn, src, "hour", &HOUR_DIMS)?)?;
    conn.execute(&format!("INSERT INTO rollup_session_parts BY NAME {}", session_parts(src)), []).map_err(e)?;
    conn.execute_batch(&format!(
        "CREATE OR REPLACE TEMP TABLE rollup_over AS SELECT environment_id, session_id FROM rollup_session_parts
           GROUP BY ALL HAVING max(last_at) < now() - {SESSION_IDLE};
         INSERT INTO rollup_sessions SELECT environment_id, bucket, dim, value, count(*), count(*) FILTER (WHERE bounced),
           sum(pv), sum(dur) FROM ({}) GROUP BY ALL;
         DELETE FROM rollup_session_parts p USING rollup_over o
           WHERE p.environment_id = o.environment_id AND p.session_id = o.session_id;
         DROP TABLE rollup_over;",
        session_dims(
            &merged_sessions("(SELECT * FROM rollup_session_parts SEMI JOIN rollup_over USING (environment_id, session_id))"),
            "epoch_us(date_trunc('hour', first_at))"
        )
    ))
    .map_err(e)?;
    merge_hours(conn)
}

/// Merges the rows of each key of the hours that are over (one per flush until then).
fn merge_hours(conn: &Connection) -> Result<(), String> {
    let e = |err: duckdb::Error| format!("rollups: {err}");
    let over = "bucket < epoch_us(date_trunc('hour', now()))";
    let keys = format!(
        "(SELECT environment_id, bucket, dim, value FROM rollup_hours WHERE {over} GROUP BY ALL HAVING count(*) > 1)"
    );
    let mut merged: HashMap<Key, Row> = HashMap::new();
    {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT r.environment_id, r.bucket, r.dim, r.value, r.visitors, r.pageviews, r.events, r.newest \
                 FROM rollup_hours r SEMI JOIN {keys} k ON r.environment_id = k.environment_id AND r.bucket = k.bucket \
                 AND r.dim = k.dim AND r.value IS NOT DISTINCT FROM k.value"
            ))
            .map_err(e)?;
        let mut rows = stmt.query([]).map_err(e)?;
        while let Some(r) = rows.next().map_err(e)? {
            let key = (r.get(0).map_err(e)?, r.get(1).map_err(e)?, r.get(2).map_err(e)?, r.get(3).map_err(e)?);
            let row = merged.entry(key).or_default();
            row.sketch.merge_blob(&r.get::<_, Vec<u8>>(4).map_err(e)?)?;
            row.pageviews += r.get::<_, i64>(5).map_err(e)?;
            row.events += r.get::<_, i64>(6).map_err(e)?;
            row.newest = row.newest.max(r.get(7).map_err(e)?);
        }
    }
    if merged.is_empty() {
        return Ok(());
    }
    conn.execute(
        &format!(
            "DELETE FROM rollup_hours r USING {keys} k WHERE r.environment_id = k.environment_id \
             AND r.bucket = k.bucket AND r.dim = k.dim AND r.value IS NOT DISTINCT FROM k.value"
        ),
        [],
    )
    .map_err(e)?;
    insert(conn, "rollup_hours", merged)
}

/// Deletes an environment's rollups, or those of one UTC day.
pub fn delete(conn: &Connection, env: Uuid, day: Option<&str>) -> Result<(), String> {
    let e = |err: duckdb::Error| format!("rollups: {err}");
    let id = env.to_string();
    for table in ["rollup_hours", "rollup_sessions", "rollup_session_parts"] {
        let at = if table == "rollup_session_parts" { "epoch_us(first_at)" } else { "bucket" };
        match day {
            Some(d) => conn.execute(
                &format!(
                    "DELETE FROM {table} WHERE environment_id = ? AND {at} >= epoch_us(?::DATE::TIMESTAMP) \
                     AND {at} < epoch_us(?::DATE::TIMESTAMP + INTERVAL 1 DAY)"
                ),
                params![id, d, d],
            ),
            None => conn.execute(&format!("DELETE FROM {table} WHERE environment_id = ?"), [&id]),
        }
        .map_err(e)?;
    }
    answers().changed();
    Ok(())
}

/// The visible event files of an environment's day (or every day), as SQL literals.
fn day_files(conn: &Connection, data: &Path, env: Uuid, day: Option<&str>) -> Result<Vec<String>, String> {
    let newest: Option<String> =
        conn.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).map_err(|e| format!("flushes: {e}"))?;
    let mut out = Vec::new();
    let dir = crate::store::events_dir(data).join(format!("env={env}"));
    for d in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = d.file_name();
        let Some(this) = name.to_str().and_then(|n| n.strip_prefix("day=")) else { continue };
        if day.is_some_and(|want| want != this) {
            continue;
        }
        for f in std::fs::read_dir(d.path()).into_iter().flatten().flatten() {
            let path = f.path();
            let Some(flush) = path.file_name().and_then(|n| n.to_str()).and_then(crate::query::flush_of) else {
                continue;
            };
            let s = path.to_string_lossy();
            if newest.as_deref().is_none_or(|n| flush > n)
                || s.contains('\'')
                || crate::compact::hidden(&path, newest.as_deref())
            {
                continue;
            }
            out.push(format!("'{s}'"));
        }
    }
    out.sort();
    Ok(out)
}

/// Builds an environment's rollups (or one UTC day's) again from its files.
pub fn rebuild(conn: &Connection, data: &Path, env: Uuid, day: Option<&str>) -> Result<(), String> {
    delete(conn, env, day)?;
    let files = day_files(conn, data, env, day)?;
    if files.is_empty() {
        return Ok(());
    }
    add(conn, &format!("read_parquet([{}], union_by_name = true, hive_partitioning = false)", files.join(", ")))?;
    answers().changed();
    Ok(())
}

/// At start: builds every environment's rollups again when they were built by
/// other code or another DuckDB, or never.
pub fn build_once(conn: &Connection, data: &Path) -> Result<(), String> {
    let e = |err: duckdb::Error| format!("rollups: {err}");
    let duckdb: String = conn.query_row("SELECT version()", [], |r| r.get(0)).map_err(e)?;
    let built: Option<(i32, String)> = conn
        .query_row("SELECT version, duckdb FROM rollup_built", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .map(Some)
        .or_else(|err| if matches!(err, duckdb::Error::QueryReturnedNoRows) { Ok(None) } else { Err(err) })
        .map_err(e)?;
    if built.as_ref().is_some_and(|(v, d)| *v == VERSION && *d == duckdb) {
        return Ok(());
    }
    let started = std::time::Instant::now();
    let tx = conn.unchecked_transaction().map_err(e)?;
    tx.execute_batch(
        "DELETE FROM rollup_hours; DELETE FROM rollup_sessions;
         DELETE FROM rollup_session_parts;",
    )
    .map_err(e)?;
    let mut envs = 0;
    for entry in std::fs::read_dir(crate::store::events_dir(data)).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(env) = name.to_str().and_then(|n| n.strip_prefix("env=")).and_then(|n| n.parse().ok()) else {
            continue;
        };
        rebuild(&tx, data, env, None)?;
        envs += 1;
    }
    tx.execute("DELETE FROM rollup_built", []).map_err(e)?;
    tx.execute("INSERT INTO rollup_built (version, duckdb) VALUES (?, ?)", params![VERSION, duckdb]).map_err(e)?;
    tx.commit().map_err(e)?;
    tracing::info!(environments = envs, ms = started.elapsed().as_millis(), "built the rollups from the files");
    Ok(())
}

/// Whether an environment's answers may read the rollups: no erasure pending.
pub fn usable(conn: &Connection, env: Uuid) -> Result<bool, Failed> {
    let n: i64 = conn
        .query_row(
            "SELECT (SELECT count(*) FROM tombstones WHERE environment_id = ?1 AND done_at IS NULL)
                  + (SELECT count(*) FROM rewritten_days WHERE environment_id = ?1)",
            [env.to_string()],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(n == 0)
}

// ---------------------------------------------------------------------------
// Reading

fn us(t: OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1000).unwrap_or(i64::MAX)
}

/// `[start, end)` of a span in µs since the epoch.
fn bounds(conn: &Connection, tz: &str, span: Span) -> Result<(i64, i64), Failed> {
    match span {
        Span::Instants { from, to } => Ok((us(from), us(to))),
        Span::Days { from, to } => conn
            .query_row(
                "SELECT epoch_us(timezone(?, ?::TIMESTAMP)), epoch_us(timezone(?, ?::TIMESTAMP))",
                params![tz, format!("{from} 00:00:00"), tz, format!("{to} 00:00:00")],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(db_err),
    }
}

/// Text of the series bucket (`unit`, in `tz`) of an hour (µs) column.
fn local_bucket(unit: &str) -> String {
    format!(
        "strftime(date_trunc('{unit}', timezone(?::VARCHAR, timezone('UTC', make_timestamp(bucket)))), '%Y-%m-%dT%H:%M:%S')"
    )
}

/// Reads one period from the rollups: the hours `[first, last]`, and the sessions that
/// started in them, over or still open (their parts).
fn read_period(
    conn: &Connection,
    env: Uuid,
    tz: &str,
    series_unit: &str,
    (first, last): (i64, i64),
) -> Result<Period, Failed> {
    let id = env.to_string();
    let (start, end) = (first * HOUR_US, (last + 1) * HOUR_US);
    let mut p = Period::default();
    let sql = format!(
        "SELECT dim, value, CASE WHEN dim = '' THEN {} END, visitors, pageviews, events, newest FROM rollup_hours \
         WHERE environment_id = ? AND bucket >= ? AND bucket < ?",
        local_bucket(series_unit)
    );
    let mut stmt = conn.prepare(&sql).map_err(db_err)?;
    let mut rows = stmt.query(params![tz, id, start, end]).map_err(db_err)?;
    let mut sketch = Sketch::default();
    while let Some(r) = rows.next().map_err(db_err)? {
        sketch.clear();
        sketch.merge_blob(&r.get::<_, Vec<u8>>(3).map_err(db_err)?).map_err(Failed::Internal)?;
        let (dim, value, bucket): (String, Option<String>, Option<String>) =
            (r.get(0).map_err(db_err)?, r.get(1).map_err(db_err)?, r.get(2).map_err(db_err)?);
        let sums = [r.get(4).map_err(db_err)?, r.get(5).map_err(db_err)?];
        p.add(&dim, value.as_deref(), bucket, &sketch, sums, r.get(6).map_err(db_err)?);
    }

    // Sessions over, by their first hour; open ones from their parts.
    let open_rows = session_dims(
        &format!(
            "SELECT * FROM ({}) WHERE epoch_us(first_at) >= ? AND epoch_us(first_at) < ?",
            merged_sessions("(SELECT * FROM rollup_session_parts WHERE environment_id = ?)")
        ),
        "epoch_us(date_trunc('hour', first_at))",
    );
    let sql = format!(
        "SELECT dim, value, CASE WHEN dim = '' THEN {} END, sum(n)::BIGINT, sum(b)::BIGINT, sum(pv)::BIGINT, \
         sum(dur)::DOUBLE FROM ( \
           SELECT dim, value, bucket, sessions AS n, bounced AS b, pv, dur FROM rollup_sessions \
             WHERE environment_id = ? AND bucket >= ? AND bucket < ? \
           UNION ALL SELECT dim, value, bucket, 1, bounced::INTEGER, pv, dur FROM ({open_rows})) \
         GROUP BY ALL",
        local_bucket(series_unit),
    );
    let mut stmt = conn.prepare(&sql).map_err(db_err)?;
    let mut rows = stmt.query(params![tz, id, start, end, id, start, end]).map_err(db_err)?;
    while let Some(r) = rows.next().map_err(db_err)? {
        let dim: String = r.get(0).map_err(db_err)?;
        let value: Option<String> = r.get(1).map_err(db_err)?;
        let bucket: Option<String> = r.get(2).map_err(db_err)?;
        let s = Sessions {
            sessions: r.get(3).map_err(db_err)?,
            bounced: r.get(4).map_err(db_err)?,
            pv: r.get(5).map_err(db_err)?,
            dur: r.get(6).map_err(db_err)?,
        };
        p.add_sessions(&dim, value.as_deref(), bucket, s);
    }
    Ok(p)
}

/// The answers kept take this much together, at the most: a few hundred of a month.
const ANSWERS_MAX: usize = 4 << 20;
/// What an answer takes beside its texts, about: its place in a map that has just doubled.
const ANSWER: usize = 160;

/// Answers for whoever asks the same again, while the rollups are as they were. Kept as text,
/// which takes a seventh of what its values do.
#[derive(Default)]
struct Answers {
    /// The flush they are of; none before the first.
    flush: Option<String>,
    /// How often days were built again or deleted: the rollups change without a flush then.
    changes: u64,
    texts: HashMap<String, Arc<str>>,
    bytes: usize,
}

static ANSWERS: LazyLock<Mutex<Answers>> = LazyLock::new(Default::default);

fn answers() -> MutexGuard<'static, Answers> {
    ANSWERS.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Answers {
    fn clear(&mut self) {
        self.texts = HashMap::new();
        self.bytes = 0;
    }

    fn changed(&mut self) {
        self.changes += 1;
        self.clear();
    }

    fn get(&self, flush: Option<&str>, key: &str) -> Option<Arc<str>> {
        if self.flush.as_deref() == flush { self.texts.get(key).cloned() } else { None }
    }

    /// Keeps an answer of `flush` that was begun after `changes` changes. One of rollups that have
    /// changed since is not kept, and all go when there is no place for it.
    fn keep(&mut self, flush: Option<&str>, changes: u64, key: String, text: String) {
        if changes != self.changes || flush < self.flush.as_deref() {
            return;
        }
        let bytes = ANSWER + key.len() + text.len();
        if flush != self.flush.as_deref() || self.bytes + bytes > ANSWERS_MAX {
            self.clear();
            self.flush = flush.map(str::to_owned);
        }
        if bytes <= ANSWERS_MAX && self.texts.insert(key, text.into()).is_none() {
            self.bytes += bytes;
        }
    }
}

/// `overview` from the rollups (query.rs `overview` decides when): as of the last
/// flush (`refreshed_at`), kept until the next.
pub fn overview(
    conn: &mut Connection,
    env: Uuid,
    tz: &str,
    span: Span,
    compared: Option<Span>,
    series_unit: &str,
) -> Result<Value, Failed> {
    let changes = answers().changes;
    let tx = conn.transaction().map_err(db_err)?;
    let (flush, refreshed): (Option<String>, Option<i64>) = tx
        .query_row("SELECT max(id), epoch_us(max(flushed_at)) FROM flushes", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(db_err)?;
    let flush = flush.as_deref();
    let main = hours(bounds(&tx, tz, span)?);
    let other = compared.map(|c| bounds(&tx, tz, c)).transpose()?.map(hours);
    let key = format!("{env} {tz} {series_unit} {main:?} {other:?}");
    let kept = answers().get(flush, &key);
    if let Some(answer) = kept.and_then(|text| serde_json::from_str(&text).ok()) {
        return Ok(answer);
    }
    let mut p = read_period(&tx, env, tz, series_unit, main)?;
    let mut q = other.map(|other| read_period(&tx, env, tz, series_unit, other)).transpose()?;
    tx.commit().map_err(db_err)?;
    let answer = oxa_rollup::overview_answer(&mut p, q.as_mut(), refreshed);
    let text = answer.to_string();
    answers().keep(flush, changes, key, text);
    Ok(answer)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    fn by_value(rows: &Value, dim: &str) -> Vec<Value> {
        let mut rows = rows.as_array().cloned().unwrap_or_default();
        rows.sort_by_key(|r| r[dim].to_string());
        rows
    }

    /// Equal, but visitors within the sketch's error (3 % or 2).
    fn close(got: &Value, want: &Value, at: &str) {
        match (got, want) {
            (Value::Object(g), Value::Object(w)) => {
                assert_eq!(g.keys().collect::<Vec<_>>(), w.keys().collect::<Vec<_>>(), "{at}");
                for (k, v) in w {
                    if k.starts_with("visitors") {
                        let (a, b) = (g[k].as_f64().unwrap(), v.as_f64().unwrap());
                        assert!((a - b).abs() <= (0.03 * b).max(2.0), "{at}.{k}: {a} vs {b}");
                    } else {
                        close(&g[k], v, &format!("{at}.{k}"));
                    }
                }
            }
            (Value::Array(g), Value::Array(w)) => {
                assert_eq!(g.len(), w.len(), "{at}: {got} vs {want}");
                for (i, (a, b)) in g.iter().zip(w).enumerate() {
                    close(a, b, &format!("{at}[{i}]"));
                }
            }
            _ => assert_eq!(got, want, "{at}"),
        }
    }

    #[test]
    fn answers_are_kept_until_the_rollups_change_and_within_their_room() {
        let mut a = Answers::default();
        let text = |a: &Answers, flush, key| a.get(flush, key).map(|text| text.to_string());
        a.keep(None, 0, "empty".into(), "{}".into());
        assert_eq!(text(&a, None, "empty").as_deref(), Some("{}"));
        // A flush: the answers before it go, and one that comes late is not kept.
        a.keep(Some("f1"), 0, "x".into(), "1".into());
        assert_eq!((text(&a, None, "empty"), text(&a, Some("f1"), "x").as_deref()), (None, Some("1")));
        a.keep(None, 0, "y".into(), "0".into());
        a.keep(Some("f1"), 0, "x".into(), "1".into());
        assert_eq!((a.texts.len(), a.bytes), (1, ANSWER + 2), "two may have asked for the same at once");
        assert_eq!(text(&a, Some("f2"), "x"), None, "not for rollups newer than it");
        // Days built again: neither the answers of before nor one begun before is given.
        let begun = a.changes;
        a.changed();
        a.keep(Some("f1"), begun, "x".into(), "1".into());
        assert_eq!((text(&a, Some("f1"), "x"), a.bytes), (None, 0));
        a.keep(Some("f1"), a.changes, "x".into(), "2".into());
        assert_eq!(text(&a, Some("f1"), "x").as_deref(), Some("2"));
        // The room: forty of 104 KB fit, whatever is asked for.
        for n in 0..500 {
            a.keep(Some("f1"), a.changes, format!("{n}"), "x".repeat(104_000));
            assert!(a.bytes <= ANSWERS_MAX, "{n}: {}", a.bytes);
        }
        assert_eq!(a.bytes, a.texts.iter().map(|(key, text)| ANSWER + key.len() + text.len()).sum::<usize>());
        assert!(a.texts.len() > 10 && text(&a, Some("f1"), "499").is_some());
        a.keep(Some("f1"), a.changes, "large".into(), "x".repeat(ANSWERS_MAX));
        assert_eq!(text(&a, Some("f1"), "large"), None);
    }

    /// Overview and realtime from the rollups answer what the exact path does:
    /// sessions over (rolled up) and open (parts); hours merged; realtime from memory.
    #[tokio::test]
    async fn rollups_answer_as_the_events_do() {
        use crate::query::{Overview, Plan, Query, overview, run};
        use crate::store::{Job, start};
        use time::Duration;
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let map = HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.path().to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
        ]);
        let (w, handle, reader) = start(crate::config::Config::from(|k| map.get(k).cloned()).unwrap()).unwrap();
        let env = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let paths = ["/", "/pricing", "/blog/a", "/docs"];
        let names = ["pageview", "pageview", "pageview", "signup"];
        let event = |n: usize, minutes_ago: i64| {
            let at = now - Duration::minutes(minutes_ago) - Duration::seconds(i64::try_from(n % 7).unwrap());
            let e: crate::event::Incoming = serde_json::from_value(json!({
                "environment_id": env,
                "at": at.format(&time::format_description::well_known::Rfc3339).unwrap(),
                "name": names[n % 4],
                "visitor": format!("{:016x}", n % 97), "path": paths[n % 4],
                "referrer": if n.is_multiple_of(3) { json!("https://news.example/x") } else { json!(null) },
                "utm_campaign": if n.is_multiple_of(5) { json!("winter") } else { json!(null) },
                "weight": 1,
            }))
            .unwrap();
            let at = crate::event::check(&e).unwrap();
            (e, at)
        };
        // Three days of events, flushed in two parts (by visitor: a session is not split, an
        // hour is); then recent ones, flushed and staged.
        let batch = |ns: std::ops::Range<usize>, part: Option<usize>| -> Vec<_> {
            ns.filter(|n| part.is_none_or(|p| n % 97 % 2 == p))
                .map(|n| {
                    let ago = if n < 1200 { 4320 - n * 37 % 4200 } else { [1, 2, 3, 8, 9, 12, 15, 20][n % 8] };
                    event(n, i64::try_from(ago).unwrap())
                })
                .collect()
        };
        for (ns, part, flush) in [(0..1200, Some(0), true), (0..1200, Some(1), true), (1200..1350, None, true)] {
            let (tx, rx) = tokio::sync::oneshot::channel();
            assert!(w.send(Job::Append(batch(ns, part), 0, tx)).is_ok());
            rx.await.unwrap().unwrap();
            if flush {
                w.ask(Job::Flush).await.unwrap().unwrap();
            }
        }

        let conn = reader.try_clone().unwrap();
        let counts: (i64, i64, i64) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM rollup_sessions), (SELECT count(*) FROM rollup_session_parts), \
                 (SELECT count(*) FROM (SELECT environment_id, bucket, dim, value FROM rollup_hours \
                 WHERE bucket < epoch_us(date_trunc('hour', now())) GROUP BY ALL HAVING count(*) > 1))",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert!(counts.0 > 0 && counts.1 > 0, "sessions over and open: {counts:?}");
        assert_eq!(counts.2, 0, "the hours that are over have one row per value");
        let tz = "Asia/Jakarta";
        let today = now.to_offset(time::macros::offset!(+7)).date();
        let range = json!({ "from": (today - Duration::days(4)).to_string(), "to": today.to_string() });
        let ask = |exact: bool, compare: &str| {
            let o: Overview = serde_json::from_value(json!({
                "environment_id": env, "range": range, "time_zone": tz, "exact": exact, "compare": compare
            }))
            .unwrap();
            overview(&mut reader.try_clone().unwrap(), dir.path(), o, now).unwrap()
        };
        let (got, want) = (ask(false, "previous_period"), ask(true, "previous_period"));
        let again: Value = serde_json::from_str(&got.to_string()).unwrap();
        assert_eq!(again.to_string(), got.to_string(), "one kept as text is given as it was");
        assert_eq!(ask(false, "previous_period"), got);
        assert_eq!((got["estimated"].clone(), want["estimated"].clone()), (json!(true), json!(false)));
        assert!(got["totals"]["visitors"].as_i64().unwrap() > 0, "{got}");
        close(&got["totals"], &want["totals"], "totals");
        close(&got["series"], &want["series"], "series");
        close(&got["compare"], &want["compare"], "compare");
        assert_eq!(got["data_until"], want["data_until"]);
        for (key, dim) in [
            ("pages", "path"),
            ("entry_pages", "entry_page"),
            ("sources", "referrer_source"),
            ("campaigns", "utm_campaign"),
            ("countries", "country"),
            ("devices", "device"),
            ("browsers", "browser"),
            ("operating_systems", "os"),
            ("events", "goal"),
        ] {
            close(&Value::Array(by_value(&got[key], dim)), &Value::Array(by_value(&want[key], dim)), key);
        }

        // Realtime: from memory, with rows still staged, against the plain queries.
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(w.send(Job::Append(batch(1350..1500, None), 0, tx)).is_ok());
        rx.await.unwrap().unwrap();
        let r = crate::live::realtime(env, now);
        assert_eq!(r["estimated"], json!(true));
        let plain = |last: &str, metrics: &[&str], dims: &[&str], filters: Value, interval: Value| {
            let q: Query = serde_json::from_value(json!({
                "environment_id": env, "range": { "last": last }, "metrics": metrics, "dimensions": dims,
                "filters": filters, "interval": interval, "limit": 10
            }))
            .unwrap();
            run(&mut reader.try_clone().unwrap(), dir.path(), &Plan::new(q, now).unwrap()).unwrap()
        };
        let thirty = plain("30m", &["visitors", "pageviews", "events"], &[], json!([]), json!("minute"));
        close(&json!({ "visitors": r["visitors_30m"] }), &json!({ "visitors": thirty["totals"]["visitors"] }), "30m");
        close(&r["per_minute"], &thirty["series"], "per_minute");
        let five = plain("5m", &["visitors"], &[], json!([]), Value::Null);
        let (a, b) = (r["visitors_5m"].as_f64().unwrap(), five["totals"]["visitors"].as_f64().unwrap());
        assert!((a - b).abs() <= 2.0 && b > 0.0, "visitors_5m {a} vs {b}");
        let pv = json!([{"field": "name", "op": "eq", "value": "pageview"}]);
        let goal = json!([{"field": "goal", "op": "is_set"}]);
        for (key, dim, metrics, filters) in [
            ("pages", "path", &["visitors", "pageviews"][..], pv),
            ("sources", "referrer_source", &["visitors"][..], json!([])),
            ("countries", "country", &["visitors"][..], json!([])),
            ("events", "goal", &["events", "visitors"][..], goal),
        ] {
            let want = plain("30m", metrics, &[dim], filters, Value::Null);
            close(&Value::Array(by_value(&r[key], dim)), &Value::Array(by_value(&want["rows"], dim)), key);
        }
        drop(w);
        handle.join().unwrap();
    }
}
