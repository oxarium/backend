//! Rollups (order 27, D4 = A): what overview and realtime read instead of
//! every event. Their answers say `estimated: true`.
//!
//! - **`rollup_hours`**, per environment, UTC hour, dimension and value: a
//!   HyperLogLog sketch of the visitors ([`Sketch`], about ±1.6 %), and the
//!   page views, events and newest event, exact. Dimension `''` is every row;
//!   `path` only page views; `goal` only goal events; the others every row by
//!   the event's own value, as the general query groups events.
//! - **`rollup_minutes`**: the same per minute for realtime, for the last
//!   hour only, and only the dimensions realtime groups by.
//! - **`rollup_sessions`**: sessions by the hour of their first event, and by
//!   their first source and entry page, exact: sessions, bounces, page views
//!   and seconds. A session gets here once it is idle for [`SESSION_IDLE`];
//!   until then its parts per flush wait in **`rollup_session_parts`**, and
//!   answers merge them with the staged rows.
//!
//! Written in the flush's transaction, from the rows it writes: a reader's
//! snapshot has each row either staged or rolled up, never both. An hour's
//! rows of several flushes are merged once the hour is over.
//!
//! **What is estimated:** visitors (the sketch), and the edges: a span takes
//! the buckets whose middle lies inside it (spans of whole days in a time
//! zone a whole number of hours from UTC are exact), and a session counts
//! whole, in the hour it started; an event arriving after its session was
//! over (late, out of order) counts as another session. The staged rows are
//! read as they are.
//!
//! **Kept in step:** a rewrite (erasure) builds the days it touched again,
//! an environment opened here (an import) is built again from its files,
//! retention and drops delete. An environment with an erasure still pending
//! is answered exactly. At start, everything is built again from the files
//! when the rollups are older than this code or this DuckDB (the sketch
//! hashes with DuckDB's `hash`).

use std::collections::HashMap;
use std::path::Path;

use duckdb::{Connection, params};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::journeys::db_err;
use crate::query::{Failed, Span, number};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS rollup_hours (environment_id VARCHAR NOT NULL, bucket BIGINT NOT NULL,
  dim VARCHAR NOT NULL, value VARCHAR, visitors BLOB NOT NULL, pageviews BIGINT NOT NULL, events BIGINT NOT NULL,
  newest BIGINT);
CREATE TABLE IF NOT EXISTS rollup_minutes (environment_id VARCHAR NOT NULL, bucket BIGINT NOT NULL,
  dim VARCHAR NOT NULL, value VARCHAR, visitors BLOB NOT NULL, pageviews BIGINT NOT NULL, events BIGINT NOT NULL,
  newest BIGINT);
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
const VERSION: i32 = 1;

const HOUR_DIMS: [&str; 9] =
    ["", "path", "referrer_source", "utm_campaign", "country", "device", "browser", "os", "goal"];
const MINUTE_DIMS: [&str; 5] = ["", "path", "referrer_source", "country", "goal"];
/// Session dimensions: every session, its first source, its entry page.
const SESSION_DIMS: [&str; 3] = ["", "referrer_source", "entry_page"];
/// Goal events: not page views, engagement or vitals (query.rs `Dim::Goal`).
const GOAL: &str = "name NOT IN ('pageview', 'engagement', 'vitals')";
/// Minute rollups are kept this long.
const MINUTES_KEPT: &str = "INTERVAL 1 HOUR";
/// A session idle this long is over (a new event starts another, event.rs).
const SESSION_IDLE: &str = "INTERVAL 31 MINUTE";

const HOUR_US: i64 = 3_600_000_000;
const MINUTE_US: i64 = 60_000_000;

// ---------------------------------------------------------------------------
// The sketch

/// Registers: 2^12, a relative error of 1.04 / 64, about 1.6 %.
const P: u32 = 12;
const M: usize = 1 << P;
/// Bits of the hash left after the register index.
const Q: usize = 64 - P as usize;
/// Past this many registers a sketch is kept dense (as large as the dense form).
const SPARSE_MAX: usize = M / 4;
const BLOB_VERSION: u8 = 1;

/// A HyperLogLog sketch (64-bit hashes, Ertl's estimator: no bias tables).
/// Sparse (index, value) pairs while few registers are set.
#[derive(Clone, Debug, Default)]
pub struct Sketch {
    sparse: Vec<(u16, u8)>,
    dense: Option<Box<[u8; M]>>,
}

/// The register index and value of a hash, as the SQL of [`REGISTERS`] computes them.
#[cfg(test)]
fn register(hash: u64) -> (u16, u8) {
    let rest = hash & ((1 << Q) - 1);
    #[allow(clippy::cast_possible_truncation)]
    let rho = if rest == 0 { Q as u8 + 1 } else { (rest.leading_zeros() - P) as u8 + 1 };
    #[allow(clippy::cast_possible_truncation)]
    ((hash >> Q) as u16, rho)
}

/// `idx` and `rho` of `h` (a UBIGINT hash) in SQL: the top 12 bits, and the
/// position of the first 1 in the other 52.
const REGISTERS: &str = "(h >> 52)::INTEGER AS idx, max(CASE WHEN (h & 4503599627370495) = 0 THEN 53 \
     ELSE 52 - floor(log2((h & 4503599627370495)::DOUBLE))::INTEGER END) AS rho";

impl Sketch {
    pub fn add(&mut self, idx: u16, rho: u8) {
        let idx = usize::from(idx) & (M - 1);
        match &mut self.dense {
            Some(d) => d[idx] = d[idx].max(rho),
            None => {
                #[allow(clippy::cast_possible_truncation)]
                self.sparse.push((idx as u16, rho));
                if self.sparse.len() > 2 * SPARSE_MAX {
                    self.normalize();
                }
            }
        }
    }

    /// One pair per register; dense past [`SPARSE_MAX`].
    fn normalize(&mut self) {
        if self.dense.is_some() {
            return;
        }
        self.sparse.sort_unstable();
        self.sparse.dedup_by(|later, kept| {
            if later.0 == kept.0 {
                kept.1 = kept.1.max(later.1);
                true
            } else {
                false
            }
        });
        if self.sparse.len() > SPARSE_MAX {
            let mut d = Box::new([0_u8; M]);
            for (i, r) in self.sparse.drain(..) {
                d[usize::from(i)] = d[usize::from(i)].max(r);
            }
            self.sparse = Vec::new();
            self.dense = Some(d);
        }
    }

    pub fn merge(&mut self, other: &Self) {
        match &other.dense {
            Some(d) => {
                for (i, r) in d.iter().enumerate() {
                    if *r > 0 {
                        #[allow(clippy::cast_possible_truncation)]
                        self.add(i as u16, *r);
                    }
                }
            }
            None => {
                for (i, r) in &other.sparse {
                    self.add(*i, *r);
                }
            }
        }
    }

    pub fn merge_blob(&mut self, blob: &[u8]) -> Result<(), String> {
        match blob {
            [BLOB_VERSION, p, 0, rest @ ..] if u32::from(*p) == P && rest.len() % 3 == 0 => {
                for [a, b, rho] in rest.as_chunks::<3>().0 {
                    self.add(u16::from_le_bytes([*a, *b]), *rho);
                }
                Ok(())
            }
            [BLOB_VERSION, p, 1, rest @ ..] if u32::from(*p) == P && rest.len() == M => {
                if self.dense.is_none() {
                    self.normalize();
                }
                if self.dense.is_none() {
                    let mut d = Box::new([0_u8; M]);
                    for (i, r) in self.sparse.drain(..) {
                        d[usize::from(i)] = d[usize::from(i)].max(r);
                    }
                    self.dense = Some(d);
                }
                if let Some(d) = &mut self.dense {
                    for (mine, theirs) in d.iter_mut().zip(rest) {
                        *mine = (*mine).max(*theirs);
                    }
                }
                Ok(())
            }
            _ => Err("rollups: a sketch of another format".into()),
        }
    }

    pub fn blob(&mut self) -> Vec<u8> {
        self.normalize();
        match &self.dense {
            #[allow(clippy::cast_possible_truncation)]
            Some(d) => [&[BLOB_VERSION, P as u8, 1][..], &d[..]].concat(),
            None => {
                let mut out = Vec::with_capacity(3 + 3 * self.sparse.len());
                #[allow(clippy::cast_possible_truncation)]
                out.extend_from_slice(&[BLOB_VERSION, P as u8, 0]);
                for (i, r) in &self.sparse {
                    out.extend_from_slice(&i.to_le_bytes());
                    out.push(*r);
                }
                out
            }
        }
    }

    /// The number of distinct hashes added, estimated (Ertl 2017, "New
    /// cardinality estimation algorithms for HyperLogLog sketches", the
    /// improved raw estimator).
    pub fn estimate(&mut self) -> f64 {
        self.normalize();
        let mut c = [0_u32; Q + 2];
        match &self.dense {
            Some(d) => {
                for r in d.iter() {
                    c[usize::from(*r).min(Q + 1)] += 1;
                }
            }
            None => {
                #[allow(clippy::cast_possible_truncation)]
                let set = self.sparse.len() as u32;
                #[allow(clippy::cast_possible_truncation)]
                let all = M as u32;
                c[0] = all - set;
                for (_, r) in &self.sparse {
                    c[usize::from(*r).min(Q + 1)] += 1;
                }
            }
        }
        #[allow(clippy::cast_precision_loss)]
        let m = M as f64;
        if c[0] == u32::try_from(M).unwrap_or(u32::MAX) {
            return 0.0;
        }
        let mut z = m * tau(1.0 - f64::from(c[Q + 1]) / m);
        for k in (1..=Q).rev() {
            z = 0.5 * (z + f64::from(c[k]));
        }
        z += m * sigma(f64::from(c[0]) / m);
        m * m / (2.0 * std::f64::consts::LN_2) / z
    }
}

fn sigma(x: f64) -> f64 {
    if x >= 1.0 {
        return f64::INFINITY;
    }
    let (mut x, mut y, mut z) = (x, 1.0, x);
    loop {
        x *= x;
        let before = z;
        z += x * y;
        y += y;
        if z == before {
            return z;
        }
    }
}

fn tau(x: f64) -> f64 {
    if x <= 0.0 || x >= 1.0 {
        return 0.0;
    }
    let (mut x, mut y, mut z) = (x, 1.0, 1.0 - x);
    loop {
        x = x.sqrt();
        let before = z;
        y *= 0.5;
        z -= (1.0 - x).powi(2) * y;
        if z == before {
            return z / 3.0;
        }
    }
}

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
    let recent = format!("(SELECT * FROM {src} WHERE \"at\" >= now() - {MINUTES_KEPT})");
    insert(conn, "rollup_minutes", sketch_rows(conn, &recent, "minute", &MINUTE_DIMS)?)?;
    conn.execute(&format!("INSERT INTO rollup_session_parts BY NAME {}", session_parts(src)), []).map_err(e)?;
    conn.execute_batch(&format!(
        "DELETE FROM rollup_minutes WHERE bucket < epoch_us(now() - {MINUTES_KEPT}) - {MINUTE_US};
         CREATE OR REPLACE TEMP TABLE rollup_over AS SELECT environment_id, session_id FROM rollup_session_parts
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
    for table in ["rollup_hours", "rollup_minutes", "rollup_sessions", "rollup_session_parts"] {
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
    add(conn, &format!("read_parquet([{}], union_by_name = true, hive_partitioning = false)", files.join(", ")))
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
        "DELETE FROM rollup_hours; DELETE FROM rollup_minutes; DELETE FROM rollup_sessions;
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
            "SELECT count(*) FROM tombstones WHERE environment_id = ? AND done_at IS NULL",
            [env.to_string()],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(n == 0)
}

// ---------------------------------------------------------------------------
// Reading

/// The grain an answer reads.
#[derive(Clone, Copy)]
enum Grain {
    Hour,
    Minute,
}

impl Grain {
    fn table(self) -> &'static str {
        match self {
            Self::Hour => "rollup_hours",
            Self::Minute => "rollup_minutes",
        }
    }
    fn unit(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Minute => "minute",
        }
    }
    fn dims(self) -> &'static [&'static str] {
        match self {
            Self::Hour => &HOUR_DIMS,
            Self::Minute => &MINUTE_DIMS,
        }
    }
    /// Half a bucket: a bucket is in a span when its middle is.
    fn half_us(self) -> i64 {
        match self {
            Self::Hour => HOUR_US / 2,
            Self::Minute => MINUTE_US / 2,
        }
    }
}

#[derive(Default)]
struct Events {
    sketch: Sketch,
    pageviews: i64,
    events: i64,
    newest: Option<i64>,
}

#[derive(Default, Clone, Copy)]
struct Sessions {
    sessions: i64,
    bounced: i64,
    pv: i64,
    dur: f64,
}

/// One period's numbers: per (dimension, value), and per series bucket (dimension `''`).
#[derive(Default)]
struct Period {
    by_value: HashMap<(String, Option<String>), Events>,
    by_bucket: HashMap<String, Events>,
    sessions_by_value: HashMap<(String, Option<String>), Sessions>,
    sessions_by_bucket: HashMap<String, Sessions>,
}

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

/// Text of the series bucket (`unit`, in `tz`) of a UTC instant expression.
fn local_bucket(instant: &str, unit: &str) -> String {
    format!("strftime(date_trunc('{unit}', timezone(?::VARCHAR, {instant})), '%Y-%m-%dT%H:%M:%S')")
}

/// Reads one period: rolled-up buckets inside `[start, end)`, and the staged rows.
#[allow(clippy::too_many_arguments)]
fn read_period(
    conn: &Connection,
    env: Uuid,
    tz: &str,
    grain: Grain,
    series_unit: &str,
    (start, end): (i64, i64),
    sessions: bool,
) -> Result<Period, Failed> {
    let id = env.to_string();
    let half = grain.half_us();
    let mut p = Period::default();
    let add_events = |p: &mut Period, dim: String, value: Option<String>, bucket: Option<String>, ev: Events| {
        if dim.is_empty()
            && let Some(b) = bucket
        {
            let at = p.by_bucket.entry(b).or_default();
            at.sketch.merge(&ev.sketch);
            at.pageviews += ev.pageviews;
            at.events += ev.events;
            at.newest = at.newest.max(ev.newest);
        }
        let at = p.by_value.entry((dim, value)).or_default();
        at.sketch.merge(&ev.sketch);
        at.pageviews += ev.pageviews;
        at.events += ev.events;
        at.newest = at.newest.max(ev.newest);
    };

    // Rolled up.
    let rolled = format!(
        "SELECT dim, value, CASE WHEN dim = '' THEN {} END, visitors, pageviews, events, newest FROM {} \
         WHERE environment_id = ? AND bucket + {half} >= ? AND bucket + {half} < ?",
        local_bucket("timezone('UTC', make_timestamp(bucket))", series_unit),
        grain.table()
    );
    let mut stmt = conn.prepare(&rolled).map_err(db_err)?;
    let mut rows = stmt.query(params![tz, id, start, end]).map_err(db_err)?;
    while let Some(r) = rows.next().map_err(db_err)? {
        let mut ev = Events::default();
        ev.sketch.merge_blob(&r.get::<_, Vec<u8>>(3).map_err(db_err)?).map_err(Failed::Internal)?;
        ev.pageviews = r.get(4).map_err(db_err)?;
        ev.events = r.get(5).map_err(db_err)?;
        ev.newest = r.get(6).map_err(db_err)?;
        add_events(&mut p, r.get(0).map_err(db_err)?, r.get(1).map_err(db_err)?, r.get(2).map_err(db_err)?, ev);
    }

    // Staged: the same grains, from the rows themselves.
    let staged = "(SELECT * FROM staged_events WHERE environment_id = ?::UUID AND epoch_us(\"at\") >= ? AND epoch_us(\"at\") < ?)";
    let x = grains(staged, grain.unit(), grain.dims());
    let lb = local_bucket("\"at\"", series_unit);
    let sums = format!(
        "{x} SELECT dim, value, CASE WHEN dim = '' THEN {lb} END AS lb, \
         coalesce(sum(weight) FILTER (WHERE name = 'pageview'), 0)::BIGINT, \
         coalesce(sum(weight) FILTER (WHERE {GOAL}), 0)::BIGINT, epoch_us(max(\"at\")) FROM x GROUP BY ALL"
    );
    let mut stmt = conn.prepare(&sums).map_err(db_err)?;
    let mut rows = stmt.query(params![id, start, end, tz]).map_err(db_err)?;
    while let Some(r) = rows.next().map_err(db_err)? {
        let ev = Events {
            sketch: Sketch::default(),
            pageviews: r.get(3).map_err(db_err)?,
            events: r.get(4).map_err(db_err)?,
            newest: r.get(5).map_err(db_err)?,
        };
        add_events(&mut p, r.get(0).map_err(db_err)?, r.get(1).map_err(db_err)?, r.get(2).map_err(db_err)?, ev);
    }
    let regs = format!(
        "{x}, h AS (SELECT dim, value, CASE WHEN dim = '' THEN {lb} END AS lb, hash(visitor_id) AS h FROM x \
         WHERE visitor_id IS NOT NULL) SELECT dim, value, lb, {REGISTERS} FROM h GROUP BY ALL"
    );
    let mut stmt = conn.prepare(&regs).map_err(db_err)?;
    let mut rows = stmt.query(params![id, start, end, tz]).map_err(db_err)?;
    while let Some(r) = rows.next().map_err(db_err)? {
        let (idx, rho): (i32, i32) = (r.get(3).map_err(db_err)?, r.get(4).map_err(db_err)?);
        let mut ev = Events::default();
        ev.sketch.add(
            u16::try_from(idx).map_err(|_| Failed::Internal("rollups: register index".into()))?,
            u8::try_from(rho).map_err(|_| Failed::Internal("rollups: register value".into()))?,
        );
        add_events(&mut p, r.get(0).map_err(db_err)?, r.get(1).map_err(db_err)?, r.get(2).map_err(db_err)?, ev);
    }

    if sessions {
        // Sessions over, by their first hour; open ones from their parts and the staged rows.
        let open = format!(
            "(SELECT * FROM rollup_session_parts WHERE environment_id = ? UNION ALL BY NAME \
             {})",
            session_parts("(SELECT * FROM staged_events WHERE environment_id = ?::UUID)")
        );
        let open_rows = session_dims(
            &format!(
                "SELECT * FROM ({}) WHERE epoch_us(first_at) >= ? AND epoch_us(first_at) < ?",
                merged_sessions(&open)
            ),
            &local_bucket("first_at", series_unit),
        );
        let sql = format!(
            "SELECT dim, value, CASE WHEN dim = '' THEN lb END, sum(n)::BIGINT, sum(b)::BIGINT, sum(pv)::BIGINT, \
             sum(dur)::DOUBLE FROM ( \
               SELECT dim, value, {} AS lb, sessions AS n, bounced AS b, pv, dur FROM rollup_sessions \
                 WHERE environment_id = ? AND bucket + {} >= ? AND bucket + {} < ? \
               UNION ALL SELECT dim, value, bucket AS lb, 1, bounced::INTEGER, pv, dur FROM ({open_rows})) \
             GROUP BY ALL",
            local_bucket("timezone('UTC', make_timestamp(bucket))", series_unit),
            HOUR_US / 2,
            HOUR_US / 2,
        );
        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let mut rows = stmt.query(params![tz, id, start, end, tz, id, id, start, end]).map_err(db_err)?;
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
            let add = |at: &mut Sessions| {
                at.sessions += s.sessions;
                at.bounced += s.bounced;
                at.pv += s.pv;
                at.dur += s.dur;
            };
            if dim.is_empty()
                && let Some(b) = bucket
            {
                add(p.sessions_by_bucket.entry(b).or_default());
            }
            add(p.sessions_by_value.entry((dim, value)).or_default());
        }
    }
    Ok(p)
}

/// The value of a metric, as the general query answers it (`None`: no such row).
fn metric(name: &str, ev: Option<&mut Events>, s: Option<&Sessions>) -> Value {
    let ratio = |a: f64, s: &Sessions| {
        #[allow(clippy::cast_precision_loss)]
        let n = s.sessions as f64;
        if s.sessions > 0 { number(a / n) } else { Value::Null }
    };
    #[allow(clippy::cast_precision_loss)]
    match name {
        "visitors" => ev.map_or(Value::Null, |e| number(e.sketch.estimate().round())),
        "pageviews" => ev.map_or(Value::Null, |e| number(e.pageviews as f64)),
        "events" => ev.map_or(Value::Null, |e| number(e.events as f64)),
        "sessions" => s.map_or(Value::Null, |s| number(s.sessions as f64)),
        "views_per_session" => s.map_or(Value::Null, |s| ratio(s.pv as f64, s)),
        "bounce_rate" => s.map_or(Value::Null, |s| ratio(s.bounced as f64, s)),
        "session_seconds" => s.map_or(Value::Null, |s| ratio(s.dur, s)),
        _ => Value::Null,
    }
}

fn newest_text(us: Option<i64>) -> Value {
    us.and_then(|us| OffsetDateTime::from_unix_timestamp_nanos(i128::from(us) * 1000).ok())
        .and_then(|t| {
            t.format(time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z")).ok()
        })
        .map_or(Value::Null, Value::String)
}

/// Totals and series of a period, as the general query answers them; and its newest event.
fn totals_and_series(p: &mut Period, metrics: &[&str]) -> (Value, Value, Option<i64>) {
    let mut all = p.by_value.remove(&(String::new(), None)).unwrap_or_default();
    let sessions = p.sessions_by_value.get(&(String::new(), None)).copied().unwrap_or_default();
    let newest = all.newest;
    let mut totals = Map::new();
    for m in metrics {
        totals.insert((*m).to_owned(), metric(m, Some(&mut all), Some(&sessions)));
    }
    let mut buckets: Vec<String> = p.by_bucket.keys().chain(p.sessions_by_bucket.keys()).cloned().collect();
    buckets.sort();
    buckets.dedup();
    let series: Vec<Value> = buckets
        .into_iter()
        .take(2000)
        .map(|b| {
            let mut row = Map::new();
            row.insert("bucket".into(), Value::String(b.clone()));
            let s = p.sessions_by_bucket.get(&b).copied();
            let mut ev = p.by_bucket.remove(&b);
            for m in metrics {
                row.insert((*m).to_owned(), metric(m, ev.as_mut(), s.as_ref()));
            }
            Value::Object(row)
        })
        .collect();
    (Value::Object(totals), Value::Array(series), newest)
}

/// The top 10 values of `dim` by the first metric, as the general query orders them.
fn top(p: &mut Period, dim: &str, metrics: &[&str]) -> Value {
    let mut values: Vec<Option<String>> =
        p.by_value.keys().chain(p.sessions_by_value.keys()).filter(|(d, _)| d == dim).map(|(_, v)| v.clone()).collect();
    values.sort();
    values.dedup();
    let mut rows: Vec<(Option<f64>, Option<String>, Value)> = values
        .into_iter()
        .map(|v| {
            let key = (dim.to_owned(), v.clone());
            let s = p.sessions_by_value.get(&key).copied();
            let mut ev = p.by_value.get_mut(&key);
            let mut row = Map::new();
            row.insert(dim.to_owned(), v.clone().map_or(Value::Null, Value::String));
            for m in metrics {
                row.insert((*m).to_owned(), metric(m, ev.as_deref_mut(), s.as_ref()));
            }
            let first = row.get(metrics[0]).and_then(Value::as_f64);
            (first, v, Value::Object(row))
        })
        .collect();
    // First metric descending (nulls last), then the value ascending (nulls last).
    rows.sort_by(|a, b| {
        let by_metric = match (a.0, b.0) {
            (Some(x), Some(y)) => y.total_cmp(&x),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        };
        by_metric.then_with(|| match (&a.1, &b.1) {
            (Some(x), Some(y)) => x.cmp(y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        })
    });
    Value::Array(rows.into_iter().take(10).map(|(_, _, row)| row).collect())
}

const TOTALS: [&str; 6] = ["visitors", "sessions", "pageviews", "views_per_session", "bounce_rate", "session_seconds"];

/// `overview` from the rollups (query.rs `overview` decides when).
pub fn overview(
    conn: &mut Connection,
    env: Uuid,
    tz: &str,
    span: Span,
    compared: Option<Span>,
    series_unit: &str,
) -> Result<Value, Failed> {
    let tx = conn.transaction().map_err(db_err)?;
    let mut p = read_period(&tx, env, tz, Grain::Hour, series_unit, bounds(&tx, tz, span)?, true)?;
    let mut lists = Map::new();
    for (key, metrics, dim) in [
        ("pages", &["visitors", "pageviews"][..], "path"),
        ("entry_pages", &["sessions", "bounce_rate"][..], "entry_page"),
        ("sources", &["visitors", "sessions"][..], "referrer_source"),
        ("campaigns", &["visitors"][..], "utm_campaign"),
        ("countries", &["visitors"][..], "country"),
        ("devices", &["visitors"][..], "device"),
        ("browsers", &["visitors"][..], "browser"),
        ("operating_systems", &["visitors"][..], "os"),
        ("events", &["events", "visitors"][..], "goal"),
    ] {
        lists.insert(key.into(), top(&mut p, dim, metrics));
    }
    let (totals, series, newest) = totals_and_series(&mut p, &TOTALS);
    let mut answer = json!({ "totals": totals, "series": series });
    if let Some(c) = compared {
        let mut q = read_period(&tx, env, tz, Grain::Hour, series_unit, bounds(&tx, tz, c)?, true)?;
        let (totals, series, _) = totals_and_series(&mut q, &TOTALS);
        answer["compare"] = json!({ "totals": totals, "series": series });
    }
    tx.commit().map_err(db_err)?;
    for (k, v) in lists {
        answer[k] = v;
    }
    answer["estimated"] = json!(true);
    answer["data_until"] = newest_text(newest);
    Ok(answer)
}

/// `realtime` from the minute rollups: the last 30 and 5 minutes.
pub fn realtime(conn: &mut Connection, env: Uuid, now: OffsetDateTime) -> Result<Value, Failed> {
    let tx = conn.transaction().map_err(db_err)?;
    let end = us(now + time::Duration::minutes(1));
    let mut p =
        read_period(&tx, env, "UTC", Grain::Minute, "minute", (us(now - time::Duration::minutes(30)), end), false)?;
    let mut five =
        read_period(&tx, env, "UTC", Grain::Minute, "minute", (us(now - time::Duration::minutes(5)), end), false)?;
    tx.commit().map_err(db_err)?;
    let visitors_5m =
        five.by_value.get_mut(&(String::new(), None)).map_or(json!(0), |e| number(e.sketch.estimate().round()));
    let pages = top(&mut p, "path", &["visitors", "pageviews"]);
    let sources = top(&mut p, "referrer_source", &["visitors"]);
    let countries = top(&mut p, "country", &["visitors"]);
    let events = top(&mut p, "goal", &["events", "visitors"]);
    let (totals, series, newest) = totals_and_series(&mut p, &["visitors", "pageviews", "events"]);
    Ok(json!({
        "visitors_5m": visitors_5m,
        "visitors_30m": totals["visitors"],
        "per_minute": series,
        "pages": pages,
        "sources": sources,
        "countries": countries,
        "events": events,
        "estimated": true,
        "data_until": newest_text(newest),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn splitmix(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    #[test]
    fn the_sketch_estimates_within_its_error_and_keeps_its_registers() {
        for n in [0_u64, 1, 10, 100, 1_000, 10_000, 100_000, 1_000_000] {
            let mut s = Sketch::default();
            for i in 0..n {
                let (idx, rho) = register(splitmix(i));
                s.add(idx, rho);
            }
            let est = s.estimate();
            #[allow(clippy::cast_precision_loss)]
            let exact = n as f64;
            if n <= 100 {
                assert!((est - exact).abs() <= (0.03 * exact).max(1.0), "{n}: {est}");
            } else {
                assert!((est - exact).abs() / exact < 0.05, "{n}: {est}");
            }
            // The blob keeps every register; merging is a union.
            let mut back = Sketch::default();
            back.merge_blob(&s.blob()).unwrap();
            assert_eq!(back.estimate().to_bits(), est.to_bits(), "{n}");
        }
        let (mut a, mut b, mut both) = (Sketch::default(), Sketch::default(), Sketch::default());
        for i in 0..30_000_u64 {
            let (idx, rho) = register(splitmix(i));
            if i < 20_000 {
                a.add(idx, rho);
            }
            if i >= 10_000 {
                b.add(idx, rho);
            }
            both.add(idx, rho);
        }
        a.merge_blob(&b.blob()).unwrap();
        assert_eq!(a.estimate().to_bits(), both.estimate().to_bits());
        assert!(Sketch::default().merge_blob(&[9, 9, 9]).is_err());
    }

    /// Rows of a list, by their dimension value (visitors may tie differently).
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

    /// Overview and realtime from the rollups answer what the exact path does:
    /// sessions over (rolled up), open (parts) and staged; hours merged.
    #[tokio::test]
    async fn rollups_answer_as_the_events_do() {
        use crate::query::{Overview, Plan, Query, overview, realtime, run};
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
        for (ns, part, flush) in
            [(0..1200, Some(0), true), (0..1200, Some(1), true), (1200..1350, None, true), (1350..1500, None, false)]
        {
            let (tx, rx) = tokio::sync::oneshot::channel();
            assert!(w.send(Job::Append(batch(ns, part), 0, tx)).is_ok());
            rx.await.unwrap().unwrap();
            if flush {
                w.ask(Job::Flush).await.unwrap().unwrap();
            }
        }

        let mut conn = reader.try_clone().unwrap();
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

        // Realtime: the minute rollups and the staged rows, against the plain queries.
        let r = realtime(&mut conn, dir.path(), env, now).unwrap();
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
