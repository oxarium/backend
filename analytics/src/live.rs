//! Realtime from memory: the ring lives in oxa-rollup (shared with the
//! backend's embedded mode); here, filling it at start from what the shard
//! kept of the last 31 minutes.

use std::path::Path;

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

pub use oxa_rollup::live::{Hit, record, sweep};

/// Forgets an environment's slots (an erasure, a move).
pub fn forget(env: Uuid) {
    oxa_rollup::live::forget(&env.to_string());
}

/// `realtime` from memory.
pub fn realtime(env: Uuid, now: OffsetDateTime) -> Value {
    oxa_rollup::live::realtime(&env.to_string(), now)
}

/// At start: the window again, from the staged rows and the files of the last 40 minutes.
pub fn seed(conn: &duckdb::Connection, data: &Path) -> Result<usize, String> {
    let e = |err: duckdb::Error| format!("realtime: {err}");
    let newest: Option<String> = conn.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).map_err(e)?;
    let recent = std::time::SystemTime::now() - std::time::Duration::from_secs(40 * 60);
    let mut files = Vec::new();
    for env in std::fs::read_dir(crate::store::events_dir(data)).into_iter().flatten().flatten() {
        for day in std::fs::read_dir(env.path()).into_iter().flatten().flatten() {
            for f in std::fs::read_dir(day.path()).into_iter().flatten().flatten() {
                let path = f.path();
                let fresh = f.metadata().and_then(|m| m.modified()).is_ok_and(|t| t >= recent);
                let Some(flush) = path.file_name().and_then(|n| n.to_str()).and_then(crate::query::flush_of) else {
                    continue;
                };
                let s = path.to_string_lossy().into_owned();
                if fresh
                    && newest.as_deref().is_some_and(|n| flush <= n)
                    && !s.contains('\'')
                    && !crate::compact::hidden(&path, newest.as_deref())
                {
                    files.push(format!("'{s}'"));
                }
            }
        }
    }
    let src = if files.is_empty() {
        "staged_events".to_owned()
    } else {
        format!(
            "(SELECT * FROM staged_events UNION ALL BY NAME SELECT * FROM read_parquet([{}], union_by_name = true, \
             hive_partitioning = false))",
            files.join(", ")
        )
    };
    let mut stmt = conn
        .prepare(&format!(
            "SELECT environment_id::VARCHAR, epoch_us(\"at\"), name, weight::INTEGER, visitor_id, path, \
             CAST(referrer_source AS VARCHAR), CAST(country AS VARCHAR) FROM {src} \
             WHERE \"at\" >= now() - INTERVAL 31 MINUTE"
        ))
        .map_err(e)?;
    type Seeded = (String, i64, String, i32, Option<String>, Option<String>, Option<String>, Option<String>);
    let rows: Vec<Seeded> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    record(
        rows.iter().map(|(env, at_us, name, weight, visitor, path, source, country)| Hit {
            environment_id: env,
            at_us: *at_us,
            name,
            weight: u16::try_from(*weight).unwrap_or(1),
            visitor: visitor.as_deref(),
            path: path.as_deref(),
            source: source.as_deref(),
            country: country.as_deref(),
        }),
        OffsetDateTime::now_utc(),
    );
    Ok(rows.len())
}
