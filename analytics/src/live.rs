//! Realtime from memory: the ring lives in oxa-rollup (shared with the
//! backend's embedded mode); here, filling it at start from what the shard
//! kept of the last 31 minutes.

use std::path::Path;

use duckdb::arrow::array::{Array, AsArray, StringArray};
use duckdb::arrow::datatypes::{Int32Type, Int64Type};
use duckdb::arrow::record_batch::RecordBatch;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

pub use oxa_rollup::live::{Hit, record, sweep};

/// The room of all environments' minutes together, as in the backend's embedded mode; they come to
/// twice this at the most.
const ROOM: usize = 8 << 20;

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
    oxa_rollup::live::bound(ROOM);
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
    // As they come: a finished result would lie in memory whole, however many events there were.
    let mut events = 0;
    for rows in stmt.stream_arrow([]).map_err(e)? {
        events += count(&rows.map_err(e)?).ok_or("realtime: a column of another type")?;
    }
    Ok(events)
}

/// Counts some rows of the window; how many there were.
fn count(rows: &RecordBatch) -> Option<usize> {
    let text = |column: usize| rows.column(column).as_string_opt::<i32>();
    let (env, name, visitor, path, source, country) = (text(0)?, text(2)?, text(4)?, text(5)?, text(6)?, text(7)?);
    let at_us = rows.column(1).as_primitive_opt::<Int64Type>()?;
    let weight = rows.column(3).as_primitive_opt::<Int32Type>()?;
    record(
        (0..rows.num_rows()).map(|row| Hit {
            environment_id: env.value(row),
            at_us: at_us.value(row),
            name: name.value(row),
            weight: u16::try_from(weight.value(row)).unwrap_or(1),
            visitor: given(visitor, row),
            path: given(path, row),
            source: given(source, row),
            country: given(country, row),
        }),
        OffsetDateTime::now_utc(),
    );
    Some(rows.num_rows())
}

fn given(texts: &StringArray, row: usize) -> Option<&str> {
    texts.is_valid(row).then(|| texts.value(row))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The events of a busy site in the window.
    const EVENTS: usize = 300_000;
    const SITE: Uuid = Uuid::from_u128(0x0190_f0e0_7a3b_7c11_9d2e_4b5a_6c7d_8e9f);
    /// Tells [`the_same_in_its_own_process`] where the shard's data is.
    const DATA: &str = "OXA_TEST_SEED_DATA";

    fn settings(data: &Path) -> crate::config::Config {
        let data = data.to_str().unwrap().to_owned();
        crate::config::Config::from(|k| (k == "OXA_ANALYTICS_DATA_DIR").then(|| data.clone())).unwrap()
    }

    /// The most memory this process has had, in KiB.
    fn peak() -> usize {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find_map(|line| line.strip_prefix("VmHWM:")).unwrap();
        line.trim().trim_end_matches(" kB").parse().unwrap()
    }

    #[test]
    fn a_busy_window_takes_little_memory_at_the_start() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        crate::store::open(&settings(dir.path()))
            .unwrap()
            .execute_batch(&format!(
                "INSERT INTO staging (environment_id, event_id, at_us, received_at_us, name, source, visitor_id, path, \
                 referrer_source, country, weight) \
                 SELECT '{SITE}', '{SITE}', epoch_us(now()) - (i % 1500) * 1000000, 0, 'pageview', 'web', \
                 'visitor-' || (100000 + i % 5000), '/blog/an-article-' || (i % 200), 'news.example', 'ID', 1 \
                 FROM range({EVENTS}) r(i)"
            ))
            .unwrap();
        // The other tests' memory is not in it there.
        let test = "live::tests::the_same_in_its_own_process";
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--ignored", "--nocapture"])
            .env(DATA, dir.path())
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout);
        println!("{said}");
        assert!(run.status.success(), "{said}{}", String::from_utf8_lossy(&run.stderr));
        assert!(said.contains("1 passed"), "it ran: {said}");
    }

    #[test]
    #[ignore = "a_busy_window_takes_little_memory_at_the_start runs it"]
    fn the_same_in_its_own_process() {
        let Some(data) = std::env::var_os(DATA) else { return };
        crate::extensions::register().unwrap();
        let settings = settings(Path::new(&data));
        let conn = crate::store::open(&settings).unwrap();
        let before = peak();
        assert_eq!(seed(&conn, &settings.data_dir), Ok(EVENTS));
        let more = peak() - before;
        println!("{EVENTS} events: {more} KiB");
        // DuckDB may take 64 MiB and the ring 16: a list of the events would not fit beside them.
        assert!(more < 96 << 10, "{more} KiB");
        let answer = realtime(SITE, OffsetDateTime::now_utc());
        let pageviews = answer["per_minute"].as_array().unwrap().iter().map(|m| m["pageviews"].as_u64().unwrap());
        assert_eq!(pageviews.sum::<u64>(), EVENTS as u64, "every one of them counts");
    }

    #[test]
    fn the_minutes_of_all_environments_have_a_room_together() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let conn = crate::store::open(&settings(dir.path())).unwrap();
        assert_eq!(seed(&conn, dir.path()), Ok(0));
        let now = OffsetDateTime::now_utc();
        let at_us = crate::event::micros(now);
        let environments: Vec<Uuid> = (0..16).map(|_| Uuid::now_v7()).collect();
        // Each a new page and source every time: over 40 MB if all were kept.
        for environment in &environments {
            let environment_id = environment.to_string();
            for minute in 0..30 {
                let texts: Vec<String> = (0..150).map(|i| format!("/{minute}/{i:0>120}")).collect();
                let hits = texts.iter().map(|text| Hit {
                    environment_id: &environment_id,
                    at_us: at_us - minute * 60_000_000,
                    name: "pageview",
                    weight: 1,
                    visitor: Some("one"),
                    path: Some(text),
                    source: Some(text),
                    country: None,
                });
                record(hits, now);
            }
        }
        let held = oxa_rollup::live::held();
        environments.iter().for_each(|environment| forget(*environment));
        assert!((ROOM..2 * ROOM).contains(&held), "{held}");
    }
}
