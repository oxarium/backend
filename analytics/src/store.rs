//! The writer: one thread owns DuckDB's staging file. It appends forwarded
//! batches (one transaction each, write-ahead logged, so an acknowledged batch
//! survives a crash) and flushes staged rows to Parquet under
//! `events/env=<id>/day=<YYYY-MM-DD>/` every `flush_secs` or `flush_rows`.
//!
//! A flush writes its files, then records itself and empties staging in one
//! transaction. Its id is first written to `flush.pending`: files of a flush
//! that never committed were cut off by a crash, and are removed at start,
//! so a restart never duplicates rows.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

use duckdb::{Connection, params};
use tokio::sync::oneshot;

use crate::config::Config;
use crate::event::{Geo, Incoming, Row, Sessions, enrich};
use crate::schema;

/// Work for the writer thread.
pub enum Job {
    Append(Vec<(Incoming, i64)>, i64, oneshot::Sender<Result<usize, String>>),
    Flush(oneshot::Sender<Result<u64, String>>),
}

/// What health reports, updated by the writer.
#[derive(Default)]
pub struct Stats {
    pub staged_rows: AtomicU64,
    pub appended_rows: AtomicU64,
    pub flushed_rows: AtomicU64,
    /// Unix seconds of the last flush (0: none since start).
    pub last_flush_at: AtomicI64,
    pub sessions: AtomicU64,
}

/// The sending side, kept by the HTTP layer.
#[derive(Clone)]
pub struct Writer {
    tx: SyncSender<Job>,
    pub stats: Arc<Stats>,
}

/// The writer's queue is full: the caller answers `503`.
#[derive(Debug)]
pub struct Busy;

impl Writer {
    pub fn send(&self, job: Job) -> Result<(), Busy> {
        match self.tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => Err(Busy),
        }
    }
}

pub fn events_dir(data: &Path) -> PathBuf {
    data.join("events")
}

/// SQL string literal of a path (the data directory is the operator's).
fn literal(path: &Path) -> Result<String, String> {
    let s = path.to_str().ok_or("the data directory is not UTF-8")?;
    if s.contains('\'') {
        return Err("the data directory must not contain a quote".into());
    }
    Ok(format!("'{s}'"))
}

/// Opens (or creates) the staging file with the configured limits.
pub fn open(cfg: &Config) -> Result<Connection, String> {
    fn e(what: &'static str) -> impl Fn(duckdb::Error) -> String {
        move |err| format!("{what}: {err}")
    }
    std::fs::create_dir_all(events_dir(&cfg.data_dir)).map_err(|err| format!("{}: {err}", cfg.data_dir.display()))?;
    let tmp = cfg.data_dir.join("tmp");
    std::fs::create_dir_all(&tmp).map_err(|err| format!("{}: {err}", tmp.display()))?;
    let conn = Connection::open(cfg.data_dir.join("staging.duckdb")).map_err(e("opening staging.duckdb"))?;
    conn.execute_batch(&format!(
        "SET memory_limit = '{}'; SET threads = {}; SET temp_directory = {}; SET max_temp_directory_size = '2GB';
         SET preserve_insertion_order = false; SET TimeZone = 'UTC';",
        cfg.memory_limit,
        cfg.threads,
        literal(&tmp)?
    ))
    .map_err(e("settings"))?;
    conn.execute_batch(schema::STAGING).map_err(e("schema"))?;
    Ok(conn)
}

/// Removes the files of a flush that never committed (see the module).
fn recover(conn: &Connection, data: &Path) -> Result<(), String> {
    let marker = data.join("flush.pending");
    let Ok(id) = std::fs::read_to_string(&marker) else { return Ok(()) };
    let id = id.trim().to_owned();
    let committed: i64 = conn
        .query_row("SELECT count(*) FROM flushes WHERE id = ?", [&id], |r| r.get(0))
        .map_err(|err| format!("flushes: {err}"))?;
    if committed == 0 && !id.is_empty() {
        let removed = remove_files_of(&events_dir(data), &format!("-{id}-"))?;
        tracing::warn!(flush = %id, removed, "removed the files of a flush cut off by a crash");
    }
    std::fs::remove_file(&marker).map_err(|err| format!("{}: {err}", marker.display()))
}

fn remove_files_of(dir: &Path, needle: &str) -> Result<usize, String> {
    let mut removed = 0;
    let Ok(entries) = std::fs::read_dir(dir) else { return Ok(0) };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            removed += remove_files_of(&path, needle)?;
        } else if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.contains(needle)) {
            std::fs::remove_file(&path).map_err(|err| format!("{}: {err}", path.display()))?;
            removed += 1;
        }
    }
    Ok(removed)
}

struct State {
    conn: Connection,
    cfg: Config,
    geo: Option<Geo>,
    sessions: Sessions,
    stats: Arc<Stats>,
    last_flush: Instant,
    last_retention: Option<Instant>,
}

/// Starts the writer thread.
/// Starts the writer thread; also gives a connection to the same database
/// for readers to clone.
pub fn start(cfg: Config) -> Result<(Writer, std::thread::JoinHandle<()>, Connection), String> {
    let conn = open(&cfg)?;
    recover(&conn, &cfg.data_dir)?;
    let readers = conn.try_clone().map_err(|e| format!("reader connection: {e}"))?;
    let geo = match &cfg.geo_db {
        Some(path) => Some(Geo::open(path)?),
        None => None,
    };
    let staged: i64 = conn.query_row("SELECT count(*) FROM staging", [], |r| r.get(0)).map_err(|e| e.to_string())?;
    let stats = Arc::new(Stats::default());
    stats.staged_rows.store(u64::try_from(staged).unwrap_or(0), Ordering::Relaxed);
    let (tx, rx) = sync_channel(4);
    let state = State {
        conn,
        cfg,
        geo,
        sessions: Sessions::new(100_000),
        stats: stats.clone(),
        last_flush: Instant::now(),
        last_retention: None,
    };
    let handle = std::thread::Builder::new()
        .name("writer".into())
        .spawn(move || run(state, &rx))
        .map_err(|e| format!("writer thread: {e}"))?;
    Ok((Writer { tx, stats }, handle, readers))
}

fn run(mut s: State, rx: &Receiver<Job>) {
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(Job::Append(events, received_at_us, reply)) => {
                let _ = reply.send(append(&mut s, events, received_at_us));
            }
            Ok(Job::Flush(reply)) => {
                let _ = reply.send(flush(&mut s));
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                if let Err(err) = flush(&mut s) {
                    tracing::error!(error = %err, "the last flush failed; staged rows stay for the next start");
                }
                return;
            }
        }
        let staged = s.stats.staged_rows.load(Ordering::Relaxed);
        let due = s.last_flush.elapsed() >= Duration::from_secs(s.cfg.flush_secs);
        if staged >= s.cfg.flush_rows || (staged > 0 && due) {
            if let Err(err) = flush(&mut s) {
                tracing::error!(error = %err, staged, "flush failed; retried at the next turn");
            }
        } else if due {
            s.last_flush = Instant::now();
        }
        if s.last_retention.is_none_or(|at| at.elapsed() >= Duration::from_secs(3600)) {
            s.last_retention = Some(Instant::now());
            let today = time::OffsetDateTime::now_utc().date();
            match retention(&events_dir(&s.cfg.data_dir), today, s.cfg.retention_days) {
                Ok(0) => {}
                Ok(n) => tracing::info!(days = n, "deleted days past retention"),
                Err(err) => tracing::error!(error = %err, "retention pass failed"),
            }
        }
    }
}

/// Deletes `env=*/day=<d>` directories older than `days` before `today` (UTC).
/// Per-environment retention from the plans comes with the backend's
/// `/internal/v1/retention`; until then every environment has the default.
pub fn retention(events: &Path, today: time::Date, days: u32) -> Result<usize, String> {
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    let oldest = today - time::Duration::days(i64::from(days));
    let mut removed = 0;
    let Ok(envs) = std::fs::read_dir(events) else { return Ok(0) };
    for env in envs.flatten().filter(|e| e.path().is_dir()) {
        let Ok(day_dirs) = std::fs::read_dir(env.path()) else { continue };
        for day in day_dirs.flatten() {
            let name = day.file_name();
            let Some(d) = name.to_str().and_then(|n| n.strip_prefix("day=")) else { continue };
            if time::Date::parse(d, fmt).is_ok_and(|d| d < oldest) {
                std::fs::remove_dir_all(day.path()).map_err(|e| format!("{}: {e}", day.path().display()))?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}

fn append(s: &mut State, events: Vec<(Incoming, i64)>, received_at_us: i64) -> Result<usize, String> {
    let rows: Vec<Row> = events
        .into_iter()
        .map(|(e, at_us)| enrich(e, at_us, received_at_us, s.geo.as_ref(), &mut s.sessions))
        .collect();
    let n = rows.len();
    let e = |err: duckdb::Error| format!("append: {err}");
    let tx = s.conn.transaction().map_err(e)?;
    {
        let mut app = tx.appender("staging").map_err(e)?;
        for r in &rows {
            app.append_row(params![
                r.environment_id,
                r.project_id,
                r.workspace_id,
                r.event_id,
                r.at_us,
                r.received_at_us,
                r.name,
                r.source,
                r.visitor_id,
                r.session_id,
                r.user_id,
                r.host,
                r.path,
                r.title,
                r.referrer_source,
                r.referrer_host,
                r.utm[0],
                r.utm[1],
                r.utm[2],
                r.utm[3],
                r.utm[4],
                r.device,
                r.browser,
                r.browser_version,
                r.os,
                r.os_version,
                r.screen,
                r.language,
                r.country,
                r.region,
                r.city,
                r.props,
                r.revenue_minor,
                r.currency,
                r.engaged_ms,
                r.lcp_ms,
                r.inp_ms,
                r.cls,
                r.ttfb_ms,
                r.weight,
            ])
            .map_err(e)?;
        }
        app.flush().map_err(e)?;
    }
    tx.commit().map_err(e)?;
    let n64 = u64::try_from(n).unwrap_or(u64::MAX);
    s.stats.staged_rows.fetch_add(n64, Ordering::Relaxed);
    s.stats.appended_rows.fetch_add(n64, Ordering::Relaxed);
    s.stats.sessions.store(u64::try_from(s.sessions.len()).unwrap_or(0), Ordering::Relaxed);
    Ok(n)
}

/// Writes every staged row to Parquet and empties staging (see the module).
fn flush(s: &mut State) -> Result<u64, String> {
    s.last_flush = Instant::now();
    let staged: i64 = s.conn.query_row("SELECT count(*) FROM staging", [], |r| r.get(0)).map_err(|e| e.to_string())?;
    if staged == 0 {
        s.stats.staged_rows.store(0, Ordering::Relaxed);
        return Ok(0);
    }
    let id = uuid::Uuid::now_v7().simple().to_string();
    let marker = s.cfg.data_dir.join("flush.pending");
    std::fs::write(&marker, &id).map_err(|e| format!("{}: {e}", marker.display()))?;
    let events = literal(&events_dir(&s.cfg.data_dir))?;
    s.conn
        .execute_batch(&format!(
            "COPY (SELECT *, environment_id::VARCHAR AS env, strftime(\"at\", '%Y-%m-%d') AS day FROM staged_events)
             TO {events} (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 100000, PARTITION_BY (env, day),
                          FILENAME_PATTERN 'part-{shard}-{id}-{{i}}', OVERWRITE_OR_IGNORE true)",
            shard = s.cfg.shard
        ))
        .map_err(|e| format!("flush to Parquet: {e}"))?;
    let tx = s.conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("INSERT INTO flushes (id, rows) VALUES (?, ?)", params![id, staged]).map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM staging", []).map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM flushes WHERE flushed_at < now() - INTERVAL 7 DAY", []).map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    // Give the deleted rows' space back to the file now and then.
    let _ = s.conn.execute_batch("CHECKPOINT");
    std::fs::remove_file(&marker).map_err(|e| format!("{}: {e}", marker.display()))?;
    let rows = u64::try_from(staged).unwrap_or(0);
    s.stats.staged_rows.store(0, Ordering::Relaxed);
    s.stats.flushed_rows.fetch_add(rows, Ordering::Relaxed);
    s.stats.last_flush_at.store(time::OffsetDateTime::now_utc().unix_timestamp(), Ordering::Relaxed);
    tracing::info!(flush = %id, rows, "flushed staged events to Parquet");
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &Path) -> Config {
        let map = std::collections::HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
        ]);
        Config::from(|k| map.get(k).cloned()).unwrap()
    }

    fn event(env: uuid::Uuid, at: &str, name: &str) -> (Incoming, i64) {
        let e: Incoming = serde_json::from_value(serde_json::json!({
            "environment_id": env, "at": at, "name": name, "visitor": "0123456789abcdef", "path": "/"
        }))
        .unwrap();
        let at = crate::event::check(&e).unwrap();
        (e, at)
    }

    async fn ask<T>(w: &Writer, job: impl FnOnce(oneshot::Sender<T>) -> Job) -> T {
        let (tx, rx) = oneshot::channel();
        w.send(job(tx)).map_err(|_| "busy").unwrap();
        rx.await.unwrap()
    }

    #[tokio::test]
    async fn append_flush_partitions_and_recovery() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
        let (w, handle, _) = start(cfg(dir.path())).unwrap();
        let batch = vec![
            event(a, "2026-12-14T23:59:00Z", "pageview"),
            event(a, "2026-12-15T00:01:00Z", "pageview"),
            event(b, "2026-12-15T00:02:00Z", "signup"),
        ];
        assert_eq!(ask(&w, |tx| Job::Append(batch, 0, tx)).await, Ok(3));
        assert_eq!(w.stats.staged_rows.load(Ordering::Relaxed), 3);
        assert_eq!(ask(&w, Job::Flush).await, Ok(3));
        assert_eq!(w.stats.staged_rows.load(Ordering::Relaxed), 0);
        let ev = dir.path().join("events");
        for (env, day) in [(a, "2026-12-14"), (a, "2026-12-15"), (b, "2026-12-15")] {
            let d = ev.join(format!("env={env}")).join(format!("day={day}"));
            let files: Vec<_> = std::fs::read_dir(&d).unwrap().flatten().collect();
            assert_eq!(files.len(), 1, "{}", d.display());
            assert!(files[0].file_name().to_str().unwrap().starts_with("part-local-"));
        }
        drop(w);
        handle.join().unwrap();

        // The rows read back with their types; the same session for one visitor.
        let conn = Connection::open_in_memory().unwrap();
        let glob = format!("{}/env={a}/*/*.parquet", ev.display());
        let (n, sessions, kind): (i64, i64, String) = conn
            .query_row(
                &format!(
                    "SELECT count(*), count(DISTINCT session_id), any_value(typeof(\"at\")) FROM read_parquet('{glob}', hive_partitioning = true)"
                ),
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((n, sessions, kind.as_str()), (2, 1, "TIMESTAMP WITH TIME ZONE"));

        // Retention: whole days past it go.
        assert_eq!(retention(&ev, time::macros::date!(2026 - 12 - 16), 1).unwrap(), 1, "2026-12-14 only");
        assert!(!ev.join(format!("env={a}/day=2026-12-14")).exists());
        assert!(ev.join(format!("env={a}/day=2026-12-15")).exists());

        // A flush cut off by a crash: its files go at the next start, staged rows stay.
        std::fs::write(dir.path().join("flush.pending"), "deadbeef").unwrap();
        let stray = ev.join(format!("env={a}/day=2026-12-15/part-local-deadbeef-0.parquet"));
        std::fs::write(&stray, b"partial").unwrap();
        let (w, handle, _) = start(cfg(dir.path())).unwrap();
        assert!(!stray.exists());
        assert!(!dir.path().join("flush.pending").exists());
        drop(w);
        handle.join().unwrap();
    }
}
