//! The writer: one thread owns DuckDB's staging file. It appends forwarded
//! batches (one transaction each, write-ahead logged, so an acknowledged batch
//! survives a crash) and flushes staged rows to Parquet under
//! `events/env=<id>/day=<YYYY-MM-DD>/` every `flush_secs` or `flush_rows`.
//!
//! A flush writes its files, then records itself and deletes the rows it
//! wrote from staging in one transaction. Its id is first written to
//! `flush.pending`: files of a flush that never committed were cut off by a
//! crash, and are removed at start, so a restart never duplicates rows.
//!
//! The flushes that `flush_rows` or `flush_secs` start run on their own
//! thread and connection, so ingest goes on meanwhile: the flush's
//! transaction sees the rows staged when it began (DuckDB's snapshot
//! isolation), writes those and deletes exactly those; rows appended
//! meanwhile wait for the next flush. Every other job, and every flush asked
//! for (seals, shutdown), first waits for a running one.
//!
//! Between flushes the same thread starts compactions (compact.rs), one at a
//! time and never beside a flush.
//!
//! Moves (contract insights.md "Shards"): the writer also keeps which
//! environments it no longer takes ingest for (`sealed`, `released`). It checks
//! every batch against them in the same order as flushes, so once a seal's
//! flush has run, no row of that environment can be staged here again.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use duckdb::{Connection, params};
use tokio::sync::{Notify, oneshot};
use uuid::Uuid;

use crate::config::Config;
use crate::event::{Geo, Incoming, Row, Sessions, enrich};
use crate::schema;

/// Work for the writer thread.
pub enum Job {
    Append(Vec<(Incoming, i64)>, i64, oneshot::Sender<Result<usize, Refused>>),
    Flush(oneshot::Sender<Result<u64, String>>),
    /// Sets an environment's state here; sealing or releasing also flushes.
    Own(Uuid, Own, oneshot::Sender<Result<u64, String>>),
    /// Flushes whose files are not in the bucket yet.
    Pending(oneshot::Sender<Result<Vec<String>, String>>),
    Uploaded(Vec<String>, oneshot::Sender<Result<(), String>>),
    /// Flushes of files downloaded from the bucket (another shard's): readers
    /// see a file once its flush is recorded.
    Imported(Vec<String>, oneshot::Sender<Result<(), String>>),
    /// Tombstones a user (erase.rs); `true` once their rows are out of every file.
    Erase(crate::erase::Erase, oneshot::Sender<Result<bool, String>>),
    /// Rewrites files holding erased rows now (one environment, or all pending).
    Rewrite(Option<Uuid>, oneshot::Sender<Result<usize, String>>),
    /// Per-environment retention in days (0: the default); applied at once.
    Retention(Vec<(Uuid, u32)>, oneshot::Sender<Result<usize, String>>),
    /// Deletes an environment's rows, here and (if it is ours) in the bucket.
    Drop(Uuid, oneshot::Sender<Result<(), String>>),
}

/// Whether this shard takes ingest for an environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Own {
    Open,
    /// A move is copying the last part: ingest is answered `503`.
    Sealed,
    /// Another shard owns it: ingest and queries are answered `409`.
    Released,
}

impl Own {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Sealed => "sealed",
            Self::Released => "released",
        }
    }
}

/// Environments that are not `open` here, with when they changed (Unix seconds).
pub type Owned = Arc<RwLock<HashMap<Uuid, (Own, i64)>>>;

/// Why a batch was not stored.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Nothing was stored: these environments are elsewhere or sealed.
    Elsewhere {
        wrong_shard: Vec<Uuid>,
        sealed: Vec<Uuid>,
    },
    Failed(String),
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
    pub owned: Owned,
    /// Woken after each flush (the uploader).
    pub flushed: Arc<Notify>,
    /// Days removed by retention, for the uploader to remove from the bucket.
    pub expired: Expired,
    /// Bucket prefixes whose objects without a local file go (erase.rs: rewrites, drops).
    pub stale: Stale,
}

/// (environment, `YYYY-MM-DD`) days past retention, not yet removed from the bucket.
pub type Expired = Arc<std::sync::Mutex<Vec<(Uuid, String)>>>;

/// Bucket prefixes to reconcile with the local files.
pub type Stale = Arc<std::sync::Mutex<Vec<String>>>;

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

    /// Sends a job and waits for its answer, waiting up to 10 s for room.
    pub async fn ask<T>(&self, job: impl Fn(oneshot::Sender<T>) -> Job) -> Result<T, String> {
        for _ in 0..100 {
            let (tx, rx) = oneshot::channel();
            match self.tx.try_send(job(tx)) {
                Ok(()) => return rx.await.map_err(|_| "the writer stopped".to_owned()),
                Err(TrySendError::Full(_)) => tokio::time::sleep(Duration::from_millis(100)).await,
                Err(TrySendError::Disconnected(_)) => return Err("the writer stopped".into()),
            }
        }
        Err("the writer is busy".into())
    }

    /// This environment's state here.
    pub fn own(&self, env: Uuid) -> Own {
        self.owned.read().unwrap_or_else(std::sync::PoisonError::into_inner).get(&env).map_or(Own::Open, |o| o.0)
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
    conn.execute_batch(crate::erase::SCHEMA).map_err(e("schema"))?;
    conn.execute_batch(crate::counts::SCHEMA).map_err(e("schema"))?;
    conn.execute_batch(crate::compact::SCHEMA).map_err(e("schema"))?;
    conn.execute_batch(crate::rollup::SCHEMA).map_err(e("schema"))?;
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
    owned: Owned,
    flushed: Arc<Notify>,
    expired: Expired,
    stale: Stale,
    last_flush: Instant,
    last_retention: Option<Instant>,
    /// Whose events are dropped as they come (erase.rs).
    gone: crate::erase::Gone,
    /// A flush or a compaction running on its own thread.
    flushing: Option<std::thread::JoinHandle<()>>,
    last_compaction_check: Instant,
}

/// Starts the writer thread; also gives a connection to the same database
/// for readers to clone.
pub fn start(cfg: Config) -> Result<(Writer, std::thread::JoinHandle<()>, Connection), String> {
    let conn = open(&cfg)?;
    recover(&conn, &cfg.data_dir)?;
    crate::erase::recover(&conn, &cfg.data_dir)?;
    crate::compact::recover(&conn, &cfg.data_dir)?;
    crate::rollup::build_once(&conn, &cfg.data_dir)?;
    let seeded = crate::live::seed(&conn, &cfg.data_dir)?;
    tracing::info!(events = seeded, "realtime filled from the last 31 minutes");
    let readers = conn.try_clone().map_err(|e| format!("reader connection: {e}"))?;
    let geo = match &cfg.geo_db {
        Some(path) => Some(Geo::open(path)?),
        None => None,
    };
    let staged: i64 = conn.query_row("SELECT count(*) FROM staging", [], |r| r.get(0)).map_err(|e| e.to_string())?;
    let stats = Arc::new(Stats::default());
    stats.staged_rows.store(u64::try_from(staged).unwrap_or(0), Ordering::Relaxed);
    let owned = Owned::default();
    {
        let mut stmt = conn
            .prepare("SELECT id, state, epoch(changed_at)::BIGINT FROM environments")
            .map_err(|e| format!("environments: {e}"))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))
            .map_err(|e| format!("environments: {e}"))?;
        let mut map = owned.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        for row in rows {
            let (id, state, at) = row.map_err(|e| format!("environments: {e}"))?;
            let own = match state.as_str() {
                "sealed" => Own::Sealed,
                "released" => Own::Released,
                _ => continue,
            };
            if let Ok(id) = id.parse() {
                map.insert(id, (own, at));
            }
        }
    }
    let flushed = Arc::new(Notify::new());
    let expired = Expired::default();
    let stale = Stale::default();
    let (tx, rx) = sync_channel(4);
    let gone = crate::erase::Gone::read(&conn)?;
    let state = State {
        conn,
        cfg,
        geo,
        sessions: Sessions::new(100_000),
        stats: stats.clone(),
        owned: owned.clone(),
        flushed: flushed.clone(),
        expired: expired.clone(),
        stale: stale.clone(),
        last_flush: Instant::now(),
        last_retention: None,
        gone,
        flushing: None,
        last_compaction_check: Instant::now(),
    };
    let handle = std::thread::Builder::new()
        .name("writer".into())
        .spawn(move || run(state, &rx))
        .map_err(|e| format!("writer thread: {e}"))?;
    Ok((Writer { tx, stats, owned, flushed, expired, stale }, handle, readers))
}

fn run(mut s: State, rx: &Receiver<Job>) {
    loop {
        let job = rx.recv_timeout(Duration::from_secs(1));
        // Appends and the uploader's read go on beside a running flush.
        if !matches!(job, Ok(Job::Append(..) | Job::Pending(..)) | Err(RecvTimeoutError::Timeout)) {
            wait_flush(&mut s);
        }
        // These change or move files: retired ones go first (compact.rs).
        if matches!(
            job,
            Ok(Job::Rewrite(..) | Job::Retention(..) | Job::Drop(..) | Job::Own(_, Own::Sealed | Own::Released, _))
        ) {
            finish_compactions(&s, Duration::ZERO);
        }
        match job {
            Ok(Job::Append(events, received_at_us, reply)) => {
                let _ = reply.send(append(&mut s, events, received_at_us));
            }
            Ok(Job::Flush(reply)) => {
                let _ = reply.send(flush(&mut s));
            }
            Ok(Job::Own(env, own, reply)) => {
                let _ = reply.send(set_own(&mut s, env, own));
            }
            Ok(Job::Pending(reply)) => {
                let _ = reply.send(pending(&s.conn));
            }
            Ok(Job::Uploaded(ids, reply)) => {
                let _ = reply.send(record(&s.conn, &ids, "UPDATE flushes SET uploaded_at = now() WHERE id = ?"));
            }
            Ok(Job::Imported(ids, reply)) => {
                let sql = "INSERT OR IGNORE INTO flushes (id, rows, uploaded_at) VALUES (?, 0, now())";
                let _ = reply.send(record(&s.conn, &ids, sql));
            }
            Ok(Job::Erase(request, reply)) => {
                for env in &request.environment_ids {
                    crate::live::forget(*env);
                }
                let done = crate::erase::request(&s.conn, &request);
                if done.is_ok() {
                    s.gone.add(&request);
                }
                let _ = reply.send(done);
            }
            Ok(Job::Rewrite(only, reply)) => {
                let _ = reply.send(rewrite(&mut s, only));
            }
            Ok(Job::Retention(envs, reply)) => {
                let _ = reply.send(crate::erase::set_retention(&s.conn, &envs).and_then(|()| apply_retention(&s)));
            }
            Ok(Job::Drop(env, reply)) => {
                crate::live::forget(env);
                let _ = reply.send(drop_environment(&mut s, env));
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                if let Err(err) = flush(&mut s) {
                    tracing::error!(error = %err, "the last flush failed; staged rows stay for the next start");
                }
                return;
            }
        }
        if s.flushing.as_ref().is_some_and(std::thread::JoinHandle::is_finished) {
            wait_flush(&mut s);
        }
        let staged = s.stats.staged_rows.load(Ordering::Relaxed);
        let due = s.last_flush.elapsed() >= Duration::from_secs(s.cfg.flush_secs);
        if s.flushing.is_none() && (staged >= s.cfg.flush_rows || (staged > 0 && due)) {
            flush_in_background(&mut s);
        } else if due && staged == 0 {
            s.last_flush = Instant::now();
        }
        if s.last_compaction_check.elapsed() >= COMPACTION_CHECK {
            s.last_compaction_check = Instant::now();
            finish_compactions(&s, crate::compact::GRACE);
            if s.flushing.is_none() {
                compact_in_background(&mut s);
            }
        }
        if s.last_retention.is_none_or(|at| at.elapsed() >= Duration::from_secs(3600)) {
            wait_flush(&mut s);
            finish_compactions(&s, Duration::ZERO);
            s.last_retention = Some(Instant::now());
            if let Err(err) = apply_retention(&s) {
                tracing::error!(error = %err, "retention pass failed");
            }
            remove_released(&s);
            if let Err(err) = rewrite(&mut s, None) {
                tracing::error!(error = %err, "rewriting erased rows failed; retried in an hour");
            }
        }
    }
}

/// Deletes days past retention (the default, or the environment's own) and queues the
/// bucket copy's removal, except for environments another shard owns now (their owner
/// applies retention). Returns how many days went.
fn apply_retention(s: &State) -> Result<usize, String> {
    let today = time::OffsetDateTime::now_utc().date();
    let own_days = crate::erase::retention_days(&s.conn)?;
    let days = retention(&events_dir(&s.cfg.data_dir), today, s.cfg.retention_days, &own_days)?;
    if days.is_empty() {
        return Ok(0);
    }
    tracing::info!(days = days.len(), "deleted days past retention");
    for (env, day) in &days {
        crate::rollup::delete(&s.conn, *env, Some(day))?;
    }
    let owned = s.owned.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mine: Vec<(Uuid, String)> =
        days.iter().filter(|(env, _)| !matches!(owned.get(env), Some((Own::Released, _)))).cloned().collect();
    drop(owned);
    s.expired.lock().unwrap_or_else(std::sync::PoisonError::into_inner).extend(mine);
    s.flushed.notify_one();
    Ok(days.len())
}

fn released(s: &State, env: Uuid) -> bool {
    matches!(s.owned.read().unwrap_or_else(std::sync::PoisonError::into_inner).get(&env), Some((Own::Released, _)))
}

/// Flushes, then rewrites the files of environments with erased rows (erase.rs). A
/// released environment is its new owner's to rewrite.
fn rewrite(s: &mut State, only: Option<Uuid>) -> Result<usize, String> {
    let pending = crate::erase::pending(&s.conn)?;
    let envs: Vec<Uuid> = match only {
        Some(env) => vec![env],
        None => pending,
    };
    let envs: Vec<Uuid> = envs.into_iter().filter(|env| !released(s, *env)).collect();
    if envs.is_empty() {
        return Ok(0);
    }
    flush(s)?;
    let touched = crate::erase::rewrite(&s.conn, &s.cfg.data_dir, &s.cfg.shard, &envs)?;
    s.gone = crate::erase::Gone::read(&s.conn)?;
    if !touched.is_empty() {
        let prefixes = touched.iter().map(|(env, day)| format!("env={env}/day={day}/"));
        s.stale.lock().unwrap_or_else(std::sync::PoisonError::into_inner).extend(prefixes);
        s.flushed.notify_one();
    }
    Ok(touched.len())
}

fn drop_environment(s: &mut State, env: Uuid) -> Result<(), String> {
    crate::erase::drop_environment(&s.conn, &s.cfg.data_dir, env)?;
    s.gone = crate::erase::Gone::read(&s.conn)?;
    crate::rollup::delete(&s.conn, env, None)?;
    if !released(s, env) {
        s.stale.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(format!("env={env}/"));
        s.flushed.notify_one();
    }
    Ok(())
}

/// Deletes `env=*/day=<d>` directories older than `days` (or the environment's own entry in
/// `own_days`) before `today` (UTC); returns the (environment, day) pairs removed.
pub fn retention(
    events: &Path,
    today: time::Date,
    days: u32,
    own_days: &HashMap<Uuid, u32>,
) -> Result<Vec<(Uuid, String)>, String> {
    let fmt = time::macros::format_description!("[year]-[month]-[day]");
    let mut removed = Vec::new();
    let Ok(envs) = std::fs::read_dir(events) else { return Ok(removed) };
    for env in envs.flatten().filter(|e| e.path().is_dir()) {
        let env_name = env.file_name();
        let Some(env_id) = env_name.to_str().and_then(|n| n.strip_prefix("env=")).and_then(|n| n.parse().ok()) else {
            continue;
        };
        let keep = own_days.get(&env_id).copied().unwrap_or(days);
        let oldest = today - time::Duration::days(i64::from(keep));
        let Ok(day_dirs) = std::fs::read_dir(env.path()) else { continue };
        for day in day_dirs.flatten() {
            let name = day.file_name();
            let Some(d) = name.to_str().and_then(|n| n.strip_prefix("day=")) else { continue };
            if time::Date::parse(d, fmt).is_ok_and(|d| d < oldest) {
                std::fs::remove_dir_all(day.path()).map_err(|e| format!("{}: {e}", day.path().display()))?;
                removed.push((env_id, d.to_owned()));
            }
        }
    }
    Ok(removed)
}

/// Deletes the local files of environments released over 24 hours ago (the
/// bucket keeps them; the new owner has its copy). The state stays, so a
/// stale sender is still told `wrong_shard`.
fn remove_released(s: &State) {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let old: Vec<Uuid> = s
        .owned
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .filter(|(_, (own, at))| *own == Own::Released && now - at >= 24 * 3600)
        .map(|(env, _)| *env)
        .collect();
    for env in old {
        let dir = events_dir(&s.cfg.data_dir).join(format!("env={env}"));
        if let Err(err) = crate::rollup::delete(&s.conn, env, None) {
            tracing::error!(environment = %env, error = %err, "removing a released environment's rollups");
        }
        if dir.exists() {
            match std::fs::remove_dir_all(&dir) {
                Ok(()) => tracing::info!(environment = %env, "removed the files of a released environment"),
                Err(err) => tracing::error!(environment = %env, error = %err, "removing a released environment"),
            }
        }
    }
}

fn set_own(s: &mut State, env: Uuid, own: Own) -> Result<u64, String> {
    let id = env.to_string();
    match own {
        Own::Open => s.conn.execute("DELETE FROM environments WHERE id = ?", [&id]),
        _ => s.conn.execute(
            "INSERT OR REPLACE INTO environments (id, state, changed_at) VALUES (?, ?, now())",
            params![id, own.as_str()],
        ),
    }
    .map_err(|e| format!("environments: {e}"))?;
    {
        let mut map = s.owned.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        if own == Own::Open {
            map.remove(&env);
        } else {
            map.insert(env, (own, time::OffsetDateTime::now_utc().unix_timestamp()));
        }
    }
    tracing::info!(environment = %env, state = own.as_str(), "environment state");
    if own != Own::Open {
        crate::live::forget(env);
    }
    // Opened here after an import: its rollups follow its files.
    if own == Own::Open {
        crate::rollup::rebuild(&s.conn, &s.cfg.data_dir, env, None)?;
    }
    // Every batch before this job is staged; every batch after it is refused.
    if own == Own::Open { Ok(0) } else { flush(s) }
}

/// Flushes not uploaded yet; a compaction's waits until its old files are gone (compact.rs).
fn pending(conn: &Connection) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id FROM flushes WHERE uploaded_at IS NULL AND id NOT IN (SELECT flush FROM retired) ORDER BY id",
        )
        .map_err(|e| format!("flushes: {e}"))?;
    let ids = stmt.query_map([], |r| r.get(0)).map_err(|e| format!("flushes: {e}"))?;
    ids.collect::<Result<_, _>>().map_err(|e| format!("flushes: {e}"))
}

fn record(conn: &Connection, ids: &[String], sql: &str) -> Result<(), String> {
    let e = |err: duckdb::Error| format!("flushes: {err}");
    let tx = conn.unchecked_transaction().map_err(e)?;
    {
        let mut stmt = tx.prepare(sql).map_err(e)?;
        for id in ids {
            stmt.execute([id]).map_err(e)?;
        }
    }
    tx.commit().map_err(e)
}

/// A new flush id after every recorded one: imported flushes may come from a
/// shard whose clock is ahead, and readers hide files newer than the newest.
pub(crate) fn next_flush_id(conn: &Connection) -> Result<String, String> {
    let newest: Option<String> =
        conn.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).map_err(|e| format!("flushes: {e}"))?;
    let now = Uuid::now_v7();
    let id = match newest.and_then(|n| Uuid::parse_str(&n).ok()) {
        Some(n) if n >= now => {
            let (secs, nanos) = n.get_timestamp().map_or((0, 0), |t| t.to_unix());
            let ms = secs * 1000 + u64::from(nanos / 1_000_000) + 1;
            let sub = u32::try_from((ms % 1000) * 1_000_000).unwrap_or(0);
            Uuid::new_v7(uuid::Timestamp::from_unix(uuid::NoContext, ms / 1000, sub))
        }
        _ => now,
    };
    Ok(id.simple().to_string())
}

fn append(s: &mut State, events: Vec<(Incoming, i64)>, received_at_us: i64) -> Result<usize, Refused> {
    {
        let owned = s.owned.read().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !owned.is_empty() {
            let (mut wrong_shard, mut sealed) = (BTreeSet::new(), BTreeSet::new());
            for (e, _) in &events {
                match owned.get(&e.environment_id) {
                    Some((Own::Released, _)) => wrong_shard.insert(e.environment_id),
                    Some((Own::Sealed, _)) => sealed.insert(e.environment_id),
                    _ => false,
                };
            }
            if !wrong_shard.is_empty() || !sealed.is_empty() {
                return Err(Refused::Elsewhere {
                    wrong_shard: wrong_shard.into_iter().collect(),
                    sealed: sealed.into_iter().collect(),
                });
            }
        }
    }
    store_rows(s, events, received_at_us).map_err(Refused::Failed)
}

fn store_rows(s: &mut State, events: Vec<(Incoming, i64)>, received_at_us: i64) -> Result<usize, String> {
    let rows: Vec<Row> = events
        .into_iter()
        .filter(|(e, _)| !s.gone.has(e))
        .map(|(e, at_us)| enrich(e, at_us, received_at_us, s.geo.as_ref(), &mut s.sessions))
        .collect();
    if rows.is_empty() {
        return Ok(0);
    }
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
    crate::live::record(
        rows.iter().map(|r| crate::live::Hit {
            environment_id: &r.environment_id,
            at_us: r.at_us,
            name: &r.name,
            weight: r.weight,
            visitor: r.visitor_id.as_deref(),
            path: r.path.as_deref(),
            source: r.referrer_source.as_deref(),
            country: r.country.as_deref(),
        }),
        time::OffsetDateTime::now_utc(),
    );
    let n64 = u64::try_from(n).unwrap_or(u64::MAX);
    s.stats.staged_rows.fetch_add(n64, Ordering::Relaxed);
    s.stats.appended_rows.fetch_add(n64, Ordering::Relaxed);
    s.stats.sessions.store(u64::try_from(s.sessions.len()).unwrap_or(0), Ordering::Relaxed);
    Ok(n)
}

/// Writes every staged row to Parquet and empties staging (see the module).
/// Flushes now, after a running background flush (see the module).
fn flush(s: &mut State) -> Result<u64, String> {
    wait_flush(s);
    s.last_flush = Instant::now();
    flush_on(&s.conn, &s.cfg.data_dir, &s.cfg.shard, &s.stats, &s.flushed)
}

/// How often the writer looks for a partition to compact.
const COMPACTION_CHECK: Duration = Duration::from_secs(30);

/// Deletes retired files older than `grace`; the uploader then reconciles their days.
fn finish_compactions(s: &State, grace: Duration) {
    match crate::compact::finish(&s.conn, &s.cfg.data_dir, grace) {
        Ok(prefixes) if prefixes.is_empty() => {}
        Ok(prefixes) => {
            s.stale.lock().unwrap_or_else(std::sync::PoisonError::into_inner).extend(prefixes);
            s.flushed.notify_one();
        }
        Err(err) => tracing::error!(error = %err, "removing compacted files failed; retried later"),
    }
}

/// Starts a compaction on its own thread if a partition needs one (compact.rs).
fn compact_in_background(s: &mut State) {
    let newest: Option<String> = match s.conn.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)) {
        Ok(n) => n,
        Err(err) => {
            tracing::error!(error = %err, "flushes");
            return;
        }
    };
    let today = time::OffsetDateTime::now_utc().date().to_string();
    let owned = s.owned.clone();
    let skip = |env: Uuid| owned.read().unwrap_or_else(std::sync::PoisonError::into_inner).contains_key(&env);
    let Some(plan) = crate::compact::pick(&s.cfg.data_dir, &today, newest.as_deref(), &skip) else { return };
    let conn = match s.conn.try_clone() {
        Ok(conn) => conn,
        Err(err) => {
            tracing::error!(error = %err, "no connection for a compaction");
            return;
        }
    };
    let (data, shard) = (s.cfg.data_dir.clone(), s.cfg.shard.clone());
    let started = std::thread::Builder::new().name("compact".into()).spawn(move || {
        if let Err(err) = crate::compact::compact(&conn, &data, &shard, &plan) {
            tracing::error!(error = %err, "compaction failed; retried later");
        }
    });
    match started {
        Ok(handle) => s.flushing = Some(handle),
        Err(err) => tracing::error!(error = %err, "no compaction thread"),
    }
}

/// Waits for the background flush or compaction, if one runs.
fn wait_flush(s: &mut State) {
    if let Some(handle) = s.flushing.take()
        && handle.join().is_err()
    {
        tracing::error!("the flush thread panicked; its rows stay staged");
    }
}

/// Starts a flush on its own thread and connection; ingest goes on.
fn flush_in_background(s: &mut State) {
    s.last_flush = Instant::now();
    let conn = match s.conn.try_clone() {
        Ok(conn) => conn,
        Err(err) => {
            tracing::error!(error = %err, "no connection for a flush; retried at the next turn");
            return;
        }
    };
    let (data, shard, stats, flushed) =
        (s.cfg.data_dir.clone(), s.cfg.shard.clone(), s.stats.clone(), s.flushed.clone());
    let started = std::thread::Builder::new().name("flush".into()).spawn(move || {
        if let Err(err) = flush_on(&conn, &data, &shard, &stats, &flushed) {
            tracing::error!(error = %err, "flush failed; retried at the next turn");
        }
    });
    match started {
        Ok(handle) => s.flushing = Some(handle),
        Err(err) => tracing::error!(error = %err, "no flush thread; retried at the next turn"),
    }
}

/// One flush in one transaction: the rows staged when it began go to
/// Parquet, are recorded, and leave staging together.
fn flush_on(conn: &Connection, data: &Path, shard: &str, stats: &Stats, flushed: &Notify) -> Result<u64, String> {
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    let staged: i64 = tx.query_row("SELECT count(*) FROM staging", [], |r| r.get(0)).map_err(|e| e.to_string())?;
    if staged == 0 {
        return Ok(0);
    }
    let id = next_flush_id(&tx)?;
    let marker = data.join("flush.pending");
    std::fs::write(&marker, &id).map_err(|e| format!("{}: {e}", marker.display()))?;
    let events = literal(&events_dir(data))?;
    let written = tx
        .execute_batch(&format!(
            "COPY (SELECT *, environment_id::VARCHAR AS env, strftime(\"at\", '%Y-%m-%d') AS day FROM staged_events)
             TO {events} (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 100000, PARTITION_BY (env, day),
                          FILENAME_PATTERN 'part-{shard}-{id}-{{i}}', OVERWRITE_OR_IGNORE true)"
        ))
        .map_err(|e| format!("flush to Parquet: {e}"))
        .and_then(|()| {
            tx.execute("INSERT INTO flushes (id, rows) VALUES (?, ?)", params![id, staged])
                .map_err(|e| e.to_string())?;
            crate::counts::record(&tx, &id)?;
            // The same rows, in the same snapshot (rollup.rs).
            crate::rollup::add(&tx, "staged_events")?;
            tx.execute("DELETE FROM staging", []).map_err(|e| e.to_string())?;
            tx.execute("DELETE FROM flushes WHERE flushed_at < now() - INTERVAL 7 DAY", [])
                .map_err(|e| e.to_string())?;
            tx.commit().map_err(|e| e.to_string())
        });
    if let Err(err) = written {
        // Nothing was recorded: its files go, its rows stay staged.
        let _ = remove_files_of(&events_dir(data), &format!("-{id}-"));
        let _ = std::fs::remove_file(&marker);
        return Err(err);
    }
    // Give the deleted rows' space back to the file now and then (skipped
    // while ingest has a transaction open).
    let _ = conn.execute_batch("CHECKPOINT");
    std::fs::remove_file(&marker).map_err(|e| format!("{}: {e}", marker.display()))?;
    let rows = u64::try_from(staged).unwrap_or(0);
    let mut was = stats.staged_rows.load(Ordering::Relaxed);
    while let Err(now) =
        stats.staged_rows.compare_exchange_weak(was, was.saturating_sub(rows), Ordering::Relaxed, Ordering::Relaxed)
    {
        was = now;
    }
    stats.flushed_rows.fetch_add(rows, Ordering::Relaxed);
    stats.last_flush_at.store(time::OffsetDateTime::now_utc().unix_timestamp(), Ordering::Relaxed);
    tracing::info!(flush = %id, rows, "flushed staged events to Parquet");
    crate::live::sweep(time::OffsetDateTime::now_utc());
    flushed.notify_one();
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
    async fn background_flushes_keep_every_row_once() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let map = std::collections::HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.path().to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
            ("OXA_ANALYTICS_FLUSH_ROWS".to_owned(), "150".to_owned()),
        ]);
        let (w, handle, reader) = start(Config::from(|k| map.get(k).cloned()).unwrap()).unwrap();
        let env = uuid::Uuid::now_v7();
        let at = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap();
        // Flushes start every few batches and run while the next ones are appended.
        for batch in 0..40 {
            let events: Vec<(Incoming, i64)> = (0..50)
                .map(|i| {
                    let e: Incoming = serde_json::from_value(serde_json::json!({
                        "environment_id": env, "at": at, "name": "pageview", "visitor": "0123456789abcdef",
                        "path": format!("/p{batch}-{i}")
                    }))
                    .unwrap();
                    let at = crate::event::check(&e).unwrap();
                    (e, at)
                })
                .collect();
            assert_eq!(ask(&w, |tx| Job::Append(events, 0, tx)).await, Ok(50));
        }
        assert!(ask(&w, Job::Flush).await.is_ok());
        let files = format!("{}/**/*.parquet", events_dir(dir.path()).display());
        let (rows, paths, staged): (i64, i64, i64) = reader
            .query_row(
                &format!(
                    "SELECT count(*), count(DISTINCT path), (SELECT count(*) FROM staging) FROM read_parquet('{files}')"
                ),
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((rows, paths, staged), (2000, 2000, 0), "every row once, in files");
        let flushes: i64 = reader.query_row("SELECT count(*) FROM flushes", [], |r| r.get(0)).unwrap();
        assert!(flushes >= 2, "{flushes} flushes");
        assert_eq!(w.stats.staged_rows.load(Ordering::Relaxed), 0);
        drop(w);
        handle.join().unwrap();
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
        assert_eq!(
            retention(&ev, time::macros::date!(2026 - 12 - 16), 1, &HashMap::new()).unwrap(),
            [(a, "2026-12-14".to_owned())]
        );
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
