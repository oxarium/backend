//! Compaction: a day's small files become one, in the background.
//!
//! Every flush writes one file per environment and day, so a day collects up
//! to ~300 small files, and every answer opens them all. The writer starts a
//! compaction (one at a time, on its own thread and connection, never beside
//! a flush) when an environment's day holds [`MIN_FILES`] small files, or
//! when a day before today holds two. It reads at most [`MAX_INPUT`] bytes.
//!
//! - **One new file** gets a new flush id (`part-<shard>-<id>-0.parquet`).
//!   Rows of erased users, and of the sessions they were identified in among
//!   these files, are left out (erase.rs; its rewrite still covers the rest
//!   and builds the day's rollups again).
//! - **Readers never see a row twice:** the transaction that records the new
//!   flush also records the old files in `retired`. A reader whose snapshot
//!   sees the new flush skips the old files ([`hidden`]); one whose snapshot
//!   is older reads the old files and not the new one.
//! - **Old files go after [`GRACE`]**, past every reader that may still read
//!   them, or at once before a seal, a rewrite, a drop or retention. Until
//!   then the new file is not uploaded; the same upload pass then copies it
//!   and removes the old objects (`Writer::stale`), so the bucket never
//!   holds both for long.
//! - **A crash:** `compact.pending` names the compaction while it writes; if
//!   its flush was not recorded, its file goes at start. Retired files
//!   recorded before a crash go after the grace as usual.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, RwLock};
use std::time::Duration;

use duckdb::{Connection, params};
use uuid::Uuid;

use crate::query::flush_of;
use crate::store::{events_dir, next_flush_id};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS retired (file VARCHAR PRIMARY KEY, flush VARCHAR NOT NULL, retired_at TIMESTAMPTZ NOT NULL DEFAULT now());
";

/// A file at most this big is small.
pub const SMALL: u64 = 32 << 20;
/// Small files of today's partition that start a compaction.
pub const MIN_FILES: usize = 8;
/// Bytes and files one compaction reads at most.
pub const MAX_INPUT: u64 = 256 << 20;
pub const MAX_FILES: usize = 256;
/// How long retired files stay for readers that started before (queries stop at 10 s;
/// export listings are fetched within minutes).
pub const GRACE: Duration = Duration::from_secs(600);

const MARKER: &str = "compact.pending";

/// Retired files and the compaction (flush id) that replaced them.
static RETIRED: LazyLock<RwLock<HashMap<PathBuf, String>>> = LazyLock::new(RwLock::default);

/// Whether a reader whose snapshot's newest flush is `newest` must skip `file`.
pub fn hidden(file: &Path, newest: Option<&str>) -> bool {
    let retired = RETIRED.read().unwrap_or_else(std::sync::PoisonError::into_inner);
    retired.get(file).is_some_and(|by| newest.is_some_and(|n| by.as_str() <= n))
}

fn is_retired(file: &Path) -> bool {
    RETIRED.read().unwrap_or_else(std::sync::PoisonError::into_inner).contains_key(file)
}

fn e(what: &'static str) -> impl Fn(duckdb::Error) -> String {
    move |err| format!("{what}: {err}")
}

fn quote(path: &Path) -> Result<String, String> {
    let s = path.to_str().ok_or("the data directory is not UTF-8")?;
    if s.contains('\'') {
        return Err("the data directory must not contain a quote".into());
    }
    Ok(format!("'{s}'"))
}

/// At start: removes the file of a compaction cut off before its flush was recorded, and
/// loads the retired files.
pub fn recover(conn: &Connection, data: &Path) -> Result<(), String> {
    let marker = data.join(MARKER);
    if let Ok(id) = std::fs::read_to_string(&marker) {
        let id = id.trim();
        let recorded: i64 =
            conn.query_row("SELECT count(*) FROM flushes WHERE id = ?", [id], |r| r.get(0)).map_err(e("flushes"))?;
        if recorded == 0 && !id.is_empty() {
            let needle = format!("-{id}-");
            for (_, _, files) in partitions(data) {
                for f in files.iter().filter(|f| f.0.to_string_lossy().contains(&needle)) {
                    std::fs::remove_file(&f.0).map_err(|err| format!("{}: {err}", f.0.display()))?;
                }
            }
            tracing::warn!(flush = id, "removed the file of a compaction cut off by a crash");
        }
        std::fs::remove_file(&marker).map_err(|err| format!("{}: {err}", marker.display()))?;
    }
    let mut stmt = conn.prepare("SELECT file, flush FROM retired").map_err(e("retired"))?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).map_err(e("retired"))?;
    let mut retired = RETIRED.write().unwrap_or_else(std::sync::PoisonError::into_inner);
    for row in rows {
        let (file, flush) = row.map_err(e("retired"))?;
        retired.insert(PathBuf::from(file), flush);
    }
    Ok(())
}

/// Every (environment, day) with its event files (path, size, flush id).
/// An event file: path, size, flush id.
type File = (PathBuf, u64, String);

fn partitions(data: &Path) -> Vec<(Uuid, String, Vec<File>)> {
    let mut out = Vec::new();
    for env in std::fs::read_dir(events_dir(data)).into_iter().flatten().flatten() {
        let name = env.file_name();
        let Some(id) = name.to_str().and_then(|n| n.strip_prefix("env=")).and_then(|n| n.parse().ok()) else {
            continue;
        };
        for day in std::fs::read_dir(env.path()).into_iter().flatten().flatten() {
            let name = day.file_name();
            let Some(d) = name.to_str().and_then(|n| n.strip_prefix("day=")) else { continue };
            let mut files = Vec::new();
            for f in std::fs::read_dir(day.path()).into_iter().flatten().flatten() {
                let file = f.file_name();
                let Some(flush) = file.to_str().and_then(flush_of) else { continue };
                files.push((f.path(), f.metadata().map_or(0, |m| m.len()), flush.to_owned()));
            }
            files.sort();
            out.push((id, d.to_owned(), files));
        }
    }
    out
}

/// One compaction's work.
#[derive(Debug)]
pub struct Plan {
    pub env: Uuid,
    pub day: String,
    pub files: Vec<PathBuf>,
}

/// The partition to compact next, if any: the one with the most small files. `skip`:
/// environments not taking ingest here; `newest`: the newest recorded flush (later
/// files are not committed).
pub fn pick(data: &Path, today: &str, newest: Option<&str>, skip: &dyn Fn(Uuid) -> bool) -> Option<Plan> {
    let mut best: Option<Plan> = None;
    for (env, day, files) in partitions(data) {
        if skip(env) {
            continue;
        }
        let mut small = Vec::new();
        let mut bytes = 0;
        for (path, size, flush) in files {
            if size > SMALL || is_retired(&path) || newest.is_none_or(|n| flush.as_str() > n) {
                continue;
            }
            if small.len() >= MAX_FILES || bytes + size > MAX_INPUT {
                break;
            }
            bytes += size;
            small.push(path);
        }
        let wanted = if day.as_str() < today { 2 } else { MIN_FILES };
        if small.len() >= wanted && best.as_ref().is_none_or(|b| small.len() > b.files.len()) {
            best = Some(Plan { env, day, files: small });
        }
    }
    best
}

/// Writes the plan's rows to one new file and retires the old ones (see the module).
/// Returns the rows kept.
pub fn compact(conn: &Connection, data: &Path, shard: &str, plan: &Plan) -> Result<u64, String> {
    let id = next_flush_id(conn)?;
    let marker = data.join(MARKER);
    std::fs::write(&marker, &id).map_err(|err| format!("{}: {err}", marker.display()))?;
    let dir = plan.files.first().and_then(|f| f.parent()).ok_or("a compaction without files")?;
    let new = dir.join(format!("part-{shard}-{id}-0.parquet"));
    let result = write(conn, plan, &id, &new);
    if result.is_err() {
        let mut retired = RETIRED.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        for f in &plan.files {
            if retired.get(f).is_some_and(|by| *by == id) {
                retired.remove(f);
            }
        }
        drop(retired);
        let _ = std::fs::remove_file(&new);
    }
    let _ = std::fs::remove_file(&marker);
    let rows = result?;
    tracing::info!(
        environment = %plan.env, day = plan.day, files = plan.files.len(), rows, flush = %id,
        "compacted a day's files"
    );
    Ok(rows)
}

fn write(conn: &Connection, plan: &Plan, id: &str, new: &Path) -> Result<u64, String> {
    let list = plan.files.iter().map(|f| quote(f)).collect::<Result<Vec<_>, _>>()?.join(", ");
    let src = format!("read_parquet([{list}], union_by_name = true, hive_partitioning = false)");
    let env = plan.env.to_string();
    let erased: i64 = conn
        .query_row("SELECT count(*) FROM tombstones WHERE environment_id = ?", [&env], |r| r.get(0))
        .map_err(e("tombstones"))?;
    // The environment id is a parsed UUID: safe to inline.
    let keep = if erased > 0 {
        format!(
            "WHERE NOT coalesce(user_id IN (SELECT user_id FROM tombstones WHERE environment_id = '{env}') OR \
             session_id IN (SELECT session_id FROM {src} WHERE session_id IS NOT NULL AND user_id IN \
             (SELECT user_id FROM tombstones WHERE environment_id = '{env}')), false)"
        )
    } else {
        String::new()
    };
    conn.execute_batch(&format!(
        "COPY (SELECT * FROM {src} {keep}) TO {} (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 100000)",
        quote(new)?
    ))
    .map_err(e("compaction"))?;
    let rows: i64 = conn
        .query_row(&format!("SELECT count(*) FROM read_parquet({})", quote(new)?), [], |r| r.get(0))
        .map_err(e("compaction"))?;
    let tx = conn.unchecked_transaction().map_err(e("compaction"))?;
    tx.execute("INSERT INTO flushes (id, rows) VALUES (?, ?)", params![id, rows]).map_err(e("flushes"))?;
    if erased > 0 {
        let before: i64 =
            tx.query_row(&format!("SELECT count(*) FROM {src}"), [], |r| r.get(0)).map_err(e("compaction"))?;
        if before > rows {
            crate::erase::note_day(&tx, &env, &plan.day)?;
        }
    }
    {
        let mut stmt = tx.prepare("INSERT INTO retired (file, flush) VALUES (?, ?)").map_err(e("retired"))?;
        for f in &plan.files {
            stmt.execute(params![f.to_string_lossy(), id]).map_err(e("retired"))?;
        }
    }
    // Before the commit: no snapshot can see the new flush without the old files hidden.
    {
        let mut retired = RETIRED.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        for f in &plan.files {
            retired.insert(f.clone(), id.to_owned());
        }
    }
    tx.commit().map_err(e("compaction"))?;
    Ok(u64::try_from(rows).unwrap_or(0))
}

/// Deletes retired files recorded over `grace` ago; returns the bucket prefixes
/// (`env=<id>/day=<d>/`) whose old objects can go once the new file is up.
pub fn finish(conn: &Connection, data: &Path, grace: Duration) -> Result<Vec<String>, String> {
    if RETIRED.read().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty() {
        return Ok(Vec::new());
    }
    let secs = i64::try_from(grace.as_secs()).unwrap_or(i64::MAX);
    let mut stmt = conn
        .prepare("SELECT file FROM retired WHERE retired_at <= now() - to_seconds(?) ORDER BY file")
        .map_err(e("retired"))?;
    let rows = stmt.query_map([secs], |r| r.get::<_, String>(0)).map_err(e("retired"))?;
    let files: Vec<String> = rows.collect::<Result<_, _>>().map_err(e("retired"))?;
    let root = events_dir(data);
    let mut prefixes = Vec::new();
    for file in &files {
        let path = PathBuf::from(file);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("{file}: {err}")),
        }
        conn.execute("DELETE FROM retired WHERE file = ?", [file]).map_err(e("retired"))?;
        RETIRED.write().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&path);
        if let Some(dir) = path.parent().and_then(|d| d.strip_prefix(&root).ok()) {
            let prefix = format!("{}/", dir.to_string_lossy());
            if !prefixes.contains(&prefix) {
                prefixes.push(prefix);
            }
        }
    }
    Ok(prefixes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::store::{Job, Writer, start};
    use std::sync::atomic::Ordering;

    fn batch(env: Uuid, day: &str, n: usize, tag: usize, user: Option<&str>) -> Vec<(crate::event::Incoming, i64)> {
        (0..n)
            .map(|i| {
                let mut v = serde_json::json!({
                    "environment_id": env, "at": format!("{day}T10:00:{:02}Z", i % 60), "name": "pageview",
                    "visitor": format!("{:016x}", tag * 1000 + i), "path": format!("/p{tag}-{i}")
                });
                if let Some(u) = user {
                    v["user_id"] = serde_json::json!(u);
                }
                let e: crate::event::Incoming = serde_json::from_value(v).unwrap();
                let at = crate::event::check(&e).unwrap();
                (e, at)
            })
            .collect()
    }

    async fn ask<T>(w: &Writer, job: impl Fn(tokio::sync::oneshot::Sender<T>) -> Job) -> T {
        w.ask(job).await.unwrap()
    }

    fn count(conn: &Connection, data: &Path, env: Uuid) -> (i64, usize) {
        let newest: Option<String> = conn.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).unwrap();
        let span = crate::query::Span::Days {
            from: time::macros::date!(2026 - 12 - 01),
            to: time::macros::date!(2026 - 12 - 31),
        };
        let files = crate::query::files(data, env, span, newest.as_deref());
        if files.is_empty() {
            return (0, 0);
        }
        let list: Vec<String> = files.iter().map(|f| format!("'{}'", f.display())).collect();
        let n = conn
            .query_row(
                &format!("SELECT count(*) FROM read_parquet([{}], union_by_name = true)", list.join(", ")),
                [],
                |r| r.get(0),
            )
            .unwrap();
        (n, files.len())
    }

    #[tokio::test]
    async fn a_day_of_small_files_becomes_one_and_rows_stay_once() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let map = HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.path().to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
        ]);
        let (w, handle, reader) = start(crate::config::Config::from(|k| map.get(k).cloned()).unwrap()).unwrap();
        let env = Uuid::now_v7();
        for tag in 0..9 {
            let user = (tag == 4).then_some("gone");
            let (tx, rx) = tokio::sync::oneshot::channel();
            assert!(w.send(Job::Append(batch(env, "2026-12-10", 20, tag, user), 0, tx)).is_ok());
            assert_eq!(rx.await.unwrap(), Ok(20));
            assert_eq!(ask(&w, Job::Flush).await, Ok(20));
        }
        assert_eq!(count(&reader, dir.path(), env), (180, 9));
        let erase = crate::erase::Erase { workspace_id: None, user_id: "gone".into(), environment_ids: vec![env] };
        assert!(ask(&w, |tx| Job::Erase(erase.clone(), tx)).await.is_ok());

        // A past day with nine files: one compaction; the erased user's rows are left out.
        let newest: Option<String> = reader.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).unwrap();
        let plan = pick(dir.path(), "2026-12-16", newest.as_deref(), &|_| false).unwrap();
        assert_eq!((plan.env, plan.day.as_str(), plan.files.len()), (env, "2026-12-10", 9));
        let conn = reader.try_clone().unwrap();
        assert_eq!(compact(&conn, dir.path(), "local", &plan).unwrap(), 160);

        // A snapshot from before the compaction still reads the old files only.
        assert!(!hidden(&plan.files[0], newest.as_deref()));
        // A new one reads the new file only, though the old ones are still there.
        assert_eq!(count(&reader, dir.path(), env), (160, 1));
        assert!(plan.files.iter().all(|f| f.exists()));
        // Nothing more to do for that day; the new file waits to be uploaded.
        let newest: Option<String> = reader.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).unwrap();
        assert!(pick(dir.path(), "2026-12-16", newest.as_deref(), &|_| false).is_none());
        let pending = ask(&w, Job::Pending).await.unwrap();
        assert!(!pending.contains(newest.as_ref().unwrap()));

        // After the grace, the old files go and the day is reconciled in the bucket.
        assert!(finish(&conn, dir.path(), GRACE).unwrap().is_empty());
        assert_eq!(finish(&conn, dir.path(), Duration::ZERO).unwrap(), [format!("env={env}/day=2026-12-10/")]);
        assert!(plan.files.iter().all(|f| !f.exists()));
        assert_eq!(count(&reader, dir.path(), env), (160, 1));
        let pending = ask(&w, Job::Pending).await.unwrap();
        assert!(pending.contains(newest.as_ref().unwrap()));
        assert_eq!(w.stats.staged_rows.load(Ordering::Relaxed), 0);
        drop(w);
        handle.join().unwrap();
    }

    #[test]
    fn a_compaction_cut_off_by_a_crash_leaves_no_file() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::schema::STAGING).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let day = events_dir(dir.path()).join(format!("env={}/day=2026-12-10", Uuid::now_v7()));
        std::fs::create_dir_all(&day).unwrap();
        let id = "0".repeat(31) + "1";
        let stray = day.join(format!("part-local-{id}-0.parquet"));
        let kept = day.join(format!("part-local-{}-0.parquet", "0".repeat(32)));
        std::fs::write(&stray, b"partial").unwrap();
        std::fs::write(&kept, b"x").unwrap();
        std::fs::write(dir.path().join(MARKER), &id).unwrap();
        recover(&conn, dir.path()).unwrap();
        assert!(!stray.exists() && kept.exists());
        assert!(!dir.path().join(MARKER).exists());
    }
}
