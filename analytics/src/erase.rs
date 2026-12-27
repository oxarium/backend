//! Erasure, per-environment retention and purge (contract/insights.md "Erasure tombstones",
//! "Retention per environment").
//!
//! - **Tombstones** `(environment_id, user_id)` live in the staging database, so a crash keeps
//!   them. From the moment one is written, every answer drops the user's rows and every row of
//!   the sessions they were identified in (`query::prefix` and the SQL console's view).
//! - **Rewrite:** the writer then rewrites each file holding such rows under a new flush id
//!   and deletes the old one. `rewrite.pending` names both while it works, so a crash keeps
//!   exactly one of them. The bucket copy uploads the new file; the old object goes once the
//!   uploader reconciles the day (`Writer::stale`).
//! - **The rollups of those days** still have the rows in their counts: `rewritten_days` names
//!   each day before its files change, and until it was built again. Only then is the tombstone
//!   done (`done_at`), so nothing reads a rollup with an erased user in it, a crash in between
//!   included.
//! - A tombstone stays after its rewrite for 30 days: what still arrives for the user is
//!   dropped before anything counts it ([`Gone`]).

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};

use duckdb::{Connection, params};
use serde::Deserialize;
use uuid::Uuid;

use crate::event::Incoming;
use crate::query::flush_of;
use crate::store::{events_dir, next_flush_id};

/// Created with the staging tables.
pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS tombstones (environment_id VARCHAR NOT NULL, user_id VARCHAR NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(), done_at TIMESTAMPTZ, PRIMARY KEY (environment_id, user_id));
CREATE TABLE IF NOT EXISTS retention_days (environment_id VARCHAR PRIMARY KEY, days INTEGER NOT NULL,
    set_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS rewritten_days (environment_id VARCHAR NOT NULL, day VARCHAR NOT NULL,
    PRIMARY KEY (environment_id, day));
";

const MAX_USER_ID: usize = 256;
const MAX_ENVIRONMENTS: usize = 1000;

/// `POST /internal/v1/erase`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Erase {
    /// For the log only: the workspace whose environments these are.
    pub workspace_id: Option<Uuid>,
    pub user_id: String,
    pub environment_ids: Vec<Uuid>,
}

impl Erase {
    pub fn check(&self) -> Result<(), String> {
        if self.user_id.is_empty() || self.user_id.len() > MAX_USER_ID {
            return Err(format!("user_id: 1 to {MAX_USER_ID} characters"));
        }
        if self.environment_ids.is_empty() || self.environment_ids.len() > MAX_ENVIRONMENTS {
            return Err(format!("environment_ids: 1 to {MAX_ENVIRONMENTS}"));
        }
        Ok(())
    }
}

fn e(what: &'static str) -> impl Fn(duckdb::Error) -> String {
    move |err| format!("{what}: {err}")
}

/// Writes the tombstones and drops the user's staged rows; `true` once every environment's
/// files were rewritten without them.
pub fn request(conn: &Connection, r: &Erase) -> Result<bool, String> {
    r.check()?;
    let tx = conn.unchecked_transaction().map_err(e("tombstones"))?;
    let mut done = true;
    for env in &r.environment_ids {
        let env = env.to_string();
        tx.execute(
            "INSERT INTO tombstones (environment_id, user_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
            params![env, r.user_id],
        )
        .map_err(e("tombstones"))?;
        let at: Option<String> = tx
            .query_row(
                "SELECT done_at::VARCHAR FROM tombstones WHERE environment_id = ? AND user_id = ?",
                params![env, r.user_id],
                |row| row.get(0),
            )
            .map_err(e("tombstones"))?;
        done &= at.is_some();
        tx.execute(
            "DELETE FROM staging WHERE environment_id = ?1 AND (user_id = ?2 OR session_id IN \
             (SELECT session_id FROM staging WHERE environment_id = ?1 AND user_id = ?2 AND session_id IS NOT NULL))",
            params![env, r.user_id],
        )
        .map_err(e("staging"))?;
    }
    tx.commit().map_err(e("tombstones"))?;
    tracing::info!(
        workspace = ?r.workspace_id,
        environments = r.environment_ids.len(),
        done,
        "erasure requested"
    );
    Ok(done)
}

/// The users erased in an environment (for the SQL console's view).
pub fn erased(conn: &Connection, env: Uuid) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare("SELECT user_id FROM tombstones WHERE environment_id = ? ORDER BY user_id")
        .map_err(e("tombstones"))?;
    let rows = stmt.query_map([env.to_string()], |r| r.get(0)).map_err(e("tombstones"))?;
    rows.collect::<Result<_, _>>().map_err(e("tombstones"))
}

/// Who was erased, by environment: eight bytes for each, however long the ids are.
#[derive(Default)]
pub struct Gone {
    key: RandomState,
    users: HashSet<u64>,
}

impl Gone {
    /// The users with a tombstone.
    pub fn read(conn: &Connection) -> Result<Self, String> {
        let mut gone = Self::default();
        let mut stmt = conn.prepare("SELECT environment_id, user_id FROM tombstones").map_err(e("tombstones"))?;
        let mut rows = stmt.query([]).map_err(e("tombstones"))?;
        while let Some(row) = rows.next().map_err(e("tombstones"))? {
            let (env, user): (String, String) =
                (row.get(0).map_err(e("tombstones"))?, row.get(1).map_err(e("tombstones"))?);
            gone.insert(&env, &user);
        }
        Ok(gone)
    }

    pub fn add(&mut self, r: &Erase) {
        r.environment_ids.iter().for_each(|env| self.insert(&env.to_string(), &r.user_id));
    }

    fn insert(&mut self, env: &str, user: &str) {
        let user = self.key.hash_one((env, user));
        self.users.insert(user);
    }

    /// Whether this event is about somebody who was erased. The rest of its session stays: without
    /// this event it is a visit that nobody is known to have made.
    pub fn has(&self, event: &Incoming) -> bool {
        !self.users.is_empty()
            && event.user().is_some_and(|user| {
                self.users.contains(&self.key.hash_one((event.environment_id.to_string().as_str(), user.as_str())))
            })
    }
}

/// Environments with a tombstone not yet rewritten, or with a day to build again.
pub fn pending(conn: &Connection) -> Result<Vec<Uuid>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT environment_id FROM tombstones WHERE done_at IS NULL \
             UNION SELECT environment_id FROM rewritten_days",
        )
        .map_err(e("tombstones"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0)).map_err(e("tombstones"))?;
    let ids: Vec<String> = rows.collect::<Result<_, _>>().map_err(e("tombstones"))?;
    Ok(ids.iter().filter_map(|i| i.parse().ok()).collect())
}

fn quote(path: &Path) -> Result<String, String> {
    let s = path.to_str().ok_or("the data directory is not UTF-8")?;
    if s.contains('\'') {
        return Err("the data directory must not contain a quote".into());
    }
    Ok(format!("'{s}'"))
}

/// The environment's event files, by day.
fn files_by_day(data: &Path, env: Uuid) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let dir = events_dir(data).join(format!("env={env}"));
    for day in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = day.file_name();
        let Some(d) = name.to_str().and_then(|n| n.strip_prefix("day=")) else { continue };
        for f in std::fs::read_dir(day.path()).into_iter().flatten().flatten() {
            let file = f.file_name();
            if file.to_str().is_some_and(|n| flush_of(n).is_some()) {
                out.push((d.to_owned(), f.path()));
            }
        }
    }
    out.sort();
    out
}

const MARKER: &str = "rewrite.pending";

/// A rewrite cut off by a crash: keeps the new file if its flush was recorded, else the old.
pub fn recover(conn: &Connection, data: &Path) -> Result<(), String> {
    let marker = data.join(MARKER);
    let Ok(text) = std::fs::read_to_string(&marker) else { return Ok(()) };
    let mut lines = text.lines();
    if let (Some(id), Some(old), Some(new)) = (lines.next(), lines.next(), lines.next()) {
        let recorded: i64 =
            conn.query_row("SELECT count(*) FROM flushes WHERE id = ?", [id], |r| r.get(0)).map_err(e("flushes"))?;
        let gone = if recorded > 0 { old } else { new };
        if Path::new(gone).exists() {
            std::fs::remove_file(gone).map_err(|err| format!("{gone}: {err}"))?;
        }
        tracing::warn!(
            flush = id,
            kept = if recorded > 0 { new } else { old },
            "finished a rewrite cut off by a crash"
        );
    }
    std::fs::remove_file(&marker).map_err(|err| format!("{}: {err}", marker.display()))
}

/// Rewrites the files of `envs` without erased rows, builds the rollups of those days again and marks
/// the tombstones done. Returns the (environment, day) pairs whose files changed, those of a pass
/// that was cut off too. Runs on the writer thread, after a flush.
pub fn rewrite(conn: &Connection, data: &Path, shard: &str, envs: &[Uuid]) -> Result<Vec<(Uuid, String)>, String> {
    let mut touched = Vec::new();
    for env in envs {
        let id = env.to_string();
        // Tombstones written from here on wait for the next pass.
        let started: String = conn.query_row("SELECT now()::VARCHAR", [], |r| r.get(0)).map_err(e("tombstones"))?;
        rewrite_files(conn, data, shard, *env)?;
        for day in noted_days(conn, &id)? {
            crate::rollup::rebuild(conn, data, *env, Some(&day))?;
            conn.execute("DELETE FROM rewritten_days WHERE environment_id = ? AND day = ?", params![id, day])
                .map_err(e("rewritten days"))?;
            touched.push((*env, day));
        }
        conn.execute(
            "UPDATE tombstones SET done_at = now() WHERE environment_id = ? AND done_at IS NULL AND requested_at <= ?::TIMESTAMPTZ",
            params![id, started],
        )
        .map_err(e("tombstones"))?;
    }
    conn.execute("DELETE FROM tombstones WHERE done_at < now() - INTERVAL 30 DAY", []).map_err(e("tombstones"))?;
    if !touched.is_empty() {
        tracing::info!(days = touched.len(), "rewrote event files without erased rows");
    }
    Ok(touched)
}

/// Replaces the environment's files that hold erased rows, and notes their days.
fn rewrite_files(conn: &Connection, data: &Path, shard: &str, env: Uuid) -> Result<(), String> {
    let id = env.to_string();
    conn.execute_batch(
        "CREATE OR REPLACE TEMP TABLE erase_users (user_id VARCHAR);
         CREATE OR REPLACE TEMP TABLE erase_sessions (session_id UBIGINT);",
    )
    .map_err(e("rewrite"))?;
    conn.execute("INSERT INTO erase_users SELECT user_id FROM tombstones WHERE environment_id = ?", [&id])
        .map_err(e("rewrite"))?;
    let users: i64 = conn.query_row("SELECT count(*) FROM erase_users", [], |r| r.get(0)).map_err(e("rewrite"))?;
    let files = files_by_day(data, env);
    if users == 0 || files.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = files.iter().map(|(_, p)| quote(p)).collect::<Result<_, _>>()?;
    conn.execute_batch(&format!(
        "INSERT INTO erase_sessions SELECT DISTINCT session_id FROM read_parquet([{}], union_by_name = true, \
         hive_partitioning = false) WHERE session_id IS NOT NULL AND user_id IN (SELECT user_id FROM erase_users)",
        list.join(", ")
    ))
    .map_err(e("rewrite"))?;
    for (day, path) in &files {
        if holds_erased(conn, path)? {
            note_day(conn, &id, day)?;
            rewrite_file(conn, data, shard, path)?;
        }
    }
    Ok(())
}

/// Before the files of a day lose erased rows: its rollups still count them until they are built again.
pub fn note_day(conn: &Connection, env: &str, day: &str) -> Result<(), String> {
    conn.execute("INSERT OR IGNORE INTO rewritten_days (environment_id, day) VALUES (?, ?)", params![env, day])
        .map(|_| ())
        .map_err(e("rewritten days"))
}

fn noted_days(conn: &Connection, env: &str) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare("SELECT day FROM rewritten_days WHERE environment_id = ? ORDER BY day")
        .map_err(e("rewritten days"))?;
    let rows = stmt.query_map([env], |r| r.get(0)).map_err(e("rewritten days"))?;
    rows.collect::<Result<_, _>>().map_err(e("rewritten days"))
}

const ERASED: &str =
    "user_id IN (SELECT user_id FROM erase_users) OR session_id IN (SELECT session_id FROM erase_sessions)";

fn holds_erased(conn: &Connection, file: &Path) -> Result<bool, String> {
    let sql = format!("SELECT count(*) FROM read_parquet({}, hive_partitioning = false) WHERE {ERASED}", quote(file)?);
    conn.query_row(&sql, [], |r| r.get::<_, i64>(0)).map(|rows| rows > 0).map_err(e("rewrite"))
}

/// One file without its erased rows: another takes its place, or none when nothing stays.
fn rewrite_file(conn: &Connection, data: &Path, shard: &str, old: &Path) -> Result<(), String> {
    let src = quote(old)?;
    let kept: i64 = conn
        .query_row(
            &format!(
                "SELECT count(*) FROM read_parquet({src}, hive_partitioning = false) \
                 WHERE NOT coalesce({ERASED}, false)"
            ),
            [],
            |r| r.get(0),
        )
        .map_err(e("rewrite"))?;
    let id = next_flush_id(conn)?;
    let dir = old.parent().ok_or("a file without a directory")?;
    let new = dir.join(format!("part-{shard}-{id}-0.parquet"));
    let marker = data.join(MARKER);
    std::fs::write(&marker, format!("{id}\n{}\n{}\n", old.display(), new.display()))
        .map_err(|err| format!("{}: {err}", marker.display()))?;
    if kept > 0 {
        conn.execute_batch(&format!(
            "COPY (SELECT * FROM read_parquet({src}, hive_partitioning = false) WHERE NOT coalesce({ERASED}, false)) \
             TO {} (FORMAT parquet, COMPRESSION zstd, ROW_GROUP_SIZE 100000)",
            quote(&new)?
        ))
        .map_err(e("rewrite"))?;
    }
    conn.execute("INSERT INTO flushes (id, rows) VALUES (?, ?)", params![id, kept]).map_err(e("flushes"))?;
    std::fs::remove_file(old).map_err(|err| format!("{}: {err}", old.display()))?;
    std::fs::remove_file(&marker).map_err(|err| format!("{}: {err}", marker.display()))
}

/// `POST /internal/v1/retention`: stores each environment's days (0: back to the default).
pub fn set_retention(conn: &Connection, envs: &[(Uuid, u32)]) -> Result<(), String> {
    let tx = conn.unchecked_transaction().map_err(e("retention_days"))?;
    for (env, days) in envs {
        if *days == 0 {
            tx.execute("DELETE FROM retention_days WHERE environment_id = ?", [env.to_string()])
        } else {
            tx.execute(
                "INSERT OR REPLACE INTO retention_days (environment_id, days) VALUES (?, ?)",
                params![env.to_string(), days],
            )
        }
        .map_err(e("retention_days"))?;
    }
    tx.commit().map_err(e("retention_days"))
}

/// Each environment's own retention.
pub fn retention_days(conn: &Connection) -> Result<HashMap<Uuid, u32>, String> {
    let mut stmt = conn.prepare("SELECT environment_id, days FROM retention_days").map_err(e("retention_days"))?;
    let rows =
        stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u32>(1)?))).map_err(e("retention_days"))?;
    let mut out = HashMap::new();
    for row in rows {
        let (id, days) = row.map_err(e("retention_days"))?;
        if let Ok(id) = id.parse() {
            out.insert(id, days);
        }
    }
    Ok(out)
}

/// `DELETE /internal/v1/environments/{id}`: the environment's staged rows, settings and files.
pub fn drop_environment(conn: &Connection, data: &Path, env: Uuid) -> Result<(), String> {
    let id = env.to_string();
    let tx = conn.unchecked_transaction().map_err(e("drop"))?;
    for table in ["staging", "tombstones", "rewritten_days", "retention_days"] {
        tx.execute(&format!("DELETE FROM {table} WHERE environment_id = ?"), [&id]).map_err(e("drop"))?;
    }
    tx.commit().map_err(e("drop"))?;
    let dir = events_dir(data).join(format!("env={env}"));
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    }
    tracing::info!(environment = %env, "dropped an environment's analytics");
    Ok(())
}

/// Bucket keys under `prefix` with no local file: what a rewrite or a drop left behind.
pub fn stale_keys(data: &Path, keys: Vec<String>) -> Vec<String> {
    let root = events_dir(data);
    keys.into_iter().filter(|k| crate::remote::parse_key(k).is_some() && !root.join(k).exists()).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::store::{Job, Writer};
    use serde_json::{Value, json};

    async fn ask<T>(w: &Writer, job: impl Fn(tokio::sync::oneshot::Sender<T>) -> Job) -> T {
        w.ask(job).await.unwrap()
    }

    async fn append(w: &Writer, events: Vec<(crate::event::Incoming, i64)>) -> usize {
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(w.send(Job::Append(events, 0, tx)).is_ok());
        rx.await.unwrap().unwrap()
    }

    fn settings(dir: &Path) -> crate::config::Config {
        crate::extensions::register().unwrap();
        crate::config::Config::from(|key| match key {
            "OXA_ANALYTICS_DATA_DIR" => dir.to_str().map(str::to_owned),
            "OXA_ANALYTICS_FLUSH_SECS" => Some("3600".to_owned()),
            _ => None,
        })
        .unwrap()
    }

    fn view(env: Uuid, at: &str, visitor: &str, user: Option<&str>) -> (Incoming, i64) {
        let event: Incoming = serde_json::from_value(json!({
            "environment_id": env, "at": at, "name": "pageview", "visitor": visitor, "user_id": user, "path": "/"
        }))
        .unwrap();
        let at = crate::event::check(&event).unwrap();
        (event, at)
    }

    /// Visitors, sessions and page views of the two days, as the console asks for them; `exact`: from
    /// the events themselves, which the rollups have to agree with.
    fn numbers(conn: &Connection, data: &Path, env: Uuid, exact: bool) -> [i64; 3] {
        let ask =
            json!({ "environment_id": env, "range": { "from": "2026-12-14", "to": "2026-12-15" }, "exact": exact });
        let now = time::macros::datetime!(2026-12-15 12:00 UTC);
        let ask = serde_json::from_value(ask).unwrap();
        let totals = crate::query::overview(&mut conn.try_clone().unwrap(), data, ask, now).unwrap()["totals"].take();
        ["visitors", "sessions", "pageviews"].map(|key| totals[key].as_i64().unwrap())
    }

    /// Nothing is left to be done for the environment: its answers come from the rollups again.
    fn done(conn: &Connection, env: Uuid) -> bool {
        crate::rollup::usable(conn, env).unwrap()
    }

    #[tokio::test]
    async fn the_days_are_built_again_before_an_erasure_is_done() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = settings(dir.path());
        let data = cfg.data_dir.clone();
        let env = Uuid::now_v7();
        let gone = |user: &str| Erase { workspace_id: None, user_id: user.into(), environment_ids: vec![env] };
        let (w, handle, reader) = crate::store::start(cfg.clone()).unwrap();
        let day = |hour: u8, visitor, user| view(env, &format!("2026-12-14T{hour:02}:00:00Z"), visitor, user);
        assert_eq!(append(&w, vec![day(9, "a", Some("u1")), day(10, "b", Some("u2")), day(11, "c", None)]).await, 3);
        assert_eq!(ask(&w, Job::Flush).await, Ok(3));
        assert_eq!(append(&w, vec![day(12, "d", None)]).await, 1);
        assert_eq!(ask(&w, Job::Flush).await, Ok(1));
        assert_eq!((numbers(&reader, &data, env, false), numbers(&reader, &data, env, true)), ([4; 3], [4; 3]));

        // Cut off when u1 had left the files and the day still counted them: it says so.
        drop(w);
        handle.join().unwrap();
        assert_eq!(request(&reader, &gone("u1")), Ok(false));
        rewrite_files(&reader, &data, &cfg.shard, env).unwrap();
        assert_eq!(noted_days(&reader, &env.to_string()).unwrap(), ["2026-12-14"]);
        assert!(!done(&reader, env));
        assert_eq!(numbers(&reader, &data, env, false), [3; 3], "from the events until then");
        drop(reader);

        // The next pass finds nothing more in the files, and builds the day.
        let (w, handle, reader) = crate::store::start(cfg).unwrap();
        assert!(ask(&w, |tx| Job::Rewrite(None, tx)).await.is_ok());
        assert!(done(&reader, env));
        assert_eq!((numbers(&reader, &data, env, false), numbers(&reader, &data, env, true)), ([3; 3], [3; 3]));

        // The same when a compaction has left the rows out before the pass came to them.
        assert_eq!(ask(&w, |tx| Job::Erase(gone("u2"), tx)).await, Ok(false));
        let newest: Option<String> = reader.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).unwrap();
        let plan = crate::compact::pick(&data, "2026-12-16", newest.as_deref(), &|_| false).unwrap();
        assert_eq!(crate::compact::compact(&reader.try_clone().unwrap(), &data, "local", &plan), Ok(2));
        assert_eq!(noted_days(&reader, &env.to_string()).unwrap(), ["2026-12-14"]);
        crate::compact::finish(&reader, &data, std::time::Duration::ZERO).unwrap();
        assert_eq!(ask(&w, |tx| Job::Rewrite(None, tx)).await, Ok(1));
        assert!(done(&reader, env));
        assert_eq!((numbers(&reader, &data, env, false), numbers(&reader, &data, env, true)), ([2; 3], [2; 3]));
        drop(w);
        handle.join().unwrap();
    }

    #[tokio::test]
    async fn what_arrives_late_for_somebody_erased_is_not_counted() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = settings(dir.path());
        let data = cfg.data_dir.clone();
        let (env, other) = (Uuid::now_v7(), Uuid::now_v7());
        let (w, handle, reader) = crate::store::start(cfg.clone()).unwrap();
        let request = Erase { workspace_id: None, user_id: "u1".into(), environment_ids: vec![env] };
        assert_eq!(ask(&w, |tx| Job::Erase(request.clone(), tx)).await, Ok(false));
        assert_eq!(ask(&w, |tx| Job::Rewrite(None, tx)).await, Ok(0));
        assert!(done(&reader, env));

        let now = time::OffsetDateTime::now_utc();
        let just = (now - time::Duration::minutes(2)).format(&time::format_description::well_known::Rfc3339).unwrap();
        let batch = |hour: u8| {
            let at = format!("2026-12-15T{hour:02}:00:00Z");
            vec![
                view(env, &at, "a", Some("u1")),
                view(env, &at, "b", Some("u2")),
                // As a row would name them.
                view(env, &at, "c", Some("u1\u{7}")),
                // Another environment's u1 is somebody else.
                view(other, &at, "a", Some("u1")),
                view(env, &just, "a", Some("u1")),
            ]
        };
        assert_eq!(append(&w, batch(9)).await, 2);
        assert_eq!(append(&w, vec![view(env, &just, "a", Some("u1"))]).await, 0);
        assert_eq!(crate::live::realtime(env, now)["visitors_30m"], json!(0));
        assert_eq!(ask(&w, Job::Flush).await, Ok(2));
        assert_eq!((numbers(&reader, &data, env, false), numbers(&reader, &data, env, true)), ([1; 3], [1; 3]));
        assert_eq!(numbers(&reader, &data, other, false), [1; 3]);
        let billed: i64 = reader
            .query_row(
                "SELECT sum(events)::BIGINT FROM flush_counts WHERE environment_id = ?",
                [env.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(billed, 1);

        // It is known after a start too, and forgotten with the environment.
        drop((w, reader));
        handle.join().unwrap();
        let (w, handle, reader) = crate::store::start(cfg).unwrap();
        assert_eq!(append(&w, batch(11)).await, 2);
        assert_eq!(ask(&w, |tx| Job::Drop(env, tx)).await, Ok(()));
        assert_eq!(append(&w, batch(11)).await, 5);
        drop((w, reader));
        handle.join().unwrap();
    }

    #[test]
    fn stale_keys_are_event_files_without_a_local_copy() {
        let dir = tempfile::tempdir().unwrap();
        let env = Uuid::now_v7();
        let kept = format!("env={env}/day=2026-12-14/part-a-01a27a0ad8b677278b974d4c1a1b75c0-0.parquet");
        let gone = format!("env={env}/day=2026-12-14/part-a-01a27a0ad8b677278b974d4c1a1b75c1-0.parquet");
        let local = events_dir(dir.path()).join(&kept);
        std::fs::create_dir_all(local.parent().unwrap()).unwrap();
        std::fs::write(&local, b"x").unwrap();
        let keys = vec![kept, gone.clone(), format!("env={env}/day=2026-12-14/notes.txt"), "../x".to_owned()];
        assert_eq!(stale_keys(dir.path(), keys), [gone]);
    }

    #[tokio::test]
    async fn erased_rows_never_come_back() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let map = std::collections::HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.path().to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
        ]);
        let cfg = crate::config::Config::from(|k| map.get(k).cloned()).unwrap();
        let data = cfg.data_dir.clone();
        let (w, handle, reader) = crate::store::start(cfg.clone()).unwrap();
        let (env, other_env) = (Uuid::now_v7(), Uuid::now_v7());
        let ev = |env: Uuid, at: &str, name: &str, visitor: &str, user: Option<&str>| {
            let e: crate::event::Incoming = serde_json::from_value(json!({
                "environment_id": env, "at": at, "name": name, "visitor": visitor, "user_id": user, "path": "/"
            }))
            .unwrap();
            let at = crate::event::check(&e).unwrap();
            (e, at)
        };
        // Visitor a: an anonymous page view, then identified as u1 in the same session; the
        // next day, an anonymous visit (another session) that stays. u2 and the other
        // environment's u1 stay too.
        let flushed = vec![
            ev(env, "2026-12-14T10:00:00Z", "pageview", "a", None),
            ev(env, "2026-12-14T10:01:00Z", "signup", "a", Some("u1")),
            ev(env, "2026-12-14T11:00:00Z", "pageview", "b", Some("u2")),
            ev(env, "2026-12-15T09:00:00Z", "pageview", "a", None),
            ev(other_env, "2026-12-14T10:00:00Z", "pageview", "a", Some("u1")),
        ];
        assert_eq!(append(&w, flushed).await, 5);
        assert_eq!(ask(&w, Job::Flush).await, Ok(5));
        // Staged, not flushed: u1 again, and an anonymous row of a later u1 session.
        let staged = vec![
            ev(env, "2026-12-15T10:00:00Z", "pageview", "c", None),
            ev(env, "2026-12-15T10:02:00Z", "purchase", "c", Some("u1")),
        ];
        assert_eq!(append(&w, staged).await, 2);

        let now = time::macros::datetime!(2026-12-15 12:00 UTC);
        let mut conn = reader;
        let count = |conn: &mut Connection, env: Uuid| -> Value {
            let q = json!({ "environment_id": env, "range": { "from": "2026-12-14", "to": "2026-12-15" },
                            "metrics": ["pageviews", "events", "visitors"] });
            let plan = crate::query::Plan::new(serde_json::from_value(q).unwrap(), now).unwrap();
            crate::query::run(conn, &data, &plan).unwrap()["totals"].clone()
        };
        let console = |conn: &Connection, sql: &str| -> Value {
            let newest: Option<String> = conn.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).unwrap();
            let erased = erased(conn, env).unwrap();
            let q = crate::sql::Console { environment_id: env, sql: sql.into() };
            crate::sql::run(&data, newest.as_deref(), &erased, &q, std::time::Duration::from_secs(10)).unwrap()["rows"]
                .clone()
        };
        assert_eq!(count(&mut conn, env), json!({ "pageviews": 4, "events": 2, "visitors": 3 }));

        let request = Erase { workspace_id: None, user_id: "u1".into(), environment_ids: vec![env] };
        assert_eq!(ask(&w, |tx| Job::Erase(request.clone(), tx)).await, Ok(false));
        // At once: u1's rows and their identified session are gone from every answer.
        assert_eq!(count(&mut conn, env), json!({ "pageviews": 2, "events": 0, "visitors": 2 }));
        assert_eq!(console(&conn, "SELECT count(*) FROM events"), json!([[2]]));
        assert_eq!(console(&conn, "SELECT count(*) FROM events WHERE user_id = 'u1'"), json!([[0]]));
        assert_eq!(count(&mut conn, other_env)["pageviews"], json!(1), "another environment keeps its u1");
        let staged_left: i64 = conn.query_row("SELECT count(*) FROM staging", [], |r| r.get(0)).unwrap();
        assert_eq!(staged_left, 0, "staged rows of u1 and their session are deleted");

        // The rewrite takes them out of the files under new flush ids, and queues the day.
        let before = files_by_day(&data, env);
        assert_eq!(ask(&w, |tx| Job::Rewrite(None, tx)).await, Ok(1));
        let after = files_by_day(&data, env);
        assert_eq!(after.len(), before.len());
        assert_ne!(after, before, "the 14th's file was replaced");
        let raw = |files: &[(String, PathBuf)]| -> i64 {
            let list: Vec<String> = files.iter().map(|(_, p)| quote(p).unwrap()).collect();
            Connection::open_in_memory()
                .unwrap()
                .query_row(
                    &format!(
                        "SELECT count(*) FROM read_parquet([{}]) WHERE user_id = 'u1' OR session_id IN \
                              (SELECT session_id FROM read_parquet([{0}]) WHERE user_id = 'u1')",
                        list.join(", ")
                    ),
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(raw(&after), 0);
        assert_eq!(w.stale.lock().unwrap().clone(), [format!("env={env}/day=2026-12-14/")]);
        assert_eq!(
            count(&mut conn, env),
            json!({ "pageviews": 2, "events": 0, "visitors": 2 }),
            "the new file is read"
        );
        assert_eq!(ask(&w, |tx| Job::Erase(request.clone(), tx)).await, Ok(true), "a re-send learns it is done");
        // What still arrives for u1 is not kept.
        let late = vec![ev(env, "2026-12-15T11:00:00Z", "pageview", "d", Some("u1"))];
        assert_eq!(append(&w, late).await, 0);
        assert_eq!(count(&mut conn, env)["pageviews"], json!(2));

        // Retention for this environment only, then a purge.
        let old_day = (time::OffsetDateTime::now_utc().date() - time::Duration::days(500)).to_string();
        for e in [env, other_env] {
            std::fs::create_dir_all(data.join(format!("events/env={e}/day={old_day}"))).unwrap();
        }
        assert_eq!(ask(&w, |tx| Job::Retention(vec![(env, 400)], tx)).await, Ok(1));
        assert!(!data.join(format!("events/env={env}/day={old_day}")).exists());
        assert!(data.join(format!("events/env={other_env}/day={old_day}")).exists(), "the default (760) for others");
        assert_eq!(w.expired.lock().unwrap().clone(), [(env, old_day.clone())]);
        assert_eq!(ask(&w, |tx| Job::Drop(env, tx)).await, Ok(()));
        assert!(!data.join(format!("events/env={env}")).exists());
        assert_eq!(w.stale.lock().unwrap().last().cloned(), Some(format!("env={env}/")));
        assert_eq!(count(&mut conn, env)["pageviews"], json!(0));
        drop(w);
        handle.join().unwrap();

        // A rewrite cut off by a crash keeps exactly one copy.
        let day = data.join(format!("events/env={other_env}/day=2026-12-14"));
        let old = std::fs::read_dir(&day).unwrap().flatten().next().unwrap().path();
        let new = day.join("part-local-01ffffffffffffffffffffffffffffff-0.parquet");
        std::fs::copy(&old, &new).unwrap();
        std::fs::write(
            data.join(MARKER),
            format!("01ffffffffffffffffffffffffffffff\n{}\n{}\n", old.display(), new.display()),
        )
        .unwrap();
        let (w, handle, _) = crate::store::start(cfg).unwrap();
        assert!(old.exists() && !new.exists(), "the unrecorded new file goes");
        assert!(!data.join(MARKER).exists());
        drop(w);
        handle.join().unwrap();
    }
}
