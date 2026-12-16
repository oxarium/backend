//! Copies to and from the bucket (contract insights.md "Shards").
//!
//! - **Upload:** after each flush (and every 30 s, for retries) the files of
//!   every flush not yet uploaded are copied; then the flush is marked. The
//!   bucket so holds every flushed row; failover loses at most what was staged.
//! - **Import:** a shard taking an environment downloads the files it does not
//!   have, then records their flushes, so readers see them.
//! - **Held at start:** nothing is uploaded until the control plane says so
//!   (`POST /internal/v1/uploads/start`), after it has released the
//!   environments placed elsewhere while this shard was away (a rebuild).
//!   Files of released environments are never uploaded.
//! - **Retention:** days the writer removed go from the bucket too.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use uuid::Uuid;

use crate::query::flush_of;
use crate::remote::{Remote, parse_key};
use crate::store::{Job, Own, Writer, events_dir};

#[derive(Default)]
pub struct SyncStats {
    pub pending_flushes: AtomicU64,
    pub uploaded_files: AtomicU64,
    /// Unix seconds of the last pass that uploaded everything (0: none yet).
    pub last_upload_at: AtomicI64,
    pub last_error: Mutex<Option<String>>,
    /// Uploads wait for the control plane (see the module).
    pub held: AtomicBool,
    pub expired_days: AtomicU64,
}

pub struct Sync {
    remote: Remote,
    writer: Writer,
    data: PathBuf,
    /// One pass at a time (the timer, a flush, a seal).
    lock: tokio::sync::Mutex<()>,
    pub stats: SyncStats,
}

impl Sync {
    pub fn new(remote: Remote, writer: Writer, data: PathBuf) -> Self {
        let stats = SyncStats { held: AtomicBool::new(true), ..SyncStats::default() };
        Self { remote, writer, data, lock: tokio::sync::Mutex::new(()), stats }
    }

    /// Uploads until stopped: after each flush, and every 30 s.
    pub async fn run(self: std::sync::Arc<Self>) {
        let flushed = self.writer.flushed.clone();
        loop {
            tokio::select! {
                () = flushed.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
            if self.stats.held.load(Ordering::Relaxed) {
                continue;
            }
            if let Err(err) = self.upload().await {
                tracing::warn!(error = %err, "copying flushes to the bucket failed; retried in 30 s");
            }
        }
    }

    /// Lets uploads begin (the control plane has released what moved away).
    pub fn start(&self) {
        if self.stats.held.swap(false, Ordering::Relaxed) {
            tracing::info!("uploads to the bucket started");
            self.writer.flushed.notify_one();
        }
    }

    /// Copies the files of every flush not yet in the bucket and removes
    /// expired days from it; returns how many files were copied.
    pub async fn upload(&self) -> Result<usize, String> {
        if self.stats.held.load(Ordering::Relaxed) {
            return Err("uploads wait for the control plane (POST /internal/v1/uploads/start)".into());
        }
        let _one = self.lock.lock().await;
        let mut result = self.upload_pending().await;
        if let Ok(files) = result {
            result = self.remove_stale().await.map(|()| files);
        }
        let mut last = self.stats.last_error.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match &result {
            Ok(_) => {
                *last = None;
                self.stats.last_upload_at.store(time::OffsetDateTime::now_utc().unix_timestamp(), Ordering::Relaxed);
            }
            Err(err) => *last = Some(err.clone()),
        }
        result
    }

    async fn upload_pending(&self) -> Result<usize, String> {
        self.remove_expired().await?;
        let pending = self.writer.ask(Job::Pending).await??;
        self.stats.pending_flushes.store(u64::try_from(pending.len()).unwrap_or(0), Ordering::Relaxed);
        if pending.is_empty() {
            return Ok(0);
        }
        let wanted: HashSet<String> = pending.iter().cloned().collect();
        let root = events_dir(&self.data);
        // Another shard owns these now: their files stay local (deleted in 24 h).
        let released: HashSet<String> = self
            .writer
            .owned
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, (own, _))| *own == Own::Released)
            .map(|(env, _)| format!("env={env}"))
            .collect();
        let files = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            files_of(&root, &wanted, &mut out);
            out.retain(|(key, _)| key.split('/').next().is_none_or(|env| !released.contains(env)));
            out
        })
        .await
        .map_err(|e| e.to_string())?;
        for (key, path) in &files {
            self.remote.put_file(key, path).await?;
            self.stats.uploaded_files.fetch_add(1, Ordering::Relaxed);
        }
        self.writer.ask(|tx| Job::Uploaded(pending.clone(), tx)).await??;
        self.stats.pending_flushes.store(0, Ordering::Relaxed);
        tracing::info!(flushes = pending.len(), files = files.len(), "copied flushes to the bucket");
        Ok(files.len())
    }

    /// Removes the days retention removed locally from the bucket.
    async fn remove_expired(&self) -> Result<(), String> {
        let days: Vec<(Uuid, String)> =
            std::mem::take(&mut *self.writer.expired.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        for (i, (env, day)) in days.iter().enumerate() {
            let done = async {
                for key in self.remote.list(&format!("env={env}/day={day}/")).await? {
                    self.remote.delete(&key).await?;
                }
                Ok::<_, String>(())
            }
            .await;
            if let Err(err) = done {
                // Kept for the next pass.
                self.writer
                    .expired
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend_from_slice(&days[i..]);
                return Err(err);
            }
            self.stats.expired_days.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Deletes the objects a rewrite or a drop left without a local file (erase.rs), after
    /// the new files are up.
    async fn remove_stale(&self) -> Result<(), String> {
        let prefixes: Vec<String> =
            std::mem::take(&mut *self.writer.stale.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        for (i, prefix) in prefixes.iter().enumerate() {
            let done = async {
                let keys = self.remote.list(prefix).await?;
                for key in crate::erase::stale_keys(&self.data, keys) {
                    self.remote.delete(&key).await?;
                }
                Ok::<_, String>(())
            }
            .await;
            if let Err(err) = done {
                // Kept for the next pass.
                self.writer
                    .stale
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend_from_slice(&prefixes[i..]);
                return Err(err);
            }
        }
        Ok(())
    }

    /// Downloads the environment's files this shard does not have, records
    /// their flushes and takes ingest for it. Returns (files in the bucket, downloaded).
    pub async fn import(&self, env: Uuid) -> Result<(usize, usize), String> {
        let keys = self.remote.list(&format!("env={env}/")).await?;
        let incoming = self.data.join("incoming");
        tokio::fs::create_dir_all(&incoming).await.map_err(|e| format!("{}: {e}", incoming.display()))?;
        let mut flushes = HashSet::new();
        let mut downloaded = 0;
        let mut files = 0;
        for key in &keys {
            let Some((key_env, day, file)) = parse_key(key) else {
                tracing::warn!(key, "skipped an object that is not an event file");
                continue;
            };
            if key_env != env {
                continue;
            }
            files += 1;
            if let Some(flush) = flush_of(file) {
                flushes.insert(flush.to_owned());
            }
            let dir = events_dir(&self.data).join(format!("env={env}")).join(format!("day={day}"));
            let to = dir.join(file);
            if tokio::fs::try_exists(&to).await.unwrap_or(false) {
                continue;
            }
            // Whole files only: download beside, then rename into place.
            let part = incoming.join(format!("{file}.part"));
            self.remote.get_file(key, &part).await?;
            tokio::fs::create_dir_all(&dir).await.map_err(|e| format!("{}: {e}", dir.display()))?;
            tokio::fs::rename(&part, &to).await.map_err(|e| format!("{}: {e}", to.display()))?;
            downloaded += 1;
        }
        let flushes: Vec<String> = flushes.into_iter().collect();
        self.writer.ask(|tx| Job::Imported(flushes.clone(), tx)).await??;
        self.writer.ask(|tx| Job::Own(env, Own::Open, tx)).await??;
        tracing::info!(environment = %env, files, downloaded, "imported an environment from the bucket");
        Ok((files, downloaded))
    }
}

/// The bucket key and path of every event file of the given flushes.
fn files_of(root: &Path, flushes: &HashSet<String>, out: &mut Vec<(String, PathBuf)>) {
    for env in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let env_name = env.file_name();
        let Some(env_name) = env_name.to_str().filter(|n| n.starts_with("env=")) else { continue };
        for day in std::fs::read_dir(env.path()).into_iter().flatten().flatten() {
            let day_name = day.file_name();
            let Some(day_name) = day_name.to_str().filter(|n| n.starts_with("day=")) else { continue };
            for part in std::fs::read_dir(day.path()).into_iter().flatten().flatten() {
                let name = part.file_name();
                let Some(name) = name.to_str() else { continue };
                if flush_of(name).is_some_and(|f| flushes.contains(f)) {
                    out.push((format!("{env_name}/{day_name}/{name}"), part.path()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::store::{Refused, start};

    fn cfg(dir: &Path, shard: &str) -> Config {
        let map = std::collections::HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
            ("OXA_ANALYTICS_SHARD".to_owned(), shard.to_owned()),
        ]);
        Config::from(|k| map.get(k).cloned()).unwrap()
    }

    fn batch(env: Uuid, n: usize) -> Vec<(crate::event::Incoming, i64)> {
        (0..n)
            .map(|i| {
                let e: crate::event::Incoming = serde_json::from_value(serde_json::json!({
                    "environment_id": env, "at": format!("2026-12-15T10:{:02}:00Z", i % 60), "name": "pageview",
                    "visitor": format!("{i:016x}"), "path": "/"
                }))
                .unwrap();
                let at = crate::event::check(&e).unwrap();
                (e, at)
            })
            .collect()
    }

    fn count(data: &Path, env: Uuid) -> i64 {
        let conn = duckdb::Connection::open_in_memory().unwrap();
        let glob = format!("{}/events/env={env}/*/*.parquet", data.display());
        conn.query_row(&format!("SELECT count(*) FROM read_parquet('{glob}')"), [], |r| r.get(0)).unwrap()
    }

    /// A move by hand: seal on the source, upload, import on the target,
    /// release on the source. Nothing is lost or counted twice.
    #[tokio::test]
    async fn seal_upload_import_release() {
        crate::extensions::register().unwrap();
        let (a, b, bucket) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (env, other) = (Uuid::now_v7(), Uuid::now_v7());
        let (src, src_handle, _) = start(cfg(a.path(), "a")).unwrap();
        let (dst, dst_handle, dst_reader) = start(cfg(b.path(), "b")).unwrap();
        let up = Sync::new(Remote::Dir(bucket.path().to_owned()), src.clone(), a.path().to_owned());
        let down = Sync::new(Remote::Dir(bucket.path().to_owned()), dst.clone(), b.path().to_owned());
        // Held until the control plane starts uploads.
        assert!(up.upload().await.unwrap_err().contains("uploads wait"));
        up.start();

        // Copying: a first part is flushed and uploaded; ingest continues.
        assert_eq!(src.ask(|tx| Job::Append(batch(env, 30), 0, tx)).await.unwrap(), Ok(30));
        src.ask(Job::Flush).await.unwrap().unwrap();
        assert_eq!(up.upload().await, Ok(1));
        assert_eq!(up.upload().await, Ok(0), "uploaded once");
        assert_eq!(down.import(env).await, Ok((1, 1)));
        assert_eq!(src.ask(|tx| Job::Append(batch(env, 12), 0, tx)).await.unwrap(), Ok(12));

        // Sealing: the rest is flushed; new batches are refused whole.
        assert_eq!(src.ask(|tx| Job::Own(env, Own::Sealed, tx)).await.unwrap(), Ok(12));
        let mixed = || {
            let mut m = batch(other, 2);
            m.extend(batch(env, 1));
            m
        };
        assert_eq!(
            src.ask(|tx| Job::Append(mixed(), 0, tx)).await.unwrap(),
            Err(Refused::Elsewhere { wrong_shard: vec![], sealed: vec![env] })
        );
        assert_eq!(src.ask(|tx| Job::Append(batch(other, 2), 0, tx)).await.unwrap(), Ok(2), "others still stored");
        assert_eq!(up.upload().await, Ok(1));
        assert_eq!(down.import(env).await, Ok((2, 1)), "only the new file");

        // Flipped: the source refuses as wrong shard; the target takes the held batch.
        src.ask(|tx| Job::Own(env, Own::Released, tx)).await.unwrap().unwrap();
        assert_eq!(
            src.ask(|tx| Job::Append(batch(env, 5), 0, tx)).await.unwrap(),
            Err(Refused::Elsewhere { wrong_shard: vec![env], sealed: vec![] })
        );
        assert_eq!(dst.ask(|tx| Job::Append(batch(env, 5), 0, tx)).await.unwrap(), Ok(5));
        dst.ask(Job::Flush).await.unwrap().unwrap();
        assert_eq!(count(b.path(), env), 30 + 12 + 5);

        // A released environment's files stay local; others' go up. Days past
        // retention go from the bucket.
        let gone = Uuid::now_v7();
        assert_eq!(src.ask(|tx| Job::Append(batch(gone, 3), 0, tx)).await.unwrap(), Ok(3));
        src.ask(Job::Flush).await.unwrap().unwrap();
        src.ask(|tx| Job::Own(gone, Own::Released, tx)).await.unwrap().unwrap();
        assert_eq!(up.upload().await, Ok(1), "only `other`'s file");
        let keys = |env: Uuid| {
            let remote = Remote::Dir(bucket.path().to_owned());
            async move { remote.list(&format!("env={env}/")).await }
        };
        assert_eq!(keys(other).await.unwrap().len(), 1);
        assert!(keys(gone).await.unwrap().is_empty(), "released: stays local");
        src.expired.lock().unwrap().push((other, "2026-12-15".into()));
        assert_eq!(up.upload().await, Ok(0));
        assert!(keys(other).await.unwrap().is_empty());
        assert_eq!(up.stats.expired_days.load(Ordering::Relaxed), 1);

        // The target's own flush sorts after the imported ones, so readers see all of them.
        let newest: String = dst_reader.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).unwrap();
        let span = crate::query::Span::Days {
            from: time::macros::date!(2026 - 12 - 15),
            to: time::macros::date!(2026 - 12 - 16),
        };
        assert_eq!(crate::query::files(b.path(), env, span, Some(&newest)).len(), 3);

        // States survive a restart.
        drop((src, up));
        src_handle.join().unwrap();
        let (src, src_handle, _) = start(cfg(a.path(), "a")).unwrap();
        assert_eq!(src.own(env), Own::Released);
        drop((src, dst, down));
        src_handle.join().unwrap();
        dst_handle.join().unwrap();
    }

    #[test]
    fn flush_ids_stay_after_imported_ones() {
        crate::extensions::register().unwrap();
        let conn = duckdb::Connection::open_in_memory().unwrap();
        conn.execute_batch(crate::schema::STAGING).unwrap();
        // A flush id from a clock a day ahead.
        let ahead = Uuid::new_v7(uuid::Timestamp::from_unix(
            uuid::NoContext,
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap() + 86_400,
            0,
        ));
        conn.execute("INSERT INTO flushes (id, rows) VALUES (?, 0)", [ahead.simple().to_string()]).unwrap();
        let next = crate::store::next_flush_id(&conn).unwrap();
        assert!(next > ahead.simple().to_string(), "{next}");
    }
}
