//! Exports (contract/insights.md "Exports"): the control plane lists an environment's files
//! for some days and fetches each one; the shard never sees the destination's credentials.
//! The listing runs the erasure rewrite for the environment first, so no erased row leaves.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Bytes;
use hyper::body::{Body, Frame};
use serde_json::{Value, json};
use time::Date;
use tokio::io::{AsyncRead, ReadBuf};
use uuid::Uuid;

use crate::query::flush_of;
use crate::remote::parse_key;
use crate::store::events_dir;

const DATE: &[time::format_description::BorrowedFormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day]");

/// `from=YYYY-MM-DD&to=YYYY-MM-DD` (UTC days, inclusive, at most 400).
pub fn days(query: Option<&str>) -> Result<(Date, Date), String> {
    let (mut from, mut to) = (None, None);
    for pair in query.unwrap_or_default().split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let d = Date::parse(v, DATE).map_err(|_| format!("{k}: a day, YYYY-MM-DD"))?;
        match k {
            "from" => from = Some(d),
            "to" => to = Some(d),
            _ => return Err(format!("{k}: unknown; from and to")),
        }
    }
    let (Some(from), Some(to)) = (from, to) else { return Err("from and to are required".into()) };
    if to < from || (to - from).whole_days() >= 400 {
        return Err("from..to: at most 400 days, from first".into());
    }
    Ok((from, to))
}

/// The environment's files of recorded flushes on those days: `{ files: [{ day, path, size_bytes }] }`,
/// `path` as in the bucket (`env=<id>/day=<d>/<file>`).
pub fn list(data: &Path, env: Uuid, from: Date, to: Date, newest_flush: Option<&str>) -> Value {
    let mut files = Vec::new();
    let dir = events_dir(data).join(format!("env={env}"));
    for day in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = day.file_name();
        let Some(d) = name.to_str().and_then(|n| n.strip_prefix("day=")) else { continue };
        if Date::parse(d, DATE).map_or(true, |d| d < from || d > to) {
            continue;
        }
        for f in std::fs::read_dir(day.path()).into_iter().flatten().flatten() {
            let file = f.file_name();
            let Some(file) = file.to_str() else { continue };
            let Some(flush) = flush_of(file) else { continue };
            if newest_flush.is_none_or(|newest| flush > newest) || crate::compact::hidden(&f.path(), newest_flush) {
                continue;
            }
            let size = f.metadata().map_or(0, |m| m.len());
            files.push(json!({ "day": d, "path": format!("env={env}/day={d}/{file}"), "size_bytes": size }));
        }
    }
    files.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    json!({ "environment_id": env, "files": files })
}

/// The local file of a bucket-style path, if it is an event file this shard has.
pub fn local(data: &Path, path: &str) -> Option<PathBuf> {
    parse_key(path)?;
    let full = events_dir(data).join(path);
    full.is_file().then_some(full)
}

/// A file as a response body, 64 KiB at a time.
pub struct FileBody {
    file: tokio::fs::File,
    buf: Vec<u8>,
}

impl FileBody {
    pub fn new(file: tokio::fs::File) -> Self {
        Self { file, buf: vec![0; 64 * 1024] }
    }
}

impl Body for FileBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        let mut read = ReadBuf::new(&mut this.buf);
        match Pin::new(&mut this.file).poll_read(cx, &mut read) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
            Poll::Ready(Ok(())) if read.filled().is_empty() => Poll::Ready(None),
            Poll::Ready(Ok(())) => Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(read.filled()))))),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn days_and_paths() {
        assert!(days(Some("from=2026-12-01&to=2026-12-15")).is_ok());
        assert!(days(Some("from=2026-12-15&to=2026-12-01")).is_err());
        assert!(days(Some("from=2025-01-01&to=2026-12-01")).is_err());
        assert!(days(Some("from=2026-12-01")).is_err());
        assert!(days(Some("from=2026-12-01&to=2026-12-02&x=1")).is_err());

        let dir = tempfile::tempdir().unwrap();
        let env = Uuid::now_v7();
        let flush = "01a27a0ad8b677278b974d4c1a1b75c0";
        let day = events_dir(dir.path()).join(format!("env={env}/day=2026-12-14"));
        std::fs::create_dir_all(&day).unwrap();
        std::fs::write(day.join(format!("part-a-{flush}-0.parquet")), b"abc").unwrap();
        std::fs::write(day.join("part-a-01ffffffffffffffffffffffffffffff-0.parquet"), b"not recorded").unwrap();
        let (from, to) = days(Some("from=2026-12-14&to=2026-12-14")).unwrap();
        let listed = list(dir.path(), env, from, to, Some(flush));
        let path = format!("env={env}/day=2026-12-14/part-a-{flush}-0.parquet");
        assert_eq!(listed["files"], json!([{ "day": "2026-12-14", "path": path, "size_bytes": 3 }]));
        assert!(local(dir.path(), &path).is_some());
        assert!(local(dir.path(), &format!("env={env}/day=2026-12-14/../../x-{flush}-0.parquet")).is_none());
    }
}
