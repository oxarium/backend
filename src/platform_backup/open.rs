//! Opening a platform backup for `restore` (self-host.md "Getting a server back", step 1):
//!
//! 1. [`fetch`]: the newest object (or the newest at or before `--at`) to a file of its own.
//! 2. [`check`]: the whole object read to its last chunk, every chunk checked, `meta.json` read,
//!    the object's name against its `created_at`; before anything on the server changes.
//! 3. [`extract`]: a second read that writes the entries to a private directory. A read error in
//!    the middle fails it and removes what was written, so `pg_restore` never takes a cut
//!    dump for a whole one.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::Value;
use time::OffsetDateTime;

use super::{Reader, RecoveryKey, bundle, retention};
use crate::db::s3::S3Client;
use crate::objects::store::at_content;

/// The object to restore: the newest, or the newest at or before `at`.
pub async fn pick(s3: &S3Client, at: Option<OffsetDateTime>) -> Result<String, String> {
    let keys = s3.list_keys(retention::DIR, 10).await.map_err(|e| format!("bucket: {e}"))?;
    let mut dated: Vec<(OffsetDateTime, String)> =
        keys.into_iter().filter_map(|k| retention::time_of(&k).map(|t| (t, k))).collect();
    dated.retain(|(t, _)| at.is_none_or(|at| *t <= at));
    dated.sort_by_key(|(t, _)| *t);
    dated.pop().map(|(_, k)| k).ok_or_else(|| match at {
        Some(at) => format!("no platform backup at or before {at} in the bucket"),
        None => "no platform backup in the bucket".to_owned(),
    })
}

/// Downloads `object` to `target` (0600, never over a file).
pub async fn fetch(s3: &S3Client, object: &str, target: &Path) -> Result<u64, String> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)
        .await
        .map_err(|e| format!("{}: {e}", target.display()))?;
    match s3.get_to_file(object, &mut file).await {
        Ok(Some(len)) => Ok(len),
        Ok(None) => {
            let _ = tokio::fs::remove_file(target).await;
            Err(format!("{object} is not in the bucket"))
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(target).await;
            Err(format!("bucket: {e}"))
        }
    }
}

/// The backup at `path`: a file of its own, or an object as it lies on the disk of a server that
/// keeps its backups itself.
fn opened(path: &Path) -> io::Result<io::BufReader<std::fs::File>> {
    Ok(io::BufReader::with_capacity(128 << 10, at_content(std::fs::File::open(path)?)?))
}

/// What [`check`] found.
#[derive(Debug)]
pub struct Checked {
    pub meta: Value,
    /// The entries' names and lengths, in order.
    pub entries: Vec<(&'static str, u64)>,
}

/// Reads the whole object at `path` with `key`, every chunk checked; `name` is its object name
/// when it came from the bucket (it has to fit `created_at`, to the second).
pub fn check(path: &Path, key: &RecoveryKey, name: Option<&str>) -> Result<Checked, String> {
    let file = opened(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut entries = bundle::BundleReader::new(Reader::new(file, key).map_err(refused)?);
    let mut meta = None;
    let mut found = Vec::new();
    while let Some((entry, len)) = entries.next_entry().map_err(refused)? {
        found.push((entry, len));
        if entry == bundle::META {
            if len > 1 << 20 {
                return Err("meta.json is too large".to_owned());
            }
            let mut text = Vec::new();
            entries.content().read_to_end(&mut text).map_err(refused)?;
            meta = Some(serde_json::from_slice::<Value>(&text).map_err(|_| "meta.json cannot be read".to_owned())?);
        } else {
            io::copy(&mut entries.content(), &mut io::sink()).map_err(refused)?;
        }
    }
    let meta = meta.ok_or("no meta.json")?;
    if meta["format"] != super::format::FORMAT {
        return Err(format!("meta.json of format {}", meta["format"]));
    }
    // An older program than the dump's cannot run on it, whatever release it calls itself.
    let ours = crate::MIGRATOR.iter().map(|m| m.version).max().unwrap_or(0);
    match meta["last_migration"].as_i64() {
        Some(theirs) if theirs <= ours => {}
        Some(theirs) => {
            return Err(format!(
                "the backup needs a newer release (its last migration is {theirs}, this release knows {ours})"
            ));
        }
        None => return Err("meta.json has no last_migration".to_owned()),
    }
    if let Some(name) = name {
        let created = meta["created_at"]
            .as_str()
            .and_then(|t| OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok())
            .ok_or("meta.json has no created_at")?;
        let file = name.rsplit('/').next().unwrap_or(name);
        if retention::object_key(created) != format!("{}{file}", retention::DIR) {
            return Err(format!("{name} does not fit its created_at ({created})"));
        }
    }
    Ok(Checked { meta, entries: found })
}

/// Writes the entries of the object at `path` into `dir` (made 0700; files 0600). Anything that
/// fails removes the directory: a dump is there whole or not at all.
pub fn extract(path: &Path, key: &RecoveryKey, dir: &Path) -> Result<Vec<PathBuf>, String> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let result = write_entries(path, key, dir);
    result.map_err(|e| {
        let _ = std::fs::remove_dir_all(dir);
        refused(e)
    })
}

fn write_entries(path: &Path, key: &RecoveryKey, dir: &Path) -> io::Result<Vec<PathBuf>> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut entries = bundle::BundleReader::new(Reader::new(opened(path)?, key)?);
    let mut written = Vec::new();
    while let Some((entry, _)) = entries.next_entry()? {
        let target = dir.join(entry);
        let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&target)?;
        io::copy(&mut entries.content(), &mut out)?;
        out.flush()?;
        out.sync_all()?;
        written.push(target);
    }
    Ok(written)
}

fn refused(e: io::Error) -> String {
    match super::Refused::of(&e) {
        Some(super::Refused::WrongKey { object_key_id }) => {
            format!("the backup was made with another recovery key (key id {object_key_id})")
        }
        Some(r) => format!("the backup is refused: {r:?}"),
        None => format!("the backup cannot be read: {e}"),
    }
}
