//! `oxarium-backend platform-backup` (self-host.md "The platform's own backup, and a lost
//! server"): one run of the timer, `--now`, or `--to <file>`.
//!
//! 1. One run at a time (an advisory lock on a connection of its own). One that was asked for
//!    waits until the one under way has ended; the timer's ends at once.
//! 2. The bucket's `platform/owner.json` first: another installation, or this one at a higher
//!    epoch (it was recovered elsewhere), stops the run.
//! 3. The timer ends at once when nothing worth saving changed and the last good backup is
//!    younger than 24 hours.
//! 4. `pg_dump` into a private directory (0700, gone at the end), the object sealed from it
//!    as it is uploaded (no second copy on disk), the attempt in `platform_backups`, then the
//!    retention. Nothing is deleted before a new object was written.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{RecoveryKey, bundle, format, retention, tables};
use crate::config::Config;
use crate::db::s3::S3Client;
use crate::pool::Db;

/// The advisory lock of a run.
pub const LOCK: i64 = 0x7061_6173_0108;
/// How long `--now` and `--to` wait for a run that is under way.
pub const TURN_WITHIN: Duration = Duration::from_secs(60 * 60);
/// How often they look whether it has ended.
const LOOK_AGAIN: Duration = Duration::from_millis(500);
/// The owner record under `BACKUP_S3_PREFIX`.
pub const OWNER: &str = "platform/owner.json";
/// At most this many pages of 1 000 keys are listed for the retention.
const LIST_PAGES: usize = 10;
/// Kept of `pg_dump`'s error output in an error.
const STDERR_MAX: usize = 1500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    Timer,
    Now,
    /// `--to <file>`: no bucket is used; the file must not exist.
    File(PathBuf),
}

impl Trigger {
    fn name(&self) -> &'static str {
        match self {
            Self::Timer => "timer",
            Self::Now => "now",
            Self::File(_) => "file",
        }
    }
}

pub struct Options {
    pub trigger: Trigger,
    pub key: RecoveryKey,
    /// The backend's environment file, saved as it is.
    pub backend_env: PathBuf,
    /// Where the private directory of a run is made.
    pub work_dir: PathBuf,
    /// The `pg_dump` program (PostgreSQL 18).
    pub pg_dump: PathBuf,
    /// The release (`OXARIUM_RELEASE` of `release.env`; the package's version without it).
    pub release: String,
    /// After a good backup, every other object goes (`recovery-key --new`: older objects are
    /// sealed with a key somebody else may have seen).
    pub drop_older: bool,
    /// Bytes kept free on the disk of `work_dir` besides the dump; `None`: the disk guard's
    /// reserve (5 % of the disk, at least 1 GiB, at most 10 GiB).
    pub disk_reserve: Option<u64>,
    /// How long a run that was asked for waits for its turn (`TURN_WITHIN`).
    pub turn_within: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The timer, and another run is under way.
    Busy,
    /// Nothing changed since the last good backup, which is younger than 24 hours.
    Unchanged,
    /// The timer, and no bucket is set (yet: it may come with `oxa settings storage`).
    NoBucket,
    /// A backup was written (`object`: the bucket key, or the file).
    Written { object: String, bytes: u64, deleted: usize },
}

/// Who writes backups to this bucket (`platform/owner.json`).
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Owner {
    pub installation: Uuid,
    pub epoch: i64,
    /// Made by `recover` (none before the first): two restores of one backup that reached the
    /// same epoch differ here, and the one whose record is in the bucket goes on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_id: Option<Uuid>,
}

/// Why a run stops at the owner record; `later_epoch`: this installation was recovered on
/// another server, which names that epoch.
#[derive(Debug, PartialEq, Eq)]
pub struct Stopped {
    pub message: String,
    pub later_epoch: Option<i64>,
}

impl Owner {
    /// This installation's record.
    pub async fn of(db: impl sqlx::PgExecutor<'_>) -> Result<Self, sqlx::Error> {
        let (installation, epoch, restore_id) =
            sqlx::query_as("SELECT id, epoch, restore_id FROM platform_installation").fetch_one(db).await?;
        Ok(Self { installation, epoch, restore_id })
    }

    /// `platform/owner.json`: the id, the epoch and when it was written.
    pub fn record(&self) -> Vec<u8> {
        let at = OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
        serde_json::to_vec(
            &serde_json::json!({ "installation": self.installation, "epoch": self.epoch, "restore_id": self.restore_id,
                                 "written_at": at }),
        )
        .unwrap_or_default()
    }
}

/// What a run checks the bucket's owner record against: `true` when ours is to be written.
pub fn owner_verdict(ours: &Owner, found: Option<&[u8]>) -> Result<bool, Stopped> {
    let stop = |message: String, later_epoch| Stopped { message, later_epoch };
    let Some(bytes) = found else { return Ok(true) };
    let theirs: Owner = serde_json::from_slice(bytes).map_err(|_| {
        stop("platform/owner.json cannot be read: backups stay stopped until it is fixed".to_owned(), None)
    })?;
    if theirs.installation != ours.installation {
        return Err(stop(
            format!(
                "the bucket holds backups of another installation ({}): backups stopped. Restore that installation \
             (oxarium-install restore), or give this one a prefix of its own (BACKUP_S3_PREFIX)",
                theirs.installation
            ),
            None,
        ));
    }
    if theirs.epoch > ours.epoch {
        return Err(stop(
            format!(
                "this installation was recovered on another server (epoch {} here, {} there): backups, WAL \
                 archiving and base backups stopped",
                ours.epoch, theirs.epoch
            ),
            Some(theirs.epoch),
        ));
    }
    if theirs.epoch == ours.epoch && theirs.restore_id != ours.restore_id {
        // Two restores of one backup at the same time: the one that wrote last goes on.
        return Err(stop(
            format!(
                "this installation was restored on another server too (both at epoch {}), and that one wrote \
                 last: backups, WAL archiving and base backups stopped here",
                ours.epoch
            ),
            Some(theirs.epoch),
        ));
    }
    // Ours, or older (this server is the recovered one): written again when it differs.
    Ok(theirs.epoch < ours.epoch)
}

/// One run. Errors after the attempt was recorded are recorded with it.
pub async fn run(config: &Config, db: &Db, opts: &Options) -> Result<Outcome, String> {
    let mut lock = db.acquire().await.map_err(|e| format!("database: {e}"))?;
    // The session lock goes with the connection, whatever happens. One run at a time keeps it while it asks for others.
    lock.close_on_drop();
    lock.apart();
    let asked = Instant::now();
    loop {
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(LOCK)
            .fetch_one(&mut *lock)
            .await
            .map_err(|e| format!("database: {e}"))?;
        if locked {
            break;
        }
        // The timer comes again. Who asked for a backup gets one, or hears that there is none.
        if opts.trigger == Trigger::Timer {
            return Ok(Outcome::Busy);
        }
        if asked.elapsed() >= opts.turn_within {
            return Err("another platform backup is still under way: none was made".to_owned());
        }
        tokio::time::sleep(LOOK_AGAIN).await;
    }
    let outcome = locked_run(config, db, opts).await;
    let _ = sqlx::query("SELECT pg_advisory_unlock($1)").bind(LOCK).execute(&mut *lock).await;
    outcome
}

/// Every run that ends in an error leaves its row (a bucket that cannot be reached too), so
/// that "three failures in a row" counts them; old rows go after 90 days.
async fn locked_run(config: &Config, db: &Db, opts: &Options) -> Result<Outcome, String> {
    let mut row = None;
    let outcome = attempt(config, db, opts, &mut row).await;
    if let Err(error) = &outcome {
        let error = clip(error, 2000);
        let _ = match row {
            Some(id) => {
                sqlx::query("UPDATE platform_backups SET finished_at = now(), error = $2 WHERE id = $1")
                    .bind(id)
                    .bind(error)
                    .execute(db)
                    .await
            }
            None => {
                sqlx::query(
                    "INSERT INTO platform_backups (trigger, key_id, finished_at, error) VALUES ($1, $2, now(), $3)",
                )
                .bind(opts.trigger.name())
                .bind(opts.key.id_hex())
                .bind(error)
                .execute(db)
                .await
            }
        };
    }
    // Late or on time again: the operators hear once (not for a file, not without a bucket).
    if !matches!(opts.trigger, Trigger::File(_))
        && config.databases.backup.is_some()
        && !matches!(outcome, Ok(Outcome::Busy | Outcome::NoBucket))
        && let Err(e) = super::console::alert(db).await
    {
        tracing::warn!(error = %e, "platform backup: the late alert could not be checked");
    }
    if !matches!(outcome, Ok(Outcome::Busy | Outcome::Unchanged | Outcome::NoBucket)) {
        let _ = sqlx::query(
            "DELETE FROM platform_backups WHERE started_at < now() - interval '90 days' AND id IS DISTINCT FROM \
             (SELECT id FROM platform_backups WHERE object_key IS NOT NULL ORDER BY started_at DESC LIMIT 1)",
        )
        .execute(db)
        .await;
    }
    outcome
}

async fn attempt(config: &Config, db: &Db, opts: &Options, row: &mut Option<Uuid>) -> Result<Outcome, String> {
    let s3 = match (&opts.trigger, &config.databases.backup) {
        (Trigger::File(_), _) => None,
        (_, Some(storage)) => {
            Some(S3Client::new(storage, crate::fleet::tls::provider()).map_err(|e| format!("bucket: {e}"))?)
        }
        (Trigger::Timer, None) => return Ok(Outcome::NoBucket),
        (_, None) => return Err("no bucket is set (BACKUP_S3_*): use --to <file>".into()),
    };
    let ours = Owner::of(db).await.map_err(|e| format!("database: {e}"))?;
    let epoch = ours.epoch;
    if let Some(s3) = &s3 {
        let found = s3.get(OWNER).await.map_err(|e| format!("bucket: {e}"))?;
        match owner_verdict(&ours, found.as_deref()) {
            Ok(false) => {}
            Ok(true) => s3.put(OWNER, Bytes::from(ours.record())).await.map_err(|e| format!("bucket: {e}"))?,
            Err(stopped) => {
                if let Some(later) = stopped.later_epoch {
                    super::epoch::mark_superseded(db, later).await.map_err(|e| format!("database: {e}"))?;
                }
                return Err(stopped.message);
            }
        }
    }
    // The key in use; a new one wants the admins' confirmation again (the console asks).
    sqlx::query(
        "UPDATE platform_installation SET key_id = $1, key_confirmed_at = NULL, key_confirmed_by = NULL \
         WHERE key_id IS DISTINCT FROM $1",
    )
    .bind(opts.key.id_hex())
    .execute(db)
    .await
    .map_err(|e| format!("database: {e}"))?;
    let fingerprint = fingerprint(db, &opts.key, epoch).await?;
    if opts.trigger == Trigger::Timer {
        let last: Option<(Option<String>, bool)> = sqlx::query_as(
            "SELECT fingerprint, started_at > now() - interval '24 hours' FROM platform_backups \
             WHERE object_key IS NOT NULL ORDER BY started_at DESC LIMIT 1",
        )
        .fetch_optional(db)
        .await
        .map_err(|e| format!("database: {e}"))?;
        if let Some((Some(last), true)) = last
            && last == fingerprint
        {
            return Ok(Outcome::Unchanged);
        }
    }
    let id: Uuid = sqlx::query_scalar("INSERT INTO platform_backups (trigger, key_id) VALUES ($1, $2) RETURNING id")
        .bind(opts.trigger.name())
        .bind(opts.key.id_hex())
        .fetch_one(db)
        .await
        .map_err(|e| format!("database: {e}"))?;
    *row = Some(id);
    // The keys of the apps' backups that this one is the first to have: read before the dump begins.
    let keys = crate::repo::app_backups::unsaved_keys(db).await.map_err(|e| format!("database: {e}"))?;
    let started = match &s3 {
        Some(s3) => a_second_of_its_own(s3).await?,
        None => OffsetDateTime::now_utc(),
    };
    let (object, bytes) = write(config, db, opts, s3.as_ref(), &ours, started).await?;
    if s3.is_some() {
        crate::repo::app_backups::keys_saved(db, &keys).await.map_err(|e| format!("database: {e}"))?;
    }
    let object_key = s3.is_some().then_some(object.as_str());
    sqlx::query(
        "UPDATE platform_backups SET finished_at = now(), object_key = $2, bytes = $3, fingerprint = $4 WHERE id = $1",
    )
    .bind(id)
    .bind(object_key)
    .bind(i64::try_from(bytes).unwrap_or(i64::MAX))
    .bind(&fingerprint)
    .execute(db)
    .await
    .map_err(|e| format!("database: {e}"))?;
    let deleted = match &s3 {
        Some(s3) => prune(s3, started, &object, opts.drop_older).await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "platform backup: old objects were not deleted");
            0
        }),
        None => 0,
    };
    Ok(Outcome::Written { object, bytes, deleted })
}

fn clip(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// The binary's last migration (the server applied it at start; the runtime role cannot read
/// `_sqlx_migrations`).
fn last_migration() -> i64 {
    crate::MIGRATOR.iter().map(|m| m.version).max().unwrap_or(0)
}

/// What a backup saves, in a few values: the newest audit event, the databases' rows and
/// backups, the last migration, the key and the epoch. Unchanged: nothing worth a backup.
async fn fingerprint(db: &Db, key: &RecoveryKey, epoch: i64) -> Result<String, String> {
    let row: String = sqlx::query_scalar(
        "SELECT concat_ws('/', \
            (SELECT id::text FROM audit_events ORDER BY id DESC LIMIT 1), \
            (SELECT count(*)::text || ':' || coalesce(max(updated_at)::text, '') FROM databases), \
            (SELECT count(*)::text || ':' || coalesce(max(finished_at)::text, '') FROM database_backups))",
    )
    .fetch_one(db)
    .await
    .map_err(|e| format!("database: {e}"))?;
    Ok(format!("{}/{epoch}/{}/{row}", key.id_hex(), last_migration()))
}

/// When this run begins. Its object is named after the second, and none is written twice: a run in the second of the
/// last one waits for the next.
async fn a_second_of_its_own(s3: &S3Client) -> Result<OffsetDateTime, String> {
    let mut waited = 0;
    loop {
        let now = OffsetDateTime::now_utc();
        let object = retention::object_key(now);
        if s3.size(&object).await.map_err(|e| format!("bucket: {e}"))?.is_none() {
            return Ok(now);
        }
        if waited == 3 {
            return Err(format!("{object} exists already"));
        }
        waited += 1;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Dumps, seals and stores one backup; the object's name (or the file) and its bytes.
async fn write(
    config: &Config,
    db: &Db,
    opts: &Options,
    s3: Option<&S3Client>,
    owner: &Owner,
    started: OffsetDateTime,
) -> Result<(String, u64), String> {
    let meta = meta(config, db, owner, opts, started).await?;
    let env = std::fs::read(&opts.backend_env).map_err(|e| format!("{}: {e}", opts.backend_env.display()))?;
    let operator = match (&config.compute.tls_cert_file, &config.compute.tls_key_file) {
        (Some(cert), Some(key)) => Some(Operator {
            ca: own_ca(Path::new(cert)),
            cert: std::fs::read(cert).map_err(|e| format!("{cert}: {e}"))?,
            key: std::fs::read(key).map_err(|e| format!("{key}: {e}"))?,
        }),
        _ => None,
    };
    let source = DumpSource::of(config)?;
    let work = WorkDir::new(&opts.work_dir).map_err(|e| format!("{}: {e}", opts.work_dir.display()))?;
    let need: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
        .fetch_one(db)
        .await
        .map_err(|e| format!("database: {e}"))?;
    let disk = rustix::fs::statvfs(work.path()).map_err(|e| format!("{}: {e}", opts.work_dir.display()))?;
    room(
        disk.f_bavail.saturating_mul(disk.f_frsize),
        disk.f_blocks.saturating_mul(disk.f_frsize),
        u64::try_from(need).unwrap_or(0),
        opts.disk_reserve,
    )?;
    let dump_path = work.path().join("db.dump");
    let pg_dump = opts.pg_dump.clone();
    let dump_len = {
        let dump_path = dump_path.clone();
        tokio::task::spawn_blocking(move || dump(&pg_dump, &source, &dump_path))
            .await
            .map_err(|e| format!("pg_dump: {e}"))??
    };
    let parts = Parts { meta, env, operator, dump: dump_path };
    let key = opts.key.clone();
    match (&opts.trigger, s3) {
        (Trigger::File(target), _) => {
            let target = target.clone();
            let written = tokio::task::spawn_blocking(move || seal_to_file(&parts, &key, &target))
                .await
                .map_err(|e| format!("seal: {e}"))??;
            drop(work);
            Ok(written)
        }
        (_, Some(s3)) => {
            let object = retention::object_key(started);
            let len = format::sealed_len(parts.plain_len(dump_len));
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            let producer = tokio::task::spawn_blocking(move || {
                let sent = Sender(tx.clone());
                match seal(&parts, &key, sent) {
                    Ok((_, n)) => Ok(n),
                    Err(e) => {
                        let message = e.to_string();
                        // The upload fails with it: S3 keeps nothing.
                        let _ = tx.blocking_send(Err(e));
                        Err(message)
                    }
                }
            });
            let uploaded = s3.put_stream(&object, len, rx).await;
            let sealed = producer.await.map_err(|e| format!("seal: {e}"))?;
            drop(work);
            let sealed = sealed.map_err(|e| format!("seal: {e}"))?;
            uploaded.map_err(|e| format!("bucket: {e}"))?;
            if sealed != len {
                return Err(format!("seal: {sealed} bytes, {len} announced"));
            }
            // Only an object found with its whole length counts (and lets older ones go).
            match s3.size(&object).await.map_err(|e| format!("bucket: {e}"))? {
                Some(found) if found == len => Ok((object, len)),
                found => {
                    // Ours and damaged: nobody is to find it.
                    let _ = s3.delete_keys(std::slice::from_ref(&object)).await;
                    Err(format!("{object} in the bucket has {found:?} bytes, {len} were sent"))
                }
            }
        }
        (_, None) => Err("no bucket".into()),
    }
}

/// Whether the dump fits: up to the database's size beside it, above the disk guard's line
/// (fleet-protocol.md "A disk that is almost full"), so a backup never makes databases read-only.
fn room(available: u64, size: u64, need: u64, reserve: Option<u64>) -> Result<(), String> {
    const GIB: u64 = 1 << 30;
    let reserve = reserve.unwrap_or_else(|| (size / 20).clamp(GIB, 10 * GIB));
    if available >= need.saturating_add(reserve) {
        return Ok(());
    }
    let mib = |b: u64| b >> 20;
    Err(format!(
        "not enough room on the disk for the dump: {} MiB free, {} MiB needed (the database) and {} MiB kept free",
        mib(available),
        mib(need),
        mib(reserve)
    ))
}

/// What goes into an object besides the dump.
struct Parts {
    meta: Vec<u8>,
    env: Vec<u8>,
    operator: Option<Operator>,
    dump: PathBuf,
}

impl Parts {
    /// Everything before the dump, in the bundle's order.
    fn entries(&self) -> Vec<(&'static str, &[u8])> {
        let mut entries = vec![(bundle::META, self.meta.as_slice()), (bundle::BACKEND_ENV, self.env.as_slice())];
        if let Some(o) = &self.operator {
            entries.extend([(bundle::OPERATOR_CERT, o.cert.as_slice()), (bundle::OPERATOR_KEY, o.key.as_slice())]);
            entries.extend(o.ca.as_deref().map(|ca| (bundle::OPERATOR_CA, ca)));
        }
        entries
    }

    fn plain_len(&self, dump_len: u64) -> u64 {
        let mut lens: Vec<(&str, u64)> =
            self.entries().into_iter().map(|(name, content)| (name, content.len() as u64)).collect();
        lens.push((bundle::DB_DUMP, dump_len));
        bundle::plain_len(&lens)
    }
}

/// The certificate the server itself was given or made.
struct Operator {
    cert: Vec<u8>,
    key: Vec<u8>,
    ca: Option<Vec<u8>>,
}

/// The CA that the installer made for its self-signed certificate lies beside it. Clients of the
/// server trust it, and new ones ask for it after a restore. An operator's own certificate has none.
fn own_ca(cert: &Path) -> Option<Vec<u8>> {
    let path = cert.with_file_name("ca.pem");
    match std::fs::read(&path) {
        Ok(ca) => Some(ca),
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                tracing::warn!(file = %path.display(), error = %e, "the CA is not in this backup");
            }
            None
        }
    }
}

/// Seals the bundle into `out`; gives back `out` and the object's length.
fn seal<W: Write>(parts: &Parts, key: &RecoveryKey, out: W) -> io::Result<(W, u64)> {
    let mut b = bundle::BundleWriter::new(format::Writer::new(out, key)?);
    for (name, mut content) in parts.entries() {
        b.entry(name, content.len() as u64, &mut content)?;
    }
    let mut dump = std::fs::File::open(&parts.dump)?;
    let len = dump.metadata()?.len();
    b.entry(bundle::DB_DUMP, len, &mut dump)?;
    b.finish()?.finish()
}

/// `--to <file>`: written as `<file>.part` (0600, never over anything), renamed when whole.
fn seal_to_file(parts: &Parts, key: &RecoveryKey, target: &Path) -> Result<(String, u64), String> {
    use std::os::unix::fs::OpenOptionsExt;
    if target.exists() {
        return Err(format!("{} exists: a backup is never written over a file", target.display()));
    }
    let mut part = target.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&part)
        .map_err(|e| format!("{}: {e}", part.display()))?;
    let result = seal(parts, key, io::BufWriter::with_capacity(128 << 10, file)).and_then(|(out, len)| {
        let file = out.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        Ok(len)
    });
    let result = result.and_then(|len| place(&part, target, |a, b| std::fs::hard_link(a, b)).map(|()| len));
    match result {
        Ok(len) => Ok((target.display().to_string(), len)),
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            Err(format!("{}: {e}", target.display()))
        }
    }
}

/// Puts the whole `part` at `target`, never over a file that appeared meanwhile: a hard link,
/// or where the file system has none (FAT, exFAT, some network shares) a rename when the
/// target does not exist.
fn place(part: &Path, target: &Path, link: impl Fn(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
    match link(part, target) {
        Ok(()) => std::fs::remove_file(part),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
        Err(e)
            if matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported)
                || e.raw_os_error() == Some(95) =>
        {
            if target.exists() {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "the target appeared meanwhile"));
            }
            std::fs::rename(part, target)
        }
        Err(e) => Err(e),
    }
}

/// Hands what is written to the upload, a sealed chunk at a time (at most 4 waiting).
struct Sender(tokio::sync::mpsc::Sender<io::Result<Bytes>>);

impl Write for Sender {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .blocking_send(Ok(Bytes::copy_from_slice(buf)))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the upload ended"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `meta.json`.
async fn meta(config: &Config, db: &Db, owner: &Owner, opts: &Options, at: OffsetDateTime) -> Result<Vec<u8>, String> {
    let (workspaces, projects, databases): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM workspaces), (SELECT count(*) FROM projects WHERE addon_of IS NULL), \
                (SELECT count(*) FROM databases)",
    )
    .fetch_one(db)
    .await
    .map_err(|e| format!("database: {e}"))?;
    let console_host = url::Url::parse(&config.public_dashboard_url).ok().and_then(|u| u.host_str().map(str::to_owned));
    let created_at = at.format(&time::format_description::well_known::Rfc3339).map_err(|e| e.to_string())?;
    let meta = serde_json::json!({
        "format": format::FORMAT,
        "release": opts.release,
        "last_migration": last_migration(),
        "created_at": created_at,
        "console_host": console_host,
        "installation": owner.installation,
        "epoch": owner.epoch,
        "key_id": opts.key.id_hex(),
        "counts": { "workspaces": workspaces, "projects": projects, "databases": databases },
    });
    serde_json::to_vec_pretty(&meta).map_err(|e| e.to_string())
}

/// Deletes what the retention does not keep, the object just written never.
async fn prune(s3: &S3Client, now: OffsetDateTime, written: &str, all: bool) -> Result<usize, String> {
    let keys = s3.list_keys(retention::DIR, LIST_PAGES).await.map_err(|e| format!("bucket: {e}"))?;
    if !keys.iter().any(|k| k == written) {
        return Err(format!("{written} is not listed: nothing deleted"));
    }
    let gone = if all {
        keys.into_iter().filter(|k| k != written && retention::time_of(k).is_some()).collect()
    } else {
        retention::to_delete(now, &keys, written)
    };
    s3.delete_keys(&gone).await.map_err(|e| format!("bucket: {e}"))?;
    Ok(gone.len())
}

/// How `pg_dump` reaches the database: the schema owner's URL when set (it reads every table),
/// passed through the environment, never on the command line.
struct DumpSource {
    vars: Vec<(&'static str, String)>,
}

impl DumpSource {
    fn of(config: &Config) -> Result<Self, String> {
        let url = config.migration_database_url.as_deref().unwrap_or(&config.database_url);
        let options: sqlx::postgres::PgConnectOptions =
            url.parse().map_err(|_| "the database URL cannot be read".to_owned())?;
        let host = match options.get_socket() {
            Some(dir) => dir.display().to_string(),
            None => options.get_host().to_owned(),
        };
        let mut vars = vec![
            ("PGHOST", host),
            ("PGPORT", options.get_port().to_string()),
            ("PGUSER", options.get_username().to_owned()),
            ("PGDATABASE", options.get_database().unwrap_or(options.get_username()).to_owned()),
            ("PGAPPNAME", "oxarium-platform-backup".to_owned()),
            ("PGCONNECT_TIMEOUT", "10".to_owned()),
        ];
        if let Some(password) = url_password(url) {
            vars.push(("PGPASSWORD", password));
        }
        if let Some(mode) = url_param(url, "sslmode") {
            vars.push(("PGSSLMODE", mode));
        }
        Ok(Self { vars })
    }
}

/// The password of a `postgres://user:password@...` URL, percent-decoded.
fn url_password(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?']).next()?;
    let userinfo = authority.rsplit_once('@')?.0;
    let raw = userinfo.split_once(':')?.1;
    Some(percent_decode(raw))
}

fn url_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    url::form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%'
            && let (Some(hi), Some(lo)) =
                (bytes.get(i + 1).copied().and_then(hex), bytes.get(i + 2).copied().and_then(hex))
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Runs `pg_dump` into `out`; the dump's length.
fn dump(pg_dump: &Path, source: &DumpSource, out: &Path) -> Result<u64, String> {
    let mut command = std::process::Command::new(pg_dump);
    command
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .envs(source.vars.iter().map(|(k, v)| (*k, v.as_str())))
        .arg("--format=custom")
        .arg("--compress=zstd:1")
        .arg("--no-password")
        .arg("--lock-wait-timeout=30000")
        .arg(format!("--file={}", out.display()))
        .args(tables::exclude_args())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    let mut child = command.spawn().map_err(|e| format!("pg_dump ({}): {e}", pg_dump.display()))?;
    let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stderr.take() {
        // Read to the end (a full pipe would stall it), keep the start.
        let mut buf = [0u8; 4096];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) if stderr.len() < STDERR_MAX => stderr.extend_from_slice(&buf[..n]),
                Ok(_) => {}
            }
        }
    }
    let status = child.wait().map_err(|e| format!("pg_dump: {e}"))?;
    if !status.success() {
        let text = String::from_utf8_lossy(&stderr);
        return Err(format!("pg_dump: {status}: {}", clip(text.trim(), STDERR_MAX)));
    }
    std::fs::metadata(out).map(|m| m.len()).map_err(|e| format!("pg_dump: {e}"))
}

/// The private directory of a run (0700): removed when dropped, on every path out.
struct WorkDir(PathBuf);

impl WorkDir {
    const PREFIX: &'static str = "oxarium-platform-backup-";

    fn new(parent: &Path) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        // Left by a run that was killed (we hold the lock: no other run is under way).
        if let Ok(entries) = std::fs::read_dir(parent) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with(Self::PREFIX) {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        let path = parent.join(format!("{}{}", Self::PREFIX, Uuid::now_v7().simple()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Reads the recovery key from a file: its text form, or 32 raw bytes.
pub fn read_key(path: &Path) -> Result<RecoveryKey, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Ok(raw) = <[u8; 32]>::try_from(bytes.as_slice()) {
        return Ok(RecoveryKey::from_bytes(raw));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{}: not a recovery key", path.display()))?;
    RecoveryKey::from_text(text).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_owner_record_stops_another_installation_and_a_later_epoch() {
        let id = Uuid::now_v7();
        let ours = Owner { installation: id, epoch: 2, restore_id: None };
        let record = |installation: Uuid, epoch: i64| {
            serde_json::to_vec(&Owner { installation, epoch, restore_id: None }).unwrap()
        };
        assert_eq!(owner_verdict(&ours, None), Ok(true), "none yet: written");
        assert_eq!(owner_verdict(&ours, Some(&record(id, 2))), Ok(false), "ours: as it is");
        assert_eq!(owner_verdict(&ours, Some(&record(id, 1))), Ok(true), "older: written again");
        let later = owner_verdict(&ours, Some(&record(id, 3))).unwrap_err();
        assert!(later.message.contains("recovered on another server") && later.later_epoch == Some(3));
        let other = owner_verdict(&ours, Some(&record(Uuid::now_v7(), 2))).unwrap_err();
        assert!(other.message.contains("another installation") && other.later_epoch.is_none());
        assert_eq!(owner_verdict(&ours, Some(&ours.record())), Ok(false), "the written form reads back");
        assert!(owner_verdict(&ours, Some(b"{")).is_err(), "unreadable: stopped");
        // Two restores of one backup at the same epoch: the restore id in the bucket goes on.
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let mine = Owner { installation: id, epoch: 3, restore_id: Some(a) };
        let theirs = Owner { installation: id, epoch: 3, restore_id: Some(b) };
        assert_eq!(owner_verdict(&mine, Some(&mine.record())), Ok(false));
        let same_time = owner_verdict(&mine, Some(&theirs.record())).unwrap_err();
        assert!(same_time.message.contains("wrote last") && same_time.later_epoch == Some(3), "{same_time:?}");
        assert_eq!(owner_verdict(&mine, Some(&record(id, 2))), Ok(true), "an older record without a restore id");
    }

    #[test]
    fn the_password_comes_from_the_url_decoded_and_nothing_else_does() {
        let url = "postgres://oxarium_owner:p%40ss%2Fw0rd@localhost/oxarium?host=/var/run/postgresql&sslmode=disable";
        assert_eq!(url_password(url).as_deref(), Some("p@ss/w0rd"));
        assert_eq!(url_param(url, "sslmode").as_deref(), Some("disable"));
        assert_eq!(url_password("postgres://user@localhost/db"), None);
        assert_eq!(url_password("postgres://localhost/db?user=a:b@c"), None);
    }

    #[test]
    fn the_dump_starts_only_with_room_above_the_disk_guards_line() {
        const GIB: u64 = 1 << 30;
        // 100 GiB disk: 5 GiB kept free.
        assert!(room(7 * GIB, 100 * GIB, 2 * GIB, None).is_ok());
        let err = room(6 * GIB, 100 * GIB, 2 * GIB, None).unwrap_err();
        assert!(err.contains("not enough room") && err.contains("5120 MiB kept free"), "{err}");
        // A small disk keeps at least 1 GiB, a large one at most 10 GiB.
        assert!(room(GIB + 10, 4 * GIB, 10, None).is_ok());
        assert!(room(GIB - 1, 4 * GIB, 0, None).is_err());
        assert!(room(11 * GIB, 1000 * GIB, GIB, None).is_ok());
        assert!(room(u64::MAX - 1, u64::MAX, u64::MAX, None).is_err(), "no overflow");
    }

    #[test]
    fn the_ca_of_a_self_signed_server_is_saved_beside_its_certificate() {
        let dir = std::env::temp_dir().join(format!("oxarium-pb-ca-{}", Uuid::now_v7().simple()));
        std::fs::create_dir(&dir).unwrap();
        let (cert, dump) = (dir.join("cert.pem"), dir.join("db.dump"));
        assert_eq!(own_ca(&cert), None, "an operator's own certificate has none");
        std::fs::write(dir.join("ca.pem"), b"the CA").unwrap();
        std::fs::write(&dump, b"PGDMP").unwrap();
        let operator = Operator { cert: b"cert".to_vec(), key: b"key".to_vec(), ca: own_ca(&cert) };
        let parts = Parts { meta: b"{}".to_vec(), env: b"A=1\n".to_vec(), operator: Some(operator), dump };
        let key = RecoveryKey::from_bytes([7; 32]);
        let (object, len) = seal(&parts, &key, Vec::new()).unwrap();
        assert_eq!(len, object.len() as u64);
        assert_eq!(len, format::sealed_len(parts.plain_len(5)), "the length announced to the bucket");
        let mut entries = bundle::BundleReader::new(format::Reader::new(object.as_slice(), &key).unwrap());
        let mut names = Vec::new();
        while let Some((name, _)) = entries.next_entry().unwrap() {
            let mut content = Vec::new();
            entries.content().read_to_end(&mut content).unwrap();
            assert!(name != bundle::OPERATOR_CA || content == b"the CA");
            names.push(name);
        }
        assert_eq!(names.join(" "), "meta.json backend.env operator-cert.pem operator-key.pem operator-ca.pem db.dump");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_system_without_hard_links_gets_a_rename_never_over_a_file() {
        let dir = std::env::temp_dir().join(format!("oxarium-pb-place-{}", Uuid::now_v7().simple()));
        std::fs::create_dir(&dir).unwrap();
        let (part, target) = (dir.join("a.oxp.part"), dir.join("a.oxp"));
        let no_links = |_: &Path, _: &Path| Err(io::Error::from_raw_os_error(95));
        std::fs::write(&part, b"object").unwrap();
        place(&part, &target, no_links).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"object");
        assert!(!part.exists());
        // A target that exists stays as it is, with or without hard links.
        std::fs::write(&part, b"other").unwrap();
        assert!(place(&part, &target, no_links).is_err());
        assert!(place(&part, &target, |a, b| std::fs::hard_link(a, b)).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"object");
        let eperm = |_: &Path, _: &Path| Err(io::Error::from_raw_os_error(1));
        let other = dir.join("b.oxp");
        place(&part, &other, eperm).unwrap();
        assert_eq!(std::fs::read(&other).unwrap(), b"other");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn clip_keeps_whole_characters() {
        assert_eq!(clip("äää", 3), "ä");
        assert_eq!(clip("abc", 5), "abc");
    }
}
