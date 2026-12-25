//! Where the databases' backups go (database.md "Backup storage"): nowhere on a server that was set
//! up without a bucket, to one that came later (`oxa settings storage`, `BACKUP_S3_*`), or to
//! another one. A database's spec names the place, so its spec is built again when the
//! configuration names another; its agent then archives there and begins with a base backup. What a
//! bucket replaced on this server is read as before ([`get`]) and deleted some days later
//! ([`clear_left`]).

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use hyper::body::Bytes;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::config::BackupStorage;
use crate::db::s3::{S3Client, S3Error};
use crate::db::{controller, spec};
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::platform_backup::epoch;
use crate::repo::{self, databases::DatabaseRow};
use crate::state::AppState;

/// Databases whose specs are built again per maintenance pass.
const BATCH: i64 = 50;
/// Specs that all agreed are compared again after this long: during a rolling update a replica with
/// the old settings may still have written one.
const LOOK_AGAIN: Duration = Duration::from_secs(3600);
/// What a bucket replaced on this server is kept this long after the last database's first backup
/// in the bucket: as long as the link to an export opens.
const LEFT_FOR: time::Duration = time::Duration::days(7);
/// Proofs of payment; at most a million.
const PROOFS: &str = "billing/";
const PROOF_PAGES: usize = 1000;
/// What the platform keeps in its storage beside the databases' backups.
const OTHERS: [&str; 7] = ["artifacts/", PROOFS, "dumps/", "exports/", "logs/", "platform/", "sources/"];

/// When every spec agreed, and whether the databases archived then.
#[derive(Debug, Default)]
pub struct Agreed(Mutex<Option<(Instant, bool)>>);

/// When the storage a bucket replaced on this server is looked at again.
#[derive(Debug, Default)]
pub struct NextLook(Mutex<Option<Instant>>);

/// The storage the databases archive to: `None` without one, or when this installation was
/// recovered on another server, which uses the bucket now.
pub async fn of<'a>(conn: &mut PgConnection, state: &'a AppState) -> Result<Option<&'a BackupStorage>, sqlx::Error> {
    let Some(storage) = state.config.databases.backup.as_ref() else { return Ok(None) };
    Ok((!epoch::superseded(conn).await?).then_some(storage))
}

/// For what needs a backup: `501` on a server without backup storage.
pub fn require(state: &AppState) -> AppResult<()> {
    if state.config.databases.backup.is_some() {
        Ok(())
    } else {
        Err(AppError::not_supported("backups (no backup storage)"))
    }
}

/// Maintenance: builds the specs again that name another place than the configuration.
pub async fn follow(state: &AppState) {
    if let Err(err) = follow_batch(state).await {
        tracing::warn!(error = ?err, "building database specs for the backup storage failed; next minute again");
    }
}

async fn follow_batch(state: &AppState) -> AppResult<()> {
    let mut conn = state.db.acquire().await?;
    let storage = of(&mut conn, state).await?;
    let agreed = &state.databases.storage_agreed.0;
    let known = *agreed.lock().unwrap_or_else(PoisonError::into_inner);
    if known.is_some_and(|(at, archived)| archived == storage.is_some() && at.elapsed() < LOOK_AGAIN) {
        conn.done();
        return Ok(());
    }
    let ids = repo::databases::backed_up_elsewhere(
        &mut *conn,
        storage.map(spec::place).as_ref(),
        &spec::databases_prefix(spec::key_prefix(storage)),
        BATCH,
    )
    .await?;
    conn.done();
    let mut told = 0;
    for id in &ids {
        let mut tx = state.db.begin().await?;
        match repo::databases::lock_one(&mut tx, *id).await? {
            // One that comes back from the storage on this server follows once it runs.
            Some(row) if row.status != "deleting" && woken_from(state, &row).is_none() => {}
            _ => continue,
        }
        let bumped = controller::respec(&mut tx, state, *id).await?;
        repo::databases::backup_place_changed(&mut *tx, *id).await?;
        Effects { bumped, ..Effects::default() }.commit(state, tx).await?;
        told += 1;
    }
    if ids.is_empty() {
        *agreed.lock().unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), storage.is_some()));
    } else if told > 0 {
        tracing::info!(databases = told, archive = storage.is_some(), "database specs follow the backup storage");
    }
    Ok(())
}

/// [`follow`] compares the specs in its next pass.
pub fn look_again(state: &AppState) {
    *state.databases.storage_agreed.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

/// Whether an archived database's last backup is in the storage that a bucket replaced on this
/// server and not in the bucket: it comes back from there.
pub async fn archived_here(state: &AppState, id: Uuid) -> AppResult<bool> {
    let (Some(left), Some(bucket)) = (state.config.storage_left(), &state.config.databases.backup) else {
        return Ok(false);
    };
    let Some(last) = repo::databases::backups(&state.db, id).await?.into_iter().next() else { return Ok(false) };
    let name = format!("{}basebackups_005/{}", spec::backup_prefix(id), last.name);
    for (storage, expected) in [(bucket, false), (&left, true)] {
        let client = S3Client::new(storage, state.fleet.provider.clone()).map_err(AppError::internal)?;
        let holds = client.prefix_bytes(&name, 1).await.map_err(AppError::internal)? != Some(0);
        if holds != expected {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The storage a database is being woken from when it is not the one in use ([`archived_here`]).
pub fn woken_from(state: &AppState, row: &DatabaseRow) -> Option<BackupStorage> {
    let here = row.op_params.as_ref()?.get("from_server")?.as_bool()?;
    here.then(|| state.config.storage_left())?
}

/// The object at `key`: one from before a bucket took over is still on this server. `bucket` is the
/// storage in use.
pub async fn get(state: &AppState, bucket: &S3Client, key: &str) -> Result<Option<Bytes>, S3Error> {
    if let Some(bytes) = bucket.get(key).await? {
        return Ok(Some(bytes));
    }
    let Some(left) = state.config.storage_left() else { return Ok(None) };
    let found = S3Client::new(&left, state.fleet.provider.clone())?.get(key).await;
    // Whoever has a bucket may have turned the other one off.
    Ok(found.unwrap_or_else(|err| {
        tracing::warn!(error = %err, "the storage a bucket replaced on this server does not answer");
        None
    }))
}

/// Maintenance, hourly: a bucket took over from the storage on this server
/// ([`crate::config::Config::storage_left`]), and what is there is of no use after a while.
pub async fn clear_left(state: &AppState) {
    if state.config.storage_left().is_none() {
        return;
    }
    {
        let mut next = state.databases.left_look.0.lock().unwrap_or_else(PoisonError::into_inner);
        if next.is_some_and(|at| at > Instant::now()) {
            return;
        }
        *next = Some(Instant::now() + LOOK_AGAIN);
    }
    if let Err(err) = clear_left_at(state, OffsetDateTime::now_utc()).await {
        tracing::warn!(error = ?err, "deleting what a bucket replaced on this server failed; in an hour again");
    }
}

/// All of it goes at once, [`LEFT_FOR`] after the last database's first backup in the bucket; as
/// long as one has none there, all of it stays, and nothing younger than that goes. A purged
/// database's backups do not wait, and those of a database that nobody here knows stay: they are
/// all there is of it. Proofs of payment are kept as long as their payment: the bucket gets them.
pub async fn clear_left_at(state: &AppState, now: OffsetDateTime) -> AppResult<()> {
    let (Some(left), Some(bucket)) = (state.config.storage_left(), &state.config.databases.backup) else {
        return Ok(());
    };
    let client = |storage| S3Client::new(storage, state.fleet.provider.clone()).map_err(AppError::internal);
    let here = client(&left)?;
    copy_proofs(&here, &client(bucket)?).await.map_err(AppError::internal)?;

    let before = now - LEFT_FOR;
    let held = here.folders(&spec::databases_prefix("")).await.map_err(AppError::internal)?;
    let held: Vec<Uuid> = held.iter().filter_map(|name| Uuid::try_parse(name).ok()).collect();
    let (mut moved, mut needed) = (Vec::new(), false);
    for db in repo::databases::backed_up_here(&state.db, &held).await? {
        let prefix = spec::backup_prefix(db.id);
        if db.purged {
            let objects = here.delete_prefix(&prefix).await.map_err(AppError::internal)?;
            tracing::info!(database_id = %db.id, objects, "deleted a purged database's backups on this server");
            continue;
        }
        needed |= match (db.first, db.first_at) {
            (Some(name), Some(at)) if at <= before => {
                // Here, too: its agent has not moved yet, or the bucket is this storage by another name.
                let same = here.prefix_bytes(&format!("{prefix}basebackups_005/{name}"), 1).await;
                same.map_err(AppError::internal)? != Some(0)
            }
            _ => true,
        };
        moved.push(prefix);
    }
    if needed || here.written_since("", before).await.map_err(AppError::internal)? {
        return Ok(());
    }
    let mut objects = 0;
    for prefix in moved.iter().map(String::as_str).chain(OTHERS) {
        objects += here.delete_prefix(prefix).await.map_err(AppError::internal)?;
    }
    if objects > 0 {
        tracing::info!(objects, "deleted what a bucket replaced on this server");
    }
    Ok(())
}

async fn copy_proofs(here: &S3Client, bucket: &S3Client) -> Result<(), S3Error> {
    let proofs = here.list_keys(PROOFS, PROOF_PAGES).await?;
    if proofs.is_empty() {
        return Ok(());
    }
    let there: HashSet<String> = bucket.list_keys(PROOFS, PROOF_PAGES).await?.into_iter().collect();
    for key in proofs.iter().filter(|key| !there.contains(*key)) {
        if let Some(proof) = here.get(key).await? {
            bucket.put(key, proof).await?;
        }
    }
    Ok(())
}
