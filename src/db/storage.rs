//! Where the databases' backups go (database.md "Backup storage"): nowhere on a server that was set
//! up without a bucket, to one that came later (`oxa settings storage`, `BACKUP_S3_*`), or to
//! another one. A database's spec names the place, so its spec is built again when the
//! configuration names another; its agent then archives there and begins with a base backup. What a
//! bucket replaced on this server is deleted some days later ([`clear_left`]).

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use sqlx::PgConnection;
use uuid::Uuid;

use crate::config::BackupStorage;
use crate::db::s3::S3Client;
use crate::db::{controller, spec};
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::platform_backup::epoch;
use crate::repo;
use crate::state::AppState;

/// Databases whose specs are built again per maintenance pass.
const BATCH: i64 = 50;
/// Specs that all agreed are compared again after this long: during a rolling update a replica with
/// the old settings may still have written one.
const LOOK_AGAIN: Duration = Duration::from_secs(3600);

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
    for id in &ids {
        let mut tx = state.db.begin().await?;
        match repo::databases::lock_one(&mut tx, *id).await? {
            Some(row) if row.status != "deleting" => {}
            _ => continue,
        }
        let bumped = controller::respec(&mut tx, state, *id).await?;
        repo::databases::backup_place_changed(&mut *tx, *id).await?;
        Effects { bumped, ..Effects::default() }.commit(state, tx).await?;
    }
    if ids.is_empty() {
        *agreed.lock().unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), storage.is_some()));
    } else {
        tracing::info!(databases = ids.len(), archive = storage.is_some(), "database specs follow the backup storage");
    }
    Ok(())
}

/// Maintenance, hourly: a bucket took over from the storage on this server
/// ([`crate::config::Config::storage_left`]), and the backups there are of no use after a while. A
/// database's go four days after its first one in the bucket; a purged database's at once.
pub async fn clear_left(state: &AppState) {
    let Some(left) = state.config.storage_left() else { return };
    {
        let mut next = state.databases.left_look.0.lock().unwrap_or_else(PoisonError::into_inner);
        if next.is_some_and(|at| at > Instant::now()) {
            return;
        }
        *next = Some(Instant::now() + LOOK_AGAIN);
    }
    if let Err(err) = clear_left_in(state, &left).await {
        tracing::warn!(error = ?err, "deleting the backups a bucket replaced on this server failed; in an hour again");
    }
}

async fn clear_left_in(state: &AppState, left: &BackupStorage) -> AppResult<()> {
    let client = S3Client::new(left, state.fleet.provider.clone()).map_err(AppError::internal)?;
    let held = client.folders(&spec::databases_prefix("")).await.map_err(AppError::internal)?;
    let held: Vec<Uuid> = held.iter().filter_map(|name| Uuid::try_parse(name).ok()).collect();
    if held.is_empty() {
        return Ok(());
    }
    for (id, first) in repo::databases::no_longer_backed_up_here(&state.db, &held).await? {
        let prefix = spec::backup_prefix(id);
        if let Some(first) = first {
            // Here, too: its agent has not moved yet, or the bucket is this storage by another name.
            let same = client.prefix_bytes(&format!("{prefix}basebackups_005/{first}"), 1).await;
            if same.map_err(AppError::internal)? != Some(0) {
                continue;
            }
        }
        let objects = client.delete_prefix(&prefix).await.map_err(AppError::internal)?;
        tracing::info!(database_id = %id, objects, "deleted a database's backups on this server");
    }
    Ok(())
}
