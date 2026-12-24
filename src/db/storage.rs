//! Where the databases' backups go (database.md "Backup storage"): nowhere on a server that was set
//! up without a bucket, to one that came later (`oxa settings storage`, `BACKUP_S3_*`), or to
//! another one. A database's spec names the place, so its spec is built again when the
//! configuration names another; its agent then archives there and begins with a base backup.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use sqlx::PgConnection;

use crate::config::BackupStorage;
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
