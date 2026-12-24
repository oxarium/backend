//! Where the databases' backups go (database.md "Backup storage"): to one bucket per installation,
//! or nowhere on a server that was set up without one.

use sqlx::PgConnection;

use crate::config::BackupStorage;
use crate::error::{AppError, AppResult};
use crate::platform_backup::epoch;
use crate::state::AppState;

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
