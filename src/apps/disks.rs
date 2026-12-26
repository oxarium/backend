//! The end of an app's disk (apps.md "Model"): a day after somebody has deleted it, or its project, the
//! server that has it is told to delete it.

use serde_json::json;
use sqlx::{Connection, PgConnection};

use crate::domain::Actor;
use crate::effects::Effects;
use crate::error::AppResult;
use crate::repo;
use crate::state::AppState;

const AT_ONCE: i64 = 20;
/// A server that is away for longer is told again.
const DEADLINE_S: i64 = 3600;

/// One look at the disks whose day is over (part of the deployment controller's pass).
pub async fn pass(conn: &mut PgConnection, state: &AppState, effects: &mut Effects) -> AppResult<()> {
    // Where databases are on, their controller reads the answers, for all disks alike.
    if !state.config.databases.enabled() {
        for (operation, disk, succeeded) in repo::apps::volume_deletes_ended(&mut *conn).await? {
            let mut tx = conn.begin().await?;
            repo::apps::volume_delete_ended(&mut *tx, disk, succeeded).await?;
            repo::databases::mark_handled(&mut *tx, &[operation]).await?;
            tx.commit().await?;
        }
    }
    for (disk, node) in repo::apps::volumes_due(&mut *conn, AT_ONCE).await? {
        let mut tx = conn.begin().await?;
        repo::fleet::lock_nodes(&mut tx, &[node]).await?;
        if !repo::apps::volume_deleting(&mut *tx, disk).await? {
            continue;
        }
        let (what, whose) = (json!({ "volume_id": disk }), Actor::system());
        let told = repo::databases::insert_operation(
            &mut tx,
            node,
            None,
            Some(disk),
            "volume.delete",
            &what,
            &whose,
            DEADLINE_S,
        )
        .await?;
        if told {
            effects.bumped.extend(repo::fleet::bump_generations(&mut tx, &[node], false).await?);
        }
        tx.commit().await?;
    }
    Ok(())
}
