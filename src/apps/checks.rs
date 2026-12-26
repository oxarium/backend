//! Once a month a server reads everything that the newest backup of an app needs, to see whether it is still there
//! (contract app-backups.md "Once a month"). That takes hours when there is much, and nobody waits for it: a check
//! runs beside the backups and the restores of its server.
//!
//! What is damaged is not mended where it is: the next backups would lean on it, because they send only what is new.
//! So its set ends. The app has none of the last night then, and gets another set with everything in it at once.

use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use super::backups;
use crate::db::storage;
use crate::domain::Actor;
use crate::error::AppResult;
use crate::fleet::{DISKS_SINCE, agent_knows};
use crate::repo;
use crate::repo::app_backups::{Ended, Place};
use crate::repo::audit::Resource;
use crate::service::AuditCtx;
use crate::state::AppState;

pub const CHECK: &str = "disks.check";

/// So often in a month one is tried that comes to no end.
const TRIES: i64 = 3;

/// Tells a server to read a backup for which it is time, if it answers and is at no other one. The caller holds it.
/// `true`: it has something new to do.
pub async fn next(conn: &mut PgConnection, state: &AppState, node: Uuid) -> AppResult<bool> {
    let Some(storage) = storage::of(&mut *conn, state).await? else { return Ok(false) };
    let agent = repo::app_backups::idle(&mut *conn, node, &[CHECK]).await?;
    if !agent_knows(agent.as_deref(), DISKS_SINCE) {
        return Ok(false);
    }
    let place = Place::of(storage);
    let Some(set) = repo::app_backups::to_check(&mut *conn, node, &place, TRIES).await? else { return Ok(false) };
    let params = json!({ "set_id": set, "newest": true });
    let (id, by) = (Uuid::now_v7(), Actor::system());
    Ok(repo::app_backups::insert_operation(&mut *conn, id, node, CHECK, &params, &by, backups::DEADLINE_S).await?)
}

/// What an agent has found (contract app-backups.md "Server agent").
#[derive(Debug, Deserialize)]
struct Found {
    bytes_read: Option<i64>,
    /// The first places, each with its `object`.
    damaged: Vec<Value>,
}

/// None: it came to no end, and nobody knows.
fn found(ended: &Ended) -> Option<Found> {
    if ended.succeeded {
        let found = ended.result.as_ref().map(Found::deserialize);
        if !matches!(found, Some(Ok(_))) {
            tracing::warn!(operation_id = %ended.id, ?found, "the agent's answer to a check cannot be read");
        }
        return found?.ok();
    }
    let why = ended.why();
    let (word, text) = why.split_once(": ").unwrap_or((why, ""));
    // A backup without its list, or a set without a backup, is as damaged as one can be.
    let is_damage = matches!(word, "damaged" | "wrong_key" | "no_backup");
    is_damage.then(|| Found { bytes_read: None, damaged: vec![json!({ "problem": word, "problem_detail": text })] })
}

/// What came of a check. The caller holds the server.
pub async fn settle(conn: &mut PgConnection, state: &AppState, ended: &Ended) -> AppResult<()> {
    let Some(Found { bytes_read, damaged }) = found(ended) else { return Ok(()) };
    let sets = repo::app_backups::sets(&mut *conn, ended.set_id.as_slice()).await?;
    let Some(set) = sets.into_iter().next() else { return Ok(()) };
    let is_damaged = !damaged.is_empty();
    let damaged = Value::from(damaged);
    repo::app_backups::checked(&mut *conn, set.id, bytes_read, is_damaged.then_some(&damaged)).await?;
    if !is_damaged {
        return Ok(());
    }
    if let Some(app) = repo::app_backups::app(&mut *conn, set.environment_id).await? {
        let audit = AuditCtx::system();
        let event = audit
            .event(Some(app.workspace_id), "app.backup_damaged")
            .resource(Resource::new("app_backup_set", set.id, &app.project_name))
            .project(app.project_id)
            .meta(json!({ "environment_id": app.environment_id, "damaged": damaged }));
        repo::audit::insert(&mut *conn, &event).await?;
    }
    backups::end(conn, state, &set).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ended(succeeded: bool, message: Option<&str>, result: Value) -> Ended {
        let (kind, message) = (CHECK.to_owned(), message.map(ToOwned::to_owned));
        Ended { id: Uuid::nil(), kind, set_id: None, succeeded, message, result: Some(result) }
    }

    #[test]
    fn a_check_that_comes_to_no_end_says_nothing() {
        for why in ["storage_unreachable: no answer", "interrupted", "deadline exceeded", "node removed", "moved: x"] {
            assert!(found(&ended(false, Some(why), Value::Null)).is_none(), "{why}");
        }
        for odd in [Value::Null, json!({}), json!({ "damaged": 3 })] {
            assert!(found(&ended(true, None, odd)).is_none());
        }
    }

    #[test]
    fn a_backup_without_its_list_is_damaged() {
        let good = found(&ended(true, None, json!({ "blocks": 2, "bytes_read": 700, "damaged": [] }))).unwrap();
        assert_eq!((good.bytes_read, good.damaged.len()), (Some(700), 0));
        for why in ["damaged: lists/x is damaged at byte 52", "wrong_key: another key", "no_backup: there is none"] {
            let found = found(&ended(false, Some(why), Value::Null)).unwrap();
            let (word, text) = why.split_once(": ").unwrap();
            assert_eq!(found.damaged, [json!({ "problem": word, "problem_detail": text })]);
        }
    }
}
