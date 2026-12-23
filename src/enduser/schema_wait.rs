//! Requests that wait for a workspace's pending sign-in schema (auth.md
//! "Workspace DB changes"): an update with a schema change must not fail
//! sign-ins. A request waits up to [`WAIT`] for the migrations instead of
//! answering `503` at once. One look every [`LOOK`] per workspace serves all
//! of its waiting requests, at most [`MAX_WAITING`] wait, and none holds a
//! pool connection while it waits.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::watch;
use uuid::Uuid;

use crate::state::AppState;

/// How long one request waits.
pub const WAIT: Duration = Duration::from_secs(10);
/// How often the workspace's one look asks whether the schema is there.
pub const LOOK: Duration = Duration::from_millis(250);
/// Requests that may wait per workspace; the next one answers at once.
pub const MAX_WAITING: usize = 200;

struct Wait {
    ready: watch::Receiver<bool>,
    waiting: Arc<AtomicUsize>,
}

/// The waits of this replica, per workspace.
#[derive(Default)]
pub struct SchemaWaits {
    /// Per workspace and the migration waited for.
    waits: std::sync::Mutex<HashMap<(Uuid, &'static str), Wait>>,
}

/// One waiting request; leaving the wait counts it out.
struct Waiting(Arc<AtomicUsize>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl SchemaWaits {
    /// Waits until the workspace's Workspace DB has the sign-in schema the
    /// code needs. `false`: not within [`WAIT`], or too many wait already.
    pub async fn wait(&self, state: &AppState, workspace_id: Uuid) -> bool {
        self.wait_for(state, workspace_id, super::schema::LATEST).await
    }

    /// [`Self::wait`] for another system migration of the Workspace DB (one
    /// that the same update applies after the sign-in schema, as billing's).
    pub async fn wait_for(&self, state: &AppState, workspace_id: Uuid, migration: &'static str) -> bool {
        let (mut ready, waiting) = {
            let mut waits = self.waits.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let wait = waits.entry((workspace_id, migration)).or_insert_with(|| {
                let (tx, rx) = watch::channel(false);
                let waiting = Arc::new(AtomicUsize::new(0));
                tokio::spawn(look(state.clone(), workspace_id, migration, tx, waiting.clone()));
                Wait { ready: rx, waiting }
            });
            if wait.waiting.fetch_add(1, Ordering::AcqRel) >= MAX_WAITING {
                wait.waiting.fetch_sub(1, Ordering::AcqRel);
                return false;
            }
            (wait.ready.clone(), Waiting(wait.waiting.clone()))
        };
        let answer = tokio::time::timeout(WAIT, ready.wait_for(|r| *r)).await;
        drop(waiting);
        matches!(answer, Ok(Ok(_)))
    }

    fn done(&self, workspace_id: Uuid, migration: &'static str) {
        self.waits.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&(workspace_id, migration));
    }
}

/// The workspace's one look: every [`LOOK`] until the schema is there, or
/// until nobody waits any more after the first [`WAIT`]; then the next
/// request starts a new one.
async fn look(
    state: AppState,
    workspace_id: Uuid,
    migration: &'static str,
    ready: watch::Sender<bool>,
    waiting: Arc<AtomicUsize>,
) {
    let started = tokio::time::Instant::now();
    while started.elapsed() < WAIT || waiting.load(Ordering::Acquire) > 0 {
        tokio::time::sleep(LOOK).await;
        let found = crate::repo::enduser::workspace_database(&state.db, workspace_id, migration).await;
        if let Ok(Some((_, status, true))) = found
            && status == "ready"
        {
            ready.send_replace(true);
            break;
        }
    }
    state.enduser.schema_waits.done(workspace_id, migration);
}
