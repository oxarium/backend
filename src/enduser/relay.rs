//! Moves `user.*` events from the Workspace DBs' `auth_private.outbox` to
//! the webhook queue (auth.md "Webhooks": "moved to the control plane
//! within seconds"), with [`crate::webhooks::outbox::relay_wsdb`]:
//!
//! - right after a change ([`relay_soon`]), so a webhook leaves within a
//!   second of the sign-in that caused it;
//! - and by one background task per replica ([`spawn`]) that sweeps every
//!   workspace with sign-in enabled whose Workspace DB is awake, a few at a
//!   time and a minute at most at each, backing off from databases that
//!   fail, and stops cleanly on shutdown. Every tenth sweep, the first
//!   included, it also deletes expired codes, sessions and failure rows
//!   there, and brings `auth.project_roles` (what the views filter by) up to
//!   date. It notes which of them answer, and between sweeps it tries those
//!   again that did not ([`crate::reach`]).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use tokio::sync::watch;
use uuid::Uuid;

use crate::enduser::{connect, schema, store};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::webhooks::outbox::{BATCH, OutboxTable, relay_wsdb};
use crate::wsdb::Conn;

/// Between sweeps.
const SWEEP_EVERY: Duration = Duration::from_secs(10);
/// Workspace DBs relayed at once.
const CONCURRENCY: usize = 4;
/// How long a sweep stays at one workspace at most. A database that hangs in the middle of a
/// statement, or whose server is gone, says nothing more, and there are others to go to.
const STAY: Duration = Duration::from_secs(60);
/// How long it moves events there. More of them is no failure: the next sweep goes on with the rest.
const MOVE_FOR: Duration = Duration::from_secs(30);
/// Workspaces listed per query.
const PAGE: i64 = 500;
/// Longest wait after repeated failures of one database.
const MAX_BACKOFF: Duration = Duration::from_secs(600);
/// How long a change waits for others before its relay runs.
const SOON: Duration = Duration::from_millis(300);
/// Every this many sweeps, expired rows are purged.
const PURGE_EVERY: u64 = 10;

/// Moves the workspace's events (all of them, a batch at a time).
pub async fn relay_workspace(state: &AppState, workspace_id: Uuid) -> AppResult<usize> {
    let mut conn = connect(state, workspace_id).await?;
    move_events(state, workspace_id, &mut conn, Duration::MAX).await
}

/// A batch at a time, until none is left or `time` is over.
async fn move_events(state: &AppState, workspace_id: Uuid, conn: &mut Conn, time: Duration) -> AppResult<usize> {
    let begun = Instant::now();
    let mut moved = 0;
    loop {
        let n = relay_wsdb(state, workspace_id, conn, OutboxTable::Auth).await?;
        moved += n;
        if n < BATCH as usize || begun.elapsed() >= time {
            return Ok(moved);
        }
    }
}

/// Relays the workspace's events shortly, without making the caller wait.
/// One relay for what a busy moment writes, not one per change; the sweep
/// picks up whatever this misses.
pub fn relay_soon(state: &AppState, workspace_id: Uuid) {
    {
        let mut relaying = state.enduser.relaying.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !relaying.insert(workspace_id) {
            return;
        }
    }
    let state = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(SOON).await;
        state.enduser.relaying.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&workspace_id);
        let relayed =
            crate::jobs::at_workspace("sign-in events", workspace_id, relay_workspace(&state, workspace_id)).await;
        if let Some(Err(err)) = relayed {
            tracing::debug!(workspace = %workspace_id, error = %err, "auth outbox relay failed; the sweep retries");
        }
    });
}

/// Failures of one workspace's relay: the next try waits 10 s × 2^n.
#[derive(Default)]
struct Backoff {
    failures: u32,
    until: Option<Instant>,
}

/// A sweep's visit to one workspace; returns how many rows moved. It moves events for `moving` and
/// takes `stay` at most in all: then the next workspace has its turn, and a connection that is in the
/// middle of a statement is closed.
pub async fn visit(
    state: &AppState,
    workspace_id: Uuid,
    purge: bool,
    moving: Duration,
    stay: Duration,
) -> AppResult<usize> {
    if let Ok(done) = tokio::time::timeout(stay, work(state, workspace_id, purge, moving)).await {
        return done;
    }
    tracing::warn!(workspace = %workspace_id, ?stay, "auth outbox relay: a workspace took too long; backing off");
    Err(AppError::database_unavailable())
}

/// Moves the workspace's events; with `purge` it also deletes what expired there and brings up to
/// date what the views filter by.
async fn work(state: &AppState, workspace_id: Uuid, purge: bool, moving: Duration) -> AppResult<usize> {
    let moved = {
        let mut conn = connect(state, workspace_id).await?;
        conn.close_when_cut();
        conn.answers(state);
        move_events(state, workspace_id, &mut conn, moving).await?
    };
    if purge {
        let roles = crate::repo::enduser::project_roles(&state.db, workspace_id).await?;
        let previews = crate::db::migrations::VIEWS_PROJECTS;
        let previews = matches!(
            crate::repo::enduser::workspace_database(&state.db, workspace_id, previews).await?,
            Some((_, _, true))
        );
        let production = crate::db::migrations::VIEWS_PRODUCTION;
        let production = matches!(
            crate::repo::enduser::workspace_database(&state.db, workspace_id, production).await?,
            Some((_, _, true))
        );
        let mut conn = connect(state, workspace_id).await?;
        conn.close_when_cut();
        store::purge_expired(&mut conn).await?;
        store::sync_project_roles(&mut conn, &roles, previews, production).await?;
        let ledgers = crate::db::migrations::PREVIEW_LEDGERS;
        if matches!(
            crate::repo::enduser::workspace_database(&state.db, workspace_id, ledgers).await?,
            Some((_, _, true))
        ) {
            let keep = crate::repo::billing::projects_with_previews(&state.db, workspace_id).await?;
            crate::billing::ledger::drop_preview_balances(&mut conn, &keep).await?;
        }
    }
    Ok(moved)
}

/// One sweep over the eligible workspaces; returns how many rows moved.
async fn sweep(
    state: &AppState,
    backoff: &mut HashMap<Uuid, Backoff>,
    purge: bool,
    stop: &watch::Receiver<bool>,
) -> usize {
    // The admin keys' reads of an hour that is over, also of a key that
    // stopped reading.
    crate::enduser::gotrue::admin::audit::flush_reads(state);
    let mut moved = 0;
    let mut after = None;
    loop {
        // A background turn for the sweep's own read of the control plane
        // (turns.rs), given back before the workspaces run four at once in
        // this task: a turn there would be a second one in the same task.
        let listed = {
            let _turn = state.turns.take("auth outbox relay").await;
            crate::repo::enduser::relay_targets(&state.db, schema::LATEST, after, PAGE).await
        };
        let page = match listed {
            Ok(page) => page,
            Err(err) => {
                tracing::warn!(error = %err, "auth outbox relay: listing workspaces failed");
                return moved;
            }
        };
        after = page.last().copied();
        let now = Instant::now();
        let due: Vec<Uuid> =
            page.iter().copied().filter(|ws| backoff.get(ws).and_then(|b| b.until).is_none_or(|t| t <= now)).collect();
        let results: Vec<(Uuid, AppResult<usize>)> = futures_util::stream::iter(due)
            .map(|ws| async move { (ws, visit(state, ws, purge, MOVE_FOR, STAY).await) })
            .buffer_unordered(CONCURRENCY)
            .collect()
            .await;
        for (ws, result) in results {
            match result {
                Ok(n) => {
                    moved += n;
                    backoff.remove(&ws);
                }
                Err(err) => {
                    let entry = backoff.entry(ws).or_default();
                    entry.failures = entry.failures.saturating_add(1);
                    let wait = SWEEP_EVERY.saturating_mul(1 << entry.failures.min(6)).min(MAX_BACKOFF);
                    entry.until = Some(Instant::now() + wait);
                    tracing::debug!(workspace = %ws, error = %err, ?wait, "auth outbox relay failed; backing off");
                }
            }
        }
        if (page.len() as i64) < PAGE || *stop.borrow() {
            break;
        }
    }
    // Forget workspaces that are gone (bounded memory).
    backoff.retain(|_, b| b.until.is_some_and(|t| t > Instant::now() - MAX_BACKOFF));
    moved
}

/// The relay task of this replica; it ends when `stop` turns true (after
/// the sweep in progress).
pub fn spawn(state: &AppState, mut stop: watch::Receiver<bool>) -> tokio::task::JoinHandle<()> {
    let state = state.clone();
    tokio::spawn(async move {
        let mut backoff = HashMap::new();
        let mut sweeps: u64 = 0;
        loop {
            if *stop.borrow() {
                return;
            }
            sweeps = sweeps.wrapping_add(1);
            let moved = sweep(&state, &mut backoff, sweeps % PURGE_EVERY == 1, &stop).await;
            if moved > 0 {
                tracing::debug!(moved, "auth outbox rows relayed");
            }
            // Within the pause, so that databases that do not answer hold up nobody's events.
            let again = tokio::time::timeout(SWEEP_EVERY, crate::reach::again(&state));
            tokio::select! {
                _ = async { tokio::join!(tokio::time::sleep(SWEEP_EVERY), again) } => {}
                _ = stop.wait_for(|s| *s) => return,
            }
        }
    })
}
