//! Node health from report age (healthy < 20 s, suspect < 60 s, down
//! after; fleet-protocol.md "Node lifecycle"). Two guards keep a
//! control-plane problem from looking like dead nodes: nothing goes `down`
//! in the first 90 s of this process, and not when more than half of three
//! or more nodes would go `down` in one sweep ("mass silence": the control
//! plane's own network or database). Transitions into and out of `down` are audited (instance level,
//! actor `system`); `suspect` flapping is only logged, so a noisy network
//! cannot flood the audit log. Every replica runs this; the conditional
//! UPDATE makes each transition visible to exactly one of them.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::domain::NodeHealth;
use crate::error::AppResult;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

const INTERVAL: Duration = Duration::from_secs(5);
/// No node goes `down` this long after the sweep loop starts.
const STARTUP_GRACE: Duration = Duration::from_secs(90);

/// When [`run`] started (unset in tests, which call [`run_once`]).
static STARTED: OnceLock<Instant> = OnceLock::new();

/// Whether this sweep may mark silent nodes `down`.
fn may_mark_down(started: Option<Instant>, reported: i64, newly_silent: i64) -> bool {
    if started.is_some_and(|at| at.elapsed() < STARTUP_GRACE) {
        return false;
    }
    !(reported >= 3 && newly_silent * 2 > reported)
}

pub async fn run_once(state: &AppState) -> AppResult<usize> {
    // One connection for the whole sweep: sqlx returns a dropped connection in a task of its
    // own, so taking the pool again right away would open a second one.
    let mut conn = state.db.acquire().await?;
    let (reported, newly_silent) = repo::fleet::silence(&mut *conn).await?;
    let allow_down = may_mark_down(STARTED.get().copied(), reported, newly_silent);
    if !allow_down && newly_silent > 0 {
        tracing::warn!(
            reported,
            silent = newly_silent,
            "nodes silent: not marked down (startup grace or mass silence)"
        );
    }
    let changes = repo::fleet::refresh_health(&mut *conn, allow_down).await?;
    let mut reschedule = false;
    // HTTP routers stop sending requests to a node that is down, and start
    // again when it is back, without waiting for the controller.
    let mut routes = false;
    let audit = AuditCtx::system();
    let mut tx = sqlx::Connection::begin(&mut *conn).await?;
    for change in &changes {
        tracing::info!(node_id = %change.id, hostname = %change.hostname, from = %change.old, to = %change.new,
            "node health changed");
        // A service whose only instances are on a `suspect` node is sent as
        // `releasing`, so that transition changes the snapshot as well.
        if [change.new, change.old].iter().any(|h| matches!(h, NodeHealth::Down | NodeHealth::Suspect)) {
            routes = state.config.compute.enabled();
        }
        if change.new == NodeHealth::Down || change.old == NodeHealth::Down {
            reschedule = true;
            repo::audit::insert(
                &mut *tx,
                &audit
                    .event(None, "node.health_changed")
                    .resource(Resource::new("node", change.id, &change.hostname))
                    .meta(json!({ "from": change.old, "to": change.new })),
            )
            .await?;
            // Operators hear of it (platform-billing.md "Operator notifications").
            crate::platform::notify::node_health(&mut tx, change.id, &change.hostname, change.new == NodeHealth::Down)
                .await?;
        }
    }
    if reschedule {
        repo::fleet::notify_scheduler(&mut tx).await?;
    }
    tx.commit().await?;
    conn.done();
    if reschedule {
        state.fleet.kick_scheduler();
    }
    if routes {
        crate::compute::routes::changed(state).await;
    }
    Ok(changes.len())
}

/// Runs forever; the caller aborts the task on shutdown.
pub async fn run(state: AppState) {
    let _ = STARTED.set(Instant::now());
    let mut ticker = tokio::time::interval(INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let gate = crate::http::inflight::PassGate::default();
    loop {
        ticker.tick().await;
        let Some(turn) = gate.enter(&state, "node health sweep").await else { continue };
        let swept = run_once(&state).await;
        drop(turn);
        match swept {
            Err(err) if crate::http::inflight::starved(&err, "node health sweep") => {}
            Err(err) => tracing::warn!(error = %err, "node health sweep failed"),
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn down_needs_time_since_start_and_no_mass_silence() {
        let old = Instant::now().checked_sub(Duration::from_secs(120));
        assert!(may_mark_down(None, 6, 1));
        assert!(may_mark_down(old, 6, 3), "half is not more than half");
        assert!(!may_mark_down(old, 6, 4), "mass silence");
        assert!(may_mark_down(old, 2, 2), "fewer than three nodes: no mass rule");
        assert!(!may_mark_down(Some(Instant::now()), 6, 1), "startup grace");
    }
}
