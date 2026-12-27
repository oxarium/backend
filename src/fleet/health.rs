//! Node health from report age (healthy < 20 s, suspect < 60 s, down
//! after; fleet-protocol.md "Node lifecycle"). Two guards keep a
//! control-plane problem from looking like dead nodes: nothing goes `down`
//! in the first 90 s of this process, nor in the 90 s after it stood still
//! (it, its database or its whole server), and not when more than half of three
//! or more nodes would go `down` in one sweep ("mass silence": the control
//! plane's own network or database). Transitions into and out of `down` are audited (instance level,
//! actor `system`); `suspect` flapping is only logged, so a noisy network
//! cannot flood the audit log. Every replica runs this; the conditional
//! UPDATE makes each transition visible to exactly one of them.

use std::time::Duration;

use serde_json::json;
use time::OffsetDateTime;

use crate::domain::NodeHealth;
use crate::error::AppResult;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

const INTERVAL: Duration = Duration::from_secs(5);
/// No node goes `down` this long after the first sweep, or the first one after a standstill.
const GRACE: time::Duration = time::Duration::seconds(90);
/// Longer than this without a sweep, and nobody took the reports of the nodes in that time either.
const STANDSTILL: time::Duration = time::Duration::seconds(20);

/// When the sweeps of this process came, by the database's clock.
#[derive(Default)]
pub struct Sweeps {
    last: Option<OffsetDateTime>,
    /// The first one, or the first after a standstill.
    since: Option<OffsetDateTime>,
}

impl Sweeps {
    /// Notes one at `now`. Whether the nodes have had their [`GRACE`] by then.
    fn graced(&mut self, now: OffsetDateTime) -> bool {
        if self.last.replace(now).is_none_or(|last| now - last > STANDSTILL) {
            self.since = Some(now);
        }
        self.since.is_some_and(|since| now - since >= GRACE)
    }
}

/// Whether a sweep may mark silent nodes `down`.
fn may_mark_down(graced: bool, reported: i64, newly_silent: i64) -> bool {
    graced && !(reported >= 3 && newly_silent * 2 > reported)
}

/// A sweep as after many that came in time.
pub async fn run_once(state: &AppState) -> AppResult<usize> {
    sweep(state, None).await
}

pub async fn sweep(state: &AppState, sweeps: Option<&mut Sweeps>) -> AppResult<usize> {
    // One connection for the whole sweep: sqlx returns a dropped connection in a task of its
    // own, so taking the pool again right away would open a second one.
    let mut conn = state.db.acquire().await?;
    let (reported, newly_silent, now) = repo::fleet::silence(&mut *conn).await?;
    let allow_down = may_mark_down(sweeps.is_none_or(|sweeps| sweeps.graced(now)), reported, newly_silent);
    if !allow_down && newly_silent > 0 {
        tracing::warn!(
            reported,
            silent = newly_silent,
            "nodes silent: not marked down (just started, stood still, or mass silence)"
        );
    }
    let changes = repo::fleet::refresh_health(&mut *conn, allow_down.then_some(now)).await?;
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
    let mut sweeps = Sweeps::default();
    let mut ticker = tokio::time::interval(INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let gate = crate::http::inflight::PassGate::default();
    loop {
        ticker.tick().await;
        let Some(turn) = gate.enter(&state, "node health sweep").await else { continue };
        let swept = sweep(&state, Some(&mut sweeps)).await;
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
    fn down_needs_a_grace_and_no_mass_silence() {
        assert!(may_mark_down(true, 6, 1));
        assert!(may_mark_down(true, 6, 3), "half is not more than half");
        assert!(!may_mark_down(true, 6, 4), "mass silence");
        assert!(may_mark_down(true, 2, 2), "fewer than three nodes: no mass rule");
        assert!(!may_mark_down(false, 6, 1), "no grace yet");
    }

    #[test]
    fn the_grace_begins_with_the_first_sweep_and_again_after_a_standstill() {
        let at = |second| OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(second);
        let mut sweeps = Sweeps::default();
        assert_eq!((0..).step_by(5).find(|second| sweeps.graced(at(*second))), Some(90));
        assert!(sweeps.graced(at(110)), "late, and no standstill");
        assert_eq!((131..).step_by(5).find(|second| sweeps.graced(at(*second))), Some(131 + 90));
    }
}
