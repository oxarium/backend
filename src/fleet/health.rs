//! Node health from report age (healthy < 30 s, suspect < 2 min, down
//! after). Transitions into and out of `down` are audited (instance level,
//! actor `system`); `suspect` flapping is only logged, so a noisy network
//! cannot flood the audit log. Every replica runs this; the conditional
//! UPDATE makes each transition visible to exactly one of them.

use std::time::Duration;

use serde_json::json;

use crate::domain::NodeHealth;
use crate::error::AppResult;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

const INTERVAL: Duration = Duration::from_secs(5);

pub async fn run_once(state: &AppState) -> AppResult<usize> {
    let changes = repo::fleet::refresh_health(&state.db).await?;
    let mut reschedule = false;
    // HTTP routers stop sending requests to a node that is down, and start
    // again when it is back, without waiting for the controller.
    let mut routes = false;
    let audit = AuditCtx::system();
    let mut tx = state.db.begin().await?;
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
        }
    }
    if reschedule {
        repo::fleet::notify_scheduler(&mut tx).await?;
    }
    tx.commit().await?;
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
    let mut ticker = tokio::time::interval(INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if let Err(err) = run_once(&state).await {
            tracing::warn!(error = %err, "node health sweep failed");
        }
    }
}
