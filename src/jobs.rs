//! Periodic maintenance: expires approvals (with audit events), deletes dead
//! sessions and MFA tickets, expires temporary database logins, purges
//! deleted databases past retention, and trims in-memory caches and rate
//! limiters.

use std::time::Duration;

use crate::repo;
use crate::state::AppState;

const INTERVAL: Duration = Duration::from_secs(60);

pub async fn run_once(state: &AppState) {
    // Every step in a background turn of its own (`turns.rs`); a step that talks to another
    // server gives it back there (`turns::outside`) and finishes without one.
    step(state, async {
        match repo::approvals::expire_due(&state.db, None).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(count = n, "expired pending approvals"),
            Err(err) => tracing::warn!(error = %err, "approval expiry sweep failed"),
        }
    })
    .await;
    step(state, async {
        if let Err(err) = repo::sessions::purge_expired(&state.db).await {
            tracing::warn!(error = %err, "session purge failed");
        }
    })
    .await;
    step(state, async {
        if let Err(err) = repo::mfa::purge_expired_tickets(&state.db).await {
            tracing::warn!(error = %err, "mfa ticket purge failed");
        }
    })
    .await;
    step(state, async {
        if let Err(err) = crate::service::console_signin::purge_expired(&state.db).await {
            tracing::warn!(error = %err, "console sign-in flow purge failed");
        }
    })
    .await;
    step(state, crate::db::maintenance(state)).await;
    // Multi-server: only in cloud mode (a self-hosted install is one server).
    if state.config.cloud() {
        step(state, crate::fleet::autoscale::maintenance(state)).await;
        step(state, crate::fleet::prefetch::maintenance(state)).await;
    }
    step(state, crate::compute::maintenance(state)).await;
    step(state, crate::enduser::maintenance(state)).await;
    step(state, crate::webhooks::maintenance(state)).await;
    step(state, crate::billing::jobs::maintenance(state)).await;
    step(state, crate::analytics::maintenance(state)).await;
    // Analytics erasures and purges to the shards (insights.md "Erasure tombstones").
    step(state, crate::analytics::erasure::tick(state)).await;
    // Counts for the analytics_events meter: platform billing only.
    if state.config.platform.enabled {
        step(state, crate::analytics::meter::tick(state)).await;
    }
    step(state, crate::analytics::retention::tick(state)).await;
    step(state, crate::analytics::digest::tick(state)).await;
    step(state, crate::service::analytics_delivery::tick(state)).await;
    step(state, crate::imports::maintenance(state)).await;
    // Specs again for agents that learned a field (before the preview logins, which wait for it).
    step(state, crate::db::controller::respec_learned(state)).await;
    // Previews from before previews had a Workspace DB login of their own.
    step(state, crate::service::databases::preview_logins_tick(state)).await;
    // Old passwords after a rotation: their time is up, or nothing runs with them any more.
    step(state, crate::service::databases::end_previous_passwords(state)).await;
    step(state, crate::platform::maintenance(state)).await;
    state.limits.prune();
    state.sessions.purge_expired();
    state.tokens.purge_expired();
    state.fleet.prune();
    // Workspaces past their deletion date, and data exports (leaving.md).
    step(state, crate::service::leaving::tick(state)).await;
    // Workspace DB connections idle past IDLE_FOR, and pools nobody uses (wsdb.rs).
    state.wsdb.prune();
}

/// Runs `work` in a background turn of its own.
async fn step(state: &AppState, work: impl std::future::Future<Output = ()>) {
    let _turn = state.turns.take().await;
    work.await;
}

/// Runs maintenance forever; the caller aborts the task on shutdown.
pub async fn run(state: AppState) {
    let mut ticker = tokio::time::interval(INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let gate = crate::http::inflight::PassGate::default();
    loop {
        ticker.tick().await;
        // Deferred while requests hold every connection; the steps take their turns one by one.
        if gate.defer(&state.db, "maintenance deferred") {
            continue;
        }
        run_once(&state).await;
    }
}
