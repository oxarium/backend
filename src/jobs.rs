//! Periodic maintenance: expires approvals (with audit events), deletes dead
//! sessions and MFA tickets, expires temporary database logins, purges
//! deleted databases past retention, and trims in-memory caches and rate
//! limiters.

use std::time::Duration;

use crate::repo;
use crate::state::AppState;

const INTERVAL: Duration = Duration::from_secs(60);

pub async fn run_once(state: &AppState) {
    match repo::approvals::expire_due(&state.db, None).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(count = n, "expired pending approvals"),
        Err(err) => tracing::warn!(error = %err, "approval expiry sweep failed"),
    }
    if let Err(err) = repo::sessions::purge_expired(&state.db).await {
        tracing::warn!(error = %err, "session purge failed");
    }
    if let Err(err) = repo::mfa::purge_expired_tickets(&state.db).await {
        tracing::warn!(error = %err, "mfa ticket purge failed");
    }
    if let Err(err) = crate::service::console_signin::purge_expired(&state.db).await {
        tracing::warn!(error = %err, "console sign-in flow purge failed");
    }
    crate::db::maintenance(state).await;
    // Multi-server: only in cloud mode (a self-hosted install is one server).
    if state.config.cloud() {
        crate::fleet::autoscale::maintenance(state).await;
        crate::fleet::prefetch::maintenance(state).await;
    }
    crate::compute::maintenance(state).await;
    crate::enduser::maintenance(state).await;
    crate::webhooks::maintenance(state).await;
    crate::billing::jobs::maintenance(state).await;
    crate::analytics::maintenance(state).await;
    // Analytics erasures and purges to the shards (insights.md "Erasure tombstones").
    crate::analytics::erasure::tick(state).await;
    // Counts for the analytics_events meter: platform billing only.
    if state.config.platform.enabled {
        crate::analytics::meter::tick(state).await;
    }
    crate::analytics::retention::tick(state).await;
    crate::analytics::digest::tick(state).await;
    crate::service::analytics_delivery::tick(state).await;
    crate::imports::maintenance(state).await;
    // Specs again for agents that learned a field (before the preview logins, which wait for it).
    crate::db::controller::respec_learned(state).await;
    // Previews from before previews had a Workspace DB login of their own.
    crate::service::databases::preview_logins_tick(state).await;
    // Old passwords after a rotation: their time is up, or nothing runs with them any more.
    crate::service::databases::end_previous_passwords(state).await;
    crate::platform::maintenance(state).await;
    state.limits.prune();
    state.sessions.purge_expired();
    state.tokens.purge_expired();
    state.fleet.prune();
    // Workspaces past their deletion date, and data exports (leaving.md).
    crate::service::leaving::tick(state).await;
    // Workspace DB connections idle past IDLE_FOR, and pools nobody uses (wsdb.rs).
    state.wsdb.prune();
}

/// Runs maintenance forever; the caller aborts the task on shutdown.
pub async fn run(state: AppState) {
    let mut ticker = tokio::time::interval(INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let gate = crate::http::inflight::PassGate::default();
    loop {
        ticker.tick().await;
        if gate.defer(&state.db, "maintenance deferred") {
            continue;
        }
        run_once(&state).await;
    }
}
