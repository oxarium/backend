//! Periodic maintenance: expires approvals (with audit events), deletes dead
//! sessions and MFA tickets, expires temporary database logins, purges
//! deleted databases past retention, and trims in-memory caches and rate
//! limiters. A Workspace DB that hangs ends what a step does at its workspace;
//! the other workspaces and the steps after it have their turn
//! ([`at_workspace`]).

use std::cell::RefCell;
use std::collections::HashSet;
use std::time::Duration;

use uuid::Uuid;

use crate::repo;
use crate::state::AppState;
use crate::wsdb;

const INTERVAL: Duration = Duration::from_secs(60);
/// The first pass after a start, when it had to give way: the start itself takes every connection for
/// a moment, and what is due (the certificate of a server's new name) does not wait a minute for that.
const FIRST_AGAIN: Duration = Duration::from_secs(1);

tokio::task_local! {
    /// The pass in progress.
    static PASS: Pass;
}

struct Pass {
    /// How long a step waits for one answer of a Workspace DB.
    within: Duration,
    /// The workspaces whose database gave none: the rest of the pass leaves them alone.
    silent: RefCell<HashSet<Uuid>>,
}

pub async fn run_once(state: &AppState) {
    run_within(state, wsdb::ANSWER_WITHIN).await;
}

/// [`run_once`], waiting `within` that time for each answer of a Workspace DB.
pub async fn run_within(state: &AppState, within: Duration) {
    crate::pool::seldom(PASS.scope(Pass { within, silent: RefCell::default() }, steps(state))).await;
}

/// What a background step does at one workspace. `None`: its database gave no answer in time. The
/// work ended there and a line in the log says so, now or earlier in this pass.
pub fn at_workspace<F: std::future::Future>(
    step: &'static str,
    workspace_id: Uuid,
    work: F,
) -> impl std::future::Future<Output = Option<F::Output>> {
    // On the heap: by value, each call around the work holds it once or twice more, all of them on the
    // one stack of the pass. A stack that is too small ends the whole process.
    let work = Box::pin(work);
    async move {
        if PASS.try_with(|pass| pass.silent.borrow().contains(&workspace_id)).unwrap_or(false) {
            return None;
        }
        let within = PASS.try_with(|pass| pass.within).unwrap_or(wsdb::ANSWER_WITHIN);
        let done = wsdb::answered_within(within, work).await;
        if done.is_none() {
            let _ = PASS.try_with(|pass| pass.silent.borrow_mut().insert(workspace_id));
            tracing::warn!(workspace = %workspace_id, step, ?within, "step cut short: the workspace's database gave no answer");
        }
        done
    }
}

async fn steps(state: &AppState) {
    // Every step in a background turn of its own (`turns.rs`); a step that talks to another
    // server gives it back there (`turns::outside`) and finishes without one.
    step(state, "approval expiry", async {
        match repo::approvals::expire_due(&state.db, None).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(count = n, "expired pending approvals"),
            Err(err) => tracing::warn!(error = %err, "approval expiry sweep failed"),
        }
    })
    .await;
    step(state, "session purge", async {
        if let Err(err) = repo::sessions::purge_expired(&state.db).await {
            tracing::warn!(error = %err, "session purge failed");
        }
    })
    .await;
    step(state, "mfa ticket purge", async {
        if let Err(err) = repo::mfa::purge_expired_tickets(&state.db).await {
            tracing::warn!(error = %err, "mfa ticket purge failed");
        }
    })
    .await;
    step(state, "console sign-in purge", async {
        if let Err(err) = crate::service::console_signin::purge_expired(&state.db).await {
            tracing::warn!(error = %err, "console sign-in flow purge failed");
        }
    })
    .await;
    step(state, "db::maintenance", crate::db::maintenance(state)).await;
    step(state, "data_workload::maintenance", crate::service::data_workload::maintenance(state)).await;
    // Multi-server: only in cloud mode (a self-hosted install is one server).
    if state.config.cloud() {
        step(state, "fleet::autoscale::maintenance", crate::fleet::autoscale::maintenance(state)).await;
        step(state, "fleet::prefetch::maintenance", crate::fleet::prefetch::maintenance(state)).await;
    }
    step(state, "compute::maintenance", crate::compute::maintenance(state)).await;
    step(state, "enduser::maintenance", crate::enduser::maintenance(state)).await;
    step(state, "webhooks::maintenance", crate::webhooks::maintenance(state)).await;
    step(state, "billing::jobs::maintenance", crate::billing::jobs::maintenance(state)).await;
    step(state, "analytics::maintenance", crate::analytics::maintenance(state)).await;
    // Analytics erasures and purges to the shards (insights.md "Erasure tombstones").
    step(state, "analytics::erasure::tick", crate::analytics::erasure::tick(state)).await;
    // Counts for the analytics_events meter: platform billing only.
    if state.config.platform.enabled {
        step(state, "analytics::meter::tick", crate::analytics::meter::tick(state)).await;
    }
    step(state, "analytics::retention::tick", crate::analytics::retention::tick(state)).await;
    step(state, "analytics::digest::tick", crate::analytics::digest::tick(state)).await;
    step(state, "service::analytics_delivery::tick", crate::service::analytics_delivery::tick(state)).await;
    step(state, "imports::maintenance", crate::imports::maintenance(state)).await;
    // Specs again for agents that learned a field (before the preview logins, which wait for it).
    step(state, "db::controller::respec_learned", crate::db::controller::respec_learned(state)).await;
    // Previews from before previews had a Workspace DB login of their own.
    step(state, "service::databases::preview_logins_tick", crate::service::databases::preview_logins_tick(state)).await;
    // Old passwords after a rotation: their time is up, or nothing runs with them any more.
    step(state, "service::databases::end_previous_passwords", crate::service::databases::end_previous_passwords(state))
        .await;
    step(state, "platform::maintenance", crate::platform::maintenance(state)).await;
    // A bucket that came later or changed, or a server recovered elsewhere (its databases stop archiving).
    step(state, "db::storage::follow", crate::db::storage::follow(state)).await;
    step(state, "db::storage::clear_left", crate::db::storage::clear_left(state)).await;
    step(state, "apps::backups::tick", crate::apps::backups::tick(state)).await;
    state.limits.prune();
    state.apps.catalogue.forget_unused(crate::apps::catalogue::UNUSED);
    state.sessions.purge_expired();
    state.tokens.purge_expired();
    state.fleet.prune();
    // Workspaces past their deletion date, and data exports (leaving.md).
    step(state, "service::leaving::tick", crate::service::leaving::tick(state)).await;
    // Workspace DB connections idle past IDLE_FOR, and pools nobody uses (wsdb.rs).
    state.wsdb.prune();
}

/// Runs `work` in a background turn of its own.
fn step(
    state: &AppState,
    name: &'static str,
    work: impl std::future::Future<Output = ()>,
) -> impl std::future::Future<Output = ()> {
    // On the heap, as in [`at_workspace`]: the pass has all its steps on one stack.
    let work = Box::pin(work);
    async move {
        let _turn = state.turns.take(name).await;
        work.await;
    }
}

/// Runs maintenance forever; the caller aborts the task on shutdown.
pub async fn run(state: AppState) {
    let mut ticker = tokio::time::interval(INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let gate = crate::http::inflight::PassGate::default();
    let mut first = true;
    loop {
        ticker.tick().await;
        // Deferred while requests hold every connection; the steps take their turns one by one.
        if gate.defer(&state.db, "maintenance deferred") {
            if first {
                ticker.reset_after(FIRST_AGAIN);
            }
            continue;
        }
        first = false;
        run_once(&state).await;
    }
}
