//! The background tasks of a running backend: `main.rs` starts them after
//! the listeners are bound, and `tests/pool.rs` starts the same set to count
//! the connections they keep.

use tokio::task::JoinHandle;

use crate::state::AppState;

pub struct Background {
    /// Aborted on shutdown.
    pub tasks: Vec<JoinHandle<()>>,
    /// The analytics worker, drained on shutdown (`analytics::shutdown`).
    pub analytics: JoinHandle<()>,
}

/// Starts every periodic task and worker. Not the listeners, and not the
/// end-user outbox relay (it stops with the listeners).
pub fn spawn(state: &AppState) -> Background {
    let mut tasks = vec![tokio::spawn(crate::jobs::run(state.clone()))];
    tasks.extend(crate::fleet::spawn_background(state));
    tasks.extend(crate::db::spawn_background(state));
    // Webhook attempts are leased: an attempt cut off by shutdown is retried
    // by another replica (or this one) after the lease.
    tasks.push(crate::webhooks::spawn_worker(state));
    // Imports are leased the same way: a job cut off here is taken over
    // after its lease and run again (migration.md).
    tasks.push(crate::imports::spawn_worker(state));
    tasks.extend(crate::apps::catalogue::spawn(state));
    tasks.extend(crate::releases::spawn(state));
    let analytics = crate::analytics::spawn_worker(state);
    tasks.extend(crate::mailer::spawn_worker(state));
    tasks.extend(crate::http::hold::spawn_signals(state.hold.clone()));
    tasks.extend(crate::alerts::spawn(state));
    tasks.push(crate::status::spawn(state));
    // Operator notices on Telegram (outbox, leased: any replica sends), only when a bot is set.
    if state.config.operator_telegram.is_some() {
        tasks.push(crate::platform::notify::spawn_worker(state));
    }
    Background { tasks, analytics }
}
