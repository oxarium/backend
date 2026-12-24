//! The hold: a planned control-database restart without failed requests
//! (self-host.md "upgrade").
//!
//! `SIGUSR1` holds the API: new `/v1/` requests wait (at most
//! [`MAX_HOLD`]) while the running ones finish; once they have, the marker
//! file [`marker_path`] appears and the installer restarts Postgres.
//! `SIGUSR2` (or the deadline) lets the waiting requests through; their
//! connections are tested on acquire and reopened.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use tokio::sync::Notify;
use tokio::time::Instant;

/// The longest a request waits for a held database.
pub const MAX_HOLD: Duration = Duration::from_secs(15);
/// How long running requests get to finish before the marker appears anyway.
const DRAIN: Duration = Duration::from_secs(10);

#[derive(Clone, Default)]
pub struct Hold(Arc<Inner>);

#[derive(Default)]
struct Inner {
    until: std::sync::Mutex<Option<Instant>>,
    changed: Notify,
    running: AtomicUsize,
    /// When the database ping started failing (readiness).
    down_since: std::sync::Mutex<Option<Instant>>,
}

impl Hold {
    fn until(&self) -> Option<Instant> {
        *self.0.until.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Holds new requests for at most [`MAX_HOLD`].
    pub fn hold(&self) {
        *self.0.until.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now() + MAX_HOLD);
    }

    /// Lets the waiting requests through.
    pub fn release(&self) {
        *self.0.until.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.0.changed.notify_waiters();
    }

    pub fn held(&self) -> bool {
        self.until().is_some_and(|until| until > Instant::now())
    }

    /// Requests past the gate and not finished.
    pub fn running(&self) -> usize {
        self.0.running.load(Ordering::Acquire)
    }

    /// Waits while held (until released or the deadline).
    pub async fn wait(&self) {
        loop {
            let notified = self.0.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let deadline = match self.until() {
                Some(until) if until > Instant::now() => until,
                _ => return,
            };
            tokio::select! {
                () = &mut notified => {}
                () = tokio::time::sleep_until(deadline) => {}
            }
        }
    }

    /// True once no request runs (polled), false after `within`.
    pub async fn drained(&self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while self.running() > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    /// Records a readiness ping; while it fails, how long it has.
    pub fn note_ping(&self, ok: bool) -> Option<Duration> {
        let mut since = self.0.down_since.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if ok {
            *since = None;
            return None;
        }
        Some(since.get_or_insert_with(Instant::now).elapsed())
    }

    fn enter(&self) -> Running {
        self.0.running.fetch_add(1, Ordering::AcqRel);
        Running { _counted: Arc::new(Counted(self.clone())) }
    }
}

/// A request counted as running until the last copy is dropped: a write
/// that runs to its end after its client left keeps one
/// ([`crate::http::to_end`]), so a hold waits for the work, not the client.
#[derive(Clone)]
pub struct Running {
    _counted: Arc<Counted>,
}

struct Counted(Hold);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.0.running.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The gate in front of `/v1/`.
pub async fn gate(State(hold): State<Hold>, mut req: Request, next: Next) -> Response {
    if !req.uri().path().starts_with("/v1/") {
        return next.run(req).await;
    }
    hold.wait().await;
    let running = hold.enter();
    req.extensions_mut().insert(running.clone());
    let response = next.run(req).await;
    drop(running);
    response
}

/// `$RUNTIME_DIRECTORY/db-hold-ready` (systemd), else in the temp directory.
pub fn marker_path() -> PathBuf {
    let dir = std::env::var_os("RUNTIME_DIRECTORY").map_or_else(std::env::temp_dir, PathBuf::from);
    dir.join("db-hold-ready")
}

/// Answers `SIGUSR1` (hold, then the marker once drained) and `SIGUSR2`
/// (release). Ends with the runtime.
#[cfg(unix)]
pub fn spawn_signals(hold: Hold) -> Option<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let (mut usr1, mut usr2) = match (signal(SignalKind::user_defined1()), signal(SignalKind::user_defined2())) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return None,
    };
    Some(tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(()) = usr1.recv() => {
                    hold.hold();
                    tracing::info!("database hold: new API requests wait (at most 15 s)");
                    let hold = hold.clone();
                    tokio::spawn(async move {
                        let drained = hold.drained(DRAIN).await;
                        if !drained {
                            tracing::warn!(running = hold.running(), "database hold: requests still running");
                        }
                        if hold.held() && let Err(err) = std::fs::write(marker_path(), b"ready\n") {
                            tracing::warn!(error = %err, "database hold: marker not written");
                        }
                    });
                }
                Some(()) = usr2.recv() => {
                    hold.release();
                    let _ = std::fs::remove_file(marker_path());
                    tracing::info!("database hold released");
                }
                else => return,
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn requests_wait_while_held_and_go_on_release() {
        let hold = Hold::default();
        hold.hold();
        let waiter = tokio::spawn({
            let hold = hold.clone();
            async move {
                let started = Instant::now();
                hold.wait().await;
                started.elapsed()
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiter.is_finished(), "held");
        hold.release();
        let waited = waiter.await.unwrap();
        assert!(waited >= Duration::from_millis(100) && waited < MAX_HOLD, "{waited:?}");
        assert!(!hold.held());
    }

    #[tokio::test]
    async fn drained_counts_running_requests() {
        let hold = Hold::default();
        let running = hold.enter();
        assert!(!hold.drained(Duration::from_millis(50)).await);
        drop(running);
        assert!(hold.drained(Duration::from_millis(50)).await);
    }
}
