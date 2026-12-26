//! Caps the requests in flight per listener (public API, agent listener).
//!
//! A request that finds its listener's cap full is answered at once with
//! `503 overloaded` and a jittered `Retry-After`, instead of queueing. When
//! Postgres stalls, every request waits for a pool connection; without a cap
//! those waiting requests (and their buffers) pile up without bound and memory
//! grows with the backlog. Long-polls give their slot back while they wait
//! ([`Slot::release`]) and take one again when they have work to do
//! ([`Slot::reacquire`]). Of the requests that only read, those under the
//! listener's prefix count (`/v1/` on the API, `/agent/v1/` on the agent
//! listener): probes and the dashboard's static files are served regardless.
//! One that may bring a body counts wherever it goes (webhooks).
//!
//! A request that found no pool connection within the acquire timeout is
//! answered `503 overloaded` too, unless it had already recorded a change:
//! every control-plane mutation writes its audit event in its own
//! transaction ([`note_change_recorded`]), so a request without one has
//! committed nothing and is safe to send again. One that had (a pool timeout
//! after its commit) stays `500`: the contract lets clients retry `503`s.
//! Agents treat every `5xx` alike (fleet-protocol.md: backoff, `Retry-After`
//! as the floor), so the agent listener answers all of them `503 overloaded`.
//!
//! A slot is given back when the answer is made. What a large one holds until
//! its client has taken it is counted beside ([`InFlight::with_answers`]). So is
//! a long body of somebody who is signed in, and its request has no slot while
//! the body is on its way ([`crate::http::uploads`]).

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::error::{AppError, AppResult, PoolExhausted};
use crate::http::answers::{Answers, Place};

/// How long a long-poll that woke up may wait for a slot before it is shed.
const REACQUIRE_WAIT: Duration = Duration::from_secs(10);
/// Shed requests are summarized in the log at most this often.
const LOG_EVERY: Duration = Duration::from_secs(10);

/// A listener's limits.
#[derive(Clone, Debug)]
pub struct InFlight(Arc<Limits>);

#[derive(Clone, Debug)]
struct Limits {
    name: &'static str,
    prefix: &'static str,
    limit: usize,
    semaphore: Arc<Semaphore>,
    reacquire_wait: Duration,
    /// Pool timeouts of unsafe requests become `503 overloaded` too.
    retryable_writes: bool,
    answers: Option<Answers>,
}

impl InFlight {
    /// Caps requests whose path starts with `prefix`, and all that may bring a body, at `limit`.
    pub fn new(name: &'static str, prefix: &'static str, limit: usize) -> Self {
        Self(Arc::new(Limits {
            name,
            prefix,
            limit,
            semaphore: Arc::new(Semaphore::new(limit)),
            reacquire_wait: REACQUIRE_WAIT,
            retryable_writes: false,
            answers: None,
        }))
    }

    /// For clients that retry every `5xx` the same way (node agents).
    pub fn with_retryable_writes(mut self) -> Self {
        Arc::make_mut(&mut self.0).retryable_writes = true;
        self
    }

    /// Counts the listener's large answers in `answers`.
    pub fn with_answers(mut self, answers: Answers) -> Self {
        Arc::make_mut(&mut self.0).answers = Some(answers);
        self
    }

    pub fn with_reacquire_wait(mut self, wait: Duration) -> Self {
        Arc::make_mut(&mut self.0).reacquire_wait = wait;
        self
    }

    /// Requests holding a slot now.
    pub fn in_flight(&self) -> usize {
        self.0.limit.saturating_sub(self.0.semaphore.available_permits())
    }
}

/// The slot a request holds, as a request extension.
#[derive(Clone, Debug)]
pub struct Slot(Arc<Held>);

#[derive(Debug)]
struct Held {
    permit: Mutex<Option<OwnedSemaphorePermit>>,
    limiter: InFlight,
    person: OnceLock<Uuid>,
    /// Of its long body.
    body: OnceLock<Place>,
}

impl Slot {
    fn new(permit: OwnedSemaphorePermit, limiter: InFlight) -> Self {
        let permit = Mutex::new(Some(permit));
        Self(Arc::new(Held { permit, limiter, person: OnceLock::new(), body: OnceLock::new() }))
    }

    /// Notes who the request is from, once that is known: a large answer counts among that person's.
    pub fn note_person(&self, person: Uuid) {
        let _ = self.0.person.set(person);
    }

    /// Who the request is from, once that is known.
    pub fn person(&self) -> Option<Uuid> {
        self.0.person.get().copied()
    }

    /// Where its listener counts what is large, if it does.
    pub fn answers(&self) -> Option<&Answers> {
        self.0.limiter.0.answers.as_ref()
    }

    /// Keeps the place of the request's body: what the body was parsed into lives until the answer is made.
    pub fn keep(&self, body: Place) {
        let _ = self.0.body.set(body);
    }

    fn permit(&self) -> MutexGuard<'_, Option<OwnedSemaphorePermit>> {
        match self.0.permit.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Gives the slot back (a long-poll about to wait).
    pub fn release(&self) {
        drop(self.permit().take());
    }

    /// Takes a slot again (a long-poll that has work to do), waiting at most
    /// [`REACQUIRE_WAIT`]: a woken long-poll was already admitted, so it queues
    /// briefly instead of being turned away at once.
    pub async fn reacquire(&self) -> AppResult<()> {
        if self.permit().is_some() {
            return Ok(());
        }
        let limits = &self.0.limiter.0;
        let acquired = tokio::time::timeout(limits.reacquire_wait, limits.semaphore.clone().acquire_owned()).await;
        match acquired {
            Ok(Ok(permit)) => {
                *self.permit() = Some(permit);
                Ok(())
            }
            _ => {
                note_shed(limits.name);
                Err(AppError::overloaded())
            }
        }
    }
}

impl InFlight {
    fn exempt(&self, req: &Request) -> bool {
        let path = req.uri().path();
        matches!(path, "/healthz" | "/readyz") || (req.method().is_safe() && !path.starts_with(self.0.prefix))
    }
}

/// A write that names an `Idempotency-Key` can be sent again without doing
/// its work twice, so a pool timeout is `503` with `Retry-After` for it too.
pub fn is_keyed(headers: &http::HeaderMap) -> bool {
    headers.contains_key("idempotency-key")
}

tokio::task_local! {
    /// Set once the current request has written an audit event (see the
    /// module docs).
    static CHANGE_RECORDED: Arc<AtomicBool>;
}

/// Marks the current request as having recorded a change (its transaction
/// may commit): a pool timeout after this stays `500`. Called by the audit
/// log for every event it writes; a no-op outside a request.
pub fn note_change_recorded() {
    let _ = CHANGE_RECORDED.try_with(|recorded| recorded.store(true, Ordering::Relaxed));
}

/// `work` marking the current request's change, wherever it runs (a task of
/// its own does not see the request's task-locals).
pub fn carried<F: std::future::Future>(work: F) -> impl std::future::Future<Output = F::Output> {
    let recorded = CHANGE_RECORDED.try_with(Clone::clone).ok();
    async move {
        match recorded {
            Some(recorded) => CHANGE_RECORDED.scope(recorded, work).await,
            None => work.await,
        }
    }
}

/// Runs a request and reports whether it recorded a change.
async fn run_tracked(req: Request, next: Next) -> (Response, bool) {
    let recorded = Arc::new(AtomicBool::new(false));
    let response = CHANGE_RECORDED.scope(recorded.clone(), next.run(req)).await;
    (response, recorded.load(Ordering::Relaxed))
}

/// For listeners without an in-flight limit (the workspace hosts): a pool
/// timeout of a request that is safe to send again is `503 overloaded`
/// with `Retry-After`, never a bare `500`.
pub async fn shed_pool_timeouts(req: Request, next: Next) -> Response {
    // Providers send a notification again after any `5xx`.
    let retryable = req.method().is_safe() || is_keyed(req.headers()) || req.uri().path().starts_with("/webhooks/");
    let (response, recorded) = run_tracked(req, next).await;
    if (retryable || !recorded) && response.extensions().get::<PoolExhausted>().is_some() {
        return AppError::overloaded().into_response();
    }
    response
}

/// Middleware: admits a request if its listener has a free slot.
pub async fn limit(State(limiter): State<InFlight>, mut req: Request, next: Next) -> Response {
    if limiter.exempt(&req) {
        return next.run(req).await;
    }
    let Ok(permit) = limiter.0.semaphore.clone().try_acquire_owned() else {
        note_shed(limiter.0.name);
        return AppError::overloaded().into_response();
    };
    let retryable = req.method().is_safe() || limiter.0.retryable_writes || is_keyed(req.headers());
    // The place is given back when the last copy of the slot is dropped:
    // a write that runs to its end keeps one ([`crate::http::to_end`]).
    let mut slot = Slot::new(permit, limiter);
    req.extensions_mut().insert(slot.clone());
    let (response, recorded) = run_tracked(req, next).await;
    let again = retryable || !recorded;
    if again && response.extensions().get::<PoolExhausted>().is_some() {
        return AppError::overloaded().into_response();
    }
    // The answer is made: its body's place goes first, unless a write still works with it.
    if slot.0.body.get().is_some()
        && let Some(held) = Arc::get_mut(&mut slot.0)
    {
        drop(held.body.take());
    }
    match &slot.0.limiter.0.answers {
        Some(answers) => answers.keep(response, slot.0.person.get().copied(), again),
        None => response,
    }
}

/// Background passes deferred in a row at most, before one runs anyway.
const MAX_DEFERRALS: u32 = 3;

/// Background passes give way to requests: a pass that finds every pool
/// connection taken is deferred to its next turn ([`MAX_DEFERRALS`] times in
/// a row at most, so the fleet's work is late, never stopped). A pass that
/// runs takes its turn here ([`PassGate::enter`], `turns.rs`).
#[derive(Default)]
pub struct PassGate {
    deferred: AtomicU32,
}

impl PassGate {
    /// The pass's turn, or `None` when it is deferred.
    /// The turn is given back when dropped, or by the first call to another
    /// server (`turns::outside`).
    pub async fn enter(&self, state: &crate::state::AppState, pass: &'static str) -> Option<crate::turns::Turn> {
        if self.defer(&state.db, pass) {
            return None;
        }
        Some(state.turns.take(pass).await)
    }

    /// Whether to skip this pass (counted with the shed requests when it gave way as often in a row
    /// as it may). A pass that takes its turns step by step (maintenance) asks this first.
    pub fn defer(&self, db: &crate::pool::Db, pass: &'static str) -> bool {
        let saturated = db.size() >= db.max_connections() && db.num_idle() == 0;
        if saturated && self.deferred.load(Ordering::Relaxed) < MAX_DEFERRALS {
            // Once is a busy moment, as after every start. As often as it may is worth a line in the log.
            if self.deferred.fetch_add(1, Ordering::Relaxed) + 1 == MAX_DEFERRALS {
                note_shed(pass);
            }
            return true;
        }
        self.deferred.store(0, Ordering::Relaxed);
        false
    }
}

/// A background pass that failed for want of a pool connection: counted with
/// the shed requests (one summary line at most every [`LOG_EVERY`]) instead
/// of logged as a failure; the pass runs again on its next turn.
pub fn starved(err: &AppError, pass: &'static str) -> bool {
    if err.is_pool_timeout() {
        note_shed(pass);
        return true;
    }
    false
}

static SHED: AtomicU64 = AtomicU64::new(0);
static LAST_LOG: Mutex<Option<Instant>> = Mutex::new(None);

/// Counts a shed request; logs a summary at most every [`LOG_EVERY`] (one
/// line per request would add log I/O exactly when the host is struggling).
pub fn note_shed(reason: &'static str) {
    SHED.fetch_add(1, Ordering::Relaxed);
    let mut last = match LAST_LOG.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if last.is_none_or(|t| t.elapsed() >= LOG_EVERY) {
        *last = Some(Instant::now());
        let shed = SHED.swap(0, Ordering::Relaxed);
        tracing::warn!(latest_reason = reason, shed, "overloaded: requests shed or starved of database connections");
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::extract::Extension;
    use axum::middleware::from_fn_with_state;
    use axum::routing::{get, post};
    use http::StatusCode;
    use tokio::sync::Notify;
    use tower::ServiceExt;

    use super::*;

    fn app(limiter: InFlight, gate: Arc<Notify>) -> Router {
        Router::new()
            .route(
                "/work",
                get(move || {
                    let gate = gate.clone();
                    async move {
                        gate.notified().await;
                        "done"
                    }
                }),
            )
            .route(
                "/poll",
                get(|Extension(slot): Extension<Slot>| async move {
                    slot.release();
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    match slot.reacquire().await {
                        Ok(()) => "woke".into_response(),
                        Err(err) => err.into_response(),
                    }
                }),
            )
            .route("/healthz", get(|| async { "ok" }))
            .route("/quick", get(|| async { "ok" }))
            .route(
                "/starved",
                get(|| async { AppError::from(sqlx::Error::PoolTimedOut) })
                    .post(|| async { AppError::from(sqlx::Error::PoolTimedOut) }),
            )
            .route(
                "/starved-after-commit",
                post(|| async {
                    note_change_recorded();
                    AppError::from(sqlx::Error::PoolTimedOut)
                }),
            )
            .layer(from_fn_with_state(limiter, limit))
    }

    async fn call(app: &Router, path: &str) -> Response {
        let Ok(request) = http::Request::builder().uri(path).body(Body::empty()) else { panic!("request") };
        let Ok(response) = app.clone().oneshot(request).await;
        response
    }

    async fn wait_in_flight(limiter: &InFlight, n: usize) {
        for _ in 0..200 {
            if limiter.in_flight() == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("in flight: {} (wanted {n})", limiter.in_flight());
    }

    #[tokio::test]
    async fn a_full_listener_answers_503_overloaded_with_retry_after_at_once() {
        let limiter = InFlight::new("test", "/", 2);
        let gate = Arc::new(Notify::new());
        let app = app(limiter.clone(), gate.clone());
        let held: Vec<_> = (0..2)
            .map(|_| {
                tokio::spawn({
                    let app = app.clone();
                    async move { call(&app, "/work").await.status() }
                })
            })
            .collect();
        wait_in_flight(&limiter, 2).await;

        let started = Instant::now();
        let shed = call(&app, "/work").await;
        assert!(started.elapsed() < Duration::from_secs(1), "shed requests must not queue");
        assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
        let Some(problem) = shed.extensions().get::<crate::error::Problem>() else { panic!("no problem") };
        assert_eq!(problem.code.as_str(), "overloaded");
        let retry: u64 = shed
            .headers()
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert!((2..=6).contains(&retry), "Retry-After {retry}");
        // Probes still answer.
        assert_eq!(call(&app, "/healthz").await.status(), StatusCode::OK);

        gate.notify_waiters();
        for request in held {
            assert!(matches!(request.await, Ok(StatusCode::OK)));
        }
        wait_in_flight(&limiter, 0).await;
        // Slots come back: admitted again.
        let next = tokio::spawn({
            let app = app.clone();
            async move { call(&app, "/work").await.status() }
        });
        wait_in_flight(&limiter, 1).await;
        gate.notify_waiters();
        assert!(matches!(next.await, Ok(StatusCode::OK)));
    }

    #[tokio::test]
    async fn what_may_bring_a_body_counts_outside_the_prefix_too() {
        let limiter = InFlight::new("test", "/v1/", 1);
        let Ok(_the_only_place) = limiter.0.semaphore.clone().try_acquire_owned() else { panic!("permit") };
        let app = app(limiter, Arc::new(Notify::new()));
        assert_eq!(call(&app, "/quick").await.status(), StatusCode::OK, "a file of the dashboard");
        let Ok(request) = http::Request::post("/webhooks/somebody").body(Body::empty()) else { panic!("request") };
        let Ok(answer) = app.oneshot(request).await;
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn long_polls_give_their_slot_back_while_they_wait() {
        let limiter = InFlight::new("test", "/", 1);
        let app = app(limiter.clone(), Arc::new(Notify::new()));
        let poll = tokio::spawn({
            let app = app.clone();
            async move { call(&app, "/poll").await.status() }
        });
        // While the poll waits, its slot serves another request.
        wait_in_flight(&limiter, 0).await;
        assert_eq!(call(&app, "/quick").await.status(), StatusCode::OK);
        assert!(matches!(poll.await, Ok(StatusCode::OK)));
        wait_in_flight(&limiter, 0).await;
    }

    #[tokio::test]
    async fn a_woken_long_poll_without_a_slot_is_shed() {
        let limiter = InFlight::new("test", "/", 1).with_reacquire_wait(Duration::from_millis(50));
        let slot = {
            let Ok(permit) = limiter.0.semaphore.clone().try_acquire_owned() else { panic!("permit") };
            Slot::new(permit, limiter.clone())
        };
        slot.release();
        let Ok(other) = limiter.0.semaphore.clone().try_acquire_owned() else { panic!("permit") };
        let Err(err) = slot.reacquire().await else { panic!("reacquired a slot that was taken") };
        assert_eq!(err.code().as_str(), "overloaded");
        drop(other);
        assert!(slot.reacquire().await.is_ok());
    }

    #[tokio::test]
    async fn pool_timeouts_are_shed_where_a_retry_is_safe() {
        async fn status(limiter: InFlight, method: &str, path: &str) -> StatusCode {
            let app = app(limiter, Arc::new(Notify::new()));
            let Ok(request) = http::Request::builder().method(method).uri(path).body(Body::empty()) else {
                panic!("request")
            };
            let Ok(response) = app.oneshot(request).await;
            response.status()
        }
        let api = || InFlight::new("api", "/", 4);
        assert_eq!(status(api(), "GET", "/starved").await, StatusCode::SERVICE_UNAVAILABLE);
        // A write that recorded nothing committed nothing: safe to retry.
        assert_eq!(status(api(), "POST", "/starved").await, StatusCode::SERVICE_UNAVAILABLE);
        // One that had recorded its change may have committed.
        assert_eq!(status(api(), "POST", "/starved-after-commit").await, StatusCode::INTERNAL_SERVER_ERROR);
        // Agents retry every 5xx alike.
        let agent = || InFlight::new("agent", "/", 4).with_retryable_writes();
        assert_eq!(status(agent(), "POST", "/starved-after-commit").await, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn recording_a_change_outside_a_request_is_a_no_op() {
        note_change_recorded();
    }
}
