//! A request that writes runs to its end.
//!
//! The server drops a request whose client goes away, and a timeout drops it
//! too, wherever it was: between two statements, or between a write and the
//! answer that says it happened. For a read that is harmless. A write is run
//! in a task of its own instead, and only the waiting for it is dropped: the
//! task keeps the request's place in flight, its body's bytes and its place
//! among the requests a database hold waits for, and the request's
//! task-locals (language, change reason, agent note, the change mark, the
//! preview view) go in with it.
//!
//! Not here: the SQL console's queries (closing the tab must stop the
//! query), the agents' listener, streams (GET).

use std::future::Future;
use std::pin::Pin;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::{Method, StatusCode};
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use tokio::sync::Notify;

use crate::error::AppError;

/// Every method but GET, HEAD and OPTIONS may write.
pub fn writes(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Writes running in a task of their own, over every listener.
static RUNNING: AtomicUsize = AtomicUsize::new(0);
/// Told whenever one of them ends.
static ENDED: LazyLock<Notify> = LazyLock::new(Notify::new);

/// One write running; counted out when dropped (also by a panic).
struct Counted;

impl Counted {
    fn new() -> Self {
        RUNNING.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::AcqRel);
        ENDED.notify_waiters();
    }
}

/// Writes running now, whether or not anyone still waits for them.
pub fn running() -> usize {
    RUNNING.load(Ordering::Acquire)
}

/// Resolves once no write runs: the shutdown waits for writes whose client
/// left, which are in no connection ([`crate::server::serve`]).
pub async fn drained() {
    loop {
        let ended = ENDED.notified();
        if running() == 0 {
            return;
        }
        ended.await;
    }
}

/// `work` with every task-local of the current request, for another task.
pub fn carried<F: Future>(work: F) -> impl Future<Output = F::Output> {
    crate::lang::carried(crate::service::carried(crate::http::inflight::carried(crate::wsdb::carried(work))))
}

/// Runs `work` in a task of its own, so that it ends even when whoever waits
/// for it is dropped; `keep` lives as long as the task. A panic is the `500`
/// it was before.
pub async fn to_its_end<F, K>(work: F, keep: K) -> Response
where
    F: Future<Output = Response> + Send + 'static,
    K: Send + 'static,
{
    let counted = Counted::new();
    let task = tokio::spawn(carried(async move {
        let response = work.await;
        drop(keep);
        drop(counted);
        response
    }));
    match task.await {
        Ok(response) => response,
        Err(err) => {
            if err.is_panic() {
                tracing::error!("a write's handler panicked");
            }
            AppError::internal("handler panicked").into_response()
        }
    }
}

/// How long a route of the console's API may take before its answer is
/// `503` ([`deadline`]).
#[derive(Clone, Copy, Debug)]
pub struct Deadline(pub Duration);

/// Routes whose work ends with their client.
fn exempt(route: Option<&MatchedPath>) -> bool {
    route.is_some_and(|r| r.as_str() == "/v1/databases/{database_id}/query")
}

/// A request body that fails once its deadline has passed: a write's work
/// reads its body in the task, and a client that sends it slowly must not
/// keep the request's place for longer than the request may take.
struct Until {
    inner: Body,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl HttpBody for Until {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        if let Poll::Ready(frame) = Pin::new(&mut self.inner).poll_frame(cx) {
            return Poll::Ready(frame);
        }
        match self.deadline.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Some(Err(axum::Error::new("the body did not arrive in time")))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The console's request timeout. A read that takes longer is dropped and
/// answered `503`. A write is answered `503` as well, but its work goes on to
/// its end in its own task, with the request's place in flight and its place
/// among running requests ([`crate::http::hold`]); its statements have their
/// own limits, and its body this one.
pub async fn deadline(State(Deadline(limit)): State<Deadline>, req: Request, next: Next) -> Response {
    let late = || StatusCode::SERVICE_UNAVAILABLE.into_response();
    if !writes(req.method()) || exempt(req.extensions().get::<MatchedPath>()) {
        return tokio::time::timeout(limit, next.run(req)).await.unwrap_or_else(|_| late());
    }
    let keep = (
        req.extensions().get::<crate::http::inflight::Slot>().cloned(),
        req.extensions().get::<crate::http::hold::Running>().cloned(),
    );
    // The body has the same limit as the answer: past it, reading fails and
    // the work ends there.
    let (parts, body) = req.into_parts();
    let body = Body::new(Until { inner: body, deadline: Box::pin(tokio::time::sleep(limit)) });
    let req = Request::from_parts(parts, body);
    tokio::time::timeout(limit, to_its_end(next.run(req), keep)).await.unwrap_or_else(|_| late())
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;

    use super::*;

    /// What the work saw, as its answer's body.
    async fn seen(response: Response) -> String {
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// The request's language and change reason go into the task of a write.
    #[tokio::test]
    async fn the_task_sees_the_language_and_the_change_reason() {
        let work = async {
            let reason = crate::service::change_reason().map(|r| r.to_string()).unwrap_or_default();
            format!("{} {reason}", crate::lang::pick("en", "id")).into_response()
        };
        let request = crate::lang::scoped(crate::lang::Lang::Id, async {
            crate::service::with_change_reason(Some("INC-1".into()), to_its_end(work, ())).await
        });
        assert_eq!(seen(request.await).await, "id INC-1");
    }

    /// The task ends even when nobody waits for it any more, and keeps what it was given until
    /// then.
    #[tokio::test]
    async fn the_task_ends_without_whoever_waited() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let kept = std::sync::Arc::new(());
        let work = async move {
            let _ = rx.await;
            StatusCode::NO_CONTENT.into_response()
        };
        let waiting = to_its_end(work, kept.clone());
        assert!(tokio::time::timeout(Duration::from_millis(20), waiting).await.is_err());
        assert_eq!(std::sync::Arc::strong_count(&kept), 2, "the task keeps its part");
        assert!(tx.send(()).is_ok(), "the task still waits");
        for _ in 0..100 {
            if std::sync::Arc::strong_count(&kept) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(std::sync::Arc::strong_count(&kept), 1, "given back at its end");
    }

    /// [`drained`] waits for a write nobody waits for any more.
    #[tokio::test]
    async fn the_end_waits_for_writes_without_a_waiter() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let waiting = to_its_end(
            async move {
                let _ = rx.await;
                StatusCode::NO_CONTENT.into_response()
            },
            (),
        );
        assert!(tokio::time::timeout(Duration::from_millis(10), waiting).await.is_err());
        assert!(running() >= 1);
        let drained = tokio::spawn(drained());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!drained.is_finished(), "a write still runs");
        assert!(tx.send(()).is_ok());
        assert!(tokio::time::timeout(Duration::from_secs(2), drained).await.is_ok(), "drained once it ended");
    }

    /// A body that does not arrive within the deadline fails; one that arrives is whole.
    #[tokio::test]
    async fn a_slow_body_fails_at_its_deadline() {
        let never = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        let slow = Body::new(Until {
            inner: Body::from_stream(never),
            deadline: Box::pin(tokio::time::sleep(Duration::from_millis(20))),
        });
        let read = tokio::time::timeout(Duration::from_secs(2), to_bytes(slow, 1024)).await;
        assert!(read.is_ok_and(|r| r.is_err()), "fails at the deadline, not later");
        let whole = Body::new(Until {
            inner: Body::from("abc"),
            deadline: Box::pin(tokio::time::sleep(Duration::from_millis(20))),
        });
        assert_eq!(to_bytes(whole, 1024).await.unwrap_or_default(), "abc");
    }

    /// A panic in the task is a `500`.
    #[tokio::test]
    async fn a_panic_is_a_500() {
        let response = to_its_end(async { panic!("a write's bug") }, ()).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
