//! The HTTP listener: the process's connections, their limits, and how they end when it stops.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use hyper::header::{CONNECTION, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use crate::MAX_CONNECTIONS;
use crate::budget::{Timed, UNREAD};
use crate::server::{Connect, Service};

/// A request's head must arrive within this.
const HEAD_WITHIN: Duration = Duration::from_secs(10);
/// The largest head: what an HTTP router lets through (32 KiB) with the lines it adds.
const HEAD_MAX: usize = 36 << 10;
/// How long a process that stops still takes requests. An HTTP router keeps idle connections for its next
/// requests, and opens new ones until it has heard of the stop. When all of them end at once, a request is on
/// its way in that moment, and nobody may send one again that changes something. So they end one by one, each
/// with an answer that says so, and only those that nobody used in this time are closed.
const LEAVING: Duration = Duration::from_millis(250);
/// How much longer a connection has that brought no request yet: it was opened a moment ago, and its first one
/// is on the way.
const FIRST_REQUEST: Duration = Duration::from_millis(500);
/// After that, how long requests in flight may finish.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// Serves until `stop`, and a moment longer ([`LEAVING`]); then there are no new connections, and those open
/// finish what they are doing, for a while.
pub async fn serve<C: Connect>(listener: TcpListener, service: Arc<Service<C>>, stop: impl Future<Output = ()>) {
    let open = Arc::new(Semaphore::new(MAX_CONNECTIONS as usize));
    let (stopped, stopping) = watch::channel(false);
    let leaving = Arc::new(AtomicBool::new(false));
    let stop = async {
        stop.await;
        leaving.store(true, Ordering::Relaxed);
        tokio::time::sleep(LEAVING).await;
    };
    tokio::pin!(stop);
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            () = &mut stop => break,
        };
        let tcp = match accepted {
            Ok((tcp, _)) => tcp,
            Err(e) => {
                // No file descriptor left, mostly: not again at once.
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        // Past the bound a connection is closed at once: the router tries another instance.
        let Ok(permit) = open.clone().try_acquire_owned() else { continue };
        let (service, leaving, mut stopping) = (service.clone(), leaving.clone(), stopping.clone());
        tokio::spawn(async move {
            let _permit = permit;
            // A client that does not take its answer for this long loses the connection.
            let tcp = Timed::new(tcp, UNREAD);
            let ledger = tcp.ledger();
            let asked = Arc::new(AtomicBool::new(false));
            let asks = asked.clone();
            let svc = service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                asks.store(true, Ordering::Relaxed);
                let (service, leaving) = (service.clone(), leaving.clone());
                req.extensions_mut().insert(ledger.clone());
                async move {
                    let mut answer = service.handle(req).await?;
                    if leaving.load(Ordering::Relaxed) {
                        answer.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
                    }
                    Ok::<_, std::convert::Infallible>(answer)
                }
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEAD_WITHIN)
                .max_buf_size(HEAD_MAX)
                .serve_connection(TokioIo::new(tcp), svc);
            tokio::pin!(conn);
            let ends = async {
                let _ = stopping.wait_for(|stopped| *stopped).await;
                if !asked.load(Ordering::Relaxed) {
                    tokio::time::sleep(FIRST_REQUEST).await;
                }
            };
            tokio::select! {
                _ = conn.as_mut() => {}
                () = ends => {
                    // The request in flight finishes; keep-alive ends after it.
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }
    drop(listener);
    let _ = stopped.send(true);
    let _ = tokio::time::timeout(STOP_GRACE, open.acquire_many(MAX_CONNECTIONS)).await;
}
