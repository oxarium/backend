//! The HTTP listener: the process's connections, their limits, and how they end when it stops.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use crate::MAX_CONNECTIONS;
use crate::budget::{Timed, UNREAD};
use crate::server::{Connect, Service};

/// A request's head must arrive within this, and may be this large.
const HEAD_WITHIN: Duration = Duration::from_secs(10);
const HEAD_MAX: usize = 64 << 10;
/// After `stop`, how long requests in flight may finish.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// Serves until `stop`; then there are no new connections, and those open finish what they are doing,
/// for a while.
pub async fn serve<C: Connect>(listener: TcpListener, service: Arc<Service<C>>, stop: impl Future<Output = ()>) {
    let open = Arc::new(Semaphore::new(MAX_CONNECTIONS as usize));
    let (stopped, stopping) = watch::channel(false);
    tokio::pin!(stop);
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            () = &mut stop => break,
        };
        let Ok((tcp, _)) = accepted else { continue };
        let _ = tcp.set_nodelay(true);
        let service = service.clone();
        // Past the bound a connection is closed at once: the router tries another instance.
        let Ok(permit) = open.clone().try_acquire_owned() else { continue };
        let mut stopping = stopping.clone();
        tokio::spawn(async move {
            let _permit = permit;
            // A client that does not take its answer for this long loses the connection.
            let tcp = Timed::new(tcp, UNREAD);
            let ledger = tcp.ledger();
            let svc = service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                let service = service.clone();
                req.extensions_mut().insert(ledger.clone());
                async move { service.handle(req).await }
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEAD_WITHIN)
                .max_buf_size(HEAD_MAX)
                .serve_connection(TokioIo::new(tcp), svc);
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = stopping.changed() => {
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
