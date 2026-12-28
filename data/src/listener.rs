//! The HTTP listener: the process's connections, their limits, and how they end when it stops.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use hyper::body::{Body, Incoming};
use hyper::header::{CONNECTION, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use crate::MAX_CONNECTIONS;
use crate::budget::Ledger;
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
            let tcp = service.stream(tcp);
            let known = tcp.ledger();
            let svc = in_turn(tcp.ledger(), move |req| {
                let (service, leaving) = (service.clone(), leaving.clone());
                async move {
                    let mut answer = service.handle(req).await?;
                    // A socket is no HTTP connection any more: it is told by itself (`Realtime::stop`).
                    if leaving.load(Ordering::Relaxed) && answer.status() != StatusCode::SWITCHING_PROTOCOLS {
                        answer.headers_mut().insert(CONNECTION, HeaderValue::from_static("close"));
                    }
                    Ok::<_, Infallible>(answer)
                }
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEAD_WITHIN)
                .max_buf_size(HEAD_MAX)
                .serve_connection(TokioIo::new(tcp), svc)
                .with_upgrades();
            tokio::pin!(conn);
            let ends = async {
                let _ = stopping.wait_for(|stopped| *stopped).await;
                if !known.asked() {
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
    let ends = async { tokio::join!(open.acquire_many(MAX_CONNECTIONS), service.realtime().stop()) };
    let _ = tokio::time::timeout(STOP_GRACE, ends).await;
}

/// What the requests of a connection are served with: each begins in the connection's ledger as soon as its head is
/// there, and `answer` looks at it when the answers before it have left.
fn in_turn<A, B>(
    ledger: Arc<Ledger>,
    answer: impl Fn(Request<Incoming>) -> A,
) -> impl hyper::service::Service<Request<Incoming>, Response = Response<B>, Error = Infallible, Future: Send>
where
    A: Future<Output = Result<Response<B>, Infallible>> + Send,
    B: Body,
{
    service_fn(move |mut request: Request<Incoming>| {
        ledger.begins(&mut request);
        // It does nothing before it is waited for.
        let (ledger, answer) = (ledger.clone(), answer(request));
        async move {
            ledger.left().await;
            answer.await
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    use super::*;
    use crate::budget::{Timed, UNREAD};

    /// Whatever the two requests and the answer are like, and whether the body of a request is read.
    #[tokio::test]
    async fn a_request_sent_ahead_is_served_when_the_answer_before_it_has_left() {
        // What is on its way in one direction at most: both requests, and not the whole of an answer.
        const ROOM: usize = 256;
        let bodies =
            ["\r\n", "content-length: 4\r\n\r\nbody", "transfer-encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"];
        for body in bodies {
            for (method, text) in [("POST", ""), ("POST", "text"), ("HEAD", "text")] {
                for reads in [false, true] {
                    let case = format!("{method}, {body:?}, the answer's text: {text:?}, the body is read: {reads}");
                    let served = Arc::new(AtomicUsize::new(0));
                    let count = served.clone();
                    let answer = move |request: Request<Incoming>| {
                        let count = count.clone();
                        async move {
                            count.fetch_add(1, Ordering::Relaxed);
                            let path = request.uri().path().to_owned();
                            if reads {
                                request.into_body().collect().await.unwrap();
                            }
                            let answer = Response::builder().header("path", path).header("long", "x".repeat(ROOM));
                            Ok::<_, Infallible>(answer.body(Full::new(Bytes::from(text))).unwrap())
                        }
                    };
                    let (mut client, server) = tokio::io::duplex(ROOM);
                    let requests = format!(
                        "{method} /1 HTTP/1.1\r\nhost: a\r\n{body}\
                         {method} /2 HTTP/1.1\r\nhost: a\r\nconnection: close\r\n{body}"
                    );
                    client.write_all(requests.as_bytes()).await.unwrap();
                    let stream = Timed::new(server, UNREAD, Arc::new(Semaphore::new(1)));
                    let service = in_turn(stream.ledger(), answer);
                    // A task of its own, as above: only what wakes it brings it further.
                    let connection =
                        tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
                    // As far as it goes while nobody reads: everything here runs on one thread, in turns.
                    for _ in 0..100 {
                        tokio::task::yield_now().await;
                    }
                    assert!(!connection.is_finished(), "{case}");
                    assert_eq!(served.load(Ordering::Relaxed), 1, "nobody took the first answer yet: {case}");
                    let mut answers = String::new();
                    let read = timeout(Duration::from_secs(10), client.read_to_string(&mut answers)).await;
                    assert!(matches!(read, Ok(Ok(_))), "{case}: {read:?}, {answers}");
                    connection.await.unwrap().unwrap();
                    let paths: Vec<&str> = answers.lines().filter_map(|line| line.strip_prefix("path: ")).collect();
                    assert_eq!(paths, ["/1", "/2"], "{case}: {answers}");
                }
            }
        }
    }
}
