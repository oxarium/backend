//! Connection handling: HTTP/1.1 only, with header read timeout and header
//! size/count limits, the peer address recorded per request, WebSocket
//! upgrades (the database tunnel), graceful shutdown (for a moment every
//! answer is the last one of its connection, then stop accepting and drain
//! in-flight requests for up to 30 s), and listening sockets passed by
//! systemd (socket activation).

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, Uri, header};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::TokioTimer;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, Take};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, SemaphorePermit, watch};
use tower::ServiceExt;

use crate::http::extract::PeerAddr;
use crate::in_turn::in_turn;

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADERS: usize = 64;
/// Bounds the request head (request line + headers).
const MAX_BUF_SIZE: usize = 64 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a server that stops still takes requests. A proxy in front keeps idle connections for its
/// next requests; when all of them end at once, one is on its way in that moment, and nobody may send
/// a request again that changes something. So the connections end one by one, each with an answer that
/// says so, and only those that nobody used in this time are closed.
const LEAVING: Duration = Duration::from_millis(250);
/// How much longer a connection has that brought no request yet: it was opened a moment ago, and its
/// first one is on the way.
const FIRST_REQUEST: Duration = Duration::from_millis(500);

/// What one read of a connection takes at most. hyper doubles a connection's read buffer after each read that fills it
/// (8 KiB at first), up to [`MAX_BUF_SIZE`] beside what it held before, and keeps it until the connection ends: 120 KiB
/// after one body of 64 KiB. A read of this size never fills it; the buffer grows only for a head that needs it.
const READ: u64 = 8 * 1024 - 1;

/// How much of an answer the kernel takes ahead of what it can send, beside one segment. For a client that does not read
/// it would hold up to 4 MiB, and nobody counts that ([`crate::http::answers`]).
#[cfg(target_os = "linux")]
const UNSENT: u32 = 32 * 1024;

/// How long a connection keeps an answer of which its other side takes nothing, as long as the HTTP router waits for a
/// client. Then the kernel ends it. One that is quiet because there is nothing to send stays open.
#[cfg(target_os = "linux")]
const STANDS_STILL: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 300 });

/// So many connections are read as hyper would read them, up to [`MAX_BUF_SIZE`] at a time: the first that fill a read,
/// each until it ends. Every piece of a body costs its connection a turn, and a body of 1 MiB comes in 128 pieces of
/// [`READ`], in 16 of these. The number is what holds the memory: 7 MiB for all of them, whoever they are.
static WIDE: Semaphore = Semaphore::const_new(64);

/// A connection that is read [`READ`] bytes at a time, unless it is one of [`WIDE`].
struct Evenly {
    stream: Take<TcpStream>,
    places: &'static Semaphore,
    wide: Option<SemaphorePermit<'static>>,
}

impl Evenly {
    fn new(stream: TcpStream, places: &'static Semaphore) -> Self {
        Self { stream: stream.take(READ), places, wide: None }
    }
}

impl AsyncRead for Evenly {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let limit = if self.wide.is_some() { u64::MAX } else { READ };
        self.stream.set_limit(limit);
        let read = Pin::new(&mut self.stream).poll_read(cx, buf);
        if self.stream.limit() == 0 {
            self.wide = self.places.try_acquire().ok();
        }
        read
    }
}

impl AsyncWrite for Evenly {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(self.stream.get_mut()).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(self.stream.get_mut()).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.get_ref().is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(self.stream.get_mut()).poll_shutdown(cx)
    }
}

/// From this length on, what a request's head says gets bytes of its own ([`own_head`]).
const LONG_HEAD: usize = 4 * 1024;

/// hyper gives a head's values and its address as slices of the buffer it read the head into, so whoever keeps one of
/// them keeps the whole head: the `Origin` that a CORS answer repeats did, for as long as the request's body took to
/// arrive.
fn own_head<B>(req: &mut http::Request<B>) {
    let address = req.uri().path_and_query().map_or(0, |p| p.as_str().len());
    if address + req.headers().values().map(HeaderValue::len).sum::<usize>() < LONG_HEAD {
        return;
    }
    for value in req.headers_mut().values_mut() {
        if let Ok(own) = HeaderValue::from_bytes(value.as_bytes()) {
            *value = own;
        }
    }
    if let Ok(own) = Uri::try_from(req.uri().to_string()) {
        *req.uri_mut() = own;
    }
}

/// Raises the open-files soft limit to the hard limit (as the Go runtime
/// does): container and systemd defaults are a soft 1024, which a few hundred
/// agents with a long-poll and a report connection each would exhaust.
/// Returns the soft limit now in effect (`None`: unlimited).
pub fn raise_open_files_limit() -> Option<u64> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limit = getrlimit(Resource::Nofile);
    if limit.current != limit.maximum {
        let raised = Rlimit { current: limit.maximum, maximum: limit.maximum };
        if let Err(err) = setrlimit(Resource::Nofile, raised) {
            tracing::warn!(error = %err, soft = ?limit.current, "cannot raise the open-files limit");
        }
    }
    open_files_limit()
}

/// The open-files soft limit (`None`: unlimited).
pub fn open_files_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Nofile).current
}

/// A listening socket: the one systemd passed under `name` (`api`, `agent`,
/// `auth`; socket activation with `LISTEN_FDNAMES`), else a new one bound to
/// `addr`. With socket activation the sockets outlive the process, so a
/// restart (the self-host installer's upgrade) queues new connections in the
/// kernel while the old process drains, instead of refusing them.
pub async fn listener(name: &str, addr: SocketAddr) -> Result<tokio::net::TcpListener, String> {
    // `ListenFd::from_env` takes LISTEN_FDS out of the environment: read it once for all sockets.
    static PASSED: std::sync::OnceLock<std::sync::Mutex<listenfd::ListenFd>> = std::sync::OnceLock::new();
    let named = std::env::var("LISTEN_FDNAMES").ok().and_then(|names| names.split(':').position(|n| n == name));
    let Some(index) = named else {
        return tokio::net::TcpListener::bind(addr).await.map_err(|e| format!("cannot bind {addr}: {e}"));
    };
    let fds = PASSED.get_or_init(|| std::sync::Mutex::new(listenfd::ListenFd::from_env()));
    let socket = fds
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take_tcp_listener(index)
        .map_err(|e| format!("socket {name} from systemd: {e}"))?
        .ok_or_else(|| format!("socket {name} is named in LISTEN_FDNAMES but was not passed"))?;
    socket.set_nonblocking(true).map_err(|e| format!("socket {name} from systemd: {e}"))?;
    let socket = tokio::net::TcpListener::from_std(socket).map_err(|e| format!("socket {name}: {e}"))?;
    tracing::info!(socket = name, addr = ?socket.local_addr().ok(), "listening on a socket from systemd");
    Ok(socket)
}

pub async fn serve(listener: TcpListener, app: Router, shutdown: impl Future<Output = ()>) {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_BUF_SIZE)
        .keep_alive(true);
    // Connections hold a receiver of `stop` (to start their graceful
    // shutdown) and of `alive` (dropped when they finish).
    let (stop_tx, stop_rx) = watch::channel(false);
    let (alive_tx, alive_rx) = watch::channel(());
    let leaving = Arc::new(AtomicBool::new(false));
    let shutdown = async {
        shutdown.await;
        leaving.store(true, Ordering::Relaxed);
        tokio::time::sleep(LEAVING).await;
    };
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(conn) => conn,
                    Err(err) => {
                        // Typically EMFILE/ENFILE: back off instead of spinning.
                        tracing::warn!(error = %err, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                if let Err(err) = stream.set_nodelay(true) {
                    tracing::debug!(error = %err, "set_nodelay failed");
                }
                // Not once on the listener: whoever had connected before that would have no limit.
                #[cfg(target_os = "linux")]
                {
                    let socket = socket2::SockRef::from(&stream);
                    let much = socket.set_tcp_notsent_lowat(UNSENT);
                    if let Err(err) = much.and_then(|()| socket.set_tcp_user_timeout(Some(STANDS_STILL))) {
                        tracing::debug!(error = %err, "cannot limit how much of an answer the kernel holds and how long");
                    }
                }
                let (app, leaving) = (app.clone(), leaving.clone());
                let asked = Arc::new(AtomicBool::new(false));
                let asks = asked.clone();
                let service = tower::service_fn(move |mut req: http::Request<Incoming>| {
                    asks.store(true, Ordering::Relaxed);
                    req.extensions_mut().insert(PeerAddr(peer));
                    own_head(&mut req);
                    let (answer, leaving) = (app.clone().oneshot(req), leaving.clone());
                    async move {
                        let mut answer = answer.await?;
                        if leaving.load(Ordering::Relaxed) && answer.status() != StatusCode::SWITCHING_PROTOCOLS {
                            answer.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
                        }
                        Ok::<_, std::convert::Infallible>(answer)
                    }
                });
                let (io, service) = in_turn(Evenly::new(stream, &WIDE), TowerToHyperService::new(service));
                let conn = builder.serve_connection(io, service).with_upgrades();
                let mut stop = stop_rx.clone();
                let alive = alive_rx.clone();
                tokio::spawn(async move {
                    tokio::pin!(conn);
                    let result = tokio::select! {
                        result = conn.as_mut() => result,
                        () = async {
                            let _ = stop.wait_for(|stop| *stop).await;
                            if !asked.load(Ordering::Relaxed) {
                                tokio::time::sleep(FIRST_REQUEST).await;
                            }
                        } => {
                            conn.as_mut().graceful_shutdown();
                            conn.await
                        }
                    };
                    if let Err(err) = result {
                        tracing::debug!(error = %err, "connection closed with error");
                    }
                    drop(alive);
                });
            }
            () = &mut shutdown => break,
        }
    }

    drop(listener);
    drop(alive_rx);
    tracing::info!(connections = alive_tx.receiver_count(), "shutting down: draining connections");
    stop_tx.send_replace(true);
    // Writes whose client left run in no connection: they are waited for too, within the same grace.
    let drained = async {
        alive_tx.closed().await;
        crate::http::to_end::drained().await;
    };
    tokio::select! {
        () = drained => tracing::info!("all connections closed, no write running"),
        () = tokio::time::sleep(DRAIN_TIMEOUT) => tracing::warn!(
            writes = crate::http::to_end::running(),
            "drain timeout elapsed; closing remaining connections"
        ),
    }
}

/// Resolves on SIGTERM or Ctrl-C.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "cannot listen for ctrl-c");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::error!(error = %err, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, Bytes};
    use axum::extract::Request;
    use axum::routing::get;
    use futures_util::StreamExt;
    use hyper_util::rt::TokioIo;
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn the_first_connections_that_bring_much_are_read_in_larger_pieces() {
        static ONE: Semaphore = Semaphore::const_new(1);
        // Reads all that a client sends, which is `much`: the longest of the reads.
        async fn longest(much: usize) -> (usize, Evenly) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (client, server) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
            let (mut client, mut server) = (client.unwrap(), Evenly::new(server.unwrap().0, &ONE));
            let sent = tokio::spawn(async move {
                client.write_all(&vec![b'x'; much]).await.unwrap();
            });
            let (mut longest, mut all, mut buf) = (0, 0, vec![0; MAX_BUF_SIZE]);
            while all < much {
                let read = server.read(&mut buf).await.unwrap();
                (longest, all) = (longest.max(read), all + read);
            }
            sent.await.unwrap();
            (longest, server)
        }
        let few = usize::try_from(READ).unwrap();
        let _little = longest(few - 1).await;
        assert_eq!(ONE.available_permits(), 1, "one that brings little takes no place");
        let (read, first) = longest(1 << 20).await;
        assert!(read > few, "{read}");
        assert_eq!(longest(1 << 20).await.0, few, "the place is taken");
        drop(first);
        assert!(longest(1 << 20).await.0 > few, "the place is free again");
    }

    #[test]
    fn a_value_that_is_kept_does_not_keep_its_head() {
        // The lengths of the address and of a cookie; whether what the head says has bytes of its own.
        for (address, cookie, own) in [(10, 40_000, true), (40_000, 10, true), (500, 500, false)] {
            let said = format!("/{}https://a.example{}", "a".repeat(address - 1), "c".repeat(cookie));
            let head = Bytes::from(said.clone());
            let value = |from: usize, to: usize| HeaderValue::from_maybe_shared(head.slice(from..to)).unwrap();
            let mut req = http::Request::new(());
            *req.uri_mut() = Uri::from_maybe_shared(head.slice(..address)).unwrap();
            req.headers_mut().insert(header::ORIGIN, value(address, address + 17));
            req.headers_mut().insert(header::COOKIE, value(address + 17, said.len()));
            own_head(&mut req);
            assert_eq!(head.is_unique(), own);
            let kept = |name| req.headers()[name].to_str().unwrap().to_owned();
            assert_eq!(format!("{}{}{}", req.uri(), kept(header::ORIGIN), kept(header::COOKIE)), said);
        }
    }

    #[tokio::test]
    async fn requests_sent_ahead_are_answered_in_their_order() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().fallback(|uri: Uri| async move {
            let path = uri.path().to_owned();
            // Not every answer has a body.
            let text = if path.len() == 2 { path.clone() } else { String::new() };
            ([("path", path)], text)
        });
        tokio::spawn(serve(listener, app, std::future::pending()));
        let requests: String = (1..=30)
            .map(|n| {
                let last = if n == 30 { "connection: close\r\n" } else { "" };
                let (method, body) = match n % 3 {
                    0 => ("GET", "\r\n"),
                    1 => ("POST", "content-length: 4\r\n\r\nbody"),
                    _ => ("POST", "transfer-encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"),
                };
                format!("{method} /{n} HTTP/1.1\r\nhost: a\r\n{last}{body}")
            })
            .collect();
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(requests.as_bytes()).await.unwrap();
        let mut answers = String::new();
        client.read_to_string(&mut answers).await.unwrap();
        let paths: Vec<&str> = answers.lines().filter_map(|line| line.strip_prefix("path: ")).collect();
        let all: Vec<String> = (1..=30).map(|n| format!("/{n}")).collect();
        assert_eq!(paths, all);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_kernel_takes_little_of_an_answer_that_nobody_reads() {
        const LONG: usize = 32 * 1024 * 1024;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, Router::new().fallback(|| async { vec![b'a'; LONG] }), std::future::pending()));
        // What the client's own kernel takes is no part of it.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(200_000).unwrap();
        // It is connected before the server's own task has begun.
        let mut client = socket.connect(addr).await.unwrap();
        // Read once, fast: from then on the kernel would take megabytes ahead of the client.
        for read in [true, false] {
            client.write_all(b"GET / HTTP/1.1\r\nhost: a\r\n\r\n").await.unwrap();
            if read {
                let mut answer = (&mut client).take(LONG as u64);
                assert_eq!(tokio::io::copy(&mut answer, &mut tokio::io::sink()).await.unwrap(), LONG as u64);
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let unsent = unsent_at(addr);
        assert!(unsent <= u64::from(UNSENT) + 128 * 1024, "{unsent} bytes wait in the kernel");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_connection_that_is_quiet_stays_open() {
        const QUIET: Duration = Duration::from_secs(2 * STANDS_STILL.as_secs() + 1);
        async fn after(said: &'static str) -> Result<&'static str, std::convert::Infallible> {
            tokio::time::sleep(QUIET).await;
            Ok(said)
        }
        let app = Router::new()
            .route("/long-poll", get(|| after("the last")))
            .route(
                "/log",
                get(|| async { Body::from_stream(futures_util::stream::iter(["first", "the last"]).then(after)) }),
            )
            .route(
                "/tunnel",
                get(|mut req: Request| async move {
                    let tunnel = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        let mut tunnel = TokioIo::new(tunnel.await.unwrap());
                        tunnel.write_all(after("the last").await.unwrap().as_bytes()).await.unwrap();
                    });
                    (StatusCode::SWITCHING_PROTOCOLS, [(header::CONNECTION, "upgrade"), (header::UPGRADE, "tunnel")])
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, app, std::future::pending()));
        let all = ["/long-poll", "/log", "/tunnel"].map(|path| async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let head = format!("GET {path} HTTP/1.1\r\nhost: a\r\nconnection: upgrade\r\nupgrade: tunnel\r\n\r\n");
            client.write_all(head.as_bytes()).await.unwrap();
            let mut said = Vec::new();
            while !said.windows(8).any(|some| some == b"the last") {
                assert!(client.read_buf(&mut said).await.unwrap() > 0, "{path} has ended");
            }
        });
        futures_util::future::join_all(all).await;
    }

    /// What the kernel holds of the answers sent from `addr`, from its own list.
    #[cfg(target_os = "linux")]
    fn unsent_at(addr: SocketAddr) -> u64 {
        let here = format!("0100007F:{:04X}", addr.port());
        let list = std::fs::read_to_string("/proc/net/tcp").unwrap();
        list.lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|fields| fields[1] == here)
            .map(|fields| u64::from_str_radix(fields[4].split_once(':').unwrap().0, 16).unwrap())
            .sum()
    }
}
