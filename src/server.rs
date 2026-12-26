//! Connection handling: HTTP/1.1 only, with header read timeout and header
//! size/count limits, the peer address recorded per request, WebSocket
//! upgrades (the database tunnel), graceful shutdown (for a moment every
//! answer is the last one of its connection, then stop accepting and drain
//! in-flight requests for up to 30 s), listening sockets passed by systemd
//! (socket activation), and the places of large answers, kept until the
//! kernel has sent them.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, Uri, header};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, Interest, ReadBuf, Take};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tower::ServiceExt;

use crate::http::answers::Place;
use crate::http::extract::PeerAddr;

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

/// What the kernel takes of an answer that has a place ([`crate::http::answers`]) before it has sent what it has. For a
/// client that does not read it would hold up to 4 MiB beside the answer itself.
const UNSENT: u32 = 128 * 1024;
/// With this in place of [`UNSENT`] a connection can be written to only once nothing is left to send.
const NOTHING_UNSENT: u32 = 2;

/// The place of the answer that a connection is sending, if it has one.
#[derive(Default)]
struct Sending {
    counted: AtomicBool,
    place: Mutex<Option<Place>>,
}

impl Sending {
    fn keep(&self, place: Option<Place>) {
        self.counted.store(place.is_some(), Ordering::Relaxed);
        *self.place.lock().unwrap_or_else(PoisonError::into_inner) = place;
    }

    fn counted(&self) -> bool {
        self.counted.load(Ordering::Relaxed)
    }
}

/// A connection that is read [`READ`] bytes at a time, and that has sent a counted answer before it is done with it.
struct Connection {
    stream: Take<TcpStream>,
    sending: Arc<Sending>,
    /// `TCP_NOTSENT_LOWAT`: how many unsent bytes the kernel holds before it takes no more. 0: as many as it likes.
    low_water: u32,
}

impl Connection {
    fn new(stream: TcpStream, sending: Arc<Sending>) -> Self {
        Self { stream: stream.take(READ), sending, low_water: 0 }
    }

    fn set_low_water(&mut self, bytes: u32) -> std::io::Result<()> {
        if self.low_water != bytes {
            socket2::SockRef::from(self.stream.get_ref()).set_tcp_notsent_lowat(bytes)?;
            self.low_water = bytes;
        }
        Ok(())
    }

    /// Before an answer's bytes go to the kernel.
    fn before_write(&mut self) -> std::io::Result<()> {
        if self.sending.counted() { self.set_low_water(UNSENT) } else { Ok(()) }
    }

    /// The kernel has all of a counted answer: its place is given back once it has sent it.
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.set_low_water(NOTHING_UNSENT)?;
        loop {
            let stream = self.stream.get_ref();
            ready!(stream.poll_write_ready(cx))?;
            match stream.try_io(Interest::WRITABLE, || writable(stream)) {
                Ok(()) => break,
                // Now the next word of the kernel is waited for.
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        self.sending.keep(None);
        Poll::Ready(self.set_low_water(0))
    }
}

/// Asks the kernel, not what is remembered of its last word.
fn writable(stream: &TcpStream) -> std::io::Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut asked = [PollFd::new(stream, PollFlags::OUT)];
    let at_once = Timespec { tv_sec: 0, tv_nsec: 0 };
    if poll(&mut asked, Some(&at_once))? == 0 { Err(std::io::ErrorKind::WouldBlock.into()) } else { Ok(()) }
}

impl AsyncRead for Connection {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        self.stream.set_limit(READ);
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        self.before_write()?;
        Pin::new(self.stream.get_mut()).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.before_write()?;
        Pin::new(self.stream.get_mut()).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.get_ref().is_write_vectored()
    }

    /// hyper asks for this when it has given an answer away whole, and begins with the next request only after it.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.sending.counted() {
            ready!(self.poll_sent(cx))?;
        }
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
                let (app, leaving) = (app.clone(), leaving.clone());
                let asked = Arc::new(AtomicBool::new(false));
                let asks = asked.clone();
                let sending = Arc::new(Sending::default());
                let conn = Connection::new(stream, sending.clone());
                let service = tower::service_fn(move |mut req: http::Request<Incoming>| {
                    asks.store(true, Ordering::Relaxed);
                    req.extensions_mut().insert(PeerAddr(peer));
                    own_head(&mut req);
                    let (answer, leaving, sending) = (app.clone().oneshot(req), leaving.clone(), sending.clone());
                    async move {
                        let mut answer = answer.await?;
                        if let Some(place) = answer.extensions_mut().remove::<Place>() {
                            sending.keep(Some(place));
                        }
                        if leaving.load(Ordering::Relaxed) && answer.status() != StatusCode::SWITCHING_PROTOCOLS {
                            answer.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
                        }
                        Ok::<_, std::convert::Infallible>(answer)
                    }
                });
                let conn = builder
                    .serve_connection(TokioIo::new(conn), TowerToHyperService::new(service))
                    .with_upgrades();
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
    use axum::body::Bytes;
    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::http::answers::Answers;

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

    const MIB: usize = 1024 * 1024;

    /// A listener whose every answer has a place and is as long as the path says, and the count of its places.
    async fn counted() -> (SocketAddr, Answers) {
        let answers = Answers::default();
        let count = answers.clone();
        let app = Router::new().fallback(move |uri: Uri| async move {
            let length = uri.path()[1..].parse().unwrap();
            let place = count.take([198, 51, 100, 1].into(), length).unwrap();
            (axum::Extension(place), vec![b'a'; length])
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, app, std::future::pending()));
        (addr, answers)
    }

    /// A client for which its own kernel takes no more than about `buffer`, whatever the machine allows.
    async fn client_of(addr: SocketAddr, buffer: u32) -> TcpStream {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(buffer).unwrap();
        socket.connect(addr).await.unwrap()
    }

    async fn ask(client: &mut TcpStream, length: usize) {
        let head = format!("GET /{length} HTTP/1.1\r\nhost: a\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
    }

    /// Reads an answer to its end: the length of its body.
    async fn take(client: &mut TcpStream) -> usize {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).unwrap().parse().unwrap();
        let mut body = vec![0; length];
        client.read_exact(&mut body).await.unwrap();
        assert!(body.iter().all(|byte| *byte == b'a'));
        length
    }

    async fn until(answers: &Answers, held: usize) {
        for _ in 0..200 {
            if answers.held() == held {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{} bytes held, not {held}", answers.held());
    }

    #[tokio::test]
    async fn an_answer_keeps_its_place_until_it_is_sent() {
        let (addr, answers) = counted().await;
        let mut client = client_of(addr, 200_000).await;
        // One after the other on the same connection, short ones and long ones.
        for length in [20_000, 8 * MIB, 200_000, 0, 8 * MIB] {
            ask(&mut client, length).await;
            assert_eq!(take(&mut client).await, length);
            until(&answers, 0).await;
        }
        // Two requests at once are answered in turn, the first one while nobody reads.
        ask(&mut client, MIB).await;
        ask(&mut client, 30_000).await;
        client.readable().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(answers.held(), MIB);
        assert_eq!((take(&mut client).await, take(&mut client).await), (MIB, 30_000));
        until(&answers, 0).await;
        // The kernel has taken all of this one and cannot send it: the place stays.
        let mut idle = client_of(addr, 4_096).await;
        ask(&mut idle, 100_000).await;
        idle.readable().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(answers.held(), 100_000);
        drop(idle);
        until(&answers, 0).await;
        // The client goes in the middle of its answer.
        ask(&mut client, 8 * MIB).await;
        client.read_u8().await.unwrap();
        assert_eq!(answers.held(), 8 * MIB);
        drop(client);
        until(&answers, 0).await;
    }

    #[tokio::test]
    async fn the_kernel_takes_little_of_an_answer_that_nobody_reads() {
        let (addr, answers) = counted().await;
        let mut client = client_of(addr, 200_000).await;
        // Read once, fast: from then on the kernel would take megabytes ahead of the client.
        ask(&mut client, 32 * MIB).await;
        take(&mut client).await;
        until(&answers, 0).await;
        ask(&mut client, 32 * MIB).await;
        client.readable().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let unsent = unsent_at(addr);
        assert!(unsent <= 4 * u64::from(UNSENT), "{unsent} bytes wait in the kernel");
        assert_eq!(answers.held(), 32 * MIB);
    }

    /// What the kernel holds of the answers sent from `addr`, from its own list.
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
