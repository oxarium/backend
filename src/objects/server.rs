//! `oxarium-backend storage`: the S3 our own clients speak, served from [`Store`] on this server.
//!
//! HTTP/1.1 on a single-threaded runtime; every file operation (and the hashing of bodies) runs on
//! a small pool of threads of its own ([`FILE_THREADS`]), never on the one that serves the
//! connections. A thread does a piece of work, at most [`PIECE`] bytes of a transfer: a client that
//! is slow, or stops, holds a connection and two pieces, and no thread. At most [`CONNECTIONS`]
//! connections, [`PEER_CONNECTIONS`] of them from one address, and [`KEY_REQUESTS`] requests of one
//! key id from one address at a time: a database that was taken over does not stop the others'
//! archiving, nor a build, with its two URLs, what the control plane does under the same key id. A
//! body that stops coming, or an answer nobody takes, for [`STALLED`] ends its connection.
//!
//! Started by its socket (systemd), it exits after [`IDLE_EXIT`] without a connection, and the
//! socket starts it again. A connection is accepted only to be served: one that comes as the
//! process exits, or while all places are taken, waits in the socket. SIGTERM ends the requests in
//! flight first ([`STOP_WITHIN`]).
//!
//! Room: everything but WAL segments is refused with `507` when it would leave the file system
//! less than twice the agent's reserve, or when the storage would hold more than [`CAP_PERCENT`]
//! of it ([`APPS_PERCENT`] for the backups of the apps' disks: the databases' keep their room); WAL
//! segments are taken down to the reserve itself (refusing them would grow `pg_wal` on the same
//! disk). A write counts from its first byte, so that several at once cannot cross a line
//! that each alone would keep, and what a delete frees counts at once.
//!
//! What is stored is counted, and what crashes left is swept, beside the requests and at most once
//! in [`SWEEP_EVERY`], whatever the number of starts. Without a count from the process before (the
//! first start, a crash) WAL segments go at once and the rest waits for the count.

use std::collections::HashMap;
use std::convert::Infallible;
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, EXPECT, HeaderName, HeaderValue, LAST_MODIFIED};
use http::request::Parts;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper_util::rt::TokioTimer;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet, spawn_blocking};
use tokio::time::{Instant, Sleep};

use super::answer;
use super::checksum::{Expected, Hasher, Wanted};
use super::chunked::{Decoder, Mode};
use super::error::{Code, S3Error};
use super::keys::{APPS, ARTIFACTS, ARTIFACTS_MAX, Principal, Root, check_key};
use super::request::{self, Body, OBJECT_MAX, Operation, Range, XML_MAX};
use super::sigv4::{self, Payload, Verified};
use super::store::{self, Reader, Store, Writer};
use super::xml;
use crate::in_turn::in_turn;

/// Threads for file work, whatever the number of transfers.
pub const FILE_THREADS: usize = 4;
/// The bytes of a transfer a thread reads or writes at a time.
pub const PIECE: usize = 256 * 1024;
/// What comes in less than this is copied together. Each part of a body keeps the whole buffer it
/// was read into (8 KiB at least): one that came byte by byte would hold gigabytes for a [`PIECE`].
const SMALL: usize = 2 * 1024;
pub const CONNECTIONS: usize = 64;
/// One more from the same address is closed.
pub const PEER_CONNECTIONS: usize = 24;
/// One more of the same key id and address is answered `503 SlowDown`, which the AWS SDKs wait on
/// and repeat.
/// WAL-G has at most 12 (4 parts of a backup, 4 of a segment, 4 reads).
pub const KEY_REQUESTS: usize = 16;
/// How long a client may leave its body, or our answer, standing.
pub const STALLED: Duration = Duration::from_secs(30);
pub const IDLE_EXIT: Duration = Duration::from_secs(60);
/// How long the requests in flight may take to end after SIGTERM (less than `TimeoutStopSec=`).
pub const STOP_WITHIN: Duration = Duration::from_secs(20);
/// How long a connection just accepted may take to ask, after SIGTERM.
const FIRST_REQUEST: Duration = Duration::from_secs(1);
pub const CAP_PERCENT: u64 = 30;
/// What the storage holds at most after a write of an app's backup.
pub const APPS_PERCENT: u64 = 20;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADERS: usize = 64;
/// The request head: S3 allows 8 KiB of headers; with the request line, twice that.
const MAX_HEAD: usize = 16 * 1024;
/// How much of a refused request's body is read on, and for how long, before the answer.
const DRAIN_MAX: u64 = 32 << 20;
const DRAIN_WITHIN: Duration = Duration::from_secs(10);
pub const SWEEP_EVERY: Duration = Duration::from_secs(60 * 60);
/// A sweep that is due waits this long after the start: a request came with it.
const SWEEP_AFTER_START: Duration = Duration::from_secs(10);
/// How long a write waits for the first count before it is asked to come again.
const COUNT_WITHIN: Duration = Duration::from_secs(20);
/// How long file work may still run when everything else has ended.
const LAST_WORK: Duration = Duration::from_secs(2);

/// What the storage serves.
pub struct Settings {
    /// The data root (`StateDirectory=`).
    pub data: PathBuf,
    /// The one bucket.
    pub bucket: String,
    pub root: Root,
    /// Exit after this long without a connection (socket activation).
    pub idle_exit: Option<Duration>,
    pub tuning: Tuning,
}

/// What only a test sets otherwise.
pub struct Tuning {
    /// Seconds added to the clock, for replaying recorded requests.
    pub clock_skew: i64,
    /// `None`: from the size of the disk.
    pub limits: Option<Limits>,
    pub stalled: Duration,
    /// Before the first count, if one is needed.
    pub count_after: Duration,
}

impl Default for Tuning {
    fn default() -> Self {
        Self { clock_skew: 0, limits: None, stalled: STALLED, count_after: Duration::ZERO }
    }
}

/// What a write must leave, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The disk's free space a WAL segment must leave; anything else must leave twice this.
    pub reserve: u64,
    /// The most the storage holds; WAL segments are taken above it.
    pub cap: u64,
}

impl Limits {
    /// For a file system of `total` bytes: the agent's read-only line (5 %, between 1 and 10 GiB),
    /// and [`CAP_PERCENT`].
    fn of(total: u64) -> Self {
        Self { reserve: (total / 20).clamp(1 << 30, 10 << 30), cap: total / 100 * CAP_PERCENT }
    }

    /// For a write of `key`.
    fn at(self, key: &str) -> Self {
        let cap = if key.starts_with(APPS) { self.cap / CAP_PERCENT * APPS_PERCENT } else { self.cap };
        Self { cap, ..self }
    }

    /// Whether `len` more bytes leave enough: `free` on the disk now, `used` by the storage, and
    /// what other writes still bring.
    fn allow(self, wal: bool, len: u64, free: u64, used: u64, others: OnItsWay) -> bool {
        let unwritten = others.announced.saturating_sub(others.written);
        let left = free.saturating_sub(unwritten).saturating_sub(len);
        if wal {
            return left >= self.reserve;
        }
        left >= self.reserve.saturating_mul(2) && used.saturating_add(others.announced).saturating_add(len) <= self.cap
    }
}

/// Whether a key is a WAL segment (WAL-G's `wal_005/`), taken down to the reserve.
fn is_wal(key: &str) -> bool {
    !key.starts_with(APPS) && key.split('/').any(|part| part == "wal_005")
}

/// The longest object a PUT may bring to `key`. A build puts its result with a presigned URL, which
/// cannot say how long that will be, and what runs there is anybody's code.
fn object_max(key: Option<&str>) -> u64 {
    if key.is_some_and(|key| key.starts_with(ARTIFACTS)) { ARTIFACTS_MAX } else { OBJECT_MAX }
}

/// What the running writes said they bring, and how much of it is in their files (and so no
/// longer free on the disk).
#[derive(Clone, Copy, Debug, Default)]
struct OnItsWay {
    announced: u64,
    written: u64,
}

struct Room {
    data: PathBuf,
    limits: Option<Limits>,
    on_its_way: Mutex<OnItsWay>,
}

impl Room {
    fn on_its_way(&self) -> std::sync::MutexGuard<'_, OnItsWay> {
        self.on_its_way.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The disk's size and what of it is free, in bytes.
    fn disk(&self) -> Option<(u64, u64)> {
        let st = rustix::fs::statvfs(&self.data).ok()?;
        Some((st.f_blocks.saturating_mul(st.f_frsize), st.f_bavail.saturating_mul(st.f_frsize)))
    }
}

/// A write's bytes in the room, from its start until it is stored or given up.
struct Coming {
    shared: Arc<Shared>,
    len: u64,
    written: u64,
}

impl Coming {
    /// Room for `len` more bytes at `key`, or `507`.
    fn begin(shared: &Arc<Shared>, key: &str, len: u64) -> Result<Self, S3Error> {
        let room = &shared.room;
        let mut on_its_way = room.on_its_way();
        // A disk that does not tell its size is left to refuse the write itself.
        if let Some((total, free)) = room.disk() {
            let limits = room.limits.unwrap_or_else(|| Limits::of(total));
            if !limits.at(key).allow(is_wal(key), len, free, shared.store.used(), *on_its_way) {
                return Err(S3Error::new(Code::InsufficientStorage, "the server's disk is too full for this"));
            }
        }
        on_its_way.announced += len;
        Ok(Self { shared: shared.clone(), len, written: 0 })
    }

    fn wrote(&mut self, bytes: u64) {
        let bytes = bytes.min(self.len - self.written);
        self.written += bytes;
        self.shared.room.on_its_way().written += bytes;
    }
}

impl Drop for Coming {
    fn drop(&mut self) {
        let mut on_its_way = self.shared.room.on_its_way();
        on_its_way.announced -= self.len;
        on_its_way.written -= self.written;
    }
}

/// The places each `K` holds of something, at most `most`.
struct Places<K> {
    most: usize,
    held: Mutex<HashMap<K, usize>>,
}

impl<K: Copy + Eq + Hash> Places<K> {
    fn new(most: usize) -> Arc<Self> {
        Arc::new(Self { most, held: Mutex::default() })
    }

    /// A place for `key`, unless it holds the most already.
    fn take(self: &Arc<Self>, key: K) -> Option<Place<K>> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(key).or_insert(0);
        if *count >= self.most {
            return None;
        }
        *count += 1;
        Some(Place { places: self.clone(), key })
    }
}

/// Given back when dropped.
struct Place<K: Copy + Eq + Hash> {
    places: Arc<Places<K>>,
    key: K,
}

impl<K: Copy + Eq + Hash> Drop for Place<K> {
    fn drop(&mut self) {
        let mut held = self.places.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.key);
            }
        }
    }
}

/// Whose requests are counted together: a presigned URL carries the control plane's key id to
/// wherever it is used.
type Asking = (Principal, IpAddr);

struct Shared {
    /// Requests in flight.
    requests: Arc<Places<Asking>>,
    /// Connections, by address.
    peers: Arc<Places<IpAddr>>,
    store: Store,
    room: Room,
    bucket: String,
    root: Root,
    clock_skew: i64,
    stalled: Duration,
    count_after: Duration,
    /// Whether [`Store::used`] can be trusted.
    counted: watch::Sender<bool>,
    /// Unix seconds; 0 before the first sweep.
    swept_at: AtomicI64,
}

impl Shared {
    fn open(settings: Settings) -> Result<Self, String> {
        let store = Store::open(&settings.data, &[settings.bucket.as_str()])
            .map_err(|e| format!("cannot open {}: {e}", settings.data.display()))?;
        let swept = store.resume();
        Ok(Self {
            requests: Places::new(KEY_REQUESTS),
            peers: Places::new(PEER_CONNECTIONS),
            store,
            count_after: settings.tuning.count_after,
            counted: watch::Sender::new(swept.is_some()),
            swept_at: AtomicI64::new(swept.unwrap_or(0)),
            room: Room { data: settings.data, limits: settings.tuning.limits, on_its_way: Mutex::default() },
            bucket: settings.bucket,
            root: settings.root,
            clock_skew: settings.tuning.clock_skew,
            stalled: settings.tuning.stalled,
        })
    }

    /// How long until the first sweep of this process.
    fn sweep_in(&self) -> Duration {
        if !*self.counted.borrow() {
            return self.count_after;
        }
        let age = store::now().saturating_sub(self.swept_at.load(Ordering::Relaxed));
        SWEEP_EVERY.saturating_sub(Duration::from_secs(u64::try_from(age).unwrap_or(0))).max(SWEEP_AFTER_START)
    }

    /// Counts what is stored and removes what was left behind (on a file thread).
    fn sweep(&self) {
        self.store.count();
        self.counted.send_replace(true);
        let swept = self.store.sweep(store::now());
        if swept != store::Swept::default() {
            tracing::info!(?swept, "swept what was left");
        }
        self.swept_at.store(store::now(), Ordering::Relaxed);
    }

    /// Waits for the count of what is stored, which the cap is held against.
    async fn counted(&self) -> Result<(), S3Error> {
        let mut counted = self.counted.subscribe();
        match tokio::time::timeout(COUNT_WITHIN, counted.wait_for(|counted| *counted)).await {
            Ok(Ok(_)) => Ok(()),
            _ => Err(S3Error::new(Code::SlowDown, "what is stored is still being counted")),
        }
    }
}

/// Serves `listeners` until idle (when `idle_exit` is set) or a SIGTERM.
pub fn run(settings: Settings, listeners: Vec<std::net::TcpListener>) -> Result<(), String> {
    run_until(settings, listeners, async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                terminate.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "no handler for SIGTERM: it ends requests in flight");
                std::future::pending().await
            }
        }
    })
}

fn run_until(
    settings: Settings,
    listeners: Vec<std::net::TcpListener>,
    stop: impl Future<Output = ()>,
) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(FILE_THREADS)
        .thread_name("oxarium-storage-file")
        .build()
        .map_err(|e| format!("no runtime: {e}"))?;
    let idle_exit = settings.idle_exit;
    let shared = Arc::new(Shared::open(settings)?);
    let served = runtime.block_on(serve(&shared, listeners, idle_exit, stop));
    runtime.shutdown_timeout(LAST_WORK);
    if *shared.counted.borrow() {
        shared.store.leave(shared.swept_at.load(Ordering::Relaxed));
    }
    served
}

async fn serve(
    shared: &Arc<Shared>,
    listeners: Vec<std::net::TcpListener>,
    idle_exit: Option<Duration>,
    stop: impl Future<Output = ()>,
) -> Result<(), String> {
    let listeners = listeners
        .into_iter()
        .map(|listener| {
            listener.set_nonblocking(true)?;
            TcpListener::from_std(listener)
        })
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| format!("socket: {e}"))?;
    let (stopping, _) = watch::channel(());
    let mut open: JoinSet<()> = JoinSet::new();
    let mut last_seen = Instant::now();
    let mut sweep_at = Instant::now() + shared.sweep_in();
    let mut sweeping: Option<JoinHandle<()>> = None;
    let mut stop = std::pin::pin!(stop);
    loop {
        let quiet = open.is_empty() && sweeping.is_none();
        let idle_until = idle_exit.filter(|_| quiet).map(|idle| last_seen + idle);
        let accepted = tokio::select! {
            biased;
            () = &mut stop => break,
            Some(_) = open.join_next() => {
                last_seen = Instant::now();
                continue;
            }
            () = tokio::time::sleep_until(sweep_at), if sweeping.is_none() => {
                let shared = shared.clone();
                sweeping = Some(spawn_blocking(move || shared.sweep()));
                continue;
            }
            () = ended(&mut sweeping), if sweeping.is_some() => {
                sweeping = None;
                sweep_at = Instant::now() + SWEEP_EVERY;
                continue;
            }
            accepted = accept(&listeners), if open.len() < CONNECTIONS => accepted,
            () = until(idle_until) => {
                // One that came at this very moment is served; one that comes later stays in the
                // socket, and the next process takes it.
                let Some(accepted) = accept_now(&listeners).await else {
                    tracing::debug!("no connection for a while: exiting, the socket stays");
                    break;
                };
                accepted
            }
        };
        match accepted {
            Ok((stream, peer)) => match shared.peers.take(peer.ip().to_canonical()) {
                Some(place) => {
                    open.spawn(connection(shared.clone(), stream, place, stopping.subscribe()));
                }
                None => tracing::debug!(peer = %peer.ip(), "too many connections from one address: closed"),
            },
            Err(e) => {
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    drop(listeners);
    let _ = stopping.send(());
    let rest = async { while open.join_next().await.is_some() {} };
    if tokio::time::timeout(STOP_WITHIN, rest).await.is_err() {
        tracing::warn!("requests in flight took too long to end: cut");
    }
    Ok(())
}

async fn ended(job: &mut Option<JoinHandle<()>>) {
    if let Some(job) = job {
        let _ = job.await;
    }
}

async fn until(when: Option<Instant>) {
    match when {
        Some(when) => tokio::time::sleep_until(when).await,
        None => std::future::pending().await,
    }
}

type Accepted = io::Result<(TcpStream, SocketAddr)>;

fn poll_accept(listeners: &[TcpListener], cx: &mut Context<'_>) -> Poll<Accepted> {
    listeners.iter().map(|listener| listener.poll_accept(cx)).find(Poll::is_ready).unwrap_or(Poll::Pending)
}

/// The next connection. None is taken from a socket but the one given back, dropped or not.
async fn accept(listeners: &[TcpListener]) -> Accepted {
    std::future::poll_fn(|cx| poll_accept(listeners, cx)).await
}

/// A connection that is there already.
async fn accept_now(listeners: &[TcpListener]) -> Option<Accepted> {
    // Lets the runtime ask the kernel what is ready.
    tokio::task::yield_now().await;
    std::future::poll_fn(|cx| match poll_accept(listeners, cx) {
        Poll::Ready(accepted) => Poll::Ready(Some(accepted)),
        Poll::Pending => Poll::Ready(None),
    })
    .await
}

/// Serves one connection, until its client ends it or, when stopping, its request is answered.
async fn connection(shared: Arc<Shared>, stream: TcpStream, place: Place<IpAddr>, mut stopping: watch::Receiver<()>) {
    let peer = place.key;
    let _ = stream.set_nodelay(true);
    let stream = Taken::new(stream, shared.stalled);
    let asked = Arc::new(Notify::new());
    let service = hyper::service::service_fn({
        let asked = asked.clone();
        move |req| {
            asked.notify_one();
            let shared = shared.clone();
            async move { Ok::<_, Infallible>(handle(shared, peer, req).await) }
        }
    });
    let (io, service) = in_turn(stream, service);
    let mut conn = std::pin::pin!(
        http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT)
            .max_headers(MAX_HEADERS)
            .max_buf_size(MAX_HEAD)
            .serve_connection(io, service)
    );
    tokio::select! {
        _ = conn.as_mut() => return,
        _ = stopping.changed() => {}
    }
    // hyper closes a connection that has not asked yet: its request may be on the way.
    tokio::select! {
        _ = conn.as_mut() => return,
        () = asked.notified() => {}
        () = tokio::time::sleep(FIRST_REQUEST) => {}
    }
    conn.as_mut().graceful_shutdown();
    let _ = conn.await;
}

/// A connection whose answers must be taken: a write that waits longer than `limit` for the client
/// is an error, and the connection ends with it.
struct Taken {
    stream: TcpStream,
    limit: Duration,
    /// Runs while a write waits.
    waiting: Option<Pin<Box<Sleep>>>,
}

impl Taken {
    fn new(stream: TcpStream, limit: Duration) -> Self {
        Self { stream, limit, waiting: None }
    }

    fn within(&mut self, cx: &mut Context<'_>, written: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if written.is_ready() {
            self.waiting = None;
            return written;
        }
        let limit = self.limit;
        let waiting = self.waiting.get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        ready!(waiting.as_mut().poll(cx));
        // What the kernel still holds for this client is dropped with the connection.
        let _ = self.stream.set_zero_linger();
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for Taken {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Taken {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.within(cx, written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.within(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// An answer's body: nothing, bytes, or an object read a piece at a time.
pub enum Out {
    Empty,
    Full(Option<Bytes>),
    Object(Reading),
}

/// An object on its way out: the next piece is read while the one before is sent.
pub struct Reading {
    /// The request is in flight until its answer is out.
    _place: Place<Asking>,
    /// For the log, when a read stops.
    key: String,
    here: Option<Bytes>,
    coming: Option<JoinHandle<Result<(Reader, Bytes), S3Error>>>,
    /// Bytes not handed out yet.
    left: u64,
}

impl Reading {
    /// The `left` bytes that `reader` reads, of which the first piece was read already.
    fn new(place: Place<Asking>, key: String, reader: Reader, left: u64, first: Bytes) -> Self {
        let coming = read_on(reader, left - first.len() as u64);
        Self { _place: place, key, here: Some(first), coming, left }
    }

    fn poll_piece(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, S3Error>>> {
        let bytes = match (self.here.take(), &mut self.coming) {
            (Some(bytes), _) => bytes,
            (None, None) => return Poll::Ready(None),
            (None, Some(job)) => {
                let read = ready!(Pin::new(job).poll(cx)).unwrap_or_else(|_| Err(stopped()));
                self.coming = None;
                match read {
                    Ok((reader, bytes)) => {
                        self.coming = read_on(reader, self.left - bytes.len() as u64);
                        bytes
                    }
                    // The connection is cut before the last byte: the client sees a short read.
                    Err(e) => {
                        tracing::warn!(error = %e, key = self.key, "a read stopped");
                        return Poll::Ready(Some(Err(e)));
                    }
                }
            }
        };
        self.left -= bytes.len() as u64;
        Poll::Ready(Some(Ok(bytes)))
    }
}

/// Reads the next piece on a file thread; nothing when no byte is left.
fn read_on(mut reader: Reader, left: u64) -> Option<JoinHandle<Result<(Reader, Bytes), S3Error>>> {
    (left > 0).then(|| {
        spawn_blocking(move || {
            let bytes = read_piece(&mut reader, left)?;
            Ok((reader, bytes))
        })
    })
}

fn read_piece(reader: &mut Reader, left: u64) -> Result<Bytes, S3Error> {
    let mut buf = vec![0u8; usize::try_from(left).unwrap_or(PIECE).min(PIECE)];
    let n = reader.read(&mut buf)?;
    if n == 0 && left > 0 {
        return Err(S3Error::new(Code::InternalError, "a stored object is shorter than it says"));
    }
    buf.truncate(n);
    Ok(Bytes::from(buf))
}

impl HttpBody for Out {
    type Data = Bytes;
    type Error = S3Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, S3Error>>> {
        match &mut *self {
            Out::Empty => Poll::Ready(None),
            Out::Full(bytes) => Poll::Ready(bytes.take().map(|b| Ok(Frame::data(b)))),
            Out::Object(reading) => reading.poll_piece(cx).map(|next| next.map(|r| r.map(Frame::data))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Out::Empty => true,
            Out::Full(bytes) => bytes.is_none(),
            Out::Object(reading) => reading.here.is_none() && reading.coming.is_none(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Out::Empty => SizeHint::with_exact(0),
            Out::Full(bytes) => SizeHint::with_exact(bytes.as_ref().map_or(0, |b| b.len() as u64)),
            Out::Object(reading) => SizeHint::with_exact(reading.left),
        }
    }
}

fn request_id() -> String {
    let mut buf = [0u8; 8];
    let _ = getrandom::fill(&mut buf);
    data_encoding::HEXUPPER.encode(&buf)
}

fn respond(status: StatusCode, headers: Vec<(HeaderName, HeaderValue)>, body: Out, id: &str) -> Response<Out> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let map = response.headers_mut();
    for (name, value) in headers {
        map.insert(name, value);
    }
    if let Ok(id) = HeaderValue::from_str(id) {
        map.insert(HeaderName::from_static("x-amz-request-id"), id);
    }
    response
}

fn xml_answer(text: String, id: &str) -> Response<Out> {
    let headers = vec![(CONTENT_TYPE, HeaderValue::from_static("application/xml"))];
    respond(StatusCode::OK, headers, Out::Full(Some(Bytes::from(text))), id)
}

fn error_answer(e: &S3Error, resource: &str, id: &str, head: bool) -> Response<Out> {
    let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    if head {
        return respond(status, Vec::new(), Out::Empty, id);
    }
    let headers = vec![(CONTENT_TYPE, HeaderValue::from_static("application/xml"))];
    respond(status, headers, Out::Full(Some(Bytes::from(e.to_xml(resource, id)))), id)
}

async fn handle(shared: Arc<Shared>, peer: IpAddr, req: Request<Incoming>) -> Response<Out> {
    let id = request_id();
    let (parts, incoming) = req.into_parts();
    let mut upload = Upload { incoming, begun: false, stalled: shared.stalled };
    match answer_request(&shared, peer, &parts, &mut upload, &id).await {
        Ok(response) => response,
        Err(e) => {
            let resource = parts.uri.path();
            if e.code == Code::InternalError {
                tracing::warn!(error = %e, resource, "storage request failed");
            }
            let waits = parts.headers.get(EXPECT).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"));
            if (upload.begun || !waits) && e.code != Code::RequestTimeout {
                upload.drain().await;
            }
            error_answer(&e, resource, &id, parts.method == Method::HEAD)
        }
    }
}

fn stopped() -> S3Error {
    S3Error::new(Code::InternalError, "a file operation stopped")
}

/// Runs `job` on a file thread.
async fn on_file_thread<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, S3Error> + Send + 'static,
) -> Result<T, S3Error> {
    spawn_blocking(job).await.unwrap_or_else(|_| Err(stopped()))
}

async fn answer_request(
    shared: &Arc<Shared>,
    peer: IpAddr,
    parts: &Parts,
    upload: &mut Upload,
    id: &str,
) -> Result<Response<Out>, S3Error> {
    let Verified { principal, payload, chunks } =
        sigv4::verify(&shared.root, &parts.method, &parts.uri, &parts.headers, store::now() + shared.clock_skew)?;
    let place = shared
        .requests
        .take((principal, peer))
        .ok_or_else(|| S3Error::new(Code::SlowDown, "too many requests of this key id at once"))?;
    let parsed = request::parse(&parts.method, &parts.uri, &parts.headers)?;
    if parsed.bucket != shared.bucket {
        return Err(S3Error::new(Code::NoSuchBucket, "there is no such bucket"));
    }
    request::authorize(&principal, &parsed.operation)?;
    let body = request::body(&parsed.operation, &parts.headers, payload, object_max(parsed.operation.key()))?;
    let bucket = parsed.bucket;
    let s = shared.clone();
    match parsed.operation {
        Operation::HeadBucket => Ok(respond(StatusCode::OK, Vec::new(), Out::Empty, id)),
        Operation::GetBucketVersioning => Ok(xml_answer(answer::versioning(), id)),
        Operation::HeadObject { key } => {
            let meta = on_file_thread(move || s.store.head(&bucket, &key)).await?;
            Ok(respond(StatusCode::OK, object_headers(&meta), Out::Empty, id))
        }
        Operation::GetObject { key, range } => get(s, place, bucket, key, range, id).await,
        Operation::DeleteObject { key } => {
            on_file_thread(move || s.store.delete(&bucket, &key)).await?;
            Ok(respond(StatusCode::NO_CONTENT, Vec::new(), Out::Empty, id))
        }
        Operation::ListObjectsV2(query) => {
            let page = {
                let (q, b) = (query.clone(), bucket.clone());
                on_file_thread(move || s.store.list(&b, &q)).await?
            };
            Ok(xml_answer(answer::list(&bucket, &query, &page), id))
        }
        Operation::CreateMultipartUpload { key } => {
            if !is_wal(&key) {
                s.counted().await?;
            }
            let (b, k) = (bucket.clone(), key.clone());
            let upload = on_file_thread(move || {
                let _room = Coming::begin(&s, &k, 0)?;
                s.store.create_upload(&b, &k)
            })
            .await?;
            Ok(xml_answer(answer::initiated(&bucket, &key, &upload), id))
        }
        Operation::AbortMultipartUpload { key, upload_id } => {
            on_file_thread(move || s.store.abort(&bucket, &key, &upload_id)).await?;
            Ok(respond(StatusCode::NO_CONTENT, Vec::new(), Out::Empty, id))
        }
        Operation::PutObject { key, only_new } => {
            let content_type = header_text(&parts.headers, CONTENT_TYPE.as_str());
            let target = Target::Object { content_type, only_new };
            write(s, &parts.headers, upload, body, payload, chunks, bucket, key, target, id).await
        }
        Operation::UploadPart { key, upload_id, part } => {
            let target = Target::Part { upload_id, part };
            write(s, &parts.headers, upload, body, payload, chunks, bucket, key, target, id).await
        }
        Operation::CompleteMultipartUpload { key, upload_id } => {
            let bytes = small_body(upload, body).await?;
            let named = xml::parse_complete(&bytes)?;
            let (b, k) = (bucket.clone(), key.clone());
            let meta = on_file_thread(move || s.store.complete(&b, &k, &upload_id, &named)).await?;
            Ok(xml_answer(answer::completed(&bucket, &key, &meta), id))
        }
        Operation::DeleteObjects => {
            let bytes = small_body(upload, body).await?;
            let wanted = Wanted::from_headers(&parts.headers)?;
            let mut hasher = Hasher::new(wanted.checksum.as_ref().map(|c| c.algorithm), wanted.md5.is_some());
            hasher.update(&bytes);
            let signed = match payload {
                Payload::Sha256(hash) => Some(hash),
                _ => None,
            };
            hasher.finish(false).check(&wanted, None, signed.as_ref())?;
            let asked = xml::parse_delete(&bytes)?;
            let answers = on_file_thread(move || Ok(delete_keys(&s.store, &bucket, &principal, &asked.keys))).await?;
            Ok(xml_answer(answer::deleted(&answers, asked.quiet), id))
        }
    }
}

/// DeleteObjects: each key checked and allowed on its own, the allowed ones deleted together.
fn delete_keys(
    store: &Store,
    bucket: &str,
    principal: &Principal,
    keys: &[String],
) -> Vec<(String, Result<(), S3Error>)> {
    let mut answers: Vec<(String, Result<(), S3Error>)> = keys
        .iter()
        .map(|key| {
            let allowed = check_key(key).and_then(|()| {
                if principal.may_write(key) {
                    Ok(())
                } else {
                    Err(S3Error::new(Code::AccessDenied, "this key id does not reach there"))
                }
            });
            (key.clone(), allowed)
        })
        .collect();
    let allowed: Vec<&str> = answers.iter().filter(|(_, a)| a.is_ok()).map(|(k, _)| k.as_str()).collect();
    let mut done = store.delete_many(bucket, &allowed).into_iter();
    for (_, answer) in answers.iter_mut().filter(|(_, a)| a.is_ok()) {
        *answer = done.next().unwrap_or(Ok(()));
    }
    answers
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_owned)
}

fn object_headers(meta: &store::Meta) -> Vec<(HeaderName, HeaderValue)> {
    [
        Some((CONTENT_LENGTH, HeaderValue::from(meta.len))),
        HeaderValue::from_str(&meta.etag()).ok().map(|v| (ETAG, v)),
        HeaderValue::from_str(&answer::http_date(meta.modified)).ok().map(|v| (LAST_MODIFIED, v)),
        HeaderValue::from_str(&meta.content_type).ok().map(|v| (CONTENT_TYPE, v)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

async fn get(
    s: Arc<Shared>,
    place: Place<Asking>,
    bucket: String,
    key: String,
    range: Option<Range>,
    id: &str,
) -> Result<Response<Out>, S3Error> {
    let name = key.clone();
    // The first piece with the header: an object that small is whole, and checked, before the answer.
    let (reader, part, len, first) = on_file_thread(move || {
        let mut reader = s.store.read(&bucket, &key)?;
        let mut len = reader.meta().len;
        let mut part = None;
        if let Some(range) = range {
            let (from, of_it) = range
                .within(len)
                .ok_or_else(|| S3Error::new(Code::InvalidRange, "the object ends before this range"))?;
            part = Some(format!("bytes {from}-{}/{len}", from + of_it - 1));
            reader = reader.only(from, of_it)?;
            len = of_it;
        }
        let first = read_piece(&mut reader, len)?;
        Ok((reader, part, len, first))
    })
    .await?;
    let mut headers = object_headers(reader.meta());
    let mut status = StatusCode::OK;
    if let Some(part) = part.and_then(|part| HeaderValue::from_str(&part).ok()) {
        // The length of what comes, not of the object.
        headers.extend([(CONTENT_LENGTH, HeaderValue::from(len)), (CONTENT_RANGE, part)]);
        status = StatusCode::PARTIAL_CONTENT;
    }
    let body = if first.is_empty() { Out::Empty } else { Out::Object(Reading::new(place, name, reader, len, first)) };
    Ok(respond(status, headers, body, id))
}

/// A request's body.
struct Upload {
    incoming: Incoming,
    /// Whether any of it was asked for: a client that sent `Expect: 100-continue` sends nothing
    /// until then.
    begun: bool,
    stalled: Duration,
}

impl Upload {
    /// The next data; `None` at the end. Waits `stalled` at most.
    async fn next(&mut self) -> Result<Option<Bytes>, S3Error> {
        self.begun = true;
        loop {
            let frame = tokio::time::timeout(self.stalled, self.incoming.frame())
                .await
                .map_err(|_| S3Error::new(Code::RequestTimeout, "the body stopped coming"))?;
            match frame {
                None => return Ok(None),
                Some(Err(_)) => return Err(S3Error::new(Code::IncompleteBody, "the body ended early")),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }

    /// The next [`PIECE`], or what was left: the data, its length, and whether more comes.
    async fn piece(&mut self) -> (Vec<Bytes>, u64, Result<bool, S3Error>) {
        let mut piece = Gathered::default();
        let more = loop {
            if piece.len >= PIECE as u64 {
                break Ok(true);
            }
            match self.next().await {
                Ok(Some(data)) => piece.add(data),
                Ok(None) => break Ok(false),
                Err(e) => break Err(e),
            }
        };
        let len = piece.len;
        (piece.into_list(), len, more)
    }

    /// Reads on what is left of a refused request's body. A client reads the answer when it has
    /// sent its body; a connection closed with bytes unread is reset, and the answer with it.
    async fn drain(&mut self) {
        let mut len = 0;
        let rest = async {
            while len < DRAIN_MAX {
                match self.incoming.frame().await {
                    Some(Ok(frame)) => len += frame.data_ref().map_or(0, |data| data.len() as u64),
                    Some(Err(_)) | None => return,
                }
            }
        };
        let _ = tokio::time::timeout(DRAIN_WITHIN, rest).await;
    }
}

/// The data of one [`PIECE`]: large parts as they came, and each run of [`SMALL`] ones as one.
#[derive(Default)]
struct Gathered {
    list: Vec<Bytes>,
    run: Vec<u8>,
    len: u64,
}

impl Gathered {
    fn add(&mut self, data: Bytes) {
        self.len += data.len() as u64;
        if data.len() < SMALL {
            self.run.extend_from_slice(&data);
        } else {
            self.end_run();
            self.list.push(data);
        }
    }

    fn end_run(&mut self) {
        if !self.run.is_empty() {
            self.list.push(Bytes::from(std::mem::take(&mut self.run)));
        }
    }

    fn into_list(mut self) -> Vec<Bytes> {
        self.end_run();
        self.list
    }
}

/// Reads a small body (an XML request) whole, within its length and [`XML_MAX`].
async fn small_body(upload: &mut Upload, body: Body) -> Result<Vec<u8>, S3Error> {
    let len = match body {
        Body::Plain { len } if len <= XML_MAX => len,
        _ => return Err(S3Error::new(Code::InvalidRequest, "this request's body is plain XML")),
    };
    let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    while let Some(data) = upload.next().await? {
        out.extend_from_slice(&data);
        if out.len() as u64 > len {
            return Err(S3Error::new(Code::IncompleteBody, "the body is longer than it said"));
        }
    }
    if out.len() as u64 != len {
        return Err(S3Error::new(Code::IncompleteBody, "the body is shorter than it said"));
    }
    Ok(out)
}

/// A write in progress: it goes to a file thread with each piece of the body and comes back.
struct Sink {
    /// There until the write ends.
    writer: Option<Writer>,
    decoder: Option<Decoder>,
    coming: Coming,
}

impl Sink {
    fn take(mut self, piece: &[Bytes]) -> Result<Self, S3Error> {
        let writer = self.writer.as_mut().ok_or_else(stopped)?;
        for data in piece {
            match &mut self.decoder {
                Some(decoder) => decoder.feed(data, &mut |decoded| writer.write(decoded))?,
                None => writer.write(data)?,
            }
        }
        self.coming.wrote(piece.iter().map(|data| data.len() as u64).sum());
        Ok(self)
    }

    /// The write, and the checksum its trailer carried.
    fn end(&mut self) -> Result<(Writer, Option<Expected>), S3Error> {
        let trailer = match self.decoder.take() {
            Some(decoder) => decoder.finish()?,
            None => None,
        };
        Ok((self.writer.take().ok_or_else(stopped)?, trailer))
    }
}

/// A write given up removes its file: file work, too.
impl Drop for Sink {
    fn drop(&mut self) {
        if let Some(writer) = self.writer.take()
            && let Ok(runtime) = Handle::try_current()
        {
            runtime.spawn_blocking(move || drop(writer));
        }
    }
}

/// Takes a body of `wire_len` bytes in: a piece is written while the next one comes. Gives back
/// the write and the last piece, for the job that ends it.
async fn receive(upload: &mut Upload, sink: Sink, wire_len: u64) -> Result<(Sink, Vec<Bytes>), S3Error> {
    let mut here = Some(sink);
    let mut writing: Option<JoinHandle<Result<Sink, S3Error>>> = None;
    let mut came = 0;
    loop {
        let (piece, len, more) = upload.piece().await;
        // The write's own error goes first: whatever else went wrong came after it.
        if let Some(job) = writing.take() {
            here = Some(job.await.unwrap_or_else(|_| Err(stopped()))?);
        }
        let more = more?;
        came += len;
        if came > wire_len {
            return Err(S3Error::new(Code::IncompleteBody, "the body is longer than it said"));
        }
        let sink = here.take().ok_or_else(stopped)?;
        if !more {
            if came != wire_len {
                return Err(S3Error::new(Code::IncompleteBody, "the body is shorter than it said"));
            }
            return Ok((sink, piece));
        }
        writing = Some(spawn_blocking(move || sink.take(&piece)));
    }
}

enum Target {
    Object { content_type: Option<String>, only_new: bool },
    Part { upload_id: String, part: u16 },
}

/// A PUT of an object or a part: decoded, hashed and written a piece at a time, checked against
/// what the client said, and committed.
#[allow(clippy::too_many_arguments)]
async fn write(
    s: Arc<Shared>,
    headers: &HeaderMap,
    upload: &mut Upload,
    body: Body,
    payload: Payload,
    chunks: sigv4::ChunkSigner,
    bucket: String,
    key: String,
    target: Target,
    id: &str,
) -> Result<Response<Out>, S3Error> {
    let decoded_len = body.decoded_len();
    let wire_len = match body {
        Body::None => 0,
        Body::Plain { len } => len,
        Body::Chunked { wire_len, .. } => wire_len,
    };
    let wanted = Wanted::from_headers(headers)?;
    let algorithm = wanted.checksum.as_ref().map(|c| c.algorithm).or(wanted.trailer);
    let mode = match (body, payload) {
        (Body::Chunked { .. }, Payload::StreamingSigned) => Some(Mode::Signed(chunks)),
        (Body::Chunked { .. }, _) => Some(Mode::UnsignedTrailer(wanted.trailer)),
        _ => None,
    };
    let signed = match payload {
        Payload::Sha256(hash) => Some(hash),
        _ => None,
    };
    if !is_wal(&key) {
        s.counted().await?;
    }
    let (shared, name, md5) = (s.clone(), key.clone(), wanted.md5.is_some());
    let sink = on_file_thread(move || {
        let coming = Coming::begin(&shared, &name, decoded_len)?;
        let writer = Some(shared.store.writer(algorithm, md5)?);
        Ok(Sink { writer, decoder: mode.map(|m| Decoder::new(m, decoded_len)), coming })
    })
    .await?;
    let (sink, last) = receive(upload, sink, wire_len).await?;
    let (etag, echo) = on_file_thread(move || {
        let mut sink = sink.take(&last)?;
        let (writer, trailer) = sink.end()?;
        let sums = writer.sums();
        if sums.len != decoded_len {
            return Err(S3Error::new(Code::IncompleteBody, "the body is not as long as it said"));
        }
        sums.check(&wanted, trailer.as_ref(), signed.as_ref())?;
        let echo = sums.checksum.as_ref().map(|c| (c.algorithm.header(), data_encoding::BASE64.encode(&c.value)));
        let etag = match target {
            Target::Object { content_type, only_new } => {
                s.store.commit(&bucket, &key, writer, content_type.as_deref(), only_new)?.etag()
            }
            Target::Part { upload_id, part } => s.store.commit_part(&bucket, &key, &upload_id, part, writer)?,
        };
        Ok((etag, echo))
    })
    .await?;
    // The ETag, and the client's checksum given back as S3 does.
    let mut headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
    if let Ok(value) = HeaderValue::from_str(&etag) {
        headers.push((ETAG, value));
    }
    if let Some((name, value)) = echo
        && let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(&value))
    {
        headers.push((name, value));
    }
    Ok(respond(StatusCode::OK, headers, Out::Empty, id))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    use super::super::golden::{self, Recorded};
    use super::super::keys::CONTROL_ID;
    use super::*;

    /// A data root of its own, removed after the test.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("oxarium-storage-{}", request_id()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The test machine's disk may be small: the lines are tested on their own.
    fn tuning() -> Tuning {
        Tuning { limits: Some(Limits { reserve: 0, cap: u64::MAX }), ..Tuning::default() }
    }

    fn settings(data: &Scratch, idle_exit: Option<Duration>, tuning: Tuning) -> Settings {
        let (data, bucket) = (data.0.clone(), "oxarium-backups".to_owned());
        Settings { data, bucket, root: Root::new(*golden::ROOT), idle_exit, tuning }
    }

    /// A server on a loopback port, stopped as by a SIGTERM when it goes.
    struct Server {
        addr: SocketAddr,
        data: Arc<Scratch>,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<Result<(), String>>>,
    }

    impl Server {
        fn on(data: Arc<Scratch>, tuning: Tuning) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let settings = settings(&data, None, tuning);
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let thread = std::thread::spawn(move || {
                run_until(settings, vec![listener], async move {
                    let _ = stopped.await;
                })
            });
            Self { addr, data, stop: Some(stop), thread: Some(thread) }
        }

        fn stop(&mut self) {
            self.stop = None;
        }

        /// Stops it and waits for its end.
        fn end(&mut self) {
            self.stop();
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap().unwrap();
            }
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                self.end();
            }
        }
    }

    fn start(clock_skew: i64) -> Server {
        start_with(Tuning { clock_skew, ..tuning() })
    }

    fn start_with(tuning: Tuning) -> Server {
        Server::on(Arc::new(Scratch::new()), tuning)
    }

    struct Answer {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Answer {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        }
    }

    /// One request on a connection of its own, as the bytes given.
    fn send(addr: SocketAddr, method: &str, target: &str, headers: &[(String, String)], body: &[u8]) -> Answer {
        let mut stream = begin(addr, method, target, headers);
        stream.write_all(body).unwrap();
        answer(&mut stream, method)
    }

    /// A connection with a request's head sent on it.
    fn begin(addr: SocketAddr, method: &str, target: &str, headers: &[(String, String)]) -> TcpStream {
        begin_on(TcpStream::connect(addr).unwrap(), method, target, headers)
    }

    fn begin_on(mut stream: TcpStream, method: &str, target: &str, headers: &[(String, String)]) -> TcpStream {
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut head = format!("{method} {target} HTTP/1.1\r\n");
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream
    }

    fn answer(stream: &mut TcpStream, method: &str) -> Answer {
        let mut raw = Vec::new();
        let mut buf = [0u8; 65536];
        let split = loop {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0, "the server closed before answering");
            raw.extend_from_slice(&buf[..n]);
            if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
        };
        let text = String::from_utf8_lossy(&raw[..split]).into_owned();
        let mut lines = text.split("\r\n");
        let status = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
        let headers: Vec<(String, String)> =
            lines.filter_map(|l| l.split_once(':')).map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned())).collect();
        let mut body = raw[split + 4..].to_vec();
        let len: usize = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, v)| v.parse().unwrap());
        let expect = if method == "HEAD" || status == 204 { 0 } else { len };
        while body.len() < expect {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0, "the body ended early");
            body.extend_from_slice(&buf[..n]);
        }
        Answer { status, headers, body }
    }

    fn replay(addr: SocketAddr, r: &Recorded) -> Answer {
        let headers: Vec<(String, String)> =
            r.headers.iter().map(|(n, v)| (n.as_str().to_owned(), v.to_str().unwrap().to_owned())).collect();
        let body = r.body.clone().unwrap_or_default();
        assert_eq!(body.len() as u64, r.body_len);
        send(addr, r.method.as_str(), &r.uri.to_string(), &headers, &body)
    }

    // WAL-G's own requests, recorded byte for byte, sent to the server: a segment pushed (after its
    // eight probes) and fetched back, a backup's absence asked, the versioning, two lists, a delete
    // of many. Over http the body is plain; over https it came in aws-chunked with a trailer.
    #[test]
    fn walg_against_the_server() {
        for text in [include_str!("golden/walg-http.jsonl"), include_str!("golden/walg-https.jsonl")] {
            let all = golden::recorded(text);
            let server = start(golden::time_of(&all[0].headers) - store::now());
            let addr = server.addr;
            let mut statuses = Vec::new();
            let mut pushed = 0;
            for r in &all {
                let query = r.uri.query().unwrap_or("");
                if query.contains("uploads") || query.contains("uploadId") {
                    continue; // Multipart: the recorder's upload id and ETags are not ours.
                }
                let answer = replay(addr, r);
                if r.method == Method::PUT {
                    pushed = r
                        .headers
                        .get("x-amz-decoded-content-length")
                        .or_else(|| r.headers.get("content-length"))
                        .map(|v| v.to_str().unwrap().parse::<usize>().unwrap())
                        .unwrap();
                    assert!(answer.header("etag").is_some_and(|e| e.starts_with('"')));
                    assert!(answer.header("x-amz-checksum-crc32").is_some(), "the checksum given back");
                }
                if r.method == Method::GET && answer.status == 200 && query.contains("GetObject") {
                    assert_eq!(answer.body.len(), pushed, "wal-fetch gets what wal-push put");
                }
                statuses.push((r.method.as_str().to_owned(), answer.status));
            }
            let codes: Vec<u16> = statuses.iter().map(|(_, s)| *s).collect();
            assert_eq!(
                codes,
                [404, 404, 404, 404, 404, 404, 404, 404, 200, 200, 200, 404, 200, 200, 200, 200],
                "{statuses:?}"
            );
        }
    }

    fn presigned_send(addr: SocketAddr, url: &url::Url, method: &str, extra: &[(&str, &str)], body: &[u8]) -> Answer {
        let mut headers = vec![("Host".to_owned(), format!("{}:{}", url.host_str().unwrap(), url.port().unwrap()))];
        headers.extend(extra.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned())));
        send(addr, method, &url[url::Position::BeforePath..], &headers, body)
    }

    /// Presigned requests of one key id.
    struct As {
        addr: SocketAddr,
        /// From another address of this machine than the usual one.
        from: Option<&'static str>,
        bucket: rusty_s3::Bucket,
        credentials: rusty_s3::Credentials,
    }

    impl As {
        fn new(addr: SocketAddr, id: &str) -> Self {
            let endpoint = format!("http://{addr}").parse().unwrap();
            let bucket = rusty_s3::Bucket::new(endpoint, rusty_s3::UrlStyle::Path, "oxarium-backups", "local").unwrap();
            let secret = Root::new(*golden::ROOT).secret_for(id);
            Self { addr, from: None, bucket, credentials: rusty_s3::Credentials::new(id, secret) }
        }

        fn connect(&self) -> TcpStream {
            match self.from {
                Some(ip) => connect_from(ip, self.addr),
                None => TcpStream::connect(self.addr).unwrap(),
            }
        }

        fn url(&self, method: &str, key: &str) -> url::Url {
            use rusty_s3::S3Action;
            let (who, valid) = (Some(&self.credentials), Duration::from_secs(300));
            match method {
                "PUT" => self.bucket.put_object(who, key).sign(valid),
                "GET" => self.bucket.get_object(who, key).sign(valid),
                "HEAD" => self.bucket.head_object(who, key).sign(valid),
                "DELETE" => self.bucket.delete_object(who, key).sign(valid),
                _ => panic!("no URL for {method}"),
            }
        }

        fn ask(&self, method: &str, key: &str, body: &[u8]) -> Answer {
            let mut stream = self.begin(method, key, body.len());
            stream.write_all(body).unwrap();
            answer(&mut stream, method)
        }

        /// A PUT whose body the server asked for (`100 Continue`), all of it still to be sent.
        fn begin_put(&self, key: &str, len: usize) -> TcpStream {
            let url = self.url("PUT", key);
            let headers = [("Host", self.addr.to_string()), ("Content-Length", len.to_string())];
            let mut headers: Vec<_> = headers.into_iter().map(|(n, v)| (n.to_owned(), v)).collect();
            headers.push(("Expect".to_owned(), "100-continue".to_owned()));
            let mut stream = begin_on(self.connect(), "PUT", &url[url::Position::BeforePath..], &headers);
            let mut line = [0u8; 25];
            stream.read_exact(&mut line).unwrap();
            assert_eq!(&line, b"HTTP/1.1 100 Continue\r\n\r\n");
            stream
        }

        /// The head of a request whose body, of `len` bytes, is still to be sent.
        fn begin(&self, method: &str, key: &str, len: usize) -> TcpStream {
            let url = self.url(method, key);
            let mut headers = vec![("Host".to_owned(), self.addr.to_string())];
            if method == "PUT" {
                headers.push(("Content-Length".to_owned(), len.to_string()));
            }
            begin_on(self.connect(), method, &url[url::Position::BeforePath..], &headers)
        }
    }

    /// Reads until the connection ends; the bytes that came.
    fn read_to_the_end(stream: &mut TcpStream) -> usize {
        let (mut came, mut buf) = (0, [0u8; 65536]);
        loop {
            match stream.read(&mut buf) {
                Ok(0) => return came,
                Ok(n) => came += n,
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return came,
                Err(e) => panic!("the connection did not end: {e}"),
            }
        }
    }

    // WAL-G takes the name of a base backup with a conditional PUT before it sends any data: of
    // eight at once one gets it, and the others hear the code that WAL-G knows.
    #[test]
    fn a_name_is_taken_once() {
        let server = start(0);
        let control = As::new(server.addr, CONTROL_ID);
        let key = "databases/x/backup_reservations/basebackups_005/base_1.json";
        let take = &|body: &[u8]| {
            let len = body.len().to_string();
            let extra = [("If-None-Match", "*"), ("Content-Length", len.as_str())];
            presigned_send(server.addr, &control.url("PUT", key), "PUT", &extra, body)
        };
        let answers: Vec<Answer> = std::thread::scope(|threads| {
            let tries: Vec<_> = (b'0'..b'8').map(|who| threads.spawn(move || take(&[who; 100]))).collect();
            tries.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let (won, late): (Vec<_>, Vec<_>) = answers.iter().enumerate().partition(|(_, a)| a.status == 200);
        assert_eq!((won.len(), late.len()), (1, 7));
        for (_, answer) in late {
            assert_eq!(answer.status, 412);
            assert!(String::from_utf8_lossy(&answer.body).contains("<Code>PreconditionFailed</Code>"));
        }
        let kept = control.ask("GET", key, b"");
        assert_eq!((kept.status, kept.body), (200, vec![b'0' + u8::try_from(won[0].0).unwrap(); 100]));
        // Without the condition it is a PUT like any other.
        assert_eq!(control.ask("PUT", key, b"over it").status, 200);
        assert_eq!(control.ask("GET", key, b"").body, b"over it");
    }

    // Clients that stop reading hold their connections and no thread: twice as many as there are
    // threads, and others are served at once. After a while they are cut off.
    #[test]
    fn readers_that_stop_hold_nobody_up() {
        let server = start_with(Tuning { stalled: Duration::from_secs(3), ..tuning() });
        let control = As::new(server.addr, CONTROL_ID);
        let big = vec![7u8; 16 << 20];
        assert_eq!(control.ask("PUT", "platform/big", &big).status, 200);
        let mut readers: Vec<TcpStream> =
            (0..2 * FILE_THREADS).map(|_| control.begin("GET", "platform/big", 0)).collect();
        for reader in &mut readers {
            let mut line = [0u8; 12];
            reader.read_exact(&mut line).unwrap();
            assert_eq!(&line, b"HTTP/1.1 200");
        }
        let began = Instant::now();
        assert_eq!(control.ask("PUT", "platform/small", b"small").status, 200);
        assert_eq!(control.ask("HEAD", "platform/small", &[]).status, 200);
        assert!(began.elapsed() < Duration::from_secs(1), "a PUT and a HEAD took {:?}", began.elapsed());
        std::thread::sleep(Duration::from_secs(4));
        for reader in &mut readers {
            assert!(read_to_the_end(reader) < big.len(), "cut off before the end");
        }
    }

    // The other way: a body that stops coming ends its request, and leaves nothing.
    #[test]
    fn a_body_that_stops_ends_its_request() {
        let server = start_with(Tuning { stalled: Duration::from_secs(1), ..tuning() });
        let control = As::new(server.addr, CONTROL_ID);
        let mut writer = control.begin("PUT", "platform/half", 100);
        writer.write_all(&[1; 50]).unwrap();
        let answer = answer(&mut writer, "PUT");
        assert_eq!(answer.status, 400);
        assert!(String::from_utf8_lossy(&answer.body).contains("<Code>RequestTimeout</Code>"));
        assert_eq!(read_to_the_end(&mut writer), 0);
        assert_eq!(control.ask("HEAD", "platform/half", &[]).status, 404);
    }

    /// A PUT signed in its headers, its body in signed chunks of 64 KiB; chunk `wrong` carries
    /// another chunk's signature.
    fn put_in_signed_chunks(addr: SocketAddr, key: &str, data: &[u8], wrong: Option<usize>) -> Answer {
        let t = time::OffsetDateTime::from_unix_timestamp(store::now()).unwrap();
        let day = format!("{:04}{:02}{:02}", t.year(), u8::from(t.month()), t.day());
        let date = format!("{day}T{:02}{:02}{:02}Z", t.hour(), t.minute(), t.second());
        let scope = format!("{day}/local/s3/aws4_request");
        let signing_key = sigv4::signing_key(&Root::new(*golden::ROOT).secret_for(CONTROL_ID), &day, "local");
        let target = format!("/oxarium-backups/{key}");
        let mut headers = vec![
            ("content-encoding".to_owned(), "aws-chunked".to_owned()),
            ("host".to_owned(), addr.to_string()),
            ("x-amz-content-sha256".to_owned(), sigv4::STREAMING_SIGNED.to_owned()),
            ("x-amz-date".to_owned(), date.clone()),
            ("x-amz-decoded-content-length".to_owned(), data.len().to_string()),
        ];
        let lines: String = headers.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
        let names = headers.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(";");
        let canonical = format!("PUT\n{target}\n\n{lines}\n{names}\n{}", sigv4::STREAMING_SIGNED);
        let hash = sigv4::hex(&sigv4::sha256(canonical.as_bytes()));
        let text = format!("{}\n{date}\n{scope}\n{hash}", sigv4::ALGORITHM);
        let seed = sigv4::hmac_sha256(&signing_key, &[text.as_bytes()]);
        let signer = sigv4::ChunkSigner::new(signing_key, &date, &scope, seed);
        let (mut body, mut previous) = (Vec::new(), seed);
        for (i, chunk) in data.chunks(65536).chain([&[][..]]).enumerate() {
            let signature = signer.sign(&previous, &sigv4::sha256(chunk));
            let sent = if wrong == Some(i) { previous } else { signature };
            body.extend_from_slice(format!("{:x};chunk-signature={}\r\n", chunk.len(), sigv4::hex(&sent)).as_bytes());
            body.extend_from_slice(chunk);
            body.extend_from_slice(b"\r\n");
            previous = signature;
        }
        let credential = format!("{CONTROL_ID}/{scope}");
        headers.push((
            "authorization".to_owned(),
            format!(
                "{} Credential={credential},SignedHeaders={names},Signature={}",
                sigv4::ALGORITHM,
                sigv4::hex(&seed)
            ),
        ));
        headers.push(("content-length".to_owned(), body.len().to_string()));
        send(addr, "PUT", &target, &headers, &body)
    }

    // What stops a write is what the client hears, not that its body was not read to the end.
    #[test]
    fn a_bad_chunk_is_the_answer() {
        let server = start(0);
        let addr = server.addr;
        let control = As::new(addr, CONTROL_ID);
        let data: Vec<u8> = (0..3 << 20).map(|i| (i % 253) as u8).collect();
        let right = put_in_signed_chunks(addr, "platform/chunks", &data, None);
        assert_eq!(right.status, 200, "{}", String::from_utf8_lossy(&right.body));
        assert_eq!(control.ask("GET", "platform/chunks", &[]).body, data);
        for wrong in [0, 20, 48] {
            let refused = put_in_signed_chunks(addr, "platform/refused", &data, Some(wrong));
            let text = String::from_utf8_lossy(&refused.body).into_owned();
            assert_eq!(refused.status, 403, "chunk {wrong}: {text}");
            assert!(text.contains("<Code>SignatureDoesNotMatch</Code>"), "chunk {wrong}: {text}");
        }
        assert_eq!(control.ask("HEAD", "platform/refused", &[]).status, 404);
    }

    // The backend's presigned URLs (rusty-s3): a log chunk put and read, its size, a list page, a
    // multipart upload completed twice, a delete of many; a database's key outside its prefix.
    #[test]
    fn the_backends_urls_against_the_server() {
        use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
        let server = start(0);
        let addr = server.addr;
        let root = Root::new(*golden::ROOT);
        let endpoint: url::Url = format!("http://{addr}").parse().unwrap();
        let bucket = Bucket::new(endpoint, UrlStyle::Path, "oxarium-backups", "garage").unwrap();
        let control = Credentials::new(CONTROL_ID, root.secret_for(CONTROL_ID));
        let valid = Duration::from_secs(300);
        let key = "logs/2026/12/24/0190f0e0.ndjson.zst";
        let data = b"a log chunk".repeat(100);
        let length = data.len().to_string();
        let mut put = bucket.put_object(Some(&control), key);
        put.headers_mut().insert("content-length", length.clone());
        let put = put.sign(valid);
        let answer = presigned_send(addr, &put, "PUT", &[("content-length", &length)], &data);
        assert_eq!(answer.status, 200);
        let get = bucket.get_object(Some(&control), key).sign(valid);
        let got = presigned_send(addr, &get, "GET", &[], &[]);
        assert_eq!((got.status, got.body.as_slice()), (200, data.as_slice()));
        assert_eq!(got.header("etag"), answer.header("etag"));
        let head = bucket.head_object(Some(&control), key).sign(valid);
        let head = presigned_send(addr, &head, "HEAD", &[], &[]);
        assert_eq!((head.status, head.header("content-length")), (200, Some(length.as_str())));
        let mut list = bucket.list_objects_v2(Some(&control));
        list.with_prefix("logs/");
        let listed = presigned_send(addr, &list.sign(valid), "GET", &[], &[]);
        let text = String::from_utf8(listed.body).unwrap();
        assert!(text.contains(&format!("<Key>{key}</Key>")) && text.contains("<KeyCount>1</KeyCount>"), "{text}");

        // Multipart: a part of 5 MiB and a short one, completed, and completed again.
        let big_key = "platform/backup-1.tar";
        let create = bucket.create_multipart_upload(Some(&control), big_key).sign(valid);
        let created = presigned_send(addr, &create, "POST", &[("content-length", "0")], &[]);
        let text = String::from_utf8(created.body).unwrap();
        let upload_id = text.split("<UploadId>").nth(1).unwrap().split('<').next().unwrap().to_owned();
        let parts: [Vec<u8>; 2] = [vec![7u8; 5 << 20], b"tail".to_vec()];
        let mut etags = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            let number = i as u16 + 1;
            let url = bucket.upload_part(Some(&control), big_key, number, &upload_id).sign(valid);
            let len = part.len().to_string();
            let sent = presigned_send(addr, &url, "PUT", &[("content-length", &len)], part);
            assert_eq!(sent.status, 200);
            etags.push(sent.header("etag").unwrap().to_owned());
        }
        let complete =
            bucket.complete_multipart_upload(Some(&control), big_key, &upload_id, etags.iter().map(String::as_str));
        let url = complete.sign(valid);
        let body = complete.body();
        let len = body.len().to_string();
        let first = presigned_send(addr, &url, "POST", &[("content-length", &len)], body.as_bytes());
        let again = presigned_send(addr, &url, "POST", &[("content-length", &len)], body.as_bytes());
        assert_eq!((first.status, again.status), (200, 200));
        assert_eq!(first.body, again.body, "the same answer twice");
        let get = bucket.get_object(Some(&control), big_key).sign(valid);
        let got = presigned_send(addr, &get, "GET", &[], &[]);
        assert_eq!(got.body.len(), (5 << 20) + 4);
        assert!(got.header("etag").unwrap().ends_with("-2\""));

        // A database's key: its own prefix only.
        let db = format!("db-{}", golden::DB);
        let creds = Credentials::new(&db, root.secret_for(&db));
        let outside = bucket.get_object(Some(&creds), key).sign(valid);
        assert_eq!(presigned_send(addr, &outside, "GET", &[], &[]).status, 403);

        // A delete of many, with Content-MD5.
        let ids: Vec<_> = [key, big_key, "never"]
            .into_iter()
            .map(|k| rusty_s3::actions::ObjectIdentifier::new(k.to_owned()))
            .collect();
        let delete = bucket.delete_objects(Some(&control), ids.iter());
        let url = delete.sign(valid);
        let (body, md5) = delete.body_with_md5();
        let len = body.len().to_string();
        let deleted =
            presigned_send(addr, &url, "POST", &[("content-md5", &md5), ("content-length", &len)], body.as_bytes());
        let text = String::from_utf8(deleted.body).unwrap();
        assert_eq!(deleted.status, 200, "{text}");
        assert_eq!(text.matches("<Deleted>").count(), 3, "{text}");
        assert_eq!(presigned_send(addr, &get, "GET", &[], &[]).status, 404);
    }

    // systemd holds the socket: a connection that one process does not take waits for the next.
    // Each process here ends the moment it has no connection, and a client asks all the while.
    #[test]
    fn an_idle_exit_loses_no_request() {
        const TIMES: usize = 50;
        let data = Scratch::new();
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let control = As::new(socket.local_addr().unwrap(), CONTROL_ID);
        let exits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = exits.clone();
        let client = std::thread::spawn(move || {
            let mut asked = 0;
            while asked < TIMES || seen.load(std::sync::atomic::Ordering::Relaxed) < TIMES {
                let key = format!("platform/{asked}");
                assert_eq!(control.ask("PUT", &key, key.as_bytes()).status, 200, "PUT {asked}");
                assert_eq!(control.ask("GET", &key, &[]).body, key.as_bytes(), "GET {asked}");
                asked += 1;
            }
        });
        while !client.is_finished() {
            let settings = settings(&data, Some(Duration::ZERO), tuning());
            run_until(settings, vec![socket.try_clone().unwrap()], std::future::pending()).unwrap();
            exits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        client.join().unwrap();
    }

    #[test]
    fn small_parts_of_a_body_are_copied_together() {
        let read = |data: &[u8]| {
            let mut buffer = bytes::BytesMut::with_capacity(8 * 1024);
            buffer.extend_from_slice(data);
            buffer.freeze()
        };
        let large = read(&[7; SMALL]);
        let at = large.as_ptr();
        let mut piece = Gathered::default();
        for _ in 0..10_000 {
            piece.add(read(b"a"));
        }
        piece.add(large);
        piece.add(read(b"end"));
        assert_eq!(piece.len, 10_000 + SMALL as u64 + 3);
        let list = piece.into_list();
        assert_eq!(list.iter().map(Bytes::len).collect::<Vec<_>>(), [10_000, SMALL, 3]);
        assert_eq!(list[1].as_ptr(), at, "a large one stays where it is");
        assert_eq!(list.concat(), [vec![b'a'; 10_000], vec![7; SMALL], b"end".to_vec()].concat());
    }

    #[test]
    fn a_body_that_comes_byte_by_byte_is_stored_whole() {
        let server = start(0);
        let control = As::new(server.addr, CONTROL_ID);
        let body: Vec<u8> = (0..PIECE + 3_000).map(|n| n.to_le_bytes()[0]).collect();
        let mut slow = control.begin_put("platform/slow", body.len());
        slow.set_nodelay(true).unwrap();
        for byte in body[..3_000].chunks(1) {
            slow.write_all(byte).unwrap();
        }
        slow.write_all(&body[3_000..]).unwrap();
        assert_eq!(answer(&mut slow, "PUT").status, 200);
        assert_eq!(control.ask("GET", "platform/slow", &[]).body, body);
    }

    // A SIGTERM: the write in flight ends with its answer and is there afterwards; a connection
    // accepted a moment before is still answered.
    #[test]
    fn stopping_ends_what_has_begun() {
        let mut server = start(0);
        let control = As::new(server.addr, CONTROL_ID);
        let body = vec![5u8; 3 * PIECE];
        let mut slow = control.begin_put("platform/slow", body.len());
        slow.write_all(&body[..PIECE]).unwrap();
        let mut early = TcpStream::connect(server.addr).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        server.stop();
        std::thread::sleep(Duration::from_millis(300));
        let url = control.url("HEAD", "platform/never");
        let target = &url[url::Position::BeforePath..];
        early.write_all(format!("HEAD {target} HTTP/1.1\r\nHost: {}\r\n\r\n", server.addr).as_bytes()).unwrap();
        assert_eq!(answer(&mut early, "HEAD").status, 404);
        assert!(server.thread.as_ref().is_some_and(|t| !t.is_finished()), "it waits for the write");
        slow.write_all(&body[PIECE..]).unwrap();
        assert_eq!(answer(&mut slow, "PUT").status, 200);
        server.end();
        let next = Server::on(server.data.clone(), tuning());
        assert_eq!(As::new(next.addr, CONTROL_ID).ask("GET", "platform/slow", &[]).body, body);
    }

    // The count outlives the process: the next one goes by it and looks at no file. Without it (a
    // crash) the files are counted, and what needs the count waits for that.
    #[test]
    fn the_count_outlives_the_process() {
        let small = || Tuning { limits: Some(Limits { reserve: 0, cap: 5 << 20 }), ..tuning() };
        let full = vec![1u8; 2 << 20];
        let mut server = start_with(small());
        let control = As::new(server.addr, CONTROL_ID);
        assert_eq!(control.ask("PUT", "platform/1", &full).status, 200);
        assert_eq!(control.ask("PUT", "platform/2", &full).status, 200);
        let (data, note) = (server.data.clone(), server.data.0.join("count"));
        assert!(!note.exists(), "a crash now would leave no count");
        server.end();
        assert!(note.exists());
        // Gone behind the storage's back: only one that counts the files knows.
        std::fs::remove_file(data.0.join("objects/oxarium-backups/platform~/1")).unwrap();
        let mut server = Server::on(data.clone(), small());
        let control = As::new(server.addr, CONTROL_ID);
        assert_eq!(control.ask("PUT", "platform/3", &full).status, 507, "by the count left");
        server.end();
        std::fs::remove_file(&note).unwrap();
        let server = Server::on(data, small());
        let control = As::new(server.addr, CONTROL_ID);
        assert_eq!(control.ask("PUT", "platform/3", &full).status, 200, "by the files");
        assert_eq!(control.ask("PUT", "platform/4", &full).status, 507);
    }

    #[test]
    fn a_segment_does_not_wait_for_the_count() {
        let server = start_with(Tuning { count_after: Duration::from_secs(2), ..tuning() });
        let began = Instant::now();
        let database = As::new(server.addr, &format!("db-{}", golden::DB));
        let prefix = format!("databases/{}", golden::DB);
        let segment = database.ask("PUT", &format!("{prefix}/wal_005/000000010000000000000003.lz4"), b"wal");
        assert_eq!(segment.status, 200);
        assert!(began.elapsed() < Duration::from_secs(1), "a segment took {:?}", began.elapsed());
        assert_eq!(database.ask("PUT", &format!("{prefix}/basebackups_005/part"), b"part").status, 200);
        assert!(began.elapsed() >= Duration::from_secs(2), "a backup waits for the count");
    }

    /// Tests that fill a disk: `TEST_SMALL_DISK` is the mount point of an ext4 of 8 GiB with
    /// nothing else on it, which CI makes (ci.yml "The storage on a full disk").
    mod disk {
        use super::*;

        const MIB: u64 = 1 << 20;
        const GIB: u64 = 1 << 30;

        fn folder() -> Arc<Scratch> {
            let mount = std::env::var("TEST_SMALL_DISK").expect("TEST_SMALL_DISK: an ext4 of 8 GiB");
            let path = PathBuf::from(mount).join(request_id());
            std::fs::create_dir(&path).unwrap();
            Arc::new(Scratch(path))
        }

        fn free(path: &std::path::Path) -> u64 {
            let st = rustix::fs::statvfs(path).unwrap();
            st.f_bavail * st.f_frsize
        }

        /// Makes `file` as large as it takes to leave `left` bytes free (never written, so at once).
        fn fill(file: &std::path::Path, left: u64) {
            let _ = std::fs::remove_file(file);
            let ballast = std::fs::File::create(file).unwrap();
            for _ in 0..8 {
                let more = free(file).saturating_sub(left);
                if more == 0 {
                    break;
                }
                let size = ballast.metadata().unwrap().len();
                let _ = rustix::fs::fallocate(&ballast, rustix::fs::FallocateFlags::empty(), size, more);
            }
            assert!(free(file).abs_diff(left) < 64 * 1024, "{} free, not {left}", free(file));
        }

        fn refused(answer: Answer) {
            let text = String::from_utf8_lossy(&answer.body).into_owned();
            assert_eq!(answer.status, 507, "{text}");
            assert!(text.contains("<Code>InsufficientStorage</Code>"), "{text}");
        }

        // The disk fills while an object is written: the client hears it, the object that was there
        // stays, nothing is left behind, and everything but writing goes on.
        #[test]
        #[ignore = "needs TEST_SMALL_DISK"]
        fn a_disk_that_fills_refuses_and_recovers() {
            use rusty_s3::S3Action;
            let data = folder();
            let ballast = data.0.join("ballast");
            let server = Server::on(data.clone(), tuning());
            let control = As::new(server.addr, CONTROL_ID);
            let before = vec![1u8; MIB as usize];
            assert_eq!(control.ask("PUT", "platform/a", &before).status, 200);
            assert_eq!(control.ask("PUT", "platform/b", &before).status, 200);
            // A multipart upload with its part there, still to be completed.
            let (who, valid) = (Some(&control.credentials), Duration::from_secs(300));
            let host = [("Host".to_owned(), server.addr.to_string())];
            let ask = |method: &str, url: url::Url, body: &[u8]| {
                let mut headers = host.to_vec();
                headers.push(("Content-Length".to_owned(), body.len().to_string()));
                send(server.addr, method, &url[url::Position::BeforePath..], &headers, body)
            };
            let created = ask("POST", control.bucket.create_multipart_upload(who, "platform/big").sign(valid), &[]);
            let text = String::from_utf8(created.body).unwrap();
            let id = text.split("<UploadId>").nth(1).unwrap().split('<').next().unwrap().to_owned();
            let part = vec![2u8; 6 * MIB as usize];
            let sent = ask("PUT", control.bucket.upload_part(who, "platform/big", 1, &id).sign(valid), &part);
            let etag = sent.header("etag").unwrap().to_owned();
            let complete = || {
                let action =
                    control.bucket.complete_multipart_upload(who, "platform/big", &id, [etag.as_str()].into_iter());
                let url = action.sign(valid);
                ask("POST", url, action.body().as_bytes())
            };

            fill(&ballast, 6 * MIB);
            refused(control.ask("PUT", "platform/a", &vec![3u8; 16 * MIB as usize]));
            let nothing_left = || {
                let since = Instant::now();
                while std::fs::read_dir(data.0.join("tmp")).unwrap().count() > 0 {
                    assert!(since.elapsed() < Duration::from_secs(2), "a write given up is still there");
                    std::thread::sleep(Duration::from_millis(10));
                }
            };
            nothing_left();
            assert!(control.ask("GET", "platform/a", &[]).body == before, "what was there is what is there");

            fill(&ballast, 0);
            refused(control.ask("PUT", "platform/c", b"one byte would do"));
            refused(complete());
            nothing_left();
            assert_eq!(control.ask("HEAD", "platform/a", &[]).status, 200);
            let mut list = control.bucket.list_objects_v2(who);
            list.with_prefix("platform/");
            let listed = ask("GET", list.sign(valid), &[]);
            assert!(String::from_utf8_lossy(&listed.body).contains("<KeyCount>2</KeyCount>"));
            assert_eq!(control.ask("DELETE", "platform/b", &[]).status, 204, "a delete makes room");
            assert_eq!(control.ask("PUT", "platform/c", b"one byte would do").status, 200);
            assert_eq!(complete().status, 200, "the upload was still open");
            assert!(control.ask("GET", "platform/big", &[]).body == part);
        }

        // The lines of a real disk, from its size: a backup leaves twice the reserve, a segment the
        // reserve, and the storage takes its share.
        #[test]
        #[ignore = "needs TEST_SMALL_DISK"]
        fn the_lines_of_a_real_disk() {
            let data = folder();
            let ballast = data.0.join("ballast");
            let real = || Tuning { limits: None, ..tuning() };
            let mut server = Server::on(data.clone(), real());
            let database = As::new(server.addr, &format!("db-{}", golden::DB));
            let backup = |n: u8| format!("databases/{}/basebackups_005/part_{n}", golden::DB);
            let segment = |n: u8| format!("databases/{}/wal_005/{n:024X}.lz4", golden::DB);
            let body = vec![1u8; 8 * MIB as usize];
            fill(&ballast, 2 * GIB + 12 * MIB);
            assert_eq!(database.ask("PUT", &backup(1), &body).status, 200);
            refused(database.ask("PUT", &backup(2), &body));
            assert_eq!(database.ask("PUT", &segment(1), &body).status, 200);
            refused(database.ask("PUT", &backup(2), b"x"));
            fill(&ballast, GIB + 12 * MIB);
            assert_eq!(database.ask("PUT", &segment(2), &body).status, 200);
            refused(database.ask("PUT", &segment(3), &body));
            std::fs::remove_file(&ballast).unwrap();
            assert_eq!(database.ask("PUT", &backup(2), &body).status, 200);

            // An object as large as what is left of the share, found by the count of a start.
            server.end();
            let _ = std::fs::remove_file(data.0.join("count"));
            let st = rustix::fs::statvfs(&data.0).unwrap();
            let share = st.f_blocks * st.f_frsize / 100 * CAP_PERCENT;
            let large = data.0.join(format!("objects/oxarium-backups/databases~/{}~/large", golden::DB));
            let file = std::fs::File::create(&large).unwrap();
            let size = share - 5 * 8 * MIB;
            rustix::fs::fallocate(&file, rustix::fs::FallocateFlags::empty(), 0, size).unwrap();
            let server = Server::on(data.clone(), real());
            let database = As::new(server.addr, &format!("db-{}", golden::DB));
            // 32 MiB are there in objects: 8 more fill the share but for the headers.
            refused(database.ask("PUT", &backup(3), &body));
            assert_eq!(database.ask("PUT", &backup(3), &body[..7 * MIB as usize]).status, 200);
            refused(database.ask("PUT", &backup(4), &body[..MIB as usize]));
            assert_eq!(database.ask("PUT", &segment(4), &body).status, 200, "WAL has no share");
            assert_eq!(database.ask("DELETE", &format!("databases/{}/large", golden::DB), &[]).status, 204);
            assert_eq!(database.ask("PUT", &backup(4), &body).status, 200);
        }
    }

    /// A connection from another address of this machine.
    fn connect_from(ip: &str, addr: SocketAddr) -> TcpStream {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let stream = runtime.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(format!("{ip}:0").parse().unwrap()).unwrap();
            socket.connect(addr).await.unwrap().into_std().unwrap()
        });
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        stream
    }

    // One database with all its requests in flight, or one address with all its connections, leaves
    // the others theirs.
    #[test]
    fn one_key_id_and_one_address_have_their_share() {
        const OTHER: &str = "0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e90";
        let server = start(0);
        let greedy = As::new(server.addr, &format!("db-{}", golden::DB));
        let other = As::new(server.addr, &format!("db-{OTHER}"));
        let key = |n: usize| format!("databases/{}/basebackups_005/part_{n}", golden::DB);
        let segment = format!("databases/{OTHER}/wal_005/000000010000000000000003.lz4");
        let mut writes: Vec<TcpStream> = (0..KEY_REQUESTS).map(|n| greedy.begin_put(&key(n), 10)).collect();
        let refused = greedy.ask("GET", &key(0), &[]);
        assert_eq!(refused.status, 503);
        assert!(String::from_utf8_lossy(&refused.body).contains("<Code>SlowDown</Code>"));
        assert_eq!(other.ask("PUT", &segment, b"wal").status, 200);
        // One ends: there is a place again, also after an answer with a body.
        let mut write = writes.pop().unwrap();
        write.write_all(&[0; 10]).unwrap();
        assert_eq!(answer(&mut write, "PUT").status, 200);
        for _ in 0..3 {
            assert_eq!(greedy.ask("GET", &key(KEY_REQUESTS - 1), &[]).status, 200);
        }
        drop(writes);
        // Connections that ask nothing, all that one address may hold: one more is closed.
        let mut held: Vec<TcpStream> = (0..PEER_CONNECTIONS).map(|_| connect_from("127.0.0.2", server.addr)).collect();
        assert_eq!(read_to_the_end(&mut connect_from("127.0.0.2", server.addr)), 0);
        assert_eq!(other.ask("HEAD", &segment, &[]).status, 200, "another address");
        let url = other.url("HEAD", &segment);
        let head = format!("HEAD {} HTTP/1.1\r\nHost: {}\r\n\r\n", &url[url::Position::BeforePath..], server.addr);
        held[0].write_all(head.as_bytes()).unwrap();
        assert_eq!(answer(&mut held[0], "HEAD").status, 200, "those it holds are served");
        // The control plane's key id at another address (a build and its URLs) has places of its own.
        let control = As::new(server.addr, CONTROL_ID);
        let build = As { from: Some("127.0.0.3"), ..As::new(server.addr, CONTROL_ID) };
        let _writes: Vec<TcpStream> =
            (0..KEY_REQUESTS).map(|n| build.begin_put(&format!("artifacts/{n}"), 10)).collect();
        assert_eq!(build.ask("PUT", "artifacts/more", b"more").status, 503);
        assert_eq!(control.ask("PUT", "platform/backup", b"backup").status, 200);
    }

    // What a build holds: a URL to get its source and one to put its result, signed with the
    // control plane's key id. It runs anybody's code, so neither may reach further than it says, and
    // without one nothing is open.
    #[test]
    fn a_builds_urls_reach_no_further() {
        let server = start(0);
        let control = As::new(server.addr, CONTROL_ID);
        let (source, result) = ("sources/a.tar.zst", "artifacts/a.tar.zst");
        for key in [source, "sources/b.tar.zst", "artifacts/b.tar.zst", "platform/backup.oxp"] {
            assert_eq!(control.ask("PUT", key, b"as it was").status, 200);
        }
        let ask = |method: &str, target: &str, body: &[u8]| {
            let length = ("Content-Length".to_owned(), body.len().to_string());
            send(server.addr, method, target, &[("Host".to_owned(), server.addr.to_string()), length], body)
        };
        let target = |method: &str, key: &str| control.url(method, key)[url::Position::BeforePath..].to_owned();
        let (get, put) = (target("GET", source), target("PUT", result));
        let most = vec![1u8; usize::try_from(ARTIFACTS_MAX).unwrap()];
        assert_eq!(ask("GET", &get, &[]).body, b"as it was");
        assert_eq!(ask("PUT", &put, &most).status, 200);

        for (url, own) in [(&get, "GET"), (&put, "PUT")] {
            for method in ["GET", "HEAD", "PUT", "POST", "DELETE"].into_iter().filter(|method| *method != own) {
                assert_eq!(ask(method, url, &[]).status, 403, "{method} with the URL of a {own}");
            }
            let (path, query) = url.split_once('?').unwrap();
            for other in [
                url.replace("/a.tar.zst", "/b.tar.zst"),
                format!("/oxarium-backups/platform/backup.oxp?{query}"),
                format!("/oxarium-backups/?list-type=2&{query}"),
                format!("{url}&uploads"),
                format!("{url}&x-id=GetObject"),
                path.to_owned(),
            ] {
                assert_eq!(ask(own, &other, &[]).status, 403, "{own} {other}");
            }
        }
        // Longer than a result may be: refused, and what was there stays.
        let refused = ask("PUT", &put, &vec![2u8; most.len() + 1]);
        assert_eq!(refused.status, 400);
        assert!(String::from_utf8_lossy(&refused.body).contains("<Code>EntityTooLarge</Code>"));
        assert!(control.ask("GET", result, &[]).body == most);

        for (method, target) in [
            ("GET", "/"),
            ("GET", "/oxarium-backups"),
            ("GET", "/oxarium-backups/?list-type=2"),
            ("POST", "/oxarium-backups/?delete"),
            ("GET", "/oxarium-backups/sources/a.tar.zst"),
            ("HEAD", "/oxarium-backups/platform/backup.oxp"),
            ("PUT", "/oxarium-backups/artifacts/a.tar.zst"),
            ("DELETE", "/oxarium-backups/platform/backup.oxp"),
            ("POST", "/oxarium-backups/platform/new?uploads"),
        ] {
            assert_eq!(ask(method, target, &[]).status, 403, "{method} {target} without a URL");
        }
    }

    // The backups of an app's disks are read in small parts, and by nobody else's key.
    #[test]
    fn an_app_reads_parts_of_its_own_objects() {
        const SET: &str = "0190f0e0-7a3b-7c11-9d2e-4b5a6c7d8e91";
        let server = start(0);
        let app = As::new(server.addr, &format!("app-{SET}"));
        let key = format!("apps/{SET}/packs/{SET}/000001");
        let pack: Vec<u8> = (0..700_000_u32).flat_map(u32::to_le_bytes).collect();
        assert_eq!(app.ask("PUT", &key, &pack).status, 200);
        let get = app.url("GET", &key)[url::Position::BeforePath..].to_owned();
        let part = |range: &str| {
            let headers = [("Host", server.addr.to_string()), ("Range", range.to_owned())];
            let headers = headers.map(|(name, value)| (name.to_owned(), value));
            send(server.addr, "GET", &get, &headers, &[])
        };
        for (from, to) in [(0, 0), (16, 65_551), (300_000, 2_000_000), (2_799_999, 2_799_999)] {
            let got = part(&format!("bytes={from}-{to}"));
            assert_eq!(got.status, 206);
            assert_eq!(got.header("content-range"), Some(format!("bytes {from}-{to}/2800000").as_str()));
            assert!(got.body == pack[from..=to], "{from} to {to}");
        }
        let rest = part("bytes=2799000-9999999");
        assert_eq!((rest.status, rest.body.len()), (206, 1000));
        assert_eq!(rest.header("content-range"), Some("bytes 2799000-2799999/2800000"));
        let behind = part("bytes=2800000-");
        assert_eq!(behind.status, 416);
        assert!(String::from_utf8_lossy(&behind.body).contains("<Code>InvalidRange</Code>"));
        assert_eq!(part("bytes=-5").status, 501);
        assert!(app.ask("GET", &key, &[]).body == pack);

        let database = As::new(server.addr, &format!("db-{SET}"));
        let other = As::new(server.addr, &format!("app-{}", golden::DB));
        for (who, name) in [(&database, &key), (&other, &key), (&app, &format!("databases/{SET}/wal_005/1"))] {
            for method in ["GET", "PUT", "DELETE"] {
                assert_eq!(who.ask(method, name, &[]).status, 403, "{method} {name}");
            }
        }
        assert_eq!(app.ask("DELETE", &key, &[]).status, 204);
    }

    #[test]
    fn room_lines() {
        const GIB: u64 = 1 << 30;
        assert_eq!(Limits::of(10 * GIB).reserve, GIB, "a 10 GiB disk keeps 1 GiB");
        assert_eq!(Limits::of(100 * GIB).reserve, 5 * GIB);
        assert_eq!(Limits::of(1024 * GIB).reserve, 10 * GIB);
        assert!(is_wal("databases/x/wal_005/000000010000000000000003.lz4"));
        assert!(!is_wal("databases/x/basebackups_005/base_1/tar_partitions/part_1.tar.lz4"));
        assert!(!is_wal("databases/x/wal_0050"));
        assert!(!is_wal("apps/x/wal_005/y"), "nobody takes a name for more room");
        let limits = Limits { reserve: GIB, cap: 3 * GIB };
        let none = OnItsWay::default();
        // The disk: a backup leaves twice the reserve, a segment the reserve.
        assert!(limits.allow(false, GIB, 3 * GIB, 0, none));
        assert!(!limits.allow(false, GIB + 1, 3 * GIB, 0, none));
        assert!(limits.allow(true, 2 * GIB, 3 * GIB, 0, none));
        assert!(!limits.allow(true, 2 * GIB + 1, 3 * GIB, 0, none));
        // The cap: not for WAL.
        assert!(limits.allow(false, GIB, 100 * GIB, 2 * GIB, none));
        assert!(!limits.allow(false, GIB + 1, 100 * GIB, 2 * GIB, none));
        assert!(limits.allow(true, GIB, 100 * GIB, 9 * GIB, none));
        // An app's backup leaves a third of it to the others.
        assert_eq!(limits.at("databases/x/y"), limits);
        let (apps, two) = (limits.at("apps/x/y"), 2 * GIB / 10 * 10);
        assert!(apps.reserve == GIB && apps.cap <= two && two - apps.cap < 100, "{apps:?}");
        // Others' bytes: all of them for the cap, those not written yet for the disk.
        let others = OnItsWay { announced: 2 * GIB, written: GIB };
        assert!(limits.allow(false, GIB, 100 * GIB, 0, others));
        assert!(!limits.allow(false, GIB + 1, 100 * GIB, 0, others));
        assert!(limits.allow(true, GIB, 3 * GIB, 0, others));
        assert!(!limits.allow(true, GIB + 1, 3 * GIB, 0, others));
    }

    // A full storage takes a backup again as soon as one was deleted, and one on its way counts
    // before it is there. WAL is taken all along.
    #[test]
    fn room_is_counted_as_it_changes() {
        const MIB: usize = 1 << 20;
        let limits = Limits { reserve: 0, cap: 5 << 20 };
        let server = start_with(Tuning { limits: Some(limits), ..tuning() });
        let database = As::new(server.addr, &format!("db-{}", golden::DB));
        let key = |n: u8| format!("databases/{}/basebackups_005/base_{n}/part_1.tar.lz4", golden::DB);
        let full = vec![1u8; 2 * MIB];
        let refused = |answer: Answer| {
            assert_eq!(answer.status, 507);
            assert!(String::from_utf8_lossy(&answer.body).contains("<Code>InsufficientStorage</Code>"));
        };
        assert_eq!(database.ask("PUT", &key(1), &full).status, 200);
        assert_eq!(database.ask("PUT", &key(2), &full).status, 200);
        refused(database.ask("PUT", &key(3), &full));
        assert_eq!(database.ask("DELETE", &key(1), &[]).status, 204);
        assert_eq!(database.ask("PUT", &key(3), &full).status, 200, "at once after the delete");
        // An overwrite takes the old one's place once it is there.
        assert_eq!(database.ask("PUT", &key(3), b"small").status, 200);
        let mut coming = database.begin_put(&key(4), 2 * MIB);
        coming.write_all(&full[..MIB]).unwrap();
        refused(database.ask("PUT", &key(5), &full));
        drop(coming);
        let given_up = Instant::now();
        while database.ask("PUT", &key(5), &full).status != 200 {
            assert!(given_up.elapsed() < Duration::from_secs(5), "a write given up leaves the room");
            std::thread::sleep(Duration::from_millis(20));
        }
        let segment = format!("databases/{}/wal_005/000000010000000000000003.lz4", golden::DB);
        assert_eq!(database.ask("PUT", &segment, &full).status, 200);
        refused(database.ask("PUT", &key(6), b"small"));
    }
}
