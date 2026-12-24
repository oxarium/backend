//! `oxarium-backend storage`: the S3 our own clients speak, served from [`Store`] on this server.
//!
//! HTTP/1.1 on a single-threaded runtime; every file operation (and the hashing of bodies) runs on
//! a small pool of threads of its own ([`FILE_THREADS`]), never on the one that serves the
//! connections. At most [`CONNECTIONS`] connections; a request whose body stops for
//! [`BODY_IDLE`] ends. Started by its socket (systemd), it exits after [`IDLE_EXIT`] without a
//! connection and the socket starts it again.
//!
//! Room: everything but WAL segments is refused with `507` when the file system has less than
//! twice the agent's reserve free, or when the storage holds more than [`CAP_PERCENT`] of it; WAL
//! segments are taken down to the reserve itself (refusing them would grow `pg_wal` on the same
//! disk).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, ETAG, HeaderName, HeaderValue, LAST_MODIFIED};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::sync::{Semaphore, mpsc};

use super::answer;
use super::checksum::{Hasher, Wanted};
use super::chunked::{Decoder, Mode};
use super::error::{Code, S3Error};
use super::keys::{Principal, Root, check_key};
use super::request::{self, Body, OBJECT_MAX, Operation, XML_MAX};
use super::sigv4::{self, Payload, Verified};
use super::store::{self, Store};
use super::xml;

/// Threads for file work: a base backup's parts and a restore's reads at once, no more.
pub const FILE_THREADS: usize = 4;
pub const CONNECTIONS: usize = 64;
pub const BODY_IDLE: Duration = Duration::from_secs(30);
pub const IDLE_EXIT: Duration = Duration::from_secs(60);
pub const CAP_PERCENT: u64 = 30;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADERS: usize = 64;
/// The request head: S3 allows 8 KiB of headers; with the request line, twice that.
const MAX_HEAD: usize = 16 * 1024;
/// Bytes a read hands to the connection at a time.
const READ_CHUNK: usize = 64 * 1024;
/// Chunks between the connection and the file thread, each way.
const CHANNEL: usize = 4;
const SWEEP_EVERY: Duration = Duration::from_secs(60 * 60);

/// What the storage serves.
pub struct Settings {
    /// The data root (`StateDirectory=`).
    pub data: PathBuf,
    /// The one bucket.
    pub bucket: String,
    pub root: Root,
    /// Exit after this long without a connection (socket activation).
    pub idle_exit: Option<Duration>,
    /// Seconds added to the clock: 0, but for replaying recorded requests in tests.
    pub clock_skew: i64,
    /// The disk's reserve in bytes; `None`: the agent's (5 % of the file system, 1-10 GiB).
    pub reserve: Option<u64>,
}

/// The disk's room, as the agent counts its read-only line: 5 % of the file system, between
/// 1 and 10 GiB.
fn reserve(total: u64) -> u64 {
    (total / 20).clamp(1 << 30, 10 << 30)
}

/// Whether a key is a WAL segment (WAL-G's `wal_005/`), taken down to the reserve.
fn is_wal(key: &str) -> bool {
    key.split('/').any(|part| part == "wal_005")
}

struct Room {
    data: PathBuf,
    reserve: Option<u64>,
    /// Bytes the storage holds, counted at start and by each sweep, grown by each write.
    used: AtomicU64,
}

impl Room {
    fn disk(&self) -> Option<(u64, u64)> {
        let st = rustix::fs::statvfs(&self.data).ok()?;
        Some((st.f_blocks.saturating_mul(st.f_frsize), st.f_bavail.saturating_mul(st.f_frsize)))
    }

    /// Refuses `len` more bytes for `key` when they would cross the line for its kind.
    fn check(&self, key: &str, len: u64) -> Result<(), S3Error> {
        let full = || S3Error::new(Code::InsufficientStorage, "the server's disk is too full for this");
        let Some((total, free)) = self.disk() else { return Ok(()) };
        let reserve = self.reserve.unwrap_or_else(|| reserve(total));
        let line = if is_wal(key) { reserve } else { reserve.saturating_mul(2) };
        if free.saturating_sub(len) < line {
            return Err(full());
        }
        if !is_wal(key) && self.used.load(Ordering::Relaxed).saturating_add(len) > total / 100 * CAP_PERCENT {
            return Err(full());
        }
        Ok(())
    }

    fn grew(&self, len: u64) {
        self.used.fetch_add(len, Ordering::Relaxed);
    }

    /// Counts what is stored, by allocated blocks.
    fn count(&self) {
        self.used.store(allocated(&self.data), Ordering::Relaxed);
    }
}

fn allocated(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else { return 0 };
    let mut sum = 0;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() {
            sum += allocated(&entry.path());
        } else {
            sum += std::os::unix::fs::MetadataExt::blocks(&meta) * 512;
        }
    }
    sum
}

struct Shared {
    store: Store,
    room: Room,
    bucket: String,
    root: Root,
    clock_skew: i64,
    connections: AtomicUsize,
    last_seen: std::sync::Mutex<Instant>,
}

/// Serves `listeners` until idle (when `idle_exit` is set) or a signal.
pub fn run(settings: Settings, listeners: Vec<std::net::TcpListener>) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(FILE_THREADS)
        .thread_name("oxarium-storage-file")
        .build()
        .map_err(|e| format!("no runtime: {e}"))?;
    runtime.block_on(serve(settings, listeners))
}

async fn serve(settings: Settings, listeners: Vec<std::net::TcpListener>) -> Result<(), String> {
    let store = Store::open(&settings.data, &[settings.bucket.as_str()])
        .map_err(|e| format!("cannot open {}: {e}", settings.data.display()))?;
    let shared = Arc::new(Shared {
        store,
        room: Room { data: settings.data.clone(), reserve: settings.reserve, used: AtomicU64::new(0) },
        bucket: settings.bucket,
        root: settings.root,
        clock_skew: settings.clock_skew,
        connections: AtomicUsize::new(0),
        last_seen: std::sync::Mutex::new(Instant::now()),
    });
    // What a crash left, and the room, before the first request is answered.
    let at_start = shared.clone();
    tokio::task::spawn_blocking(move || {
        at_start.store.sweep(store::now());
        at_start.room.count();
    })
    .await
    .map_err(|e| format!("the first sweep failed: {e}"))?;
    let sweeper = shared.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SWEEP_EVERY).await;
            let s = sweeper.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let swept = s.store.sweep(store::now());
                s.room.count();
                if swept != store::Swept::default() {
                    tracing::info!(?swept, "swept what was left");
                }
            })
            .await;
        }
    });

    let limit = Arc::new(Semaphore::new(CONNECTIONS));
    let (accepted_tx, mut accepted) = mpsc::channel::<(tokio::net::TcpStream, SocketAddr)>(CONNECTIONS);
    for listener in listeners {
        listener.set_nonblocking(true).map_err(|e| format!("socket: {e}"))?;
        let listener = tokio::net::TcpListener::from_std(listener).map_err(|e| format!("socket: {e}"))?;
        let tx = accepted_tx.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok(conn) => {
                        if tx.send(conn).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
    }
    drop(accepted_tx);

    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_HEAD.max(8192))
        .keep_alive(true);
    let mut idle_check = tokio::time::interval(Duration::from_secs(5));
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("no signal handler: {e}"))?;
    loop {
        tokio::select! {
            conn = accepted.recv() => {
                let Some((stream, _peer)) = conn else { return Ok(()) };
                let Ok(permit) = limit.clone().acquire_owned().await else { return Ok(()) };
                let _ = stream.set_nodelay(true);
                let shared = shared.clone();
                shared.connections.fetch_add(1, Ordering::Relaxed);
                let service = hyper::service::service_fn({
                    let shared = shared.clone();
                    move |req| {
                        let shared = shared.clone();
                        async move { Ok::<_, Infallible>(handle(shared, req).await) }
                    }
                });
                let conn = builder.serve_connection(TokioIo::new(stream), service);
                tokio::spawn(async move {
                    let _ = conn.await;
                    shared.connections.fetch_sub(1, Ordering::Relaxed);
                    *shared.last_seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
                    drop(permit);
                });
            }
            _ = idle_check.tick() => {
                let Some(idle) = settings.idle_exit else { continue };
                let quiet = shared.connections.load(Ordering::Relaxed) == 0
                    && shared.last_seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).elapsed() >= idle;
                if quiet {
                    tracing::info!("no connection for a while: exiting, the socket stays");
                    return Ok(());
                }
            }
            _ = terminate.recv() => return Ok(()),
        }
    }
}

/// An answer's body: nothing, bytes, or a read streamed from a file thread.
pub enum Out {
    Empty,
    Full(Option<Bytes>),
    Stream { rx: mpsc::Receiver<Result<Bytes, S3Error>>, len: u64 },
}

impl HttpBody for Out {
    type Data = Bytes;
    type Error = S3Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, S3Error>>> {
        match &mut *self {
            Out::Empty => Poll::Ready(None),
            Out::Full(bytes) => Poll::Ready(bytes.take().map(|b| Ok(Frame::data(b)))),
            // An error cuts the connection before the last byte: the client sees a short read.
            Out::Stream { rx, .. } => rx.poll_recv(cx).map(|next| next.map(|r| r.map(Frame::data))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Out::Empty => true,
            Out::Full(bytes) => bytes.is_none(),
            Out::Stream { .. } => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Out::Empty => SizeHint::with_exact(0),
            Out::Full(bytes) => SizeHint::with_exact(bytes.as_ref().map_or(0, |b| b.len() as u64)),
            Out::Stream { len, .. } => SizeHint::with_exact(*len),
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

async fn handle(shared: Arc<Shared>, req: Request<Incoming>) -> Response<Out> {
    let id = request_id();
    let head = req.method() == Method::HEAD;
    let resource = req.uri().path().to_owned();
    match answer_request(&shared, req, &id).await {
        Ok(response) => response,
        Err(e) => {
            if e.code == Code::InternalError {
                tracing::warn!(error = %e, resource, "storage request failed");
            }
            error_answer(&e, &resource, &id, head)
        }
    }
}

/// Runs `job` on a file thread.
async fn on_file_thread<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, S3Error> + Send + 'static,
) -> Result<T, S3Error> {
    tokio::task::spawn_blocking(job).await.map_err(|_| S3Error::new(Code::InternalError, "a file operation stopped"))?
}

async fn answer_request(shared: &Arc<Shared>, req: Request<Incoming>, id: &str) -> Result<Response<Out>, S3Error> {
    let (parts, incoming) = req.into_parts();
    let Verified { principal, payload, chunks } =
        sigv4::verify(&shared.root, &parts.method, &parts.uri, &parts.headers, store::now() + shared.clock_skew)?;
    let parsed = request::parse(&parts.method, &parts.uri, &parts.headers)?;
    if parsed.bucket != shared.bucket {
        return Err(S3Error::new(Code::NoSuchBucket, "there is no such bucket"));
    }
    request::authorize(&principal, &parsed.operation)?;
    let body = request::body(&parsed.operation, &parts.headers, payload, OBJECT_MAX)?;
    let bucket = parsed.bucket;
    let s = shared.clone();
    match parsed.operation {
        Operation::HeadBucket => Ok(respond(StatusCode::OK, Vec::new(), Out::Empty, id)),
        Operation::GetBucketVersioning => Ok(xml_answer(answer::versioning(), id)),
        Operation::HeadObject { key } => {
            let meta = on_file_thread(move || s.store.head(&bucket, &key)).await?;
            Ok(respond(StatusCode::OK, object_headers(&meta), Out::Empty, id))
        }
        Operation::GetObject { key } => get(s, bucket, key, id).await,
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
            shared.room.check(&key, 0)?;
            let (b, k) = (bucket.clone(), key.clone());
            let upload = on_file_thread(move || s.store.create_upload(&b, &k)).await?;
            Ok(xml_answer(answer::initiated(&bucket, &key, &upload), id))
        }
        Operation::AbortMultipartUpload { key, upload_id } => {
            on_file_thread(move || s.store.abort(&bucket, &key, &upload_id)).await?;
            Ok(respond(StatusCode::NO_CONTENT, Vec::new(), Out::Empty, id))
        }
        Operation::PutObject { key } => {
            let target = Target::Object { content_type: header_text(&parts.headers, CONTENT_TYPE.as_str()) };
            write(s, &parts.headers, incoming, body, payload, chunks, bucket, key, target, id).await
        }
        Operation::UploadPart { key, upload_id, part } => {
            let target = Target::Part { upload_id, part };
            write(s, &parts.headers, incoming, body, payload, chunks, bucket, key, target, id).await
        }
        Operation::CompleteMultipartUpload { key, upload_id } => {
            let bytes = small_body(incoming, body).await?;
            let named = xml::parse_complete(&bytes)?;
            let (b, k) = (bucket.clone(), key.clone());
            let meta = on_file_thread(move || s.store.complete(&b, &k, &upload_id, &named)).await?;
            Ok(xml_answer(answer::completed(&bucket, &key, &meta), id))
        }
        Operation::DeleteObjects => {
            let bytes = small_body(incoming, body).await?;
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

async fn get(s: Arc<Shared>, bucket: String, key: String, id: &str) -> Result<Response<Out>, S3Error> {
    let (tx, rx) = mpsc::channel::<Result<Bytes, S3Error>>(CHANNEL);
    let (meta_tx, meta_rx) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let mut reader = match s.store.read(&bucket, &key) {
            Ok(reader) => reader,
            Err(e) => {
                let _ = meta_tx.send(Err(e));
                return;
            }
        };
        if meta_tx.send(Ok(reader.meta().clone())).is_err() {
            return;
        }
        loop {
            let mut buf = vec![0u8; READ_CHUNK];
            match reader.read(&mut buf) {
                Ok(0) => return,
                Ok(n) => {
                    buf.truncate(n);
                    if tx.blocking_send(Ok(Bytes::from(buf))).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, bucket, key, "a read stopped");
                    let _ = tx.blocking_send(Err(e));
                    return;
                }
            }
        }
    });
    let meta = meta_rx.await.map_err(|_| S3Error::new(Code::InternalError, "a file operation stopped"))??;
    let len = meta.len;
    Ok(respond(StatusCode::OK, object_headers(&meta), Out::Stream { rx, len }, id))
}

/// Reads a small body (an XML request) whole, within its length and [`XML_MAX`].
async fn small_body(mut incoming: Incoming, body: Body) -> Result<Vec<u8>, S3Error> {
    let len = match body {
        Body::Plain { len } if len <= XML_MAX => len,
        _ => return Err(S3Error::new(Code::InvalidRequest, "this request's body is plain XML")),
    };
    let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    while let Some(frame) = next_frame(&mut incoming).await? {
        out.extend_from_slice(&frame);
        if out.len() as u64 > len {
            return Err(S3Error::new(Code::IncompleteBody, "the body is longer than it said"));
        }
    }
    if out.len() as u64 != len {
        return Err(S3Error::new(Code::IncompleteBody, "the body is shorter than it said"));
    }
    Ok(out)
}

/// The next data of a body; `None` at its end. Waits [`BODY_IDLE`] at most.
async fn next_frame(incoming: &mut Incoming) -> Result<Option<Bytes>, S3Error> {
    loop {
        let frame = tokio::time::timeout(BODY_IDLE, incoming.frame())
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

enum Target {
    Object { content_type: Option<String> },
    Part { upload_id: String, part: u16 },
}

/// A PUT of an object or a part: the body goes to a file thread, which decodes, hashes and
/// writes it, checks what the client said, and commits.
#[allow(clippy::too_many_arguments)]
async fn write(
    s: Arc<Shared>,
    headers: &HeaderMap,
    mut incoming: Incoming,
    body: Body,
    payload: Payload,
    chunks: sigv4::ChunkSigner,
    bucket: String,
    key: String,
    target: Target,
    id: &str,
) -> Result<Response<Out>, S3Error> {
    let decoded_len = body.decoded_len();
    s.room.check(&key, decoded_len)?;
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
    let (tx, mut rx) = mpsc::channel::<Bytes>(CHANNEL);
    let job_shared = s.clone();
    type Done = (String, Option<(&'static str, String)>);
    let job = tokio::task::spawn_blocking(move || -> Result<Done, S3Error> {
        let s = job_shared;
        let mut writer = s.store.writer(algorithm, wanted.md5.is_some())?;
        let mut decoder = mode.map(|m| Decoder::new(m, decoded_len));
        while let Some(bytes) = rx.blocking_recv() {
            match &mut decoder {
                Some(d) => d.feed(&bytes, &mut |data| writer.write(data))?,
                None => writer.write(&bytes)?,
            }
        }
        let trailer = match decoder {
            Some(d) => d.finish()?,
            None => None,
        };
        let sums = writer.sums();
        if sums.len != decoded_len {
            return Err(S3Error::new(Code::IncompleteBody, "the body is not as long as it said"));
        }
        sums.check(&wanted, trailer.as_ref(), signed.as_ref())?;
        let echo = sums.checksum.as_ref().map(|c| (c.algorithm.header(), data_encoding::BASE64.encode(&c.value)));
        let etag = match target {
            Target::Object { content_type } => s.store.commit(&bucket, &key, writer, content_type.as_deref())?.etag(),
            Target::Part { upload_id, part } => s.store.commit_part(&bucket, &key, &upload_id, part, writer)?,
        };
        s.room.grew(sums.len);
        Ok((etag, echo))
    });
    let mut came = 0u64;
    let mut failed = None;
    loop {
        match next_frame(&mut incoming).await {
            Ok(Some(bytes)) => {
                came += bytes.len() as u64;
                if came > wire_len {
                    failed = Some(S3Error::new(Code::IncompleteBody, "the body is longer than it said"));
                    break;
                }
                if tx.send(bytes).await.is_err() {
                    break; // The file thread stopped: its error is the answer.
                }
            }
            Ok(None) => break,
            Err(e) => {
                failed = Some(e);
                break;
            }
        }
    }
    drop(tx);
    let done = job.await.map_err(|_| S3Error::new(Code::InternalError, "a file operation stopped"))?;
    if let Some(e) = failed {
        return Err(e);
    }
    if came != wire_len {
        return Err(S3Error::new(Code::IncompleteBody, "the body is shorter than it said"));
    }
    let (etag, echo) = done?;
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

    /// A server on a loopback port with a data root of its own (left in the temporary folder).
    fn start(clock_skew: i64) -> SocketAddr {
        let data = std::env::temp_dir().join(format!("oxarium-storage-{}", request_id()));
        std::fs::create_dir(&data).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let settings = Settings {
            data,
            bucket: "oxarium-backups".to_owned(),
            root: Root::new(*golden::ROOT),
            idle_exit: None,
            clock_skew,
            // The test machine's disk may be small: the lines are tested on their own.
            reserve: Some(0),
        };
        std::thread::spawn(move || run(settings, vec![listener]).unwrap());
        addr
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
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let mut head = format!("{method} {target} HTTP/1.1\r\n");
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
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
            let addr = start(golden::time_of(&all[0].headers) - store::now());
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

    // The backend's presigned URLs (rusty-s3): a log chunk put and read, its size, a list page, a
    // multipart upload completed twice, a delete of many; a database's key outside its prefix.
    #[test]
    fn the_backends_urls_against_the_server() {
        use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
        let addr = start(0);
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

    #[test]
    fn room_lines() {
        assert_eq!(reserve(10 << 30), 1 << 30, "a 10 GiB disk keeps 1 GiB");
        assert_eq!(reserve(100 << 30), 5 << 30);
        assert_eq!(reserve(1 << 40), 10 << 30);
        assert!(is_wal("databases/x/wal_005/000000010000000000000003.lz4"));
        assert!(!is_wal("databases/x/basebackups_005/base_1/tar_partitions/part_1.tar.lz4"));
        assert!(!is_wal("databases/x/wal_0050"));
    }
}
