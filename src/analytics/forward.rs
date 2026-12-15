//! Analytics v2: forwarding counted events to `oxa-analytics` (insights.md
//! "Web analytics v2", "Backend → `oxa-analytics`").
//!
//! The analytics writer counts a batch for v1, then hands it here
//! ([`Forward::enqueue`]). Events become NDJSON lines in a bounded buffer
//! (20 000 events, 8 MiB per replica), grouped in batches of at most 5 000
//! events or 2 seconds. One task sends the oldest batch with its
//! `X-Batch-Id` until the shard answers `202`; the id never changes, so a
//! retry after a lost answer is not stored twice.
//!
//! - Shard busy (`503`): the batch waits and the buffer fills; a full
//!   buffer makes the ingest routes answer `503` ([`Forward::has_room`]),
//!   as v1 does, so the routers send their reports again.
//! - Shard unreachable: batches wait; when the buffer is full the oldest
//!   are dropped and counted. v1 keeps counting.
//!
//! Self-host has a shard map of one (`ANALYTICS_V2_SHARD`); cloud shards
//! come with the `analytics_shards` table.

use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use time::OffsetDateTime;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::event::Chunk;

/// Events the buffer holds at most, per replica.
pub const BUFFER_EVENTS: usize = 20_000;
/// Bytes the buffer holds at most, per replica.
pub const BUFFER_BYTES: usize = 8 << 20;
/// Events in one batch at most.
pub const BATCH_EVENTS: usize = 5_000;
/// A batch is sent once it is this old, full or not.
const BATCH_AGE: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
pub const DEFAULT_SHARD: &str = "unix:/run/oxarium/analytics.sock";

/// Where the one shard listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShardAddr {
    Unix(PathBuf),
    /// `host:port`, plain HTTP on a private network (TLS pinning comes with
    /// cloud shards).
    Http(String),
}

#[derive(Clone)]
pub struct ForwardConfig {
    pub shard: ShardAddr,
    /// Bearer token for an HTTP shard; never logged.
    pub token: Option<String>,
}

impl fmt::Debug for ForwardConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardConfig")
            .field("shard", &self.shard)
            .field("token", &self.token.as_ref().map(|_| "<set>"))
            .finish()
    }
}

/// `ANALYTICS_V2` (`off` by default), `ANALYTICS_V2_SHARD`
/// (`unix:<path>` or `http://<host>:<port>`) and `ANALYTICS_V2_TOKEN_FILE`.
pub fn parse(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> Option<ForwardConfig> {
    match get("ANALYTICS_V2").as_deref().map(str::to_ascii_lowercase).as_deref() {
        None | Some("off" | "false" | "0") => return None,
        Some("on" | "true" | "1") => {}
        Some(_) => {
            errors.push("ANALYTICS_V2 must be on or off".into());
            return None;
        }
    }
    let raw = get("ANALYTICS_V2_SHARD").unwrap_or_else(|| DEFAULT_SHARD.into());
    let shard = if let Some(path) = raw.strip_prefix("unix:") {
        ShardAddr::Unix(PathBuf::from(path))
    } else if let Some(authority) = raw.strip_prefix("http://").map(|a| a.trim_end_matches('/'))
        && authority.rsplit_once(':').is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
        && !authority.contains(['/', '@'])
    {
        ShardAddr::Http(authority.to_owned())
    } else {
        errors.push("ANALYTICS_V2_SHARD must be unix:<path> or http://<host>:<port>".into());
        return None;
    };
    let token = match get("ANALYTICS_V2_TOKEN_FILE") {
        None => None,
        Some(path) => match std::fs::read_to_string(&path) {
            Ok(raw) if raw.trim().len() >= 32 => Some(raw.trim().to_owned()),
            Ok(_) => {
                errors.push("ANALYTICS_V2_TOKEN_FILE must hold a token of at least 32 characters".into());
                return None;
            }
            Err(err) => {
                errors.push(format!("ANALYTICS_V2_TOKEN_FILE: {err}"));
                return None;
            }
        },
    };
    if matches!(shard, ShardAddr::Http(_)) && token.is_none() {
        errors.push("ANALYTICS_V2_SHARD=http://… needs ANALYTICS_V2_TOKEN_FILE".into());
        return None;
    }
    Some(ForwardConfig { shard, token })
}

struct Batch {
    id: String,
    /// NDJSON while open; taken into `sealed` when first sent.
    body: Vec<u8>,
    sealed: Option<Bytes>,
    events: usize,
    since: Instant,
}

impl Batch {
    fn len(&self) -> usize {
        self.sealed.as_ref().map_or(self.body.len(), Bytes::len)
    }
}

/// Counters for health and tests.
#[derive(Default)]
pub struct ForwardStats {
    /// Events the shard acknowledged.
    pub forwarded: AtomicU64,
    /// Events dropped: buffer full while the shard was unreachable, or a
    /// batch the shard refused as malformed.
    pub dropped: AtomicU64,
    /// Batches sent again (busy shard, lost answer, unreachable).
    pub retries: AtomicU64,
}

pub struct Forward {
    config: ForwardConfig,
    queue: Mutex<VecDeque<Batch>>,
    events: AtomicUsize,
    bytes: AtomicUsize,
    /// The last attempt reached the shard (any HTTP answer).
    reachable: AtomicBool,
    closed: AtomicBool,
    kick: Notify,
    pub stats: ForwardStats,
}

impl Forward {
    pub fn new(config: ForwardConfig) -> Self {
        Self {
            config,
            queue: Mutex::default(),
            events: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            reachable: AtomicBool::new(true),
            closed: AtomicBool::new(false),
            kick: Notify::new(),
            stats: ForwardStats::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Batch>> {
        self.queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Events waiting to be forwarded.
    pub fn buffered(&self) -> usize {
        self.events.load(Ordering::Relaxed)
    }

    /// Whether ingest may take more: `false` while the buffer is full and
    /// the shard is answering (busy). An unreachable shard never refuses
    /// ingest: its oldest batches are dropped instead.
    pub fn has_room(&self) -> bool {
        !self.reachable.load(Ordering::Relaxed)
            || (self.events.load(Ordering::Relaxed) < BUFFER_EVENTS
                && self.bytes.load(Ordering::Relaxed) < BUFFER_BYTES)
    }

    /// Adds counted chunks to the buffer.
    pub fn enqueue(&self, chunks: &[Chunk]) {
        let mut lines = Vec::new();
        let mut n = 0;
        for chunk in chunks {
            for event in &chunk.events {
                write_line(&mut lines, chunk, event);
                n += 1;
            }
        }
        if n == 0 {
            return;
        }
        let mut queue = self.lock();
        match queue.back_mut() {
            Some(back) if back.sealed.is_none() && back.events + n <= BATCH_EVENTS => {
                back.body.extend_from_slice(&lines);
                back.events += n;
            }
            _ => queue.push_back(Batch {
                id: Uuid::now_v7().simple().to_string(),
                body: lines.clone(),
                sealed: None,
                events: n,
                since: Instant::now(),
            }),
        }
        self.events.fetch_add(n, Ordering::Relaxed);
        self.bytes.fetch_add(lines.len(), Ordering::Relaxed);
        // Over the limit (the shard is unreachable, or ingest raced past
        // has_room): drop the oldest batches not being sent.
        while self.events.load(Ordering::Relaxed) > BUFFER_EVENTS || self.bytes.load(Ordering::Relaxed) > BUFFER_BYTES {
            // Never the batch being sent, nor the newest.
            let index = usize::from(queue.front().is_some_and(|b| b.sealed.is_some()));
            if index + 1 >= queue.len() {
                break;
            }
            let Some(dropped) = queue.remove(index) else { break };
            self.events.fetch_sub(dropped.events, Ordering::Relaxed);
            self.bytes.fetch_sub(dropped.len(), Ordering::Relaxed);
            self.stats.dropped.fetch_add(dropped.events as u64, Ordering::Relaxed);
        }
        drop(queue);
        self.kick.notify_one();
    }

    /// The oldest batch, sealed, when it is due (full, 2 s old, or closing).
    fn due(&self) -> Option<(String, Bytes)> {
        let closing = self.closed.load(Ordering::Acquire);
        let mut queue = self.lock();
        let front = queue.front_mut()?;
        if front.sealed.is_none() && front.events < BATCH_EVENTS && front.since.elapsed() < BATCH_AGE && !closing {
            return None;
        }
        let body = front.sealed.get_or_insert_with(|| Bytes::from(std::mem::take(&mut front.body))).clone();
        Some((front.id.clone(), body))
    }

    fn done(&self, id: &str, stored: bool) {
        let mut queue = self.lock();
        if queue.front().is_some_and(|b| b.id == id)
            && let Some(batch) = queue.pop_front()
        {
            self.events.fetch_sub(batch.events, Ordering::Relaxed);
            self.bytes.fetch_sub(batch.len(), Ordering::Relaxed);
            let counter = if stored { &self.stats.forwarded } else { &self.stats.dropped };
            counter.fetch_add(batch.events as u64, Ordering::Relaxed);
        }
    }

    fn set_reachable(&self, now: bool) {
        let was = self.reachable.swap(now, Ordering::Relaxed);
        match (was, now) {
            (true, false) => {
                tracing::warn!(shard = ?self.config.shard, "oxa-analytics unreachable; v2 events wait in the buffer")
            }
            (false, true) => tracing::info!(shard = ?self.config.shard, "oxa-analytics reachable again"),
            _ => {}
        }
    }

    async fn send(&self, id: &str, body: Bytes) -> Result<(hyper::StatusCode, Option<u64>), String> {
        let answer =
            call(&self.config, "/internal/v1/ingest", "application/x-ndjson", Some(id), body, REQUEST_TIMEOUT).await?;
        Ok((answer.status, answer.retry_after))
    }
}

/// An answer of the shard.
pub struct ShardAnswer {
    pub status: hyper::StatusCode,
    pub retry_after: Option<u64>,
    pub body: Bytes,
}

/// The largest answer read from a shard (query answers are at most 5 MiB).
const ANSWER_MAX: usize = 6 << 20;

/// `POST path` to the shard.
pub async fn call(
    config: &ForwardConfig,
    path: &str,
    content_type: &str,
    batch_id: Option<&str>,
    body: Bytes,
    timeout: Duration,
) -> Result<ShardAnswer, String> {
    let mut request = hyper::Request::post(path)
        .header(hyper::header::HOST, "oxa-analytics")
        .header(hyper::header::CONTENT_TYPE, content_type);
    if let Some(id) = batch_id {
        request = request.header("x-batch-id", id);
    }
    if let Some(token) = &config.token {
        request = request.header(hyper::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = request.body(Full::new(body)).map_err(|e| e.to_string())?;
    let call = async {
        match &config.shard {
            ShardAddr::Unix(path) => {
                exchange(tokio::net::UnixStream::connect(path).await.map_err(|e| e.to_string())?, request).await
            }
            ShardAddr::Http(authority) => {
                let tcp = tokio::net::TcpStream::connect(authority.as_str()).await.map_err(|e| e.to_string())?;
                let _ = tcp.set_nodelay(true);
                exchange(tcp, request).await
            }
        }
    };
    tokio::time::timeout(timeout, call).await.map_err(|_| "timed out".to_owned())?
}

async fn exchange<S>(stream: S, request: hyper::Request<Full<Bytes>>) -> Result<ShardAnswer, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await.map_err(|e| e.to_string())?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let result = async {
        let response = sender.send_request(request).await.map_err(|e| e.to_string())?;
        let status = response.status();
        let retry = response
            .headers()
            .get(hyper::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let body = http_body_util::Limited::new(response.into_body(), ANSWER_MAX)
            .collect()
            .await
            .map_err(|e| format!("answer: {e}"))?
            .to_bytes();
        Ok(ShardAnswer { status, retry_after: retry, body })
    }
    .await;
    driver.abort();
    result
}

/// One NDJSON line in `oxa-analytics`'s wire form.
fn write_line(out: &mut Vec<u8>, chunk: &Chunk, event: &super::event::Event) {
    let target = chunk.target(event);
    let at = OffsetDateTime::from_unix_timestamp(event.at).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let at = at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    let text = |span| Some(chunk.text(span)).filter(|s| !s.is_empty());
    let line = serde_json::json!({
        "environment_id": target.environment_id,
        "project_id": target.project_id,
        "at": at,
        "name": if event.is_pageview() { "pageview" } else { chunk.text(event.name) },
        "visitor": event.visitor.map(|v| format!("{v:016x}")),
        "path": text(event.path),
        "referrer": text(event.referrer),
        "utm_source": text(event.utm_source),
        "utm_campaign": text(event.utm_campaign),
        "weight": event.weight.min(u32::from(u16::MAX)),
    });
    if serde_json::to_writer(&mut *out, &line).is_ok() {
        out.push(b'\n');
    }
}

/// Sends batches until closed and empty.
async fn run(forward: Arc<Forward>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let Some((id, body)) = forward.due() else {
            if forward.closed.load(Ordering::Acquire) && forward.buffered() == 0 {
                return;
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), forward.kick.notified()).await;
            continue;
        };
        let events_hint = forward.lock().front().map_or(0, |b| b.events);
        match forward.send(&id, body).await {
            Ok((status, _)) if status == hyper::StatusCode::ACCEPTED => {
                forward.set_reachable(true);
                forward.done(&id, true);
                backoff = Duration::from_secs(1);
            }
            Ok((status, _)) if status == hyper::StatusCode::BAD_REQUEST => {
                forward.set_reachable(true);
                tracing::error!(batch = %id, events = events_hint, "oxa-analytics refused a batch as malformed; dropped");
                forward.done(&id, false);
            }
            Ok((status, retry)) if status == hyper::StatusCode::SERVICE_UNAVAILABLE => {
                forward.set_reachable(true);
                forward.stats.retries.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(retry.unwrap_or(1).clamp(1, 30))).await;
            }
            other => {
                match &other {
                    Ok((status, _)) => {
                        tracing::warn!(batch = %id, %status, "oxa-analytics answered unexpectedly; retrying")
                    }
                    Err(err) => tracing::debug!(batch = %id, error = %err, "forwarding failed; retrying"),
                }
                forward.set_reachable(other.is_ok());
                forward.stats.retries.fetch_add(1, Ordering::Relaxed);
                if forward.closed.load(Ordering::Acquire) {
                    tracing::warn!(events = forward.buffered(), "stopping with v2 events not forwarded");
                    return;
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(BACKOFF_MAX);
            }
        }
    }
}

pub fn spawn(forward: Arc<Forward>) -> JoinHandle<()> {
    tokio::spawn(run(forward))
}

/// Sends what is left, for at most `wait`.
pub async fn shutdown(forward: &Forward, mut task: JoinHandle<()>, wait: Duration) {
    forward.closed.store(true, Ordering::Release);
    forward.kick.notify_one();
    if tokio::time::timeout(wait, &mut task).await.is_err() {
        tracing::warn!(events = forward.buffered(), "v2 forward buffer not sent in time; dropping the rest");
        task.abort();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::analytics::event::{Target, WireEvent};

    fn config() -> ForwardConfig {
        ForwardConfig { shard: ShardAddr::Unix("/nonexistent".into()), token: None }
    }

    fn chunk(events: usize) -> Chunk {
        let mut chunk = Chunk::with_capacity(events);
        let t = chunk.add_target(Arc::new(Target {
            environment_id: Uuid::nil(),
            project_id: Uuid::nil(),
            offset_s: 0,
            excluded_paths: vec![],
            receiving: true,
        }));
        let now = OffsetDateTime::now_utc();
        for _ in 0..events {
            let wire: WireEvent<'_> = serde_json::from_str(r#"{"path":"/x","visitor":"00000000000000ff"}"#).unwrap();
            assert!(chunk.push(t, &wire, now));
        }
        chunk
    }

    #[test]
    fn settings() {
        let parse_map = |pairs: &[(&str, &str)]| {
            let mut errors = Vec::new();
            let got = parse(&|k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned()), &mut errors);
            (got, errors)
        };
        assert!(parse_map(&[]).0.is_none());
        let (on, errors) = parse_map(&[("ANALYTICS_V2", "on")]);
        assert!(errors.is_empty());
        assert_eq!(on.unwrap().shard, ShardAddr::Unix("/run/oxarium/analytics.sock".into()));
        let (_, errors) = parse_map(&[("ANALYTICS_V2", "on"), ("ANALYTICS_V2_SHARD", "http://10.0.0.5:8700")]);
        assert!(errors[0].contains("TOKEN_FILE"), "{errors:?}");
        let (_, errors) = parse_map(&[("ANALYTICS_V2", "on"), ("ANALYTICS_V2_SHARD", "https://x")]);
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn batches_merge_until_sent_and_the_oldest_go_when_full() {
        let f = Forward::new(config());
        f.enqueue(&[chunk(3)]);
        f.enqueue(&[chunk(2)]);
        assert_eq!((f.lock().len(), f.buffered()), (1, 5), "one open batch");
        // Not due yet; closing makes it due.
        assert!(f.due().is_none());
        f.closed.store(true, Ordering::Release);
        let (id, body) = f.due().unwrap();
        assert_eq!(body.split(|b| *b == b'\n').filter(|l| !l.is_empty()).count(), 5);
        let line: serde_json::Value = serde_json::from_slice(body.split(|b| *b == b'\n').next().unwrap()).unwrap();
        assert_eq!((line["name"].as_str(), line["visitor"].as_str()), (Some("pageview"), Some("00000000000000ff")));
        // A sealed batch takes no more events and keeps its id and body.
        f.enqueue(&[chunk(1)]);
        assert_eq!(f.lock().len(), 2);
        assert_eq!(f.due().unwrap(), (id.clone(), body));
        f.done(&id, true);
        assert_eq!((f.buffered(), f.stats.forwarded.load(Ordering::Relaxed)), (1, 5));

        // Unreachable: ingest is never refused; past the limit the oldest go.
        let f = Forward::new(config());
        f.reachable.store(false, Ordering::Relaxed);
        for _ in 0..5 {
            f.enqueue(&[chunk(BATCH_EVENTS)]);
        }
        assert!(f.has_room());
        assert_eq!(f.buffered(), BUFFER_EVENTS);
        assert_eq!(f.stats.dropped.load(Ordering::Relaxed), BATCH_EVENTS as u64);
        // Reachable and full: ingest waits.
        f.reachable.store(true, Ordering::Relaxed);
        assert!(!f.has_room());
    }
}
