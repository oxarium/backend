//! Analytics v2: forwarding counted events to the `oxa-analytics` shards
//! (insights.md "Web analytics v2", "Backend → `oxa-analytics`", "Shards").
//!
//! The analytics writer counts a batch for v1, then hands it here
//! ([`Forward::enqueue`]). Each event becomes an NDJSON line in the lane of
//! the shard that owns its environment ([`ShardMap`]); events of an
//! environment not in the map wait for the router, which asks the database
//! (and places the environment). The buffer is bounded per replica (20 000
//! events, 8 MiB). In a lane, lines form batches of at most 5 000 events or
//! 2 seconds; one task per lane sends the oldest batch with its
//! `X-Batch-Id` until the shard answers `202`. A batch's lines and id are
//! fixed when it is first sent, so a retry after a lost answer is never
//! stored twice.
//!
//! - Shard busy (`503`): the batch waits and the buffer fills; a full
//!   buffer makes the ingest routes answer `503` ([`Forward::has_room`]),
//!   as v1 does, so the routers send their reports again.
//! - Shard unreachable: its batches wait; when the buffer is full the oldest
//!   are dropped and counted. v1 keeps counting.
//! - `409 wrong_shard` or `503 sealed`, naming environments: the shard stored
//!   nothing and forgot the id. Those environments' lines go back to the
//!   router (sealed ones after `Retry-After`); the rest is sent again under
//!   a new id.

use std::collections::{HashMap, VecDeque};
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
use super::shards::{Shard, ShardMap};
use crate::state::AppState;

/// Events the buffer holds at most, per replica.
pub const BUFFER_EVENTS: usize = 10_000;
/// Bytes the buffer holds at most, per replica.
pub const BUFFER_BYTES: usize = 4 << 20;
/// Events in one batch at most.
pub const BATCH_EVENTS: usize = 5_000;
/// A batch is sent once it is this old, full or not.
const BATCH_AGE: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Retries after a failure double up to this: at 2 000 events/s the buffer
/// (20 000) fills in 10 s, so a shard back from a stall is tried again soon.
const BACKOFF_MAX: Duration = Duration::from_secs(5);
pub const DEFAULT_SHARD: &str = "unix:/run/oxarium/analytics.sock";

/// Where a shard listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShardAddr {
    Unix(PathBuf),
    /// `host:port` on a loopback address, plain HTTP (tests, one box).
    Http(String),
    /// `host:port`, TLS with the pinned certificate.
    Https(String),
}

#[derive(Clone)]
pub struct ForwardConfig {
    /// The configured shard (self-host; registered as `local`). None in the
    /// cloud: shards come from `analytics_shards` only.
    pub shard: Option<ShardAddr>,
    /// Bearer token for the configured TCP shard; never logged.
    pub token: Option<String>,
    /// The pinned certificate of an `https://` configured shard
    /// (`ANALYTICS_V2_SHARD_TLS_SHA256`).
    pub tls_sha256: Option<String>,
}

impl fmt::Debug for ForwardConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForwardConfig")
            .field("shard", &self.shard)
            .field("token", &self.token.as_ref().map(|_| "<set>"))
            .field("tls_sha256", &self.tls_sha256)
            .finish()
    }
}

/// `ANALYTICS_V2` (`off` by default), `ANALYTICS_V2_SHARD` (`unix:<path>`,
/// `https://<host>:<port>` with `ANALYTICS_V2_SHARD_TLS_SHA256`, or
/// `http://` on a loopback address; self-host defaults to the socket, the
/// cloud to none) and `ANALYTICS_V2_TOKEN_FILE`.
pub fn parse(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> Option<ForwardConfig> {
    match get("ANALYTICS_V2").as_deref().map(str::to_ascii_lowercase).as_deref() {
        // `embedded`: no shard (embedded.rs).
        None | Some("off" | "false" | "0" | "embedded") => return None,
        Some("on" | "true" | "1") => {}
        Some(_) => {
            errors.push("ANALYTICS_V2 must be on or off".into());
            return None;
        }
    }
    let cloud = get("OXARIUM_EDITION").as_deref() == Some("cloud");
    let raw = match get("ANALYTICS_V2_SHARD") {
        Some(raw) => raw,
        None if cloud => return Some(ForwardConfig { shard: None, token: None, tls_sha256: None }),
        None => DEFAULT_SHARD.into(),
    };
    let Some(shard) = super::shards::parse_url(&raw) else {
        errors.push("ANALYTICS_V2_SHARD must be unix:<path>, https://<host>:<port> or http://<loopback>:<port>".into());
        return None;
    };
    // `ANALYTICS_V2_TOKEN`: the token itself (instance settings store it sealed); or a file.
    let token = match (get("ANALYTICS_V2_TOKEN"), get("ANALYTICS_V2_TOKEN_FILE")) {
        (Some(_), Some(_)) => {
            errors.push("set ANALYTICS_V2_TOKEN or ANALYTICS_V2_TOKEN_FILE, not both".into());
            return None;
        }
        (Some(raw), None) if raw.len() >= 32 => Some(raw),
        (Some(_), None) => {
            errors.push("ANALYTICS_V2_TOKEN must be at least 32 characters".into());
            return None;
        }
        (None, None) => None,
        (None, Some(path)) => match std::fs::read_to_string(&path) {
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
    if !matches!(shard, ShardAddr::Unix(_)) && token.is_none() {
        errors.push("ANALYTICS_V2_SHARD=http(s)://… needs ANALYTICS_V2_TOKEN_FILE (or ANALYTICS_V2_TOKEN)".into());
        return None;
    }
    let tls_sha256 = get("ANALYTICS_V2_SHARD_TLS_SHA256").map(|s| s.trim().to_ascii_lowercase());
    match (&shard, &tls_sha256) {
        (ShardAddr::Https(_), Some(pin)) if super::pin::is_pin(pin) => {}
        (ShardAddr::Https(_), _) => {
            errors.push(
                "ANALYTICS_V2_SHARD=https://… needs ANALYTICS_V2_SHARD_TLS_SHA256 (`oxa-analytics fingerprint`)".into(),
            );
            return None;
        }
        (_, Some(_)) => {
            errors.push("ANALYTICS_V2_SHARD_TLS_SHA256 is for an https:// shard".into());
            return None;
        }
        _ => {}
    }
    Some(ForwardConfig { shard: Some(shard), token, tls_sha256 })
}

/// NDJSON lines with each line's environment.
struct Batch {
    id: String,
    /// Open: lines are added. Sealed (sent once): fixed.
    body: Vec<u8>,
    sealed: Option<Bytes>,
    /// Each line's environment and where it starts.
    marks: Vec<(Uuid, usize)>,
    since: Instant,
}

impl Batch {
    fn new() -> Self {
        Self {
            id: Uuid::now_v7().simple().to_string(),
            body: Vec::new(),
            sealed: None,
            marks: Vec::new(),
            since: Instant::now(),
        }
    }

    fn events(&self) -> usize {
        self.marks.len()
    }

    fn bytes(&self) -> &[u8] {
        self.sealed.as_deref().unwrap_or(&self.body)
    }

    fn len(&self) -> usize {
        self.bytes().len()
    }

    fn push(&mut self, environment_id: Uuid, line: &[u8]) {
        self.marks.push((environment_id, self.body.len()));
        self.body.extend_from_slice(line);
    }

    /// Every line with its environment.
    fn lines(&self) -> impl Iterator<Item = (Uuid, &[u8])> {
        let bytes = self.bytes();
        self.marks.iter().enumerate().map(move |(i, (env, start))| {
            let end = self.marks.get(i + 1).map_or(bytes.len(), |m| m.1);
            (*env, &bytes[*start..end])
        })
    }
}

/// A line waiting for the router.
struct Loose {
    environment_id: Uuid,
    line: Vec<u8>,
    not_before: Option<Instant>,
}

/// Counters for health and tests.
#[derive(Default)]
pub struct ForwardStats {
    /// Events a shard acknowledged.
    pub forwarded: AtomicU64,
    /// Events dropped: buffer full while their shard was unreachable (or no
    /// shard was active), or a batch the shard refused as malformed.
    pub dropped: AtomicU64,
    /// Batches sent again (busy shard, lost answer, unreachable).
    pub retries: AtomicU64,
    /// Events sent back to the router (`wrong_shard`, `sealed`, a dead shard).
    pub rerouted: AtomicU64,
}

/// The batches bound for one shard.
struct Lane {
    shard: Uuid,
    queue: Mutex<VecDeque<Batch>>,
    /// The last attempt reached the shard (any HTTP answer).
    reachable: AtomicBool,
    kick: Notify,
}

impl Lane {
    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Batch>> {
        self.queue.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn push(&self, environment_id: Uuid, line: &[u8]) {
        let mut queue = self.lock();
        match queue.back_mut() {
            Some(back) if back.sealed.is_none() && back.events() < BATCH_EVENTS => back.push(environment_id, line),
            _ => {
                let mut batch = Batch::new();
                batch.push(environment_id, line);
                queue.push_back(batch);
            }
        }
    }
}

pub struct Forward {
    pub map: ShardMap,
    lanes: Mutex<HashMap<Uuid, Arc<Lane>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    loose: Mutex<VecDeque<Loose>>,
    events: AtomicUsize,
    bytes: AtomicUsize,
    /// The router could not place some environment (no active shard, or
    /// the database failed): ingest is not refused for it, its lines are
    /// dropped when the buffer is full.
    stuck: AtomicBool,
    closed: AtomicBool,
    kick: Notify,
    pub stats: ForwardStats,
}

impl Forward {
    pub fn new(map: ShardMap) -> Self {
        Self {
            map,
            lanes: Mutex::default(),
            tasks: Mutex::default(),
            loose: Mutex::default(),
            events: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            stuck: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            kick: Notify::new(),
            stats: ForwardStats::default(),
        }
    }

    fn lanes(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Arc<Lane>>> {
        self.lanes.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn loose(&self) -> std::sync::MutexGuard<'_, VecDeque<Loose>> {
        self.loose.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The shard's lane, created (with its sender) on first use.
    fn lane(self: &Arc<Self>, shard: Uuid) -> Arc<Lane> {
        let mut lanes = self.lanes();
        if let Some(lane) = lanes.get(&shard) {
            return lane.clone();
        }
        let lane =
            Arc::new(Lane { shard, queue: Mutex::default(), reachable: AtomicBool::new(true), kick: Notify::new() });
        lanes.insert(shard, lane.clone());
        if tokio::runtime::Handle::try_current().is_ok() {
            let task = tokio::spawn(run_lane(self.clone(), lane.clone()));
            self.tasks.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(task);
        }
        lane
    }

    /// Events waiting to be forwarded.
    pub fn buffered(&self) -> usize {
        self.events.load(Ordering::Relaxed)
    }

    /// Whether ingest may take more: `false` while the buffer is full and
    /// every shard holding it is answering (busy). Lines bound for an
    /// unreachable shard, or for none, are dropped instead.
    pub fn has_room(&self) -> bool {
        (self.events.load(Ordering::Relaxed) < BUFFER_EVENTS && self.bytes.load(Ordering::Relaxed) < BUFFER_BYTES)
            || self.stuck.load(Ordering::Relaxed)
            || self.lanes().values().any(|l| !l.reachable.load(Ordering::Relaxed) && !l.lock().is_empty())
    }

    /// Adds counted chunks to the buffer.
    pub fn enqueue(self: &Arc<Self>, chunks: &[Chunk]) {
        let mut lines = Vec::new();
        let mut line = Vec::new();
        for chunk in chunks {
            for event in chunk.events.iter().chain(&chunk.only_v2) {
                line.clear();
                write_line(&mut line, chunk, event);
                lines.push((chunk.target(event).environment_id, line.clone()));
            }
        }
        self.enqueue_routed(lines);
    }

    /// Adds lines already in `oxa-analytics`'s wire form (one NDJSON line each, with its
    /// newline): Oxarium's own server events (`analytics::server`). `false`: no room.
    pub fn enqueue_lines(self: &Arc<Self>, lines: Vec<(Uuid, Vec<u8>)>) -> bool {
        if !self.has_room() {
            return false;
        }
        self.enqueue_routed(lines);
        true
    }

    fn enqueue_routed(self: &Arc<Self>, lines: Vec<(Uuid, Vec<u8>)>) {
        let (mut n, mut bytes) = (0, 0);
        let mut kicked = HashMap::new();
        let mut loose = Vec::new();
        for (env, line) in lines {
            n += 1;
            bytes += line.len();
            match self.map.cached(env) {
                Some(shard) => {
                    let lane = kicked.entry(shard).or_insert_with(|| self.lane(shard));
                    lane.push(env, &line);
                }
                None => loose.push(Loose { environment_id: env, line, not_before: None }),
            }
        }
        if n == 0 {
            return;
        }
        let routed = loose.is_empty();
        self.loose().extend(loose);
        self.events.fetch_add(n, Ordering::Relaxed);
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.trim();
        for lane in kicked.values() {
            lane.kick.notify_one();
        }
        if !routed {
            self.kick.notify_one();
        }
    }

    /// Over the limit: drops the oldest lines with nowhere to go, then the
    /// oldest batches of unreachable shards (never one being sent, nor a
    /// lane's newest).
    fn trim(&self) {
        let over =
            || self.events.load(Ordering::Relaxed) > BUFFER_EVENTS || self.bytes.load(Ordering::Relaxed) > BUFFER_BYTES;
        if !over() {
            return;
        }
        if self.stuck.load(Ordering::Relaxed) {
            let mut loose = self.loose();
            while over() {
                let Some(l) = loose.pop_front() else { break };
                self.forget_events(1, l.line.len(), false);
            }
        }
        let lanes: Vec<Arc<Lane>> = self.lanes().values().cloned().collect();
        for lane in lanes.iter().filter(|l| !l.reachable.load(Ordering::Relaxed)) {
            let mut queue = lane.lock();
            while over() {
                let index = usize::from(queue.front().is_some_and(|b| b.sealed.is_some()));
                if index + 1 >= queue.len() {
                    break;
                }
                let Some(dropped) = queue.remove(index) else { break };
                self.forget_events(dropped.events(), dropped.len(), false);
            }
        }
    }

    /// Takes events out of the count: stored, or dropped.
    fn forget_events(&self, events: usize, bytes: usize, stored: bool) {
        self.events.fetch_sub(events, Ordering::Relaxed);
        self.bytes.fetch_sub(bytes, Ordering::Relaxed);
        let counter = if stored { &self.stats.forwarded } else { &self.stats.dropped };
        counter.fetch_add(events as u64, Ordering::Relaxed);
    }

    /// The lane's oldest batch, sealed, when it is due (full, 2 s old, or closing).
    fn due(&self, lane: &Lane) -> Option<(String, Bytes, usize)> {
        let closing = self.closed.load(Ordering::Acquire);
        let mut queue = lane.lock();
        let front = queue.front_mut()?;
        if front.sealed.is_none() && front.events() < BATCH_EVENTS && front.since.elapsed() < BATCH_AGE && !closing {
            return None;
        }
        let body = front.sealed.get_or_insert_with(|| Bytes::from(std::mem::take(&mut front.body))).clone();
        Some((front.id.clone(), body, front.events()))
    }

    fn done(&self, lane: &Lane, id: &str, stored: bool) {
        let mut queue = lane.lock();
        if queue.front().is_some_and(|b| b.id == id)
            && let Some(batch) = queue.pop_front()
        {
            self.forget_events(batch.events(), batch.len(), stored);
        }
    }

    /// Nothing of the front batch was stored: the lines whose environment
    /// `away` names go back to the router (`Some(not_before)`); the rest
    /// stays at the front under a new id. Returns how many lines went back.
    fn split(&self, lane: &Lane, id: &str, away: &dyn Fn(Uuid) -> Option<Option<Instant>>) -> usize {
        let mut queue = lane.lock();
        if !queue.front().is_some_and(|b| b.id == id) {
            return 0;
        }
        let Some(old) = queue.pop_front() else { return 0 };
        let mut rest = Batch::new();
        let mut back = Vec::new();
        for (env, line) in old.lines() {
            if let Some(not_before) = away(env) {
                back.push(Loose { environment_id: env, line: line.to_vec(), not_before });
            } else {
                rest.push(env, line);
            }
        }
        // The rest is due at once.
        rest.sealed = Some(Bytes::from(std::mem::take(&mut rest.body)));
        let moved = back.len();
        // Sizes: the old batch's bytes are replaced by the rest and the loose lines.
        let old_len = old.len();
        let new_len = rest.len() + back.iter().map(|l| l.line.len()).sum::<usize>();
        if rest.events() > 0 {
            queue.push_front(rest);
        }
        drop(queue);
        self.bytes.fetch_add(new_len, Ordering::Relaxed);
        self.bytes.fetch_sub(old_len, Ordering::Relaxed);
        self.stats.rerouted.fetch_add(moved as u64, Ordering::Relaxed);
        self.loose().extend(back);
        self.kick.notify_one();
        moved
    }

    /// Routes waiting lines whose time has come; returns how many stayed.
    async fn route(self: &Arc<Self>, state: &AppState) -> usize {
        let now = Instant::now();
        let ready: Vec<Loose> = {
            let mut loose = self.loose();
            let (ready, wait): (Vec<Loose>, Vec<Loose>) =
                loose.drain(..).partition(|l| l.not_before.is_none_or(|t| t <= now));
            loose.extend(wait);
            ready
        };
        if ready.is_empty() {
            self.stuck.store(false, Ordering::Relaxed);
            return self.loose().len();
        }
        let mut by_env: HashMap<Uuid, Vec<Loose>> = HashMap::new();
        for l in ready {
            by_env.entry(l.environment_id).or_default().push(l);
        }
        let mut unplaced = Vec::new();
        for (env, lines) in by_env {
            match self.map.resolve(&state.db, &state.keyring, env).await {
                Ok(Some(shard)) => {
                    let lane = self.lane(shard.id);
                    for l in &lines {
                        lane.push(env, &l.line);
                    }
                    lane.kick.notify_one();
                }
                Ok(None) => unplaced.extend(lines),
                Err(err) => {
                    tracing::warn!(error = %err, environment = %env, "placing an environment for analytics v2 failed");
                    unplaced.extend(lines);
                }
            }
        }
        self.stuck.store(!unplaced.is_empty(), Ordering::Relaxed);
        self.loose().extend(unplaced.into_iter().map(|mut l| {
            l.not_before = Some(now + Duration::from_secs(1));
            l
        }));
        self.trim();
        self.loose().len()
    }

    /// The lines of a dead shard's front batch whose environments the map
    /// now places elsewhere (a rebuild) go back to the router.
    fn reroute_if_moved(&self, lane: &Lane, id: &str) {
        let shard = lane.shard;
        let moved = |env: Uuid| self.map.cached(env).is_some_and(|s| s != shard);
        let any = lane.lock().front().is_some_and(|b| b.id == id && b.marks.iter().any(|(env, _)| moved(*env)));
        if any {
            self.split(lane, id, &|env| moved(env).then_some(None));
        }
    }
}

/// An answer of a shard.
pub struct ShardAnswer {
    pub status: hyper::StatusCode,
    pub retry_after: Option<u64>,
    pub body: Bytes,
}

impl ShardAnswer {
    /// The environments a `409`/`503` names: (`wrong_shard`, `sealed`).
    pub fn elsewhere(&self) -> Option<(Vec<Uuid>, Vec<Uuid>)> {
        #[derive(serde::Deserialize)]
        struct Envs {
            #[serde(default)]
            wrong_shard: Vec<Uuid>,
            #[serde(default)]
            sealed: Vec<Uuid>,
        }
        #[derive(serde::Deserialize)]
        struct Problem {
            code: String,
            environments: Option<Envs>,
        }
        let p: Problem = serde_json::from_slice(&self.body).ok()?;
        let envs = p.environments?;
        matches!(p.code.as_str(), "wrong_shard" | "sealed").then_some((envs.wrong_shard, envs.sealed))
    }
}

/// The largest answer read from a shard (query answers are at most 5 MiB).
const ANSWER_MAX: usize = 6 << 20;

/// `method path` to the shard (`body`: `None` for a `GET`).
pub async fn call(
    shard: &Shard,
    path: &str,
    content_type: &str,
    batch_id: Option<&str>,
    body: Option<Bytes>,
    timeout: Duration,
) -> Result<ShardAnswer, String> {
    let method = if body.is_some() { hyper::Method::POST } else { hyper::Method::GET };
    call_as(shard, method, path, content_type, batch_id, body, timeout).await
}

/// [`call`] with another method (`DELETE`).
pub async fn call_as(
    shard: &Shard,
    method: hyper::Method,
    path: &str,
    content_type: &str,
    batch_id: Option<&str>,
    body: Option<Bytes>,
    timeout: Duration,
) -> Result<ShardAnswer, String> {
    // Another server: a background pass gives its turn back first (`turns.rs`).
    crate::turns::outside();
    let mut request = hyper::Request::builder().method(method).uri(path).header(hyper::header::HOST, "oxa-analytics");
    if body.is_some() {
        request = request.header(hyper::header::CONTENT_TYPE, content_type);
    }
    if let Some(id) = batch_id {
        request = request.header("x-batch-id", id);
    }
    if let Some(token) = &shard.token {
        request = request.header(hyper::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = request.body(Full::new(body.unwrap_or_default())).map_err(|e| e.to_string())?;
    let call = async {
        match &shard.addr {
            ShardAddr::Unix(path) => {
                exchange(tokio::net::UnixStream::connect(path).await.map_err(|e| e.to_string())?, request).await
            }
            ShardAddr::Http(authority) => {
                let tcp = tokio::net::TcpStream::connect(authority.as_str()).await.map_err(|e| e.to_string())?;
                let _ = tcp.set_nodelay(true);
                exchange(tcp, request).await
            }
            ShardAddr::Https(authority) => {
                let tls = shard.tls.clone().ok_or("no pinned certificate (repin the shard)")?;
                exchange(super::pin::connect(authority, tls).await?, request).await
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
        "workspace_id": target.workspace_id,
        "at": at,
        "name": if event.is_pageview() { "pageview" } else { chunk.text(event.name) },
        "visitor": event.visitor.map(|v| format!("{v:016x}")),
        "path": text(event.path),
        "referrer": text(event.referrer),
        "utm_source": text(event.utm_source),
        "utm_campaign": text(event.utm_campaign),
        "weight": event.weight.min(u32::from(u16::MAX)),
    });
    let start = out.len();
    if serde_json::to_writer(&mut *out, &line).is_err() {
        out.truncate(start);
        return;
    }
    // The v2 fields: one JSON object, spliced in (`{…}` + `{…}` → `{…,…}`).
    let extra = chunk.text(event.extra);
    if extra.len() > 2 && extra.starts_with('{') && out.last() == Some(&b'}') {
        out.pop();
        out.push(b',');
        out.extend_from_slice(&extra.as_bytes()[1..]);
    }
    out.push(b'\n');
}

fn set_reachable(lane: &Lane, now: bool) {
    let was = lane.reachable.swap(now, Ordering::Relaxed);
    match (was, now) {
        (true, false) => tracing::warn!(shard = %lane.shard, "oxa-analytics unreachable; v2 events wait in the buffer"),
        (false, true) => tracing::info!(shard = %lane.shard, "oxa-analytics reachable again"),
        _ => {}
    }
}

/// Sends a lane's batches until closed and empty.
async fn run_lane(forward: Arc<Forward>, lane: Arc<Lane>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let Some((id, body, events)) = forward.due(&lane) else {
            if forward.closed.load(Ordering::Acquire) && lane.lock().is_empty() {
                return;
            }
            let _ = tokio::time::timeout(Duration::from_millis(500), lane.kick.notified()).await;
            continue;
        };
        let answer = match forward.map.shard(lane.shard) {
            Some(shard) => {
                call(&shard, "/internal/v1/ingest", "application/x-ndjson", Some(&id), Some(body), REQUEST_TIMEOUT)
                    .await
            }
            None => Err("the shard is not in the map".to_owned()),
        };
        let status = answer.as_ref().map(|a| a.status).ok();
        match (status, &answer) {
            (Some(hyper::StatusCode::ACCEPTED), _) => {
                set_reachable(&lane, true);
                forward.done(&lane, &id, true);
                backoff = Duration::from_secs(1);
            }
            (Some(hyper::StatusCode::BAD_REQUEST), _) => {
                set_reachable(&lane, true);
                tracing::error!(batch = %id, events, "oxa-analytics refused a batch as malformed; dropped");
                forward.done(&lane, &id, false);
            }
            (Some(hyper::StatusCode::CONFLICT | hyper::StatusCode::SERVICE_UNAVAILABLE), Ok(a))
                if a.elsewhere().is_some() =>
            {
                set_reachable(&lane, true);
                let (wrong, sealed) = a.elsewhere().unwrap_or_default();
                forward.map.forget(&wrong);
                forward.map.forget(&sealed);
                // Sealed lines wait before they are routed again.
                let wait = Instant::now() + Duration::from_secs(a.retry_after.unwrap_or(1).clamp(1, 30));
                forward.split(&lane, &id, &|env| {
                    if wrong.contains(&env) { Some(None) } else { sealed.contains(&env).then_some(Some(wait)) }
                });
            }
            (Some(hyper::StatusCode::SERVICE_UNAVAILABLE), Ok(a)) => {
                set_reachable(&lane, true);
                forward.stats.retries.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(a.retry_after.unwrap_or(1).clamp(1, 30))).await;
            }
            _ => {
                match &answer {
                    Ok(a) => {
                        tracing::warn!(batch = %id, status = %a.status, "oxa-analytics answered unexpectedly; retrying")
                    }
                    Err(err) => tracing::debug!(batch = %id, error = %err, "forwarding failed; retrying"),
                }
                set_reachable(&lane, answer.is_ok());
                forward.stats.retries.fetch_add(1, Ordering::Relaxed);
                if answer.is_err() {
                    forward.reroute_if_moved(&lane, &id);
                }
                if forward.closed.load(Ordering::Acquire) {
                    tracing::warn!(shard = %lane.shard, events = lane.lock().iter().map(Batch::events).sum::<usize>(),
                        "stopping with v2 events not forwarded");
                    return;
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(BACKOFF_MAX);
            }
        }
    }
}

/// Routes waiting lines and keeps the map fresh until closed and empty.
async fn run_router(forward: Arc<Forward>, state: AppState) {
    loop {
        if let Err(err) = forward.map.refresh(&state.db, &state.keyring, false).await {
            tracing::warn!(error = %err, "refreshing the analytics shard map failed");
        }
        let left = forward.route(&state).await;
        if forward.closed.load(Ordering::Acquire) && left == 0 {
            return;
        }
        let _ = tokio::time::timeout(Duration::from_millis(500), forward.kick.notified()).await;
    }
}

pub fn spawn(forward: Arc<Forward>, state: AppState) -> JoinHandle<()> {
    tokio::spawn(run_router(forward, state))
}

/// Sends what is left, for at most `wait`.
pub async fn shutdown(forward: &Forward, mut router: JoinHandle<()>, wait: Duration) {
    forward.closed.store(true, Ordering::Release);
    forward.kick.notify_one();
    for lane in forward.lanes().values() {
        lane.kick.notify_one();
    }
    let deadline = tokio::time::Instant::now() + wait;
    let drained = async {
        let _ = (&mut router).await;
        while forward.buffered() > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    if tokio::time::timeout_at(deadline, drained).await.is_err() {
        tracing::warn!(events = forward.buffered(), "v2 forward buffer not sent in time; dropping the rest");
    }
    router.abort();
    for task in forward.tasks.lock().unwrap_or_else(std::sync::PoisonError::into_inner).drain(..) {
        task.abort();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::analytics::event::{Target, WireEvent};

    fn shard(id: Uuid) -> Shard {
        Shard {
            id,
            name: "s".into(),
            addr: ShardAddr::Unix("/nonexistent".into()),
            token: None,
            tls: None,
            state: "active".into(),
        }
    }

    fn chunk(env: Uuid, events: usize) -> Chunk {
        let mut chunk = Chunk::with_capacity(events);
        let t = chunk.add_target(Arc::new(Target {
            environment_id: env,
            project_id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            offset_s: 0,
            excluded_paths: vec![],
            receiving: true,
            preview: false,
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
        assert_eq!(on.unwrap().shard, Some(ShardAddr::Unix("/run/oxarium/analytics.sock".into())));
        let (cloud, _) = parse_map(&[("ANALYTICS_V2", "on"), ("OXARIUM_EDITION", "cloud")]);
        assert_eq!(cloud.unwrap().shard, None, "the cloud's shards come from the table");
        let (_, errors) = parse_map(&[("ANALYTICS_V2", "on"), ("ANALYTICS_V2_SHARD", "https://10.0.0.5:8700")]);
        assert!(errors[0].contains("TOKEN_FILE"), "{errors:?}");
        let (_, errors) = parse_map(&[("ANALYTICS_V2", "on"), ("ANALYTICS_V2_SHARD", "http://10.0.0.5:8700")]);
        assert!(errors[0].contains("loopback"), "plain HTTP only on loopback: {errors:?}");
        let (_, errors) = parse_map(&[("ANALYTICS_V2", "on"), ("ANALYTICS_V2_SHARD", "https://x")]);
        assert_eq!(errors.len(), 1);
        let token = std::env::temp_dir().join(format!("oxa-token-{}", Uuid::now_v7().simple()));
        std::fs::write(&token, "y".repeat(40)).unwrap();
        let tcp = |pin: Option<&str>| {
            let mut pairs = vec![
                ("ANALYTICS_V2", "on"),
                ("ANALYTICS_V2_SHARD", "https://10.0.0.5:8700"),
                ("ANALYTICS_V2_TOKEN_FILE", token.to_str().unwrap()),
            ];
            pairs.extend(pin.map(|p| ("ANALYTICS_V2_SHARD_TLS_SHA256", p)));
            parse_map(&pairs)
        };
        assert!(tcp(None).1[0].contains("TLS_SHA256"));
        assert!(tcp(Some("nothex")).1[0].contains("TLS_SHA256"));
        let pin = "AB".repeat(32);
        let (ok, errors) = tcp(Some(&pin));
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(ok.unwrap().tls_sha256, Some("ab".repeat(32)), "lowercased");
        let _ = std::fs::remove_file(&token);
    }

    #[test]
    fn batches_merge_until_sent_and_the_oldest_go_when_full() {
        let (s, env) = (Uuid::now_v7(), Uuid::now_v7());
        let f = Arc::new(Forward::new(ShardMap::with(vec![shard(s)], &[(env, s)])));
        f.enqueue(&[chunk(env, 3)]);
        f.enqueue(&[chunk(env, 2)]);
        let lane = f.lane(s);
        assert_eq!((lane.lock().len(), f.buffered()), (1, 5), "one open batch");
        // Not due yet; closing makes it due.
        assert!(f.due(&lane).is_none());
        f.closed.store(true, Ordering::Release);
        let (id, body, events) = f.due(&lane).unwrap();
        assert_eq!(events, 5);
        assert_eq!(body.split(|b| *b == b'\n').filter(|l| !l.is_empty()).count(), 5);
        let line: serde_json::Value = serde_json::from_slice(body.split(|b| *b == b'\n').next().unwrap()).unwrap();
        assert_eq!((line["name"].as_str(), line["visitor"].as_str()), (Some("pageview"), Some("00000000000000ff")));
        // A sealed batch takes no more events and keeps its id and body.
        f.enqueue(&[chunk(env, 1)]);
        assert_eq!(lane.lock().len(), 2);
        assert_eq!(f.due(&lane).unwrap(), (id.clone(), body, 5));
        f.done(&lane, &id, true);
        assert_eq!((f.buffered(), f.stats.forwarded.load(Ordering::Relaxed)), (1, 5));

        // Unreachable: ingest is never refused; past the limit the oldest go.
        let f = Arc::new(Forward::new(ShardMap::with(vec![shard(s)], &[(env, s)])));
        f.lane(s).reachable.store(false, Ordering::Relaxed);
        for _ in 0..=BUFFER_EVENTS / BATCH_EVENTS {
            f.enqueue(&[chunk(env, BATCH_EVENTS)]);
        }
        assert!(f.has_room());
        assert_eq!(f.buffered(), BUFFER_EVENTS);
        assert_eq!(f.stats.dropped.load(Ordering::Relaxed), BATCH_EVENTS as u64);
        // Reachable and full: ingest waits.
        f.lane(s).reachable.store(true, Ordering::Relaxed);
        assert!(!f.has_room());
    }

    #[test]
    fn refused_environments_go_back_and_the_rest_gets_a_new_id() {
        let (s, a, b) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let f = Arc::new(Forward::new(ShardMap::with(vec![shard(s)], &[(a, s), (b, s)])));
        // A place nobody knows yet waits for the router.
        let c = Uuid::now_v7();
        f.enqueue(&[chunk(a, 2), chunk(b, 3), chunk(c, 1)]);
        assert_eq!((f.buffered(), f.loose().len()), (6, 1));
        let lane = f.lane(s);
        f.closed.store(true, Ordering::Release);
        let (id, _, events) = f.due(&lane).unwrap();
        assert_eq!(events, 5);
        let bytes_before = f.bytes.load(Ordering::Relaxed);

        // `b` is elsewhere: its 3 lines go back; `a`'s 2 lines stay under a new id.
        assert_eq!(f.split(&lane, &id, &|env| (env == b).then_some(None)), 3);
        let (new_id, body, events) = f.due(&lane).unwrap();
        assert_ne!(new_id, id);
        assert_eq!(events, 2);
        assert!(body.split(|x| *x == b'\n').filter(|l| !l.is_empty()).all(|l| {
            let v: serde_json::Value = serde_json::from_slice(l).unwrap();
            v["environment_id"] == serde_json::json!(a)
        }));
        assert_eq!((f.buffered(), f.loose().len()), (6, 4), "nothing lost, nothing counted twice");
        assert_eq!(f.bytes.load(Ordering::Relaxed), bytes_before);
        assert_eq!(f.stats.rerouted.load(Ordering::Relaxed), 3);

        // All of a batch going back leaves the lane empty.
        assert_eq!(f.split(&lane, &new_id, &|_| Some(None)), 2);
        assert!(lane.lock().is_empty());
        assert_eq!(f.buffered(), 6);
    }

    #[test]
    fn lines_carry_the_v2_fields() {
        let env = Uuid::now_v7();
        let mut chunk = chunk(env, 0);
        let now = OffsetDateTime::now_utc();
        let wire: WireEvent<'_> = serde_json::from_str(
            r#"{"name":"signup","visitor":"00000000000000ff","ua":"Mozilla/5.0","screen":390,"props":{"plan":"pro"},
                "identity":"never-forwarded"}"#,
        )
        .unwrap();
        let trusted = crate::analytics::event::Trusted { user_id: Some("u1"), ..Default::default() };
        assert!(chunk.push_with(0, &wire, &trusted, now));
        let vitals: WireEvent<'_> =
            serde_json::from_str(r#"{"name":"vitals","path":"/","lcp_ms":1200,"cls":0.05}"#).unwrap();
        assert!(chunk.push(0, &vitals, now));
        assert_eq!((chunk.len(), chunk.only_v2.len()), (1, 1), "vitals are not counted by v1");
        let mut out = Vec::new();
        for event in chunk.events.iter().chain(&chunk.only_v2) {
            write_line(&mut out, &chunk, event);
        }
        let lines: Vec<serde_json::Value> =
            out.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice(l).unwrap()).collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            (
                lines[0]["name"].as_str(),
                lines[0]["user_id"].as_str(),
                lines[0]["ua"].as_str(),
                lines[0]["screen"].as_i64()
            ),
            (Some("signup"), Some("u1"), Some("Mozilla/5.0"), Some(390))
        );
        assert_eq!(lines[0]["props"], serde_json::json!({ "plan": "pro" }));
        assert!(lines[0].get("identity").is_none(), "the token never travels on");
        assert_eq!((lines[1]["name"].as_str(), lines[1]["lcp_ms"].as_i64()), (Some("vitals"), Some(1200)));
    }

    #[test]
    fn answers_name_the_environments() {
        let env = Uuid::now_v7();
        let answer = |status, body: serde_json::Value| ShardAnswer {
            status,
            retry_after: None,
            body: Bytes::from(serde_json::to_vec(&body).unwrap()),
        };
        let conflict = answer(
            hyper::StatusCode::CONFLICT,
            serde_json::json!({ "code": "wrong_shard", "environments": { "wrong_shard": [env], "sealed": [] } }),
        );
        assert_eq!(conflict.elsewhere(), Some((vec![env], vec![])));
        let busy = answer(hyper::StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({ "code": "busy" }));
        assert_eq!(busy.elsewhere(), None);
    }
}
