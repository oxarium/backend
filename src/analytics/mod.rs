//! Web analytics ingest (insights.md "Web analytics", AN-01/AN-03).
//!
//! Events arrive in batches (the HTTP router's 10-second report, and
//! `POST /v1/events` on the sign-in host). The path from there to the
//! database is built to stay cheap on a 1 GB server:
//!
//! - [`event::Chunk`]: a batch is parsed straight out of the request body
//!   into fixed-size records plus one text buffer; no allocation per event.
//! - [`Analytics`]: a bounded queue of chunks per replica. A sender asks for
//!   room first ([`Analytics::has_room`]); without room the request is
//!   answered `503` with `Retry-After` and nothing of it is recorded, so the
//!   router sends the same report again.
//! - [`spawn_worker`]: one writer per replica takes up to
//!   [`BATCH_EVENTS`] events and applies them in one transaction of a few
//!   set-based statements ([`count::apply`]), on a single connection, so
//!   analytics can never starve the API of connections.
//! - Shutdown drains the queue ([`shutdown`]); a crash loses at most what
//!   was queued (seconds of counts).
//!
//! Nothing here stores an event: only counters per environment, hour or day,
//! dimension and key, each capped ([`Caps`]) and with a retention
//! ([`maintenance`]).

pub mod count;
pub mod digest;
pub mod embedded;
pub mod erasure;
pub mod event;
pub mod forward;
pub mod identity;
pub mod meter;
pub mod numbers;
pub mod pin;
pub mod retention;
pub mod salt;
pub mod server;
pub mod shards;
pub mod track;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::cache::TtlCache;
use crate::error::AppResult;
use crate::repo;
use crate::repo::analytics::TargetRow;
use crate::state::AppState;

pub use event::{Chunk, Target};

/// Events waiting for the writer, per replica (10 s at 2 000 a second), and
/// their bytes at most ([`Chunk::bytes`]; v2 fields make events larger): the
/// backend stays under its memory budget (order 27).
pub const QUEUE_EVENTS: usize = 20_000;
pub const QUEUE_BYTES: usize = 6 << 20;
/// Events one transaction counts.
pub const BATCH_EVENTS: usize = 5_000;
/// Hourly rows are kept this long.
pub const HOURLY_RETENTION_HOURS: i32 = 48;
/// Daily rows are kept this long.
pub const DAILY_RETENTION_DAYS: i32 = 400;
/// A failed batch is tried this many times before it is dropped.
const ATTEMPTS: u32 = 3;
/// Settings reach the ingest path of other replicas within this time.
const TARGET_TTL: Duration = Duration::from_secs(30);
const TARGET_CAPACITY: usize = 20_000;
/// An answer of the analytics API is reused this long, unless the project
/// counted a batch in between (then it is computed again at once).
const ANSWER_TTL: Duration = Duration::from_secs(15);
const ANSWER_CAPACITY: usize = 2_000;
/// Analytics answers computed at the same time (each holds one connection).
const QUERY_CONCURRENCY: usize = 2;
/// The writer looks at the queue at least this often.
const IDLE_WAKE: Duration = Duration::from_secs(1);
/// Retention runs every tenth maintenance pass (10 minutes).
const PURGE_EVERY: u64 = 10;
/// Shutdown waits this long for the queue to drain.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
/// Of which the v2 forwarder gets this long once the queue is counted.
const FORWARD_DRAIN_TIMEOUT: Duration = Duration::from_secs(4);

/// The caps of insights.md "Storage".
#[derive(Clone, Copy, Debug)]
pub struct Caps {
    /// Keys per dimension, environment and day; later keys count as `(other)`.
    pub keys_per_dimension: usize,
    /// Custom event names per project; later names are dropped.
    pub event_names: usize,
    /// `analytics_seen` rows per environment and day up to which every
    /// visitor is counted exactly.
    pub seen_exact: i32,
    /// Rows at which uniqueness stops being tracked for the day.
    pub seen_max: i32,
}

impl Default for Caps {
    fn default() -> Self {
        Self { keys_per_dimension: 300, event_names: 50, seen_exact: 400_000, seen_max: 500_000 }
    }
}

/// Counters of the ingest path of this replica (for logs and tests).
#[derive(Debug, Default)]
pub struct Stats {
    /// Events counted into the rollups.
    pub counted: AtomicU64,
    /// Events lost because their batch failed every attempt.
    pub lost: AtomicU64,
    /// Requests answered `503` because the queue was full.
    pub refused: AtomicU64,
}

/// Per-replica state of the ingest path.
pub struct Analytics {
    queue: Mutex<VecDeque<Chunk>>,
    queued: AtomicUsize,
    queued_bytes: AtomicUsize,
    capacity: usize,
    kick: Notify,
    idle: Notify,
    busy: AtomicBool,
    closed: AtomicBool,
    passes: AtomicU64,
    targets: TtlCache<Uuid, Option<Arc<Target>>>,
    /// SHA-256 of a secret key -> (workspace, environment) it belongs to.
    keys: TtlCache<[u8; 32], Option<(Uuid, Uuid)>>,
    /// Serialized answers of `GET .../analytics` by (environment, range),
    /// each with its project; dropped when a batch of the project is counted.
    pub answers: TtlCache<(Uuid, u8), (Uuid, axum::body::Bytes)>,
    /// Answers being computed at once: the reads' own connection limit.
    pub queries: tokio::sync::Semaphore,
    pub caps: Caps,
    pub stats: Stats,
    pub salt: salt::Salts,
    /// Analytics v2: the forwarder to `oxa-analytics`, set when the writer
    /// starts with `ANALYTICS_V2=on`.
    pub forward: std::sync::OnceLock<Arc<forward::Forward>>,
    /// Embedded analytics (self-host default, `embedded.rs`), set when the
    /// writer starts without a shard.
    pub embedded: std::sync::OnceLock<Arc<embedded::Embedded>>,
}

impl Default for Analytics {
    fn default() -> Self {
        Self::new(QUEUE_EVENTS, Caps::default())
    }
}

impl Analytics {
    pub fn new(capacity: usize, caps: Caps) -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            queued: AtomicUsize::new(0),
            queued_bytes: AtomicUsize::new(0),
            capacity,
            kick: Notify::new(),
            idle: Notify::new(),
            busy: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            passes: AtomicU64::new(0),
            targets: TtlCache::new(TARGET_TTL, TARGET_CAPACITY),
            keys: TtlCache::new(TARGET_TTL, TARGET_CAPACITY),
            answers: TtlCache::new(ANSWER_TTL, ANSWER_CAPACITY),
            queries: tokio::sync::Semaphore::new(QUERY_CONCURRENCY),
            caps,
            stats: Stats::default(),
            salt: salt::Salts::default(),
            forward: std::sync::OnceLock::new(),
            embedded: std::sync::OnceLock::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Chunk>> {
        // Every critical section is one queue operation: a poisoned lock
        // still guards a consistent queue.
        self.queue.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Events waiting for the writer.
    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::Relaxed)
    }

    /// Whether `events` more fit. An empty queue takes any batch, so one
    /// larger than the queue is not refused forever.
    /// The v2 forwarder (and shard map), made on first use when v2 is on.
    pub fn forwarder(&self, config: Option<&forward::ForwardConfig>) -> Option<Arc<forward::Forward>> {
        let config = config?;
        Some(
            self.forward
                .get_or_init(|| Arc::new(forward::Forward::new(shards::ShardMap::new(Some(config.clone())))))
                .clone(),
        )
    }

    pub fn has_room(&self, events: usize) -> bool {
        let queued = self.queued();
        let room = (queued == 0
            || (queued + events <= self.capacity && self.queued_bytes.load(Ordering::Relaxed) < QUEUE_BYTES))
            && self.forward.get().is_none_or(|forward| forward.has_room());
        if !room {
            self.stats.refused.fetch_add(1, Ordering::Relaxed);
        }
        room
    }

    /// Hands a chunk to the writer. Call [`Self::has_room`] first.
    pub fn push(&self, chunk: Chunk) {
        if chunk.is_empty() {
            return;
        }
        self.queued.fetch_add(chunk.len(), Ordering::Relaxed);
        self.queued_bytes.fetch_add(chunk.bytes(), Ordering::Relaxed);
        self.lock().push_back(chunk);
        self.kick.notify_one();
    }

    /// Up to [`BATCH_EVENTS`] events (whole chunks; at least one).
    fn take(&self) -> Vec<Chunk> {
        let mut queue = self.lock();
        let mut batch = Vec::new();
        let mut events = 0;
        while let Some(next) = queue.front() {
            if !batch.is_empty() && events + next.len() > BATCH_EVENTS {
                break;
            }
            events += next.len();
            batch.extend(queue.pop_front());
        }
        batch
    }

    /// Drops this replica's cached settings and answers of a project (they
    /// changed).
    pub fn forget_project(&self, project_id: Uuid) {
        self.targets.remove_where(|t| t.as_ref().is_some_and(|t| t.project_id == project_id));
        self.forget_answers(&[project_id]);
    }

    /// Drops the cached answers of projects (new counts, or erased ones).
    pub fn forget_answers(&self, project_ids: &[Uuid]) {
        if !self.answers.is_empty() {
            self.answers.remove_where(|(project_id, _)| project_ids.contains(project_id));
        }
    }

    /// Waits until the queue is empty and the writer is idle (tests, and
    /// reads that must see what was just sent).
    pub async fn flushed(&self) {
        loop {
            let idle = self.idle.notified();
            if self.queued() == 0 && !self.busy.load(Ordering::Acquire) {
                return;
            }
            self.kick.notify_one();
            let _ = tokio::time::timeout(Duration::from_millis(50), idle).await;
        }
    }
}

fn target_of(row: TargetRow) -> Option<Arc<Target>> {
    row.enabled.then(|| {
        Arc::new(Target {
            environment_id: row.environment_id,
            project_id: row.project_id,
            workspace_id: row.workspace_id,
            offset_s: i64::from(row.offset_s),
            excluded_paths: row.excluded_paths,
            receiving: row.receiving,
            preview: row.preview,
        })
    })
}

/// Where the events of service runtimes go: `None` for a runtime that is
/// unknown or whose project has analytics off. One query for all the ids
/// this replica has not seen in the last 30 seconds.
pub async fn targets_of_runtimes(state: &AppState, ids: &[Uuid]) -> AppResult<Vec<Option<Arc<Target>>>> {
    let cache = &state.analytics.targets;
    let epoch = cache.epoch();
    let mut found: Vec<Option<Option<Arc<Target>>>> = ids.iter().map(|id| cache.get(id)).collect();
    let missing: Vec<Uuid> = ids.iter().zip(&found).filter(|(_, hit)| hit.is_none()).map(|(id, _)| *id).collect();
    if !missing.is_empty() {
        let mut rows: std::collections::HashMap<Uuid, Option<Arc<Target>>> =
            repo::analytics::targets_of_runtimes(&state.db, &missing)
                .await?
                .into_iter()
                .map(|row| (row.key, target_of(row)))
                .collect();
        for (id, slot) in ids.iter().zip(found.iter_mut()).filter(|(_, slot)| slot.is_none()) {
            let target = rows.remove(id).unwrap_or(None);
            cache.insert_if_epoch(epoch, *id, target.clone());
            *slot = Some(target);
        }
    }
    Ok(found.into_iter().map(Option::flatten).collect())
}

/// The same for one environment (`POST /v1/events`).
pub async fn target_of_environment(state: &AppState, id: Uuid) -> AppResult<Option<Arc<Target>>> {
    state
        .analytics
        .targets
        .get_or_load(id, || async {
            Ok(repo::analytics::target_of_environment(&state.db, id).await?.and_then(target_of))
        })
        .await
}

async fn write(state: &AppState, batch: &[Chunk]) {
    let events: usize = batch.iter().map(Chunk::len).sum();
    let analytics = &state.analytics;
    for attempt in 1..=ATTEMPTS {
        match count::apply(&state.db, &analytics.caps, batch).await {
            Ok(applied) => {
                analytics.stats.counted.fetch_add(events as u64, Ordering::Relaxed);
                analytics.forget_answers(&applied.projects);
                // Their settings row now says `receiving`.
                for project_id in applied.first_events {
                    analytics.forget_project(project_id);
                }
                return;
            }
            Err(err) if attempt < ATTEMPTS => {
                tracing::warn!(error = %err, attempt, events, "analytics batch failed; retrying");
                tokio::time::sleep(Duration::from_millis(200 * u64::from(attempt))).await;
            }
            Err(err) => {
                analytics.stats.lost.fetch_add(events as u64, Ordering::Relaxed);
                tracing::error!(error = %err, events, "analytics batch dropped after {ATTEMPTS} attempts");
            }
        }
    }
}

async fn run(state: AppState) {
    let analytics = &state.analytics;
    let forwarder = analytics
        .forwarder(state.config.analytics_v2.as_ref())
        .map(|forward| (forward.clone(), forward::spawn(forward, state.clone())));
    if forwarder.is_none() && state.config.analytics_embedded {
        let _ = analytics.embedded.set(Arc::new(embedded::Embedded::default()));
    }
    let mut last_embedded = tokio::time::Instant::now();
    // One rollup write at a time, in its own task: the writer never waits on the pool for it.
    let mut embedded_write: Option<tokio::task::JoinHandle<()>> = None;
    let mut last_log = tokio::time::Instant::now();
    let mut logged = [0_u64; 5];
    loop {
        analytics.busy.store(true, Ordering::Release);
        loop {
            let batch = analytics.take();
            if batch.is_empty() {
                break;
            }
            write(&state, &batch).await;
            if let Some(forward) = analytics.forward.get() {
                forward.enqueue(&batch);
            }
            if let Some(embedded) = analytics.embedded.get() {
                embedded.add(&batch, time::OffsetDateTime::now_utc());
            }
            let events: usize = batch.iter().map(Chunk::len).sum();
            let bytes: usize = batch.iter().map(Chunk::bytes).sum();
            analytics.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
            analytics.queued.fetch_sub(events, Ordering::Relaxed);
            if last_log.elapsed() >= STATS_EVERY {
                last_log = tokio::time::Instant::now();
                log_stats(analytics, &mut logged);
            }
        }
        if let Some(embedded) = analytics.embedded.get()
            && last_embedded.elapsed() >= embedded::WRITE_EVERY
            && embedded_write.as_ref().is_none_or(tokio::task::JoinHandle::is_finished)
        {
            last_embedded = tokio::time::Instant::now();
            let (embedded, background) = (embedded.clone(), state.clone());
            embedded_write = Some(tokio::spawn(async move {
                // A periodic write: it takes a background turn (`turns.rs`).
                let _turn = background.turns.take("embedded analytics write").await;
                if let Err(err) = embedded.write(&background.db, time::OffsetDateTime::now_utc()).await {
                    tracing::warn!(error = %err, "embedded analytics: writing the rollups failed; retried");
                }
            }));
        }
        analytics.busy.store(false, Ordering::Release);
        analytics.idle.notify_waiters();
        if last_log.elapsed() >= STATS_EVERY {
            last_log = tokio::time::Instant::now();
            log_stats(analytics, &mut logged);
        }
        if analytics.closed.load(Ordering::Acquire) && analytics.queued() == 0 {
            if let Some(embedded) = analytics.embedded.get() {
                // The last rollup write: after the one in flight, and awaited.
                if let Some(running) = embedded_write.take() {
                    let _ = running.await;
                }
                if let Err(err) = embedded.write(&state.db, time::OffsetDateTime::now_utc()).await {
                    tracing::warn!(error = %err, "embedded analytics: writing the rollups failed");
                }
            }
            if let Some((forward, task)) = forwarder {
                forward::shutdown(&forward, task, FORWARD_DRAIN_TIMEOUT).await;
            }
            return;
        }
        let _ = tokio::time::timeout(IDLE_WAKE, analytics.kick.notified()).await;
    }
}

/// How often the writer logs its counters (when they moved).
const STATS_EVERY: Duration = Duration::from_secs(30);

/// One line with the queue and the forwarder's counters, if any moved since the last.
fn log_stats(analytics: &Analytics, logged: &mut [u64; 5]) {
    let forward = analytics.forward.get();
    let now = [
        analytics.stats.counted.load(Ordering::Relaxed),
        analytics.stats.refused.load(Ordering::Relaxed),
        analytics.stats.lost.load(Ordering::Relaxed),
        forward.map_or(0, |f| f.stats.forwarded.load(Ordering::Relaxed)),
        forward.map_or(0, |f| f.stats.dropped.load(Ordering::Relaxed)),
    ];
    if now == *logged {
        return;
    }
    *logged = now;
    tracing::info!(
        queued = analytics.queued(),
        queued_bytes = analytics.queued_bytes.load(Ordering::Relaxed),
        counted = now[0],
        refused = now[1],
        lost = now[2],
        forward_buffered = forward.map_or(0, |f| f.buffered()),
        forwarded = now[3],
        forward_dropped = now[4],
        "analytics ingest counters"
    );
}

/// Starts this replica's writer.
pub fn spawn_worker(state: &AppState) -> JoinHandle<()> {
    tokio::spawn(run(state.clone()))
}

/// Counts what is queued and stops the writer (call after the listeners
/// drained: nothing is pushed any more).
pub async fn shutdown(state: &AppState, mut worker: JoinHandle<()>) {
    state.analytics.closed.store(true, Ordering::Release);
    state.analytics.kick.notify_one();
    if tokio::time::timeout(DRAIN_TIMEOUT, &mut worker).await.is_err() {
        tracing::warn!(queued = state.analytics.queued(), "analytics queue not drained in time; dropping the rest");
        worker.abort();
    }
}

/// Retention: one `DELETE` per table, every 10 minutes.
pub async fn maintenance(state: &AppState) {
    state.analytics.targets.purge_expired();
    state.analytics.keys.purge_expired();
    state.analytics.answers.purge_expired();
    salt::rotate(state).await;
    numbers::maintenance(state).await;
    crate::service::analytics_shards::poll_health(state).await;
    if !state.analytics.passes.fetch_add(1, Ordering::Relaxed).is_multiple_of(PURGE_EVERY) {
        return;
    }
    match repo::analytics::purge(&state.db, HOURLY_RETENTION_HOURS, DAILY_RETENTION_DAYS).await {
        Ok(0) => {}
        Ok(rows) => tracing::info!(rows, "analytics retention"),
        Err(err) => tracing::warn!(error = %err, "analytics retention failed"),
    }
}
