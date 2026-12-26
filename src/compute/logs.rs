//! Logs (compute.md "Logs"): agents upload zstd-compressed NDJSON chunks to
//! object storage through presigned URLs; the control plane keeps one index
//! row per chunk, scans chunks on request within a budget, relays live
//! lines to subscribers and prunes what is past retention.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use futures_util::StreamExt;
use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::db::s3::S3Client;
use crate::error::{AppError, AppResult, FieldError};
use crate::http::answers::{Place, no_room};
use crate::repo;
use crate::repo::logs::{ChunkRow, Filter, NewChunk, Owner};
use crate::state::AppState;

/// A chunk closes at 4 MiB; anything far beyond is not an agent's chunk.
const MAX_CHUNK_BYTES: u64 = 8 << 20;
/// Uploads a node may have asked for and not confirmed, per hour.
const MAX_UNCONFIRMED: i64 = 500;
const UPLOAD_VALID: Duration = Duration::from_secs(600);
/// One request reads at most this much decompressed log…
const SCAN_BYTES: u64 = 64 << 20;
/// …for this long.
const SCAN_FOR: Duration = Duration::from_secs(5);
/// A page has at most this many bytes of lines, as they go out: a thousand of [`LINE_MAX`] would be 16 MiB, or six
/// times that where JSON writes six bytes for one.
const PAGE_BYTES: usize = 2 << 20;
/// What goes out with a line beside its record: which service, instance and deployment it is of.
const LINE_AROUND: usize = 256;
/// What unpacking a chunk takes beside the chunk: the window of its frame, and a record.
const UNPACKING: usize = 1 << 20;
/// A stored line: 16 KiB of text plus JSON escaping.
const RECORD_MAX: u64 = 128 << 10;
pub const LINE_MAX: usize = 16 << 10;
pub const TAILS_PER_ACCOUNT: usize = 4;
/// How long a `log_tails` entry asks an agent to keep posting.
const TAIL_FOR: time::Duration = time::Duration::seconds(120);
const TAIL_BODY_MAX: usize = 8 << 20;
const PRUNE_BATCH: i64 = 500;

#[derive(Default)]
pub struct Logs {
    storage: OnceLock<Option<Arc<S3Client>>>,
    pub tails: Tails,
}

/// `501`: an agent lets its chunks go instead of keeping them for later.
fn unavailable() -> AppError {
    AppError::not_supported(crate::compute::Part::Logs.name())
}

/// The instance's bucket (`None`: no storage configured).
pub fn storage(state: &AppState) -> Option<Arc<S3Client>> {
    state
        .compute
        .logs
        .storage
        .get_or_init(|| {
            let config = state.config.databases.backup.as_ref()?;
            match S3Client::new(config, state.fleet.provider.clone()) {
                Ok(client) => Some(Arc::new(client)),
                Err(err) => {
                    tracing::error!(error = %err, "object storage client could not be built");
                    None
                }
            }
        })
        .clone()
}

// ------------------------------------------------------------------ chunks

#[derive(Debug, Deserialize)]
pub struct ChunkRequest {
    pub instance_id: String,
    pub first_ts: String,
    pub last_ts: String,
    pub lines: u64,
    pub bytes: u64,
    #[serde(default)]
    pub dropped_lines: u64,
}

#[derive(Debug, Serialize)]
pub struct ChunkGrant {
    pub chunk_id: Uuid,
    pub upload_url: String,
    pub headers: BTreeMap<String, String>,
}

fn object_key(environment_id: Uuid, service_id: Option<Uuid>, chunk_id: Uuid) -> String {
    match service_id {
        Some(service) => format!("logs/{environment_id}/{service}/{chunk_id}.ndjson.zst"),
        None => format!("logs/{environment_id}/_/{chunk_id}.ndjson.zst"),
    }
}

/// `POST /agent/v1/logs/chunks`: where the node uploads one chunk of an
/// instance it runs (or ran until a day ago).
pub async fn grant(state: &AppState, node_id: Uuid, req: ChunkRequest) -> AppResult<ChunkGrant> {
    let mut errors = Vec::new();
    let instance_id = Uuid::try_parse(&req.instance_id).ok();
    if instance_id.is_none() {
        errors.push(FieldError::new("instance_id", "invalid_format"));
    }
    let first = OffsetDateTime::parse(&req.first_ts, &Rfc3339).ok();
    let last = OffsetDateTime::parse(&req.last_ts, &Rfc3339).ok();
    if first.is_none() {
        errors.push(FieldError::new("first_ts", "invalid_format"));
    }
    match (first, last) {
        (_, None) => errors.push(FieldError::new("last_ts", "invalid_format")),
        // A clock far ahead would keep the chunk out of every search.
        (Some(first), Some(last)) if last < first || last > OffsetDateTime::now_utc() + time::Duration::minutes(10) => {
            errors.push(FieldError::new("last_ts", "invalid_value"));
        }
        _ => {}
    }
    let lines = i32::try_from(req.lines).ok();
    if lines.is_none() {
        errors.push(FieldError::new("lines", "invalid_value"));
    }
    if req.bytes == 0 {
        errors.push(FieldError::new("bytes", "invalid_value"));
    }
    let (Some(instance_id), Some(first_ts), Some(last_ts), Some(lines), true) =
        (instance_id, first, last, lines, errors.is_empty())
    else {
        return Err(AppError::validation(errors));
    };
    if req.bytes > MAX_CHUNK_BYTES {
        return Err(AppError::payload_too_large());
    }
    let client = storage(state).ok_or_else(unavailable)?;
    let owner = repo::logs::owner(&state.db, node_id, instance_id).await?.ok_or_else(AppError::not_found)?;
    if repo::logs::unconfirmed(&state.db, node_id).await? >= MAX_UNCONFIRMED {
        return Err(AppError::rate_limited(60));
    }
    let chunk_id = Uuid::now_v7();
    let key = object_key(owner.environment_id, owner.service_id, chunk_id);
    repo::logs::insert(
        &state.db,
        &NewChunk {
            id: chunk_id,
            environment_id: owner.environment_id,
            service_id: owner.service_id,
            deployment_id: owner.deployment_id,
            instance_id: Some(instance_id),
            node_id: Some(node_id),
            source: owner.source(),
            object_key: &key,
            first_ts,
            last_ts,
            lines,
            bytes: i64::try_from(req.bytes).unwrap_or(i64::MAX),
            dropped_lines: i32::try_from(req.dropped_lines).unwrap_or(i32::MAX),
            confirmed: false,
        },
    )
    .await?;
    // The signed length makes the URL good for this chunk only.
    let url = client.presign_put(&key, Some(req.bytes), UPLOAD_VALID);
    Ok(ChunkGrant { chunk_id, upload_url: url.into(), headers: BTreeMap::new() })
}

/// One line as chunks store it.
#[derive(Debug, Deserialize, Serialize)]
struct Record {
    ts: String,
    stream: String,
    line: String,
}

/// Stores lines the control plane produced itself (migration output) as a
/// chunk of the deployment. Without storage nothing is kept.
pub async fn write(
    state: &AppState,
    environment_id: Uuid,
    deployment_id: Uuid,
    source: &'static str,
    lines: &[String],
) -> AppResult<()> {
    let Some(client) = storage(state) else { return Ok(()) };
    if lines.is_empty() {
        return Ok(());
    }
    let now = OffsetDateTime::now_utc();
    let ts = now.format(&Rfc3339).map_err(AppError::internal)?;
    let mut text = Vec::new();
    for line in lines {
        let record = Record { ts: ts.clone(), stream: "system".to_owned(), line: clip(line) };
        serde_json::to_writer(&mut text, &record).map_err(AppError::internal)?;
        text.push(b'\n');
    }
    let packed = ruzstd::encoding::compress_to_vec(text.as_slice(), ruzstd::encoding::CompressionLevel::Fastest);
    let id = Uuid::now_v7();
    let key = object_key(environment_id, None, id);
    let bytes = i64::try_from(packed.len()).unwrap_or(i64::MAX);
    client.put(&key, Bytes::from(packed)).await.map_err(AppError::internal)?;
    repo::logs::insert(
        &state.db,
        &NewChunk {
            id,
            environment_id,
            service_id: None,
            deployment_id: Some(deployment_id),
            instance_id: None,
            node_id: None,
            source,
            object_key: &key,
            first_ts: now,
            last_ts: now,
            lines: i32::try_from(lines.len()).unwrap_or(i32::MAX),
            bytes,
            dropped_lines: 0,
            confirmed: true,
        },
    )
    .await?;
    Ok(())
}

fn clip(line: &str) -> String {
    if line.len() <= LINE_MAX {
        return line.to_owned();
    }
    let mut end = LINE_MAX;
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line[..end].to_owned()
}

// -------------------------------------------------------------------- scan

/// Where a scan continues: a chunk (by its sort key) and a line in it.
/// `line: None` means the chunk is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub ts: OffsetDateTime,
    pub chunk: Uuid,
    pub line: Option<u32>,
}

impl Cursor {
    pub fn encode(&self) -> String {
        let line = self.line.map_or_else(|| "-".to_owned(), |l| l.to_string());
        BASE64URL_NOPAD.encode(format!("{}.{}.{line}", self.ts.unix_timestamp_nanos(), self.chunk.simple()).as_bytes())
    }

    pub fn decode(text: &str) -> Option<Self> {
        let raw = String::from_utf8(BASE64URL_NOPAD.decode(text.as_bytes()).ok()?).ok()?;
        let mut parts = raw.split('.');
        let ts = OffsetDateTime::from_unix_timestamp_nanos(parts.next()?.parse().ok()?).ok()?;
        let chunk = Uuid::try_parse(parts.next()?).ok()?;
        let line = match parts.next()? {
            "-" => None,
            n => Some(n.parse().ok()?),
        };
        parts.next().is_none().then_some(Self { ts, chunk, line })
    }
}

/// What a line has to match.
#[derive(Clone, Debug, Default)]
pub struct Criteria {
    pub stream: Option<String>,
    /// Lower-cased substring.
    pub q: Option<String>,
    pub since: Option<OffsetDateTime>,
    pub until: Option<OffsetDateTime>,
}

pub struct Scan {
    pub filter: Filter,
    pub criteria: Criteria,
    pub forward: bool,
    pub limit: usize,
    pub cursor: Option<Cursor>,
}

#[derive(Debug)]
pub struct Line {
    pub ts: OffsetDateTime,
    pub stream: String,
    pub line: String,
    pub service_id: Option<Uuid>,
    pub instance_id: Option<Uuid>,
    pub deployment_id: Option<Uuid>,
}

#[derive(Debug, Default)]
pub struct Page {
    pub lines: Vec<Line>,
    pub next: Option<Cursor>,
    /// `false`: the budget ended before the whole range was read.
    pub complete: bool,
}

/// Lines of one chunk that match, in file order, and where the next page
/// continues in this chunk when it has more than there was room for.
#[derive(Default)]
struct Matches {
    lines: Vec<(OffsetDateTime, String, String)>,
    /// What they take of their page.
    bytes: usize,
    resume: Option<u32>,
    read: u64,
    /// The server had no room for them.
    shed: bool,
}

/// What a page may take of its next chunk.
struct Left {
    lines: usize,
    bytes: usize,
    /// It has no line yet, and takes one however long that is: every page goes on from the one before.
    first: bool,
    /// Where it is counted while it is read, and what it has there already, the chunk included.
    place: Place,
    counted: usize,
}

impl Left {
    fn has_room_for(&self, lines: usize, bytes: usize) -> bool {
        (lines <= self.lines && bytes <= self.bytes) || (self.first && lines == 1)
    }
}

/// Reads one record (a line of at most [`RECORD_MAX`] bytes; longer ones are
/// skipped). `Ok(false)` at the end.
fn next_record(reader: &mut impl BufRead, buf: &mut Vec<u8>) -> std::io::Result<bool> {
    buf.clear();
    let n = reader.by_ref().take(RECORD_MAX).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(false);
    }
    if buf.last() != Some(&b'\n') && n as u64 == RECORD_MAX {
        // Too long: drop the rest of it.
        let mut rest = Vec::new();
        loop {
            rest.clear();
            let m = reader.by_ref().take(RECORD_MAX).read_until(b'\n', &mut rest)?;
            if m == 0 || rest.last() == Some(&b'\n') {
                break;
            }
        }
        buf.clear();
    }
    Ok(true)
}

/// `bound`: forward, the first line index to take; backward, the index
/// before which lines are taken.
fn read_chunk(packed: &[u8], c: &Criteria, build: bool, forward: bool, bound: Option<u32>, left: &Left) -> Matches {
    let mut out = Matches::default();
    let Ok(decoder) = ruzstd::decoding::StreamingDecoder::new(packed) else { return out };
    let mut reader = BufReader::new(decoder.take(SCAN_BYTES));
    let mut kept: VecDeque<(u32, usize, (OffsetDateTime, String, String))> = VecDeque::new();
    let mut buf = Vec::new();
    let mut index: u32 = 0;
    // A damaged chunk gives what could be read.
    while let Ok(true) = next_record(&mut reader, &mut buf) {
        let at = index;
        index = index.saturating_add(1);
        out.read += buf.len() as u64;
        let in_range = match (forward, bound) {
            (_, None) => true,
            (true, Some(b)) => at >= b,
            (false, Some(b)) => at < b,
        };
        if !in_range {
            if forward { continue } else { break }
        }
        let Ok(record) = serde_json::from_slice::<Record>(&buf) else { continue };
        let Ok(ts) = OffsetDateTime::parse(&record.ts, &Rfc3339) else { continue };
        let stream = if build { "build".to_owned() } else { record.stream };
        if c.since.is_some_and(|s| ts < s)
            || c.until.is_some_and(|u| ts > u)
            || c.stream.as_deref().is_some_and(|s| s != stream)
            || c.q.as_deref().is_some_and(|q| !record.line.to_lowercase().contains(q))
        {
            continue;
        }
        // A record is JSON already: it goes out as long as it is stored.
        let length = buf.len() + LINE_AROUND;
        if forward && !left.has_room_for(kept.len() + 1, out.bytes + length) {
            out.resume = Some(at);
            break;
        }
        kept.push_back((at, length, (ts, stream, record.line)));
        out.bytes += length;
        // Backward the newest stay, and the next page goes on before them.
        while !left.has_room_for(kept.len(), out.bytes) {
            let Some((at, length, _)) = kept.pop_front() else { break };
            out.bytes -= length;
            out.resume = Some(at.saturating_add(1));
        }
        if !left.place.grow(left.counted + out.bytes) {
            return Matches { shed: true, ..Matches::default() };
        }
    }
    out.lines = kept.into_iter().map(|(_, _, line)| line).collect();
    out
}

fn sort_key(row: &ChunkRow, forward: bool) -> OffsetDateTime {
    if forward { row.first_ts } else { row.last_ts }
}

/// Reads chunks in order until the page is full, the range ends or the
/// budget is spent. Lines of a page are sorted by time; chunks of different
/// instances that overlap in time are read one after the other. `place`: where
/// the page is counted while it is read, with the chunk that is open
/// (`503 overloaded` when there is no room for them).
pub async fn scan(state: &AppState, scan: Scan, place: &Place) -> AppResult<Page> {
    let client = storage(state).ok_or_else(unavailable)?;
    let started = Instant::now();
    let mut scanned = 0u64;
    let mut bytes = 0;
    let mut position = scan.cursor;
    let mut page = Page { complete: true, ..Page::default() };
    let criteria = Arc::new(scan.criteria);
    'chunks: loop {
        let rows = repo::logs::next_chunks(
            &state.db,
            &scan.filter,
            scan.forward,
            position.map(|c| (c.ts, c.chunk)),
            position.is_some_and(|c| c.line.is_some()),
            50,
        )
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let key = sort_key(&row, scan.forward);
            let bound = position.filter(|c| c.chunk == row.id).and_then(|c| c.line);
            if started.elapsed() >= SCAN_FOR || scanned >= SCAN_BYTES {
                let line = bound.unwrap_or(if scan.forward { 0 } else { u32::MAX });
                page.next = Some(Cursor { ts: key, chunk: row.id, line: Some(line) });
                page.complete = false;
                break 'chunks;
            }
            let done = Cursor { ts: key, chunk: row.id, line: None };
            // It grows while it arrives, and is there twice meanwhile.
            let counted = bytes + 2 * usize::try_from(row.bytes).unwrap_or(0) + UNPACKING;
            if !place.grow(counted) {
                return Err(no_room());
            }
            let packed = match crate::db::storage::get(state, &client, &row.object_key).await {
                Ok(Some(bytes)) => bytes,
                // Pruned under us.
                Ok(None) => {
                    position = Some(done);
                    continue;
                }
                Err(err) => return Err(AppError::internal(err)),
            };
            let left = Left {
                lines: scan.limit - page.lines.len(),
                bytes: PAGE_BYTES - bytes,
                first: page.lines.is_empty(),
                place: place.clone(),
                counted,
            };
            let (c, forward, build) = (criteria.clone(), scan.forward, row.source == "build");
            let mut matches =
                tokio::task::spawn_blocking(move || read_chunk(&packed, &c, build, forward, bound, &left))
                    .await
                    .map_err(AppError::internal)?;
            if matches.shed {
                return Err(no_room());
            }
            if !scan.forward {
                // The newest first, also of those that were written down in one moment.
                matches.lines.reverse();
            }
            scanned += matches.read;
            bytes += matches.bytes;
            page.lines.extend(matches.lines.into_iter().map(|(ts, stream, line)| Line {
                ts,
                stream,
                line,
                service_id: row.service_id,
                instance_id: row.instance_id,
                deployment_id: row.deployment_id,
            }));
            if let Some(resume) = matches.resume {
                page.next = Some(Cursor { line: Some(resume), ..done });
                break 'chunks;
            }
            position = Some(done);
            if page.lines.len() >= scan.limit || bytes >= PAGE_BYTES {
                page.next = Some(done);
                break 'chunks;
            }
        }
    }
    if scan.forward {
        page.lines.sort_by_key(|l| l.ts);
    } else {
        page.lines.sort_by_key(|l| std::cmp::Reverse(l.ts));
    }
    Ok(page)
}

// --------------------------------------------------------------- retention

/// Deletes chunks past retention, objects first.
pub async fn prune(state: &AppState) -> AppResult<usize> {
    let Some(client) = storage(state) else { return Ok(0) };
    let days = i32::try_from(state.config.compute.log_retention_days).unwrap_or(7);
    let due = repo::logs::expired(&state.db, days, PRUNE_BATCH).await?;
    if due.is_empty() {
        return Ok(0);
    }
    let keys: Vec<String> = due.iter().map(|(_, key)| key.clone()).collect();
    client.delete_keys(&keys).await.map_err(AppError::internal)?;
    let ids: Vec<Uuid> = due.iter().map(|(id, _)| *id).collect();
    let mut conn = state.db.acquire().await?;
    repo::logs::delete(&mut conn, &ids).await?;
    conn.done();
    Ok(ids.len())
}

pub async fn maintenance(state: &AppState) {
    match prune(state).await {
        Ok(0) => {}
        Ok(chunks) => tracing::info!(chunks, "pruned log chunks"),
        Err(err) => tracing::warn!(error = ?err, "pruning log chunks failed"),
    }
}

// --------------------------------------------------------------- live tail

/// A line on its way to subscribers.
#[derive(Clone, Debug, Serialize)]
pub struct TailLine {
    pub ts: String,
    pub stream: String,
    pub service_id: Option<Uuid>,
    pub service_name: Option<String>,
    pub instance_id: Uuid,
    pub deployment_id: Option<Uuid>,
    pub line: String,
}

type Channel = (broadcast::Sender<Arc<TailLine>>, usize);

/// Live subscribers per environment, and streams per account.
#[derive(Default)]
pub struct Tails {
    environments: Mutex<HashMap<Uuid, Channel>>,
    accounts: Mutex<HashMap<Uuid, usize>>,
}

/// A live subscription; dropping it frees its place.
pub struct Subscription {
    pub rx: broadcast::Receiver<Arc<TailLine>>,
    state: AppState,
    environment_id: Uuid,
    account: Uuid,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let tails = &self.state.compute.logs.tails;
        if let Ok(mut environments) = tails.environments.lock()
            && let Some(entry) = environments.get_mut(&self.environment_id)
        {
            entry.1 -= 1;
            if entry.1 == 0 {
                environments.remove(&self.environment_id);
            }
        }
        if let Ok(mut accounts) = tails.accounts.lock()
            && let Some(n) = accounts.get_mut(&self.account)
        {
            *n -= 1;
            if *n == 0 {
                accounts.remove(&self.account);
            }
        }
    }
}

impl Tails {
    /// Environments somebody is following.
    pub fn environments(&self) -> Vec<Uuid> {
        self.environments.lock().map(|e| e.keys().copied().collect()).unwrap_or_default()
    }

    fn publish(&self, environment_id: Uuid, line: TailLine) {
        if let Ok(environments) = self.environments.lock()
            && let Some((tx, _)) = environments.get(&environment_id)
        {
            // Nobody listening right now is fine: delivery is best-effort.
            let _ = tx.send(Arc::new(line));
        }
    }
}

/// Subscribes `account` (an account or token id) to an environment's live
/// lines; at most [`TAILS_PER_ACCOUNT`] at once.
pub fn subscribe(state: &AppState, environment_id: Uuid, account: Uuid) -> AppResult<Subscription> {
    let tails = &state.compute.logs.tails;
    {
        let mut accounts = tails.accounts.lock().map_err(|_| AppError::internal("tails lock"))?;
        let n = accounts.entry(account).or_insert(0);
        if *n >= TAILS_PER_ACCOUNT {
            return Err(AppError::rate_limited(15));
        }
        *n += 1;
    }
    let rx = match tails.environments.lock() {
        Ok(mut environments) => {
            let entry = environments.entry(environment_id).or_insert_with(|| (broadcast::channel(256).0, 0));
            entry.1 += 1;
            entry.0.subscribe()
        }
        Err(_) => return Err(AppError::internal("tails lock")),
    };
    Ok(Subscription { rx, state: state.clone(), environment_id, account })
}

/// Has the environment's nodes fetch a desired state with fresh `log_tails`.
pub async fn refresh(state: &AppState, environment_id: Uuid) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let nodes = repo::logs::nodes_of_environment(&mut *tx, environment_id).await?;
    let bumped = repo::fleet::bump_generations(&mut tx, &nodes, false).await?;
    tx.commit().await?;
    state.fleet.hub.publish_all(&bumped);
    Ok(())
}

/// `log_tails` of a node's desired state.
#[derive(Debug, Serialize)]
pub struct LogTail {
    pub instance_id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub until: OffsetDateTime,
}

pub async fn desired_tails(state: &AppState, node_id: Uuid) -> AppResult<Vec<LogTail>> {
    let environments = state.compute.logs.tails.environments();
    if environments.is_empty() {
        return Ok(Vec::new());
    }
    let until = OffsetDateTime::now_utc() + TAIL_FOR;
    let rows = repo::logs::instances_on_node(&state.db, node_id, &environments).await?;
    Ok(rows.into_iter().map(|(instance_id, _)| LogTail { instance_id, until }).collect())
}

#[derive(Deserialize)]
struct TailRecord {
    instance_id: String,
    ts: String,
    stream: String,
    line: String,
}

/// `POST /agent/v1/logs/tail`: an NDJSON body of new lines, relayed to the
/// subscribers of the instances' environments. Lines of instances the node
/// does not run are ignored.
pub async fn tail(state: &AppState, node_id: Uuid, body: axum::body::Body) -> AppResult<()> {
    let mut stream = body.into_data_stream();
    let mut owners: HashMap<Uuid, Option<Owner>> = HashMap::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut total = 0usize;
    let mut ended = false;
    while !ended {
        match stream.next().await {
            Some(Ok(bytes)) => {
                total += bytes.len();
                if total > TAIL_BODY_MAX {
                    break;
                }
                buf.extend_from_slice(&bytes);
            }
            // The last line may come without its newline.
            _ => {
                ended = true;
                if buf.is_empty() {
                    break;
                }
                buf.push(b'\n');
            }
        }
        while let Some(end) = buf.iter().position(|b| *b == b'\n') {
            let record: Vec<u8> = buf.drain(..=end).collect();
            let Ok(record) = serde_json::from_slice::<TailRecord>(&record) else { continue };
            let Ok(instance_id) = Uuid::try_parse(&record.instance_id) else { continue };
            if !matches!(record.stream.as_str(), "stdout" | "stderr" | "system")
                || OffsetDateTime::parse(&record.ts, &Rfc3339).is_err()
            {
                continue;
            }
            let owner = match owners.get(&instance_id) {
                Some(owner) => owner.clone(),
                None => {
                    if owners.len() >= 1000 {
                        continue;
                    }
                    let owner = repo::logs::owner(&state.db, node_id, instance_id).await?;
                    owners.insert(instance_id, owner.clone());
                    owner
                }
            };
            let Some(owner) = owner else { continue };
            state.compute.logs.tails.publish(
                owner.environment_id,
                TailLine {
                    ts: record.ts,
                    stream: if owner.kind == "build" { "build".to_owned() } else { record.stream },
                    service_id: owner.service_id,
                    service_name: None,
                    instance_id,
                    deployment_id: owner.deployment_id,
                    line: clip(&record.line),
                },
            );
        }
        // A line that never ends is not a line.
        if buf.len() > RECORD_MAX as usize {
            buf.clear();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::answers::{Answers, BYTES_MAX};

    fn pack(lines: &[(&str, &str, &str)]) -> Vec<u8> {
        let mut text = Vec::new();
        for (ts, stream, line) in lines {
            let record = Record { ts: (*ts).to_owned(), stream: (*stream).to_owned(), line: (*line).to_owned() };
            serde_json::to_writer(&mut text, &record).unwrap_or_else(|e| panic!("{e}"));
            text.push(b'\n');
        }
        ruzstd::encoding::compress_to_vec(text.as_slice(), ruzstd::encoding::CompressionLevel::Fastest)
    }

    fn texts(m: &Matches) -> Vec<&str> {
        m.lines.iter().map(|l| l.2.as_str()).collect()
    }

    /// Room for so many lines, on a page that has none yet.
    fn lines(limit: usize) -> Left {
        Left { lines: limit, bytes: PAGE_BYTES, first: true, place: Answers::default().begin(None), counted: 0 }
    }

    #[test]
    fn cursors_round_trip_and_reject_garbage() {
        let ts = OffsetDateTime::from_unix_timestamp_nanos(1_765_000_000_123_456_789).unwrap_or_else(|e| panic!("{e}"));
        for line in [None, Some(0), Some(41), Some(u32::MAX)] {
            let cursor = Cursor { ts, chunk: Uuid::now_v7(), line };
            assert_eq!(Cursor::decode(&cursor.encode()), Some(cursor));
        }
        for bad in ["", "abc", "!!", &BASE64URL_NOPAD.encode(b"1.2.3"), &BASE64URL_NOPAD.encode(b"x.y.-.z")] {
            assert_eq!(Cursor::decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn chunks_are_read_in_both_directions_with_filters() {
        let packed = pack(&[
            ("2026-12-12T10:00:00.000000001Z", "stdout", "one"),
            ("2026-12-12T10:00:01Z", "stderr", "two ERROR"),
            ("2026-12-12T10:00:02Z", "stdout", "three"),
            ("2026-12-12T10:00:03Z", "stdout", "four error"),
            ("2026-12-12T10:00:04Z", "system", "five"),
        ]);
        let all = Criteria::default();
        // Forward, two per page.
        let first = read_chunk(&packed, &all, false, true, None, &lines(2));
        assert_eq!((texts(&first), first.resume), (vec!["one", "two ERROR"], Some(2)));
        let second = read_chunk(&packed, &all, false, true, first.resume, &lines(2));
        assert_eq!((texts(&second), second.resume), (vec!["three", "four error"], Some(4)));
        let third = read_chunk(&packed, &all, false, true, second.resume, &lines(2));
        assert_eq!((texts(&third), third.resume), (vec!["five"], None));
        // Backward: the newest two, then the ones before them.
        let last = read_chunk(&packed, &all, false, false, None, &lines(2));
        assert_eq!((texts(&last), last.resume), (vec!["four error", "five"], Some(3)));
        let before = read_chunk(&packed, &all, false, false, last.resume, &lines(2));
        assert_eq!((texts(&before), before.resume), (vec!["two ERROR", "three"], Some(1)));
        let oldest = read_chunk(&packed, &all, false, false, before.resume, &lines(2));
        assert_eq!((texts(&oldest), oldest.resume), (vec!["one"], None));
        // Filters: substring without case, stream, time window.
        let q = Criteria { q: Some("error".into()), ..Criteria::default() };
        assert_eq!(texts(&read_chunk(&packed, &q, false, true, None, &lines(10))), ["two ERROR", "four error"]);
        let stderr = Criteria { stream: Some("stderr".into()), ..Criteria::default() };
        assert_eq!(texts(&read_chunk(&packed, &stderr, false, true, None, &lines(10))), ["two ERROR"]);
        let at = |s: &str| OffsetDateTime::parse(s, &Rfc3339).unwrap_or_else(|e| panic!("{e}"));
        let window = Criteria {
            since: Some(at("2026-12-12T10:00:01Z")),
            until: Some(at("2026-12-12T10:00:02Z")),
            ..Criteria::default()
        };
        assert_eq!(texts(&read_chunk(&packed, &window, false, true, None, &lines(10))), ["two ERROR", "three"]);
        // Build output is one stream.
        let output = Criteria { stream: Some("build".into()), ..Criteria::default() };
        let build = read_chunk(&packed, &output, true, true, None, &lines(10));
        assert_eq!(build.lines.len(), 5);
    }

    #[test]
    fn a_page_takes_no_more_than_it_has_room_for() {
        let all = Criteria::default();
        let names = ["a", "b", "c", "d", "e"].map(|name| name.repeat(1000));
        let packed = pack(&names.each_ref().map(|name| ("2026-12-12T10:00:00Z", "stdout", name.as_str())));
        // A line takes a little more than 1,300 bytes. One that is longer than a page is a page of its own.
        for (bytes, on_a_page) in [(3000, 2), (100, 1)] {
            for forward in [true, false] {
                let (mut pages, mut bound) = (Vec::new(), None);
                for _ in 0..names.len() {
                    let page = read_chunk(&packed, &all, false, forward, bound, &Left { bytes, ..lines(10) });
                    pages.push(page.lines.into_iter().map(|line| line.2).collect::<Vec<_>>());
                    bound = page.resume;
                    if bound.is_none() {
                        break;
                    }
                }
                if !forward {
                    pages.reverse();
                }
                assert!(bound.is_none() && pages.iter().all(|page| (1..=on_a_page).contains(&page.len())));
                assert!(pages.concat() == names, "each line once and in order: {bytes}, {forward}");
            }
        }
        // What the page has already leaves no room: the next one begins with this chunk.
        for (forward, from) in [(true, 0), (false, 5)] {
            let page = read_chunk(&packed, &all, false, forward, None, &Left { bytes: 100, first: false, ..lines(10) });
            assert_eq!((page.lines.len(), page.bytes, page.resume), (0, 0, Some(from)));
        }
        // And the server has none.
        let answers = Answers::default();
        let others = answers.begin(Some(Uuid::now_v7()));
        assert!(others.grow(BYTES_MAX));
        let mine = Left { place: answers.begin(None), counted: UNPACKING, ..lines(10) };
        let page = read_chunk(&packed, &all, false, true, None, &mine);
        assert!(page.shed && page.lines.is_empty());
    }

    #[test]
    fn damaged_and_oversized_input_is_survived() {
        assert!(read_chunk(b"not zstd", &Criteria::default(), false, true, None, &lines(10)).lines.is_empty());
        let long = "x".repeat(RECORD_MAX as usize * 2);
        let mut text =
            format!("{{\"ts\":\"2026-12-12T10:00:00Z\",\"stream\":\"stdout\",\"line\":\"{long}\"}}\n").into_bytes();
        text.extend_from_slice(b"garbage\n{\"ts\":\"2026-12-12T10:00:01Z\",\"stream\":\"stdout\",\"line\":\"ok\"}\n");
        let packed = ruzstd::encoding::compress_to_vec(text.as_slice(), ruzstd::encoding::CompressionLevel::Fastest);
        let read = read_chunk(&packed, &Criteria::default(), false, true, None, &lines(10));
        assert_eq!(texts(&read), ["ok"]);
        assert_eq!(clip(&"é".repeat(LINE_MAX)).len(), LINE_MAX);
    }
}
