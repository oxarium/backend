//! Embedded analytics: the self-host default (contract insights.md
//! "Self-host modes"). With no `oxa-analytics` shard, the backend answers `overview`
//! and `realtime` itself, within a few MiB.
//!
//! - **Realtime:** oxa-rollup's in-memory ring, fed here as events are written.
//! - **Overview:** hourly rollups in Postgres (migration 0092), the same
//!   rows and answer code as the shard's (oxa-rollup): visitors as
//!   HyperLogLog sketches (±1.6 %), page views, goal events and sessions
//!   exact. Written about every minute ([`WRITE_EVERY`]); answers say
//!   `refreshed_at`.
//! - **Kept:** no raw event and no user id: an erasure has nothing to remove.
//!   The explorer, SQL, funnels, retention, paths, users and filtered
//!   overviews need full analytics (`ANALYTICS_V2=on` and a shard): `501`.
//! - **Memory, bounded:** the open hours of each environment (at most
//!   [`MAX_VALUES`] values per dimension; more count in the totals only) and
//!   of all together ([`HOURS_ROOM`]), sessions not yet over ([`MAX_OPEN`]),
//!   and the ring ([`RING_ROOM`]). Rows are written [`ROWS`] at a time.
//!   An overview reads its rows one after another, of each dimension those of
//!   [`LISTED`] values, and two are read at once ([`READING`]).
//!
//! **Sessions** follow the shard: 30 minutes without an event end one;
//! a session is written once it has been idle for 31 minutes, by the hour it
//! started, its first source and entry page. Sessions still open when the
//! backend stops are not counted (their events are).
//!
//! An hour's row holds the whole hour: before writing an hour it does not
//! hold yet, the backend reads its row back and merges (a restart, a late
//! event). One replica writes (self-host runs one backend).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::TryStreamExt;
use oxa_rollup::span::{Compare, Range, Span};
use oxa_rollup::{Events, HOUR_US, Period, Sessions, Sketch, hours, live, overview_answer, register};
use serde::Deserialize;
use serde_json::Value;
use sqlx::Row;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::event::Chunk;
use crate::error::{AppError, AppResult, ErrorCode};

/// How often the open hours and the sessions over are written.
pub const WRITE_EVERY: Duration = Duration::from_secs(60);
/// Values kept per environment, hour and dimension.
const MAX_VALUES: usize = 500;
/// What the open hours of all environments may take. Once that is full, a second room as large is
/// there in equal parts, [`PARTS`] or more, one for each environment's hour (as `oxa_rollup::live`
/// has it for the ring): past its part an hour gets no new value and no longer sketch; the totals,
/// and what has no value, count whatever the room.
const HOURS_ROOM: usize = 8 << 20;
const PARTS: usize = 64;
/// What the realtime ring may take, in the same way.
const RING_ROOM: usize = 8 << 20;
/// What a value of an hour takes beside its text and its sketch, about: its place in a map that has
/// just doubled.
const VALUE: usize = 192;
/// About how many rows are written at a time.
const ROWS: usize = 2_000;
/// Values of a dimension that an overview looks at: those with the most page views and goals in its
/// period, of the entry pages those with the most sessions. Its lists have ten.
const LISTED: i64 = 200;
/// Overviews that are read at once, in the whole console. The others wait, [`READING_WAIT`] at the most.
static READING: Semaphore = Semaphore::const_new(2);
const READING_WAIT: Duration = Duration::from_secs(15);
/// Sessions tracked at once.
const MAX_OPEN: usize = 20_000;
/// The shard's session gap (oxa-analytics event.rs).
const GAP_US: i64 = 30 * 60 * 1_000_000;
/// A session is over after this long without an event.
const IDLE_US: i64 = 31 * 60 * 1_000_000;
/// Rollups are kept this long (the shard's default retention).
const KEEP_DAYS: i64 = 760;

/// Event dimensions, as the shard's `rollup_hours` has them (less the ones
/// the backend does not derive: country, device, browser, OS).
const DIMS: [&str; 5] = ["", "path", "referrer_source", "utm_campaign", "goal"];
/// Session dimensions: every session, its first source, its entry page.
const SESSION_DIMS: [&str; 3] = ["", "referrer_source", "entry_page"];

/// `ANALYTICS_V2=embedded`, or unset outside the cloud edition.
pub fn enabled(get: &impl Fn(&str) -> Option<String>) -> bool {
    match get("ANALYTICS_V2").as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("embedded") => true,
        None => get("OXARIUM_EDITION").as_deref() != Some("cloud"),
        Some(_) => false,
    }
}

/// Sessions over, not written yet, by (environment, hour, dimension, value).
type Over = HashMap<OverKey, Sessions>;
type OverKey = (Uuid, i64, u8, Option<Box<str>>);
/// A stored hour row: dimension, value, sketch, page views, events, newest.
type HourRow = (String, Option<String>, Vec<u8>, i64, i64, Option<i64>);
/// An hour's row of all events, as a period reads it: series bucket, sketch, page views, events, newest.
type TotalRow = (String, Vec<u8>, i64, i64, Option<i64>);
/// A value of a period: dimension, value, page views, events, newest.
type ValueRow = (String, Option<String>, i64, i64, Option<i64>);
/// And its sessions: how many, how many bounced, their page views and seconds.
type SessionRow = (String, Option<String>, i64, i64, i64, f64);

#[derive(Default)]
struct Cell {
    sketch: Sketch,
    pageviews: i64,
    events: i64,
    newest: Option<i64>,
}

#[derive(Default)]
struct Hour {
    /// Per dimension, by value (`""` for none: a value is never empty), so a
    /// lookup borrows and only a new value allocates.
    cells: [HashMap<Box<str>, Cell>; DIMS.len()],
    /// Changed since the last write.
    dirty: bool,
    /// Its stored row was merged in.
    loaded: bool,
    /// Its bytes, reckoned: the values and the sketches.
    held: usize,
}

struct Open {
    first: i64,
    last: i64,
    pv: i64,
    eng: i64,
    pv_eng: i64,
    /// The first source, and when; `""`: its hour has no place for the value.
    source: Option<(i64, Box<str>)>,
    /// The first page view with a path, and when; `""` as above.
    entry: Option<(i64, Box<str>)>,
}

#[derive(Default)]
struct State {
    hours: HashMap<(Uuid, i64), Hour>,
    /// The bytes of all hours.
    held: usize,
    open: HashMap<(Uuid, u64), Open>,
    /// Sessions over, not written yet: (environment, hour, dimension, value).
    over: Over,
    /// When the rollups were last written (µs).
    refreshed: Option<i64>,
    /// When old hours were last deleted (µs).
    pruned: i64,
    /// Sessions not tracked: [`MAX_OPEN`] were open.
    untracked: u64,
}

/// The embedded store of this backend.
#[derive(Default)]
pub struct Embedded {
    state: Mutex<State>,
}

fn micros(t: OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1000).unwrap_or(i64::MAX)
}

/// At most `max` characters; `None` when empty.
fn cut(s: &str, max: usize) -> Option<&str> {
    let end = s.char_indices().nth(max).map_or(s.len(), |(i, _)| i);
    Some(&s[..end]).filter(|s| !s.is_empty())
}

/// A visitor hash as the shard keys it (`{v:016x}`), without allocating.
fn hex16(v: u64) -> [u8; 16] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = DIGITS[usize::try_from((v >> (60 - 4 * i)) & 0xf).unwrap_or(0)];
    }
    out
}

/// Spreads the bits of a visitor hash (splitmix64's finaliser).
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

impl Open {
    fn close(&self, env: Uuid, over: &mut Over) {
        let hour = self.first.div_euclid(HOUR_US) * HOUR_US;
        #[allow(clippy::cast_precision_loss)]
        let dur = (self.last - self.first) as f64 / 1e6;
        let bounced = self.pv <= 1 && self.eng < 10_000;
        // A value that its hour has no place for counts in the totals alone.
        let source = match &self.source {
            Some((_, s)) if s.is_empty() => None,
            source => Some((1, source.as_ref().map(|(_, s)| s.clone()), bounced)),
        };
        let entry = self.entry.as_ref().filter(|(_, p)| !p.is_empty());
        let entry = entry.map(|(_, p)| (2, Some(p.clone()), self.pv <= 1 && self.pv_eng < 10_000));
        for (dim, value, bounced) in [Some((0, None, bounced)), source, entry].into_iter().flatten() {
            let at = over.entry((env, hour, dim, value)).or_default();
            at.sessions += 1;
            at.bounced += i64::from(bounced);
            at.pv += self.pv;
            at.dur += dur;
        }
    }
}

impl State {
    /// Up to [`ROWS`] of the sessions over, out of here.
    fn some_over(&mut self) -> Vec<(OverKey, Sessions)> {
        let some = self.over.extract_if(|_, _| true).take(ROWS).collect();
        if self.over.is_empty() {
            self.over = Over::default();
        }
        some
    }
}

impl Embedded {
    /// The store of a backend that runs, and the room of its ring.
    pub fn start() -> Self {
        live::bound(RING_ROOM);
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts a written batch (the writer, after v1 counted it).
    pub fn add(&self, batch: &[Chunk], now: OffsetDateTime) {
        {
            let mut st = self.lock();
            let st = &mut *st;
            for chunk in batch {
                for event in chunk.events.iter().chain(&chunk.only_v2) {
                    let env = chunk.target(event).environment_id;
                    let at = event.at.saturating_mul(1_000_000);
                    let pageview = event.is_pageview();
                    let name: &str = if pageview { "pageview" } else { chunk.text(event.name) };
                    let goal = !matches!(name, "pageview" | "engagement" | "vitals");
                    let weight = i64::from(event.weight.clamp(1, u32::from(u16::MAX)));
                    let path = cut(chunk.text(event.path), 200);
                    let source = cut(chunk.text(event.referrer), 100);
                    let campaign = cut(chunk.text(event.utm_campaign), 60);
                    let extra = chunk.text(event.extra);
                    let engaged = if extra.contains("\"engaged_ms\"") {
                        serde_json::from_str::<Value>(extra).ok().and_then(|v| v["engaged_ms"].as_i64()).unwrap_or(0)
                    } else {
                        0
                    };
                    let reg = event.visitor.map(|v| register(mix(v)));

                    // The hour.
                    let part = HOURS_ROOM / (st.hours.len() + 1).max(PARTS);
                    let hour = st.hours.entry((env, at.div_euclid(HOUR_US) * HOUR_US)).or_default();
                    hour.dirty = true;
                    let before = hour.held;
                    let room = st.held < HOURS_ROOM || (before < part && st.held < 2 * HOURS_ROOM);
                    let values =
                        [(true, None), (pageview, path), (true, source), (true, campaign), (goal, cut(name, 40))];
                    for (dim, (counts, value)) in values.into_iter().enumerate() {
                        if !counts {
                            continue;
                        }
                        let cells = &mut hour.cells[dim];
                        let value = value.unwrap_or("");
                        let room = room || value.is_empty();
                        if !cells.contains_key(value) {
                            if !room || (dim != 0 && cells.len() >= MAX_VALUES) {
                                continue;
                            }
                            cells.insert(value.into(), Cell::default());
                            hour.held += VALUE + value.len();
                        }
                        let Some(cell) = cells.get_mut(value) else { continue };
                        if pageview {
                            cell.pageviews += weight;
                        }
                        if goal {
                            cell.events += weight;
                        }
                        if let Some((idx, rho)) = reg {
                            let had = cell.sketch.heap();
                            cell.sketch.add_within(idx, rho, room);
                            hour.held = hour.held + cell.sketch.heap() - had;
                        }
                        cell.newest = cell.newest.max(Some(at));
                    }
                    st.held = st.held + hour.held - before;
                    let kept = |dim: usize, value: &str| -> Box<str> {
                        if hour.cells[dim].contains_key(value) { value.into() } else { "".into() }
                    };

                    // The session.
                    if let Some(visitor) = event.visitor {
                        let key = (env, visitor);
                        if let Some(open) = st.open.get(&key)
                            && at - open.last >= GAP_US
                            && let Some(done) = st.open.remove(&key)
                        {
                            done.close(env, &mut st.over);
                        }
                        if !st.open.contains_key(&key) && st.open.len() >= MAX_OPEN {
                            st.untracked += 1;
                        } else {
                            let open = st.open.entry(key).or_insert(Open {
                                first: at,
                                last: at,
                                pv: 0,
                                eng: 0,
                                pv_eng: 0,
                                source: None,
                                entry: None,
                            });
                            open.first = open.first.min(at);
                            open.last = open.last.max(at);
                            open.eng += engaged;
                            if pageview {
                                open.pv += weight;
                                open.pv_eng += engaged;
                                if let Some(p) = path
                                    && open.entry.as_ref().is_none_or(|(t, _)| at < *t)
                                {
                                    open.entry = Some((at, kept(1, p)));
                                }
                            }
                            if let Some(s) = source
                                && open.source.as_ref().is_none_or(|(t, _)| at < *t)
                            {
                                open.source = Some((at, kept(2, s)));
                            }
                        }
                    }
                }
            }
        }
        // The realtime ring, from the batch itself: one id text per environment
        // and one 16-byte visitor per event, nothing else allocated.
        let mut ids: HashMap<Uuid, String> = HashMap::new();
        let mut visitors = Vec::new();
        for chunk in batch {
            for event in chunk.events.iter().chain(&chunk.only_v2) {
                let env = chunk.target(event).environment_id;
                ids.entry(env).or_insert_with(|| env.to_string());
                visitors.push(event.visitor.map(hex16));
            }
        }
        let events = batch.iter().flat_map(|chunk| chunk.events.iter().chain(&chunk.only_v2).map(move |e| (chunk, e)));
        live::record(
            events.zip(&visitors).map(|((chunk, event), visitor)| live::Hit {
                environment_id: ids.get(&chunk.target(event).environment_id).map_or("", String::as_str),
                at_us: event.at.saturating_mul(1_000_000),
                name: if event.is_pageview() { "pageview" } else { chunk.text(event.name) },
                weight: u16::try_from(event.weight.clamp(1, u32::from(u16::MAX))).unwrap_or(u16::MAX),
                visitor: visitor.as_ref().and_then(|v| std::str::from_utf8(v).ok()),
                path: cut(chunk.text(event.path), 200),
                source: cut(chunk.text(event.referrer), 100),
                country: None,
            }),
            now,
        );
    }

    /// Writes the changed hours and the sessions over; drops the hours that
    /// are done, and the ring's minutes; once a day deletes the hours past [`KEEP_DAYS`].
    pub async fn write(&self, db: &crate::pool::Db, now: OffsetDateTime) -> Result<(), sqlx::Error> {
        live::sweep(now);
        let now_us = micros(now);
        // Sessions idle long enough are over; the hours to read back first.
        let unread: Vec<(Uuid, i64)> = {
            let mut st = self.lock();
            let st = &mut *st;
            let idle: Vec<(Uuid, u64)> =
                st.open.iter().filter(|(_, o)| now_us - o.last >= IDLE_US).map(|(k, _)| *k).collect();
            for key in idle {
                if let Some(done) = st.open.remove(&key) {
                    done.close(key.0, &mut st.over);
                }
            }
            st.hours.iter().filter(|(_, h)| h.dirty && !h.loaded).map(|(k, _)| *k).collect()
        };
        for (env, hour) in unread {
            let stored: Vec<HourRow> = sqlx::query_as(
                "SELECT dim, value, visitors, pageviews, events, newest FROM analytics_rollup_hours \
                 WHERE environment_id = $1 AND hour = $2",
            )
            .bind(env)
            .bind(hour)
            .fetch_all(db)
            .await?;
            let mut st = self.lock();
            let st = &mut *st;
            let Some(h) = st.hours.get_mut(&(env, hour)) else { continue };
            let before = h.held;
            for (dim, value, blob, pageviews, events, newest) in stored {
                let Some(dim) = DIMS.iter().position(|d| *d == dim) else { continue };
                let value = value.unwrap_or_default();
                if !h.cells[dim].contains_key(value.as_str()) {
                    h.held += VALUE + value.len();
                }
                let cell = h.cells[dim].entry(value.into_boxed_str()).or_default();
                let had = cell.sketch.heap();
                if cell.sketch.merge_blob(&blob).is_err() {
                    tracing::warn!(environment = %env, hour, "embedded analytics: a stored sketch of another format");
                }
                h.held = h.held + cell.sketch.heap() - had;
                cell.pageviews += pageviews;
                cell.events += events;
                cell.newest = cell.newest.max(newest);
            }
            h.loaded = true;
            st.held = st.held + h.held - before;
        }

        // The hours that have changed until now, some at a time. One that fails is written again
        // next time.
        let mut changed: Vec<(Uuid, i64)> =
            self.lock().hours.iter().filter(|(_, h)| h.dirty && h.loaded).map(|(k, _)| *k).collect();
        while !changed.is_empty() {
            let mut rows = Rows::default();
            let mut taken = Vec::new();
            {
                let mut st = self.lock();
                while rows.env.len() < ROWS
                    && let Some(key) = changed.pop()
                {
                    let Some(h) = st.hours.get_mut(&key) else { continue };
                    h.dirty = false;
                    rows.add(key, h);
                    taken.push(key);
                }
            }
            if let Err(err) = write_hours(db, &rows).await {
                let mut st = self.lock();
                for key in taken {
                    if let Some(h) = st.hours.get_mut(&key) {
                        h.dirty = true;
                    }
                }
                return Err(err);
            }
        }

        // The sessions over. A row adds to what is stored, so what is written once is out of here,
        // and what fails comes back.
        loop {
            let over = self.lock().some_over();
            if over.is_empty() {
                break;
            }
            if let Err(err) = write_sessions(db, &SessionRows::of(&over)).await {
                let mut st = self.lock();
                for (key, s) in over {
                    let at = st.over.entry(key).or_default();
                    at.sessions += s.sessions;
                    at.bounced += s.bounced;
                    at.pv += s.pv;
                    at.dur += s.dur;
                }
                return Err(err);
            }
        }

        let prune = {
            let mut st = self.lock();
            st.refreshed = Some(now_us);
            // Hours before the previous one are done: their rows hold them. In a full room the
            // previous one is, too: what still comes for it reads its rows back.
            let previous = i64::from(st.held < HOURS_ROOM);
            let keep_from = (now_us.div_euclid(HOUR_US) - previous) * HOUR_US;
            st.hours.retain(|(_, hour), h| h.dirty || *hour >= keep_from);
            st.held = st.hours.values().map(|h| h.held).sum();
            let prune = now_us - st.pruned >= 24 * HOUR_US;
            if prune {
                st.pruned = now_us;
            }
            prune
        };
        if prune {
            let before = now_us - KEEP_DAYS * 24 * HOUR_US;
            sqlx::query("DELETE FROM analytics_rollup_hours WHERE hour < $1").bind(before).execute(db).await?;
            sqlx::query("DELETE FROM analytics_rollup_sessions WHERE hour < $1").bind(before).execute(db).await?;
        }
        Ok(())
    }

    /// When the rollups were last written (µs).
    fn refreshed(&self) -> Option<i64> {
        self.lock().refreshed
    }

    /// Sessions not tracked since the start ([`MAX_OPEN`] were open).
    pub fn untracked(&self) -> u64 {
        self.lock().untracked
    }

    /// Answers `kind` for an environment: `overview` from the rollups,
    /// `realtime` from memory; the rest needs full analytics.
    pub async fn answer(&self, db: &crate::pool::Db, env: Uuid, kind: &str, body: Value) -> AppResult<Value> {
        let now = OffsetDateTime::now_utc();
        match kind {
            "realtime" => Ok(live::realtime(&env.to_string(), now)),
            "overview" => self.overview(db, env, body, now).await,
            _ => Err(AppError::not_supported("this analytics answer without full analytics (ANALYTICS_V2=on)")),
        }
    }

    async fn overview(&self, db: &crate::pool::Db, env: Uuid, body: Value, now: OffsetDateTime) -> AppResult<Value> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Ask {
            time_zone: String,
            range: Range,
            #[serde(default)]
            compare: Compare,
            #[serde(default)]
            filters: Vec<Value>,
            #[serde(default)]
            exact: bool,
            #[serde(default, rename = "environment_id")]
            _environment_id: Option<Value>,
        }
        let ask: Ask = serde_json::from_value(body)
            .map_err(|e| AppError::unprocessable(ErrorCode::ValidationFailed, e.to_string()))?;
        if !ask.filters.is_empty() || ask.exact {
            return Err(AppError::not_supported(
                "filtered or exact overviews without full analytics (ANALYTICS_V2=on)",
            ));
        }
        let span = Span::of(&ask.range, now).map_err(|b| AppError::unprocessable(ErrorCode::ValidationFailed, b.0))?;
        let Ok(Ok(_place)) = tokio::time::timeout(READING_WAIT, READING.acquire()).await else {
            return Err(AppError::analytics_unavailable(5));
        };
        let main = bounds(db, &ask.time_zone, span).await?;
        let unit = if main.1 - main.0 <= 2 * 24 * HOUR_US { "hour" } else { "day" };
        let read = Read { db, env, tz: &ask.time_zone, unit };
        let mut p = read.totals(hours(main)).await?;
        read.values(hours(main), &mut p).await?;
        // Of the compared period the answer has the totals and the series.
        let mut q = match span.compared(ask.compare) {
            Some(c) => Some(read.totals(hours(bounds(db, &ask.time_zone, c).await?)).await?),
            None => None,
        };
        Ok(overview_answer(&mut p, q.as_mut(), self.refreshed()))
    }
}

#[derive(Default)]
struct Rows {
    env: Vec<Uuid>,
    hour: Vec<i64>,
    dim: Vec<String>,
    value: Vec<Option<String>>,
    visitors: Vec<Vec<u8>>,
    pageviews: Vec<i64>,
    events: Vec<i64>,
    newest: Vec<Option<i64>>,
}

impl Rows {
    fn add(&mut self, (env, hour): (Uuid, i64), h: &mut Hour) {
        for (dim, (value, cell)) in h.cells.iter_mut().enumerate().flat_map(|(d, m)| m.iter_mut().map(move |c| (d, c)))
        {
            self.env.push(env);
            self.hour.push(hour);
            self.dim.push(DIMS[dim].to_owned());
            self.value.push(Some(value.as_ref()).filter(|v| !v.is_empty()).map(str::to_owned));
            self.visitors.push(cell.sketch.blob());
            self.pageviews.push(cell.pageviews);
            self.events.push(cell.events);
            self.newest.push(cell.newest);
        }
    }
}

#[derive(Default)]
struct SessionRows {
    env: Vec<Uuid>,
    hour: Vec<i64>,
    dim: Vec<String>,
    value: Vec<Option<String>>,
    sessions: Vec<i64>,
    bounced: Vec<i64>,
    pv: Vec<i64>,
    dur: Vec<f64>,
}

impl SessionRows {
    fn of(over: &[(OverKey, Sessions)]) -> Self {
        let mut rows = Self::default();
        for ((env, hour, dim, value), s) in over {
            rows.env.push(*env);
            rows.hour.push(*hour);
            rows.dim.push(SESSION_DIMS[usize::from(*dim)].to_owned());
            rows.value.push(value.as_deref().map(str::to_owned));
            rows.sessions.push(s.sessions);
            rows.bounced.push(s.bounced);
            rows.pv.push(s.pv);
            rows.dur.push(s.dur);
        }
        rows
    }
}

/// Hours replace their rows: they hold the whole hour.
async fn write_hours(db: &crate::pool::Db, h: &Rows) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO analytics_rollup_hours (environment_id, hour, dim, value, visitors, pageviews, events, newest) \
         SELECT * FROM unnest($1::uuid[], $2::bigint[], $3::text[], $4::text[], $5::bytea[], $6::bigint[], \
                              $7::bigint[], $8::bigint[]) \
           AS u(environment_id, hour, dim, value, visitors, pageviews, events, newest) \
         WHERE EXISTS (SELECT 1 FROM environments e WHERE e.id = environment_id) \
         ON CONFLICT ON CONSTRAINT analytics_rollup_hours_key DO UPDATE SET visitors = EXCLUDED.visitors, \
           pageviews = EXCLUDED.pageviews, events = EXCLUDED.events, newest = EXCLUDED.newest",
    )
    .bind(&h.env)
    .bind(&h.hour)
    .bind(&h.dim)
    .bind(&h.value)
    .bind(&h.visitors)
    .bind(&h.pageviews)
    .bind(&h.events)
    .bind(&h.newest)
    .execute(db)
    .await?;
    Ok(())
}

/// Sessions add to their rows.
async fn write_sessions(db: &crate::pool::Db, s: &SessionRows) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO analytics_rollup_sessions AS t (environment_id, hour, dim, value, sessions, bounced, pv, dur) \
         SELECT * FROM unnest($1::uuid[], $2::bigint[], $3::text[], $4::text[], $5::bigint[], $6::bigint[], \
                              $7::bigint[], $8::float8[]) \
           AS u(environment_id, hour, dim, value, sessions, bounced, pv, dur) \
         WHERE EXISTS (SELECT 1 FROM environments e WHERE e.id = environment_id) \
         ON CONFLICT ON CONSTRAINT analytics_rollup_sessions_key DO UPDATE SET \
           sessions = t.sessions + EXCLUDED.sessions, bounced = t.bounced + EXCLUDED.bounced, \
           pv = t.pv + EXCLUDED.pv, dur = t.dur + EXCLUDED.dur",
    )
    .bind(&s.env)
    .bind(&s.hour)
    .bind(&s.dim)
    .bind(&s.value)
    .bind(&s.sessions)
    .bind(&s.bounced)
    .bind(&s.pv)
    .bind(&s.dur)
    .execute(db)
    .await?;
    Ok(())
}

/// `[start, end)` of a span in µs; whole days in `tz` through Postgres. An
/// unknown time zone is `422`.
async fn bounds(db: &crate::pool::Db, tz: &str, span: Span) -> AppResult<(i64, i64)> {
    match span {
        Span::Instants { from, to } => Ok((micros(from), micros(to))),
        Span::Days { from, to } => sqlx::query_as(
            "SELECT (extract(epoch FROM $1::date::timestamp AT TIME ZONE $3) * 1000000)::bigint, \
                    (extract(epoch FROM $2::date::timestamp AT TIME ZONE $3) * 1000000)::bigint",
        )
        .bind(from)
        .bind(to)
        .bind(tz)
        .fetch_one(db)
        .await
        .map_err(time_zone_error),
    }
}

fn time_zone_error(err: sqlx::Error) -> AppError {
    match &err {
        sqlx::Error::Database(e) if e.message().contains("time zone") => {
            AppError::unprocessable(ErrorCode::ValidationFailed, "time_zone: unknown")
        }
        _ => AppError::internal(err),
    }
}

/// What a period of an environment is read from the rollups with: series buckets of `unit` in `tz`.
struct Read<'a> {
    db: &'a crate::pool::Db,
    env: Uuid,
    tz: &'a str,
    unit: &'a str,
}

impl Read<'_> {
    /// The totals and the series of the hours `[first, last]` (hour numbers), and of the sessions that
    /// started in them.
    async fn totals(&self, (first, last): (i64, i64)) -> AppResult<Period> {
        let mut p = Period::default();
        let mut sketch = Sketch::default();
        // One after another: a sketch has 4 KiB, and a year has 8,760 hours.
        let mut rows = sqlx::query_as::<_, TotalRow>(
            "SELECT to_char(date_trunc($4, to_timestamp(hour / 1000000.0) AT TIME ZONE $5), \
                            'YYYY-MM-DD\"T\"HH24:MI:SS'), \
                    visitors, pageviews, events, newest \
             FROM analytics_rollup_hours WHERE environment_id = $1 AND hour >= $2 AND hour < $3 AND dim = ''",
        )
        .bind(self.env)
        .bind(first * HOUR_US)
        .bind((last + 1) * HOUR_US)
        .bind(self.unit)
        .bind(self.tz)
        .fetch(self.db);
        while let Some((bucket, blob, pageviews, events, newest)) = rows.try_next().await.map_err(time_zone_error)? {
            sketch.clear();
            if sketch.merge_blob(&blob).is_ok() {
                p.add("", None, Some(bucket), &sketch, [pageviews, events], newest);
            }
        }
        drop(rows);
        let sessions: Vec<(String, i64, i64, i64, f64)> = sqlx::query_as(
            "SELECT to_char(date_trunc($4, to_timestamp(hour / 1000000.0) AT TIME ZONE $5), \
                            'YYYY-MM-DD\"T\"HH24:MI:SS'), \
                    sum(sessions)::bigint, sum(bounced)::bigint, sum(pv)::bigint, sum(dur) \
             FROM analytics_rollup_sessions WHERE environment_id = $1 AND hour >= $2 AND hour < $3 AND dim = '' \
             GROUP BY 1",
        )
        .bind(self.env)
        .bind(first * HOUR_US)
        .bind((last + 1) * HOUR_US)
        .bind(self.unit)
        .bind(self.tz)
        .fetch_all(self.db)
        .await
        .map_err(time_zone_error)?;
        for (bucket, sessions, bounced, pv, dur) in sessions {
            p.add_sessions("", None, Some(bucket), Sessions { sessions, bounced, pv, dur });
        }
        Ok(p)
    }

    /// The values of the same hours into `p`, [`LISTED`] of each dimension: anybody can make up as many
    /// as they like.
    async fn values(&self, (first, last): (i64, i64), p: &mut Period) -> AppResult<()> {
        let values: Vec<ValueRow> = sqlx::query_as(
            "SELECT dim, value, pageviews, events, newest FROM ( \
               SELECT dim, value, sum(pageviews)::bigint AS pageviews, sum(events)::bigint AS events, \
                      max(newest) AS newest, \
                      row_number() OVER (PARTITION BY dim ORDER BY sum(pageviews + events) DESC, value) AS place \
               FROM analytics_rollup_hours \
               WHERE environment_id = $1 AND hour >= $2 AND hour < $3 AND dim <> '' GROUP BY dim, value) v \
             WHERE place <= $4",
        )
        .bind(self.env)
        .bind(first * HOUR_US)
        .bind((last + 1) * HOUR_US)
        .bind(LISTED)
        .fetch_all(self.db)
        .await
        .map_err(AppError::internal)?;
        // By dimension and value in one text (`path:/pricing`): a value is never empty, a dimension has no colon.
        let mut listed: HashMap<String, (String, Option<String>, Events)> = values
            .into_iter()
            .map(|(dim, value, pageviews, events, newest)| {
                let key = format!("{dim}:{}", value.as_deref().unwrap_or(""));
                (key, (dim, value, Events { sketch: Sketch::default(), pageviews, events, newest }))
            })
            .collect();
        let keys: Vec<String> = listed.keys().cloned().collect();
        // Not kept as prepared: with the list at hand the plan looks up in it, a plan for any list goes through it.
        let mut rows = sqlx::query(
            "SELECT dim || ':' || coalesce(value, ''), visitors FROM analytics_rollup_hours \
             WHERE environment_id = $1 AND hour >= $2 AND hour < $3 AND dim || ':' || coalesce(value, '') = ANY($4)",
        )
        .bind(self.env)
        .bind(first * HOUR_US)
        .bind((last + 1) * HOUR_US)
        .bind(&keys)
        .persistent(false)
        .fetch(self.db);
        while let Some(row) = rows.try_next().await.map_err(AppError::internal)? {
            let (key, blob): (&str, &[u8]) =
                (row.try_get(0).map_err(AppError::internal)?, row.try_get(1).map_err(AppError::internal)?);
            if let Some((_, _, events)) = listed.get_mut(key) {
                // One of another format says nothing.
                let _ = events.sketch.merge_blob(blob);
            }
        }
        drop(rows);
        for (dim, value, events) in listed.into_values() {
            p.put(dim, value, events);
        }
        // The same sources first, so that a list has both numbers of each.
        let sessions: Vec<SessionRow> = sqlx::query_as(
            "SELECT dim, value, sessions, bounced, pv, dur FROM ( \
               SELECT dim, value, sum(sessions)::bigint AS sessions, sum(bounced)::bigint AS bounced, \
                      sum(pv)::bigint AS pv, sum(dur) AS dur, \
                      row_number() OVER (PARTITION BY dim \
                                         ORDER BY (dim || ':' || coalesce(value, '') = ANY($4)) DESC, \
                                                  sum(sessions) DESC, value) AS place \
               FROM analytics_rollup_sessions \
               WHERE environment_id = $1 AND hour >= $2 AND hour < $3 AND dim <> '' GROUP BY dim, value) v \
             WHERE place <= $5",
        )
        .bind(self.env)
        .bind(first * HOUR_US)
        .bind((last + 1) * HOUR_US)
        .bind(&keys)
        .bind(LISTED)
        .persistent(false)
        .fetch_all(self.db)
        .await
        .map_err(AppError::internal)?;
        for (dim, value, sessions, bounced, pv, dur) in sessions {
            p.add_sessions(&dim, value.as_deref(), None, Sessions { sessions, bounced, pv, dur });
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;

    use super::super::event::{Target, WireEvent};
    use super::*;

    /// These events of an environment.
    fn chunk(environment_id: Uuid, events: impl IntoIterator<Item = String>, at: OffsetDateTime) -> Chunk {
        let mut chunk = Chunk::with_capacity(1_000);
        let target = chunk.add_target(Arc::new(Target {
            environment_id,
            project_id: Uuid::now_v7(),
            workspace_id: Uuid::now_v7(),
            offset_s: 0,
            excluded_paths: Vec::new(),
            receiving: true,
            preview: false,
        }));
        for event in events {
            let wire: WireEvent<'_> = serde_json::from_str(&event).unwrap();
            assert!(chunk.push(target, &wire, at), "{event}");
        }
        chunk
    }

    /// As many page views, each of a page, a source and a campaign of its own, and as many goals.
    fn flood(environment_id: Uuid, values: usize, at: OffsetDateTime) -> Chunk {
        let events = (0..values).flat_map(|i| {
            let visitor = i % 8;
            [
                format!(
                    r#"{{"path":"/{i:0>99}","referrer":"{i:0>99}","utm_campaign":"{i:0>59}","visitor":"{visitor:016x}"}}"#
                ),
                format!(r#"{{"name":"goal_{i}","visitor":"{visitor:016x}"}}"#),
            ]
        });
        chunk(environment_id, events, at)
    }

    #[test]
    fn a_full_room_leaves_each_hour_its_part_and_the_totals_stay_exact() {
        let (embedded, now) = (Embedded::default(), OffsetDateTime::now_utc());
        let environments: Vec<Uuid> = (0..40).map(|_| Uuid::now_v7()).collect();
        for environment in &environments {
            embedded.add(&[flood(*environment, 400, now)], now);
        }
        let quiet = Uuid::now_v7();
        embedded.add(&[flood(quiet, 5, now)], now);
        let st = embedded.lock();
        assert!(st.held > HOURS_ROOM, "the room is full: {}", st.held);
        assert!(st.held < 2 * HOURS_ROOM, "twice the room at the most: {}", st.held);
        assert_eq!(st.held, st.hours.values().map(|h| h.held).sum::<usize>());
        let hour = |environment: &Uuid| &st.hours[&(*environment, micros(now).div_euclid(HOUR_US) * HOUR_US)];
        for environment in &environments {
            let h = hour(environment);
            let all = &h.cells[0][""];
            assert_eq!((all.pageviews, all.events), (400, 400));
            assert!(h.cells[1..].iter().all(|values| values.len() > 50), "each has its part of the values");
        }
        assert_eq!(hour(&environments[0]).cells[1].len(), 400, "the first one came to an empty room");
        assert!(
            hour(&quiet).cells[1..].iter().all(|values| values.len() == 5 || values.len() == 6),
            "all of few values"
        );
    }

    #[test]
    fn a_session_keeps_the_values_that_its_hour_has() {
        let (embedded, now, environment) = (Embedded::default(), OffsetDateTime::now_utc(), Uuid::now_v7());
        // One page and one source more than an hour keeps, each with a visitor of its own.
        let made_up = |i: usize| format!(r#"{{"path":"/{i}","referrer":"s{i}","visitor":"{i:016x}"}}"#);
        embedded.add(&[chunk(environment, (0..=MAX_VALUES).map(made_up), now)], now);
        // And somebody who came from nowhere.
        let usual = r#"{"path":"/0","visitor":"ffffffffffffffff"}"#.to_owned();
        embedded.add(&[chunk(environment, [usual], now)], now);

        let mut over = Over::default();
        for ((env, _), open) in embedded.lock().open.drain() {
            open.close(env, &mut over);
        }
        let rows = |dim: u8, named: bool| {
            let rows = over.iter().filter(|((_, _, d, value), _)| *d == dim && value.is_some() == named);
            rows.fold((0, 0), |(rows, sessions), (_, s)| (rows + 1, sessions + s.sessions))
        };
        let (values, sessions) = (MAX_VALUES, i64::try_from(MAX_VALUES).unwrap());
        assert_eq!(rows(0, false), (1, sessions + 2), "the totals have every session");
        assert_eq!(rows(2, true), (values, sessions + 1), "the last page has no row, the first has two sessions");
        assert_eq!(rows(1, true), (values, sessions));
        assert_eq!((rows(1, false), rows(2, false)), ((1, 1), (0, 0)), "what is not kept is not taken for none");
    }

    #[test]
    fn embedded_is_the_default_outside_the_cloud() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
        };
        assert!(enabled(&env(&[])));
        assert!(enabled(&env(&[("ANALYTICS_V2", "embedded")])));
        assert!(!enabled(&env(&[("ANALYTICS_V2", "on")])));
        assert!(!enabled(&env(&[("ANALYTICS_V2", "off")])));
        assert!(!enabled(&env(&[("OXARIUM_EDITION", "cloud")])));
        assert!(enabled(&env(&[("OXARIUM_EDITION", "cloud"), ("ANALYTICS_V2", "embedded")])));
    }

    #[test]
    fn visitors_are_keyed_as_the_shard_keys_them() {
        for v in [0, 1, 0xaa, u64::MAX, 0x0123_4567_89ab_cdef] {
            assert_eq!(std::str::from_utf8(&hex16(v)).ok(), Some(format!("{v:016x}").as_str()));
        }
    }

    #[test]
    fn text_is_cut_by_characters() {
        assert_eq!(cut("", 5), None);
        assert_eq!(cut("héllo wörld", 5), Some("héllo"));
    }
}
