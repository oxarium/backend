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
//!   [`MAX_VALUES`] values per dimension; more count in the totals only),
//!   sessions not yet over ([`MAX_OPEN`]), and the ring.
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

use oxa_rollup::span::{Compare, Range, Span};
use oxa_rollup::{HOUR_US, Period, Sessions, Sketch, hours, live, overview_answer, register};
use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use super::event::Chunk;
use crate::error::{AppError, AppResult, ErrorCode};

/// How often the open hours and the sessions over are written.
pub const WRITE_EVERY: Duration = Duration::from_secs(60);
/// Values kept per environment, hour and dimension.
const MAX_VALUES: usize = 500;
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
type Over = HashMap<(Uuid, i64, u8, Option<Box<str>>), Sessions>;
/// A stored hour row: dimension, value, sketch, page views, events, newest.
type HourRow = (String, Option<String>, Vec<u8>, i64, i64, Option<i64>);
/// An hour row as a period reads it, with its series bucket.
type PeriodRow = (String, Option<String>, Option<String>, Vec<u8>, i64, i64, Option<i64>);
/// A session row as a period reads it, with its series bucket.
type SessionRow = (String, Option<String>, Option<String>, i64, i64, i64, f64);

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
}

struct Open {
    first: i64,
    last: i64,
    pv: i64,
    eng: i64,
    pv_eng: i64,
    /// The first source, and when.
    source: Option<(i64, Box<str>)>,
    /// The first page view with a path, and when.
    entry: Option<(i64, Box<str>)>,
}

#[derive(Default)]
struct State {
    hours: HashMap<(Uuid, i64), Hour>,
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
        let rows = [
            (0, None, self.pv <= 1 && self.eng < 10_000),
            (1, self.source.as_ref().map(|(_, s)| s.clone()), self.pv <= 1 && self.eng < 10_000),
        ];
        let entry = self.entry.as_ref().map(|(_, p)| (2, Some(p.clone()), self.pv <= 1 && self.pv_eng < 10_000));
        for (dim, value, bounced) in rows.into_iter().chain(entry) {
            let at = over.entry((env, hour, dim, value)).or_default();
            at.sessions += 1;
            at.bounced += i64::from(bounced);
            at.pv += self.pv;
            at.dur += dur;
        }
    }
}

impl Embedded {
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
                    let hour = st.hours.entry((env, at.div_euclid(HOUR_US) * HOUR_US)).or_default();
                    hour.dirty = true;
                    let values =
                        [(true, None), (pageview, path), (true, source), (true, campaign), (goal, cut(name, 40))];
                    for (dim, (counts, value)) in values.into_iter().enumerate() {
                        if !counts {
                            continue;
                        }
                        let cells = &mut hour.cells[dim];
                        let value = value.unwrap_or("");
                        if !cells.contains_key(value) {
                            if dim != 0 && cells.len() >= MAX_VALUES {
                                continue;
                            }
                            cells.insert(value.into(), Cell::default());
                        }
                        let Some(cell) = cells.get_mut(value) else { continue };
                        if pageview {
                            cell.pageviews += weight;
                        }
                        if goal {
                            cell.events += weight;
                        }
                        if let Some((idx, rho)) = reg {
                            cell.sketch.add(idx, rho);
                        }
                        cell.newest = cell.newest.max(Some(at));
                    }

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
                                    open.entry = Some((at, p.into()));
                                }
                            }
                            if let Some(s) = source
                                && open.source.as_ref().is_none_or(|(t, _)| at < *t)
                            {
                                open.source = Some((at, s.into()));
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
    /// are done; once a day deletes the hours past [`KEEP_DAYS`].
    pub async fn write(&self, db: &crate::pool::Db, now: OffsetDateTime) -> Result<(), sqlx::Error> {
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
            let Some(h) = st.hours.get_mut(&(env, hour)) else { continue };
            for (dim, value, blob, pageviews, events, newest) in stored {
                let Some(dim) = DIMS.iter().position(|d| *d == dim) else { continue };
                let cell = h.cells[dim].entry(value.unwrap_or_default().into_boxed_str()).or_default();
                if cell.sketch.merge_blob(&blob).is_err() {
                    tracing::warn!(environment = %env, hour, "embedded analytics: a stored sketch of another format");
                }
                cell.pageviews += pageviews;
                cell.events += events;
                cell.newest = cell.newest.max(newest);
            }
            h.loaded = true;
        }

        // What to write.
        let mut hrs = Rows::default();
        let mut ses = SessionRows::default();
        let over = {
            let mut st = self.lock();
            for ((env, hour), h) in &mut st.hours {
                if !(h.dirty && h.loaded) {
                    continue;
                }
                h.dirty = false;
                for (dim, (value, cell)) in
                    h.cells.iter_mut().enumerate().flat_map(|(d, m)| m.iter_mut().map(move |c| (d, c)))
                {
                    hrs.env.push(*env);
                    hrs.hour.push(*hour);
                    hrs.dim.push(DIMS[dim].to_owned());
                    hrs.value.push(Some(value.as_ref()).filter(|v| !v.is_empty()).map(str::to_owned));
                    hrs.visitors.push(cell.sketch.blob());
                    hrs.pageviews.push(cell.pageviews);
                    hrs.events.push(cell.events);
                    hrs.newest.push(cell.newest);
                }
            }
            std::mem::take(&mut st.over)
        };
        for ((env, hour, dim, value), s) in &over {
            ses.env.push(*env);
            ses.hour.push(*hour);
            ses.dim.push(SESSION_DIMS[usize::from(*dim)].to_owned());
            ses.value.push(value.as_deref().map(str::to_owned));
            ses.sessions.push(s.sessions);
            ses.bounced.push(s.bounced);
            ses.pv.push(s.pv);
            ses.dur.push(s.dur);
        }
        let written = write_rows(db, &hrs, &ses).await;
        let prune = {
            let mut st = self.lock();
            match written {
                Ok(()) => {
                    st.refreshed = Some(now_us);
                    // Hours before the previous one are done: their rows hold them.
                    let keep_from = (now_us.div_euclid(HOUR_US) - 1) * HOUR_US;
                    st.hours.retain(|(_, hour), h| h.dirty || *hour >= keep_from);
                }
                Err(err) => {
                    // Written again next time: the hours stay dirty, the sessions over stay.
                    for ((env, hour), h) in &mut st.hours {
                        if hrs.env.iter().zip(&hrs.hour).any(|(e, t)| e == env && t == hour) {
                            h.dirty = true;
                        }
                    }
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
        let main = bounds(db, &ask.time_zone, span).await?;
        let unit = if main.1 - main.0 <= 2 * 24 * HOUR_US { "hour" } else { "day" };
        let mut p = read_period(db, env, &ask.time_zone, unit, hours(main)).await?;
        let mut q = match span.compared(ask.compare) {
            Some(c) => {
                Some(read_period(db, env, &ask.time_zone, unit, hours(bounds(db, &ask.time_zone, c).await?)).await?)
            }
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

/// Hours replace their rows (they hold the whole hour); sessions add.
async fn write_rows(db: &crate::pool::Db, h: &Rows, s: &SessionRows) -> Result<(), sqlx::Error> {
    if h.env.is_empty() && s.env.is_empty() {
        return Ok(());
    }
    let mut tx = db.begin().await?;
    if !h.env.is_empty() {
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
        .execute(&mut *tx)
        .await?;
    }
    if !s.env.is_empty() {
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
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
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

/// One period from the rollups: the hours `[first, last]` (hour numbers), and
/// the sessions that started in them; series buckets of `unit` in `tz`.
async fn read_period(
    db: &crate::pool::Db,
    env: Uuid,
    tz: &str,
    unit: &str,
    (first, last): (i64, i64),
) -> AppResult<Period> {
    let (start, end) = (first * HOUR_US, (last + 1) * HOUR_US);
    let mut p = Period::default();
    let rows: Vec<PeriodRow> = sqlx::query_as(
        "SELECT dim, value, CASE WHEN dim = '' THEN to_char(date_trunc($4, to_timestamp(hour / 1000000.0) \
         AT TIME ZONE $5), 'YYYY-MM-DD\"T\"HH24:MI:SS') END, visitors, pageviews, events, newest FROM analytics_rollup_hours \
         WHERE environment_id = $1 AND hour >= $2 AND hour < $3",
    )
    .bind(env)
    .bind(start)
    .bind(end)
    .bind(unit)
    .bind(tz)
    .fetch_all(db)
    .await
    .map_err(time_zone_error)?;
    let mut sketch = Sketch::default();
    for (dim, value, bucket, blob, pageviews, events, newest) in rows {
        sketch.clear();
        if sketch.merge_blob(&blob).is_err() {
            continue;
        }
        p.add(&dim, value.as_deref(), bucket, &sketch, [pageviews, events], newest);
    }
    let rows: Vec<SessionRow> = sqlx::query_as(
        "SELECT dim, value, CASE WHEN dim = '' THEN to_char(date_trunc($4, to_timestamp(hour / 1000000.0) \
         AT TIME ZONE $5), 'YYYY-MM-DD\"T\"HH24:MI:SS') END, sessions, bounced, pv, dur FROM analytics_rollup_sessions \
         WHERE environment_id = $1 AND hour >= $2 AND hour < $3",
    )
    .bind(env)
    .bind(start)
    .bind(end)
    .bind(unit)
    .bind(tz)
    .fetch_all(db)
    .await
    .map_err(time_zone_error)?;
    for (dim, value, bucket, sessions, bounced, pv, dur) in rows {
        p.add_sessions(&dim, value.as_deref(), bucket, Sessions { sessions, bounced, pv, dur });
    }
    Ok(p)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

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
