//! Realtime from memory (owner, order 27): the last 30 minutes of each
//! environment as one-minute slots, fed with each event as it is stored
//! (the shard: after its staging commit; the backend's embedded mode: as it
//! aggregates), answered without a query.
//!
//! - **A slot** holds the minute's page views and goal events (exact) and a
//!   visitor sketch ([`Sketch`]: sparse, so exact in practice for
//!   a few hundred visitors, about ±1.6 % beyond), in total and per page,
//!   source, country and goal: what `realtime` answers.
//! - **Bounded:** [`SLOTS`] minutes per environment, [`MAX_VALUES`] values
//!   per dimension and minute (later ones count in the totals only), and
//!   [`MAX_ENVIRONMENTS`] environments (the quietest go first). [`sweep`] drops
//!   what is older than the window.
//! - **A room for all together**, which the process sets ([`bound`]: the shard,
//!   and the backend, which answers for every app beside it). While there is place, an
//!   environment takes what it needs. Once it is full, a second one as large is
//!   there in equal parts ([`PARTS`] or more), so that a busy environment leaves
//!   the others their values; past its part one gets no new value and no longer
//!   sketch. The totals, and what has no value, count whatever the room.
//! - **Erasure and moves** forget an environment's slots (they refill within
//!   the window). At start a store fills the slots again from what it kept
//!   of the last 31 minutes, if it can.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::{Period, Sketch, instant_text, register, top, totals_and_series};

/// Minutes kept per environment: the window and the one being filled.
const SLOTS: usize = 32;
const MINUTE_US: i64 = 60_000_000;
/// Values per dimension and minute.
const MAX_VALUES: usize = 200;
/// Environments kept.
const MAX_ENVIRONMENTS: usize = 20_000;
/// What a value takes beside its text and its sketch, about: its place in a map
/// that has just doubled.
const VALUE: usize = 160;
/// Into how many parts the second room is split, at the least.
const PARTS: usize = 32;
/// What an environment takes before its first value.
const RING: usize = SLOTS * size_of::<Option<Slot>>() + 256;
/// The dimensions realtime lists, in a slot's order.
const DIMS: [&str; 4] = ["path", "referrer_source", "country", "goal"];

#[derive(Default)]
struct Cell {
    pageviews: i64,
    events: i64,
    sketch: Sketch,
}

impl Cell {
    /// Counts an event, and in `held` what its sketch grows by, which is nothing without `room`.
    fn add(&mut self, hit: &Hit<'_>, register: Option<(u16, u8)>, room: bool, held: &mut usize) {
        let weight = i64::from(hit.weight);
        if hit.name == "pageview" {
            self.pageviews += weight;
        }
        if hit.goal() {
            self.events += weight;
        }
        if let Some((idx, rho)) = register {
            let before = self.sketch.heap();
            self.sketch.add_within(idx, rho, room);
            *held = *held + self.sketch.heap() - before;
        }
    }
}

#[derive(Default)]
struct Values {
    none: Option<Cell>,
    some: HashMap<Box<str>, Cell>,
}

impl Values {
    /// A value's cell; a new one is counted in `held`, and there is none without `room`.
    fn cell(&mut self, value: Option<&str>, room: bool, held: &mut usize) -> Option<&mut Cell> {
        match value {
            None => Some(self.none.get_or_insert_with(Cell::default)),
            Some(v) if self.some.contains_key(v) => self.some.get_mut(v),
            Some(v) if room && self.some.len() < MAX_VALUES => {
                *held += VALUE + v.len();
                Some(self.some.entry(v.into()).or_default())
            }
            Some(_) => None,
        }
    }
}

struct Slot {
    minute: i64,
    newest: i64,
    all: Cell,
    dims: [Values; 4],
    /// Its bytes, reckoned: the values and the sketches.
    held: usize,
}

impl Slot {
    fn new(minute: i64) -> Self {
        Self { minute, newest: i64::MIN, all: Cell::default(), dims: Default::default(), held: 0 }
    }
}

struct Ring {
    slots: Vec<Option<Slot>>,
    /// The newest minute with an event.
    last: i64,
    /// The bytes of its slots, and [`RING`].
    held: usize,
}

/// All environments' minutes.
struct Live {
    rings: HashMap<String, Ring>,
    /// The bytes of all rings.
    held: usize,
    room: usize,
}

impl Default for Live {
    fn default() -> Self {
        Self { rings: HashMap::new(), held: 0, room: usize::MAX }
    }
}

/// One event, as realtime counts it.
pub struct Hit<'a> {
    pub environment_id: &'a str,
    pub at_us: i64,
    pub name: &'a str,
    pub weight: u16,
    pub visitor: Option<&'a str>,
    pub path: Option<&'a str>,
    pub source: Option<&'a str>,
    pub country: Option<&'a str>,
}

impl Hit<'_> {
    /// Goal events: not page views, engagement or vitals (query.rs `Dim::Goal`).
    fn goal(&self) -> bool {
        !matches!(self.name, "pageview" | "engagement" | "vitals")
    }
}

static LIVE: LazyLock<Mutex<Live>> = LazyLock::new(Default::default);

fn live() -> MutexGuard<'static, Live> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sets the room of all environments together, in bytes (none at first).
pub fn bound(room: usize) {
    live().room = room;
}

/// What all environments take, in bytes, reckoned.
#[must_use]
pub fn held() -> usize {
    live().held
}

fn visitor_hash(visitor: &str) -> u64 {
    // SipHash with fixed keys: the same visitor, the same register, in every minute.
    let mut h = std::hash::DefaultHasher::new();
    visitor.hash(&mut h);
    h.finish()
}

fn us(t: OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1000).unwrap_or(i64::MAX)
}

impl Live {
    fn record<'a>(&mut self, hits: impl IntoIterator<Item = Hit<'a>>, now: OffsetDateTime) {
        let now_minute = us(now).div_euclid(MINUTE_US);
        let oldest = now_minute - i64::try_from(SLOTS).unwrap_or(32) + 1;
        for hit in hits {
            let minute = hit.at_us.div_euclid(MINUTE_US);
            if minute < oldest || minute > now_minute + 1 {
                continue;
            }
            if !self.rings.contains_key(hit.environment_id) {
                if self.rings.len() >= MAX_ENVIRONMENTS.min(self.room / RING) {
                    let quietest = self.rings.iter().min_by_key(|(_, r)| r.last).map(|(k, _)| k.clone());
                    if let Some(k) = quietest {
                        self.forget(&k);
                    }
                }
                let slots = std::iter::repeat_with(|| None).take(SLOTS).collect();
                self.rings.insert(hit.environment_id.to_owned(), Ring { slots, last: minute, held: RING });
                self.held += RING;
            }
            let part = self.room / self.rings.len().max(PARTS);
            let Some(ring) = self.rings.get_mut(hit.environment_id) else { continue };
            ring.last = ring.last.max(minute);
            let at = usize::try_from(minute.rem_euclid(i64::try_from(SLOTS).unwrap_or(32))).unwrap_or(0);
            let slot = ring.slots[at].get_or_insert_with(|| Slot::new(minute));
            if slot.minute != minute {
                if slot.minute > minute {
                    continue;
                }
                ring.held -= slot.held;
                self.held -= slot.held;
                *slot = Slot::new(minute);
            }
            slot.newest = slot.newest.max(hit.at_us);
            let before = slot.held;
            let room = self.held < self.room || (ring.held < part && self.held / 2 < self.room);
            let register = hit.visitor.map(|v| register(visitor_hash(v)));
            slot.all.add(&hit, register, true, &mut slot.held);
            let goal = hit.goal().then_some(hit.name);
            for (i, value, counts) in [
                (0, hit.path, hit.name == "pageview"),
                (1, hit.source, true),
                (2, hit.country, true),
                (3, goal, goal.is_some()),
            ] {
                if counts && let Some(cell) = slot.dims[i].cell(value, room, &mut slot.held) {
                    cell.add(&hit, register, room || value.is_none(), &mut slot.held);
                }
            }
            ring.held = ring.held + slot.held - before;
            self.held = self.held + slot.held - before;
        }
    }

    fn forget(&mut self, env: &str) {
        if let Some(ring) = self.rings.remove(env) {
            self.held -= ring.held;
        }
    }

    fn sweep(&mut self, now: OffsetDateTime) {
        let oldest = us(now).div_euclid(MINUTE_US) - i64::try_from(SLOTS).unwrap_or(32);
        self.rings.retain(|_, ring| {
            for slot in &mut ring.slots {
                if let Some(old) = slot.take_if(|s| s.minute < oldest) {
                    ring.held -= old.held;
                }
            }
            ring.last >= oldest
        });
        self.held = self.rings.values().map(|ring| ring.held).sum();
    }

    /// An environment's last 30 minutes, and the last 5 of them.
    fn spans(&self, env: &str, now: OffsetDateTime) -> (Period, Period) {
        let minute_text = |m: i64| {
            OffsetDateTime::from_unix_timestamp(m * 60).ok().and_then(|t| {
                t.format(time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:00")).ok()
            })
        };
        // A minute is in a span when its middle is (rollup.rs).
        let now_us = us(now);
        let (start, five, end) = (now_us - 30 * MINUTE_US, now_us - 5 * MINUTE_US, now_us + MINUTE_US);
        let (mut thirty, mut last_five) = (Period::default(), Period::default());
        for slot in self.rings.get(env).iter().flat_map(|r| r.slots.iter().flatten()) {
            let middle = slot.minute * MINUTE_US + MINUTE_US / 2;
            if middle < start || middle >= end {
                continue;
            }
            let newest = Some(slot.newest);
            let all = &slot.all;
            thirty.add("", None, minute_text(slot.minute), &all.sketch, [all.pageviews, all.events], newest);
            if middle >= five {
                last_five.add("", None, None, &all.sketch, [all.pageviews, all.events], newest);
            }
            for (dim, values) in DIMS.iter().zip(&slot.dims) {
                let cells =
                    values.none.iter().map(|c| (None, c)).chain(values.some.iter().map(|(v, c)| (Some(&**v), c)));
                for (value, c) in cells {
                    thirty.add(dim, value, None, &c.sketch, [c.pageviews, c.events], newest);
                }
            }
        }
        (thirty, last_five)
    }
}

/// Counts events (those of the window only).
pub fn record<'a>(hits: impl IntoIterator<Item = Hit<'a>>, now: OffsetDateTime) {
    live().record(hits, now);
}

/// Forgets an environment's slots (an erasure, a move).
pub fn forget(env: &str) {
    live().forget(env);
}

/// Drops minutes older than the window, and environments silent for longer.
pub fn sweep(now: OffsetDateTime) {
    live().sweep(now);
}

/// `realtime`: visitors in the last 5 and 30 minutes, page views and events per
/// minute, and the top pages, sources, countries and goals of the 30 minutes.
#[must_use]
pub fn realtime(env: &str, now: OffsetDateTime) -> Value {
    let (mut thirty, mut last_five) = live().spans(env, now);
    let pages = top(&mut thirty, "path", &["visitors", "pageviews"]);
    let sources = top(&mut thirty, "referrer_source", &["visitors"]);
    let countries = top(&mut thirty, "country", &["visitors"]);
    let events = top(&mut thirty, "goal", &["events", "visitors"]);
    let (totals, series, newest) = totals_and_series(&mut thirty, &["visitors", "pageviews", "events"]);
    json!({
        "visitors_5m": last_five.visitors(),
        "visitors_30m": totals["visitors"],
        "per_minute": series,
        "pages": pages,
        "sources": sources,
        "countries": countries,
        "events": events,
        "estimated": true,
        "data_until": instant_text(newest),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_window_counts_its_minutes_and_forgets() {
        let env = "the-window-test";
        let id = env.to_owned();
        let now = OffsetDateTime::now_utc();
        let hit = |minutes_ago: i64, name: &'static str, visitor: &'static str, path: &'static str| Hit {
            environment_id: Box::leak(id.clone().into_boxed_str()),
            at_us: us(now) - minutes_ago * MINUTE_US,
            name,
            weight: 1,
            visitor: Some(visitor),
            path: Some(path),
            source: None,
            country: Some("ID"),
        };
        record(
            [
                hit(1, "pageview", "a", "/"),
                hit(1, "pageview", "a", "/docs"),
                hit(2, "pageview", "b", "/"),
                hit(10, "signup", "c", "/"),
                hit(45, "pageview", "d", "/old"),
            ],
            now,
        );
        let r = realtime(env, now);
        assert_eq!((r["visitors_5m"].clone(), r["visitors_30m"].clone()), (json!(2), json!(3)), "{r}");
        assert_eq!(r["pages"][0], json!({ "path": "/", "visitors": 2, "pageviews": 2 }), "{r}");
        assert_eq!(r["events"], json!([{ "goal": "signup", "events": 1, "visitors": 1 }]));
        assert_eq!(r["per_minute"].as_array().unwrap().len(), 3);
        assert!(!r.to_string().contains("/old"), "older than the window");
        forget(env);
        assert_eq!(realtime(env, now)["visitors_30m"], json!(0));
    }

    /// `pages` page views in a minute, each of a page and a source of its own, by `visitors` people.
    fn flood(live: &mut Live, env: &str, at_us: i64, pages: usize, visitors: usize, now: OffsetDateTime) {
        let texts: Vec<(String, String, String)> = (0..pages)
            .map(|i| (format!("v{}", i % visitors), format!("/{i:0>99}"), format!("source-{i:0>60}")))
            .collect();
        let hits = texts.iter().map(|(visitor, path, source)| Hit {
            environment_id: env,
            at_us,
            name: "pageview",
            weight: 1,
            visitor: Some(visitor),
            path: Some(path),
            source: Some(source),
            country: None,
        });
        live.record(hits, now);
    }

    fn sums(live: &Live) -> usize {
        let slots = |r: &Ring| r.slots.iter().flatten().map(|s| s.held).sum::<usize>();
        live.rings.values().map(|r| RING + slots(r)).sum()
    }

    #[test]
    fn a_full_room_leaves_each_its_part_and_the_totals_stay_exact() {
        let now = OffsetDateTime::now_utc();
        let mut live = Live { room: 2 << 20, ..Live::default() };
        for env in 0..20 {
            for minute in 0..30 {
                flood(&mut live, &format!("loud-{env}"), us(now) - minute * MINUTE_US, 150, 4, now);
            }
        }
        assert_eq!(live.held, sums(&live));
        assert!(live.held > 2 << 20, "the room is full: {}", live.held);
        assert!(live.held < 4 << 20, "twice the room at the most: {}", live.held);
        // The last one came to a full room: every page view counts, and its part of the pages is listed.
        let (mut thirty, _) = live.spans("loud-19", now);
        let (totals, _, _) = totals_and_series(&mut thirty, &["visitors", "pageviews", "events"]);
        assert_eq!((totals["pageviews"].clone(), totals["visitors"].clone()), (json!(30 * 150), json!(4)));
        assert!(!top(&mut thirty, "path", &["visitors", "pageviews"]).as_array().unwrap().is_empty());
        // One with a few pages gets them all, though the room is full.
        flood(&mut live, "quiet", us(now), 5, 5, now);
        let (mut quiet, _) = live.spans("quiet", now);
        assert_eq!(top(&mut quiet, "path", &["visitors", "pageviews"]).as_array().unwrap().len(), 5);
        // What is over gives its room back, also when the environment is still seen.
        live.sweep(now + time::Duration::minutes(20));
        assert_eq!(live.held, sums(&live));
        assert_eq!(live.rings.len(), 21);
        live.forget("quiet");
        live.sweep(now + time::Duration::minutes(40));
        assert_eq!((live.rings.len(), live.held), (0, 0));
    }

    #[test]
    fn a_small_room_keeps_the_newest_environments() {
        let now = OffsetDateTime::now_utc();
        let mut live = Live { room: 4 * RING, ..Live::default() };
        for env in 0..9 {
            flood(&mut live, &format!("e{env}"), us(now) - (9 - env) * MINUTE_US, 1, 1, now);
        }
        let mut kept: Vec<&str> = live.rings.keys().map(String::as_str).collect();
        kept.sort_unstable();
        assert_eq!(kept, ["e5", "e6", "e7", "e8"]);
        assert_eq!(live.held, sums(&live));
    }
}
