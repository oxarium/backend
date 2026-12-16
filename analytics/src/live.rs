//! Realtime from memory (owner, order 27): the last 30 minutes of each
//! environment as one-minute slots, fed by every append after its staging
//! commit (store.rs), answered without DuckDB.
//!
//! - **A slot** holds the minute's page views and goal events (exact) and a
//!   visitor sketch (rollup.rs [`Sketch`]: sparse, so exact in practice for
//!   a few hundred visitors, about ±1.6 % beyond), in total and per page,
//!   source, country and goal: what `realtime` answers.
//! - **Bounded:** [`SLOTS`] minutes per environment, [`MAX_VALUES`] values
//!   per dimension and minute (later ones count in the totals only), and
//!   [`MAX_ENVIRONMENTS`] environments (the quietest go first). Environments
//!   silent for longer than the window are dropped at each flush.
//! - **Erasure and moves** forget an environment's slots (they refill within
//!   the window). **At start** the slots are filled again from the staged
//!   rows and the files written in the last 40 minutes ([`seed`]).

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::rollup::{Period, Sketch, instant_text, register, top, totals_and_series};

/// Minutes kept per environment: the window and the one being filled.
const SLOTS: usize = 32;
const MINUTE_US: i64 = 60_000_000;
/// Values per dimension and minute.
const MAX_VALUES: usize = 200;
/// Environments kept.
const MAX_ENVIRONMENTS: usize = 20_000;
/// The dimensions realtime lists, in a slot's order.
const DIMS: [&str; 4] = ["path", "referrer_source", "country", "goal"];

#[derive(Default)]
struct Cell {
    pageviews: i64,
    events: i64,
    sketch: Sketch,
}

impl Cell {
    fn add(&mut self, hit: &Hit<'_>, register: Option<(u16, u8)>) {
        let weight = i64::from(hit.weight);
        if hit.name == "pageview" {
            self.pageviews += weight;
        }
        if hit.goal() {
            self.events += weight;
        }
        if let Some((idx, rho)) = register {
            self.sketch.add(idx, rho);
        }
    }
}

#[derive(Default)]
struct Values {
    none: Option<Cell>,
    some: HashMap<Box<str>, Cell>,
}

impl Values {
    fn cell(&mut self, value: Option<&str>) -> Option<&mut Cell> {
        match value {
            None => Some(self.none.get_or_insert_with(Cell::default)),
            Some(v) if self.some.contains_key(v) => self.some.get_mut(v),
            Some(v) if self.some.len() < MAX_VALUES => Some(self.some.entry(v.into()).or_default()),
            Some(_) => None,
        }
    }
}

struct Slot {
    minute: i64,
    newest: i64,
    all: Cell,
    dims: [Values; 4],
}

impl Slot {
    fn new(minute: i64) -> Self {
        Self { minute, newest: i64::MIN, all: Cell::default(), dims: Default::default() }
    }
}

#[derive(Default)]
struct Ring {
    slots: Vec<Option<Slot>>,
    /// The newest minute with an event.
    last: i64,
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

static LIVE: LazyLock<Mutex<HashMap<String, Ring>>> = LazyLock::new(Default::default);

fn live() -> MutexGuard<'static, HashMap<String, Ring>> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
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

/// Counts events (those of the window only).
pub fn record<'a>(hits: impl IntoIterator<Item = Hit<'a>>, now: OffsetDateTime) {
    let now_minute = us(now).div_euclid(MINUTE_US);
    let oldest = now_minute - i64::try_from(SLOTS).unwrap_or(32) + 1;
    let mut live = live();
    for hit in hits {
        let minute = hit.at_us.div_euclid(MINUTE_US);
        if minute < oldest || minute > now_minute + 1 {
            continue;
        }
        if !live.contains_key(hit.environment_id) {
            if live.len() >= MAX_ENVIRONMENTS {
                let quietest = live.iter().min_by_key(|(_, r)| r.last).map(|(k, _)| k.clone());
                if let Some(k) = quietest {
                    live.remove(&k);
                }
            }
            live.insert(hit.environment_id.to_owned(), Ring::default());
        }
        let Some(ring) = live.get_mut(hit.environment_id) else { continue };
        if ring.slots.is_empty() {
            ring.slots.resize_with(SLOTS, || None);
        }
        ring.last = ring.last.max(minute);
        let at = usize::try_from(minute.rem_euclid(i64::try_from(SLOTS).unwrap_or(32))).unwrap_or(0);
        let slot = ring.slots[at].get_or_insert_with(|| Slot::new(minute));
        if slot.minute != minute {
            if slot.minute > minute {
                continue;
            }
            *slot = Slot::new(minute);
        }
        slot.newest = slot.newest.max(hit.at_us);
        let register = hit.visitor.map(|v| register(visitor_hash(v)));
        slot.all.add(&hit, register);
        let goal = hit.goal().then_some(hit.name);
        for (i, value, counts) in [
            (0, hit.path, hit.name == "pageview"),
            (1, hit.source, true),
            (2, hit.country, true),
            (3, goal, goal.is_some()),
        ] {
            if counts && let Some(cell) = slot.dims[i].cell(value) {
                cell.add(&hit, register);
            }
        }
    }
}

/// Forgets an environment's slots (an erasure, a move).
pub fn forget(env: Uuid) {
    live().remove(&env.to_string());
}

/// Drops environments silent for longer than the window.
pub fn sweep(now: OffsetDateTime) {
    let oldest = us(now).div_euclid(MINUTE_US) - i64::try_from(SLOTS).unwrap_or(32);
    live().retain(|_, ring| ring.last >= oldest);
}

/// `realtime`: visitors in the last 5 and 30 minutes, page views and events per
/// minute, and the top pages, sources, countries and goals of the 30 minutes.
pub fn realtime(env: Uuid, now: OffsetDateTime) -> Value {
    let minute_text = |m: i64| {
        OffsetDateTime::from_unix_timestamp(m * 60)
            .ok()
            .and_then(|t| t.format(time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:00")).ok())
    };
    // A minute is in a span when its middle is (rollup.rs).
    let now_us = us(now);
    let (start, five, end) = (now_us - 30 * MINUTE_US, now_us - 5 * MINUTE_US, now_us + MINUTE_US);
    let (mut thirty, mut last_five) = (Period::default(), Period::default());
    {
        let live = live();
        for slot in live.get(&env.to_string()).iter().flat_map(|r| r.slots.iter().flatten()) {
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
    }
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

/// At start: the window again, from the staged rows and the files of the last 40 minutes.
pub fn seed(conn: &duckdb::Connection, data: &Path) -> Result<usize, String> {
    let e = |err: duckdb::Error| format!("realtime: {err}");
    let newest: Option<String> = conn.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).map_err(e)?;
    let recent = std::time::SystemTime::now() - std::time::Duration::from_secs(40 * 60);
    let mut files = Vec::new();
    for env in std::fs::read_dir(crate::store::events_dir(data)).into_iter().flatten().flatten() {
        for day in std::fs::read_dir(env.path()).into_iter().flatten().flatten() {
            for f in std::fs::read_dir(day.path()).into_iter().flatten().flatten() {
                let path = f.path();
                let fresh = f.metadata().and_then(|m| m.modified()).is_ok_and(|t| t >= recent);
                let Some(flush) = path.file_name().and_then(|n| n.to_str()).and_then(crate::query::flush_of) else {
                    continue;
                };
                let s = path.to_string_lossy().into_owned();
                if fresh
                    && newest.as_deref().is_some_and(|n| flush <= n)
                    && !s.contains('\'')
                    && !crate::compact::hidden(&path, newest.as_deref())
                {
                    files.push(format!("'{s}'"));
                }
            }
        }
    }
    let src = if files.is_empty() {
        "staged_events".to_owned()
    } else {
        format!(
            "(SELECT * FROM staged_events UNION ALL BY NAME SELECT * FROM read_parquet([{}], union_by_name = true, \
             hive_partitioning = false))",
            files.join(", ")
        )
    };
    let mut stmt = conn
        .prepare(&format!(
            "SELECT environment_id::VARCHAR, epoch_us(\"at\"), name, weight::INTEGER, visitor_id, path, \
             CAST(referrer_source AS VARCHAR), CAST(country AS VARCHAR) FROM {src} \
             WHERE \"at\" >= now() - INTERVAL 31 MINUTE"
        ))
        .map_err(e)?;
    type Seeded = (String, i64, String, i32, Option<String>, Option<String>, Option<String>, Option<String>);
    let rows: Vec<Seeded> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)))
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    record(
        rows.iter().map(|(env, at_us, name, weight, visitor, path, source, country)| Hit {
            environment_id: env,
            at_us: *at_us,
            name,
            weight: u16::try_from(*weight).unwrap_or(1),
            visitor: visitor.as_deref(),
            path: path.as_deref(),
            source: source.as_deref(),
            country: country.as_deref(),
        }),
        OffsetDateTime::now_utc(),
    );
    Ok(rows.len())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_window_counts_its_minutes_and_forgets() {
        let env = Uuid::now_v7();
        let id = env.to_string();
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
}
