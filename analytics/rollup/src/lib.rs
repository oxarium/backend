//! Rollups shared by oxa-analytics (the shard) and the backend's embedded
//! analytics (self-host): HyperLogLog sketches, the answer builders of
//! `overview` and `realtime`, and the realtime ring kept in memory. No
//! storage here: the shard keeps rollups in DuckDB, the backend in Postgres;
//! both answer through this code, so their answers match (contract/insights.md).

use std::collections::HashMap;

use serde_json::{Map, Value, json};
use time::OffsetDateTime;

pub mod live;
pub mod span;

/// An hour in µs.
pub const HOUR_US: i64 = 3_600_000_000;

// ---------------------------------------------------------------------------
// The sketch

/// Registers: 2^12, a relative error of 1.04 / 64, about 1.6 %.
const P: u32 = 12;
const M: usize = 1 << P;
/// Bits of the hash left after the register index.
const Q: usize = 64 - P as usize;
/// Past this many registers a sketch is kept dense (as large as the dense form).
const SPARSE_MAX: usize = M / 4;
const BLOB_VERSION: u8 = 1;

/// A HyperLogLog sketch (64-bit hashes, Ertl's estimator: no bias tables).
/// Sparse (index, value) pairs while few registers are set.
#[derive(Clone, Debug, Default)]
pub struct Sketch {
    sparse: Vec<(u16, u8)>,
    dense: Option<Box<[u8; M]>>,
}

/// The register index and value of a 64-bit hash: its top 12 bits, and the
/// position of the first 1 in the other 52 (53 when they are all 0).
#[must_use]
pub fn register(hash: u64) -> (u16, u8) {
    let rest = hash & ((1 << Q) - 1);
    #[allow(clippy::cast_possible_truncation)]
    let rho = if rest == 0 { Q as u8 + 1 } else { (rest.leading_zeros() - P) as u8 + 1 };
    #[allow(clippy::cast_possible_truncation)]
    ((hash >> Q) as u16, rho)
}

impl Sketch {
    pub fn clear(&mut self) {
        self.sparse.clear();
        self.dense = None;
    }

    pub fn add(&mut self, idx: u16, rho: u8) {
        let idx = usize::from(idx) & (M - 1);
        match &mut self.dense {
            Some(d) => d[idx] = d[idx].max(rho),
            None => {
                // Full: drop repeats before growing, so a visitor seen often
                // costs one pair. Under half freed: room for as many again,
                // which keeps the sorting amortised.
                if self.sparse.len() == self.sparse.capacity() && !self.sparse.is_empty() {
                    self.normalize();
                    if let Some(d) = &mut self.dense {
                        d[idx] = d[idx].max(rho);
                        return;
                    }
                    if 2 * self.sparse.len() > self.sparse.capacity() {
                        self.sparse.reserve(self.sparse.len());
                    }
                }
                #[allow(clippy::cast_possible_truncation)]
                self.sparse.push((idx as u16, rho));
            }
        }
    }

    /// [`Sketch::add`]; one that may not `grow` takes the register only if there is place for it.
    pub fn add_within(&mut self, idx: u16, rho: u8, grow: bool) {
        if !grow && self.full() {
            self.normalize();
            if self.full() {
                return;
            }
        }
        self.add(idx, rho);
    }

    fn full(&self) -> bool {
        self.dense.is_none() && self.sparse.len() == self.sparse.capacity()
    }

    /// The bytes it holds outside itself.
    #[must_use]
    pub fn heap(&self) -> usize {
        self.sparse.capacity() * size_of::<(u16, u8)>() + self.dense.as_ref().map_or(0, |d| d.len())
    }

    /// One pair per register; dense past [`SPARSE_MAX`].
    fn normalize(&mut self) {
        if self.dense.is_some() {
            return;
        }
        self.sparse.sort_unstable();
        self.sparse.dedup_by(|later, kept| {
            if later.0 == kept.0 {
                kept.1 = kept.1.max(later.1);
                true
            } else {
                false
            }
        });
        if self.sparse.len() > SPARSE_MAX {
            let mut d = Box::new([0_u8; M]);
            for (i, r) in self.sparse.drain(..) {
                d[usize::from(i)] = d[usize::from(i)].max(r);
            }
            self.sparse = Vec::new();
            self.dense = Some(d);
        }
    }

    pub fn merge(&mut self, other: &Self) {
        match &other.dense {
            Some(d) => {
                for (i, r) in d.iter().enumerate() {
                    if *r > 0 {
                        #[allow(clippy::cast_possible_truncation)]
                        self.add(i as u16, *r);
                    }
                }
            }
            None => {
                for (i, r) in &other.sparse {
                    self.add(*i, *r);
                }
            }
        }
    }

    /// Merges a sketch stored with [`Sketch::blob`].
    ///
    /// # Errors
    /// A blob of another format or precision.
    pub fn merge_blob(&mut self, blob: &[u8]) -> Result<(), String> {
        match blob {
            [BLOB_VERSION, p, 0, rest @ ..] if u32::from(*p) == P && rest.len() % 3 == 0 => {
                for [a, b, rho] in rest.as_chunks::<3>().0 {
                    self.add(u16::from_le_bytes([*a, *b]), *rho);
                }
                Ok(())
            }
            [BLOB_VERSION, p, 1, rest @ ..] if u32::from(*p) == P && rest.len() == M => {
                if self.dense.is_none() {
                    self.normalize();
                }
                if self.dense.is_none() {
                    let mut d = Box::new([0_u8; M]);
                    for (i, r) in self.sparse.drain(..) {
                        d[usize::from(i)] = d[usize::from(i)].max(r);
                    }
                    self.dense = Some(d);
                }
                if let Some(d) = &mut self.dense {
                    for (mine, theirs) in d.iter_mut().zip(rest) {
                        *mine = (*mine).max(*theirs);
                    }
                }
                Ok(())
            }
            _ => Err("rollups: a sketch of another format".into()),
        }
    }

    /// The sketch as bytes: `[1, 12, 0, (index u16 LE, value u8)…]` sparse, or
    /// `[1, 12, 1, 4096 registers]` dense.
    pub fn blob(&mut self) -> Vec<u8> {
        self.normalize();
        match &self.dense {
            #[allow(clippy::cast_possible_truncation)]
            Some(d) => [&[BLOB_VERSION, P as u8, 1][..], &d[..]].concat(),
            None => {
                let mut out = Vec::with_capacity(3 + 3 * self.sparse.len());
                #[allow(clippy::cast_possible_truncation)]
                out.extend_from_slice(&[BLOB_VERSION, P as u8, 0]);
                for (i, r) in &self.sparse {
                    out.extend_from_slice(&i.to_le_bytes());
                    out.push(*r);
                }
                out
            }
        }
    }

    /// The number of distinct hashes added, estimated (Ertl 2017, "New
    /// cardinality estimation algorithms for HyperLogLog sketches", the
    /// improved raw estimator).
    pub fn estimate(&mut self) -> f64 {
        self.normalize();
        let mut c = [0_u32; Q + 2];
        match &self.dense {
            Some(d) => {
                for r in d.iter() {
                    c[usize::from(*r).min(Q + 1)] += 1;
                }
            }
            None => {
                #[allow(clippy::cast_possible_truncation)]
                let set = self.sparse.len() as u32;
                #[allow(clippy::cast_possible_truncation)]
                let all = M as u32;
                c[0] = all - set;
                for (_, r) in &self.sparse {
                    c[usize::from(*r).min(Q + 1)] += 1;
                }
            }
        }
        #[allow(clippy::cast_precision_loss)]
        let m = M as f64;
        if c[0] == u32::try_from(M).unwrap_or(u32::MAX) {
            return 0.0;
        }
        let mut z = m * tau(1.0 - f64::from(c[Q + 1]) / m);
        for k in (1..=Q).rev() {
            z = 0.5 * (z + f64::from(c[k]));
        }
        z += m * sigma(f64::from(c[0]) / m);
        m * m / (2.0 * std::f64::consts::LN_2) / z
    }
}

fn sigma(x: f64) -> f64 {
    if x >= 1.0 {
        return f64::INFINITY;
    }
    let (mut x, mut y, mut z) = (x, 1.0, x);
    loop {
        x *= x;
        let before = z;
        z += x * y;
        y += y;
        if z == before {
            return z;
        }
    }
}

fn tau(x: f64) -> f64 {
    if x <= 0.0 || x >= 1.0 {
        return 0.0;
    }
    let (mut x, mut y, mut z) = (x, 1.0, 1.0 - x);
    loop {
        x = x.sqrt();
        let before = z;
        y *= 0.5;
        z -= (1.0 - x).powi(2) * y;
        if z == before {
            return z / 3.0;
        }
    }
}

// ---------------------------------------------------------------------------
// Answers

/// A number as answers write it: whole numbers as integers, others to 4 decimals.
#[must_use]
pub fn number(v: f64) -> Value {
    if v.fract() == 0.0 && v.abs() < 9.0e15 {
        // Exact: the value is a whole number well inside i64.
        #[allow(clippy::cast_possible_truncation)]
        let whole = v as i64;
        json!(whole)
    } else {
        json!((v * 10_000.0).round() / 10_000.0)
    }
}

/// Rolled-up numbers of events: a sketch of the visitors and exact sums.
#[derive(Default)]
pub struct Events {
    pub sketch: Sketch,
    pub pageviews: i64,
    pub events: i64,
    pub newest: Option<i64>,
}

/// Sessions' sums: how many, how many bounced, their page views and seconds.
#[derive(Default, Clone, Copy)]
pub struct Sessions {
    pub sessions: i64,
    pub bounced: i64,
    pub pv: i64,
    pub dur: f64,
}

/// One period's numbers: per (dimension, value), and per series bucket (dimension `''`).
#[derive(Default)]
pub struct Period {
    by_value: HashMap<(String, Option<String>), Events>,
    by_bucket: HashMap<String, Events>,
    sessions_by_value: HashMap<(String, Option<String>), Sessions>,
    sessions_by_bucket: HashMap<String, Sessions>,
}

impl Period {
    /// Adds numbers of events of a dimension value; `bucket`: their series bucket (dimension `''`).
    pub fn add(
        &mut self,
        dim: &str,
        value: Option<&str>,
        bucket: Option<String>,
        sketch: &Sketch,
        sums: [i64; 2],
        newest: Option<i64>,
    ) {
        let put = |at: &mut Events| {
            at.sketch.merge(sketch);
            at.pageviews += sums[0];
            at.events += sums[1];
            at.newest = at.newest.max(newest);
        };
        if dim.is_empty()
            && let Some(b) = bucket
        {
            put(self.by_bucket.entry(b).or_default());
        }
        put(self.by_value.entry((dim.to_owned(), value.map(str::to_owned))).or_default());
    }

    /// Puts in the numbers of a dimension's value that are summed already.
    pub fn put(&mut self, dim: String, value: Option<String>, events: Events) {
        self.by_value.insert((dim, value), events);
    }

    /// Adds sessions of a dimension value; `bucket`: their series bucket (dimension `''`).
    pub fn add_sessions(&mut self, dim: &str, value: Option<&str>, bucket: Option<String>, s: Sessions) {
        let put = |at: &mut Sessions| {
            at.sessions += s.sessions;
            at.bounced += s.bounced;
            at.pv += s.pv;
            at.dur += s.dur;
        };
        if dim.is_empty()
            && let Some(b) = bucket
        {
            put(self.sessions_by_bucket.entry(b).or_default());
        }
        put(self.sessions_by_value.entry((dim.to_owned(), value.map(str::to_owned))).or_default());
    }

    /// The visitors of dimension `''`, estimated.
    pub fn visitors(&mut self) -> Value {
        self.by_value.get_mut(&(String::new(), None)).map_or(json!(0), |e| number(e.sketch.estimate().round()))
    }
}

/// The value of a metric, as the general query answers it (`None`: no such row).
fn metric(name: &str, ev: Option<&mut Events>, s: Option<&Sessions>) -> Value {
    let ratio = |a: f64, s: &Sessions| {
        #[allow(clippy::cast_precision_loss)]
        let n = s.sessions as f64;
        if s.sessions > 0 { number(a / n) } else { Value::Null }
    };
    #[allow(clippy::cast_precision_loss)]
    match name {
        "visitors" => ev.map_or(Value::Null, |e| number(e.sketch.estimate().round())),
        "pageviews" => ev.map_or(Value::Null, |e| number(e.pageviews as f64)),
        "events" => ev.map_or(Value::Null, |e| number(e.events as f64)),
        "sessions" => s.map_or(Value::Null, |s| number(s.sessions as f64)),
        "views_per_session" => s.map_or(Value::Null, |s| ratio(s.pv as f64, s)),
        "bounce_rate" => s.map_or(Value::Null, |s| ratio(s.bounced as f64, s)),
        "session_seconds" => s.map_or(Value::Null, |s| ratio(s.dur, s)),
        _ => Value::Null,
    }
}

/// An instant (µs) as answers write it.
pub fn instant_text(us: Option<i64>) -> Value {
    us.and_then(|us| OffsetDateTime::from_unix_timestamp_nanos(i128::from(us) * 1000).ok())
        .and_then(|t| {
            t.format(time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z")).ok()
        })
        .map_or(Value::Null, Value::String)
}

/// Totals and series of a period, as the general query answers them; and its newest event.
pub fn totals_and_series(p: &mut Period, metrics: &[&str]) -> (Value, Value, Option<i64>) {
    let mut all = p.by_value.remove(&(String::new(), None)).unwrap_or_default();
    let sessions = p.sessions_by_value.get(&(String::new(), None)).copied().unwrap_or_default();
    let newest = all.newest;
    let mut totals = Map::new();
    for m in metrics {
        totals.insert((*m).to_owned(), metric(m, Some(&mut all), Some(&sessions)));
    }
    let mut buckets: Vec<String> = p.by_bucket.keys().chain(p.sessions_by_bucket.keys()).cloned().collect();
    buckets.sort();
    buckets.dedup();
    let series: Vec<Value> = buckets
        .into_iter()
        .take(2000)
        .map(|b| {
            let mut row = Map::new();
            row.insert("bucket".into(), Value::String(b.clone()));
            let s = p.sessions_by_bucket.get(&b).copied();
            let mut ev = p.by_bucket.remove(&b);
            for m in metrics {
                row.insert((*m).to_owned(), metric(m, ev.as_mut(), s.as_ref()));
            }
            Value::Object(row)
        })
        .collect();
    (Value::Object(totals), Value::Array(series), newest)
}

/// The top 10 values of `dim` by the first metric, as the general query orders them.
pub fn top(p: &mut Period, dim: &str, metrics: &[&str]) -> Value {
    let mut values: Vec<Option<String>> =
        p.by_value.keys().chain(p.sessions_by_value.keys()).filter(|(d, _)| d == dim).map(|(_, v)| v.clone()).collect();
    values.sort();
    values.dedup();
    let mut rows: Vec<(Option<f64>, Option<String>)> = values
        .into_iter()
        .map(|v| {
            let key = (dim.to_owned(), v);
            let first = metric(metrics[0], p.by_value.get_mut(&key), p.sessions_by_value.get(&key)).as_f64();
            (first, key.1)
        })
        .collect();
    // First metric descending (nulls last), then the value ascending (nulls last).
    rows.sort_by(|a, b| {
        let by_metric = match (a.0, b.0) {
            (Some(x), Some(y)) => y.total_cmp(&x),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        };
        by_metric.then_with(|| match (&a.1, &b.1) {
            (Some(x), Some(y)) => x.cmp(y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        })
    });
    // The ten first, then their rows: there may be very many values.
    let row = |(_, v): (Option<f64>, Option<String>)| {
        let mut row = Map::new();
        row.insert(dim.to_owned(), v.clone().map_or(Value::Null, Value::String));
        let key = (dim.to_owned(), v);
        for m in metrics {
            row.insert((*m).to_owned(), metric(m, p.by_value.get_mut(&key), p.sessions_by_value.get(&key)));
        }
        Value::Object(row)
    };
    Value::Array(rows.into_iter().take(10).map(row).collect())
}

/// The totals `overview` answers.
pub const TOTALS: [&str; 6] =
    ["visitors", "sessions", "pageviews", "views_per_session", "bounce_rate", "session_seconds"];

/// `overview` from a period's rollups (and the compared period's): its nine
/// lists, totals and series, `estimated: true`, the newest event
/// (`data_until`) and when the rollups were last written (`refreshed_at`).
pub fn overview_answer(p: &mut Period, compared: Option<&mut Period>, refreshed: Option<i64>) -> Value {
    let mut answer = json!({});
    for (key, metrics, dim) in [
        ("pages", &["visitors", "pageviews"][..], "path"),
        ("entry_pages", &["sessions", "bounce_rate"][..], "entry_page"),
        ("sources", &["visitors", "sessions"][..], "referrer_source"),
        ("campaigns", &["visitors"][..], "utm_campaign"),
        ("countries", &["visitors"][..], "country"),
        ("devices", &["visitors"][..], "device"),
        ("browsers", &["visitors"][..], "browser"),
        ("operating_systems", &["visitors"][..], "os"),
        ("events", &["events", "visitors"][..], "goal"),
    ] {
        answer[key] = top(p, dim, metrics);
    }
    let (totals, series, newest) = totals_and_series(p, &TOTALS);
    answer["totals"] = totals;
    answer["series"] = series;
    if let Some(q) = compared {
        let (totals, series, _) = totals_and_series(q, &TOTALS);
        answer["compare"] = json!({ "totals": totals, "series": series });
    }
    answer["estimated"] = json!(true);
    answer["data_until"] = instant_text(newest);
    answer["refreshed_at"] = instant_text(refreshed);
    answer
}

/// The hours a span reads, `[first, last]` (hour numbers): those whose middle lies inside it.
#[must_use]
pub fn hours((start, end): (i64, i64)) -> (i64, i64) {
    let half = HOUR_US / 2;
    (
        (start - half).div_euclid(HOUR_US) + i64::from((start - half).rem_euclid(HOUR_US) != 0),
        (end - half - 1).div_euclid(HOUR_US),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_sketch_of_few_visitors_stays_small_however_many_hits() {
        let regs: Vec<(u16, u8)> = (1..=3_u64).map(|v| register(v.wrapping_mul(0x9e37_79b9_7f4a_7c15))).collect();
        let mut many = Sketch::default();
        for i in 0..10_000 {
            let (idx, rho) = regs[i % 3];
            many.add(idx, rho);
        }
        assert!(many.sparse.capacity() <= 16, "capacity {}", many.sparse.capacity());
        let mut once = Sketch::default();
        for &(idx, rho) in &regs {
            once.add(idx, rho);
        }
        assert_eq!(many.blob(), once.blob());
        // Many distinct visitors still go dense, and count close.
        let mut wide = Sketch::default();
        for v in 0..50_000_u64 {
            let mut x = v.wrapping_add(0x9e37_79b9_7f4a_7c15);
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            let (idx, rho) = register(x ^ (x >> 31));
            wide.add(idx, rho);
        }
        let n = wide.estimate();
        assert!(wide.dense.is_some() && (45_000.0..55_000.0).contains(&n), "{n}");
    }

    #[test]
    fn the_ten_best_are_listed_and_equal_ones_by_their_value() {
        let mut p = Period::default();
        let seen_by = |visitors: u16| {
            let mut sketch = Sketch::default();
            (0..visitors).for_each(|v| sketch.add(v, 1));
            sketch
        };
        // Three pages of each number of visitors.
        for i in 0..30 {
            p.add("path", Some(&format!("/{i:02}")), None, &seen_by(i / 3), [i64::from(i), 0], None);
        }
        p.add("path", None, None, &seen_by(9), [7, 0], None);
        p.add("goal", Some("/99"), None, &seen_by(20), [0, 1], None);
        p.add_sessions("path", Some("/only"), None, Sessions { sessions: 50, ..Sessions::default() });
        let listed = top(&mut p, "path", &["visitors", "pageviews", "sessions"]);
        let pages: Vec<Value> = listed.as_array().unwrap().iter().map(|row| row["path"].clone()).collect();
        assert_eq!(json!(pages), json!(["/27", "/28", "/29", null, "/24", "/25", "/26", "/21", "/22", "/23"]));
        assert_eq!(listed[0], json!({ "path": "/27", "visitors": 9, "pageviews": 27, "sessions": null }));
        assert_eq!(listed[3], json!({ "path": null, "visitors": 9, "pageviews": 7, "sessions": null }));
        let by_sessions = top(&mut p, "path", &["sessions", "visitors"]);
        assert_eq!(by_sessions[0], json!({ "path": "/only", "sessions": 50, "visitors": null }));
        assert_eq!(by_sessions[1]["path"], json!("/00"), "without the number: by the value");
        assert_eq!(top(&mut p, "country", &["visitors"]), json!([]));
    }

    #[test]
    fn a_sketch_that_may_not_grow_keeps_what_it_has() {
        let mut s = Sketch::default();
        s.add_within(1, 1, false);
        assert_eq!((s.heap(), s.estimate().round()), (0, 0.0), "nothing was there, nothing comes");
        for i in 0..8 {
            s.add_within(i, 1, true);
        }
        let heap = s.heap();
        for _ in 0..100 {
            // Repeats make place for themselves, new registers do not.
            s.add_within(3, 1, false);
            s.add_within(1_000, 1, false);
        }
        assert_eq!(s.heap(), heap);
        let mut known = Sketch::default();
        (0..8).for_each(|i| known.add(i, 1));
        assert!(s.estimate() >= known.estimate() && s.estimate() < 11.0, "{}", s.estimate());
    }

    fn splitmix(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    #[test]
    fn the_sketch_estimates_within_its_error_and_keeps_its_registers() {
        for n in [0_u64, 1, 10, 100, 1_000, 10_000, 100_000, 1_000_000] {
            let mut s = Sketch::default();
            for i in 0..n {
                let (idx, rho) = register(splitmix(i));
                s.add(idx, rho);
            }
            let est = s.estimate();
            #[allow(clippy::cast_precision_loss)]
            let exact = n as f64;
            if n <= 100 {
                assert!((est - exact).abs() <= (0.03 * exact).max(1.0), "{n}: {est}");
            } else {
                assert!((est - exact).abs() / exact < 0.05, "{n}: {est}");
            }
            // The blob keeps every register; merging is a union.
            let mut back = Sketch::default();
            back.merge_blob(&s.blob()).unwrap();
            assert_eq!(back.estimate().to_bits(), est.to_bits(), "{n}");
        }
        let (mut a, mut b, mut both) = (Sketch::default(), Sketch::default(), Sketch::default());
        for i in 0..30_000_u64 {
            let (idx, rho) = register(splitmix(i));
            if i < 20_000 {
                a.add(idx, rho);
            }
            if i >= 10_000 {
                b.add(idx, rho);
            }
            both.add(idx, rho);
        }
        a.merge_blob(&b.blob()).unwrap();
        assert_eq!(a.estimate().to_bits(), both.estimate().to_bits());
        assert!(Sketch::default().merge_blob(&[9, 9, 9]).is_err());
    }
}
