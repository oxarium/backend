//! What the service counts for `POST /agent/v1/data/report` (every 10 s, `fleet-protocol.md`): per
//! database the answers by class, latency p50/p95, requests that waited for a connection, those
//! shed with `503`, and its connections; and the secret keys that came from a browser (by hash).

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};

/// Upper bounds of the latency buckets, in milliseconds (the last one takes the rest).
const BUCKETS_MS: [u64; 21] =
    [1, 2, 3, 5, 7, 10, 15, 20, 30, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 2000, 5000, 10_000];

/// Exposed keys in one report at most (as the control plane takes them); more wait.
pub const EXPOSED_MAX: usize = 32;
/// Exposed keys held at most between reports; past that they are dropped (each one is told once
/// a day anyway).
const EXPOSED_HELD: usize = 1024;

#[derive(Debug, Default, Clone)]
struct Counts {
    requests: u64,
    s2xx: u64,
    s4xx: u64,
    s5xx: u64,
    shed: u64,
    buckets: [u64; BUCKETS_MS.len() + 1],
}

impl Counts {
    fn quantile_ms(&self, q: f64) -> f64 {
        let total: u64 = self.buckets.iter().sum();
        if total == 0 {
            return 0.0;
        }
        let want = (q * total as f64).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (i, n) in self.buckets.iter().enumerate() {
            seen += n;
            if seen >= want {
                return BUCKETS_MS.get(i).map_or(BUCKETS_MS[BUCKETS_MS.len() - 1] as f64 * 2.0, |&b| b as f64);
            }
        }
        0.0
    }
}

#[derive(Debug, Default)]
struct State {
    counts: HashMap<String, Counts>,
    exposed: Vec<(String, String, String)>,
    exposed_seen: HashSet<(String, String)>,
}

#[derive(Debug, Default)]
pub struct Report {
    state: Mutex<State>,
}

impl Report {
    pub fn new() -> Self {
        Self::default()
    }

    /// One answer of a database.
    pub fn answered(&self, db_ref: &str, status: u16, took: Duration, shed: bool) {
        let ms = u64::try_from(took.as_millis()).unwrap_or(u64::MAX);
        let bucket = BUCKETS_MS.iter().position(|&b| ms <= b).unwrap_or(BUCKETS_MS.len());
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let c = s.counts.entry(db_ref.to_owned()).or_default();
        c.requests += 1;
        match status {
            200..=299 => c.s2xx += 1,
            400..=499 => c.s4xx += 1,
            500..=599 => c.s5xx += 1,
            _ => {}
        }
        if shed {
            c.shed += 1;
        }
        c.buckets[bucket] += 1;
    }

    /// A secret key of `db_ref` came from a browser.
    pub fn exposed(&self, db_ref: &str, sha256: &str, at: &str) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (db_ref.to_owned(), sha256.to_owned());
        if s.exposed.len() < EXPOSED_HELD && s.exposed_seen.insert(key) {
            s.exposed.push((db_ref.to_owned(), sha256.to_owned(), at.to_owned()));
        }
    }

    /// The report's body, and what it took: counts since the last one. `pools(db_ref)` gives the
    /// requests that waited for a connection and the connections now.
    pub fn take(&self, version: &str, pools: impl Fn(&str) -> (u64, u64)) -> Value {
        let (counts, exposed) = {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let counts = std::mem::take(&mut s.counts);
            let n = s.exposed.len().min(EXPOSED_MAX);
            let exposed: Vec<_> = s.exposed.drain(..n).collect();
            for (r, h, _) in &exposed {
                s.exposed_seen.remove(&(r.clone(), h.clone()));
            }
            (counts, exposed)
        };
        let databases: Vec<Value> = counts
            .iter()
            .map(|(db_ref, c)| {
                let (queued, connections) = pools(db_ref);
                json!({
                    "ref": db_ref, "requests": c.requests, "status_2xx": c.s2xx, "status_4xx": c.s4xx,
                    "status_5xx": c.s5xx, "latency_p50_ms": c.quantile_ms(0.5), "latency_p95_ms": c.quantile_ms(0.95),
                    "queued": queued, "shed": c.shed, "connections": connections,
                })
            })
            .collect();
        let exposed: Vec<Value> =
            exposed.into_iter().map(|(r, h, at)| json!({ "ref": r, "sha256": h, "at": at })).collect();
        json!({ "version": version, "databases": databases, "exposed_keys": exposed })
    }

    /// Exposed keys of a report that could not be sent go back for the next one.
    pub fn give_back(&self, body: &Value) {
        let Some(keys) = body.get("exposed_keys").and_then(Value::as_array) else { return };
        for k in keys {
            if let (Some(r), Some(h), Some(at)) = (k["ref"].as_str(), k["sha256"].as_str(), k["at"].as_str()) {
                self.exposed(r, h, at);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::time::Duration;

    use super::Report;

    #[test]
    fn counts_go_out_once_and_keys_wait_their_turn() {
        let r = Report::new();
        for ms in [1, 2, 4, 8, 400] {
            r.answered("db1", 200, Duration::from_millis(ms), false);
        }
        r.answered("db1", 503, Duration::from_millis(2000), true);
        r.answered("db1", 401, Duration::from_millis(1), false);
        for i in 0..40 {
            r.exposed("db1", &format!("{i:064x}"), "2026-12-24T10:00:00Z");
        }
        r.exposed("db1", &format!("{:064x}", 0), "2026-12-24T10:00:01Z");
        let body = r.take("0.1.0", |_| (3, 6));
        let db = &body["databases"][0];
        assert_eq!(
            (db["requests"].as_u64(), db["status_2xx"].as_u64(), db["status_5xx"].as_u64()),
            (Some(7), Some(5), Some(1))
        );
        assert_eq!(db["shed"], 1);
        assert_eq!(db["queued"], 3);
        assert_eq!(db["latency_p50_ms"], 5.0);
        assert_eq!(db["latency_p95_ms"], 2000.0);
        assert_eq!(body["exposed_keys"].as_array().unwrap().len(), 32, "at most 32 a report; a key once");
        r.give_back(&body);
        let next = r.take("0.1.0", |_| (0, 0));
        assert!(next["databases"].as_array().unwrap().is_empty(), "counts went out once");
        assert_eq!(next["exposed_keys"].as_array().unwrap().len(), 32, "the given back ones wait their turn too");
    }
}
