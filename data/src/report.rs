//! What the service counts for `POST /agent/v1/data/report` (every 10 s, `fleet-protocol.md`): per
//! database the answers by class, how many took how long, requests that waited for a connection,
//! those shed with `503`, and its connections; a database that the API cannot serve as it is set up
//! (`error`); and the secret keys that came from a browser (by hash).

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The steps that an answer's time is counted in, by their upper bound in milliseconds; one more takes the
/// rest. `fleet-protocol.md` names them: the control plane adds up the counts of all instances.
const STEPS_MS: [u64; 24] = [
    1, 2, 3, 5, 7, 10, 15, 20, 30, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 2000, 5000, 10_000, 20_000, 30_000,
    60_000,
];

/// Exposed keys in one report at most (as the control plane takes them); more wait.
pub const EXPOSED_MAX: usize = 32;
/// Exposed keys held at most between reports; past that they are dropped (each one is told once
/// a day anyway).
const EXPOSED_HELD: usize = 1024;
/// A database's error is in the reports this long after it was last seen (a database that gets
/// no request is not looked at again; the control plane shows the error as long as it comes).
const ERROR_HELD: Duration = Duration::from_secs(60);

#[derive(Debug, Default, Clone)]
struct Counts {
    requests: u64,
    s2xx: u64,
    s4xx: u64,
    s5xx: u64,
    shed: u64,
    latency: [u64; STEPS_MS.len() + 1],
}

impl Counts {
    /// The counts by step, without the zeros at the end.
    fn latency(&self) -> &[u64] {
        let used = self.latency.iter().rposition(|&n| n > 0).map_or(0, |last| last + 1);
        &self.latency[..used]
    }
}

#[derive(Debug, Default)]
struct State {
    counts: HashMap<String, Counts>,
    exposed: Vec<(String, String, String)>,
    exposed_seen: HashSet<(String, String)>,
    errors: HashMap<String, (&'static str, Instant)>,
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
        let step = STEPS_MS.iter().position(|&end| ms <= end).unwrap_or(STEPS_MS.len());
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
        c.latency[step] += 1;
    }

    /// `db_ref` cannot be served as it is set up: `code` names why (`LoadError::Setup`).
    pub fn error(&self, db_ref: &str, code: &'static str) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.errors.insert(db_ref.to_owned(), (code, Instant::now()));
    }

    /// `db_ref` was served again.
    pub fn cleared(&self, db_ref: &str) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !s.errors.is_empty() {
            s.errors.remove(db_ref);
        }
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
        let (mut counts, exposed, errors) = {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let counts = std::mem::take(&mut s.counts);
            s.errors.retain(|_, (_, at)| at.elapsed() < ERROR_HELD);
            let errors: HashMap<String, &'static str> = s.errors.iter().map(|(r, (c, _))| (r.clone(), *c)).collect();
            let n = s.exposed.len().min(EXPOSED_MAX);
            let exposed: Vec<_> = s.exposed.drain(..n).collect();
            for (r, h, _) in &exposed {
                s.exposed_seen.remove(&(r.clone(), h.clone()));
            }
            (counts, exposed, errors)
        };
        for db_ref in errors.keys() {
            counts.entry(db_ref.clone()).or_default();
        }
        let databases: Vec<Value> = counts
            .iter()
            .map(|(db_ref, c)| {
                let (queued, connections) = pools(db_ref);
                let mut db = json!({
                    "ref": db_ref, "requests": c.requests, "status_2xx": c.s2xx, "status_4xx": c.s4xx,
                    "status_5xx": c.s5xx, "latency": c.latency(), "queued": queued, "shed": c.shed,
                    "connections": connections,
                });
                if let Some(code) = errors.get(db_ref) {
                    db["error"] = json!(code);
                }
                db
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

    use super::{Report, json};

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
        // To 1, 2, 3, 5, 7, 10 … 500 … 2,000 ms.
        assert_eq!(db["latency"], json!([2, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1]));
        assert_eq!(body["exposed_keys"].as_array().unwrap().len(), 32, "at most 32 a report; a key once");
        r.give_back(&body);
        let next = r.take("0.1.0", |_| (0, 0));
        assert!(next["databases"].as_array().unwrap().is_empty(), "counts went out once");
        assert_eq!(next["exposed_keys"].as_array().unwrap().len(), 32, "the given back ones wait their turn too");

        r.answered("db1", 200, Duration::from_secs(60), false);
        r.answered("db1", 500, Duration::from_secs(61), false);
        let slow = &r.take("0.1.0", |_| (0, 0))["databases"][0]["latency"];
        let slow: Vec<u64> = slow.as_array().unwrap().iter().filter_map(serde_json::Value::as_u64).collect();
        assert_eq!((slow.len(), &slow[23..]), (25, &[1, 1][..]), "the last one takes the rest");
    }

    #[test]
    fn an_error_is_reported_until_it_clears() {
        let r = Report::new();
        r.error("db2", "embed_function_missing");
        r.answered("db1", 200, Duration::from_millis(1), false);
        for _ in 0..2 {
            let body = r.take("0.1.0", |_| (0, 0));
            let dbs = body["databases"].as_array().unwrap();
            let db2 = dbs.iter().find(|d| d["ref"] == "db2").unwrap();
            assert_eq!(db2["error"], "embed_function_missing", "in every report, with or without requests");
            assert_eq!((&db2["requests"], &db2["latency"]), (&json!(0), &json!([])));
            assert!(dbs.iter().all(|d| d["ref"] != "db1" || d.get("error").is_none()));
        }
        r.cleared("db2");
        assert!(r.take("0.1.0", |_| (0, 0))["databases"].as_array().unwrap().is_empty());
    }
}
