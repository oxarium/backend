//! Tokens refused before their end (`GET /agent/v1/data/revocations`): by session, or every token
//! of an account, issued up to `before`. Kept for the longest token lifetime after `before` and a
//! minute, as the control plane keeps them; a token issued before that has ended by itself.

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::Value;

use crate::jws::Claims;

/// The longest lifetime of an access token (`auth.md`) and a minute.
pub const KEEP_S: i64 = 600 + 60;

/// One answer of the long-poll.
#[derive(Debug, Deserialize)]
pub struct Answer {
    pub seq: i64,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
pub struct Entry {
    pub project_id: String,
    #[serde(default)]
    pub session_ids: Vec<String>,
    #[serde(default)]
    pub sub: Option<String>,
    /// `"production"` or `"preview"`: only tokens that came in by that kind of address. Absent, or
    /// anything else: both (more is refused, never less), so any JSON value is taken.
    #[serde(default)]
    pub env: Option<Value>,
    /// RFC 3339, UTC.
    pub before: String,
}

/// The latest `before` (Unix seconds) for each kind of address; `None`: nothing refused there.
#[derive(Debug, Default)]
struct Ended {
    production: Option<i64>,
    preview: Option<i64>,
}

impl Ended {
    fn until(&mut self, env: Option<&str>, before: i64) {
        if env != Some("preview") {
            self.production = self.production.max(Some(before));
        }
        if env != Some("production") {
            self.preview = self.preview.max(Some(before));
        }
    }

    /// Whether a live token can still need it.
    fn keep(&self, now: i64) -> bool {
        self.production.max(self.preview).is_some_and(|b| b + KEEP_S >= now)
    }
}

#[derive(Debug, Default)]
struct Project {
    /// By session and by account.
    sessions: HashMap<String, Ended>,
    subs: HashMap<String, Ended>,
}

#[derive(Debug, Default)]
pub struct Revocations {
    projects: HashMap<String, Project>,
    /// The newest `seq` taken: the next long-poll's `since`. `None` until the first answer (then
    /// nothing is served: a restarted service first reads the whole window).
    pub seq: Option<i64>,
}

impl Revocations {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes an answer. An entry whose `before` cannot be read refuses up to `now` (more, never
    /// less).
    pub fn apply(&mut self, answer: Answer, now: i64) {
        for e in answer.entries {
            let before = unix_seconds(&e.before).unwrap_or(now);
            let env = e.env.as_ref().and_then(Value::as_str);
            let p = self.projects.entry(e.project_id).or_default();
            for s in e.session_ids {
                p.sessions.entry(s).or_default().until(env, before);
            }
            if let Some(sub) = e.sub {
                p.subs.entry(sub).or_default().until(env, before);
            }
        }
        self.seq = Some(self.seq.map_or(answer.seq, |s| s.max(answer.seq)));
    }

    /// Whether a token of `project_id` with these claims is refused at a preview's address or at
    /// production's (`preview`: the address it came in by, never a claim). A token without `iat`
    /// is refused when its session or account has any entry for that kind.
    pub fn revoked(&self, project_id: &str, preview: bool, claims: &Claims) -> bool {
        let Some(p) = self.projects.get(project_id) else { return false };
        let iat = claims.iat.unwrap_or(i64::MIN);
        // `iat` counts whole seconds; the second of `before` is included.
        let hit = |map: &HashMap<String, Ended>, key: &Option<String>| {
            key.as_ref()
                .and_then(|k| map.get(k))
                .and_then(|e| if preview { e.preview } else { e.production })
                .is_some_and(|b| iat <= b)
        };
        hit(&p.sessions, &claims.session_id) || hit(&p.subs, &claims.sub)
    }

    /// Forgets what no live token can need any more.
    pub fn prune(&mut self, now: i64) {
        self.projects.retain(|_, p| {
            p.sessions.retain(|_, e| e.keep(now));
            p.subs.retain(|_, e| e.keep(now));
            !p.sessions.is_empty() || !p.subs.is_empty()
        });
    }

    /// Sessions and accounts kept (for the health answer).
    pub fn len(&self) -> usize {
        self.projects.values().map(|p| p.sessions.len() + p.subs.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.projects.is_empty()
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.fff](Z|+00:00)` → Unix seconds; other offsets are refused.
pub fn unix_seconds(t: &str) -> Option<i64> {
    let b = t.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| t.get(r)?.parse::<i64>().ok();
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, s) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let mut rest = &t[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        rest = &frac[digits..];
    }
    if !matches!(rest, "Z" | "z" | "+00:00")
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || s > 60
    {
        return None;
    }
    // Days from the civil date (H. Hinnant's algorithm).
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + s)
}

/// Unix seconds → `YYYY-MM-DDTHH:MM:SSZ` (the form the secret keys' `expires_at` compare in).
pub fn rfc3339(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // The civil date from days (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use serde_json::{Value, json};

    use super::{Answer, Claims, KEEP_S, Revocations, rfc3339, unix_seconds};

    fn claims(json: &Value) -> Claims {
        Claims::read(json.to_string()).unwrap()
    }

    #[test]
    fn times_are_written_as_utc() {
        for unix in [0, 951_825_600, 1_798_044_000, 4_102_444_799] {
            assert_eq!(unix_seconds(&super::rfc3339(unix)), Some(unix));
        }
        assert_eq!(rfc3339(1_798_044_000), "2026-12-23T16:40:00Z");
    }

    #[test]
    fn times_are_read_as_utc() {
        assert_eq!(unix_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_seconds("2026-12-23T16:40:00Z"), Some(1_798_044_000));
        assert_eq!(unix_seconds("2026-12-23T16:40:00.123456+00:00"), Some(1_798_044_000));
        assert_eq!(unix_seconds("2000-02-29T12:00:00Z"), Some(951_825_600));
        assert_eq!(unix_seconds("2026-12-23T16:40:00+01:00"), None);
        assert_eq!(unix_seconds("2026-13-23T16:40:00Z"), None);
        assert_eq!(unix_seconds("yesterday"), None);
    }

    #[test]
    fn a_token_issued_up_to_before_is_refused() {
        let before = 1_798_044_000;
        let answer: Answer = serde_json::from_value(json!({ "seq": 7, "entries": [
            { "project_id": "p1", "session_ids": ["s1"], "before": "2026-12-23T16:40:00Z" },
            { "project_id": "p1", "sub": "u2", "before": "2026-12-23T16:40:00Z" } ] }))
        .unwrap();
        let mut r = Revocations::new();
        r.apply(answer, before);
        assert_eq!(r.seq, Some(7));
        let token =
            |session: &str, sub: &str, iat: i64| claims(&json!({ "session_id": session, "sub": sub, "iat": iat }));
        assert!(r.revoked("p1", false, &token("s1", "u1", before)), "the second of before is included");
        assert!(!r.revoked("p1", false, &token("s1", "u1", before + 1)), "a new token of the session goes on");
        assert!(r.revoked("p1", false, &token("s9", "u2", before - 100)), "every token of the account");
        assert!(!r.revoked("p2", false, &token("s1", "u2", before)), "another project");
        assert!(r.revoked("p1", false, &claims(&json!({ "session_id": "s1" }))), "no iat: refused");
        assert!(r.revoked("p1", false, &claims(&json!({ "session_id": "s1", "iat": "9" }))), "nor one that is a text");
        assert_eq!(r.len(), 2);
        r.prune(before + KEEP_S);
        assert_eq!(r.len(), 2);
        r.prune(before + KEEP_S + 1);
        assert!(r.is_empty());
    }

    #[test]
    fn an_entry_refuses_only_the_kind_of_address_it_names() {
        let before = 1_798_044_000;
        let at = "2026-12-23T16:40:00Z";
        let answer: Answer = serde_json::from_value(json!({ "seq": 1, "entries": [
            { "project_id": "p", "session_ids": ["prod"], "env": "production", "before": at },
            { "project_id": "p", "session_ids": ["prev"], "env": "preview", "before": at },
            { "project_id": "p", "session_ids": ["both"], "before": at },
            { "project_id": "p", "session_ids": ["null"], "env": null, "before": at },
            { "project_id": "p", "session_ids": ["later"], "env": "staging", "before": at },
            { "project_id": "p", "session_ids": ["odd"], "env": 7, "before": at },
            { "project_id": "p", "sub": "u", "env": "preview", "before": at } ] }))
        .unwrap();
        let mut r = Revocations::new();
        r.apply(answer, before);
        // (production, preview)
        let refused = |of: Value| (r.revoked("p", false, &claims(&of)), r.revoked("p", true, &claims(&of)));
        let session = |s: &str| json!({ "session_id": s, "iat": before });
        assert_eq!(refused(session("prod")), (true, false));
        assert_eq!(refused(session("prev")), (false, true));
        for s in ["both", "null", "later", "odd"] {
            assert_eq!(refused(session(s)), (true, true), "{s}");
        }
        assert_eq!(refused(json!({ "sub": "u", "iat": before })), (false, true));
        assert_eq!(refused(json!({ "session_id": "prev" })), (false, true), "no iat: only where there is an entry");
    }

    #[test]
    fn a_later_entry_for_one_kind_leaves_the_other_as_it_was() {
        let (first, second) = (1_798_044_000, 1_798_044_060);
        let mut r = Revocations::new();
        for (seq, env, before) in [(1, "production", first), (2, "preview", second)] {
            let entry = json!({ "project_id": "p", "session_ids": ["s"], "env": env, "before": rfc3339(before) });
            r.apply(serde_json::from_value(json!({ "seq": seq, "entries": [entry] })).unwrap(), before);
        }
        let token = claims(&json!({ "session_id": "s", "iat": second }));
        assert!(!r.revoked("p", false, &token) && r.revoked("p", true, &token));
        r.prune(first + KEEP_S + 1);
        assert!(r.revoked("p", true, &token), "kept for the later one");
    }
}
