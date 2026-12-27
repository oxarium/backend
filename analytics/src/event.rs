//! One event as the backend forwards it (NDJSON, `/internal/v1/ingest`), checked
//! and enriched into a staged row: the `User-Agent` becomes device, browser and
//! OS, the truncated address a country, region and city, and the visitor a
//! session. Neither the `User-Agent` nor the address is kept.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

/// The wire form. Unknown fields are refused: the backend and this process
/// ship together.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Incoming {
    pub environment_id: Uuid,
    pub project_id: Option<Uuid>,
    pub workspace_id: Option<Uuid>,
    pub event_id: Option<Uuid>,
    /// RFC 3339.
    pub at: String,
    pub name: String,
    #[serde(default = "script")]
    pub source: String,
    pub visitor: Option<String>,
    pub user_id: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub title: Option<String>,
    pub referrer: Option<String>,
    pub referrer_host: Option<String>,
    pub utm_source: Option<String>,
    pub utm_medium: Option<String>,
    pub utm_campaign: Option<String>,
    pub utm_term: Option<String>,
    pub utm_content: Option<String>,
    /// The `User-Agent`, parsed and dropped.
    pub ua: Option<String>,
    /// The truncated client address (/24, /48), looked up and dropped.
    pub net: Option<String>,
    pub screen: Option<u16>,
    pub language: Option<String>,
    pub props: Option<serde_json::Map<String, Value>>,
    pub revenue_minor: Option<i64>,
    pub currency: Option<String>,
    pub engaged_ms: Option<u32>,
    pub lcp_ms: Option<u32>,
    pub inp_ms: Option<u32>,
    pub cls: Option<f32>,
    pub ttfb_ms: Option<u32>,
    pub weight: Option<u16>,
}

fn script() -> String {
    "script".into()
}

/// A staged row, ready for the appender.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub environment_id: String,
    pub project_id: Option<String>,
    pub workspace_id: Option<String>,
    pub event_id: String,
    pub at_us: i64,
    pub received_at_us: i64,
    pub name: String,
    pub source: String,
    pub visitor_id: Option<String>,
    pub session_id: Option<u64>,
    pub user_id: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub title: Option<String>,
    pub referrer_source: Option<String>,
    pub referrer_host: Option<String>,
    pub utm: [Option<String>; 5],
    pub device: Option<String>,
    pub browser: Option<String>,
    pub browser_version: Option<String>,
    pub os: Option<String>,
    pub os_version: Option<String>,
    pub screen: Option<u16>,
    pub language: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub props: Option<String>,
    pub revenue_minor: Option<i64>,
    pub currency: Option<String>,
    pub engaged_ms: Option<u32>,
    pub lcp_ms: Option<u32>,
    pub inp_ms: Option<u32>,
    pub cls: Option<f32>,
    pub ttfb_ms: Option<u32>,
    pub weight: u16,
}

const SOURCES: [&str; 3] = ["script", "server", "platform"];

fn name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 40
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// At most `max` characters, no control characters; empty is none.
impl Incoming {
    /// The user as the row names them.
    pub fn user(&self) -> Option<String> {
        text(self.user_id.clone(), 255)
    }
}

fn text(value: Option<String>, max: usize) -> Option<String> {
    let v = value?;
    let v: String = v.chars().filter(|c| !c.is_control()).take(max).collect();
    (!v.is_empty()).then_some(v)
}

/// Custom properties (contract: ≤ 30 keys `^[a-z][a-z0-9_]{0,39}$`, values a string
/// ≤ 200 characters, a number or a boolean; ≤ 1 KiB). Bad entries are dropped.
fn props(map: Option<serde_json::Map<String, Value>>) -> Option<String> {
    let map = map?;
    let mut out = serde_json::Map::new();
    for (k, v) in map {
        if out.len() == 30 || !name_ok(&k) {
            continue;
        }
        let v = match v {
            Value::String(s) => Value::String(s.chars().filter(|c| !c.is_control()).take(200).collect()),
            Value::Number(_) | Value::Bool(_) => v,
            _ => continue,
        };
        out.insert(k, v);
    }
    let text = serde_json::to_string(&out).ok()?;
    (!out.is_empty() && text.len() <= 1024).then_some(text)
}

/// Why an event was refused (the whole batch is `400`).
pub fn check(e: &Incoming) -> Result<i64, String> {
    if !(e.name == "pageview" || e.name == "engagement" || e.name == "vitals" || name_ok(&e.name)) {
        return Err(format!("name {:?}", e.name));
    }
    if !SOURCES.contains(&e.source.as_str()) {
        return Err(format!("source {:?}", e.source));
    }
    if e.currency.as_ref().is_some_and(|c| c.len() != 3 || !c.chars().all(|c| c.is_ascii_uppercase())) {
        return Err("currency".into());
    }
    let at = time::OffsetDateTime::parse(&e.at, &time::format_description::well_known::Rfc3339)
        .map_err(|_| format!("at {:?}", e.at))?;
    Ok(micros(at))
}

pub fn micros(t: time::OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1_000).unwrap_or(i64::MAX)
}

/// Device, browser and OS of a `User-Agent`.
/// Device, browser, browser version, OS and OS version.
type Agent = (Option<String>, Option<String>, Option<String>, Option<String>, Option<String>);

fn agent(ua: &str) -> Agent {
    let Some(r) = woothee::parser::Parser::new().parse(ua) else { return (None, None, None, None, None) };
    let known = |s: &str| (s != "UNKNOWN" && !s.is_empty()).then(|| s.to_owned());
    let device = match r.category {
        "pc" => Some("desktop".to_owned()),
        "smartphone" | "mobilephone" => Some("mobile".to_owned()),
        "appliance" => Some("other".to_owned()),
        _ => None,
    };
    (device, known(r.name), known(r.version), known(r.os), known(&r.os_version))
}

/// Country, region and city from a memory-mapped MaxMind-format file.
pub struct Geo(maxminddb::Reader<maxminddb::Mmap>);

impl Geo {
    pub fn open(path: &Path) -> Result<Self, String> {
        // SAFETY: the file must not change while it is mapped. It is the operator's database
        // (OXA_ANALYTICS_GEO_DB), opened once at start; MaxMind's updater replaces it by rename,
        // which leaves the mapped file as it was until the next start.
        #[allow(unsafe_code)]
        let reader = unsafe { maxminddb::Reader::open_mmap(path) };
        reader.map(Self).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn lookup(&self, ip: IpAddr) -> (Option<String>, Option<String>, Option<String>) {
        let Ok(Some(c)) = self.0.lookup(ip).and_then(|r| r.decode::<maxminddb::geoip2::City>()) else {
            return (None, None, None);
        };
        let country = c.country.iso_code.map(str::to_owned);
        let region = c.subdivisions.into_iter().next().and_then(|s| s.iso_code).map(str::to_owned);
        let city = c.city.names.english.map(str::to_owned);
        (country, region, city)
    }
}

/// Sessions: a visitor's first event after 30 minutes of silence starts a new
/// one. Bounded: past `cap` visitors, the idle ones go first, then any.
pub struct Sessions {
    seen: HashMap<(String, String), (u64, i64)>,
    cap: usize,
}

const GAP_US: i64 = 30 * 60 * 1_000_000;

impl Sessions {
    pub fn new(cap: usize) -> Self {
        Self { seen: HashMap::new(), cap }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn session(&mut self, environment: &str, visitor: &str, at_us: i64) -> u64 {
        let key = (environment.to_owned(), visitor.to_owned());
        if let Some((id, last)) = self.seen.get_mut(&key)
            && at_us - *last < GAP_US
        {
            *last = (*last).max(at_us);
            return *id;
        }
        if self.seen.len() >= self.cap && !self.seen.contains_key(&key) {
            self.seen.retain(|_, (_, last)| at_us - *last < GAP_US);
            if self.seen.len() >= self.cap {
                let drop: Vec<_> = self.seen.keys().take(self.cap / 2).cloned().collect();
                for k in drop {
                    self.seen.remove(&k);
                }
            }
        }
        let id = session_id(environment, visitor, at_us);
        self.seen.insert(key, (id, at_us));
        id
    }
}

/// FNV-1a over the environment, the visitor and the session's first time.
fn session_id(environment: &str, visitor: &str, at_us: i64) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in environment.bytes().chain([0]).chain(visitor.bytes()).chain([0]).chain(at_us.to_le_bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The staged row of a checked event.
pub fn enrich(e: Incoming, at_us: i64, received_at_us: i64, geo: Option<&Geo>, sessions: &mut Sessions) -> Row {
    let (device, browser, browser_version, os, os_version) =
        e.ua.as_deref().map_or((None, None, None, None, None), agent);
    let (country, region, city) = match (geo, e.net.as_deref().and_then(|n| n.parse::<IpAddr>().ok())) {
        (Some(geo), Some(ip)) => geo.lookup(ip),
        _ => (None, None, None),
    };
    let environment_id = e.environment_id.to_string();
    let visitor_id = text(e.visitor, 64);
    let user_id = e.user();
    // Server events have no browser visitor: their sessions follow the user.
    let session_key = visitor_id.clone().or_else(|| user_id.as_ref().map(|u| format!("u:{u}")));
    let session_id = session_key.map(|k| sessions.session(&environment_id, &k, at_us));
    Row {
        environment_id,
        project_id: e.project_id.map(|u| u.to_string()),
        workspace_id: e.workspace_id.map(|u| u.to_string()),
        event_id: e.event_id.unwrap_or_else(Uuid::now_v7).to_string(),
        at_us,
        received_at_us,
        name: e.name,
        source: e.source,
        visitor_id,
        session_id,
        user_id,
        host: text(e.host, 253),
        path: text(e.path, 200),
        title: text(e.title, 120),
        referrer_source: text(e.referrer, 100),
        referrer_host: text(e.referrer_host, 253),
        utm: [
            text(e.utm_source, 60),
            text(e.utm_medium, 60),
            text(e.utm_campaign, 60),
            text(e.utm_term, 60),
            text(e.utm_content, 60),
        ],
        device,
        browser,
        browser_version,
        os,
        os_version,
        screen: e.screen.map(|s| s / 10 * 10),
        language: text(e.language, 8),
        country,
        region,
        city,
        props: props(e.props),
        revenue_minor: e.revenue_minor.filter(|_| e.currency.is_some()),
        currency: e.currency.filter(|_| e.revenue_minor.is_some()),
        engaged_ms: e.engaged_ms,
        lcp_ms: e.lcp_ms,
        inp_ms: e.inp_ms,
        cls: e.cls.filter(|c| c.is_finite() && *c >= 0.0),
        ttfb_ms: e.ttfb_ms,
        weight: e.weight.unwrap_or(1).max(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn incoming(json: Value) -> Incoming {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn checks_names_sources_and_times() {
        let env = Uuid::now_v7();
        let ok =
            incoming(serde_json::json!({ "environment_id": env, "at": "2026-12-15T10:00:00Z", "name": "pageview" }));
        assert_eq!(check(&ok), Ok(1_797_328_800_000_000));
        let bad =
            incoming(serde_json::json!({ "environment_id": env, "at": "2026-12-15T10:00:00Z", "name": "Sign Up" }));
        assert!(check(&bad).is_err());
        let bad = incoming(serde_json::json!({ "environment_id": env, "at": "yesterday", "name": "pageview" }));
        assert!(check(&bad).is_err());
        assert!(
            serde_json::from_value::<Incoming>(
                serde_json::json!({ "environment_id": env, "at": "x", "name": "a", "ip": "1.2.3.4" })
            )
            .is_err(),
            "unknown fields (a raw address) are refused"
        );
    }

    #[test]
    fn enrich_parses_the_agent_keeps_no_agent_and_bounds_props() {
        let env = Uuid::now_v7();
        let e = incoming(serde_json::json!({
            "environment_id": env, "at": "2026-12-15T10:00:00Z", "name": "signup", "visitor": "00ff00ff00ff00ff",
            "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            "screen": 1366, "props": { "plan": "pro", "Bad Key": 1, "n": 3, "list": [1] }, "revenue_minor": 5, "net": "203.0.113.0"
        }));
        let mut s = Sessions::new(10);
        let r = enrich(e, 1, 2, None, &mut s);
        assert_eq!(
            (r.device.as_deref(), r.browser.as_deref(), r.os.as_deref()),
            (Some("desktop"), Some("Chrome"), Some("Windows 10"))
        );
        assert_eq!(r.screen, Some(1360));
        assert_eq!(r.props.as_deref(), Some(r#"{"n":3,"plan":"pro"}"#));
        assert_eq!((r.revenue_minor, r.currency), (None, None), "revenue needs a currency");
        assert_eq!(r.country, None, "no geo file: no country");
    }

    #[test]
    fn sessions_split_after_thirty_minutes_and_stay_bounded() {
        let mut s = Sessions::new(4);
        let a = s.session("e", "v", 0);
        assert_eq!(s.session("e", "v", GAP_US - 1), a);
        let b = s.session("e", "v", 2 * GAP_US);
        assert_ne!(a, b);
        assert_ne!(s.session("e", "w", 0), a, "another visitor");
        for i in 0..20 {
            s.session("e", &format!("x{i}"), 3 * GAP_US);
        }
        assert!(s.len() <= 4);
    }
}
