//! The one event schema (insights.md "Event") as it arrives, and the
//! compact form it is queued in.
//!
//! Wire form (HTTP router report, `services[].analytics[]`):
//! `{ "name"?, "path"?, "referrer"?, "utm_source"?, "utm_medium"?,
//! "utm_campaign"?, "visitor"?: "<16 hex>", "at"?: RFC 3339, "weight"?: n }`.
//! `name` defaults to `pageview`; `weight` (default 1) is how many events
//! this one stands for when the router sampled.

use std::borrow::Cow;
use std::sync::Arc;

use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

pub const PAGEVIEW: &str = "pageview";
/// The key that collects what is over a cap.
pub const OTHER: &str = "(other)";
const PATH_MAX: usize = 200;
const REFERRER_MAX: usize = 200;
const UTM_MAX: usize = 60;
const NAME_MAX: usize = 40;
const WEIGHT_MAX: u32 = 10_000;
/// An event's time may lie this far in the past (a router retrying its
/// report) or in the future (clock difference); otherwise it counts as now.
const AT_PAST_S: i64 = 3_600;
const AT_FUTURE_S: i64 = 300;

/// The dimensions of the rollups (`dimension` column).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Dimension {
    Total = 0,
    Path = 1,
    Referrer = 2,
    UtmSource = 3,
    UtmCampaign = 4,
    Event = 5,
}

/// Where a batch of events is counted.
#[derive(Debug)]
pub struct Target {
    pub environment_id: Uuid,
    pub project_id: Uuid,
    /// The project time zone's offset from UTC, in seconds.
    pub offset_s: i64,
    /// Exact paths, or prefixes ending in `*`.
    pub excluded_paths: Vec<String>,
    /// The project has counted an event before.
    pub receiving: bool,
}

impl Target {
    pub fn excludes(&self, path: &str) -> bool {
        self.excluded_paths.iter().any(|rule| match rule.strip_suffix('*') {
            Some(prefix) => path.starts_with(prefix),
            None => rule == path,
        })
    }
}

/// One event as the router (or `POST /v1/events`) sends it.
#[derive(Debug, Default, Deserialize)]
pub struct WireEvent<'a> {
    #[serde(borrow, default)]
    pub name: Cow<'a, str>,
    #[serde(borrow, default)]
    pub path: Cow<'a, str>,
    #[serde(borrow, default)]
    pub referrer: Cow<'a, str>,
    #[serde(borrow, default)]
    pub utm_source: Cow<'a, str>,
    /// Accepted and not counted: no dimension uses it.
    #[serde(borrow, default)]
    pub utm_medium: Cow<'a, str>,
    #[serde(borrow, default)]
    pub utm_campaign: Cow<'a, str>,
    #[serde(borrow, default)]
    pub visitor: Cow<'a, str>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub at: Option<OffsetDateTime>,
    #[serde(default)]
    pub weight: Option<u32>,
}

/// A piece of a chunk's text; `len == 0`: absent.
#[derive(Clone, Copy, Debug, Default)]
pub struct Span {
    start: u32,
    len: u16,
}

/// One queued event: fixed size, its strings live in the chunk's text.
#[derive(Clone, Copy, Debug)]
pub struct Event {
    /// Index into [`Chunk::targets`].
    pub target: u32,
    /// Unix seconds.
    pub at: i64,
    pub visitor: Option<u64>,
    pub weight: u32,
    /// Empty for a page view; otherwise the custom event's name.
    pub name: Span,
    pub path: Span,
    pub referrer: Span,
    pub utm_source: Span,
    pub utm_campaign: Span,
}

impl Event {
    pub fn is_pageview(&self) -> bool {
        self.name.len == 0
    }
}

/// The events of one request.
#[derive(Debug, Default)]
pub struct Chunk {
    pub targets: Vec<Arc<Target>>,
    pub events: Vec<Event>,
    text: String,
}

/// `^[a-z][a-z0-9_]{0,39}$`
pub fn is_event_name(name: &str) -> bool {
    name.len() <= NAME_MAX
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// An optional field: left out when it is longer than allowed.
fn optional(value: &str, max_chars: usize) -> &str {
    if fits(value, max_chars) { value } else { "" }
}

fn fits(value: &str, max_chars: usize) -> bool {
    value.len() <= max_chars || value.chars().count() <= max_chars
}

/// 16 hex digits: the 64 bits the router derived for the visitor.
pub fn parse_visitor(hex: &str) -> Option<u64> {
    (hex.len() == 16).then(|| u64::from_str_radix(hex, 16).ok()).flatten()
}

impl Chunk {
    pub fn with_capacity(events: usize) -> Self {
        Self { targets: Vec::new(), events: Vec::with_capacity(events), text: String::with_capacity(events * 24) }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn text(&self, span: Span) -> &str {
        let start = span.start as usize;
        self.text.get(start..start + usize::from(span.len)).unwrap_or("")
    }

    pub fn target(&self, event: &Event) -> &Arc<Target> {
        &self.targets[event.target as usize]
    }

    /// Registers a target; the index goes into [`Self::push`].
    pub fn add_target(&mut self, target: Arc<Target>) -> u32 {
        self.targets.push(target);
        (self.targets.len() - 1) as u32
    }

    fn span(&mut self, value: &str) -> Span {
        let (Ok(start), Ok(len)) = (u32::try_from(self.text.len()), u16::try_from(value.len())) else {
            return Span::default();
        };
        self.text.push_str(value);
        Span { start, len }
    }

    /// Validates an event and queues it; `false` when it is not counted
    /// (malformed, or its path is excluded).
    pub fn push(&mut self, target: u32, wire: &WireEvent<'_>, now: OffsetDateTime) -> bool {
        let pageview = wire.name.is_empty() || wire.name == PAGEVIEW;
        if !pageview && !is_event_name(&wire.name) {
            return false;
        }
        if pageview {
            let path = wire.path.as_ref();
            if !path.starts_with('/') || !fits(path, PATH_MAX) || self.targets[target as usize].excludes(path) {
                return false;
            }
        }
        let visitor = if wire.visitor.is_empty() {
            None
        } else {
            match parse_visitor(&wire.visitor) {
                Some(visitor) => Some(visitor),
                None => return false,
            }
        };
        let now_s = now.unix_timestamp();
        let at = wire
            .at
            .map(OffsetDateTime::unix_timestamp)
            .filter(|at| (now_s - AT_PAST_S..=now_s + AT_FUTURE_S).contains(at));
        let event = Event {
            target,
            at: at.unwrap_or(now_s),
            visitor,
            weight: wire.weight.unwrap_or(1).clamp(1, WEIGHT_MAX),
            name: if pageview { Span::default() } else { self.span(&wire.name) },
            path: if pageview { self.span(&wire.path) } else { Span::default() },
            referrer: self.span(optional(&wire.referrer, REFERRER_MAX)),
            utm_source: self.span(optional(&wire.utm_source, UTM_MAX)),
            utm_campaign: self.span(optional(&wire.utm_campaign, UTM_MAX)),
        };
        self.events.push(event);
        true
    }
}

/// A stable 64-bit hash of (visitor, dimension, key): what `analytics_seen`
/// stores. FNV-1a with a final mix; it only has to spread, the visitor part
/// is already a keyed hash made by the router.
pub fn seen_hash(visitor: u64, dimension: Dimension, key: &str) -> i64 {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in visitor.to_le_bytes().into_iter().chain([dimension as u8]).chain(key.bytes()) {
        h = (h ^ u64::from(byte)).wrapping_mul(PRIME);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h as i64
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn target(excluded: &[&str]) -> Arc<Target> {
        Arc::new(Target {
            environment_id: Uuid::now_v7(),
            project_id: Uuid::now_v7(),
            offset_s: 7 * 3600,
            excluded_paths: excluded.iter().map(|s| (*s).to_owned()).collect(),
            receiving: false,
        })
    }

    fn wire(json: &str) -> WireEvent<'_> {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn names() {
        assert!(is_event_name("signup"));
        assert!(is_event_name("a1_b"));
        assert!(!is_event_name(""));
        assert!(!is_event_name("Signup"));
        assert!(!is_event_name("1st"));
        assert!(!is_event_name(&"a".repeat(41)));
        assert!(is_event_name(&"a".repeat(40)));
    }

    #[test]
    fn events_are_validated_and_packed() {
        let now = OffsetDateTime::now_utc();
        let mut chunk = Chunk::with_capacity(4);
        let t = chunk.add_target(target(&["/admin/*", "/health"]));
        assert!(chunk.push(t, &wire(r#"{"path":"/pricing","referrer":"google","visitor":"00000000000000ff"}"#), now));
        assert!(chunk.push(t, &wire(r#"{"name":"signup","visitor":"0000000000000001","weight":3}"#), now));
        // No path, a path that is not one, excluded paths, a bad name, a bad visitor.
        assert!(!chunk.push(t, &wire(r#"{"name":"pageview"}"#), now));
        assert!(!chunk.push(t, &wire(r#"{"path":"pricing"}"#), now));
        assert!(!chunk.push(t, &wire(r#"{"path":"/admin/users"}"#), now));
        assert!(!chunk.push(t, &wire(r#"{"path":"/health"}"#), now));
        assert!(chunk.push(t, &wire(r#"{"path":"/healthy"}"#), now));
        assert!(!chunk.push(t, &wire(r#"{"name":"Sign Up"}"#), now));
        assert!(!chunk.push(t, &wire(r#"{"path":"/","visitor":"xyz"}"#), now));
        assert!(!chunk.push(t, &wire(&format!(r#"{{"path":"/{}"}}"#, "a".repeat(200))), now));
        assert_eq!(chunk.len(), 3);

        let first = chunk.events[0];
        assert!(first.is_pageview());
        assert_eq!(chunk.text(first.path), "/pricing");
        assert_eq!(chunk.text(first.referrer), "google");
        assert_eq!(chunk.text(first.utm_campaign), "");
        assert_eq!(first.visitor, Some(255));
        assert_eq!(first.at, now.unix_timestamp());
        let second = chunk.events[1];
        assert!(!second.is_pageview());
        assert_eq!(chunk.text(second.name), "signup");
        assert_eq!(second.weight, 3);
    }

    #[test]
    fn time_is_bounded_and_long_fields_are_left_out() {
        let now = OffsetDateTime::now_utc();
        let mut chunk = Chunk::with_capacity(2);
        let t = chunk.add_target(target(&[]));
        let old = (now - time::Duration::hours(3)).format(&time::format_description::well_known::Rfc3339).unwrap();
        let recent =
            (now - time::Duration::seconds(20)).format(&time::format_description::well_known::Rfc3339).unwrap();
        let long = "x".repeat(61);
        assert!(chunk.push(t, &wire(&format!(r#"{{"path":"/","at":"{old}","utm_campaign":"{long}"}}"#)), now));
        assert!(chunk.push(t, &wire(&format!(r#"{{"path":"/café","at":"{recent}"}}"#)), now));
        assert_eq!(chunk.events[0].at, now.unix_timestamp());
        assert_eq!(chunk.text(chunk.events[0].utm_campaign), "");
        assert_eq!(chunk.events[1].at, now.unix_timestamp() - 20);
        assert_eq!(chunk.text(chunk.events[1].path), "/café");
    }

    #[test]
    fn seen_hashes_differ_by_every_part() {
        let a = seen_hash(1, Dimension::Path, "/a");
        assert_eq!(a, seen_hash(1, Dimension::Path, "/a"));
        assert_ne!(a, seen_hash(2, Dimension::Path, "/a"));
        assert_ne!(a, seen_hash(1, Dimension::Referrer, "/a"));
        assert_ne!(a, seen_hash(1, Dimension::Path, "/b"));
    }
}
