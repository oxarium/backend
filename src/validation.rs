//! Input validation producing the contract's field-level `errors[]`.
//!
//! Request bodies deserialize into structs of `Option`s; services run them
//! through a [`Validator`] so that every problem is reported at once with a
//! stable code (`required`, `too_short`, `too_long`, `invalid_format`, ...).

use data_encoding::BASE64URL_NOPAD;
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{AppError, AppResult, FieldError};

pub const NAME_MAX: usize = 64;
pub const PERSON_NAME_MAX: usize = 80;
pub const EMAIL_MAX: usize = 254;
pub const PASSWORD_MIN: usize = 10;
pub const PASSWORD_MAX: usize = 256;
pub const VARIABLE_VALUE_MAX_BYTES: usize = 32 * 1024;
pub const NOTE_MAX: usize = 500;

#[derive(Default)]
pub struct Validator {
    errors: Vec<FieldError>,
}

impl Validator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn error(&mut self, field: &str, code: &'static str) {
        self.errors.push(FieldError::new(field, code));
    }

    pub fn finish(self) -> AppResult<()> {
        if self.errors.is_empty() { Ok(()) } else { Err(AppError::validation(self.errors)) }
    }

    pub fn required<'a>(&mut self, field: &str, value: Option<&'a str>) -> Option<&'a str> {
        if value.is_none() {
            self.error(field, "required");
        }
        value
    }

    /// Display names: trimmed, `1..=max` characters, no control characters.
    pub fn name(&mut self, field: &str, value: Option<&str>, max: usize) -> String {
        let Some(raw) = self.required(field, value) else { return String::new() };
        let trimmed = raw.trim();
        let len = trimmed.chars().count();
        if len == 0 {
            self.error(field, "too_short");
        } else if len > max {
            self.error(field, "too_long");
        } else if trimmed.chars().any(char::is_control) {
            self.error(field, "invalid_format");
        }
        trimmed.to_owned()
    }

    /// Normalised (trimmed, lowercased) email address.
    pub fn email(&mut self, field: &str, value: Option<&str>) -> String {
        let Some(raw) = self.required(field, value) else { return String::new() };
        let email = normalize_email(raw);
        if email.len() > EMAIL_MAX {
            self.error(field, "too_long");
        } else if !is_plausible_email(&email) {
            self.error(field, "invalid_format");
        }
        email
    }

    pub fn password(&mut self, field: &str, value: Option<&str>, min: usize) -> String {
        let Some(raw) = self.required(field, value) else { return String::new() };
        let len = raw.chars().count();
        if len < min {
            self.error(field, "too_short");
        } else if len > PASSWORD_MAX {
            self.error(field, "too_long");
        }
        raw.to_owned()
    }
}

pub fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

fn is_plausible_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else { return false };
    let forbidden = |c: char| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '<' | '>' | '"' | '(' | ')' | ',' | ';' | ':' | '\\' | '[' | ']' | '@')
    };
    !local.is_empty()
        && local.len() <= 64
        && !local.chars().any(forbidden)
        && domain.len() >= 3
        && domain.contains('.')
        && !domain.starts_with(['.', '-'])
        && !domain.ends_with(['.', '-'])
        && !domain.contains("..")
        && !domain.chars().any(forbidden)
}

/// Lowercase ASCII slug: alphanumerics separated by single dashes, max 48.
pub fn slugify(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    let mut pending_dash = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            if pending_dash && !slug.is_empty() {
                slug.push('-');
            }
            pending_dash = false;
            slug.push(c.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    slug.trim_end_matches('-').to_owned()
}

/// `^[a-z0-9][a-z0-9-]{0,39}$`
pub fn is_environment_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// `^[A-Za-z_][A-Za-z0-9_]{0,127}$`
pub fn is_variable_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && !bytes[0].is_ascii_digit()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// How the names begin whose values a framework writes into the pages of a site: Next.js, Vite, SvelteKit and Astro,
/// Nuxt, Create React App, Gatsby, Expo, Angular, Vue CLI.
const PUBLIC_PREFIXES: [&str; 9] = [
    "NEXT_PUBLIC_",
    "VITE_",
    "PUBLIC_",
    "NUXT_PUBLIC_",
    "REACT_APP_",
    "GATSBY_",
    "EXPO_PUBLIC_",
    "NG_APP_",
    "VUE_APP_",
];

/// Whether every visitor reads the value of such a variable anyway. A build has to see it for that.
pub fn is_public_key(key: &str) -> bool {
    PUBLIC_PREFIXES.iter().any(|start| key.starts_with(start))
}

pub fn parse_uuid(raw: &str) -> Option<Uuid> {
    Uuid::try_parse(raw).ok()
}

/// `?limit=&cursor=` for keyset pagination over UUIDv7 ids (newest first).
#[derive(Clone, Copy, Debug)]
pub struct PageRequest {
    pub limit: i64,
    pub before: Option<Uuid>,
}

/// `?limit=`: 1–100, 50 by default.
fn parse_limit(v: &mut Validator, limit: Option<&str>) -> i64 {
    match limit {
        None => 50,
        Some(raw) => match raw.parse::<i64>() {
            Ok(n) if (1..=100).contains(&n) => n,
            _ => {
                v.error("limit", "out_of_range");
                50
            }
        },
    }
}

/// `?limit=&cursor=` for keyset pagination by a time, then an id, newest
/// first: for rows whose ids say nothing about their order (an imported
/// account keeps its old id and its old time).
#[derive(Clone, Copy, Debug)]
pub struct TimePageRequest {
    pub limit: i64,
    /// Rows before this (time, id).
    pub before: Option<(OffsetDateTime, Uuid)>,
}

impl TimePageRequest {
    pub fn parse(v: &mut Validator, limit: Option<&str>, cursor: Option<&str>) -> Self {
        let limit = parse_limit(v, limit);
        let before = match cursor {
            None | Some("") => None,
            Some(raw) => {
                let decoded = (raw.len() <= 256)
                    .then(|| BASE64URL_NOPAD.decode(raw.as_bytes()).ok())
                    .flatten()
                    .and_then(|bytes| time_key(&bytes));
                if decoded.is_none() {
                    v.error("cursor", "invalid_format");
                }
                decoded
            }
        };
        Self { limit, before }
    }

    /// Rows to fetch: one extra to know whether another page exists.
    pub fn fetch_limit(&self) -> i64 {
        self.limit + 1
    }
}

/// The cursor of a UUIDv7 id: its 16 bytes.
pub fn id_cursor(id: Uuid) -> String {
    BASE64URL_NOPAD.encode(id.as_bytes())
}

/// The cursor of a (time, id): microseconds since the epoch (big-endian
/// `i64`, Postgres' precision) and the id's 16 bytes.
pub fn time_cursor(at: OffsetDateTime, id: Uuid) -> String {
    let micros = i64::try_from(at.unix_timestamp_nanos() / 1000).unwrap_or(i64::MAX);
    let mut bytes = Vec::with_capacity(24);
    bytes.extend_from_slice(&micros.to_be_bytes());
    bytes.extend_from_slice(id.as_bytes());
    BASE64URL_NOPAD.encode(&bytes)
}

fn time_key(bytes: &[u8]) -> Option<(OffsetDateTime, Uuid)> {
    let (micros, id) = bytes.split_first_chunk::<8>()?;
    let at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(i64::from_be_bytes(*micros)) * 1000).ok()?;
    Some((at, Uuid::from_slice(id).ok()?))
}

impl PageRequest {
    pub fn parse(v: &mut Validator, limit: Option<&str>, cursor: Option<&str>) -> Self {
        let limit = parse_limit(v, limit);
        let before = match cursor {
            None | Some("") => None,
            Some(raw) => {
                let decoded = (raw.len() <= 256)
                    .then(|| BASE64URL_NOPAD.decode(raw.as_bytes()).ok())
                    .flatten()
                    .and_then(|bytes| Uuid::from_slice(&bytes).ok());
                if decoded.is_none() {
                    v.error("cursor", "invalid_format");
                }
                decoded
            }
        };
        Self { limit, before }
    }

    /// Rows to fetch: one extra to know whether another page exists.
    pub fn fetch_limit(&self) -> i64 {
        self.limit + 1
    }
}

#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub data: Vec<T>,
    pub next_cursor: Option<String>,
}

impl<T> Page<T> {
    /// Builds a page from `limit + 1` rows ordered by id descending.
    pub fn from_rows(mut rows: Vec<T>, page: PageRequest, id_of: impl Fn(&T) -> Uuid) -> Self {
        let limit = usize::try_from(page.limit).unwrap_or(50);
        let next_cursor = if rows.len() > limit {
            rows.truncate(limit);
            rows.last().map(|last| id_cursor(id_of(last)))
        } else {
            None
        };
        Self { data: rows, next_cursor }
    }

    /// The (time, id) key of a JSON row: RFC 3339 `time` and `id` fields.
    pub fn json_key(row: &serde_json::Value, time: &str) -> Option<(OffsetDateTime, Uuid)> {
        let at = row.get(time)?.as_str()?;
        let at = OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339).ok()?;
        Some((at, Uuid::try_parse(row.get("id")?.as_str()?).ok()?))
    }

    /// Builds a page from `limit + 1` rows ordered by (time, id)
    /// descending; `key_of` reads a row's time and id.
    pub fn from_rows_by_time(
        mut rows: Vec<T>,
        page: TimePageRequest,
        key_of: impl Fn(&T) -> Option<(OffsetDateTime, Uuid)>,
    ) -> Self {
        let limit = usize::try_from(page.limit).unwrap_or(50);
        let next_cursor = if rows.len() > limit {
            rows.truncate(limit);
            rows.last().and_then(&key_of).map(|(at, id)| time_cursor(at, id))
        } else {
            None
        };
        Self { data: rows, next_cursor }
    }
}

/// Bytes that the rows of one page have together at the most, where a single one may be long.
const PAGE_BYTES_MAX: usize = 4 * 1024 * 1024;

/// The rows of such a page as they are read. It ends before the row that would be too much, however many it was asked
/// for, and has one at least.
#[derive(Debug)]
pub struct LongRows<T> {
    rows: Vec<T>,
    bytes: usize,
    ended: bool,
}

impl<T> Default for LongRows<T> {
    fn default() -> Self {
        Self { rows: Vec::new(), bytes: 0, ended: false }
    }
}

impl<T> LongRows<T> {
    /// Takes a row of so many bytes, or drops it: the page has ended. Says whether it goes on.
    pub fn push(&mut self, row: T, bytes: usize) -> bool {
        self.bytes += bytes;
        self.ended |= self.bytes > PAGE_BYTES_MAX && !self.rows.is_empty();
        if !self.ended {
            self.rows.push(row);
        }
        !self.ended
    }

    /// The page, of `limit` rows at the most (one more was read, as for every page).
    pub fn page(self, limit: i64, cursor_of: impl Fn(&T) -> String) -> Page<T> {
        let Self { mut rows, ended, .. } = self;
        let limit = usize::try_from(limit).unwrap_or(50);
        let more = ended || rows.len() > limit;
        rows.truncate(limit);
        let next_cursor = if more { rows.last().map(cursor_of) } else { None };
        Page { data: rows, next_cursor }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_of_long_rows_ends_before_the_one_that_is_too_much() {
        let page = |lengths: &[usize], limit: i64| {
            let mut rows = LongRows::default();
            for (n, bytes) in lengths.iter().enumerate() {
                rows.push(n, *bytes);
            }
            let page = rows.page(limit, |n| n.to_string());
            (page.data.len(), page.next_cursor)
        };
        let half = PAGE_BYTES_MAX / 2;
        assert_eq!(page(&[], 2), (0, None));
        assert_eq!(page(&[1, 1], 2), (2, None));
        assert_eq!(page(&[1, 1, 1], 2), (2, Some("1".to_owned())));
        assert_eq!(page(&[half, half], 5), (2, None));
        // None after the end, however short; and one at least.
        assert_eq!(page(&[half, half, half, 0], 5), (2, Some("1".to_owned())));
        assert_eq!(page(&[1, PAGE_BYTES_MAX, 1], 5), (1, Some("0".to_owned())));
        assert_eq!(page(&[PAGE_BYTES_MAX * 2, 1], 5), (1, Some("0".to_owned())));
        assert_eq!(page(&[PAGE_BYTES_MAX * 2], 5), (1, None));
    }

    #[test]
    fn time_cursors_round_trip_to_the_microsecond() {
        let at = OffsetDateTime::from_unix_timestamp_nanos(1_766_000_000_123_456_000).unwrap();
        let id = Uuid::now_v7();
        let mut v = Validator::new();
        let page = TimePageRequest::parse(&mut v, Some("5"), Some(&time_cursor(at, id)));
        assert!(v.finish().is_ok());
        assert_eq!((page.limit, page.before), (5, Some((at, id))));
        // An id's cursor is not a (time, id) one.
        let mut v = Validator::new();
        let only_id = BASE64URL_NOPAD.encode(id.as_bytes());
        assert!(TimePageRequest::parse(&mut v, None, Some(&only_id)).before.is_none());
        assert!(v.finish().is_err());
    }

    #[test]
    fn slugs() {
        assert_eq!(slugify("  My Cool App! "), "my-cool-app");
        assert_eq!(slugify("Bérlin 2026"), "b-rlin-2026");
        assert_eq!(slugify("!!!"), "");
        assert_eq!(slugify(&"x".repeat(100)).len(), 48);
    }

    #[test]
    fn patterns() {
        assert!(is_variable_key("DATABASE_URL"));
        assert!(is_variable_key("_X1"));
        assert!(is_variable_key("lower"));
        assert!(is_variable_key("mixedCase_2"));
        for bad in ["", "1X", "a-b", "a.b", "a b", "ä"] {
            assert!(!is_variable_key(bad), "{bad}");
        }
        assert!(!is_variable_key(&"A".repeat(129)));
        assert!(is_public_key("NEXT_PUBLIC_API_URL") && is_public_key("VITE_KEY"));
        assert!(!is_public_key("API_URL") && !is_public_key("PUBLICITY") && !is_public_key("MY_VITE_KEY"));
        assert!(is_environment_name("pr-12"));
        assert!(!is_environment_name("-x"));
        assert!(!is_environment_name("Upper"));
        assert!(!is_environment_name(&"a".repeat(41)));
    }

    #[test]
    fn emails() {
        let mut v = Validator::new();
        assert_eq!(v.email("email", Some(" Ada@Example.COM ")), "ada@example.com");
        assert!(v.finish().is_ok());
        for bad in ["nope", "a@b", "a b@c.d", "@x.io", "a@.x.io", "a@x..io"] {
            let mut v = Validator::new();
            v.email("email", Some(bad));
            assert!(v.finish().is_err(), "{bad}");
        }
    }

    #[test]
    fn pagination() {
        let mut v = Validator::new();
        let id = Uuid::now_v7();
        let cursor = BASE64URL_NOPAD.encode(id.as_bytes());
        let page = PageRequest::parse(&mut v, Some("2"), Some(&cursor));
        assert!(v.finish().is_ok());
        assert_eq!(page.before, Some(id));
        let rows = vec![3, 2, 1];
        let out = Page::from_rows(rows, page, |_| id);
        assert_eq!(out.data, vec![3, 2]);
        assert!(out.next_cursor.is_some());
        let mut v = Validator::new();
        PageRequest::parse(&mut v, Some("0"), Some("%%%"));
        assert!(v.finish().is_err());
    }
}
