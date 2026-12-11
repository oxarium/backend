//! Input validation producing the contract's field-level `errors[]`.
//!
//! Request bodies deserialize into structs of `Option`s; services run them
//! through a [`Validator`] so that every problem is reported at once with a
//! stable code (`required`, `too_short`, `too_long`, `invalid_format`, ...).

use data_encoding::BASE64URL_NOPAD;
use serde::Serialize;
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

/// `^[A-Z_][A-Z0-9_]{0,127}$`
pub fn is_variable_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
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

impl PageRequest {
    pub fn parse(v: &mut Validator, limit: Option<&str>, cursor: Option<&str>) -> Self {
        let limit = match limit {
            None => 50,
            Some(raw) => match raw.parse::<i64>() {
                Ok(n) if (1..=100).contains(&n) => n,
                _ => {
                    v.error("limit", "out_of_range");
                    50
                }
            },
        };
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
            rows.last().map(|last| BASE64URL_NOPAD.encode(id_of(last).as_bytes()))
        } else {
            None
        };
        Self { data: rows, next_cursor }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!is_variable_key("1X"));
        assert!(!is_variable_key("lower"));
        assert!(!is_variable_key(&"A".repeat(129)));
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
