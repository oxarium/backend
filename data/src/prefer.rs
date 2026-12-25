//! The `Prefer` header (RFC 7240), read once. As with PostgREST the first of a kind counts, and what is not served
//! is passed over, unless the request says `handling=strict`: then it is refused before anything is done.

use hyper::header::HeaderMap;
use serde_json::Value;

use crate::plan::{Conflict, PlanError};

/// What a request prefers, as far as it is served.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Preferences {
    /// `return=representation`: a write answers with its rows.
    pub representation: bool,
    /// `count=exact`.
    pub count: bool,
    /// `resolution=…`: an insert merges or ignores the rows that are there.
    pub resolution: Option<Conflict>,
    /// `missing=default`: a key that an object lacks takes the column's default.
    pub missing_default: bool,
    /// `params=single-object`: the body is the function's one argument.
    pub single_object: bool,
    /// `max-affected=…`, which counts only with `handling=strict`.
    pub max_affected: Option<i64>,
}

/// The values that are known of each kind.
const RETURN: [&str; 3] = ["return=representation", "return=minimal", "return=headers-only"];
const COUNT: [&str; 3] = ["count=exact", "count=planned", "count=estimated"];
const RESOLUTION: [&str; 2] = ["resolution=merge-duplicates", "resolution=ignore-duplicates"];
const MISSING: [&str; 2] = ["missing=default", "missing=null"];
const HANDLING: [&str; 2] = ["handling=strict", "handling=lenient"];
const SINGLE_OBJECT: &str = "params=single-object";
const MAX_AFFECTED: &str = "max-affected=";

/// What `handling=strict` lets pass beside `max-affected=…`.
const SERVED: [&str; 11] = [
    RETURN[0],
    RETURN[1],
    COUNT[0],
    RESOLUTION[0],
    RESOLUTION[1],
    MISSING[0],
    MISSING[1],
    HANDLING[0],
    HANDLING[1],
    SINGLE_OBJECT,
    "tx=commit",
];

/// How much of what is refused the answer repeats.
const SAID_MAX: usize = 200;

impl Preferences {
    /// `counts`: whether the caller is given exact counts here.
    pub fn read(headers: &HeaderMap, counts: bool) -> Result<Self, PlanError> {
        if !headers.contains_key("prefer") {
            return Ok(Self::default());
        }
        let given = || {
            let values = headers.get_all("prefer").iter();
            values.flat_map(|v| v.as_bytes().split(|b| *b == b',')).map(<[u8]>::trim_ascii).filter(|p| !p.is_empty())
        };
        let is = |p: &[u8], name: &str| p.eq_ignore_ascii_case(name.as_bytes());
        // The place in `names` of the first that is one of them.
        let first = |names: &[&str]| given().find_map(|p| names.iter().position(|n| is(p, n)));
        let strict = first(&HANDLING) == Some(0);
        if strict {
            let served =
                |p: &[u8]| at_most(p).is_some() || (SERVED.iter().any(|s| is(p, s)) && (counts || !is(p, COUNT[0])));
            let refused: Vec<_> = given().filter(|p| !served(p)).map(String::from_utf8_lossy).collect();
            if !refused.is_empty() {
                let said: String = refused.join(", ").chars().take(SAID_MAX).collect();
                return Err(PlanError {
                    status: 400,
                    code: "PGRST122",
                    message: "Invalid preferences given with handling=strict".to_owned(),
                    details: Some(Value::String(format!("Invalid preferences: {said}"))),
                    hint: None,
                });
            }
        }
        Ok(Self {
            representation: first(&RETURN) == Some(0),
            count: counts && first(&COUNT) == Some(0),
            resolution: first(&RESOLUTION).map(|i| if i == 0 { Conflict::Merge } else { Conflict::Ignore }),
            missing_default: first(&MISSING) == Some(0),
            single_object: first(&[SINGLE_OBJECT]).is_some(),
            max_affected: if strict { given().find_map(at_most) } else { None },
        })
    }
}

/// The number of `max-affected=…`.
fn at_most(preference: &[u8]) -> Option<i64> {
    let (name, number) = preference.split_at_checked(MAX_AFFECTED.len())?;
    if !name.eq_ignore_ascii_case(MAX_AFFECTED.as_bytes()) {
        return None;
    }
    std::str::from_utf8(number).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use hyper::header::{HeaderMap, HeaderValue};

    use super::Preferences;
    use crate::plan::Conflict;

    fn read(values: &[&[u8]], counts: bool) -> Result<Preferences, String> {
        let mut headers = HeaderMap::new();
        for v in values {
            headers.append("prefer", HeaderValue::from_bytes(v).unwrap());
        }
        Preferences::read(&headers, counts).map_err(|e| {
            assert_eq!((e.status, e.code), (400, "PGRST122"));
            e.details.unwrap().as_str().unwrap().strip_prefix("Invalid preferences: ").unwrap().to_owned()
        })
    }

    #[test]
    fn what_is_served_is_read_from_every_header() {
        assert_eq!(read(&[], true), Ok(Preferences::default()));
        assert_eq!(read(&[b""], true), Ok(Preferences::default()));
        let all = [&b"return=representation, count=exact"[..], b"Resolution=Merge-Duplicates,missing=default"];
        let given = Preferences {
            representation: true,
            count: true,
            resolution: Some(Conflict::Merge),
            missing_default: true,
            ..Preferences::default()
        };
        assert_eq!(read(&all, true), Ok(given));
        assert!(!read(&all, false).unwrap().count, "the caller gets no counts");
        assert!(read(&[b"params=single-object"], true).unwrap().single_object);
        assert_eq!(read(&[b"resolution=ignore-duplicates"], true).unwrap().resolution, Some(Conflict::Ignore));
    }

    #[test]
    fn the_first_of_a_kind_counts() {
        assert!(!read(&[b"return=minimal, return=representation"], true).unwrap().representation);
        assert!(read(&[b"return=else, return=representation", b"return=minimal"], true).unwrap().representation);
        assert!(!read(&[b"count=planned,count=exact"], true).unwrap().count);
        let two = [&b"handling=strict,max-affected=2"[..], b"handling=lenient,max-affected=9"];
        assert_eq!(read(&two, true).unwrap().max_affected, Some(2));
    }

    #[test]
    fn strict_refuses_what_is_not_served() {
        assert_eq!(read(&[b"max-affected=2"], true).unwrap().max_affected, None, "only with handling=strict");
        assert_eq!(read(&[b"handling=lenient, max-affected=2, nonsense"], true), Ok(Preferences::default()));
        let served = b"handling=strict, return=minimal, count=exact, missing=null, tx=commit, Max-Affected=-1";
        let read_one = read(&[served], true).unwrap();
        assert_eq!((read_one.count, read_one.max_affected), (true, Some(-1)));
        assert_eq!(read(&[served], false), Err("count=exact".to_owned()));
        for refused in [
            "nonsense",
            "return=headers-only",
            "count=planned",
            "count=estimated",
            "tx=rollback",
            "timezone=Asia/Jakarta",
            "max-affected=",
            "max-affected=x",
            "max-affected=99999999999999999999",
        ] {
            let header = format!("count=exact, {refused},handling=strict");
            assert_eq!(read(&[header.as_bytes()], true), Err(refused.to_owned()));
            let lenient = format!("count=exact, {refused}");
            assert!(read(&[lenient.as_bytes()], true).unwrap().count, "{refused}");
        }
        assert_eq!(read(&[b"a, handling=strict", b"max-affected=1, \xff"], true), Err("a, \u{fffd}".to_owned()));
        let long = format!("handling=strict, {}", "x".repeat(20_000));
        assert_eq!(read(&[long.as_bytes()], true).unwrap_err().len(), 200);
    }
}
