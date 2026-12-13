//! Traffic-control rules of a database (YouTube #37, database.md "Traffic
//! control"): validated here, carried to the routers in the routes
//! snapshot, enforced there (router `src/traffic.rs`).

use serde_json::{Value, json};

use crate::error::AppError;

const SCAN: usize = 256;
const MAX_CLASSES: usize = 16;
const MAX_DENY: usize = 32;
const MAX_SQL: usize = 65_536;

fn trim_start(t: &[u8]) -> &[u8] {
    let i = t.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(t.len());
    &t[i..]
}

fn trim_end(t: &[u8]) -> &[u8] {
    let i = t.iter().rposition(|b| !b.is_ascii_whitespace() && *b != b';').map_or(0, |i| i + 1);
    &t[..i]
}

/// The text between a leading and a trailing `/* … */` comment (each within
/// 256 bytes of its end): exactly as the router reads it.
fn without_comments(text: &[u8]) -> &[u8] {
    let mut body = trim_start(text);
    if body.starts_with(b"/*")
        && let Some(end) = body[..body.len().min(SCAN)].windows(2).position(|w| w == b"*/")
        && end >= 2
    {
        body = trim_start(&body[end + 2..]);
    }
    let t = trim_end(body);
    if t.ends_with(b"*/") && t.len() >= 4 {
        let from = t.len().saturating_sub(SCAN);
        if let Some(start) = t[from..t.len() - 2].windows(2).rposition(|w| w == b"/*") {
            body = &t[..from + start];
        }
    }
    body
}

/// The deny-rule hash of a statement: the first 16 hex characters of
/// SHA-256 of its text without the leading and trailing comments, runs of
/// whitespace made one space, trimmed.
pub fn statement_hash(text: &str) -> String {
    let mut norm = Vec::with_capacity(text.len());
    let mut space = false;
    for &b in without_comments(text.as_bytes()) {
        if b.is_ascii_whitespace() {
            space = true;
        } else {
            if space && !norm.is_empty() {
                norm.push(b' ');
            }
            space = false;
            norm.push(b);
        }
    }
    let digest = crate::crypto::sha256(&norm);
    data_encoding::HEXLOWER.encode(&digest[..8])
}

fn invalid(reason: &'static str) -> AppError {
    AppError::field("traffic", reason)
}

fn budget(v: &Value) -> Result<i64, AppError> {
    v.get("max_active").and_then(Value::as_i64).filter(|n| (1..=1000).contains(n)).ok_or_else(|| invalid("max_active"))
}

fn only(v: &Value, keys: &[&str]) -> Result<(), AppError> {
    match v.as_object() {
        Some(o) if o.keys().all(|k| keys.contains(&k.as_str())) => Ok(()),
        _ => Err(invalid("invalid_format")),
    }
}

/// The stored (and routed) form of a `traffic` request: `deny` entries as
/// hashes. A 422 names what is wrong.
pub fn validate(v: &Value) -> Result<Value, AppError> {
    only(v, &["mode", "classes", "default", "deny"])?;
    let mode = match v.get("mode") {
        None | Some(Value::Null) => "warn",
        Some(Value::String(m)) if m == "warn" => "warn",
        Some(Value::String(m)) if m == "enforce" => "enforce",
        _ => return Err(invalid("mode")),
    };
    let classes = match v.get("classes") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) if a.len() <= MAX_CLASSES => a.clone(),
        _ => return Err(invalid("classes")),
    };
    let mut out_classes = Vec::with_capacity(classes.len());
    let mut names = std::collections::HashSet::new();
    for c in &classes {
        only(c, &["name", "application_name", "tag", "max_active"])?;
        let name = c.get("name").and_then(Value::as_str).unwrap_or_default();
        let ok_name = !name.is_empty()
            && name.len() <= 32
            && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b));
        if !ok_name || name == "default" || !names.insert(name.to_owned()) {
            return Err(invalid("class_name"));
        }
        let app = match c.get("application_name") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.len() <= 64 => Some(s.clone()),
            _ => return Err(invalid("application_name")),
        };
        let tag = match c.get("tag") {
            None | Some(Value::Null) => None,
            Some(t) => {
                only(t, &["key", "value"])?;
                let key = t.get("key").and_then(Value::as_str).filter(|k| !k.is_empty() && k.len() <= 64);
                let value = t.get("value").and_then(Value::as_str).filter(|v| v.len() <= 64);
                let (Some(key), Some(value)) = (key, value) else { return Err(invalid("tag")) };
                Some(json!({ "key": key, "value": value }))
            }
        };
        if app.is_none() && tag.is_none() {
            return Err(invalid("class_match"));
        }
        let mut class = json!({ "name": name, "max_active": budget(c)? });
        if let Some(app) = app {
            class["application_name"] = json!(app);
        }
        if let Some(tag) = tag {
            class["tag"] = tag;
        }
        out_classes.push(class);
    }
    let default = match v.get("default") {
        None | Some(Value::Null) => Value::Null,
        Some(d) => {
            only(d, &["max_active"])?;
            json!({ "max_active": budget(d)? })
        }
    };
    let deny = match v.get("deny") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) if a.len() <= MAX_DENY => a.clone(),
        _ => return Err(invalid("deny")),
    };
    let mut hashes: Vec<String> = Vec::with_capacity(deny.len());
    for d in &deny {
        only(d, &["hash", "sql"])?;
        let hash = match (d.get("hash").and_then(Value::as_str), d.get("sql").and_then(Value::as_str)) {
            (Some(h), None) if h.len() == 16 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => {
                h.to_owned()
            }
            (None, Some(sql)) if !sql.trim().is_empty() && sql.len() <= MAX_SQL => statement_hash(sql),
            _ => return Err(invalid("deny_entry")),
        };
        if !hashes.contains(&hash) {
            hashes.push(hash);
        }
    }
    let mut out = json!({ "mode": mode, "classes": out_classes, "deny": hashes });
    if !default.is_null() {
        out["default"] = default;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_match_the_router() {
        // router/src/traffic.rs asserts the same vector.
        assert_eq!(statement_hash("SELECT 1"), "e004ebd5b5532a4b");
        let h = statement_hash("SELECT * FROM events ORDER BY random()");
        assert_eq!(statement_hash("/* route='x' */  SELECT *\n  FROM events ORDER BY random() /*a='b'*/"), h);
        assert_ne!(statement_hash("select * from events order by random()"), h);
    }

    #[test]
    fn rules_are_validated_and_sql_becomes_a_hash() {
        let stored = validate(&json!({
            "mode": "enforce",
            "classes": [{ "name": "reports", "application_name": "metabase", "max_active": 2 },
                        { "name": "export", "tag": { "key": "route", "value": "/export" }, "max_active": 1 }],
            "default": { "max_active": 20 },
            "deny": [{ "sql": "SELECT 1" }, { "hash": "e004ebd5b5532a4b" }, { "hash": "0123456789abcdef" }],
        }))
        .unwrap_or_default();
        assert_eq!(stored["mode"], "enforce");
        assert_eq!(stored["deny"], json!(["e004ebd5b5532a4b", "0123456789abcdef"]), "deduplicated");
        assert_eq!(stored["classes"][1]["tag"]["value"], "/export");
        assert_eq!(validate(&json!({})).unwrap_or_default(), json!({ "mode": "warn", "classes": [], "deny": [] }));
        for bad in [
            json!({ "mode": "strict" }),
            json!({ "classes": [{ "name": "default", "application_name": "a", "max_active": 1 }] }),
            json!({ "classes": [{ "name": "x", "max_active": 1 }] }),
            json!({ "classes": [{ "name": "x", "application_name": "a", "max_active": 1001 }] }),
            json!({ "classes": [{ "name": "x", "application_name": "a", "max_active": 1 },
                                { "name": "x", "application_name": "b", "max_active": 1 }] }),
            json!({ "deny": [{ "hash": "XYZ" }] }),
            json!({ "deny": [{ "hash": "e004ebd5b5532a4b", "sql": "SELECT 1" }] }),
            json!({ "extra": true }),
            json!("warn"),
        ] {
            assert!(validate(&bad).is_err(), "{bad}");
        }
    }
}
