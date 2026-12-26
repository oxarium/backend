//! User attributes (auth.md "User attributes", AT-01–AT-05): definitions as
//! a writer sees them, and the check of a value against its definition.
//!
//! Who may write what: the user (access token) only attributes marked
//! `writable_by: user`; a project backend (secret key) any attribute the
//! project sees; a workspace admin any attribute. A value of `null` clears
//! the stored value (the attribute then holds its default again).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::error::{AppError, FieldError};

/// Longest string value (auth.md: `max_length` ≤ 2000).
pub const STRING_MAX: usize = 2000;
/// Largest `json` value, serialised.
pub const JSON_MAX: usize = 8 * 1024;
/// Attributes one request may write.
pub const WRITES_MAX: usize = 50;

/// Who writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Writer {
    /// The signed-in user, with an access token.
    User,
    /// A project backend, with the project's secret key.
    Backend,
    /// A person in the console (or a workspace-wide API token): every
    /// attribute.
    Admin,
    /// An API token of the console acting for a project: like the
    /// project's key.
    Token,
}

/// A definition the request names, as the Workspace DB answers it.
#[derive(Clone, Debug, Deserialize)]
pub struct Definition {
    pub id: Uuid,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub scope: String,
    pub project_id: Option<Uuid>,
    pub writable_by: String,
    #[serde(default)]
    pub validation: Value,
    /// Whether the string value of the request matches the definition's
    /// `pattern` (Postgres evaluates it); `None` without a pattern.
    #[serde(default)]
    pub pattern_ok: Option<bool>,
    /// The project asking may write it: its own, or a shared one that
    /// names it as a writer (rule 8).
    #[serde(default)]
    pub project_writes: bool,
}

/// One checked write. Its value stays where the request's body has it: values take many times the bytes that were sent,
/// and count once ([`crate::http::weight`]).
#[derive(Debug, Serialize)]
pub struct Write<'a> {
    pub attribute_id: Uuid,
    /// The project of a project-scope attribute.
    pub project_id: Option<Uuid>,
    /// `None` clears the value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<&'a Value>,
}

/// The request body `{ attributes: { name: value | null } }` (runtime) or
/// `{ name: value | null }` (control plane), bounded.
pub fn requested(body: &Value, wrapped: bool) -> Result<&Map<String, Value>, AppError> {
    let map = if wrapped { body.get("attributes") } else { Some(body) };
    let Some(map) = map.and_then(Value::as_object) else {
        return Err(AppError::field("attributes", "required"));
    };
    if map.len() > WRITES_MAX {
        return Err(AppError::field("attributes", "too_many"));
    }
    if map.keys().any(|k| k.len() > 40) {
        return Err(AppError::field("attributes", "invalid_format"));
    }
    Ok(map)
}

/// Checks every requested value against its definition; `422
/// validation_failed` naming each attribute that fails (auth.md "Writing").
pub fn check_all<'a>(
    requested: &'a Map<String, Value>,
    definitions: &[Definition],
    writer: Writer,
) -> Result<Vec<Write<'a>>, AppError> {
    let mut errors = Vec::new();
    let mut writes = Vec::with_capacity(requested.len());
    for (name, value) in requested {
        let Some(def) = definitions.iter().find(|d| &d.name == name) else {
            errors.push(FieldError::new(name, "unknown_attribute"));
            continue;
        };
        // Rule 8: a project writes its own attributes and the shared ones
        // that name it; its users only those marked for them.
        let refused = match writer {
            Writer::Admin => false,
            Writer::Backend | Writer::Token => !def.project_writes,
            Writer::User => !def.project_writes || def.writable_by != "user",
        };
        if refused {
            errors.push(FieldError::new(name, "not_writable"));
            continue;
        }
        if value.is_null() {
            writes.push(Write { attribute_id: def.id, project_id: def.project_id, value: None });
            continue;
        }
        match check(def, value) {
            Ok(()) => writes.push(Write { attribute_id: def.id, project_id: def.project_id, value: Some(value) }),
            Err(code) => errors.push(FieldError::new(name, code)),
        }
    }
    if errors.is_empty() { Ok(writes) } else { Err(AppError::validation(errors)) }
}

/// Whether `value` (not null) fits the definition; the error code if not.
pub fn check(def: &Definition, value: &Value) -> Result<(), &'static str> {
    let rules = &def.validation;
    let number = |name: &str| rules.get(name).and_then(Value::as_f64);
    match def.kind.as_str() {
        "string" => {
            let s = value.as_str().ok_or("invalid_type")?;
            let max = rules
                .get("max_length")
                .and_then(Value::as_u64)
                .and_then(|m| usize::try_from(m).ok())
                .unwrap_or(STRING_MAX)
                .min(STRING_MAX);
            if s.chars().count() > max {
                return Err("too_long");
            }
            if s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
                return Err("invalid_format");
            }
            if def.pattern_ok == Some(false) {
                return Err("pattern_mismatch");
            }
            Ok(())
        }
        "number" => {
            let n = value.as_f64().filter(|n| n.is_finite()).ok_or("invalid_type")?;
            if number("min").is_some_and(|min| n < min) {
                return Err("too_small");
            }
            if number("max").is_some_and(|max| n > max) {
                return Err("too_large");
            }
            Ok(())
        }
        "boolean" => value.as_bool().map(|_| ()).ok_or("invalid_type"),
        "enum" => {
            let s = value.as_str().ok_or("invalid_type")?;
            let options = rules.get("options").and_then(Value::as_array);
            if options.is_some_and(|o| o.iter().any(|v| v.as_str() == Some(s))) { Ok(()) } else { Err("not_an_option") }
        }
        "date" => value.as_str().filter(|s| is_date(s)).map(|_| ()).ok_or("invalid_format"),
        "json" => {
            if serde_json::to_vec(value).map_or(usize::MAX, |b| b.len()) > JSON_MAX {
                return Err("too_large");
            }
            Ok(())
        }
        _ => Err("invalid_type"),
    }
}

/// `YYYY-MM-DD`, a real calendar day.
fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num =
        |r: std::ops::Range<usize>| s.get(r).filter(|p| p.bytes().all(|c| c.is_ascii_digit()))?.parse::<i32>().ok();
    let (Some(y), Some(m), Some(d)) = (num(0..4), num(5..7), num(8..10)) else { return false };
    let Ok(month) = time::Month::try_from(u8::try_from(m).unwrap_or(0)) else { return false };
    time::Date::from_calendar_date(y, month, u8::try_from(d).unwrap_or(0)).is_ok()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn def(kind: &str, validation: Value) -> Definition {
        Definition {
            id: Uuid::nil(),
            name: "plan".into(),
            kind: kind.into(),
            scope: "workspace".into(),
            project_id: None,
            writable_by: "backend".into(),
            validation,
            pattern_ok: None,
            project_writes: true,
        }
    }

    #[test]
    fn values_follow_their_definition() {
        let s = def("string", json!({ "max_length": 3 }));
        assert_eq!(check(&s, &json!("abc")), Ok(()));
        assert_eq!(check(&s, &json!("abcd")), Err("too_long"));
        assert_eq!(check(&s, &json!(1)), Err("invalid_type"));
        let mut p = def("string", json!({ "pattern": "[a-z]+" }));
        p.pattern_ok = Some(false);
        assert_eq!(check(&p, &json!("ABC")), Err("pattern_mismatch"));
        let n = def("number", json!({ "min": 0, "max": 10 }));
        assert_eq!(check(&n, &json!(10)), Ok(()));
        assert_eq!(check(&n, &json!(-1)), Err("too_small"));
        assert_eq!(check(&n, &json!(10.5)), Err("too_large"));
        assert_eq!(check(&n, &json!("1")), Err("invalid_type"));
        assert_eq!(check(&def("boolean", json!({})), &json!(true)), Ok(()));
        let e = def("enum", json!({ "options": ["free", "pro"] }));
        assert_eq!(check(&e, &json!("pro")), Ok(()));
        assert_eq!(check(&e, &json!("gold")), Err("not_an_option"));
        let d = def("date", json!({}));
        assert_eq!(check(&d, &json!("2026-02-28")), Ok(()));
        assert_eq!(check(&d, &json!("2026-02-30")), Err("invalid_format"));
        assert_eq!(check(&d, &json!("2026-2-3")), Err("invalid_format"));
        let j = def("json", json!({}));
        assert_eq!(check(&j, &json!({ "a": [1, 2] })), Ok(()));
        assert_eq!(check(&j, &json!("x".repeat(JSON_MAX))), Err("too_large"));
    }

    #[test]
    fn users_write_only_what_they_may() {
        let mut theme = def("string", json!({}));
        theme.name = "theme".into();
        theme.writable_by = "user".into();
        let plan = def("enum", json!({ "options": ["free"] }));
        let defs = vec![theme, plan];
        let ok = json!({ "theme": "dark" });
        assert_eq!(
            check_all(ok.as_object().unwrap_or(&Map::new()), &defs, Writer::User).map(|w| w.len()).ok(),
            Some(1)
        );
        let denied = json!({ "plan": "free", "nope": 1 });
        let err = check_all(denied.as_object().unwrap_or(&Map::new()), &defs, Writer::User).err();
        assert_eq!(err.map(|e| e.status().as_u16()), Some(422));
        let changed = json!({ "plan": null, "theme": "dark" });
        let writes = check_all(changed.as_object().unwrap(), &defs, Writer::Backend).unwrap();
        assert_eq!(writes.iter().map(|write| write.value).collect::<Vec<_>>(), [None, Some(&json!("dark"))]);
        // What the statement reads: a value that is cleared is not there.
        let (cleared, written) = (json!(writes[0]), json!(writes[1]));
        assert!(cleared.get("value").is_none() && written["value"] == "dark", "{cleared} {written}");
        assert_eq!(written["attribute_id"], json!(defs[0].id));
    }

    #[test]
    fn a_shared_attribute_is_written_only_by_the_projects_it_names() {
        let mut theme = def("string", json!({}));
        theme.writable_by = "user".into();
        theme.project_writes = false;
        let defs = vec![theme];
        let body = json!({ "plan": "dark" });
        let body = body.as_object().cloned().unwrap_or_default();
        for writer in [Writer::User, Writer::Backend, Writer::Token] {
            let err = check_all(&body, &defs, writer).err().map(|e| e.status().as_u16());
            assert_eq!(err, Some(422), "{writer:?}");
        }
        assert_eq!(check_all(&body, &defs, Writer::Admin).map(|w| w.len()).ok(), Some(1));
    }
}
