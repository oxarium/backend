//! What a caller is told of a database error (`docs/data-api.md` "Errors").
//!
//! A policy, a view or a function can read rows that the caller may not, and an error's sentence can quote
//! their values: `invalid input syntax for type integer: "…"`. So for `anon` and `authenticated`:
//!
//! - **Before anything stored is read** ([`ServerError::early`]) an error can quote only what the request
//!   brought and names of the schema. Its sentence goes out as it is: the answer to a filter with a bad value.
//! - **From then on** its sentence goes out as far as it is known here, without the value it quotes. A
//!   constraint's is built from the names that the error carries. Of any other the caller gets the name of the
//!   condition (`undefined table`), so a sentence that is not known here shows nothing.
//! - `details` and `hint` go to `service_role` only, as the whole sentence does.
//!
//! What the project's own code raises (`P0001`, or a code that is not one of Postgres') are its author's
//! words: they go out unchanged, with `details` and `hint`.

use std::borrow::Cow;

use crate::plan::Role;
use crate::wire::ServerError;

/// What the answer says of an error, beside its code.
#[derive(Debug, PartialEq, Eq)]
pub struct Told<'e> {
    pub message: Cow<'e, str>,
    pub details: Option<&'e str>,
    pub hint: Option<&'e str>,
}

pub fn told(e: &ServerError, role: Role) -> Told<'_> {
    let whole = Cow::Borrowed(e.message.as_str());
    if role == Role::Service || is_own(&e.code) {
        return Told { message: whole, details: e.detail.as_deref(), hint: e.hint.as_deref() };
    }
    Told { message: if e.early { whole } else { sentence(e) }, details: None, hint: None }
}

/// Postgres 18's codes with the names of their conditions, as in its `errcodes.txt`: `code name` on each line.
const CONDITIONS: &str = include_str!("conditions.txt");

/// Whether a code was made by the project's own code: a plain `RAISE`, or a class that Postgres does not have.
fn is_own(code: &str) -> bool {
    let of_postgres = |class: &str| CONDITIONS.lines().any(|l| l.starts_with(class));
    code == "P0001" || code.get(..2).is_some_and(|class| !of_postgres(class))
}

/// The name of a code's condition, or of its class.
fn condition(code: &str) -> String {
    let find = |code: &str| CONDITIONS.lines().find_map(|l| l.strip_prefix(code)?.strip_prefix(' '));
    let of_class = || find(&format!("{}000", code.get(..2)?));
    find(code).or_else(of_class).unwrap_or("database_error").replace('_', " ")
}

/// What is said of an error that may quote a stored value.
fn sentence(e: &ServerError) -> Cow<'_, str> {
    if let Some(s) = constraint(e) {
        return s.into();
    }
    known(&e.code, &e.message).unwrap_or_else(|| condition(&e.code).into())
}

/// The sentence of a constraint that was violated, in Postgres' words, from the names the error carries.
fn constraint(e: &ServerError) -> Option<String> {
    let name = e.constraint.as_deref();
    Some(match (e.code.as_str(), e.table.as_deref(), e.data_type.as_deref()) {
        ("23505", ..) => format!("duplicate key value violates unique constraint \"{}\"", name?),
        ("23P01", ..) => format!("conflicting key value violates exclusion constraint \"{}\"", name?),
        ("23503" | "23001", Some(table), _) => {
            // The table that is referred to stands in the sentence only.
            let what = if e.code == "23001" { "RESTRICT setting of foreign key" } else { "foreign key" };
            let end = format!("\" violates {what} constraint \"{}\" on table \"{table}\"", name?);
            let start = "update or delete on table \"";
            match e.message.strip_prefix(start).and_then(|m| m.strip_suffix(end.as_str())) {
                Some(to) => format!("{start}{to}{end}"),
                None if e.code == "23503" => {
                    format!("insert or update on table \"{table}\" violates foreign key constraint \"{}\"", name?)
                }
                None => return None,
            }
        }
        ("23502", Some(table), _) => {
            let column = e.column.as_deref()?;
            format!("null value in column \"{column}\" of relation \"{table}\" violates not-null constraint")
        }
        ("23502", None, Some(domain)) => format!("domain {domain} does not allow null values"),
        ("23514", Some(table), _) => match name {
            Some(name) => format!("new row for relation \"{table}\" violates check constraint \"{name}\""),
            None => [
                format!("new row for relation \"{table}\" violates partition constraint"),
                format!("no partition of relation \"{table}\" found for row"),
            ]
            .into_iter()
            .find(|s| *s == e.message)?,
        },
        ("23514", None, Some(domain)) => format!("value for domain {domain} violates check constraint \"{}\"", name?),
        _ => return None,
    })
}

/// Sentences that quote nothing.
const PLAIN: &[(&str, &str)] = &[
    ("21000", "more than one row returned by a subquery used as an expression"),
    ("21000", "ON CONFLICT DO UPDATE command cannot affect row a second time"),
    ("22003", "smallint out of range"),
    ("22003", "integer out of range"),
    ("22003", "bigint out of range"),
    ("22003", "numeric field overflow"),
    ("22003", "value overflows numeric format"),
    ("22003", "value out of range: overflow"),
    ("22003", "value out of range: underflow"),
    ("22008", "date out of range"),
    ("22008", "timestamp out of range"),
    ("22008", "interval out of range"),
    ("22012", "division by zero"),
    ("22025", "LIKE pattern must not end with escape character"),
    ("22P02", "expected JSON array"),
    ("22P02", "invalid input syntax for type json"),
    ("22P05", "unsupported Unicode escape sequence"),
    ("2F005", "control reached end of function without RETURN"),
    ("40P01", "deadlock detected"),
    ("54000", crate::plan::EMBED_TOO_LARGE_SAYS),
    ("54001", "stack depth limit exceeded"),
    ("P0002", "query returned no rows"),
    ("P0003", "query returned more than one row"),
];

/// Sentences that name what is in the schema, or Postgres' own words, and no value: how they begin and end.
const NAMES: &[(&str, &str, &str)] = &[
    ("22001", "value too long for type character", ")"),
    ("25006", "cannot execute ", " in a read-only transaction"),
    ("40001", "could not serialize access due to ", ""),
    ("42501", "permission denied for ", ""),
    ("42501", "permission denied to ", ""),
    ("42501", "must be owner of ", ""),
    ("42501", "new row violates row-level security policy ", "\""),
    ("42501", "target row violates row-level security policy ", "\""),
    ("42P17", "infinite recursion detected in ", "\""),
    ("44000", "new row violates check option for view \"", "\""),
    ("55P03", "canceling statement due to ", ""),
    ("55P03", "could not obtain lock on row in relation \"", "\""),
    ("57014", "canceling statement due to ", ""),
];

/// Sentences that end with a value, after a colon: how they begin.
const BEFORE: &[(&str, &str)] = &[
    ("22007", "invalid input syntax for type "),
    ("22008", "date field value out of range"),
    ("22008", "date out of range"),
    ("22008", "date/time field value out of range"),
    ("22008", "time field value out of range"),
    ("22008", "timestamp out of range"),
    ("22009", "time zone displacement out of range"),
    ("22015", "interval field value out of range"),
    ("22021", "invalid byte sequence for encoding "),
    ("22P02", "invalid input syntax for type "),
    ("22P02", "invalid input value for enum "),
    ("22P02", "malformed array literal"),
    ("22P02", "malformed multirange literal"),
    ("22P02", "malformed range literal"),
    ("22P02", "malformed record literal"),
    ("42601", "no operand in tsquery"),
    ("42601", "syntax error in tsquery"),
];

/// Sentences with a value inside: what stands before it, what behind it, and what is said for both.
const AROUND: &[(&str, &str, &str, &str)] = &[
    ("22003", "value \"", "\" is out of range for type ", "value is out of range for type "),
    ("22003", "\"", "\" is out of range for type ", "value is out of range for type "),
    ("22023", "time zone \"", "\" not recognized", "time zone not recognized"),
];

/// A sentence of Postgres that is known, without the value it quotes.
fn known<'m>(code: &str, message: &'m str) -> Option<Cow<'m, str>> {
    let plain = PLAIN.iter().any(|(c, says)| *c == code && *says == message);
    let names = NAMES
        .iter()
        .any(|(c, start, end)| *c == code && message.strip_prefix(start).is_some_and(|rest| rest.ends_with(end)));
    if plain || names {
        return Some(message.into());
    }
    if let Some((before, _)) = message.split_once(": ")
        && BEFORE.iter().any(|(c, start)| *c == code && before.starts_with(start))
    {
        return Some(before.into());
    }
    AROUND.iter().find_map(|(c, before, behind, says)| {
        // The last one is Postgres' own, whatever the value has in it.
        let (_, rest) = message.strip_prefix(before)?.rsplit_once(behind)?;
        (*c == code && !rest.contains('"')).then(|| format!("{says}{rest}").into())
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{CONDITIONS, Told, condition, is_own, told};
    use crate::plan::Role;
    use crate::wire::ServerError;

    fn error(code: &str, message: &str) -> ServerError {
        ServerError {
            severity: "ERROR".into(),
            code: code.into(),
            message: message.into(),
            detail: Some("Key (email)=(secret) already exists.".into()),
            hint: Some("secret".into()),
            ..ServerError::default()
        }
    }

    /// What `anon` is told of an error that came while the statement ran.
    fn says(code: &str, message: &str) -> String {
        let e = error(code, message);
        let Told { message, details, hint } = told(&e, Role::Anon);
        assert_eq!((details, hint), (None, None));
        assert_eq!(told(&e, Role::Authenticated).message, message);
        message.into_owned()
    }

    #[test]
    fn a_value_is_left_out_of_what_is_known() {
        for (code, message, says_only) in [
            ("22P02", "invalid input syntax for type integer: \"secret\"", "invalid input syntax for type integer"),
            ("22P02", "invalid input syntax for type uuid: \"a: \"b\"\"", "invalid input syntax for type uuid"),
            ("22007", "invalid input syntax for type date: \"secret\"", "invalid input syntax for type date"),
            ("22P02", "invalid input value for enum api.mood: \"secret\"", "invalid input value for enum api.mood"),
            ("22P02", "malformed array literal: \"secret\"", "malformed array literal"),
            ("22003", "value \"99\" is out of range for type integer", "value is out of range for type integer"),
            ("22003", "\"1e999\" is out of range for type real", "value is out of range for type real"),
            ("22003", "value \"9\" is out of range for type \"secret\"", "numeric value out of range"),
            (
                "22003",
                "value \"1\" is out of range for type secret\" is out of range for type bigint",
                "value is out of range for type bigint",
            ),
            ("22008", "date/time field value out of range: \"2024-13-01\"", "date/time field value out of range"),
            ("22008", "date field value out of range: 2024-13-01", "date field value out of range"),
            (
                "22021",
                "invalid byte sequence for encoding \"UTF8\": 0x00",
                "invalid byte sequence for encoding \"UTF8\"",
            ),
            ("22023", "time zone \"secret\" not recognized", "time zone not recognized"),
            ("42601", "syntax error in tsquery: \"secret &\"", "syntax error in tsquery"),
        ] {
            assert_eq!(says(code, message), says_only);
        }
    }

    #[test]
    fn a_sentence_that_quotes_no_value_is_told_whole() {
        for (code, message) in [
            ("22012", "division by zero"),
            ("22003", "integer out of range"),
            ("22001", "value too long for type character varying(5)"),
            ("25006", "cannot execute INSERT in a read-only transaction"),
            ("42501", "permission denied for table notes"),
            ("42501", "new row violates row-level security policy \"only mine\" for table \"notes\""),
            ("57014", "canceling statement due to statement timeout"),
            ("54000", crate::plan::EMBED_TOO_LARGE_SAYS),
        ] {
            assert_eq!(says(code, message), message);
        }
    }

    #[test]
    fn what_is_not_known_is_told_by_its_condition() {
        for (code, message, says_only) in [
            ("42P01", "relation \"secret\" does not exist", "undefined table"),
            ("42703", "column \"secret\" does not exist", "undefined column"),
            ("42601", "syntax error at or near \"secret\"", "syntax error"),
            ("22P02", "secret", "invalid text representation"),
            ("22P02", "invalid input syntax for type secret", "invalid text representation"),
            // The same words under another code.
            ("22000", "invalid input syntax for type integer: \"secret\"", "data exception"),
            ("23505", "secret", "unique violation"),
            ("P0004", "secret", "assert failure"),
            ("XX000", "secret", "internal error"),
            // A code that Postgres does not have in a class that it has, and one of another server's.
            ("42XYZ", "secret", "syntax error or access rule violation"),
            ("10XYZ", "secret", "database error"),
            ("", "secret", "database error"),
            ("4", "secret", "database error"),
            ("4\u{e9}", "secret", "database error"),
        ] {
            assert_eq!(says(code, message), says_only, "{code}");
        }
    }

    #[test]
    fn a_constraint_is_told_by_its_names() {
        let with = |code: &str, message: &str, names: [Option<&str>; 4]| {
            let [table, column, data_type, constraint] = names.map(|n| n.map(str::to_owned));
            let e = ServerError { table, column, data_type, constraint, ..error(code, message) };
            told(&e, Role::Anon).message.into_owned()
        };
        let (t, c, n) = (Some("notes"), Some("author"), Some("notes_key"));
        for (code, message, names) in [
            ("23505", "duplicate key value violates unique constraint \"notes_key\"", [t, None, None, n]),
            ("23P01", "conflicting key value violates exclusion constraint \"notes_key\"", [t, None, None, n]),
            (
                "23503",
                "insert or update on table \"notes\" violates foreign key constraint \"notes_key\"",
                [t, None, None, n],
            ),
            (
                "23503",
                "update or delete on table \"authors\" violates foreign key constraint \"notes_key\" on table \"notes\"",
                [t, None, None, n],
            ),
            (
                "23001",
                "update or delete on table \"authors\" violates RESTRICT setting of foreign key constraint \"notes_key\" on table \"notes\"",
                [t, None, None, n],
            ),
            (
                "23502",
                "null value in column \"author\" of relation \"notes\" violates not-null constraint",
                [t, c, None, None],
            ),
            ("23502", "domain email does not allow null values", [None, None, Some("email"), None]),
            ("23514", "new row for relation \"notes\" violates check constraint \"notes_key\"", [t, None, None, n]),
            ("23514", "value for domain email violates check constraint \"notes_key\"", [None, None, Some("email"), n]),
            ("23514", "new row for relation \"notes\" violates partition constraint", [t, None, None, None]),
            ("23514", "no partition of relation \"notes\" found for row", [t, None, None, None]),
        ] {
            assert_eq!(with(code, message, names), message);
            if code != "23514" || names[3].is_some() {
                assert!(!with(code, "secret", names).contains("secret"), "never the sentence that came: {code}");
            }
        }
        assert_eq!(with("23514", "secret", [t, None, None, None]), "check violation");
        assert_eq!(with("23503", "secret", [None, None, None, n]), "foreign key violation");
    }

    #[test]
    fn who_and_when_decide() {
        let e = error("22P02", "invalid input syntax for type uuid: \"undefined\"");
        let whole = Told { message: (&*e.message).into(), details: e.detail.as_deref(), hint: e.hint.as_deref() };
        assert_eq!(told(&e, Role::Service), whole);
        // It came before anything stored was read.
        let early = ServerError { early: true, ..e.clone() };
        assert_eq!(told(&early, Role::Anon), Told { message: (&*e.message).into(), details: None, hint: None });
        // The project's own words, whoever asks.
        for code in ["P0001", "PT402", "45000", "OX001"] {
            let own = ServerError { code: code.into(), ..e.clone() };
            assert_eq!(told(&own, Role::Anon), whole, "{code}");
        }
    }

    #[test]
    fn every_condition_has_a_code_and_a_name() {
        assert_eq!(CONDITIONS.lines().count(), 263);
        for line in CONDITIONS.lines() {
            let (code, name) = line.split_once(' ').unwrap();
            assert!(code.len() == 5 && !name.is_empty(), "{line}");
            assert_eq!(is_own(code), code == "P0001", "{line}");
            assert_eq!(condition(code), name.replace('_', " "));
        }
    }
}
