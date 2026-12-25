//! How many rows a request takes (`docs/data-api.md` section 5). A write or a call that has another number of
//! them ends in an error inside its statement, so nothing of it stays, the work of its triggers included.
//!
//! The error is the one that Postgres has for a setting that is not there, and the setting's name says what is
//! the matter. So it needs no function in the project's database, and no value of a row can be taken for it.

use super::*;
use crate::wire::ServerError;

/// The number of rows that a request takes. By default any.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Expected {
    /// One object was asked for (`Accept: application/vnd.pgrst.object+json`): exactly one row.
    pub one: bool,
    /// `Prefer: handling=strict, max-affected=…`: no more than so many.
    pub at_most: Option<i64>,
}

/// What stands in front of the number in the statement's error.
const NOT_ONE: &str = "PGRST116: The result contains ";
const TOO_MANY: &str = "PGRST124: The query affects ";

impl Expected {
    pub fn is_any(self) -> bool {
        self == Self::default()
    }

    /// The refusal of `rows` rows, unless they are what was expected.
    pub fn refusal(self, rows: u64) -> Option<PlanError> {
        let (status, code, message, details) = if self.one && rows != 1 {
            let details = format!("The result contains {rows} rows");
            (406, "PGRST116", "Cannot coerce the result to a single JSON object", details)
        } else if self.at_most.is_some_and(|most| i64::try_from(rows).unwrap_or(i64::MAX) > most) {
            let details = format!("The query affects {rows} rows");
            (400, "PGRST124", "Query result exceeds max-affected preference constraint", details)
        } else {
            return None;
        };
        let details = Some(serde_json::Value::String(details));
        Some(PlanError { status, code, message: message.to_owned(), details, hint: None })
    }

    /// The same, when the statement ended in the error of [`Writer::unless`].
    pub fn refused(self, e: &ServerError) -> Option<PlanError> {
        if e.code != "42704" {
            return None;
        }
        let (_, rest) = e.message.split_once(NOT_ONE).or_else(|| e.message.split_once(TOO_MANY))?;
        self.refusal(rest.split(' ').next()?.parse().ok()?)
    }
}

impl Writer<'_, '_> {
    /// What stands in front of a statement's answer: no row, but the error when the number of rows is not one that
    /// is `expected`. `n` counts them.
    pub(super) fn unless(&mut self, expected: Expected, n: &str) -> String {
        let refuse = |said: &str, when: &str| {
            format!(
                "SELECT pg_catalog.current_setting(pg_catalog.concat('{said}', n.n, ' rows'))::pg_catalog.int8 \
                 AS total, NULL::pg_catalog.json AS j FROM (SELECT {n}) n WHERE {when} UNION ALL "
            )
        };
        let mut guard = String::new();
        if expected.one {
            guard.push_str(&refuse(NOT_ONE, "n.n <> 1"));
        }
        if let Some(most) = expected.at_most {
            let most = self.param(most.to_string(), oid::INT8);
            guard.push_str(&refuse(TOO_MANY, &format!("n.n > {most}")));
        }
        guard
    }
}

#[cfg(test)]
mod tests {
    use super::Expected;
    use crate::wire::ServerError;

    const ONE: Expected = Expected { one: true, at_most: None };
    const TWO: Expected = Expected { one: false, at_most: Some(2) };

    #[test]
    fn the_number_of_rows_is_looked_at() {
        let code = |e: Expected, rows| e.refusal(rows).map(|e| (e.status, e.code));
        assert_eq!([0, 1, 2].map(|n| code(ONE, n)), [Some((406, "PGRST116")), None, Some((406, "PGRST116"))]);
        assert_eq!([0, 2, 3].map(|n| code(TWO, n)), [None, None, Some((400, "PGRST124"))]);
        let both = Expected { at_most: Some(0), ..ONE };
        assert_eq!([0, 1, 9].map(|n| code(both, n).map(|c| c.0)), [Some(406), Some(400), Some(406)]);
        assert_eq!(code(Expected { at_most: Some(-1), ..TWO }, 0), Some((400, "PGRST124")));
        assert_eq!(code(Expected::default(), 7), None);
    }

    #[test]
    fn the_statements_error_says_how_many_rows_there_were() {
        let refused = |expected: Expected, code: &str, message: &str| {
            let e = ServerError { code: code.to_owned(), message: message.to_owned(), ..ServerError::default() };
            expected.refused(&e).map(|e| (e.status, e.code, e.details))
        };
        let three = Some((406, "PGRST116", Some("The result contains 3 rows".into())));
        let said = "unrecognized configuration parameter \"PGRST116: The result contains 3 rows\"";
        assert_eq!(refused(ONE, "42704", said), three);
        let said = "nicht erkannter Konfigurationsparameter \u{bb}PGRST116: The result contains 3 rows\u{ab}";
        assert_eq!(refused(ONE, "42704", said), three, "in the server's language");
        assert_eq!(refused(ONE, "42704", "type \"nope\" does not exist"), None, "another error of that code");
        assert_eq!(refused(ONE, "P0001", said), None, "the project's own words");
        assert_eq!(refused(Expected::default(), "42704", said), None, "nobody asked");
        let said = "unrecognized configuration parameter \"PGRST124: The query affects 3 rows\"";
        let three = Some((400, "PGRST124", Some("The query affects 3 rows".into())));
        assert_eq!(refused(TWO, "42704", said), three);
    }
}
