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
}

/// What stands in front of the number in the statement's error.
const NOT_ONE: &str = "PGRST116: The result contains ";

impl Expected {
    pub fn is_any(self) -> bool {
        self == Self::default()
    }

    /// The refusal of `rows` rows, unless they are what was expected.
    pub fn refusal(self, rows: u64) -> Option<PlanError> {
        (self.one && rows != 1).then(|| PlanError {
            status: 406,
            code: "PGRST116",
            message: "Cannot coerce the result to a single JSON object".to_owned(),
            details: Some(serde_json::Value::String(format!("The result contains {rows} rows"))),
            hint: None,
        })
    }

    /// The same, when the statement ended in the error of [`Writer::unless`].
    pub fn refused(self, e: &ServerError) -> Option<PlanError> {
        let (_, rest) = e.message.split_once(NOT_ONE).filter(|_| e.code == "42704")?;
        self.refusal(rest.split(' ').next()?.parse::<u64>().ok()?)
    }
}

impl Writer<'_, '_> {
    /// What stands in front of a statement's answer: no row, but the error when the number of rows is not one that
    /// is `expected`. `n` counts them.
    pub(super) fn unless(&self, expected: Expected, n: &str) -> String {
        if !expected.one {
            return String::new();
        }
        format!(
            "SELECT pg_catalog.current_setting(pg_catalog.concat('{NOT_ONE}', n.n, ' rows'))::pg_catalog.int8 AS total, \
             NULL::pg_catalog.json AS j FROM (SELECT {n}) n WHERE n.n <> 1 UNION ALL "
        )
    }
}

#[cfg(test)]
mod tests {
    use super::Expected;
    use crate::wire::ServerError;

    #[test]
    fn the_statements_error_says_how_many_rows_there_were() {
        let refused = |one: bool, code: &str, message: &str| {
            let e = ServerError { code: code.to_owned(), message: message.to_owned(), ..ServerError::default() };
            Expected { one }.refused(&e).map(|e| (e.status, e.code, e.details))
        };
        let three = Some((406, "PGRST116", Some("The result contains 3 rows".into())));
        let said = "unrecognized configuration parameter \"PGRST116: The result contains 3 rows\"";
        assert_eq!(refused(true, "42704", said), three);
        let said = "nicht erkannter Konfigurationsparameter \u{bb}PGRST116: The result contains 3 rows\u{ab}";
        assert_eq!(refused(true, "42704", said), three, "in the server's language");
        assert_eq!(refused(true, "42704", "type \"nope\" does not exist"), None, "another error of that code");
        assert_eq!(refused(true, "P0001", said), None, "the project's own words");
        assert_eq!(refused(false, "42704", said), None, "nobody asked");
    }
}
