//! The statements prepared on one connection: by SQL text and parameter types, at most [`MAX`], the
//! least recently used one goes (its `Close` is written in front of the next `Parse`). The types are
//! part of the key: the same text with a `text` parameter and with an `int4` one are two statements
//! (`data->>$1` reads a key, or an element of an array).
//!
//! A prepared statement can go bad: after DDL Postgres answers `0A000` ("cached plan must not change
//! result type"), and after a function ran `DEALLOCATE ALL`, `26000`. Then every statement of the
//! connection is forgotten ([`Prepared::forget`]) and the request is sent once more: nothing was
//! committed, so that is safe for writes too ([`goes_bad`]).

use std::collections::HashMap;

/// Prepared statements per connection (`docs/data-api.md` section 6).
pub const MAX: usize = 64;

/// The SQLSTATEs of a prepared statement that went bad.
pub fn goes_bad(code: &str) -> bool {
    code == "0A000" || code == "26000"
}

/// What the next request needs on this connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Use {
    pub name: String,
    /// It is not prepared yet: `Parse` it.
    pub prepare: bool,
    /// The statement that makes room for it: `Close` it first.
    pub close: Option<String>,
}

#[derive(Debug, Default)]
pub struct Prepared {
    by_sql: HashMap<String, (String, u64)>,
    /// A counter for names and for recency.
    tick: u64,
}

impl Prepared {
    /// The statement for `sql` with parameters of `types`, prepared or to be prepared. Until
    /// [`Self::failed`] or [`Self::forget`] it counts as prepared.
    pub fn take(&mut self, sql: &str, types: &[u32]) -> Use {
        self.tick += 1;
        let tick = self.tick;
        let key = key(sql, types);
        if let Some((name, used)) = self.by_sql.get_mut(&key) {
            *used = tick;
            return Use { name: name.clone(), prepare: false, close: None };
        }
        let close = if self.by_sql.len() >= MAX {
            let oldest = self.by_sql.iter().min_by_key(|(_, (_, used))| *used).map(|(sql, _)| sql.clone());
            oldest.and_then(|sql| self.by_sql.remove(&sql)).map(|(name, _)| name)
        } else {
            None
        };
        let name = format!("q{tick}");
        self.by_sql.insert(key, (name.clone(), tick));
        Use { name, prepare: true, close }
    }

    /// The `Parse` of `sql` with `types` did not complete (an error came before it): it is not
    /// prepared.
    pub fn failed(&mut self, sql: &str, types: &[u32]) {
        self.by_sql.remove(&key(sql, types));
    }

    /// Every statement is forgotten (one went bad, or the state is unknown).
    pub fn forget(&mut self) {
        self.by_sql.clear();
    }

    pub fn len(&self) -> usize {
        self.by_sql.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_sql.is_empty()
    }
}

/// The types, then the text: `25,23\nSELECT …`.
fn key(sql: &str, types: &[u32]) -> String {
    let mut k = String::with_capacity(sql.len() + types.len() * 5 + 1);
    for (i, t) in types.iter().enumerate() {
        if i > 0 {
            k.push(',');
        }
        k.push_str(&t.to_string());
    }
    k.push('\n');
    k.push_str(sql);
    k
}

#[cfg(test)]
mod tests {
    use super::{MAX, Prepared, goes_bad};

    #[test]
    fn a_statement_is_prepared_once_and_the_least_used_goes() {
        let mut p = Prepared::default();
        let first = p.take("SELECT 0", &[]);
        assert!(first.prepare && first.close.is_none());
        let again = p.take("SELECT 0", &[]);
        assert_eq!((again.prepare, again.name.as_str()), (false, first.name.as_str()));
        let mut names = Vec::new();
        for i in 1..MAX {
            let u = p.take(&format!("SELECT {i}"), &[]);
            assert!(u.close.is_none());
            names.push(u.name);
        }
        assert_eq!(p.len(), MAX);
        // "SELECT 0" is used again, so "SELECT 1" is now the least recently used.
        p.take("SELECT 0", &[]);
        let next = p.take("SELECT new", &[]);
        assert!(next.prepare);
        assert_eq!(next.close.as_ref(), names.first());
        assert_eq!(p.len(), MAX);
        assert!(!p.take("SELECT 0", &[]).prepare, "the one used last stayed");
        assert!(p.take("SELECT 1", &[]).prepare, "the one that went is prepared again");
    }

    #[test]
    fn a_failed_parse_and_a_bad_statement_are_forgotten() {
        let mut p = Prepared::default();
        p.take("SELECT bad", &[]);
        p.failed("SELECT bad", &[]);
        assert!(p.take("SELECT bad", &[]).prepare);
        p.take("SELECT 1", &[]);
        p.forget();
        assert!(p.is_empty());
        assert!(goes_bad("0A000") && goes_bad("26000") && !goes_bad("42501"));
    }

    #[test]
    fn the_same_text_with_other_types_is_another_statement() {
        let mut p = Prepared::default();
        let text = p.take("SELECT d->>$1 FROM t", &[25]);
        let int = p.take("SELECT d->>$1 FROM t", &[23]);
        assert!(text.prepare && int.prepare && text.name != int.name);
        assert!(!p.take("SELECT d->>$1 FROM t", &[23]).prepare);
        p.failed("SELECT d->>$1 FROM t", &[23]);
        assert!(!p.take("SELECT d->>$1 FROM t", &[25]).prepare, "the other one stays");
    }
}
