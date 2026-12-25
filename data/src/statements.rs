//! The statements prepared on one connection: by SQL text and parameter types, at most [`MAX`], the
//! least recently used one goes (its `Close` is written in front of the next `Parse`). The types are
//! part of the key: the same text with a `text` parameter and with an `int4` one are two statements
//! (`data->>$1` reads a key, or an element of an array).
//!
//! What is kept of a statement is its SHA-256, not its text: a connection holds a few KiB for them all,
//! whatever was asked for. Nobody can find two texts of one hash, so one never runs in place of another.
//! A text longer than [`KEPT_MAX`] is the unnamed statement, parsed each time: Postgres drops it with the
//! query that clears the session, where a prepared one would keep its text and plan there too.
//!
//! A prepared statement can go bad: after DDL Postgres answers `0A000` ("cached plan must not change
//! result type"), and after a function ran `DEALLOCATE ALL`, `26000`. Then every statement of the
//! connection is forgotten ([`Prepared::forget`]) and the request is sent once more: nothing was
//! committed, so that is safe for writes too ([`goes_bad`]).

use std::collections::HashMap;

use ring::digest::{Context, SHA256};

/// Prepared statements per connection (`docs/data-api.md` section 6).
pub const MAX: usize = 64;
/// The longest text of a statement that stays prepared. (A page of 20 columns with two embeds has 2 KiB.)
pub const KEPT_MAX: usize = 8 << 10;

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

/// SHA-256 of a statement's types and text.
type Key = [u8; 32];

pub struct Prepared {
    /// What every name begins with ([`crate::pipeline::Own`]).
    tag: String,
    /// The number in each one's name, and when it was used last.
    kept: HashMap<Key, (u64, u64)>,
    /// A counter for names and for recency.
    tick: u64,
}

impl Prepared {
    pub fn new(tag: &str) -> Self {
        Self { tag: tag.to_owned(), kept: HashMap::new(), tick: 0 }
    }

    /// The statement for `sql` with parameters of `types`, prepared or to be prepared. Until
    /// [`Self::failed`] or [`Self::forget`] it counts as prepared.
    pub fn take(&mut self, sql: &str, types: &[u32]) -> Use {
        if sql.len() > KEPT_MAX {
            return Use { name: String::new(), prepare: true, close: None };
        }
        self.tick += 1;
        let tick = self.tick;
        let key = key(sql, types);
        if let Some((name, used)) = self.kept.get_mut(&key) {
            *used = tick;
            return Use { name: named(&self.tag, *name), prepare: false, close: None };
        }
        let close = if self.kept.len() >= MAX {
            let oldest = self.kept.iter().min_by_key(|(_, (_, used))| *used).map(|(key, _)| *key);
            oldest.and_then(|key| self.kept.remove(&key)).map(|(name, _)| named(&self.tag, name))
        } else {
            None
        };
        self.kept.insert(key, (tick, tick));
        Use { name: named(&self.tag, tick), prepare: true, close }
    }

    /// The `Parse` of `sql` with `types` did not complete (an error came before it): it is not
    /// prepared.
    pub fn failed(&mut self, sql: &str, types: &[u32]) {
        self.kept.remove(&key(sql, types));
    }

    /// Every statement is forgotten (one went bad, or the state is unknown).
    pub fn forget(&mut self) {
        self.kept.clear();
    }

    pub fn len(&self) -> usize {
        self.kept.len()
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }
}

fn named(tag: &str, number: u64) -> String {
    format!("{tag}{number}")
}

/// How many types, the types, then the text.
fn key(sql: &str, types: &[u32]) -> Key {
    let mut hash = Context::new(&SHA256);
    hash.update(&(types.len() as u64).to_be_bytes());
    for t in types {
        hash.update(&t.to_be_bytes());
    }
    hash.update(sql.as_bytes());
    let mut key = Key::default();
    key.copy_from_slice(hash.finish().as_ref());
    key
}

#[cfg(test)]
mod tests {
    use super::{KEPT_MAX, MAX, Prepared, goes_bad};

    #[test]
    fn a_statement_is_prepared_once_and_the_least_used_goes() {
        let mut p = Prepared::new("q");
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
    fn a_long_statement_is_not_kept() {
        let mut p = Prepared::new("q");
        let short = p.take("SELECT 1", &[]);
        let long = format!("SELECT '{}'", "x".repeat(KEPT_MAX));
        for _ in 0..2 {
            let u = p.take(&long, &[]);
            assert_eq!((u.name.as_str(), u.prepare, u.close), ("", true, None), "unnamed, parsed each time");
        }
        assert_eq!(p.len(), 1);
        p.failed(&long, &[]);
        assert_eq!(p.take("SELECT 1", &[]).name, short.name, "the others stay");
    }

    #[test]
    fn a_failed_parse_and_a_bad_statement_are_forgotten() {
        let mut p = Prepared::new("q");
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
        let mut p = Prepared::new("q");
        let text = p.take("SELECT d->>$1 FROM t", &[25]);
        let int = p.take("SELECT d->>$1 FROM t", &[23]);
        assert!(text.prepare && int.prepare && text.name != int.name);
        assert!(!p.take("SELECT d->>$1 FROM t", &[23]).prepare);
        p.failed("SELECT d->>$1 FROM t", &[23]);
        assert!(!p.take("SELECT d->>$1 FROM t", &[25]).prepare, "the other one stays");
        let none = p.take("SELECT 1", &[]);
        assert!(p.take("SELECT 1", &[0]).name != none.name, "a type left open counts too");
    }
}
