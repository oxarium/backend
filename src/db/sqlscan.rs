//! A small SQL scanner for platform migrations (compute.md "Migrations
//! (DB-04)"): splits a file into statements and finds the destructive ones,
//! and the ones that hold a lock long enough to stall a live app (warnings).
//!
//! It tokenises only as far as needed: comments, string literals (plain,
//! `E''`, dollar-quoted) and quoted identifiers are skipped, so a keyword
//! inside any of them is never mistaken for a statement. Code inside a
//! dollar-quoted body (`DO $$ … $$`, functions) is therefore not inspected.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// First line of a file that must not run inside a transaction.
pub const NO_TRANSACTION: &str = "-- oxarium: no-transaction";
/// Characters of a statement kept in a finding.
const STATEMENT_CHARS: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// 1-based line of the statement's first token.
    pub line: u32,
    /// The statement without its terminating `;`.
    pub text: String,
    /// Unquoted words in upper case, a space before each and, inside parentheses, a `(`; a quoted identifier is `"`, a
    /// literal `'`, a comma `,`. One text: a string of its own for every word would take 40 times the statement.
    words: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Drop,
    AlterColumnType,
    Rename,
    Truncate,
    DeleteWithoutWhere,
    UpdateWithoutWhere,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub line: u32,
    pub kind: FindingKind,
    /// Start of the statement.
    pub statement: String,
}

/// A statement that may block reads or writes of a live table for longer
/// than a moment (warnings, never approvals; #28).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HazardKind {
    /// `CREATE INDEX`, `REINDEX`, `ADD PRIMARY KEY` / `UNIQUE` without
    /// `CONCURRENTLY` on an existing table.
    IndexWithoutConcurrently,
    /// `ADD CONSTRAINT … FOREIGN KEY` / `CHECK` without `NOT VALID`.
    ConstraintWithoutNotValid,
    /// `ALTER COLUMN … SET NOT NULL`.
    SetNotNull,
    /// `ADD COLUMN` with a volatile default, a serial, an identity or a
    /// stored generated column: the table is rewritten.
    VolatileDefault,
    /// `VACUUM FULL`, `CLUSTER`.
    TableRewrite,
    /// `LOCK TABLE`.
    LockTable,
}

impl HazardKind {
    /// The online form to use instead.
    pub fn suggestion(self) -> &'static str {
        match self {
            Self::IndexWithoutConcurrently => {
                "Build the index with CREATE INDEX CONCURRENTLY (REINDEX ... CONCURRENTLY) in its own file \
                 whose first line is `-- oxarium: no-transaction`; for a primary key or unique constraint, \
                 build the unique index that way and then ADD CONSTRAINT ... USING INDEX."
            }
            Self::ConstraintWithoutNotValid => {
                "Add the constraint with NOT VALID, then run ALTER TABLE ... VALIDATE CONSTRAINT separately: \
                 the validating scan then does not block writes."
            }
            Self::SetNotNull => {
                "Add CHECK (column IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT it, then SET NOT NULL (Postgres \
                 uses the valid check and skips the scan) and drop the check."
            }
            Self::VolatileDefault => {
                "Add the column without that default, set the default with ALTER COLUMN ... SET DEFAULT, and \
                 fill existing rows in batches: otherwise the whole table is rewritten under an exclusive lock."
            }
            Self::TableRewrite => {
                "VACUUM FULL and CLUSTER rewrite the table under an exclusive lock; use plain VACUUM, or run \
                 the rewrite in a maintenance window outside a deployment."
            }
            Self::LockTable => {
                "An explicit LOCK TABLE blocks the table until the migration ends: drop it, or keep the file \
                 short and set a lock_timeout."
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Warning {
    pub line: u32,
    pub kind: HazardKind,
    /// Start of the statement.
    pub statement: String,
    /// The online form to use instead.
    pub suggestion: String,
}

/// `true` unless the file opts out with [`NO_TRANSACTION`] on its first line.
pub fn transactional(sql: &str) -> bool {
    sql.lines().next().map(str::trim) != Some(NO_TRANSACTION)
}

fn is_word_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

fn note(words: &mut String, word: &str, depth: u32) {
    words.push_str(if depth == 0 { " " } else { " (" });
    words.push_str(word);
}

/// The statements of a text, one after the other ([`split`]).
pub struct Statements {
    chars: Vec<char>,
    /// The next character, and its line.
    at: usize,
    line: u32,
}

/// Splits `sql` into its statements (empty ones are left out). One at a time: 1 MiB may have more than 100,000 of them,
/// which together take many times its length.
pub fn split(sql: &str) -> Statements {
    Statements { chars: sql.chars().collect(), at: 0, line: 1 }
}

impl Iterator for Statements {
    type Item = Statement;

    fn next(&mut self) -> Option<Statement> {
        let chars = &self.chars;
        let (mut i, mut line) = (self.at, self.line);
        // The statement being read.
        let mut start: Option<(usize, u32)> = None;
        let mut words = String::new();
        let mut depth = 0u32;

        while i < chars.len() {
            let c = chars[i];
            let next = chars.get(i + 1).copied();
            match c {
                '\n' => {
                    line += 1;
                    i += 1;
                }
                c if c.is_whitespace() => i += 1,
                '-' if next == Some('-') => {
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                }
                '/' if next == Some('*') => {
                    // Block comments nest.
                    let mut level = 1;
                    i += 2;
                    while i < chars.len() && level > 0 {
                        match (chars[i], chars.get(i + 1)) {
                            ('/', Some('*')) => {
                                level += 1;
                                i += 2;
                            }
                            ('*', Some('/')) => {
                                level -= 1;
                                i += 2;
                            }
                            ('\n', _) => {
                                line += 1;
                                i += 1;
                            }
                            _ => i += 1,
                        }
                    }
                }
                ';' if start.is_some() => break,
                ';' => i += 1,
                _ => {
                    start.get_or_insert((i, line));
                    match c {
                        '\'' => {
                            // `E'…'` takes backslash escapes; a plain literal does not.
                            let escapes = (words.ends_with(" E") || words.ends_with(" (E"))
                                && i > 0
                                && matches!(chars[i - 1], 'e' | 'E');
                            if escapes {
                                words.truncate(words.rfind(' ').unwrap_or_default());
                            }
                            i += 1;
                            while i < chars.len() {
                                match chars[i] {
                                    '\\' if escapes => i += 2,
                                    '\'' if chars.get(i + 1) == Some(&'\'') => i += 2,
                                    '\'' => break,
                                    '\n' => {
                                        line += 1;
                                        i += 1;
                                    }
                                    _ => i += 1,
                                }
                            }
                            i += 1;
                            note(&mut words, "'", depth);
                        }
                        '"' => {
                            i += 1;
                            while i < chars.len() {
                                match chars[i] {
                                    '"' if chars.get(i + 1) == Some(&'"') => i += 2,
                                    '"' => break,
                                    '\n' => {
                                        line += 1;
                                        i += 1;
                                    }
                                    _ => i += 1,
                                }
                            }
                            i += 1;
                            note(&mut words, "\"", depth);
                        }
                        '$' => {
                            // `$tag$ … $tag$`; `$1` is a parameter, not a quote.
                            let mut j = i + 1;
                            while j < chars.len() && is_word(chars[j]) && chars[j] != '$' {
                                j += 1;
                            }
                            let tag_ok = chars.get(j) == Some(&'$')
                                && chars.get(i + 1).is_some_and(|c| *c == '$' || is_word_start(*c));
                            if tag_ok {
                                let tag: Vec<char> = chars[i..=j].to_vec();
                                let mut k = j + 1;
                                let mut closed = false;
                                while k < chars.len() {
                                    if chars[k] == '$' && chars[k..].starts_with(&tag) {
                                        k += tag.len();
                                        closed = true;
                                        break;
                                    }
                                    if chars[k] == '\n' {
                                        line += 1;
                                    }
                                    k += 1;
                                }
                                i = if closed { k } else { chars.len() };
                                note(&mut words, "'", depth);
                            } else {
                                i += 1;
                            }
                        }
                        '(' => {
                            depth += 1;
                            i += 1;
                        }
                        ')' => {
                            depth = depth.saturating_sub(1);
                            i += 1;
                        }
                        ',' => {
                            note(&mut words, ",", depth);
                            i += 1;
                        }
                        c if is_word_start(c) => {
                            let from = i;
                            while i < chars.len() && is_word(chars[i]) {
                                i += 1;
                            }
                            let word: String = chars[from..i].iter().collect();
                            note(&mut words, &word.to_uppercase(), depth);
                        }
                        _ => i += 1,
                    }
                }
            }
        }
        // A literal without its end goes past the last character.
        let end = i.min(chars.len());
        (self.at, self.line) = (end + 1, line);
        let (from, line) = start?;
        let text: String = chars[from..end].iter().collect();
        Some(Statement { line, text: text.trim_end().to_owned(), words })
    }
}

/// All statements of `sql` at once: for a short text.
pub fn statements(sql: &str) -> Vec<Statement> {
    split(sql).collect()
}

/// Whether the first statement's own command writes rows, after its `WITH` if it has one. Looks for it in 64 KiB: the
/// words of a longer text would take many times its length.
pub fn writes_rows(sql: &str) -> bool {
    const WRITE: [&str; 4] = ["INSERT", "UPDATE", "DELETE", "MERGE"];
    let begin = &sql[..sql.floor_char_boundary(64 * 1024)];
    statements(begin).first().is_some_and(|statement| {
        let own = statement.top().find(|word| WRITE.contains(word) || ["SELECT", "VALUES", "TABLE"].contains(word));
        own.is_some_and(|word| WRITE.contains(&word))
    })
}

impl Statement {
    /// `CREATE INDEX CONCURRENTLY`, `REINDEX … CONCURRENTLY` and the like:
    /// they wait without blocking anyone.
    pub fn is_concurrent(&self) -> bool {
        self.has("CONCURRENTLY")
    }

    /// The words outside parentheses.
    fn top(&self) -> impl Iterator<Item = &str> {
        self.words.split_ascii_whitespace().filter(|word| !word.starts_with('('))
    }

    /// Whether `word` is anywhere in it.
    fn has(&self, word: &str) -> bool {
        self.words.split_ascii_whitespace().any(|w| w.trim_start_matches('(') == word)
    }

    fn excerpt(&self) -> String {
        let mut out = String::new();
        let mut space = false;
        for c in self.text.chars() {
            if c.is_whitespace() {
                space = !out.is_empty();
                continue;
            }
            if space {
                out.push(' ');
                space = false;
            }
            out.push(c);
            if out.chars().count() >= STATEMENT_CHARS {
                break;
            }
        }
        out
    }

    /// What makes the statement destructive, if anything.
    pub fn destructive(&self) -> Option<FindingKind> {
        // The first word settles most of them: a long `INSERT` or `UPDATE` needs no list of its words.
        let has_where = || self.top().any(|word| word == "WHERE");
        match self.top().next()? {
            "TRUNCATE" => return Some(FindingKind::Truncate),
            "DELETE" => return (!has_where()).then_some(FindingKind::DeleteWithoutWhere),
            "UPDATE" => return (!has_where()).then_some(FindingKind::UpdateWithoutWhere),
            "DROP" | "ALTER" => {}
            _ => return None,
        }
        let top: Vec<&str> = self.top().collect();
        match top.as_slice() {
            ["DROP", what, ..] => drops(what, top.get(2).copied()).then_some(FindingKind::Drop),
            ["ALTER", "TABLE", rest @ ..] | ["ALTER", "FOREIGN", "TABLE", rest @ ..] => alter_table(rest),
            ["ALTER", "TYPE", rest @ ..] if rest.contains(&"DROP") => Some(FindingKind::Drop),
            ["ALTER", "TYPE" | "INDEX" | "SCHEMA" | "SEQUENCE" | "VIEW", rest @ ..] if rest.contains(&"RENAME") => {
                Some(FindingKind::Rename)
            }
            _ => None,
        }
    }
}

impl Statement {
    /// The table a `CREATE TABLE` makes (its last name word), if this is one.
    fn created_table(&self) -> Option<String> {
        // The name is among the first words, whatever comes after it.
        let top: Vec<&str> = self.top().take(12).collect();
        let rest = match top.as_slice() {
            ["CREATE", "TABLE", rest @ ..] => rest,
            ["CREATE", "UNLOGGED" | "TEMP" | "TEMPORARY", "TABLE", rest @ ..] => rest,
            _ => return None,
        };
        let rest = rest.strip_prefix(&["IF", "NOT", "EXISTS"]).unwrap_or(rest);
        last_name(rest, &["AS", "PARTITION", "INHERITS", "WITH", "TABLESPACE", "USING", "OF"])
    }

    /// What may block the table, if anything. `created`: tables made earlier
    /// in the same plan, which are empty and not in use yet.
    pub fn hazard(&self, created: &HashSet<String>) -> Option<HazardKind> {
        if !matches!(self.top().next()?, "CREATE" | "REINDEX" | "VACUUM" | "CLUSTER" | "LOCK" | "ALTER") {
            return None;
        }
        let top: Vec<&str> = self.top().collect();
        let existing = |name: Option<String>| name.is_none_or(|n| !created.contains(&n));
        match top.as_slice() {
            ["CREATE", "UNIQUE", "INDEX", rest @ ..] | ["CREATE", "INDEX", rest @ ..] => {
                let on = rest.iter().position(|w| *w == "ON")?;
                let table = rest[on + 1..].strip_prefix(&["ONLY"]).unwrap_or(&rest[on + 1..]);
                (!rest[..on].contains(&"CONCURRENTLY") && existing(last_name(table, &["USING", "INCLUDE", "WHERE"])))
                    .then_some(HazardKind::IndexWithoutConcurrently)
            }
            ["REINDEX", ..] => (!self.is_concurrent()).then_some(HazardKind::IndexWithoutConcurrently),
            ["VACUUM", ..] if self.has("FULL") => Some(HazardKind::TableRewrite),
            ["CLUSTER", ..] => Some(HazardKind::TableRewrite),
            ["LOCK", ..] => Some(HazardKind::LockTable),
            ["ALTER", "TABLE", rest @ ..] => {
                let rest = rest.strip_prefix(&["IF", "EXISTS"]).unwrap_or(rest);
                let rest = rest.strip_prefix(&["ONLY"]).unwrap_or(rest);
                if !existing(last_name(rest, ACTIONS)) {
                    return None;
                }
                rest.split(|w| *w == ",").find_map(|action| {
                    let at = action.iter().position(|w| ACTIONS.contains(w))?;
                    alter_hazard(&action[at..])
                })
            }
            _ => None,
        }
    }
}

/// Words that start an `ALTER TABLE` action.
const ACTIONS: &[&str] =
    &["ADD", "ALTER", "DROP", "RENAME", "SET", "VALIDATE", "ATTACH", "DETACH", "ENABLE", "DISABLE"];

/// Functions whose default differs per row: `ADD COLUMN` then rewrites.
const VOLATILE: &[&str] =
    &["RANDOM", "GEN_RANDOM_UUID", "UUIDV4", "UUIDV7", "UUID_GENERATE_V4", "CLOCK_TIMESTAMP", "TIMEOFDAY", "NEXTVAL"];

fn alter_hazard(action: &[&str]) -> Option<HazardKind> {
    let has = |w: &str| action.contains(&w);
    let pair = |a: &str, b: &str| action.windows(2).any(|p| p == [a, b]);
    match action {
        ["ALTER", ..] if action.windows(3).any(|p| p == ["SET", "NOT", "NULL"]) => Some(HazardKind::SetNotNull),
        ["ADD", rest @ ..] => {
            let rest = match rest {
                ["CONSTRAINT", _name, tail @ ..] => tail,
                _ => rest,
            };
            match rest {
                ["FOREIGN" | "CHECK", ..] if !pair("NOT", "VALID") => Some(HazardKind::ConstraintWithoutNotValid),
                ["PRIMARY" | "UNIQUE", ..] if !pair("USING", "INDEX") => Some(HazardKind::IndexWithoutConcurrently),
                ["FOREIGN" | "CHECK" | "PRIMARY" | "UNIQUE" | "EXCLUDE", ..] => None,
                _ => {
                    let volatile = action.windows(2).any(|p| p[0] == "DEFAULT" && VOLATILE.contains(&p[1]))
                        || action.iter().any(|w| matches!(*w, "SERIAL" | "BIGSERIAL" | "SMALLSERIAL" | "IDENTITY"))
                        || (has("GENERATED") && has("STORED"));
                    volatile.then_some(HazardKind::VolatileDefault)
                }
            }
        }
        _ => None,
    }
}

/// The last word of a (possibly schema-qualified) name at the start of
/// `words`, up to the first of `stop`. `None` for a quoted identifier.
fn last_name(words: &[&str], stop: &[&str]) -> Option<String> {
    let end = words.iter().position(|w| stop.contains(w) || *w == ",").unwrap_or(words.len());
    match words[..end.min(2)].last() {
        Some(&"\"") | None => None,
        Some(w) => Some((*w).to_owned()),
    }
}

/// `DROP <what>` of a table, schema, type, index (or what holds data like
/// them).
fn drops(what: &str, next: Option<&str>) -> bool {
    matches!(what, "TABLE" | "SCHEMA" | "TYPE" | "INDEX" | "DOMAIN" | "SEQUENCE" | "OWNED")
        || (matches!(what, "MATERIALIZED" | "FOREIGN") && matches!(next, Some("VIEW" | "TABLE")))
}

/// The actions of an `ALTER TABLE` (separated by top-level commas).
fn alter_table(rest: &[&str]) -> Option<FindingKind> {
    let mut found = None;
    for action in rest.split(|w| *w == ",") {
        // The first action follows the table name.
        let at = action.iter().position(|w| matches!(*w, "DROP" | "ALTER" | "RENAME" | "ADD" | "SET"));
        let Some(at) = at else { continue };
        let action = &action[at..];
        let kind = match action {
            ["RENAME", ..] => Some(FindingKind::Rename),
            // `ALTER COLUMN x DROP DEFAULT` and friends keep the data.
            ["DROP", ..] => Some(FindingKind::Drop),
            ["ALTER", tail @ ..] if tail.contains(&"TYPE") => Some(FindingKind::AlterColumnType),
            _ => None,
        };
        // A drop outranks the others when one statement does several things.
        if kind == Some(FindingKind::Drop) || found.is_none() {
            found = kind.or(found);
        }
    }
    found
}

/// What a plan says of a file: its destructive statements and those that may block a live table, in order, as many of
/// each as there is room for, and their true numbers.
#[derive(Debug, Default)]
pub struct Review {
    pub findings: Vec<Finding>,
    pub findings_count: usize,
    pub warnings: Vec<Warning>,
    pub warnings_count: usize,
}

/// Looks at every statement of a file. `created` carries the tables made
/// earlier in the same plan (and gains this file's); `findings` and
/// `warnings` are the room that is left for each.
pub fn review(sql: &str, created: &mut HashSet<String>, findings: usize, warnings: usize) -> Review {
    let mut out = Review::default();
    for statement in split(sql) {
        if let Some(kind) = statement.destructive() {
            out.findings_count += 1;
            if out.findings.len() < findings {
                out.findings.push(Finding { line: statement.line, kind, statement: statement.excerpt() });
            }
        }
        if let Some(kind) = statement.hazard(created) {
            out.warnings_count += 1;
            if out.warnings.len() < warnings {
                out.warnings.push(Warning {
                    line: statement.line,
                    kind,
                    statement: statement.excerpt(),
                    suggestion: kind.suggestion().to_owned(),
                });
            }
        }
        if let Some(table) = statement.created_table() {
            created.insert(table);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn findings(sql: &str) -> Vec<Finding> {
        review(sql, &mut HashSet::new(), usize::MAX, 0).findings
    }

    fn warnings(sql: &str, created: &mut HashSet<String>) -> Vec<Warning> {
        review(sql, created, 0, usize::MAX).warnings
    }

    fn kinds(sql: &str) -> Vec<(u32, FindingKind)> {
        findings(sql).into_iter().map(|f| (f.line, f.kind)).collect()
    }

    #[test]
    fn statements_are_split_outside_literals_and_comments() {
        let sql = "-- first; not a statement\nCREATE TABLE a (id int); /* ; \n /* nested ; */ */\n\
                   INSERT INTO a VALUES (1), (2);\nSELECT ';' AS x, \"semi;colon\", $$ a; b $$, $fn$ c; $$ d $fn$;\n\n\
                   SELECT E'it\\'s; fine', 'it''s; fine'\n";
        let all = statements(sql);
        let texts: Vec<&str> = all.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "CREATE TABLE a (id int)",
                "INSERT INTO a VALUES (1), (2)",
                "SELECT ';' AS x, \"semi;colon\", $$ a; b $$, $fn$ c; $$ d $fn$",
                "SELECT E'it\\'s; fine', 'it''s; fine'",
            ]
        );
        assert_eq!(all.iter().map(|s| s.line).collect::<Vec<_>>(), [2, 4, 5, 7]);
        assert!(statements(" ;; -- nothing\n/* at all */").is_empty());
        // A parameter is not a dollar quote; an unterminated literal ends the file.
        assert_eq!(statements("SELECT $1; SELECT 2").len(), 2);
        assert_eq!(statements("SELECT 'open; SELECT 2").len(), 1);
    }

    #[test]
    fn statements_that_write_rows() {
        let long = format!("INSERT INTO t VALUES ('{}')", "é".repeat(64 * 1024));
        for (sql, writes) in [
            ("insert into t values (1) returning *", true),
            ("/* select */ UPDATE t SET a = (SELECT 1)", true),
            ("WITH a AS (SELECT 1), b AS (VALUES (2)) DELETE FROM t USING a", true),
            ("MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DO NOTHING", true),
            (&long, true),
            ("SELECT 'INSERT'", false),
            ("WITH a AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM a", false),
            ("(SELECT 1) UNION (SELECT 2)", false),
            ("VALUES (1)", false),
            ("CREATE TABLE t AS SELECT 1", false),
            ("VACUUM", false),
            ("", false),
        ] {
            assert_eq!(writes_rows(sql), writes, "{}", &sql[..sql.len().min(80)]);
        }
    }

    #[test]
    fn destructive_statements_are_found_with_their_line() {
        let sql = "CREATE TABLE t (id int);\n\
                   DROP TABLE old;\n\
                   drop index concurrently if exists t_idx;\n\
                   ALTER TABLE t DROP COLUMN a;\n\
                   ALTER TABLE t DROP CONSTRAINT t_check, ADD COLUMN b int;\n\
                   ALTER TABLE t\n  ALTER COLUMN b TYPE bigint USING b::bigint;\n\
                   ALTER TABLE t ALTER b SET DATA TYPE text;\n\
                   ALTER TABLE t RENAME COLUMN b TO c;\n\
                   ALTER TABLE t RENAME TO u;\n\
                   TRUNCATE u;\n\
                   DELETE FROM u;\n\
                   UPDATE u SET c = (SELECT max(x) FROM v WHERE v.y = 1);\n\
                   DROP SCHEMA s CASCADE;\n\
                   DROP TYPE mood;\n";
        use FindingKind::*;
        assert_eq!(
            kinds(sql),
            [
                (2, Drop),
                (3, Drop),
                (4, Drop),
                (5, Drop),
                (6, AlterColumnType),
                (8, AlterColumnType),
                (9, Rename),
                (10, Rename),
                (11, Truncate),
                (12, DeleteWithoutWhere),
                (13, UpdateWithoutWhere),
                (14, Drop),
                (15, Drop),
            ]
        );
    }

    #[test]
    fn harmless_statements_are_not_flagged() {
        let sql = "CREATE TABLE t (id int, note text DEFAULT 'DROP TABLE x');\n\
                   -- DROP TABLE t;\n\
                   /* TRUNCATE t */\n\
                   ALTER TABLE t ADD COLUMN \"drop\" int;\n\
                   ALTER TABLE t ALTER COLUMN id SET NOT NULL, ALTER COLUMN note SET DEFAULT 'x';\n\
                   DELETE FROM t WHERE id = 1;\n\
                   UPDATE t SET note = 'a' WHERE id IN (SELECT id FROM t);\n\
                   INSERT INTO t SELECT 1, 'DELETE FROM t';\n\
                   DROP FUNCTION f();\n\
                   DROP VIEW v;\n\
                   DO $$ BEGIN DELETE FROM t; END $$;\n\
                   CREATE INDEX CONCURRENTLY t_idx ON t (id);\n\
                   COMMENT ON TABLE t IS 'truncate';\n";
        assert_eq!(kinds(sql), []);
        // Dropping a default or a not-null constraint is flagged as a drop on
        // purpose only when it drops a column or constraint.
        assert_eq!(kinds("ALTER TABLE t ALTER COLUMN a DROP DEFAULT"), []);
        assert_eq!(kinds("ALTER TABLE t ALTER COLUMN a DROP NOT NULL"), []);
        assert_eq!(kinds("ALTER TABLE t DROP a"), [(1, FindingKind::Drop)]);
    }

    fn hazards(sql: &str) -> Vec<(u32, HazardKind)> {
        warnings(sql, &mut HashSet::new()).into_iter().map(|w| (w.line, w.kind)).collect()
    }

    #[test]
    fn lock_hazards_are_warned_about() {
        let sql = "CREATE INDEX orders_user_idx ON orders (user_id);\n\
                   create unique index if not exists i2 on only public.orders using btree (a) where a > 0;\n\
                   REINDEX TABLE orders;\n\
                   ALTER TABLE orders ADD CONSTRAINT orders_user_fk FOREIGN KEY (user_id) REFERENCES users (id);\n\
                   ALTER TABLE orders ADD CHECK (total >= 0);\n\
                   ALTER TABLE orders ALTER COLUMN total SET NOT NULL;\n\
                   ALTER TABLE orders ADD COLUMN token uuid DEFAULT gen_random_uuid();\n\
                   ALTER TABLE orders ADD COLUMN n bigserial;\n\
                   ALTER TABLE orders ADD COLUMN t numeric GENERATED ALWAYS AS (total * 2) STORED;\n\
                   ALTER TABLE orders ADD PRIMARY KEY (id);\n\
                   VACUUM (FULL, ANALYZE) orders;\n\
                   CLUSTER orders USING orders_pkey;\n\
                   LOCK TABLE orders IN ACCESS EXCLUSIVE MODE;\n";
        use HazardKind::*;
        assert_eq!(
            hazards(sql),
            [
                (1, IndexWithoutConcurrently),
                (2, IndexWithoutConcurrently),
                (3, IndexWithoutConcurrently),
                (4, ConstraintWithoutNotValid),
                (5, ConstraintWithoutNotValid),
                (6, SetNotNull),
                (7, VolatileDefault),
                (8, VolatileDefault),
                (9, VolatileDefault),
                (10, IndexWithoutConcurrently),
                (11, TableRewrite),
                (12, TableRewrite),
                (13, LockTable),
            ]
        );
        let all = warnings(sql, &mut HashSet::new());
        assert!(all[0].suggestion.contains("CONCURRENTLY") && all[0].statement.starts_with("CREATE INDEX"));
        // Not one is destructive: these are warnings, never approvals.
        assert_eq!(kinds(sql), []);
    }

    #[test]
    fn online_forms_and_new_tables_are_not_warned_about() {
        let sql = "-- oxarium: no-transaction\n\
                   CREATE INDEX CONCURRENTLY i ON orders (a);\n\
                   REINDEX (CONCURRENTLY) INDEX i;\n\
                   ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (u) REFERENCES users (id) NOT VALID;\n\
                   ALTER TABLE orders VALIDATE CONSTRAINT fk;\n\
                   ALTER TABLE orders ADD COLUMN created_at timestamptz DEFAULT now();\n\
                   ALTER TABLE orders ADD COLUMN note text DEFAULT 'x', ALTER COLUMN a DROP NOT NULL;\n\
                   ALTER TABLE orders ADD CONSTRAINT u UNIQUE USING INDEX i;\n\
                   VACUUM ANALYZE orders;\n\
                   CREATE TABLE IF NOT EXISTS app.items (id bigserial PRIMARY KEY, n int);\n\
                   CREATE INDEX items_n ON items (n);\n\
                   ALTER TABLE app.items ADD COLUMN k uuid DEFAULT gen_random_uuid(), ALTER n SET NOT NULL;\n\
                   SELECT 'LOCK TABLE x';\n";
        assert_eq!(hazards(sql), []);
        // A table made by an earlier file of the same plan is new too.
        let mut created = HashSet::new();
        assert_eq!(warnings("CREATE TABLE t (a int);", &mut created), []);
        assert_eq!(warnings("CREATE INDEX t_a ON t (a);", &mut created), []);
        assert_eq!(warnings("CREATE INDEX u_a ON \"u\" (a);", &mut created).len(), 1);
    }

    #[test]
    fn excerpt_and_transaction_marker() {
        let long = format!("DROP TABLE {}", "x".repeat(1000));
        let found = findings(&long);
        assert_eq!(found[0].statement.chars().count(), 300);
        assert_eq!(findings("DROP\n\n   TABLE\ta")[0].statement, "DROP TABLE a");
        assert!(transactional("CREATE TABLE a ();"));
        assert!(!transactional("-- oxarium: no-transaction\nCREATE INDEX CONCURRENTLY i ON a (b);"));
        assert!(transactional("\n-- oxarium: no-transaction\n"), "only the first line counts");
    }

    #[test]
    fn a_review_lists_as_many_as_there_is_room_for_and_counts_them_all() {
        let sql = "DROP TABLE a;\nCREATE TABLE t (id int);\nDROP TABLE b;\nLOCK t;\nLOCK u;\nDROP TABLE c;";
        let mut created = HashSet::new();
        let found = review(sql, &mut created, 2, 1);
        assert_eq!(found.findings.iter().map(|f| f.line).collect::<Vec<_>>(), [1, 3]);
        assert_eq!(found.warnings.iter().map(|w| w.line).collect::<Vec<_>>(), [4]);
        assert_eq!((found.findings_count, found.warnings_count), (3, 2));
        assert!(created.contains("T"), "{created:?}");
        let none = review(sql, &mut created, 0, 0);
        assert!(none.findings.is_empty() && none.warnings.is_empty());
        assert_eq!((none.findings_count, none.warnings_count), (3, 2));
    }

    #[test]
    fn words_keep_their_depth_and_literals_with_escapes_end_where_they_do() {
        let words = |sql: &str| statements(sql).into_iter().map(|s| s.words).collect::<Vec<_>>();
        assert_eq!(words("select a, (b, 'c') from \"d\""), [" SELECT A , (B (, (' FROM \""]);
        // The `E` belongs to the literal, also as a first word and inside parentheses; one apart from it is a word.
        assert_eq!(words("SELECT E'a\\'; b', (e'c')"), [" SELECT ' , ('"]);
        assert_eq!(words("E'\\';'; f e ''"), [" '", " F E '"]);
        // Words inside parentheses count where the whole statement does, and only there.
        assert_eq!(kinds("DELETE FROM t USING (SELECT 1 WHERE true) x"), [(1, FindingKind::DeleteWithoutWhere)]);
        assert_eq!(hazards("REINDEX (VERBOSE, CONCURRENTLY) TABLE t"), []);
        assert_eq!(hazards("VACUUM (FULL) t"), [(1, HazardKind::TableRewrite)]);
        let long =
            format!("CREATE TABLE IF NOT EXISTS app.t AS SELECT {}1; CREATE INDEX i ON t (a);", "a, ".repeat(1000));
        assert_eq!(hazards(&long), []);
    }
}
