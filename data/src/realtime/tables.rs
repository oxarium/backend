//! The tables whose changes are told (`_platform.changes_tables()`), and the statements that read their rows.
//!
//! A row is found by its key, and read in the name of whoever is to be told of it: they are told what a request of
//! theirs would show them. Only what a filter compares is read for everybody at once, and it is told to nobody. That
//! runs with the rights of the project's server, so it calls operators of Postgres and its extensions alone.

use std::fmt::Write as _;

use serde::Deserialize;

use super::wanted::{Condition, Test, Wanted};

/// Rows are told whole up to about this size; of a larger one, the values up to the other.
const WHOLE: usize = 128 << 10;
const SMALL: usize = 64;

/// The role that reads what a filter compares.
pub const SERVER: u8 = 4;

/// The numbers of some types: lists of `text`, `varchar`, `character` and `name`, and one of booleans.
const TEXTS: u32 = 1009;
const LIKE_TEXTS: [u32; 4] = [TEXTS, 1015, 1014, 1003];
const BOOLEANS: u32 = 1000;

/// Reads patterns, to see whether they are any.
pub const PATTERNS: &str =
    "SELECT '' OPERATOR(pg_catalog.~) v.v FROM ROWS FROM (pg_catalog.unnest($1)) WITH ORDINALITY AS v(v, n)";

#[derive(Debug, Deserialize)]
pub struct Table {
    pub rel: i64,
    pub schema: String,
    pub table: String,
    partitioned: bool,
    /// Why its changes cannot be told.
    why: Option<String>,
    key: Vec<Key>,
    columns: Vec<Column>,
    /// The roles for each of which everybody sees the same rows.
    pub alike: u8,
}

/// A column of the key. The database says it as a list, like [`Column`].
#[derive(Debug, Deserialize)]
struct Key {
    name: String,
    /// The type of a list of its values.
    list: u32,
}

#[derive(Debug, Deserialize)]
struct Column {
    name: String,
    /// The name of its type.
    kind: String,
    /// The type of a list of its values.
    list: u32,
    /// The schema of the operators that compare them. Without one, nothing here does.
    ops: Option<String>,
    /// The roles that may read it.
    readers: u8,
}

/// A statement, and the types of its parameters.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Statement {
    pub sql: String,
    pub types: Vec<u32>,
}

/// The roles in the numbers of `changes_tables`.
pub fn bit(role: &str) -> u8 {
    match role {
        "anon" => 1,
        "authenticated" => 2,
        _ => SERVER,
    }
}

pub fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// A text in a statement, whatever the server's settings are.
fn quoted(text: &str) -> String {
    let doubled = text.replace('\'', "''");
    if doubled.contains('\\') { format!("E'{}'", doubled.replace('\\', "\\\\")) } else { format!("'{doubled}'") }
}

/// `$from` and so on as lists beside each other, numbered.
fn lists(from: usize, many: usize) -> String {
    let lists: Vec<_> = (from..from + many).map(|n| format!("pg_catalog.unnest(${n})")).collect();
    format!("ROWS FROM ({}) WITH ORDINALITY", lists.join(", "))
}

impl Table {
    pub fn name(&self) -> String {
        format!("{}.{}", self.schema, self.table)
    }

    fn column(&self, name: &str, role: u8) -> Option<&Column> {
        self.columns.iter().find(|c| c.name == name && c.readers & role != 0)
    }

    /// Columns of the key.
    pub fn key_len(&self) -> usize {
        self.key.len()
    }

    /// The place of a column in the key, from 1.
    pub fn in_key(&self, column: &str) -> Option<usize> {
        self.key.iter().position(|key| key.name == column).map(|at| at + 1)
    }

    /// What the filters of `wanted` mean here, for somebody with this role; or why it cannot be told.
    pub fn read(&self, wanted: &Wanted, role: u8) -> Result<Vec<(String, Condition)>, String> {
        let name = self.name();
        match self.why.as_deref() {
            None => {}
            Some("no_key") => {
                return Err(format!("{name} has no primary key, so nobody can be told which row changed"));
            }
            Some("not_exposed") => return Err(format!("the schema of {name} is not exposed by the Data API")),
            Some(_) => return Err(format!("the primary key of {name} has a type that Realtime cannot follow")),
        }
        if self.key.iter().any(|key| self.column(&key.name, role).is_none()) {
            return Err(format!("permission denied for table {name}: its primary key cannot be read"));
        }
        let mut conditions = Vec::with_capacity(wanted.filters.len());
        for filter in &wanted.filters {
            let column = self.column(&filter.column, role);
            let column = column.ok_or_else(|| format!("invalid column for filter {}", filter.column))?;
            if [&column.name]
                .into_iter()
                .chain(self.key.iter().map(|key| &key.name))
                .any(|c| self.column(c, SERVER).is_none())
            {
                return Err(format!("a filter needs service_role to be able to read {name}"));
            }
            let condition = filter.condition()?;
            let (op, kind) = (condition.op, &column.kind);
            let is_text = LIKE_TEXTS.contains(&column.list) || column.ops.as_deref() == Some("extensions");
            match condition.test {
                Test::Is("NULL") => {}
                Test::Is(word) if column.list != BOOLEANS => {
                    return Err(format!(
                        "is {} filter requires a boolean column, got {kind}",
                        word.to_ascii_lowercase()
                    ));
                }
                Test::Pattern(_) if !is_text => {
                    return Err(format!("operator {op} requires a text-compatible column type, got {kind}"));
                }
                Test::Op(_) | Test::Distinct if column.ops.is_none() => {
                    return Err(format!("operator {op} cannot compare {} of the type {kind}", column.name));
                }
                _ => {}
            }
            conditions.push((column.name.clone(), condition));
        }
        if let Some(name) = wanted.select.iter().flatten().find(|name| self.column(name, role).is_none()) {
            return Err(format!("invalid column for select {name}"));
        }
        Ok(conditions)
    }

    /// Keys as `k`: the first parameters are lists of the values of their columns.
    fn keys(&self) -> String {
        let mut names = String::new();
        for n in 1..=self.key.len() {
            let _ = write!(names, "k{n}, ");
        }
        format!("{} AS k({names}n)", lists(1, self.key.len()))
    }

    /// The same with the row of each as `t`.
    fn rows(&self) -> String {
        let on: Vec<_> = (1..)
            .zip(&self.key)
            .map(|(n, key)| format!("t.{} OPERATOR(pg_catalog.=) k.k{n}", ident(&key.name)))
            .collect();
        let only = if self.partitioned { "" } else { "ONLY " };
        let (schema, table) = (ident(&self.schema), ident(&self.table));
        format!("{} JOIN {only}{schema}.{table} AS t ON {}", self.keys(), on.join(" AND "))
    }

    fn key_types(&self) -> Vec<u32> {
        self.key.iter().map(|key| key.list).collect()
    }

    /// The rows of these keys that somebody with this role sees: the number of the key, and all that they may read of
    /// the row as a JSON object. Of a row that is too large, its small values come as another object instead.
    ///
    /// Its size is looked at twice: what is stored may be compressed.
    pub fn question(&self, role: u8) -> Statement {
        let columns = || self.columns.iter().filter(|c| c.readers & role != 0).map(|c| (&c.name, ident(&c.name)));
        let size: Vec<_> =
            columns().map(|(_, c)| format!("coalesce(pg_catalog.pg_column_size(t.{c}), 0)::pg_catalog.int8")).collect();
        let whole: Vec<_> =
            columns().map(|(name, c)| format!("{} AS {c}", self.said(name, &format!("t.{c}")))).collect();
        let small: Vec<_> = columns()
            .map(|(name, c)| {
                let large = format!("pg_catalog.pg_column_size(t.{c}) OPERATOR(pg_catalog.>) {SMALL}");
                let value = self.said(name, &format!("t.{c}"));
                format!("({}, {large}, CASE WHEN {large} THEN NULL ELSE pg_catalog.to_json({value}) END)", quoted(name))
            })
            .collect();
        let sql = format!(
            "SELECT k.n, CASE WHEN r.fits THEN r.json END, CASE WHEN r.fits THEN NULL ELSE \
             (SELECT pg_catalog.json_object_agg(v.name, v.value) FROM (VALUES {}) AS v(name, large, value) \
             WHERE v.large IS NOT TRUE)::pg_catalog.text END FROM {} \
             CROSS JOIN LATERAL (SELECT CASE WHEN {} OPERATOR(pg_catalog.<=) {WHOLE} THEN \
             (SELECT pg_catalog.row_to_json(r) FROM (SELECT {}) AS r)::pg_catalog.text END AS json OFFSET 0) AS w \
             CROSS JOIN LATERAL (SELECT w.json, pg_catalog.octet_length(w.json) OPERATOR(pg_catalog.<=) {WHOLE} AS fits \
             OFFSET 0) AS r",
            small.join(", "),
            self.rows(),
            size.join(" OPERATOR(pg_catalog.+) "),
            whole.join(", "),
        );
        Statement { sql, types: self.key_types() }
    }

    /// A value of this column as a message says it: as `/rest/v1` does, but for bytes. Supabase's server says those without
    /// their `\x`.
    fn said(&self, column: &str, value: &str) -> String {
        if self.columns.iter().any(|c| c.name == column && c.kind == "bytea") {
            format!("pg_catalog.encode({value}, 'hex')")
        } else {
            value.to_owned()
        }
    }

    /// Keys as JSON objects.
    pub fn key_objects(&self) -> Statement {
        let said =
            |(n, key): (usize, &Key)| format!("{} AS {}", self.said(&key.name, &format!("k.k{n}")), ident(&key.name));
        let names: Vec<_> = (1..).zip(&self.key).map(said).collect();
        let sql = format!(
            "SELECT k.n, (SELECT pg_catalog.row_to_json(r) FROM (SELECT {}) AS r)::pg_catalog.text FROM {}",
            names.join(", "),
            self.keys()
        );
        Statement { sql, types: self.key_types() }
    }

    /// For which of these keys a test holds, for each value: its number and a list of theirs. It looks at the rows; or
    /// at the keys alone (`gone`), of which the column has to be a part then. The last parameter is the list of values,
    /// if the test has any.
    pub fn test(&self, column: &str, test: Test, not: bool, gone: bool) -> Option<Statement> {
        let Column { list, ops, .. } = self.columns.iter().find(|c| c.name == column)?;
        let (at, from) = match (gone, self.in_key(column)) {
            (false, _) => (format!("t.{}", ident(column)), self.rows()),
            (true, Some(n)) => (format!("k.k{n}"), self.keys()),
            (true, None) => return None,
        };
        let ops = ops.as_deref().unwrap_or("pg_catalog");
        let mut types = self.key_types();
        let holds = match test {
            Test::Op(op) | Test::Pattern(op) => format!("({at} OPERATOR({ops}.{op}) v.v)"),
            Test::Distinct => format!("(({at} OPERATOR({ops}.=) v.v) IS NOT TRUE)"),
            Test::Is(word) => format!("({at} IS {word})"),
        };
        let values = match test {
            Test::Is(_) => "(VALUES (1)) AS v(n)".to_owned(),
            _ => format!("{} AS v(v, n)", lists(types.len() + 1, 1)),
        };
        types.extend(match test {
            Test::Is(_) => None,
            Test::Pattern(_) => Some(TEXTS),
            Test::Op(_) | Test::Distinct => Some(*list),
        });
        let not = if not { "NOT " } else { "" };
        let sql =
            format!("SELECT v.n, pg_catalog.array_agg(k.n) FROM {from} JOIN {values} ON {not}{holds} GROUP BY v.n");
        Some(Statement { sql, types })
    }

    /// What a message says of the columns: those that the role may read, or the key and what was chosen of them.
    pub fn told(&self, role: u8, select: Option<&[String]>) -> String {
        let chosen = |c: &&Column| c.readers & role != 0 && select.is_none_or(|names| self.keeps(names, &c.name));
        let columns: Vec<_> =
            self.columns.iter().filter(chosen).map(|c| serde_json::json!({ "name": c.name, "type": c.kind })).collect();
        serde_json::Value::Array(columns).to_string()
    }

    /// Whether a column is told to somebody who has chosen some.
    pub fn keeps(&self, select: &[String], column: &str) -> bool {
        select.iter().any(|name| name == column) || self.in_key(column).is_some()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::{Value, json};

    use super::*;

    fn notes(why: &Value) -> Table {
        serde_json::from_value(json!({
            "rel": 7, "schema": "public", "table": "no\"tes", "partitioned": false, "why": why,
            "key": [["id", 1016], ["it's \\", 1015]],
            "columns": [["id", "int8", 1016, "pg_catalog", 7], ["it's \\", "varchar", 1015, "pg_catalog", 7],
                        ["open", "bool", 1000, "pg_catalog", 6], ["tags", "_text", 0, null, 6],
                        ["salary", "numeric", 1231, "pg_catalog", 4]],
            "alike": 5
        }))
        .unwrap()
    }

    fn read(table: &Table, role: u8, params: &Value) -> Result<usize, String> {
        table.read(&Wanted::read(&params.to_string()).unwrap(), role).map(|conditions| conditions.len())
    }

    #[test]
    fn a_role_hears_of_what_it_may_read() {
        let (table, [anon, user, service]) = (notes(&Value::Null), ["anon", "authenticated", "service_role"].map(bit));
        let filter = |filter: &str| json!({ "table": "x", "schema": "public", "filter": filter });
        assert_eq!(read(&table, user, &filter("id=gt.1,open=is.true,tags=is.null")), Ok(3));
        for (role, params, why) in [
            (anon, filter("open=eq.true"), "invalid column for filter open"),
            (user, filter("salary=gt.1"), "invalid column for filter salary"),
            (user, filter("id=is.true"), "is true filter requires a boolean column, got int8"),
            (user, filter("id=like.1%"), "operator like requires a text-compatible column type, got int8"),
            (user, filter("tags=eq.{a}"), "operator eq cannot compare tags of the type _text"),
            (user, json!({ "table": "x", "select": ["id", "salary"] }), "invalid column for select salary"),
        ] {
            assert_eq!(read(&table, role, &params), Err(why.to_owned()));
        }
        assert_eq!(read(&table, service, &filter("salary=gt.1")), Ok(1));
        assert!(read(&notes(&json!("no_key")), service, &filter("")).unwrap_err().contains("has no primary key"));

        let names = |role, select: Option<&[String]>| {
            let told: Vec<Value> = serde_json::from_str(&table.told(role, select)).unwrap();
            told.iter().map(|c| c["name"].as_str().unwrap().to_owned()).collect::<Vec<_>>()
        };
        assert_eq!(names(anon, None), ["id", "it's \\"]);
        assert_eq!(names(user, Some(&["open".to_owned()])), ["id", "it's \\", "open"]);
        assert!(!table.question(user).sql.contains("salary") && table.question(service).sql.contains("salary"));
    }

    #[test]
    fn statements_name_everything_in_full() {
        let table = notes(&Value::Null);
        let keys = "ROWS FROM (pg_catalog.unnest($1), pg_catalog.unnest($2)) WITH ORDINALITY AS k(k1, k2, n)";
        let rows = format!(
            "{keys} JOIN ONLY \"public\".\"no\"\"tes\" AS t ON t.\"id\" OPERATOR(pg_catalog.=) k.k1 \
             AND t.\"it's \\\" OPERATOR(pg_catalog.=) k.k2"
        );
        let test = |column, test, not, gone| table.test(column, test, not, gone).map(|s| (s.sql, s.types));
        let value = "ROWS FROM (pg_catalog.unnest($3)) WITH ORDINALITY AS v(v, n)";
        assert_eq!(
            test("salary", Test::Op("<="), true, false),
            Some((
                format!(
                    "SELECT v.n, pg_catalog.array_agg(k.n) FROM {rows} JOIN {value} ON NOT (t.\"salary\" OPERATOR(pg_catalog.<=) v.v) GROUP BY v.n"
                ),
                vec![1016, 1015, 1231]
            ))
        );
        assert_eq!(
            test("id", Test::Distinct, false, true),
            Some((
                format!(
                    "SELECT v.n, pg_catalog.array_agg(k.n) FROM {keys} JOIN {value} ON ((k.k1 OPERATOR(pg_catalog.=) v.v) IS NOT TRUE) GROUP BY v.n"
                ),
                vec![1016, 1015, 1016]
            ))
        );
        assert_eq!(
            test("open", Test::Is("NULL"), false, false),
            Some((
                format!(
                    "SELECT v.n, pg_catalog.array_agg(k.n) FROM {rows} JOIN (VALUES (1)) AS v(n) ON (t.\"open\" IS NULL) GROUP BY v.n"
                ),
                vec![1016, 1015]
            ))
        );
        assert_eq!(test("open", Test::Op("="), false, true), None);
        let small = "(E'it''s \\\\', pg_catalog.pg_column_size(t.\"it's \\\") OPERATOR(pg_catalog.>) 64, ";
        assert!(table.question(1).sql.contains(small));
    }
}
