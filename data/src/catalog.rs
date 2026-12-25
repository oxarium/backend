//! The schema cache of one database and role, read from the catalogue in one statement
//! ([`LOAD_SQL`], answering one JSON value) and built into a [`Schema`] by [`build`].
//!
//! It checks again what the database enforces with grants (`docs/data-api.md` section 2): for
//! `anon` and `authenticated` a table only with RLS on, a view only with `security_invoker`; never a
//! materialized view, a foreign table or a system schema; and of each relation only the columns the
//! role may read. A relation with no such column is not in it, so a closed object answers exactly
//! as a missing one.

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::value::RawValue;

use crate::schema::{Arg, Column, ForeignKey, Function, Keys, Listed, Names, Relation, RelationId, Returns, Schema};

/// Schemas that are never exposed, whatever the setting says (besides `pg_*` and those the
/// bootstrap superuser owns).
pub const SYSTEM_SCHEMAS: [&str; 7] =
    ["information_schema", "auth", "auth_private", "billing", "ledger", "extensions", "_platform"];

/// `$1`: the role (`anon`, `authenticated`, `service_role`); `$2`: the exposed schemas (`text[]`).
/// Every name is qualified: the statement runs on the tenant's database.
/// Arguments are read `WITH ORDINALITY`: `proargtypes` (an `oidvector`) counts from 0, the other
/// argument arrays from 1.
pub const LOAD_SQL: &str = "\
WITH s AS (
  SELECT n.oid, n.nspname FROM pg_catalog.pg_namespace n
   WHERE n.nspname OPERATOR(pg_catalog.=) ANY ($2::pg_catalog.text[])
     AND n.nspname OPERATOR(pg_catalog.!~) '^pg_'
     AND n.nspname OPERATOR(pg_catalog.<>) ALL (ARRAY['information_schema', 'auth', 'auth_private', 'billing', \
'ledger', 'extensions', '_platform'])
     AND n.nspowner OPERATOR(pg_catalog.<>) 10
     AND pg_catalog.has_schema_privilege($1, n.oid, 'USAGE')),
r AS (
  SELECT c.oid, s.nspname, c.relname FROM pg_catalog.pg_class c JOIN s ON s.oid OPERATOR(pg_catalog.=) c.relnamespace
   WHERE c.relkind IN ('r', 'p', 'v')
     AND ($1 OPERATOR(pg_catalog.=) 'service_role'
          OR (c.relkind IN ('r', 'p') AND c.relrowsecurity)
          OR (c.relkind OPERATOR(pg_catalog.=) 'v' AND EXISTS (
                SELECT FROM pg_catalog.unnest(c.reloptions) o
                 WHERE pg_catalog.lower(o) IN ('security_invoker=true', 'security_invoker=on', \
'security_invoker=1', 'security_invoker=yes'))))),
col AS (
  SELECT a.attrelid,
         pg_catalog.json_agg(pg_catalog.json_build_array(a.attname, a.atttypid::pg_catalog.int8, \
t.typarray::pg_catalog.int8, t.typlen OPERATOR(pg_catalog.=) -1) ORDER BY a.attnum) AS cols
    FROM pg_catalog.pg_attribute a
    JOIN r ON r.oid OPERATOR(pg_catalog.=) a.attrelid
    JOIN pg_catalog.pg_type t ON t.oid OPERATOR(pg_catalog.=) a.atttypid
   WHERE a.attnum OPERATOR(pg_catalog.>) 0 AND NOT a.attisdropped
     AND pg_catalog.has_column_privilege($1, a.attrelid, a.attnum, 'SELECT')
   GROUP BY a.attrelid),
uq AS (
  SELECT i.indrelid,
         pg_catalog.json_agg((SELECT pg_catalog.json_agg(a.attname ORDER BY k.n)
                                FROM pg_catalog.unnest(i.indkey::pg_catalog.int2[]) WITH ORDINALITY k(attnum, n)
                                JOIN pg_catalog.pg_attribute a ON a.attrelid OPERATOR(pg_catalog.=) i.indrelid \
AND a.attnum OPERATOR(pg_catalog.=) k.attnum) ORDER BY i.indisprimary DESC, i.indexrelid) AS keys
    FROM pg_catalog.pg_index i JOIN col ON col.attrelid OPERATOR(pg_catalog.=) i.indrelid
   WHERE i.indisunique AND i.indpred IS NULL AND i.indexprs IS NULL
   GROUP BY i.indrelid),
fk AS (
  SELECT pg_catalog.json_agg(pg_catalog.json_build_object(
           'name', k.conname, 'from', k.conrelid::pg_catalog.int8, 'to', k.confrelid::pg_catalog.int8,
           'from_columns', (SELECT pg_catalog.json_agg(a.attname ORDER BY x.n)
                              FROM pg_catalog.unnest(k.conkey) WITH ORDINALITY x(attnum, n)
                              JOIN pg_catalog.pg_attribute a ON a.attrelid OPERATOR(pg_catalog.=) k.conrelid \
AND a.attnum OPERATOR(pg_catalog.=) x.attnum),
           'to_columns', (SELECT pg_catalog.json_agg(a.attname ORDER BY x.n)
                            FROM pg_catalog.unnest(k.confkey) WITH ORDINALITY x(attnum, n)
                            JOIN pg_catalog.pg_attribute a ON a.attrelid OPERATOR(pg_catalog.=) k.confrelid \
AND a.attnum OPERATOR(pg_catalog.=) x.attnum)) ORDER BY k.conname) AS fks
    FROM pg_catalog.pg_constraint k
   WHERE k.contype OPERATOR(pg_catalog.=) 'f'
     AND k.conrelid IN (SELECT attrelid FROM col) AND k.confrelid IN (SELECT attrelid FROM col)),
f AS (
  SELECT p.oid, s.nspname, p.proname, p.provolatile OPERATOR(pg_catalog.=) 'v' AS volatile, p.proretset,
         p.prorettype, rt.typrelid, p.pronargdefaults,
         COALESCE(p.proallargtypes, p.proargtypes::pg_catalog.oid[]) AS types, p.proargmodes AS modes,
         p.proargnames AS names
    FROM pg_catalog.pg_proc p
    JOIN s ON s.oid OPERATOR(pg_catalog.=) p.pronamespace
    JOIN pg_catalog.pg_type rt ON rt.oid OPERATOR(pg_catalog.=) p.prorettype
   WHERE p.prokind OPERATOR(pg_catalog.=) 'f'
     AND EXISTS (SELECT FROM pg_catalog.aclexplode(p.proacl) a
                  WHERE a.privilege_type OPERATOR(pg_catalog.=) 'EXECUTE'
                    AND a.grantee OPERATOR(pg_catalog.=) (SELECT o.oid FROM pg_catalog.pg_roles o \
WHERE o.rolname OPERATOR(pg_catalog.=) $1))
     AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
                      WHERE d.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_proc'::pg_catalog.regclass
                        AND d.objid OPERATOR(pg_catalog.=) p.oid AND d.deptype OPERATOR(pg_catalog.=) 'e'))
SELECT pg_catalog.json_build_object(
  'relations', COALESCE((SELECT pg_catalog.json_agg(pg_catalog.json_build_object(
                  'oid', r.oid::pg_catalog.int8, 'schema', r.nspname, 'name', r.relname, 'columns', col.cols,
                  'unique', COALESCE(uq.keys, '[]'::pg_catalog.json)) ORDER BY r.nspname, r.relname)
                 FROM r JOIN col ON col.attrelid OPERATOR(pg_catalog.=) r.oid
                 LEFT JOIN uq ON uq.indrelid OPERATOR(pg_catalog.=) r.oid), '[]'::pg_catalog.json),
  'foreign_keys', COALESCE((SELECT fks FROM fk), '[]'::pg_catalog.json),
  'functions', COALESCE((SELECT pg_catalog.json_agg(pg_catalog.json_build_object(
      'schema', f.nspname, 'name', f.proname, 'volatile', f.volatile, 'set', f.proretset,
      'returns', f.prorettype::pg_catalog.int8, 'relation', f.typrelid::pg_catalog.int8, 'defaults', f.pronargdefaults,
      'of_table', EXISTS (SELECT FROM pg_catalog.pg_class c WHERE c.oid OPERATOR(pg_catalog.=) f.typrelid \
AND c.relkind OPERATOR(pg_catalog.<>) 'c'),
      'args', COALESCE((SELECT pg_catalog.json_agg(pg_catalog.json_build_array(COALESCE(f.names[x.i], ''), \
x.type::pg_catalog.int8, t.typcategory OPERATOR(pg_catalog.=) 'A') ORDER BY x.i)
                          FROM pg_catalog.unnest(f.types) WITH ORDINALITY x(type, i)
                          JOIN pg_catalog.pg_type t ON t.oid OPERATOR(pg_catalog.=) x.type
                         WHERE COALESCE(f.modes[x.i], 'i') IN ('i', 'b', 'v')), '[]'::pg_catalog.json),
      'columns', COALESCE(CASE WHEN f.typrelid OPERATOR(pg_catalog.<>) 0 THEN
          (SELECT pg_catalog.json_agg(pg_catalog.json_build_array(a.attname, a.atttypid::pg_catalog.int8, \
t.typarray::pg_catalog.int8, t.typlen OPERATOR(pg_catalog.=) -1) ORDER BY a.attnum)
             FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type t ON t.oid OPERATOR(pg_catalog.=) a.atttypid
            WHERE a.attrelid OPERATOR(pg_catalog.=) f.typrelid AND a.attnum OPERATOR(pg_catalog.>) 0 \
AND NOT a.attisdropped)
        ELSE
          (SELECT pg_catalog.json_agg(pg_catalog.json_build_array(f.names[x.i], x.type::pg_catalog.int8, \
t.typarray::pg_catalog.int8, t.typlen OPERATOR(pg_catalog.=) -1) ORDER BY x.i)
             FROM pg_catalog.unnest(f.types) WITH ORDINALITY x(type, i)
             JOIN pg_catalog.pg_type t ON t.oid OPERATOR(pg_catalog.=) x.type
            WHERE f.modes[x.i] IN ('o', 'b', 't'))
        END, '[]'::pg_catalog.json)) ORDER BY f.nspname, f.proname, f.oid)
     FROM f), '[]'::pg_catalog.json))::pg_catalog.text";

/// The `statement_timeout` that each of the three roles sets for itself (`ALTER ROLE … SET`, in this
/// database or in all), as one JSON object `{role: value}`; a role without one is left out.
pub const ROLE_TIMEOUTS_SQL: &str = "\
SELECT COALESCE(pg_catalog.json_object_agg(r.rolname, t.value), '{}'::pg_catalog.json)::pg_catalog.text
  FROM pg_catalog.pg_roles r
  CROSS JOIN LATERAL (
    SELECT pg_catalog.substr(c, 19) AS value
      FROM pg_catalog.pg_db_role_setting s CROSS JOIN LATERAL pg_catalog.unnest(s.setconfig) c
     WHERE s.setrole OPERATOR(pg_catalog.=) r.oid
       AND s.setdatabase IN (0, (SELECT d.oid FROM pg_catalog.pg_database d
                                  WHERE d.datname OPERATOR(pg_catalog.=) pg_catalog.current_database()))
       AND pg_catalog.starts_with(c, 'statement_timeout=')
     ORDER BY s.setdatabase DESC LIMIT 1) t
 WHERE r.rolname IN ('anon', 'authenticated', 'service_role')";

/// A `statement_timeout` value as Postgres reads it (no unit: milliseconds), in milliseconds.
/// `None` for what cannot be read.
pub fn timeout_ms(value: &str) -> Option<u64> {
    let v = value.trim().trim_matches('\'').trim();
    let split = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let (number, unit) = v.split_at(split);
    let number: f64 = number.parse().ok()?;
    let ms = match unit.trim() {
        "" | "ms" => number,
        "us" => number / 1000.0,
        "s" => number * 1000.0,
        "min" => number * 60_000.0,
        "h" => number * 3_600_000.0,
        "d" => number * 86_400_000.0,
        _ => return None,
    };
    // Postgres rounds to whole milliseconds; anything below one millisecond but above zero is one.
    if !ms.is_finite() || ms < 0.0 {
        return None;
    }
    let rounded = ms.round();
    Some(if rounded < 1.0 && ms > 0.0 { 1 } else { rounded.min(u64::MAX as f64) as u64 })
}

/// The statement timeout of a request: the role's own replaces the default; never more than the
/// project's deadline (`0`, none, means the deadline).
pub fn statement_timeout_ms(role_own: Option<u64>, default_ms: u64, deadline_ms: u64) -> u64 {
    match role_own {
        Some(0) => deadline_ms,
        Some(ms) => ms.min(deadline_ms),
        None => default_ms.min(deadline_ms),
    }
}

/// The exposed schemas of a setting that may be asked for: the system's are never among them.
pub fn exposed(schemas: &[String]) -> Vec<String> {
    schemas.iter().filter(|s| !s.starts_with("pg_") && !SYSTEM_SCHEMAS.contains(&s.as_str())).cloned().collect()
}

/// What [`LOAD_SQL`] answers. Its parts are read one after the other: all of them at once would take several
/// times as much as the answer.
#[derive(Deserialize)]
struct Loaded<'a> {
    #[serde(borrow)]
    relations: Vec<&'a RawValue>,
    #[serde(borrow)]
    foreign_keys: Vec<&'a RawValue>,
    #[serde(borrow, default)]
    functions: Vec<&'a RawValue>,
}

#[derive(Deserialize)]
struct LoadedFunction {
    schema: String,
    name: String,
    volatile: bool,
    set: bool,
    returns: u32,
    /// The relation of its row type (`pg_type.typrelid`), 0 for none.
    relation: u32,
    defaults: usize,
    /// Its rows are those of a table or view (not of a composite type).
    #[serde(default)]
    of_table: bool,
    /// `[name, type oid, is an array]` of each input argument.
    args: Vec<(String, u32, bool)>,
    /// The columns of its rows (a composite type's, or the `OUT` / `TABLE` arguments).
    columns: Vec<(Option<String>, u32, u32, bool)>,
}

/// `void`
const VOID: u32 = 2278;

#[derive(Deserialize)]
struct LoadedRelation {
    oid: u32,
    schema: String,
    name: String,
    /// `[name, type oid, array type oid, variable length]`.
    columns: Vec<(String, u32, u32, bool)>,
    unique: Vec<Option<Vec<String>>>,
}

#[derive(Deserialize)]
struct LoadedKey {
    name: String,
    from: u32,
    to: u32,
    from_columns: Vec<String>,
    to_columns: Vec<String>,
}

/// The schema cache from what [`LOAD_SQL`] answered.
pub fn build(json: &[u8]) -> Result<Schema, serde_json::Error> {
    let loaded: Loaded<'_> = serde_json::from_slice(json)?;
    let mut schema = Schema::new();
    let mut by_oid: HashMap<u32, RelationId> = HashMap::new();
    for r in loaded.relations {
        let r: LoadedRelation = serde_json::from_str(r.get())?;
        let columns =
            listed(r.columns.iter().map(|(name, ..)| name.as_str()), r.columns.iter().map(|(_, t, a, v)| (*t, *a, *v)));
        let unique = Keys::text(r.unique.iter().flatten());
        let relation =
            Relation { schema: &r.schema, name: &r.name, columns: columns.columns(), unique: Keys::of(&unique) };
        if let Some(id) = schema.add_relation(&relation) {
            by_oid.insert(r.oid, id);
        }
    }
    for f in loaded.functions {
        let f: LoadedFunction = serde_json::from_str(f.get())?;
        let returns = if f.returns == VOID && !f.set {
            Returns::Void
        } else if let Some(&id) = by_oid.get(&f.relation) {
            Returns::Rows { relation: id }
        } else if f.of_table {
            // Rows of a relation the role may not read: not callable for it.
            continue;
        } else if !f.columns.is_empty() {
            // An unnamed one is called by its place, as in Postgres.
            let named = |(i, (name, ..)): (usize, &(Option<String>, u32, u32, bool))| match name.as_deref() {
                None | Some("") => format!("column{}", i + 1),
                Some(name) => name.to_owned(),
            };
            let names: Vec<String> = f.columns.iter().enumerate().map(named).collect();
            let columns = listed(names.iter().map(String::as_str), f.columns.iter().map(|(_, t, a, v)| (*t, *a, *v)));
            let shape =
                Relation { schema: &f.schema, name: &f.name, columns: columns.columns(), unique: Keys::default() };
            Returns::Rows { relation: schema.add_shape(&shape) }
        } else {
            Returns::Scalar { type_oid: f.returns }
        };
        let args: Listed = f.args.iter().map(|(name, t, array)| Arg { name, type_oid: *t, array: *array }).collect();
        schema.add_function(&Function {
            schema: &f.schema,
            name: &f.name,
            args: args.args(),
            defaults: f.defaults,
            volatile: f.volatile,
            set: f.set,
            returns,
        });
    }
    for k in loaded.foreign_keys {
        let k: LoadedKey = serde_json::from_str(k.get())?;
        let (Some(&from), Some(&to)) = (by_oid.get(&k.from), by_oid.get(&k.to)) else { continue };
        let (from_columns, to_columns) = (Names::text(&k.from_columns), Names::text(&k.to_columns));
        // A key over a column the role may not read is left out by `add_foreign_key`.
        schema.add_foreign_key(&ForeignKey {
            name: &k.name,
            from,
            from_columns: Names::of(&from_columns),
            to,
            to_columns: Names::of(&to_columns),
        });
    }
    schema.done();
    Ok(schema)
}

/// Columns of these names, and of these types: `(type oid, array type oid, variable length)`.
fn listed<'a>(names: impl Iterator<Item = &'a str>, types: impl Iterator<Item = (u32, u32, bool)>) -> Listed {
    let column = |(name, (type_oid, array_oid, variable_length))| Column { name, type_oid, array_oid, variable_length };
    names.zip(types).map(column).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{Names, Returns, build, exposed, statement_timeout_ms, timeout_ms};

    #[test]
    fn role_timeouts_are_read_as_postgres_reads_them() {
        assert_eq!(timeout_ms("10s"), Some(10_000));
        assert_eq!(timeout_ms("2500"), Some(2500));
        assert_eq!(timeout_ms("1.5s"), Some(1500));
        assert_eq!(timeout_ms("1min"), Some(60_000));
        assert_eq!(timeout_ms("500us"), Some(1));
        assert_eq!(timeout_ms("0"), Some(0));
        assert_eq!(timeout_ms("'5s'"), Some(5000));
        assert_eq!(timeout_ms("5 parsecs"), None);
        assert_eq!(timeout_ms(""), None);
        assert_eq!(statement_timeout_ms(Some(10_000), 3000, 60_000), 10_000, "the role's own replaces the default");
        assert_eq!(statement_timeout_ms(Some(120_000), 3000, 60_000), 60_000, "never past the deadline");
        assert_eq!(statement_timeout_ms(Some(0), 3000, 60_000), 60_000, "off means the deadline");
        assert_eq!(statement_timeout_ms(None, 3000, 60_000), 3000);
    }

    #[test]
    fn the_catalogue_answer_becomes_the_cache() {
        let json = br#"{"relations": [
            {"oid": 10, "schema": "public", "name": "authors", "columns": [["id", 20, 1016, false], ["name", 25, 1009, true]],
             "unique": [["id"]]},
            {"oid": 11, "schema": "public", "name": "posts", "columns": [["id", 20, 1016, false], ["author_id", 20, 1016, false]],
             "unique": [["id"], null]}],
          "foreign_keys": [
            {"name": "posts_author_id_fkey", "from": 11, "to": 10, "from_columns": ["author_id"], "to_columns": ["id"]},
            {"name": "hidden", "from": 11, "to": 10, "from_columns": ["secret"], "to_columns": ["id"]},
            {"name": "elsewhere", "from": 11, "to": 99, "from_columns": ["author_id"], "to_columns": ["id"]}]}"#;
        let s = build(json).unwrap();
        let posts = s.find("public", "posts").unwrap();
        assert_eq!(s.relation(posts).columns.len(), 2);
        assert!(s.relation(posts).is_unique(Names::of("id")));
        assert_eq!(s.foreign_keys().len(), 1, "keys over unreadable columns or other relations are left out");
        assert_eq!(s.foreign_keys().next().unwrap().name, "posts_author_id_fkey");
        assert!(build(b"{}").is_err());
    }

    /// Whatever a schema is full of: what stays in memory is smaller than the answer it was read from, which has a
    /// limit. Each is given in as few bytes as it can have.
    #[test]
    fn the_cache_takes_less_than_the_answer_it_was_read_from() {
        let some = |n: usize, one: &dyn Fn(usize) -> String| (0..n).map(one).collect::<Vec<_>>().join(", ");
        let answer = |relations: String, keys: String, functions: String| {
            format!(r#"{{"relations" : [{relations}], "foreign_keys" : [{keys}], "functions" : [{functions}]}}"#)
        };
        let relation = |i: usize, columns: &str, unique: &str| {
            format!(
                r#"{{"oid" : {}, "schema" : "a", "name" : "{i:x}", "columns" : [{columns}], "unique" : [{unique}]}}"#,
                16384 + i
            )
        };
        let function = |i: usize, args: &str, columns: &str| {
            format!(
                r#"{{"schema" : "a", "name" : "{i:x}", "volatile" : true, "set" : true, "returns" : 2249, "relation" : 0, "defaults" : 0, "of_table" : false, "args" : [{args}], "columns" : [{columns}]}}"#
            )
        };
        let column = r#"["a", 23, 0, false]"#;
        let columns = some(1600, &|i| format!(r#"["{i:x}", 23, 0, false]"#));
        let list = |part: &str, n: usize| vec![part; n].join(", ");
        for (what, answer) in [
            ("tables of a column", answer(some(3000, &|i| relation(i, column, "")), String::new(), String::new())),
            ("columns", answer(some(40, &|i| relation(i, &columns, "")), String::new(), String::new())),
            (
                "unique keys",
                answer(some(3, &|i| relation(i, column, &list(r#"["a"]"#, 9000))), String::new(), String::new()),
            ),
            (
                "foreign keys",
                answer(
                    relation(0, column, ""),
                    list(
                        r#"{"name" : "a", "from" : 16384, "to" : 16384, "from_columns" : ["a"], "to_columns" : ["a"]}"#,
                        3000,
                    ),
                    String::new(),
                ),
            ),
            ("functions", answer(String::new(), String::new(), some(3000, &|i| function(i, "", "")))),
            (
                "arguments",
                answer(String::new(), String::new(), some(300, &|i| function(i, &list(r#"["", 23, false]"#, 100), ""))),
            ),
            (
                "rows",
                answer(
                    String::new(),
                    String::new(),
                    some(300, &|i| function(i, "", &list("[null, 23, 0, false]", 100))),
                ),
            ),
        ] {
            let schema = build(answer.as_bytes()).unwrap();
            println!("{what}: {} bytes of {}", schema.bytes(), answer.len());
            assert!(schema.bytes() < answer.len(), "{what}: {} bytes of {}", schema.bytes(), answer.len());
        }
    }

    #[test]
    fn functions_return_nothing_a_value_or_rows() {
        let json = br#"{"relations": [
            {"oid": 10, "schema": "api", "name": "authors", "columns": [["id", 20, 1016, false]], "unique": [["id"]]}],
          "foreign_keys": [],
          "functions": [
            {"schema": "api", "name": "ping", "volatile": true, "set": false, "returns": 2278, "relation": 0,
             "defaults": 0, "args": [], "columns": []},
            {"schema": "api", "name": "add", "volatile": false, "set": false, "returns": 23, "relation": 0,
             "defaults": 1, "args": [["a", 23, false], ["b", 1007, true]], "columns": []},
            {"schema": "api", "name": "authors_of", "volatile": false, "set": true, "returns": 99, "relation": 10,
             "defaults": 0, "args": [["n", 25, false]], "columns": [["id", 20, 1016, false], ["secret", 25, 1009, true]]},
            {"schema": "api", "name": "pairs", "volatile": false, "set": true, "returns": 2249, "relation": 0,
             "defaults": 0, "args": [], "columns": [["x", 23, 1007, false], [null, 25, 1009, true]]},
            {"schema": "api", "name": "closed_rows", "volatile": false, "set": true, "returns": 98, "relation": 77, "of_table": true,
             "defaults": 0, "args": [], "columns": [["id", 20, 1016, false]]}]}"#;
        let s = build(json).unwrap();
        assert_eq!(s.functions("api", "ping").next().unwrap().returns, Returns::Void);
        let add = s.functions("api", "add").next().unwrap();
        assert_eq!((add.returns, add.args.len(), add.defaults), (Returns::Scalar { type_oid: 23 }, 2, 1));
        assert_eq!(add.args.iter().map(|a| a.array).collect::<Vec<_>>(), [false, true]);
        let authors = s.find("api", "authors").unwrap();
        assert_eq!(s.functions("api", "authors_of").next().unwrap().returns, Returns::Rows { relation: authors });
        let Returns::Rows { relation } = s.functions("api", "pairs").next().unwrap().returns else { panic!() };
        let names: Vec<&str> = s.relation(relation).columns.iter().map(|c| c.name).collect();
        assert_eq!(names, ["x", "column2"]);
        assert!(s.find("api", "pairs").is_none(), "a function's rows are no relation by name");
        assert!(s.functions("api", "closed_rows").next().is_none(), "rows of a closed table: not callable");
    }

    #[test]
    fn system_schemas_are_never_exposed() {
        let asked: Vec<String> = ["public", "auth", "pg_catalog", "api", "_platform", "extensions"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(exposed(&asked), ["public", "api"]);
    }
}
