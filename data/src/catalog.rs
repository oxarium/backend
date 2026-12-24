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

use crate::schema::{Column, ForeignKey, Relation, RelationId, Schema};

/// Schemas that are never exposed, whatever the setting says (besides `pg_*` and those the
/// bootstrap superuser owns).
pub const SYSTEM_SCHEMAS: [&str; 7] =
    ["information_schema", "auth", "auth_private", "billing", "ledger", "extensions", "_platform"];

/// `$1`: the role (`anon`, `authenticated`, `service_role`); `$2`: the exposed schemas (`text[]`).
/// Every name is qualified: the statement runs on the tenant's database.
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
AND a.attnum OPERATOR(pg_catalog.=) k.attnum)) AS keys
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
     AND k.conrelid IN (SELECT attrelid FROM col) AND k.confrelid IN (SELECT attrelid FROM col))
SELECT pg_catalog.json_build_object(
  'relations', COALESCE((SELECT pg_catalog.json_agg(pg_catalog.json_build_object(
                  'oid', r.oid::pg_catalog.int8, 'schema', r.nspname, 'name', r.relname, 'columns', col.cols,
                  'unique', COALESCE(uq.keys, '[]'::pg_catalog.json)) ORDER BY r.nspname, r.relname)
                 FROM r JOIN col ON col.attrelid OPERATOR(pg_catalog.=) r.oid
                 LEFT JOIN uq ON uq.indrelid OPERATOR(pg_catalog.=) r.oid), '[]'::pg_catalog.json),
  'foreign_keys', COALESCE((SELECT fks FROM fk), '[]'::pg_catalog.json))::pg_catalog.text";

/// The exposed schemas of a setting that may be asked for: the system's are never among them.
pub fn exposed(schemas: &[String]) -> Vec<String> {
    schemas.iter().filter(|s| !s.starts_with("pg_") && !SYSTEM_SCHEMAS.contains(&s.as_str())).cloned().collect()
}

#[derive(Deserialize)]
struct Loaded {
    relations: Vec<LoadedRelation>,
    foreign_keys: Vec<LoadedKey>,
}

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
    let loaded: Loaded = serde_json::from_slice(json)?;
    let mut schema = Schema::new();
    let mut by_oid: HashMap<u32, RelationId> = HashMap::new();
    for r in loaded.relations {
        let columns = r
            .columns
            .into_iter()
            .map(|(name, type_oid, array_oid, variable_length)| Column { name, type_oid, array_oid, variable_length })
            .collect();
        let unique = r.unique.into_iter().flatten().collect();
        if let Some(id) = schema.add_relation(Relation { schema: r.schema, name: r.name, columns, unique }) {
            by_oid.insert(r.oid, id);
        }
    }
    for k in loaded.foreign_keys {
        let (Some(&from), Some(&to)) = (by_oid.get(&k.from), by_oid.get(&k.to)) else { continue };
        // A key over a column the role may not read is left out by `add_foreign_key`.
        schema.add_foreign_key(ForeignKey {
            name: k.name,
            from,
            from_columns: k.from_columns,
            to,
            to_columns: k.to_columns,
        });
    }
    Ok(schema)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{build, exposed};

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
        assert!(s.relation(posts).is_unique(&["id".to_owned()]));
        assert_eq!(s.foreign_keys().len(), 1, "keys over unreadable columns or other relations are left out");
        assert_eq!(s.foreign_keys()[0].name, "posts_author_id_fkey");
        assert!(build(b"{}").is_err());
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
