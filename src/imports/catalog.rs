//! Reading the source's catalog (migration.md "What is restored"). Every
//! query answers one `jsonb` per row, decoded with serde, and is bounded in
//! rows; nothing here writes anything.
//!
//! The session's `search_path` is `pg_catalog` plus the schemas that hold
//! extensions and are not restored, so `format_type`, `pg_get_expr` and the
//! `pg_get_*def` functions qualify every user object and leave extension
//! types and functions unqualified (they resolve in the target, where the
//! agent installs the allowed extensions).

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::JobError;
use super::source::{SourceConn, query_error};
use crate::db::pgwire::Statement;

/// Schemas Supabase manages; never restored, reported when present.
pub const SUPABASE_SCHEMAS: &[&str] = &[
    "auth",
    "storage",
    "realtime",
    "_realtime",
    "supabase_functions",
    "supabase_migrations",
    "extensions",
    "graphql",
    "graphql_public",
    "pgsodium",
    "pgsodium_masks",
    "vault",
    "net",
    "pgbouncer",
    "cron",
    "_analytics",
    "_supavisor",
    "pgtle",
];

/// Extensions of the Supabase platform (reported with `supabase: true`).
pub const SUPABASE_EXTENSIONS: &[&str] = &[
    "pg_graphql",
    "pgsodium",
    "supabase_vault",
    "pg_net",
    "pgjwt",
    "pg_cron",
    "pg_stat_monitor",
    "pgaudit",
    "pg_tle",
    "wrappers",
    "http",
    "pg_hashids",
    "index_advisor",
    "hypopg",
];

/// Rows per catalog query (migration.md "Limits"); more fails the import.
const ROWS_MAX: usize = 20_000;

#[derive(Debug, Deserialize)]
pub struct Extension {
    pub name: String,
    pub version: Option<String>,
    pub schema: String,
}

#[derive(Debug, Deserialize)]
pub struct TypeRow {
    pub schema: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub labels: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct Column {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub not_null: bool,
    pub default: Option<String>,
    /// `a` (always), `d` (by default) or empty.
    pub identity: String,
    /// `s` (stored) or empty.
    pub generated: String,
    pub collation: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Table {
    pub schema: String,
    pub name: String,
    /// `r`, `p` (partitioned) or `f` (foreign).
    pub kind: String,
    /// `u` = unlogged.
    pub persistence: String,
    pub rls: bool,
    pub partition: bool,
    pub columns: Vec<Column>,
}

#[derive(Debug, Deserialize)]
pub struct Sequence {
    pub schema: String,
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub start: i64,
    pub increment: i64,
    pub min: i64,
    pub max: i64,
    pub cache: i64,
    pub cycle: bool,
    pub last_value: Option<i64>,
    pub owned_schema: Option<String>,
    pub owned_table: Option<String>,
    pub owned_column: Option<String>,
    pub identity: bool,
}

#[derive(Debug, Deserialize)]
pub struct Constraint {
    pub schema: String,
    pub table: String,
    pub name: String,
    /// `p`, `u`, `x`, `c` or `f`.
    #[serde(rename = "type")]
    pub kind: String,
    pub def: String,
    pub foreign_schema: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Index {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub def: String,
    /// On a materialized view (created after the views).
    pub on_view: bool,
}

#[derive(Debug, Deserialize)]
pub struct View {
    pub schema: String,
    pub name: String,
    pub materialized: bool,
    pub def: String,
    pub options: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct Function {
    pub schema: String,
    pub name: String,
    pub args: String,
    /// `f`, `p`, `a` (aggregate) or `w` (window).
    pub kind: String,
    pub language: String,
    pub def: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Trigger {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub def: String,
}

#[derive(Debug, Deserialize)]
pub struct PolicyRow {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub permissive: bool,
    pub roles: Vec<String>,
    pub command: String,
    pub using: Option<String>,
    pub with_check: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Grant {
    pub grantee: String,
    pub grants: u64,
}

#[derive(Debug, Deserialize)]
pub struct Unsupported {
    pub kind: String,
    pub name: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Catalog {
    pub extensions: Vec<Extension>,
    /// Schemas to restore, in name order.
    pub schemas: Vec<String>,
    /// Supabase-managed schemas present at the source.
    pub supabase_schemas: Vec<String>,
    pub types: Vec<TypeRow>,
    pub tables: Vec<Table>,
    pub sequences: Vec<Sequence>,
    pub constraints: Vec<Constraint>,
    pub indexes: Vec<Index>,
    pub views: Vec<View>,
    pub functions: Vec<Function>,
    pub triggers: Vec<Trigger>,
    pub policies: Vec<PolicyRow>,
    pub grants: Vec<Grant>,
    pub unsupported: Vec<Unsupported>,
}

/// `'text'` for SQL built here (`standard_conforming_strings` is on).
pub fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// `"name"`, for identifiers read from a catalog.
pub fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// `"schema"."name"`.
pub fn qualified(schema: &str, name: &str) -> String {
    format!("{}.{}", ident(schema), ident(name))
}

/// Whether a catalog name can be used as an identifier (Postgres truncates
/// at 63 bytes; NUL cannot be sent).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 63 && !name.contains('\0')
}

fn excluded_array() -> String {
    let names: Vec<String> = SUPABASE_SCHEMAS.iter().map(|s| literal(s)).collect();
    format!("ARRAY[{}]::text[]", names.join(", "))
}

/// SQL condition on `n` (a `pg_namespace` row): a schema to restore.
fn schema_filter() -> String {
    format!(
        "(n.nspname NOT LIKE 'pg\\_%' AND n.nspname <> 'information_schema' AND n.nspname <> ALL ({}))",
        excluded_array()
    )
}

/// SQL condition: the object `oid` of catalog `class` is not part of an extension.
fn not_extension_member(class: &str, oid: &str) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM pg_depend dx WHERE dx.classid = '{class}'::regclass AND dx.objid = {oid} AND dx.deptype = 'e')"
    )
}

pub async fn rows<T: DeserializeOwned>(conn: &mut SourceConn, sql: &str) -> Result<Vec<T>, JobError> {
    rows_with(conn, sql, Vec::new()).await
}

pub async fn rows_with<T: DeserializeOwned>(
    conn: &mut SourceConn,
    sql: &str,
    params: Vec<Option<String>>,
) -> Result<Vec<T>, JobError> {
    let mut results = conn.pipeline(&[Statement { sql, params }], ROWS_MAX).await.map_err(|e| match e {
        crate::db::pgwire::PgError::Protocol(p) if p.contains("more than") => {
            JobError::new("source_invalid", "The source's catalog is larger than an import handles.")
        }
        other => query_error(&other),
    })?;
    let result = results.pop().unwrap_or_default();
    result
        .rows
        .into_iter()
        .map(|row| {
            let text = row.into_iter().next().flatten().unwrap_or_else(|| "null".to_owned());
            serde_json::from_str(&text).map_err(|e| {
                tracing::warn!(error = %e, "import catalog row did not decode");
                JobError::new("source_invalid", "The source's catalog has an unexpected shape.")
            })
        })
        .collect()
}

/// Runs `sql` under a savepoint: an error (a missing table, a permission)
/// leaves the snapshot transaction usable and answers `None`.
pub async fn optional<T: DeserializeOwned>(conn: &mut SourceConn, sql: &str) -> Result<Option<Vec<T>>, JobError> {
    conn.simple("SAVEPOINT oxa_optional").await.map_err(|e| query_error(&e))?;
    match rows(conn, sql).await {
        Ok(found) => {
            conn.simple("RELEASE SAVEPOINT oxa_optional").await.map_err(|e| query_error(&e))?;
            Ok(Some(found))
        }
        Err(_) => {
            conn.simple("ROLLBACK TO SAVEPOINT oxa_optional").await.map_err(|e| query_error(&e))?;
            Ok(None)
        }
    }
}

/// Opens the snapshot and reads everything the restore needs.
pub async fn read(conn: &mut SourceConn) -> Result<Catalog, JobError> {
    conn.simple("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY").await.map_err(|e| query_error(&e))?;
    let mut c = Catalog {
        extensions: rows(
            conn,
            "SELECT jsonb_build_object('name', e.extname, 'version', e.extversion, 'schema', n.nspname) \
             FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace ORDER BY e.extname",
        )
        .await?,
        ..Catalog::default()
    };
    let filter = schema_filter();
    c.schemas =
        rows(conn, &format!("SELECT to_jsonb(n.nspname::text) FROM pg_namespace n WHERE {filter} ORDER BY 1")).await?;
    c.supabase_schemas = rows(
        conn,
        &format!(
            "SELECT to_jsonb(n.nspname::text) FROM pg_namespace n WHERE n.nspname = ANY ({}) ORDER BY 1",
            excluded_array()
        ),
    )
    .await?;
    // Extension schemas that are not restored go on the search path.
    let mut path = vec!["pg_catalog".to_owned()];
    for ext in &c.extensions {
        if !c.schemas.contains(&ext.schema) && !path.contains(&ext.schema) && valid_name(&ext.schema) {
            path.push(ext.schema.clone());
        }
    }
    let path: Vec<String> = path.iter().map(|s| ident(s)).collect();
    conn.simple(&format!("SET LOCAL search_path TO {}", path.join(", "))).await.map_err(|e| query_error(&e))?;

    c.types = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'name', t.typname, 'kind', t.typtype::text, \
               'labels', CASE WHEN t.typtype = 'e' THEN (SELECT jsonb_agg(e.enumlabel ORDER BY e.enumsortorder) \
                                                         FROM pg_enum e WHERE e.enumtypid = t.oid) END) \
             FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace \
             WHERE {filter} AND t.typtype IN ('e', 'd', 'c', 'r') \
               AND (t.typtype <> 'c' OR (SELECT relkind FROM pg_class WHERE oid = t.typrelid) = 'c') \
               AND {} ORDER BY t.oid",
            not_extension_member("pg_type", "t.oid")
        ),
    )
    .await?;
    c.tables = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'name', c.relname, 'kind', c.relkind::text, \
               'persistence', c.relpersistence::text, 'rls', c.relrowsecurity, 'partition', c.relispartition, \
               'columns', (SELECT coalesce(jsonb_agg(jsonb_build_object( \
                   'name', a.attname, 'type', format_type(a.atttypid, a.atttypmod), 'not_null', a.attnotnull, \
                   'default', pg_get_expr(d.adbin, d.adrelid), 'identity', a.attidentity::text, \
                   'generated', a.attgenerated::text, \
                   'collation', CASE WHEN a.attcollation <> 0 AND a.attcollation <> t.typcollation THEN \
                       (SELECT quote_ident(cn.nspname) || '.' || quote_ident(co.collname) FROM pg_collation co \
                        JOIN pg_namespace cn ON cn.oid = co.collnamespace WHERE co.oid = a.attcollation) END) \
                   ORDER BY a.attnum), '[]'::jsonb) \
                 FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid \
                 LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
                 WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped)) \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE {filter} AND c.relkind IN ('r', 'p', 'f') AND {} ORDER BY c.oid",
            not_extension_member("pg_class", "c.oid")
        ),
    )
    .await?;
    c.sequences = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'name', c.relname, 'type', format_type(s.seqtypid, NULL), \
               'start', s.seqstart, 'increment', s.seqincrement, 'min', s.seqmin, 'max', s.seqmax, \
               'cache', s.seqcache, 'cycle', s.seqcycle, 'last_value', ps.last_value, \
               'owned_schema', tn.nspname, 'owned_table', tc.relname, 'owned_column', ta.attname, \
               'identity', coalesce(dep.deptype = 'i', false)) \
             FROM pg_sequence s JOIN pg_class c ON c.oid = s.seqrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
             LEFT JOIN pg_sequences ps ON ps.schemaname = n.nspname AND ps.sequencename = c.relname \
             LEFT JOIN pg_depend dep ON dep.classid = 'pg_class'::regclass AND dep.objid = c.oid \
                  AND dep.refclassid = 'pg_class'::regclass AND dep.deptype IN ('a', 'i') \
             LEFT JOIN pg_class tc ON tc.oid = dep.refobjid \
             LEFT JOIN pg_namespace tn ON tn.oid = tc.relnamespace \
             LEFT JOIN pg_attribute ta ON ta.attrelid = dep.refobjid AND ta.attnum = dep.refobjsubid \
             WHERE {filter} AND {} ORDER BY c.oid",
            not_extension_member("pg_class", "c.oid")
        ),
    )
    .await?;
    c.constraints = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'table', c.relname, 'name', con.conname, \
               'type', con.contype::text, 'def', pg_get_constraintdef(con.oid), 'foreign_schema', fn.nspname) \
             FROM pg_constraint con JOIN pg_class c ON c.oid = con.conrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             LEFT JOIN pg_class fc ON fc.oid = con.confrelid LEFT JOIN pg_namespace fn ON fn.oid = fc.relnamespace \
             WHERE {filter} AND c.relkind = 'r' AND NOT c.relispartition AND con.contype IN ('p', 'u', 'x', 'c', 'f') \
             ORDER BY CASE con.contype WHEN 'p' THEN 0 WHEN 'u' THEN 1 WHEN 'x' THEN 2 WHEN 'c' THEN 3 ELSE 4 END, \
                      con.oid"
        ),
    )
    .await?;
    c.indexes = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'table', c.relname, 'name', ic.relname, \
               'def', pg_get_indexdef(i.indexrelid), 'on_view', c.relkind = 'm') \
             FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid JOIN pg_class c ON c.oid = i.indrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE {filter} AND c.relkind IN ('r', 'm') AND NOT c.relispartition \
               AND NOT EXISTS (SELECT 1 FROM pg_constraint con WHERE con.conindid = i.indexrelid \
                                                              AND con.contype IN ('p', 'u', 'x')) \
             ORDER BY ic.oid"
        ),
    )
    .await?;
    c.views = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'name', c.relname, 'materialized', c.relkind = 'm', \
               'def', pg_get_viewdef(c.oid), 'options', to_jsonb(c.reloptions)) \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE {filter} AND c.relkind IN ('v', 'm') AND {} ORDER BY c.oid",
            not_extension_member("pg_class", "c.oid")
        ),
    )
    .await?;
    c.functions = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'name', p.proname, \
               'args', pg_get_function_identity_arguments(p.oid), 'kind', p.prokind::text, 'language', l.lanname, \
               'def', CASE WHEN p.prokind IN ('f', 'p') AND l.lanname IN ('sql', 'plpgsql') \
                           THEN pg_get_functiondef(p.oid) END) \
             FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_language l ON l.oid = p.prolang \
             WHERE {filter} AND {} ORDER BY p.oid",
            not_extension_member("pg_proc", "p.oid")
        ),
    )
    .await?;
    c.triggers = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'table', c.relname, 'name', t.tgname, \
               'def', pg_get_triggerdef(t.oid)) \
             FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE {filter} AND NOT t.tgisinternal AND NOT c.relispartition ORDER BY t.oid"
        ),
    )
    .await?;
    c.policies = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', p.schemaname, 'table', p.tablename, 'name', p.policyname, \
               'permissive', p.permissive = 'PERMISSIVE', 'roles', to_jsonb(p.roles::text[]), 'command', p.cmd, \
               'using', p.qual, 'with_check', p.with_check) \
             FROM pg_policies p JOIN pg_namespace n ON n.nspname = p.schemaname \
             WHERE {filter} ORDER BY p.schemaname, p.tablename, p.policyname LIMIT 1001"
        ),
    )
    .await?;
    c.grants = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('grantee', r.rolname, 'grants', count(*)) \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             CROSS JOIN LATERAL aclexplode(c.relacl) a JOIN pg_roles r ON r.oid = a.grantee \
             WHERE {filter} AND c.relacl IS NOT NULL AND c.relkind IN ('r', 'p', 'v', 'm', 'S') \
               AND r.rolname IN ('anon', 'authenticated', 'service_role', 'supabase_read_only_user') \
             GROUP BY r.rolname ORDER BY r.rolname"
        ),
    )
    .await?;
    c.unsupported = rows(
        conn,
        &format!(
            "SELECT jsonb_build_object('kind', 'publication', 'name', p.pubname, \
                                       'reason', 'logical replication is not carried over') FROM pg_publication p \
             UNION ALL \
             SELECT jsonb_build_object('kind', 'rule', 'name', r.schemaname || '.' || r.tablename || '.' || r.rulename, \
                                       'reason', 'rules are not restored') \
               FROM pg_rules r JOIN pg_namespace n ON n.nspname = r.schemaname WHERE {filter} \
             UNION ALL \
             SELECT jsonb_build_object('kind', 'event_trigger', 'name', e.evtname, \
                                       'reason', 'event triggers need a superuser') \
               FROM pg_event_trigger e WHERE {} \
             UNION ALL \
             SELECT jsonb_build_object('kind', 'large_objects', 'name', count(*)::text, \
                                       'reason', 'large objects are not restored') \
               FROM pg_largeobject_metadata HAVING count(*) > 0 \
             UNION ALL \
             SELECT jsonb_build_object('kind', 'comments', 'name', count(*)::text, \
                                       'reason', 'comments are not restored') \
               FROM pg_description d JOIN pg_class c ON d.classoid = 'pg_class'::regclass AND d.objoid = c.oid \
               JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {filter} HAVING count(*) > 0",
            not_extension_member("pg_event_trigger", "e.oid")
        ),
    )
    .await?;
    let storage: Option<Vec<Value>> = optional(
        conn,
        "SELECT jsonb_build_object('buckets', (SELECT count(*) FROM storage.buckets), \
                                   'objects', (SELECT count(*) FROM storage.objects))",
    )
    .await?;
    if let Some(found) = storage.and_then(|mut v| v.pop()) {
        let objects = found["objects"].as_i64().unwrap_or(0);
        if objects > 0 || found["buckets"].as_i64().unwrap_or(0) > 0 {
            c.unsupported.push(Unsupported {
                kind: "storage".to_owned(),
                name: format!("{} buckets, {objects} objects", found["buckets"].as_i64().unwrap_or(0)),
                reason: "there is no object storage product; copy the files yourself".to_owned(),
            });
        }
    }
    let cron: Option<Vec<i64>> = optional(conn, "SELECT to_jsonb(count(*)) FROM cron.job").await?;
    if let Some(n) = cron.and_then(|mut v| v.pop()).filter(|n| *n > 0) {
        c.unsupported.push(Unsupported {
            kind: "cron_jobs".to_owned(),
            name: n.to_string(),
            reason: "pg_cron jobs are not carried over; use a cron service".to_owned(),
        });
    }
    Ok(c)
}

/// Ends the snapshot.
pub async fn finish(conn: &mut SourceConn) {
    let _ = conn.simple("COMMIT").await;
}
