//! Reading the source's catalog (migration.md "What is restored"). Every
//! query answers one `jsonb` per row, decoded with serde, and is bounded in
//! rows; nothing here writes anything.
//!
//! The session's `search_path` is `pg_catalog` plus the schemas that hold
//! extensions and are not restored, so `format_type`, `pg_get_expr` and the
//! `pg_get_*def` functions qualify every user object and leave extension
//! types and functions unqualified (they resolve in the target, where the
//! agent installs the allowed extensions). Those of an extension in a schema
//! that is restored come with that schema's name ([`super::names`]).

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::Notify;

use super::JobError;
use super::access::{Access, Questions};
use super::limits::{self, RoleLimit};
use super::names::Member;
use super::source::{SILENCE_MAX, SourceConn, TABLE_MAX, query_error, snapshot};
use crate::db::pgwire::Statement;
use crate::http::weight;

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

/// Rows and bytes of one answer of the source, and bytes of all that [`read`] reads (migration.md "Limits"); more
/// fails the import.
const ROWS_MAX: usize = 20_000;
const ANSWER_MAX: usize = 16 * 1024 * 1024;
const CATALOG_MAX: usize = 32 * 1024 * 1024;
/// And values in the JSON of all that [`read`] reads, and of any other answer: that has a few hundred rows. The
/// shortest take many times their length once they are read, up to 36 bytes in the catalog's types and 640 as a
/// [`Value`].
const CATALOG_VALUES_MAX: usize = 1024 * 1024;
const VALUES_MAX: usize = 64 * 1024;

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
    /// `FORCE ROW LEVEL SECURITY`.
    pub force: bool,
    pub partition: bool,
    /// Its long values are stored apart, in a table with an index of its own.
    pub toast: bool,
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
    /// As a [`Table`]'s; only a materialized view stores any.
    pub toast: bool,
    pub def: String,
    pub options: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct Function {
    pub oid: u32,
    pub schema: String,
    pub name: String,
    pub args: String,
    /// `f`, `p`, `a` (aggregate) or `w` (window).
    pub kind: String,
    pub language: String,
    /// The `search_path` and the `statement_timeout` that it sets for itself.
    pub path: Option<String>,
    pub timeout: Option<String>,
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
    /// It is for `PUBLIC`.
    pub everybody: bool,
    /// Those of `anon`, `authenticated` and `service_role` that have the rights of a role it names.
    pub here: Vec<String>,
    pub command: String,
    pub using: Option<String>,
    pub with_check: Option<String>,
}

/// A trigger on the source's `auth.users`, and the function that it calls.
#[derive(Debug, Deserialize)]
pub struct AuthTrigger {
    pub name: String,
    pub calls: String,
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
    pub members: Vec<Member>,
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
    /// What visitors may do in the schemas to restore, and how long.
    pub access: Access,
    pub limits: Vec<RoleLimit>,
    pub auth_triggers: Vec<AuthTrigger>,
    /// Tables, views, functions and types of the schemas that Supabase manages: `[schema, name]`.
    pub platform: Vec<(String, String)>,
    /// `[schema, name]` of the tables whose changes Supabase's Realtime tells.
    pub realtime: Vec<(String, String)>,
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

/// The names of what is in Supabase's schemas, as `[schema, name]`: the same question for both sides.
pub(super) fn platform_question() -> String {
    format!(
        "SELECT jsonb_build_array(n.nspname, x.name) FROM ( \
             SELECT relnamespace AS schema, relname AS name FROM pg_class WHERE relkind IN ('r', 'p', 'v', 'm', 'f', 'S') \
             UNION SELECT pronamespace, proname FROM pg_proc \
             UNION SELECT typnamespace, typname FROM pg_type WHERE typtype IN ('e', 'd', 'r')) x \
         JOIN pg_namespace n ON n.oid = x.schema WHERE n.nspname = ANY ({}) ORDER BY 1",
        excluded_array()
    )
}

/// SQL condition: the object `oid` of catalog `class` is not part of an extension.
pub(super) fn not_extension_member(class: &str, oid: &str) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM pg_depend dx WHERE dx.classid = '{class}'::regclass AND dx.objid = {oid} AND dx.deptype = 'e')"
    )
}

pub async fn rows<T: DeserializeOwned>(conn: &mut SourceConn, sql: &str) -> Result<Vec<T>, JobError> {
    rows_with(conn, sql, Vec::new()).await
}

/// [`rows`] of a statement that reads a whole table before it says anything: the source has more time for it.
pub async fn rows_of_a_table<T: DeserializeOwned>(conn: &mut SourceConn, sql: &str) -> Result<Vec<T>, JobError> {
    conn.stream_mut().wait_for(TABLE_MAX);
    let answered = rows(conn, sql).await;
    conn.stream_mut().wait_for(SILENCE_MAX);
    answered
}

pub async fn rows_with<T: DeserializeOwned>(
    conn: &mut SourceConn,
    sql: &str,
    params: Vec<Option<String>>,
) -> Result<Vec<T>, JobError> {
    let mut left = Left { bytes: ANSWER_MAX, values: VALUES_MAX };
    answer(&mut left, conn, Statement { sql, params }).await
}

/// What the answers to come may have together.
struct Left {
    bytes: usize,
    values: usize,
}

impl Left {
    const OF_CATALOG: Self = Self { bytes: CATALOG_MAX, values: CATALOG_VALUES_MAX };
}

/// [`rows`] of one of the catalog's answers.
async fn rows_of<T: DeserializeOwned>(left: &mut Left, conn: &mut SourceConn, sql: &str) -> Result<Vec<T>, JobError> {
    answer(left, conn, Statement { sql, params: Vec::new() }).await
}

/// How many values the JSON `text` has at the most: each of them opens a list or an object, or follows another one.
fn values_of(text: &str) -> usize {
    weight::opened_outside_texts(text.as_bytes()).iter().sum()
}

/// The first column of each row. An answer that passes a limit is left there, however much of it would still come; the
/// connection serves nothing after that.
async fn answer<T: DeserializeOwned>(
    left: &mut Left,
    conn: &mut SourceConn,
    ask: Statement<'_>,
) -> Result<Vec<T>, JobError> {
    let most = ANSWER_MAX.min(left.bytes);
    let (mut texts, mut rows, mut bytes, mut values, mut over) = (Vec::new(), 0, 0, 0, false);
    let full = Notify::new();
    let mut take = |row: Vec<Option<String>>| {
        let text = row.into_iter().next().flatten().unwrap_or_else(|| "null".to_owned());
        (rows, bytes, values) = (rows + 1, bytes + text.len(), values + values_of(&text));
        over = rows > ROWS_MAX || bytes > most || values > left.values;
        if over {
            full.notify_one();
        } else {
            texts.push(text);
        }
    };
    let asked = [ask];
    let answered = tokio::select! {
        biased;
        () = full.notified() => Ok(Vec::new()),
        answered = conn.pipeline_into(&asked, 0, Some(&mut take)) => answered,
    };
    if over {
        return Err(JobError::new("source_invalid", "The source's catalog is larger than an import handles."));
    }
    answered.map_err(|e| query_error(&e))?;
    (left.bytes, left.values) = (left.bytes - bytes, left.values - values);
    texts
        .iter()
        .map(|text| {
            serde_json::from_str(text).map_err(|e| {
                tracing::warn!(error = %e, "import catalog row did not decode");
                JobError::new("source_invalid", "The source's catalog has an unexpected shape.")
            })
        })
        .collect()
}

/// Counts a table with `sql` under a savepoint: an error (a missing table, a
/// permission) leaves the snapshot transaction usable and answers `None`.
async fn optional<T: DeserializeOwned>(conn: &mut SourceConn, sql: &str) -> Result<Option<Vec<T>>, JobError> {
    conn.simple("SAVEPOINT oxa_optional").await.map_err(|e| query_error(&e))?;
    match rows_of_a_table(conn, sql).await {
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
    snapshot(conn).await.map_err(|e| query_error(&e))?;
    let mut left = Left::OF_CATALOG;
    let mut c = Catalog {
        extensions: rows_of(
            &mut left,
            conn,
            "SELECT jsonb_build_object('name', e.extname, 'version', e.extversion, 'schema', n.nspname) \
             FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace ORDER BY e.extname",
        )
        .await?,
        ..Catalog::default()
    };
    let filter = schema_filter();
    c.schemas = rows_of(
        &mut left,
        conn,
        &format!("SELECT to_jsonb(n.nspname::text) FROM pg_namespace n WHERE {filter} ORDER BY 1"),
    )
    .await?;
    c.supabase_schemas = rows_of(
        &mut left,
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

    // The type of a table's rows has the table's name, and says nothing of the extension that the table is of.
    c.members = rows_of(
        &mut left,
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'name', x.name, 'extensions', jsonb_agg(DISTINCT e.extname)) \
             FROM (SELECT 'pg_class'::regclass AS class, oid, relnamespace AS schema, relname AS name FROM pg_class \
                    WHERE relkind IN ('r', 'p', 'v', 'm', 'f', 'S') \
                   UNION ALL SELECT 'pg_proc'::regclass, oid, pronamespace, proname FROM pg_proc \
                   UNION ALL SELECT 'pg_type'::regclass, t.oid, t.typnamespace, t.typname FROM pg_type t \
                    WHERE NOT EXISTS (SELECT 1 FROM pg_class r WHERE r.oid = t.typrelid AND r.relkind <> 'c') \
                   UNION ALL SELECT 'pg_operator'::regclass, oid, oprnamespace, oprname FROM pg_operator \
                   UNION ALL SELECT 'pg_opclass'::regclass, oid, opcnamespace, opcname FROM pg_opclass) x \
             JOIN pg_namespace n ON n.oid = x.schema \
             LEFT JOIN pg_depend d ON d.classid = x.class AND d.objid = x.oid AND d.deptype = 'e' \
             LEFT JOIN pg_extension e ON e.oid = d.refobjid \
             WHERE {filter} GROUP BY n.nspname, x.name HAVING bool_and(e.oid IS NOT NULL) ORDER BY n.nspname, x.name"
        ),
    )
    .await?;
    c.types = rows_of(
        &mut left,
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
    c.tables = rows_of(
        &mut left,
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'name', c.relname, 'kind', c.relkind::text, \
               'persistence', c.relpersistence::text, 'rls', c.relrowsecurity, \
               'force', c.relforcerowsecurity, 'partition', c.relispartition, 'toast', c.reltoastrelid <> 0, \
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
    c.sequences = rows_of(
        &mut left,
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
    c.constraints = rows_of(
        &mut left,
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
    c.indexes = rows_of(
        &mut left,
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
    c.views = rows_of(
        &mut left,
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'name', c.relname, 'materialized', c.relkind = 'm', \
               'toast', c.reltoastrelid <> 0, 'def', pg_get_viewdef(c.oid), 'options', to_jsonb(c.reloptions)) \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE {filter} AND c.relkind IN ('v', 'm') AND {} ORDER BY c.oid",
            not_extension_member("pg_class", "c.oid")
        ),
    )
    .await?;
    c.functions = rows_of(
        &mut left,
        conn,
        &format!(
            "SELECT jsonb_build_object('oid', p.oid::bigint, 'schema', n.nspname, 'name', p.proname, \
               'args', pg_get_function_identity_arguments(p.oid), 'kind', p.prokind::text, 'language', l.lanname, \
               'path', (SELECT substr(s, 13) FROM unnest(p.proconfig) s WHERE s LIKE 'search\\_path=%'), \
               'timeout', (SELECT substr(s, 19) FROM unnest(p.proconfig) s WHERE s LIKE 'statement\\_timeout=%'), \
               'def', CASE WHEN p.prokind IN ('f', 'p') AND l.lanname IN ('sql', 'plpgsql') \
                           THEN pg_get_functiondef(p.oid) END) \
             FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_language l ON l.oid = p.prolang \
             WHERE {filter} AND {} ORDER BY p.oid",
            not_extension_member("pg_proc", "p.oid")
        ),
    )
    .await?;
    c.triggers = rows_of(
        &mut left,
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'table', c.relname, 'name', t.tgname, \
               'def', pg_get_triggerdef(t.oid)) \
             FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE {filter} AND NOT t.tgisinternal AND NOT c.relispartition ORDER BY t.oid"
        ),
    )
    .await?;
    c.policies = rows_of(
        &mut left,
        conn,
        &format!(
            "SELECT jsonb_build_object('schema', n.nspname, 'table', c.relname, 'name', p.polname, \
               'permissive', p.polpermissive, 'everybody', 0 = ANY (p.polroles), \
               'roles', CASE WHEN 0 = ANY (p.polroles) THEN '[\"public\"]'::jsonb ELSE \
                   (SELECT coalesce(jsonb_agg(r.rolname ORDER BY r.rolname), '[]'::jsonb) FROM pg_roles r \
                    WHERE r.oid = ANY (p.polroles)) END, \
               'here', (SELECT coalesce(jsonb_agg(r.rolname ORDER BY r.rolname), '[]'::jsonb) FROM pg_roles r \
                        WHERE r.rolname IN ('anon', 'authenticated', 'service_role') \
                          AND EXISTS (SELECT 1 FROM unnest(p.polroles) x(oid) \
                                      WHERE x.oid <> 0 AND pg_has_role(r.oid, x.oid, 'USAGE'))), \
               'command', CASE p.polcmd WHEN 'r' THEN 'SELECT' WHEN 'a' THEN 'INSERT' WHEN 'w' THEN 'UPDATE' \
                                        WHEN 'd' THEN 'DELETE' ELSE 'ALL' END, \
               'using', pg_get_expr(p.polqual, p.polrelid), 'with_check', pg_get_expr(p.polwithcheck, p.polrelid)) \
             FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE {filter} OR (n.nspname = 'realtime' AND c.relname = 'messages' \
                                AND EXISTS (SELECT 1 FROM pg_proc f WHERE f.pronamespace = n.oid AND f.proname = 'topic')) \
             ORDER BY n.nspname, c.relname, p.polname"
        ),
    )
    .await?;
    let access = Questions::about(&filter);
    c.access = Access {
        schemas: rows_of(&mut left, conn, &access.schemas).await?,
        relations: rows_of(&mut left, conn, &access.relations).await?,
        routines: rows_of(&mut left, conn, &access.routines).await?,
        sequences: rows_of(&mut left, conn, &access.sequences).await?,
    };
    c.limits = rows_of(&mut left, conn, limits::QUESTION).await?;
    c.auth_triggers = rows_of(
        &mut left,
        conn,
        "SELECT jsonb_build_object('name', t.tgname, 'calls', fn.nspname || '.' || p.proname || '()') \
         FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_namespace fn ON fn.oid = p.pronamespace \
         WHERE n.nspname = 'auth' AND c.relname = 'users' AND NOT t.tgisinternal ORDER BY t.tgname",
    )
    .await?;
    c.platform = rows_of(&mut left, conn, &platform_question()).await?;
    c.realtime = rows_of(
        &mut left,
        conn,
        &format!(
            "SELECT jsonb_build_array(n.nspname, t.tablename) \
             FROM pg_publication_tables t JOIN pg_namespace n ON n.nspname = t.schemaname \
             WHERE t.pubname = 'supabase_realtime' AND {filter} ORDER BY n.nspname, t.tablename"
        ),
    )
    .await?;
    c.grants = rows_of(
        &mut left,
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
    c.unsupported = rows_of(
        &mut left,
        conn,
        &format!(
            "SELECT jsonb_build_object('kind', 'publication', 'name', p.pubname, \
                                       'reason', 'logical replication is not carried over') \
               FROM pg_publication p WHERE p.pubname NOT LIKE 'supabase\\_realtime%' \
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

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::db::pgwire::PgConn;
    use crate::imports::source::Patient;

    const MIB: usize = 1024 * 1024;

    fn message(tag: u8, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(body.len() + 4).unwrap_or(0);
        [&[tag][..], &len.to_be_bytes(), body].concat()
    }

    /// A source that answers each request with `rows` JSON strings of `len` bytes. The task ends with its connection
    /// and says how many rows went out.
    fn source(rows: usize, len: usize) -> (SourceConn, tokio::task::JoinHandle<usize>) {
        source_of(rows, format!("\"{}\"", "x".repeat(len - 2)))
    }

    /// The same with this JSON in each row.
    fn source_of(rows: usize, text: String) -> (SourceConn, tokio::task::JoinHandle<usize>) {
        let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
        let size = u32::try_from(text.len()).unwrap_or(0);
        let row = message(b'D', &[&[0, 1][..], &size.to_be_bytes(), text.as_bytes()].concat());
        let served = tokio::spawn(async move {
            let (mut sent, mut request) = (0, Vec::new());
            loop {
                while !request.ends_with(&message(b'S', b"")) {
                    if !theirs.read_buf(&mut request).await.is_ok_and(|n| n > 0) {
                        return sent;
                    }
                }
                request.clear();
                for _ in 0..rows {
                    if theirs.write_all(&row).await.is_err() {
                        return sent;
                    }
                    sent += 1;
                }
                let end = [message(b'C', b"SELECT\0"), message(b'Z', b"T")].concat();
                if theirs.write_all(&end).await.is_err() {
                    return sent;
                }
            }
        });
        (PgConn::new(Patient::new(Box::new(ours), SILENCE_MAX)), served)
    }

    #[tokio::test]
    async fn an_answer_is_left_where_it_passes_a_limit() {
        let count = |answer: Result<Vec<String>, JobError>| answer.map(|found| found.len()).map_err(|e| e.code);
        let (mut conn, _) = source(ROWS_MAX, 10);
        assert_eq!(count(rows(&mut conn, "SELECT").await), Ok(ROWS_MAX));
        let (mut conn, _) = source(16, MIB);
        assert_eq!(count(rows(&mut conn, "SELECT").await), Ok(16));
        assert_eq!(count(rows(&mut conn, "SELECT").await), Ok(16), "each for itself");

        let (mut conn, _) = source(ROWS_MAX + 1, 10);
        assert_eq!(count(rows(&mut conn, "SELECT").await), Err("source_invalid"));
        // No end in sight: nothing is read long after the limit, and no other answer is taken from there.
        for len in [10, MIB] {
            let (mut conn, served) = source(usize::MAX, len);
            assert_eq!(count(rows(&mut conn, "SELECT").await), Err("source_invalid"));
            assert!(count(rows(&mut conn, "SELECT").await).is_err());
            drop(conn);
            let sent = served.await.unwrap_or(usize::MAX);
            assert!(sent <= ROWS_MAX * 2 && sent.saturating_mul(len) <= ANSWER_MAX * 2, "{sent} rows of {len} bytes");
        }

        let (mut conn, _) = source(12, MIB);
        let mut left = Left::OF_CATALOG;
        for of_both in [Ok(12), Ok(12), Err("source_invalid")] {
            assert_eq!(count(rows_of(&mut left, &mut conn, "SELECT").await), of_both);
        }
    }

    #[tokio::test]
    async fn an_answer_of_very_many_values_is_not_read() {
        let labels =
            |many: usize| format!(r#"{{"schema":"a","name":"b","kind":"e","labels":[{}""]}}"#, "\"\",".repeat(many));
        let count = |answer: Result<Vec<TypeRow>, JobError>| {
            let labels = |found: Vec<TypeRow>| found.iter().flat_map(|t| &t.labels).map(Vec::len).sum::<usize>();
            answer.map(labels).map_err(|e| e.code)
        };
        // As many as a catalog may have in all its answers, and more.
        let mut left = Left::OF_CATALOG;
        for read in [Ok(500_002), Ok(500_002), Err("source_invalid")] {
            let (mut conn, _) = source_of(2, labels(250_000));
            assert_eq!(count(rows_of(&mut left, &mut conn, "SELECT").await), read);
        }

        // As any JSON they would take hundreds of MiB.
        let any = |answer: Result<Vec<Value>, JobError>| answer.map(|found| found.len()).map_err(|e| e.code);
        let short = |many: usize| format!("[{}0]", "{\"\":0},".repeat(many));
        let (mut conn, _) = source_of(1, short(30_000));
        assert_eq!(any(rows(&mut conn, "SELECT").await), Ok(1));
        let (mut conn, _) = source_of(1, short(MIB));
        assert_eq!(any(rows(&mut conn, "SELECT").await), Err("source_invalid"));
        // What stands in a text is none: the code of a function is full of these signs.
        let (mut conn, _) = source_of(3, format!("\"{}\"", "a, b, [c], {d}; ".repeat(MIB / 16)));
        assert_eq!(any(rows(&mut conn, "SELECT").await), Ok(3));
        // The largest batch: 500 people of twelve fields, with five identities each.
        let identities = "{\"a\":0,\"b\":0},".repeat(5);
        let person = format!("{{{}\"identities\":[{identities}0]}}", "\"field\":\"text\",".repeat(12));
        let (mut conn, _) = source_of(500, person);
        assert_eq!(any(rows(&mut conn, "SELECT").await), Ok(500));
    }
}
