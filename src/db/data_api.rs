//! What the control plane reads from a project database for the Data API (docs/data-api.md
//! section 2), as `readonly` through a router's `control` listener, like the schema browser.

use std::future::Future;
use std::time::Duration;

use crate::db::console;
use crate::error::{AppError, AppResult};
use crate::state::AppState;

/// Tables with row level security in every schema of the project (not Postgres's own, not the
/// platform's): `rls_tables` of the object list, and what the first switch-on asks about.
const RLS_TABLES_SQL: &str = "SELECT count(*)::text FROM pg_catalog.pg_class c \
     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
     WHERE c.relkind IN ('r', 'p') AND c.relrowsecurity AND n.nspname !~ '^pg_' \
       AND n.nspname NOT IN ('information_schema', '_platform')";

/// The answer of [`RLS_TABLES_SQL`]: an error when it does not parse, never 0 (0 means "nothing to
/// ask" at the switch).
fn rls_count(result: &crate::db::pgwire::StatementResult) -> AppResult<i64> {
    result
        .rows
        .first()
        .and_then(|r| r.first().cloned().flatten())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| AppError::database_not_ready("The database did not answer."))
}

/// A console session as `readonly`, counted against the database's console queries.
async fn open(state: &AppState, db_ref: &str) -> AppResult<(console::Turn, console::Conn)> {
    let turn = console::turn(db_ref).await?;
    let conn = console::open(state, db_ref, "readonly").await?;
    Ok((turn, conn))
}

async fn in_time<T>(work: impl Future<Output = AppResult<T>>) -> AppResult<T> {
    tokio::time::timeout(Duration::from_secs(15), work)
        .await
        .unwrap_or_else(|_| Err(AppError::database_not_ready("The database did not answer in time.")))
}

/// How many tables of the database have row level security (`409 database_not_ready` when it
/// does not answer in time).
pub async fn rls_tables(state: &AppState, db_ref: &str) -> AppResult<i64> {
    in_time(async {
        let (_turn, mut conn) = open(state, db_ref).await?;
        let result = conn.run(&[RLS_TABLES_SQL], 0, 1, 1024).await.map_err(console::map_error)?;
        conn.close().await;
        rls_count(&result)
    })
    .await
}

/// Objects listed at most (openapi.yaml `DataApiObjectList`).
pub const OBJECTS_MAX: usize = 2000;
/// The catalogue text read at most: the tenant writes it (policies, names), and the control plane
/// is to stay small. Past it the list says `truncated`.
pub const OBJECTS_MAX_BYTES: usize = 2 << 20;

/// A SQL string literal of a schema name that [`crate::service::data_api::exposable_schema`]
/// accepted (lower case letters, digits, `_`); the quotes are doubled all the same.
fn literal(name: &str) -> String {
    format!("'{}'", name.replace('\'', "''"))
}

/// What `role` holds of the four privileges on the relation `c`, table-wide or on a column,
/// `PUBLIC`'s counted as its own (docs/data-api.md section 2).
fn relation_privileges(role: &str) -> String {
    format!(
        "(SELECT coalesce(pg_catalog.array_agg(DISTINCT pg_catalog.lower(a.privilege_type) \
                  ORDER BY pg_catalog.lower(a.privilege_type)), '{{}}') FROM ( \
            SELECT x.grantee, x.privilege_type \
              FROM pg_catalog.aclexplode(coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))) x \
            UNION ALL \
            SELECT x.grantee, x.privilege_type FROM pg_catalog.pg_attribute at, pg_catalog.aclexplode(at.attacl) x \
             WHERE at.attrelid = c.oid AND at.attnum <> 0 AND NOT at.attisdropped AND at.attacl IS NOT NULL \
          ) a WHERE a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE') \
            AND (a.grantee = 0 OR a.grantee = (SELECT r.oid FROM r WHERE r.rolname = {role})))",
        role = literal(role),
    )
}

/// `EXECUTE` of `role`'s own on the function `f`: the grant is the switch, `PUBLIC`'s is not.
fn function_privileges(role: &str) -> String {
    format!(
        "(SELECT coalesce(pg_catalog.array_agg(DISTINCT 'execute'::text), '{{}}') FROM pg_catalog.aclexplode(f.proacl) x \
           WHERE x.privilege_type = 'EXECUTE' AND x.grantee = (SELECT r.oid FROM r WHERE r.rolname = {role}))",
        role = literal(role),
    )
}

/// Whether a column of the relation `c` gives a visitor any of the four privileges.
const BY_COLUMN: &str = "EXISTS (SELECT 1 FROM pg_catalog.pg_attribute at, pg_catalog.aclexplode(at.attacl) x \
     WHERE at.attrelid = c.oid AND at.attnum <> 0 AND NOT at.attisdropped AND at.attacl IS NOT NULL \
       AND x.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE') \
       AND (x.grantee = 0 OR x.grantee IN (SELECT r.oid FROM r WHERE r.rolname <> 'service_role')))";

/// Whether the API has seen the relation `c` in an exposed schema: `service_role` gets its grant then.
const SEEN: &str = "EXISTS (SELECT 1 FROM pg_catalog.aclexplode(c.relacl) x \
     WHERE x.grantee = (SELECT r.oid FROM r WHERE r.rolname = 'service_role'))";

/// One JSON object per table, view and function of the schemas, by schema and name, as
/// `DataApiObject` (docs/data-api.md section 2); with `advisor`, also `_partition` and `_definer`.
///
/// - In a schema that the API serves in this database (`served`), what `anon` and `authenticated`
///   hold decides: an object they hold anything of is open, whatever its condition says. Its reason
///   stays: an open object with a condition that should close it is open against the rules
///   (`open_against_rules` in the advice), so `state` never follows from `reason`.
/// - In any other the list says what opening the schema gives, so the condition decides. Where it
///   holds, the agent gives both the defaults (`fresh`), a table that was made while the API was off
///   included. What stands instead: a grant on single columns, and what they still hold of a relation
///   that was open before ([`SEEN`]). One that the project took back by hand is listed as opening
///   too: only the agent's own record knows better, and `readonly` does not see that.
fn objects_sql(schemas: &[String], served: &[String], advisor: bool) -> String {
    let texts = |names: &[String]| names.iter().map(|s| literal(s)).collect::<Vec<_>>().join(", ");
    let (list, served) = (texts(schemas), texts(served));
    let private = if advisor { "'_partition', o.partition, '_definer', o.definer, " } else { "" };
    format!(
        "WITH s AS (SELECT n.oid, n.nspname, n.nspname = ANY (ARRAY[{served}]::pg_catalog.text[]) AS serving \
                     FROM pg_catalog.pg_namespace n WHERE n.nspname IN ({list})), \
         r AS (SELECT r.rolname, r.oid FROM pg_catalog.pg_roles r WHERE r.rolname IN ('anon', 'authenticated', 'service_role')), \
         ext AS (SELECT d.objid, d.classid FROM pg_catalog.pg_depend d WHERE d.deptype = 'e'), \
         rel AS MATERIALIZED ( \
           SELECT s.nspname, s.serving, c.oid, c.relname, c.relkind, c.relrowsecurity, c.relispartition, \
                  CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'partitioned_table' WHEN 'v' THEN 'view' \
                       WHEN 'm' THEN 'materialized_view' ELSE 'foreign_table' END AS kind, \
                  CASE WHEN c.relkind IN ('m', 'f') THEN 'kind_not_supported' \
                       WHEN c.relkind IN ('r', 'p') AND NOT c.relrowsecurity THEN 'rls_off' \
                       WHEN c.relkind = 'v' AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_options_to_table(c.reloptions) ro \
                              WHERE ro.option_name = 'security_invoker' AND ro.option_value::pg_catalog.bool) \
                         THEN 'not_security_invoker' END AS condition, \
                  {anon_rel} AS anon, {auth_rel} AS authenticated, {BY_COLUMN} AS by_column, {SEEN} AS seen, \
                  coalesce((SELECT pg_catalog.json_agg(pg_catalog.json_build_object( \
                     'name', p.polname, \
                     'command', CASE p.polcmd WHEN 'r' THEN 'select' WHEN 'a' THEN 'insert' WHEN 'w' THEN 'update' \
                                     WHEN 'd' THEN 'delete' ELSE 'all' END, \
                     'permissive', p.polpermissive, \
                     'roles', CASE WHEN p.polroles = '{{0}}' THEN pg_catalog.array_to_json(ARRAY['public']) ELSE \
                       (SELECT pg_catalog.json_agg(pr.rolname ORDER BY pr.rolname) FROM pg_catalog.pg_roles pr WHERE pr.oid = ANY (p.polroles)) END, \
                     'using', pg_catalog.pg_get_expr(p.polqual, p.polrelid), \
                     'check', pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid)) ORDER BY p.polname) \
                   FROM pg_catalog.pg_policy p WHERE p.polrelid = c.oid), '[]') AS policies, \
                  EXISTS (SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid = c.oid AND p.polpermissive) AS permits \
             FROM pg_catalog.pg_class c JOIN s ON s.oid = c.relnamespace \
            WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') \
              AND NOT EXISTS (SELECT 1 FROM ext WHERE ext.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND ext.objid = c.oid) \
         ), \
         held AS ( \
           SELECT rel.*, rel.anon <> '{{}}' OR rel.authenticated <> '{{}}' AS held, \
                  NOT rel.serving AND NOT rel.by_column \
                    AND NOT (rel.seen AND (rel.anon <> '{{}}' OR rel.authenticated <> '{{}}')) AS fresh \
             FROM rel \
         ), \
         fn AS MATERIALIZED ( \
           SELECT s.nspname, s.serving, f.oid, f.proname, f.prosecdef, pg_catalog.pg_get_function_identity_arguments(f.oid) AS signature, \
                  f.prosecdef AND NOT coalesce(EXISTS (SELECT 1 FROM pg_catalog.unnest(f.proconfig) cfg WHERE cfg LIKE 'search\\_path=%'), false) AS path_open, \
                  {anon_fn} AS anon, {auth_fn} AS authenticated \
             FROM pg_catalog.pg_proc f JOIN s ON s.oid = f.pronamespace \
            WHERE f.prokind = 'f' \
              AND NOT EXISTS (SELECT 1 FROM ext WHERE ext.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND ext.objid = f.oid) \
         ), \
         o AS ( \
           SELECT rel.nspname AS schema, rel.relname AS name, rel.kind, NULL::text AS signature, \
                  CASE WHEN rel.serving THEN rel.held ELSE rel.condition IS NULL END AS is_open, \
                  CASE WHEN rel.condition IS NOT NULL THEN rel.condition \
                       WHEN rel.serving AND NOT rel.held THEN 'revoked' END AS reason, \
                  CASE WHEN rel.relkind IN ('r', 'p') THEN rel.relrowsecurity END AS rls, \
                  rel.permits, rel.policies, rel.relispartition AS partition, false AS definer, \
                  CASE WHEN rel.fresh THEN ARRAY['delete', 'insert', 'select', 'update'] ELSE rel.anon END AS anon, \
                  CASE WHEN rel.fresh THEN ARRAY['delete', 'insert', 'select', 'update'] ELSE rel.authenticated END AS authenticated \
             FROM held rel \
           UNION ALL \
           SELECT fn.nspname, fn.proname, 'function', fn.signature, \
                  (fn.anon <> '{{}}' OR fn.authenticated <> '{{}}') AND (fn.serving OR NOT fn.path_open), \
                  CASE WHEN fn.path_open THEN 'search_path_not_fixed' \
                       WHEN fn.anon = '{{}}' AND fn.authenticated = '{{}}' THEN 'not_switched_on' END, \
                  NULL, true, '[]'::json, false, fn.prosecdef, fn.anon, fn.authenticated \
             FROM fn \
         ) \
         SELECT pg_catalog.json_build_object( \
                  'schema', o.schema, 'name', o.name, 'kind', o.kind, 'signature', o.signature, \
                  'state', CASE WHEN NOT o.is_open THEN 'closed' WHEN o.rls AND NOT o.permits THEN 'no_policy' ELSE 'open' END, \
                  'reason', o.reason, 'rls', o.rls, 'policies', o.policies, {private}\
                  'anon', CASE WHEN o.is_open THEN o.anon ELSE '{{}}' END, \
                  'authenticated', CASE WHEN o.is_open THEN o.authenticated ELSE '{{}}' END)::text \
           FROM o ORDER BY o.schema, o.name, o.signature NULLS FIRST LIMIT {limit}",
        anon_rel = relation_privileges("anon"),
        auth_rel = relation_privileges("authenticated"),
        anon_fn = function_privileges("anon"),
        auth_fn = function_privileges("authenticated"),
        limit = OBJECTS_MAX + 1,
    )
}

/// The objects of one database as the text Postgres made (one JSON object each, at most
/// [`OBJECTS_MAX`] and [`OBJECTS_MAX_BYTES`]), whether there were more, and the tables with RLS.
pub struct Objects {
    pub rows: Vec<String>,
    pub truncated: bool,
    pub rls_tables: i64,
}

impl Objects {
    /// `DataApiObjectList` without parsing a row again: they are JSON already.
    pub fn into_body(self) -> String {
        let mut body = String::with_capacity(self.rows.iter().map(|r| r.len() + 1).sum::<usize>() + 64);
        body.push_str("{\"data\":[");
        for (i, row) in self.rows.iter().enumerate() {
            if i > 0 {
                body.push(',');
            }
            body.push_str(row);
        }
        body.push_str(&format!("],\"truncated\":{},\"rls_tables\":{}}}", self.truncated, self.rls_tables));
        body
    }
}

/// What the Data API opens in one database's `schemas`, of which it serves `served` now (see
/// [`objects_sql`]); `advisor` adds its own fields.
pub async fn objects(
    state: &AppState,
    db_ref: &str,
    schemas: &[String],
    served: &[String],
    advisor: bool,
) -> AppResult<Objects> {
    let sql = objects_sql(schemas, served, advisor);
    in_time(async {
        let (_turn, mut conn) = open(state, db_ref).await?;
        let listed = conn
            .run(&["SET statement_timeout = '10s'", &sql], 1, OBJECTS_MAX as u32, OBJECTS_MAX_BYTES)
            .await
            .map_err(console::map_error)?;
        let counted = conn.run(&[RLS_TABLES_SQL], 0, 1, 1024).await.map_err(console::map_error)?;
        conn.close().await;
        let rls_tables = rls_count(&counted)?;
        let truncated = listed.truncated;
        let rows = listed.rows.into_iter().filter_map(|row| row.into_iter().next().flatten()).collect();
        Ok::<_, AppError>(Objects { rows, truncated, rls_tables })
    })
    .await
}
