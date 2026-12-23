//! What the control plane reads from a project database for the Data API (docs/data-api.md
//! section 2), as `readonly` through a router's `control` listener, like the schema browser.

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

/// How many tables of the database have row level security (`409 database_not_ready` when it
/// does not answer in time).
pub async fn rls_tables(state: &AppState, db_ref: &str) -> AppResult<i64> {
    let work = async {
        let mut conn = console::open(state, db_ref, "readonly").await?;
        let result = conn.run(&[RLS_TABLES_SQL], 0, 1, 1024).await.map_err(console::map_error)?;
        conn.close().await;
        result
            .rows
            .first()
            .and_then(|r| r.first().cloned().flatten())
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| AppError::database_not_ready("The database did not answer."))
    };
    tokio::time::timeout(Duration::from_secs(15), work)
        .await
        .unwrap_or_else(|_| Err(AppError::database_not_ready("The database did not answer in time.")))
}

/// Objects listed at most (openapi.yaml `DataApiObjectList`).
pub const OBJECTS_MAX: usize = 2000;

/// A SQL string literal of a schema name that [`crate::service::data_api::exposable_schema`]
/// accepted (lower case letters, digits, `_`); the quotes are doubled all the same.
fn literal(name: &str) -> String {
    format!("'{}'", name.replace('\'', "''"))
}

/// One JSON object per table, view and function of the exposed schemas, by schema and name, as
/// `DataApiObject` (docs/data-api.md section 2) plus `_partition` and `_definer` for the advisor
/// ([`public`] takes them out). The privileges are what `anon` and
/// `authenticated` hold, `PUBLIC`'s counted as theirs; a role that does not exist yet (the API
/// was never on) holds what switching on gives: the defaults, where the condition holds.
fn objects_sql(schemas: &[String]) -> String {
    let list = schemas.iter().map(|s| literal(s)).collect::<Vec<_>>().join(", ");
    format!(
        "WITH s AS (SELECT n.oid, n.nspname FROM pg_catalog.pg_namespace n WHERE n.nspname IN ({list})), \
         r AS (SELECT r.rolname, r.oid FROM pg_catalog.pg_roles r WHERE r.rolname IN ('anon', 'authenticated')), \
         ext AS (SELECT d.objid, d.classid FROM pg_catalog.pg_depend d WHERE d.deptype = 'e'), \
         rel AS ( \
           SELECT s.nspname, c.oid, c.relname, c.relkind, c.relrowsecurity, c.relispartition, \
                  CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'partitioned_table' WHEN 'v' THEN 'view' \
                       WHEN 'm' THEN 'materialized_view' ELSE 'foreign_table' END AS kind, \
                  coalesce(pg_catalog.array_to_string(c.reloptions, ',') ~* 'security_invoker=(true|on|yes|1)', false) AS invoker, \
                  (SELECT coalesce(pg_catalog.array_agg(DISTINCT pg_catalog.lower(a.privilege_type)), '{{}}') FROM ( \
                     SELECT x.grantee, x.privilege_type FROM pg_catalog.aclexplode(coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))) x \
                     UNION ALL \
                     SELECT x.grantee, x.privilege_type FROM pg_catalog.pg_attribute at, pg_catalog.aclexplode(at.attacl) x \
                      WHERE at.attrelid = c.oid AND at.attnum <> 0 AND NOT at.attisdropped AND at.attacl IS NOT NULL \
                   ) a WHERE a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE') \
                     AND (a.grantee = 0 OR a.grantee = (SELECT r.oid FROM r WHERE r.rolname = 'anon'))) AS anon, \
                  (SELECT coalesce(pg_catalog.array_agg(DISTINCT pg_catalog.lower(a.privilege_type)), '{{}}') FROM ( \
                     SELECT x.grantee, x.privilege_type FROM pg_catalog.aclexplode(coalesce(c.relacl, pg_catalog.acldefault('r', c.relowner))) x \
                     UNION ALL \
                     SELECT x.grantee, x.privilege_type FROM pg_catalog.pg_attribute at, pg_catalog.aclexplode(at.attacl) x \
                      WHERE at.attrelid = c.oid AND at.attnum <> 0 AND NOT at.attisdropped AND at.attacl IS NOT NULL \
                   ) a WHERE a.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE') \
                     AND (a.grantee = 0 OR a.grantee = (SELECT r.oid FROM r WHERE r.rolname = 'authenticated'))) AS authenticated, \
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
         fn AS ( \
           SELECT s.nspname, f.oid, f.proname, f.prosecdef, pg_catalog.pg_get_function_identity_arguments(f.oid) AS signature, \
                  f.prosecdef AND NOT coalesce(EXISTS (SELECT 1 FROM pg_catalog.unnest(f.proconfig) cfg WHERE cfg LIKE 'search\\_path=%'), false) AS path_open, \
                  (SELECT coalesce(pg_catalog.array_agg(DISTINCT 'execute'::text), '{{}}') FROM pg_catalog.aclexplode(f.proacl) x \
                    WHERE x.privilege_type = 'EXECUTE' AND x.grantee = (SELECT r.oid FROM r WHERE r.rolname = 'anon')) AS anon, \
                  (SELECT coalesce(pg_catalog.array_agg(DISTINCT 'execute'::text), '{{}}') FROM pg_catalog.aclexplode(f.proacl) x \
                    WHERE x.privilege_type = 'EXECUTE' AND x.grantee = (SELECT r.oid FROM r WHERE r.rolname = 'authenticated')) AS authenticated \
             FROM pg_catalog.pg_proc f JOIN s ON s.oid = f.pronamespace \
            WHERE f.prokind = 'f' \
              AND NOT EXISTS (SELECT 1 FROM ext WHERE ext.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass AND ext.objid = f.oid) \
         ), \
         defaults AS (SELECT NOT EXISTS (SELECT 1 FROM r) AS never_on), \
         o AS ( \
           SELECT rel.nspname AS schema, rel.relname AS name, rel.kind, NULL::text AS signature, \
                  CASE WHEN rel.relkind IN ('m', 'f') THEN 'kind_not_supported' \
                       WHEN rel.relkind IN ('r', 'p') AND NOT rel.relrowsecurity THEN 'rls_off' \
                       WHEN rel.relkind = 'v' AND NOT rel.invoker THEN 'not_security_invoker' \
                       WHEN NOT d.never_on AND rel.anon = '{{}}' AND rel.authenticated = '{{}}' THEN 'revoked' END AS reason, \
                  CASE WHEN rel.relkind IN ('r', 'p') THEN rel.relrowsecurity END AS rls, \
                  rel.permits, rel.policies, rel.relispartition AS partition, false AS definer, \
                  CASE WHEN d.never_on THEN ARRAY['select', 'insert', 'update', 'delete'] ELSE rel.anon END AS anon, \
                  CASE WHEN d.never_on THEN ARRAY['select', 'insert', 'update', 'delete'] ELSE rel.authenticated END AS authenticated \
             FROM rel, defaults d \
           UNION ALL \
           SELECT fn.nspname, fn.proname, 'function', fn.signature, \
                  CASE WHEN fn.path_open THEN 'search_path_not_fixed' \
                       WHEN fn.anon = '{{}}' AND fn.authenticated = '{{}}' THEN 'not_switched_on' END, \
                  NULL, true, '[]'::json, false, fn.prosecdef, fn.anon, fn.authenticated \
             FROM fn \
         ) \
         SELECT pg_catalog.json_build_object( \
                  'schema', o.schema, 'name', o.name, 'kind', o.kind, 'signature', o.signature, \
                  'state', CASE WHEN o.reason IS NOT NULL THEN 'closed' WHEN o.rls AND NOT o.permits THEN 'no_policy' ELSE 'open' END, \
                  'reason', o.reason, 'rls', o.rls, 'policies', o.policies, \
                  '_partition', o.partition, '_definer', o.definer, \
                  'anon', CASE WHEN o.reason IS NULL THEN o.anon ELSE '{{}}' END, \
                  'authenticated', CASE WHEN o.reason IS NULL THEN o.authenticated ELSE '{{}}' END)::text \
           FROM o ORDER BY o.schema, o.name, o.signature NULLS FIRST LIMIT {limit}",
        limit = OBJECTS_MAX + 1,
    )
}

/// What the Data API opens in one database: the objects (at most [`OBJECTS_MAX`], and whether
/// there were more) and the tables with RLS.
pub async fn objects(
    state: &AppState,
    db_ref: &str,
    schemas: &[String],
) -> AppResult<(Vec<serde_json::Value>, bool, i64)> {
    let sql = objects_sql(schemas);
    let work = async {
        let mut conn = console::open(state, db_ref, "readonly").await?;
        let listed = conn
            .run(&["SET statement_timeout = '10s'", &sql], 1, OBJECTS_MAX as u32, 16 << 20)
            .await
            .map_err(console::map_error)?;
        let counted = conn.run(&[RLS_TABLES_SQL], 0, 1, 1024).await.map_err(console::map_error)?;
        conn.close().await;
        let mut data = Vec::with_capacity(listed.rows.len().min(OBJECTS_MAX));
        for row in listed.rows.iter().take(OBJECTS_MAX) {
            let text = row.first().cloned().flatten().unwrap_or_default();
            data.push(
                serde_json::from_str(&text).map_err(|_| AppError::internal("data api: an object row is not JSON"))?,
            );
        }
        let truncated = listed.truncated;
        let rls_tables = counted
            .rows
            .first()
            .and_then(|r| r.first().cloned().flatten())
            .and_then(|v| v.parse().ok())
            .unwrap_or_default();
        Ok((data, truncated, rls_tables))
    };
    tokio::time::timeout(Duration::from_secs(15), work)
        .await
        .unwrap_or_else(|_| Err(AppError::database_not_ready("The database did not answer in time.")))
}

/// An object as the API answers it: without the advisor's own fields.
pub fn public(mut object: serde_json::Value) -> serde_json::Value {
    if let Some(map) = object.as_object_mut() {
        map.retain(|key, _| !key.starts_with('_'));
    }
    object
}
