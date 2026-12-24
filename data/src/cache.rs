//! The schema cache of one database: what each of the three roles may reach, their own statement
//! timeouts, and the schema version it was read at. Read through the pool with [`load`]; the
//! version is read first, so a change that commits while it loads leaves it older than the
//! database, and the next look reloads it.

use std::sync::Arc;

use bytes::Bytes;
use tokio::time::Instant;

use crate::catalog;
use crate::pipeline::Settings;
use crate::pool::{Dial, Pool};
use crate::run::{Cancel, Failure, Request, run};
use crate::schema::Schema;
use crate::wire::{ServerError, data_row};

/// What the version statement reads (only the two logins may call it).
pub const VERSION_SQL: &str = "SELECT _platform.data_api_version()";

/// Whether the function a level calls past its cap is there for the API's three roles: `ok`, or
/// the error the project's state shows (a missing function would otherwise answer an embed with
/// `42501` or `42883`, as if the caller had done something wrong). By the catalogue and by oid:
/// a name like `'auth.…'::regprocedure` needs USAGE on `auth` for the login that loads, which it
/// does not have.
pub const EMBED_CHECK_SQL: &str = "WITH f AS (SELECT p.oid, p.pronamespace FROM pg_catalog.pg_proc p \
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
WHERE n.nspname = 'auth' AND p.proname = 'data_api_embed_too_large' AND p.pronargs = 0) \
SELECT CASE WHEN NOT EXISTS (SELECT FROM f) THEN 'embed_function_missing' \
WHEN NOT (SELECT pg_catalog.bool_and(pg_catalog.has_schema_privilege(r, f.pronamespace, 'USAGE') \
AND pg_catalog.has_function_privilege(r, f.oid, 'EXECUTE')) \
FROM f, pg_catalog.unnest(ARRAY['anon', 'authenticated', 'service_role']) r) THEN 'embed_function_denied' \
ELSE 'ok' END";

/// The three roles' own `statement_timeout` in milliseconds, where they set one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timeouts {
    pub anon: Option<u64>,
    pub authenticated: Option<u64>,
    pub service_role: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Cache {
    pub version: Option<Bytes>,
    pub anon: Arc<Schema>,
    pub authenticated: Arc<Schema>,
    pub service_role: Arc<Schema>,
    pub timeouts: Timeouts,
}

#[derive(Debug)]
pub enum LoadError {
    Run(Failure),
    /// The catalogue statement failed (the API is not set up in this database, for one).
    Answered(Box<ServerError>),
    /// What it answered could not be read.
    Bad(&'static str),
    /// The database lacks what the platform sets up with the API (a code for the project's state:
    /// `embed_function_missing`, `embed_function_denied`).
    Setup(&'static str),
}

/// A Postgres text array of `items`, every element quoted.
pub fn text_array(items: &[String]) -> String {
    let mut out = String::from("{");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        for c in item.chars() {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        out.push('"');
    }
    out.push('}');
    out
}

fn loader_settings() -> Settings<'static> {
    Settings {
        // The login itself: it reads the catalogue, nothing of a tenant's.
        role: "none",
        claims: "",
        sub: "",
        method: "",
        path: "",
        headers: "",
        cookies: "",
        statement_timeout_ms: 10_000,
        search_path: "pg_catalog",
        work_mem: "16MB",
        read_only: true,
    }
}

/// The first value of the one row a statement answers.
async fn value<D: Dial, C: Cancel>(
    pool: &Pool<D>,
    cancel: &C,
    sql: &str,
    types: &[u32],
    params: &[Option<&[u8]>],
    deadline: Instant,
) -> Result<Bytes, LoadError> {
    let req = Request {
        settings: loader_settings(),
        sql,
        types,
        params,
        write: false,
        queue: deadline,
        deadline,
        rows: None,
    };
    let ran = run(pool, cancel, &req).await.map_err(LoadError::Run)?;
    ran.outcome.answered.map_err(LoadError::Answered)?;
    let row = ran.outcome.rows.first().ok_or(LoadError::Bad("no row"))?;
    data_row(row).map_err(|_| LoadError::Bad("a bad row"))?.into_iter().next().flatten().ok_or(LoadError::Bad("null"))
}

/// Reads the cache of the pool's database for the exposed `schemas` (a system schema in the list
/// is left out).
pub async fn load<D: Dial, C: Cancel>(
    pool: &Pool<D>,
    cancel: &C,
    schemas: &[String],
    deadline: Instant,
) -> Result<Cache, LoadError> {
    let version = Some(value(pool, cancel, VERSION_SQL, &[], &[], deadline).await?);
    match &value(pool, cancel, EMBED_CHECK_SQL, &[], &[], deadline).await?[..] {
        b"ok" => {}
        b"embed_function_missing" => return Err(LoadError::Setup("embed_function_missing")),
        b"embed_function_denied" => return Err(LoadError::Setup("embed_function_denied")),
        _ => return Err(LoadError::Bad("the embed check")),
    }
    let exposed = text_array(&catalog::exposed(schemas));
    let mut roles = Vec::with_capacity(3);
    for role in ["anon", "authenticated", "service_role"] {
        let params = [Some(role.as_bytes()), Some(exposed.as_bytes())];
        let json = value(pool, cancel, catalog::LOAD_SQL, &[25, 1009], &params, deadline).await?;
        roles.push(Arc::new(catalog::build(&json).map_err(|_| LoadError::Bad("the catalogue answer"))?));
    }
    let json = value(pool, cancel, catalog::ROLE_TIMEOUTS_SQL, &[], &[], deadline).await?;
    let own: std::collections::HashMap<String, String> =
        serde_json::from_slice(&json).map_err(|_| LoadError::Bad("the role timeouts"))?;
    let timeout = |role: &str| own.get(role).and_then(|v| catalog::timeout_ms(v));
    let timeouts = Timeouts {
        anon: timeout("anon"),
        authenticated: timeout("authenticated"),
        service_role: timeout("service_role"),
    };
    let mut roles = roles.into_iter();
    let (Some(anon), Some(authenticated), Some(service_role)) = (roles.next(), roles.next(), roles.next()) else {
        return Err(LoadError::Bad("three roles"));
    };
    Ok(Cache { version, anon, authenticated, service_role, timeouts })
}

#[cfg(test)]
mod tests {
    use super::text_array;

    #[test]
    fn schema_names_are_quoted_in_the_array() {
        let names = ["public".to_owned(), "a\"b".to_owned(), "c\\d".to_owned(), "e,f".to_owned()];
        assert_eq!(text_array(&names), r#"{"public","a\"b","c\\d","e,f"}"#);
        assert_eq!(text_array(&[]), "{}");
    }
}
