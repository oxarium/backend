//! How long a request over the Data API may take at the source, where that is longer than here (migration.md "Time
//! limits"). A role's settings do not come over: here the project says how long a request may take.

use serde::Deserialize;

use super::access::Api;
use super::catalog::{Catalog, Function};
use super::report::{DatabaseReport, LongerLimit, push};

/// The longest that a project may set, and that a function's own limit counts for (docs/data-api.md "Limits").
const HERE_MAX_MS: u64 = 60_000;

/// What a request may take in one of the three roles, as Postgres has it written: `15s`, `2min`, `8000`.
#[derive(Debug, Deserialize)]
pub struct RoleLimit {
    pub role: String,
    pub limit: Option<String>,
}

/// PostgREST gives a request the `statement_timeout` that its role has for every database. A role without one keeps that
/// of the connection: the login's, the database's or the server's.
pub const QUESTION: &str = "SELECT jsonb_build_object('role', v.role, 'limit', coalesce( \
         (SELECT substr(s, 19) FROM pg_roles r CROSS JOIN LATERAL unnest(r.rolconfig) s \
           WHERE r.rolname = v.role AND s LIKE 'statement\\_timeout=%' LIMIT 1), \
         (SELECT substr(s, 19) FROM pg_db_role_setting d CROSS JOIN LATERAL unnest(d.setconfig) s \
           WHERE s LIKE 'statement\\_timeout=%' \
             AND d.setdatabase IN (0, (SELECT oid FROM pg_database WHERE datname = current_database())) \
             AND d.setrole IN (0, (SELECT oid FROM pg_roles WHERE rolname = 'authenticator')) \
           ORDER BY d.setrole = 0, d.setdatabase = 0 LIMIT 1), \
         (SELECT reset_val FROM pg_settings WHERE name = 'statement_timeout'))) \
     FROM (VALUES (1, 'anon'), (2, 'authenticated'), (3, 'service_role')) v(i, role) \
     WHERE EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname = v.role) ORDER BY v.i";

/// A `statement_timeout` in milliseconds, as Postgres reads it; without a unit it is in them. 0 is none.
fn milliseconds(written: &str) -> Option<u64> {
    let written = written.trim();
    let split = written.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(written.len());
    let (number, unit) = written.split_at(split);
    let each = match unit.trim() {
        "us" => 0.001,
        "" | "ms" => 1.0,
        "s" => 1000.0,
        "min" => 60_000.0,
        "h" => 3_600_000.0,
        "d" => 86_400_000.0,
        _ => return None,
    };
    let ms = number.parse::<f64>().ok()? * each;
    Some(if ms > 0.0 { ms.round().max(1.0) as u64 } else { 0 })
}

/// What is longer than `here_ms`, or without an end.
fn longer(kind: &str, name: String, written: &str, here_ms: u64) -> Option<LongerLimit> {
    let ms = milliseconds(written)?;
    (ms == 0 || ms > here_ms).then(|| LongerLimit {
        kind: kind.to_owned(),
        name,
        source_ms: (ms > 0).then_some(ms),
        here_ms,
    })
}

/// Names in the report the limits that are longer at the source: those of the roles, and those that a function of an
/// exposed schema has for itself.
pub fn describe(r: &mut DatabaseReport, cat: &Catalog, api: &Api) {
    let of_role = |role: &str| match role {
        "anon" => api.anon_ms,
        "authenticated" => api.user_ms,
        _ => api.server_ms,
    };
    let roles = cat.limits.iter().filter_map(|l| {
        let written = l.limit.as_deref()?;
        longer("role", l.role.clone(), written, of_role(&l.role))
    });
    let called = |f: &&Function| f.kind == "f" && api.exposes(&f.schema);
    let functions = cat.functions.iter().filter(called).filter_map(|f| {
        let written = f.timeout.as_deref()?;
        longer("function", format!("{}.{}({})", f.schema, f.name, f.args), written, HERE_MAX_MS)
    });
    for limit in roles.chain(functions) {
        push(&mut r.time_limits, &mut r.truncated, limit);
    }
}

/// `15 s`, `2.5 s`.
fn seconds(ms: u64) -> String {
    format!("{} s", ms as f64 / 1000.0)
}

/// `a request may take longer at the source: anon 15 s (here 3 s), public.report() no limit (here 60 s)`.
pub fn told(limits: &[LongerLimit]) -> String {
    let each = limits.iter().map(|l| {
        let there = l.source_ms.map_or_else(|| "no limit".to_owned(), seconds);
        format!("{} {there} (here {})", l.name, seconds(l.here_ms))
    });
    format!("a request may take longer at the source: {}", each.collect::<Vec<_>>().join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_is_read_as_postgres_reads_it() {
        for (written, ms) in [
            ("8000", Some(8000)),
            ("15s", Some(15_000)),
            ("1.5 min", Some(90_000)),
            (" 2h ", Some(7_200_000)),
            ("1d", Some(86_400_000)),
            ("300us", Some(1)),
            ("0", Some(0)),
            ("soon", None),
            ("5 parsecs", None),
            ("", None),
        ] {
            assert_eq!(milliseconds(written), ms, "{written}");
        }
    }

    #[test]
    fn only_what_is_longer_there_is_told() {
        let limit =
            |role: &str, limit: Option<&str>| RoleLimit { role: role.to_owned(), limit: limit.map(str::to_owned) };
        let function = |schema: &str, name: &str, kind: &str, timeout: Option<&str>| Function {
            oid: 1,
            schema: schema.to_owned(),
            name: name.to_owned(),
            args: "days integer".to_owned(),
            kind: kind.to_owned(),
            language: "sql".to_owned(),
            path: None,
            timeout: timeout.map(str::to_owned),
            def: None,
        };
        let cat = Catalog {
            limits: vec![
                limit("anon", Some("15s")),
                limit("authenticated", Some("8s")),
                limit("service_role", Some("0")),
            ],
            functions: vec![
                function("public", "report", "f", Some("2min")),
                function("public", "quick", "f", Some("60s")),
                function("public", "usual", "f", None),
                function("public", "rebuild", "p", Some("1h")),
                function("private", "inner", "f", Some("1h")),
            ],
            ..Catalog::default()
        };
        let api = Api { enabled: true, schemas: vec!["public".to_owned()], ..Api::default() };
        let mut r = DatabaseReport::default();
        describe(&mut r, &cat, &api);
        assert_eq!(
            told(&r.time_limits),
            "a request may take longer at the source: anon 15 s (here 3 s), service_role no limit (here 8 s), \
             public.report(days integer) 120 s (here 60 s)"
        );

        let mut r = DatabaseReport::default();
        describe(&mut r, &cat, &Api { anon_ms: 15_000, server_ms: 2500, schemas: Vec::new(), ..api });
        assert_eq!(told(&r.time_limits), "a request may take longer at the source: service_role no limit (here 2.5 s)");
    }
}
