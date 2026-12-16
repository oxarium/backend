//! The read-only SQL console (contract/insights.md "Read-only SQL console",
//! D 17): one `SELECT` over one view, `events`, of one environment's
//! Parquet files, in a fresh in-memory database that can read nothing else.

use std::path::Path;
use std::time::Instant;

use duckdb::Connection;
use duckdb::types::Value as Db;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::query::{Failed, Invalid, Span, files};

pub const MAX_ROWS: usize = 10_000;
pub const MAX_BYTES: usize = 5 << 20;
const MAX_SQL: usize = 20_000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Console {
    pub environment_id: Uuid,
    pub sql: String,
}

/// The view when the environment has no file yet: the same columns, no rows.
const EMPTY: &str = "SELECT NULL::UUID AS environment_id, NULL::UUID AS project_id, NULL::UUID AS workspace_id, \
    NULL::UUID AS event_id, NULL::TIMESTAMPTZ AS \"at\", NULL::TIMESTAMPTZ AS received_at, NULL::VARCHAR AS name, \
    NULL::VARCHAR AS source, NULL::VARCHAR AS visitor_id, NULL::UBIGINT AS session_id, NULL::VARCHAR AS user_id, \
    NULL::VARCHAR AS host, NULL::VARCHAR AS path, NULL::VARCHAR AS title, NULL::VARCHAR AS referrer_source, \
    NULL::VARCHAR AS referrer_host, NULL::VARCHAR AS utm_source, NULL::VARCHAR AS utm_medium, \
    NULL::VARCHAR AS utm_campaign, NULL::VARCHAR AS utm_term, NULL::VARCHAR AS utm_content, NULL::VARCHAR AS device, \
    NULL::VARCHAR AS browser, NULL::VARCHAR AS browser_version, NULL::VARCHAR AS os, NULL::VARCHAR AS os_version, \
    NULL::USMALLINT AS screen, NULL::VARCHAR AS language, NULL::VARCHAR AS country, NULL::VARCHAR AS region, \
    NULL::VARCHAR AS city, NULL::JSON AS props, NULL::BIGINT AS revenue_minor, NULL::VARCHAR AS currency, \
    NULL::UINTEGER AS engaged_ms, NULL::UINTEGER AS inp_ms, NULL::UINTEGER AS lcp_ms, NULL::FLOAT AS cls, \
    NULL::UINTEGER AS ttfb_ms, NULL::USMALLINT AS weight WHERE false";

fn invalid<T>(code: &str, why: impl Into<String>) -> Result<T, Failed> {
    Err(Failed::Invalid(Invalid(format!("{code}: {}", why.into()))))
}

/// A string literal of one of our own paths (they hold no quote: `files`
/// leaves such paths out).
fn literal(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy())
}

/// A SQL string literal.
fn text(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Without erased users and the sessions they were identified in (erase.rs).
fn without_erased(scan: &str, erased: &[String]) -> String {
    if erased.is_empty() {
        return format!("SELECT * FROM {scan}");
    }
    let users: Vec<String> = erased.iter().map(|u| text(u)).collect();
    let users = users.join(", ");
    format!(
        "SELECT * FROM {scan} WHERE (user_id IS NULL OR user_id NOT IN ({users})) AND (session_id IS NULL OR \
         session_id NOT IN (SELECT session_id FROM {scan} WHERE user_id IN ({users}) AND session_id IS NOT NULL))"
    )
}

/// Table functions a statement may call: none reads a file, so the view is the only way to
/// the rows (and erased rows stay out).
const TABLE_FUNCTIONS: [&str; 3] = ["range", "generate_series", "unnest"];

/// Refuses file reads in the parsed statement: table functions other than
/// [`TABLE_FUNCTIONS`], and tables named like a path (`FROM 'x.parquet'`).
fn reads_files(node: &Value) -> Option<String> {
    match node {
        Value::Object(map) => {
            match map.get("type").and_then(Value::as_str) {
                Some("TABLE_FUNCTION") => {
                    let name = map
                        .get("function")
                        .and_then(|f| f.get("function_name"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if !TABLE_FUNCTIONS.contains(&name.as_str()) {
                        return Some(format!("{name}()"));
                    }
                }
                Some("BASE_TABLE") => {
                    let name = map.get("table_name").and_then(Value::as_str).unwrap_or_default();
                    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                        return Some(name.to_owned());
                    }
                }
                _ => {}
            }
            map.values().find_map(reads_files)
        }
        Value::Array(items) => items.iter().find_map(reads_files),
        _ => None,
    }
}

/// The fresh, closed database for one statement.
fn sandbox(
    data: &Path,
    environment: Uuid,
    newest_flush: Option<&str>,
    erased: &[String],
) -> Result<Connection, Failed> {
    let internal = |e: duckdb::Error| Failed::Internal(format!("console sandbox: {e}"));
    let conn = Connection::open_in_memory().map_err(internal)?;
    // Every file the environment has (the widest span: retention bounds it).
    let span = Span::Days { from: time::Date::MIN, to: time::Date::MAX };
    let list = files(data, environment, span, newest_flush);
    let dir = crate::store::events_dir(data).join(format!("env={environment}"));
    let view = if list.is_empty() {
        format!("CREATE VIEW events AS {EMPTY}")
    } else {
        let names: Vec<String> = list.iter().map(|p| literal(p)).collect();
        let scan = format!("read_parquet([{}], union_by_name = true, hive_partitioning = false)", names.join(", "));
        format!("CREATE VIEW events AS {}", without_erased(&scan, erased))
    };
    conn.execute_batch(&format!(
        "SET memory_limit = '64MB'; SET threads = 1; SET TimeZone = 'UTC';
         SET autoinstall_known_extensions = false; SET autoload_known_extensions = false;
         {view};
         SET allowed_directories = [{dir}];
         SET enable_external_access = false;
         SET lock_configuration = true;",
        dir = literal(&dir),
    ))
    .map_err(internal)?;
    Ok(conn)
}

fn json_value(v: Db) -> Value {
    match v {
        Db::Null => Value::Null,
        Db::Boolean(b) => Value::Bool(b),
        Db::TinyInt(n) => json!(n),
        Db::SmallInt(n) => json!(n),
        Db::Int(n) => json!(n),
        Db::BigInt(n) => json!(n),
        Db::UTinyInt(n) => json!(n),
        Db::USmallInt(n) => json!(n),
        Db::UInt(n) => json!(n),
        Db::UBigInt(n) => json!(n),
        Db::HugeInt(n) => i64::try_from(n).map_or_else(|_| Value::String(n.to_string()), |n| json!(n)),
        Db::Float(n) => json!(n),
        Db::Double(n) => json!(n),
        Db::Text(t) => Value::String(t),
        other => Value::String(format!("{other:?}")),
    }
}

/// Runs one statement, interrupted after `limit`.
pub fn run(
    data: &Path,
    newest_flush: Option<&str>,
    erased: &[String],
    q: &Console,
    limit: std::time::Duration,
) -> Result<Value, Failed> {
    let text = q.sql.trim();
    if text.is_empty() || text.len() > MAX_SQL {
        return invalid("sql", format!("one statement of at most {MAX_SQL} characters"));
    }
    let conn = sandbox(data, q.environment_id, newest_flush, erased)?;
    // The time limit: a watcher interrupts the statement unless it ended.
    let handle = conn.interrupt_handle();
    let (done, ended) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        if let Err(std::sync::mpsc::RecvTimeoutError::Timeout) = ended.recv_timeout(limit) {
            handle.interrupt();
        }
    });
    let _done = done;
    // DuckDB's own parser decides: it serializes SELECT statements only.
    let parsed: String = conn
        .query_row("SELECT json_serialize_sql(?)", [text], |r| r.get(0))
        .map_err(|e| Failed::Internal(e.to_string()))?;
    let parsed: Value = serde_json::from_str(&parsed).unwrap_or(Value::Null);
    if parsed["error"] == json!(true) {
        let message = parsed["error_message"].as_str().unwrap_or("not a SELECT statement");
        // A statement DuckDB cannot parse is a mistake, not a write.
        let parser = parsed["error_type"].as_str().is_some_and(|t| t.eq_ignore_ascii_case("parser"))
            || message.contains("syntax error");
        return invalid(if parser { "syntax_error" } else { "not_read_only" }, message);
    }
    if parsed["statements"].as_array().map_or(0, Vec::len) != 1 {
        return invalid("sql", "exactly one statement");
    }
    if let Some(what) = reads_files(&parsed["statements"]) {
        return invalid("sql", format!("{what}: only the events view can be read"));
    }
    let started = Instant::now();
    let fail = |e: duckdb::Error| {
        let t = e.to_string();
        if t.contains("INTERRUPT") || t.contains("nterrupted") {
            Failed::TooLong
        } else {
            // The statement's own error, for its author.
            Failed::Invalid(Invalid(format!("sql: {t}")))
        }
    };
    let mut stmt = conn.prepare(text).map_err(fail)?;
    let mut rows = stmt.query([]).map_err(fail)?;
    let columns: Vec<String> = rows.as_ref().map(|s| s.column_names()).unwrap_or_default();
    let mut out = Vec::new();
    let mut bytes = 0;
    while let Some(row) = rows.next().map_err(fail)? {
        if out.len() == MAX_ROWS {
            return invalid("query_too_large", format!("more than {MAX_ROWS} rows; add a LIMIT"));
        }
        let mut values = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            let v = json_value(row.get(i).map_err(fail)?);
            bytes += v.to_string().len() + 1;
            values.push(v);
        }
        if bytes > MAX_BYTES {
            return invalid("query_too_large", "more than 5 MiB of answer; select fewer columns or rows");
        }
        out.push(Value::Array(values));
    }
    Ok(json!({
        "columns": columns,
        "rows": out,
        "row_count": out.len(),
        "duration_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "data_until_flush": newest_flush,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_one_select_over_this_environment() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let env = Uuid::now_v7();
        let other = Uuid::now_v7();
        // Two environments' files, as flushes write them.
        let conn = Connection::open_in_memory().unwrap();
        for (e, n) in [(env, 3), (other, 5)] {
            let day = dir.path().join(format!("events/env={e}/day=2026-12-15"));
            std::fs::create_dir_all(&day).unwrap();
            let file = day.join("part-local-01a27a0ad8b677278b974d4c1a1b75c0-0.parquet");
            conn.execute_batch(&format!(
                "COPY (SELECT '{e}'::UUID AS environment_id, 'pageview' AS name, i AS n FROM range({n}) t(i)) TO '{}' (FORMAT parquet)",
                file.display()
            ))
            .unwrap();
        }
        let flush = Some("01a27a0ad8b677278b974d4c1a1b75c0");
        let ten = std::time::Duration::from_secs(10);
        let ask = |sql: &str| run(dir.path(), flush, &[], &Console { environment_id: env, sql: sql.into() }, ten);
        let a = ask("SELECT count(*) AS n, min(name) AS name FROM events").unwrap();
        assert_eq!(a["columns"], json!(["n", "name"]));
        assert_eq!(a["rows"], json!([[3, "pageview"]]));

        let refused = |sql: &str| match ask(sql) {
            Err(Failed::Invalid(Invalid(why))) => why,
            other => panic!("{sql}: {other:?}"),
        };
        assert!(refused("DELETE FROM events").starts_with("not_read_only"));
        let typo = refused("SELECT count(*) FROM events WHERE at > now()");
        assert!(typo.starts_with("syntax_error"), "{typo}");
        assert!(refused("COPY events TO '/tmp/x.csv'").starts_with("not_read_only"));
        assert!(refused("ATTACH '/tmp/x.db'").starts_with("not_read_only"));
        assert!(refused("SET enable_external_access = true").starts_with("not_read_only"));
        assert!(refused("SELECT 1; SELECT 2").starts_with("sql"));
        let other_file = dir
            .path()
            .join(format!("events/env={other}/day=2026-12-15/part-local-01a27a0ad8b677278b974d4c1a1b75c0-0.parquet"));
        assert!(refused(&format!("SELECT count(*) FROM read_parquet('{}')", other_file.display())).starts_with("sql"));
        assert!(refused("SELECT * FROM read_csv('/etc/passwd')").starts_with("sql"));
        // Not even this environment's own files: only through the view (erased rows stay out).
        let own_file = dir
            .path()
            .join(format!("events/env={env}/day=2026-12-15/part-local-01a27a0ad8b677278b974d4c1a1b75c0-0.parquet"));
        assert!(refused(&format!("SELECT count(*) FROM read_parquet('{}')", own_file.display())).starts_with("sql"));
        assert!(refused(&format!("SELECT count(*) FROM '{}'", own_file.display())).starts_with("sql"));
        assert!(
            refused(&format!("SELECT * FROM query('SELECT * FROM read_parquet(''{}'')')", own_file.display()))
                .starts_with("sql")
        );
        let a = ask("WITH t AS (SELECT * FROM events) SELECT count(*) FROM t, range(2)").unwrap();
        assert_eq!(a["rows"], json!([[6]]), "CTEs and range() still work");
        assert!(refused("SELECT * FROM range(20000)").starts_with("query_too_large"));
        // The time limit interrupts a long statement.
        let slow = run(
            dir.path(),
            flush,
            &[],
            &Console { environment_id: env, sql: "SELECT count(*) FROM range(10000000000)".into() },
            std::time::Duration::from_millis(200),
        );
        assert!(matches!(slow, Err(Failed::TooLong)), "{slow:?}");
        // No files yet: an empty view with the columns.
        let empty = run(
            dir.path(),
            flush,
            &[],
            &Console { environment_id: Uuid::now_v7(), sql: "SELECT count(*) FROM events".into() },
            ten,
        )
        .unwrap();
        assert_eq!(empty["rows"], json!([[0]]));
    }
}
