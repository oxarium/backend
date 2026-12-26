//! SQL console and schema browser (database.md "SQL console and table
//! viewer"), run through a router's `control` listener in trusted mode.

use std::collections::{BTreeMap, HashMap};
use std::io::{ErrorKind, Write};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

use crate::db::control;
use crate::db::migrations::LOCKED_SCHEMAS;
use crate::db::pgwire::{Column, PgConn, PgError, StatementResult, TakeRows, builtin_type_name};
use crate::db::spec::DATABASE_NAME;
use crate::error::{AppError, AppResult};
use crate::http::answers::{JsonText, Place, no_room};
use crate::http::inflight::note_change_recorded;
use crate::state::AppState;

/// Result bytes kept per query (`truncated` beyond): of its rows, as they are sent and as they are answered.
pub const RESULT_MAX_BYTES: usize = 4 * 1024 * 1024;
/// What an answer says of an error's text, in bytes: there may be a whole value in it.
const ERROR_TEXT_MAX: usize = 4 * 1024;
/// Extra time over the statement timeout before the console gives up on
/// the router.
const SLACK: Duration = Duration::from_secs(5);
/// Console queries running at once per database. Each holds one of the
/// router's session connections, and a free database has three
/// (router `session_cap`): one stays free for logins and the tunnel.
const QUERIES_PER_DATABASE: usize = 2;
/// How long a console query waits for its turn before `503 overloaded`.
const TURN_WAIT: Duration = Duration::from_secs(3);
/// The router's answer when the database's session connections are taken.
const TOO_MANY_SESSIONS: &str = "53300";
/// `invalid_catalog_name`: what a router answers for a database whose route it has not learnt yet.
const NO_SUCH_DATABASE: &str = "3D000";

/// Console queries' turns, by database (entries go when unused).
static TURNS: LazyLock<Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>> = LazyLock::new(Mutex::default);

/// Waits for a console query's turn on `db_ref` (`503 overloaded` after
/// [`TURN_WAIT`]).
pub(crate) async fn turn(db_ref: &str) -> AppResult<Turn> {
    let semaphore = {
        let mut turns = TURNS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        turns
            .entry(db_ref.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(QUERIES_PER_DATABASE)))
            .clone()
    };
    let permit = tokio::time::timeout(TURN_WAIT, semaphore.acquire_owned()).await;
    match permit {
        Ok(Ok(permit)) => Ok(Turn { db_ref: db_ref.to_owned(), permit: Some(permit) }),
        _ => {
            crate::http::inflight::note_shed("console");
            Err(AppError::overloaded())
        }
    }
}

pub(crate) struct Turn {
    db_ref: String,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        drop(self.permit.take());
        let mut turns = TURNS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // Only the map holds it and nobody waits: forget the database.
        if turns.get(&self.db_ref).is_some_and(|s| Arc::strong_count(s) == 1) {
            turns.remove(&self.db_ref);
        }
    }
}

#[derive(Debug, Serialize)]
struct QueryColumn {
    name: String,
    #[serde(rename = "type")]
    type_name: String,
}

/// What a query's answer says after its rows.
#[derive(Debug, Serialize)]
struct Rest<'a> {
    row_count: i64,
    truncated: bool,
    command_tag: &'a str,
    duration_ms: i64,
}

pub struct QueryRequest<'a> {
    pub db_ref: &'a str,
    pub sql: &'a str,
    pub read_only: bool,
    pub max_rows: u32,
    pub timeout_ms: u32,
    /// Where its result is counted while it is read.
    pub place: &'a Place,
}

pub(crate) fn map_error(err: PgError) -> AppError {
    match err {
        PgError::Server(e) => {
            let mut message = e.message;
            if let Some(detail) = e.detail {
                message = format!("{message} ({detail})");
            }
            if message.len() > ERROR_TEXT_MAX {
                message.truncate(message.floor_char_boundary(ERROR_TEXT_MAX));
                message.push('…');
            }
            AppError::query_failed(message, e.code, e.position)
        }
        PgError::Io(e) => {
            tracing::warn!(error = %e, "console connection failed");
            AppError::database_not_ready("The database connection was interrupted.")
        }
        PgError::Protocol(e) => {
            tracing::warn!(error = %e, "console protocol error");
            AppError::database_not_ready("The database router answered unexpectedly.")
        }
    }
}

/// JSON value rules: booleans, null and numbers that fit an IEEE double
/// (`int2`, `int4`, `float4`, `float8`, finite) are native; all else is a string.
pub fn json_value(type_oid: u32, text: Option<String>) -> Value {
    let Some(text) = text else { return Value::Null };
    match type_oid {
        16 => match text.as_str() {
            "t" => Value::Bool(true),
            "f" => Value::Bool(false),
            _ => Value::String(text),
        },
        21 | 23 => text.parse::<i64>().map(Value::from).unwrap_or(Value::String(text)),
        700 | 701 => match text.parse::<f64>() {
            Ok(v) if v.is_finite() => serde_json::Number::from_f64(v).map(Value::Number).unwrap_or(Value::String(text)),
            _ => Value::String(text),
        },
        _ => Value::String(text),
    }
}

/// The rows of a result as text of the answer, an array for each, written while they arrive. As values of their own
/// they would take some thirty bytes for each cell beside its text, and a result may have a million cells.
struct Rows<'a> {
    text: JsonText,
    count: i64,
    place: &'a Place,
    /// Bytes of text that may be written before the place is asked for more.
    left: usize,
    /// What a long row takes beside its text while that is written.
    beside: usize,
    /// Of a statement that only reads: without room for all of them there is no answer, it may be asked for again. One
    /// that wrote has run, and answers with the rows that there was room for.
    read_only: bool,
    /// The server had no room for them.
    shed: bool,
}

impl<'a> Rows<'a> {
    fn new(place: &'a Place, read_only: bool) -> Self {
        Self { text: JsonText::default(), count: 0, place, left: 0, beside: 0, read_only, shed: false }
    }

    /// Whether the server has room for `bytes` in all.
    fn has_room(&mut self, bytes: usize) -> bool {
        let room = self.place.grow(bytes);
        self.shed = !room && self.read_only;
        if self.shed {
            self.text = JsonText::default();
            self.place.leave();
        }
        room
    }

    /// Room for the next `bytes` of the text, or an error.
    fn more(&mut self, bytes: usize) -> std::io::Result<()> {
        let written = self.text.length();
        if written + bytes > RESULT_MAX_BYTES {
            return Err(ErrorKind::FileTooLarge.into());
        }
        if !self.has_room(written + bytes + self.beside) {
            return Err(ErrorKind::OutOfMemory.into());
        }
        self.left = (self.place.room() - self.beside).min(RESULT_MAX_BYTES) - written;
        Ok(())
    }

    fn put(&mut self, columns: &[Column], row: Vec<Option<String>>) -> std::io::Result<()> {
        self.write_all(if self.count == 0 { &b"["[..] } else { b",[" })?;
        for (at, (value, column)) in row.into_iter().zip(columns).enumerate() {
            if at > 0 {
                self.write_all(b",")?;
            }
            serde_json::to_writer(&mut *self, &json_value(column.type_oid, value))?;
        }
        self.write_all(b"]")
    }

    /// The whole answer: what it says ahead of its rows and after them is known only now.
    fn finish(mut self, columns: &[QueryColumn], rest: &Rest<'_>) -> std::io::Result<JsonText> {
        self.text.before.extend_from_slice(br#"{"columns":"#);
        serde_json::to_writer(&mut self.text.before, columns)?;
        self.text.before.extend_from_slice(br#","rows":["#);
        self.text.write_all(b"],")?;
        // An object of its own, but for the brace that opens it.
        self.text.write_all(&serde_json::to_vec(rest)?[1..])?;
        Ok(self.text)
    }
}

impl TakeRows for Rows<'_> {
    fn room(&mut self, length: usize) -> bool {
        (self.beside, self.left) = (length, 0);
        // As it was sent and as values; then as values and as text.
        self.has_room(self.text.length() + 2 * length)
    }

    /// `false`: the answer has no room for this row, in [`RESULT_MAX_BYTES`] or on the server, and is as it was before,
    /// or there is no answer.
    fn keep(&mut self, columns: &[Column], row: Vec<Option<String>>) -> bool {
        let before = self.text.length();
        let kept = self.put(columns, row).is_ok();
        if kept {
            self.count += 1;
        } else {
            self.text.truncate(before);
        }
        if self.beside > 0 {
            (self.beside, self.left) = (0, 0);
        }
        kept
    }

    /// There is no answer any more.
    fn gives_up(&self) -> bool {
        self.shed
    }
}

impl Write for Rows<'_> {
    /// Nothing is written that there is no room for, not even for a moment: one cell may be as long as a result.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.left {
            self.more(bytes.len())?;
        }
        self.left -= bytes.len();
        self.text.write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Rows returned, or the count at the end of the command tag (`INSERT 0 5`).
fn row_count(result: &StatementResult, rows: &Rows<'_>) -> i64 {
    if !result.columns.is_empty() {
        return rows.count;
    }
    result.command_tag.rsplit(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// A console session through a router's `control` listener.
pub(crate) type Conn = PgConn<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

pub(crate) async fn open(state: &AppState, db_ref: &str, role: &str) -> AppResult<Conn> {
    let routed = control::connect_any(state, &control::trusted_preamble(db_ref, role)).await?;
    let mut conn = PgConn::new(routed.stream);
    let user = format!("{role}.{db_ref}");
    conn.startup(&[("user", &user), ("database", DATABASE_NAME), ("application_name", "oxarium-console")], None)
        .await
        .map_err(|err| match err {
            // The database's session connections are all taken: retry later.
            PgError::Server(e) if e.code == TOO_MANY_SESSIONS => AppError::overloaded(),
            // A new database is ready a moment before the routers know its route: the router
            // refuses it or closes the stream. The caller may try again.
            PgError::Server(e) if e.code == NO_SUCH_DATABASE => AppError::database_not_reachable_yet(),
            PgError::Io(e) => {
                tracing::warn!(error = %e, "console connection closed at startup");
                AppError::database_not_reachable_yet()
            }
            err => map_error(err),
        })?;
    Ok(conn)
}

/// Type names for OIDs not in the built-in table (one catalog query).
async fn type_names<S>(conn: &mut PgConn<S>, oids: &[u32]) -> HashMap<u32, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let unknown: Vec<String> =
        oids.iter().filter(|oid| builtin_type_name(**oid).is_none()).map(ToString::to_string).collect();
    let mut names = HashMap::new();
    if unknown.is_empty() {
        return names;
    }
    // Only digits are interpolated.
    let sql = format!("SELECT oid::int8, typname::text FROM pg_catalog.pg_type WHERE oid IN ({})", unknown.join(","));
    if let Ok(result) = conn.run(&[&sql], 0, 10_000, 1 << 20).await {
        for row in result.rows {
            if let (Some(Some(oid)), Some(Some(name))) = (row.first(), row.get(1))
                && let Ok(oid) = oid.parse::<u32>()
            {
                names.insert(oid, name.clone());
            }
        }
    }
    names
}

pub async fn query(state: &AppState, req: &QueryRequest<'_>) -> AppResult<JsonText> {
    let role = if req.read_only { "readonly" } else { "migration" };
    let budget = Duration::from_millis(u64::from(req.timeout_ms)) + SLACK;
    let _turn = turn(req.db_ref).await?;
    let work = async {
        let mut conn = open(state, req.db_ref, role).await?;
        let mut rows = Rows::new(req.place, req.read_only);
        let started = Instant::now();
        let timeout = format!("SET LOCAL statement_timeout = {}", req.timeout_ms);
        let result = if req.read_only {
            let statements = ["BEGIN READ ONLY", &timeout, req.sql, "ROLLBACK"];
            conn.run_into(&statements, 2, req.max_rows, RESULT_MAX_BYTES, &mut rows).await
        } else {
            // Alone after its own Sync: no implicit transaction block, so
            // statements like VACUUM work as in psql.
            let session_timeout = format!("SET statement_timeout = {}", req.timeout_ms);
            match conn.run(&[&session_timeout], 0, 0, 0).await {
                Ok(_) => {
                    // Whatever becomes of its answer, no client is asked to send it a second time.
                    note_change_recorded();
                    conn.run_into(&[req.sql], 0, req.max_rows, RESULT_MAX_BYTES, &mut rows).await
                }
                Err(err) => Err(err),
            }
        };
        let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
        if rows.shed {
            return Err(no_room());
        }
        let result = result.map_err(map_error)?;
        let oids: Vec<u32> = result.columns.iter().map(|c| c.type_oid).collect();
        let extra = type_names(&mut conn, &oids).await;
        conn.close().await;
        let columns: Vec<_> = result
            .columns
            .iter()
            .map(|c| QueryColumn {
                name: c.name.clone(),
                type_name: builtin_type_name(c.type_oid)
                    .map(str::to_owned)
                    .or_else(|| extra.get(&c.type_oid).cloned())
                    .unwrap_or_else(|| c.type_oid.to_string()),
            })
            .collect();
        let rest = Rest {
            row_count: row_count(&result, &rows),
            truncated: result.truncated,
            command_tag: &result.command_tag,
            duration_ms,
        };
        rows.finish(&columns, &rest).map_err(AppError::internal)
    };
    match tokio::time::timeout(budget, work).await {
        Ok(result) => result,
        Err(_) => Err(AppError::query_failed("canceling statement due to statement timeout", "57014", None)),
    }
}

/// Whether `DROP EXTENSION` (without `CASCADE`) would fail: some object
/// outside the extension has a normal dependency on the extension or one of
/// its members. Sub-objects of members (operator class entries, array
/// types: auto or internal dependencies on a member) go with the extension
/// and do not count.
pub async fn extension_in_use(state: &AppState, db_ref: &str, ext: crate::domain::Extension) -> AppResult<bool> {
    // The name comes from the allowlist, so it is safe as a literal.
    let sql = format!(
        "SELECT EXISTS ( \
           WITH ext AS (SELECT oid FROM pg_catalog.pg_extension WHERE extname = '{}'), \
           members AS (SELECT m.classid, m.objid FROM pg_catalog.pg_depend m JOIN ext \
                       ON m.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass \
                      AND m.refobjid = ext.oid AND m.deptype = 'e') \
           SELECT 1 FROM pg_catalog.pg_depend d \
           WHERE d.deptype = 'n' \
             AND ((d.refclassid, d.refobjid) IN (SELECT classid, objid FROM members) \
                  OR (d.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass \
                      AND d.refobjid IN (SELECT oid FROM ext))) \
             AND (d.classid, d.objid) NOT IN (SELECT classid, objid FROM members) \
             AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend x \
                             WHERE x.classid = d.classid AND x.objid = d.objid AND x.deptype IN ('a', 'i') \
                               AND (x.refclassid, x.refobjid) IN (SELECT classid, objid FROM members)))::text",
        ext.as_str()
    );
    // It holds one of the router's session connections like any console query.
    let _turn = turn(db_ref).await?;
    let work = async {
        let mut conn = open(state, db_ref, "readonly").await?;
        let result = conn.run(&[&sql], 0, 1, 1024).await.map_err(map_error)?;
        conn.close().await;
        Ok(result.rows.first().and_then(|r| r.first().cloned().flatten()).as_deref() == Some("true"))
    };
    tokio::time::timeout(Duration::from_secs(15), work)
        .await
        .unwrap_or_else(|_| Err(AppError::database_not_ready("The database did not answer in time.")))
}

// ------------------------------------------------------------------ schema

#[derive(Debug, Serialize)]
pub struct SchemaColumn {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub nullable: bool,
    pub primary_key: bool,
    pub default: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SchemaTable {
    pub name: String,
    pub kind: &'static str,
    pub rows_estimate: Option<i64>,
    pub size_bytes: Option<i64>,
    pub columns: Vec<SchemaColumn>,
}

#[derive(Debug, Serialize)]
pub struct SchemaEntry {
    pub name: String,
    pub locked: bool,
    pub tables: Vec<SchemaTable>,
}

#[derive(Debug, Serialize)]
pub struct DatabaseSchema {
    pub schemas: Vec<SchemaEntry>,
}

/// What the table viewer lists: only what its role (`readonly`) can read,
/// so a locked schema it has no access to is not offered at all.
const SCHEMAS_SQL: &str = "SELECT n.nspname::text FROM pg_catalog.pg_namespace n \
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') \
      AND n.nspname NOT LIKE 'pg\\_temp\\_%' AND n.nspname NOT LIKE 'pg\\_toast\\_temp\\_%' \
      AND pg_catalog.has_schema_privilege(n.oid, 'USAGE') \
    ORDER BY 1";

const COLUMNS_SQL: &str = "SELECT n.nspname::text, c.relname::text, c.relkind::text, \
           CASE WHEN c.reltuples < 0 THEN NULL ELSE c.reltuples::int8 END, \
           CASE WHEN c.relkind IN ('r', 'm', 'p') THEN pg_catalog.pg_total_relation_size(c.oid) END, \
           a.attname::text, t.typname::text, NOT a.attnotnull, \
           EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indrelid = c.oid AND i.indisprimary \
                   AND a.attnum = ANY (i.indkey)), \
           pg_catalog.pg_get_expr(d.adbin, d.adrelid) \
    FROM pg_catalog.pg_class c \
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
    LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped \
    LEFT JOIN pg_catalog.pg_type t ON t.oid = a.atttypid \
    LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum \
    WHERE c.relkind IN ('r', 'v', 'm', 'p') \
      AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') \
      AND n.nspname NOT LIKE 'pg\\_temp\\_%' \
      AND pg_catalog.has_schema_privilege(n.oid, 'USAGE') AND pg_catalog.has_table_privilege(c.oid, 'SELECT') \
    ORDER BY n.nspname, c.relname, a.attnum";

/// At most this many columns are listed.
const SCHEMA_MAX_ROWS: u32 = 50_000;
/// And at most this much of them, as they lie in memory: about 100 bytes of names and defaults for each of so many. It
/// is what one person may have of the large answers ([`crate::http::answers`]), so that there is always room for it once
/// the others are gone.
const SCHEMA_MAX_BYTES: usize = 4 * RESULT_MAX_BYTES;

fn kind_name(relkind: &str) -> &'static str {
    match relkind {
        "v" => "view",
        "m" => "materialized_view",
        "p" => "partitioned_table",
        _ => "table",
    }
}

pub async fn schema(state: &AppState, db_ref: &str, place: &Place) -> AppResult<DatabaseSchema> {
    // It holds one of the router's session connections like any console query.
    let _turn = turn(db_ref).await?;
    let work = async {
        let mut conn = open(state, db_ref, "readonly").await?;
        let names = conn.run(&[SCHEMAS_SQL], 0, 10_000, RESULT_MAX_BYTES).await.map_err(map_error)?;
        let (mut columns, mut bytes, mut shed) = (Vec::new(), 0, false);
        let mut keep = |_: &[Column], row: Vec<Option<String>>| {
            bytes += row.iter().map(|value| size_of_val(value) + value.as_ref().map_or(0, String::len)).sum::<usize>();
            shed = !place.grow(bytes.min(SCHEMA_MAX_BYTES));
            let room = bytes <= SCHEMA_MAX_BYTES && !shed;
            if room {
                columns.push(row);
            } else if shed {
                columns = Vec::new();
                place.leave();
            }
            room
        };
        conn.run_into(&[COLUMNS_SQL], 0, SCHEMA_MAX_ROWS, SCHEMA_MAX_BYTES, &mut keep).await.map_err(map_error)?;
        conn.close().await;
        if shed {
            return Err(no_room());
        }
        let mut schemas: BTreeMap<String, Vec<SchemaTable>> = BTreeMap::new();
        for row in names.rows {
            if let Some(Some(name)) = row.into_iter().next() {
                schemas.entry(name).or_default();
            }
        }
        for row in columns {
            let mut it = row.into_iter();
            let mut next = || it.next().flatten();
            let (Some(schema), Some(table), Some(relkind)) = (next(), next(), next()) else { continue };
            let rows_estimate = next().and_then(|v| v.parse().ok());
            let size_bytes = next().and_then(|v| v.parse().ok());
            let column = next();
            let type_name = next().unwrap_or_default();
            let nullable = next().as_deref() == Some("t");
            let primary_key = next().as_deref() == Some("t");
            let default = next();
            let tables = schemas.entry(schema).or_default();
            if tables.last().is_none_or(|t| t.name != table) {
                tables.push(SchemaTable {
                    name: table,
                    kind: kind_name(&relkind),
                    rows_estimate,
                    size_bytes,
                    columns: Vec::new(),
                });
            }
            if let (Some(name), Some(last)) = (column, tables.last_mut()) {
                last.columns.push(SchemaColumn { name, type_name, nullable, primary_key, default });
            }
        }
        Ok(DatabaseSchema {
            schemas: schemas
                .into_iter()
                .map(|(name, tables)| SchemaEntry { locked: LOCKED_SCHEMAS.contains(&name.as_str()), name, tables })
                // A platform schema with nothing the viewer may read is not offered.
                .filter(|s| !(s.locked && s.tables.is_empty()))
                .collect(),
        })
    };
    tokio::time::timeout(Duration::from_secs(30), work)
        .await
        .unwrap_or_else(|_| Err(AppError::database_not_ready("The schema query timed out.")))
}

#[cfg(test)]
mod tests {
    use axum::response::IntoResponse;

    use super::*;
    use crate::http::answers::{Answers, BYTES_MAX, FOR_SHORT};

    #[tokio::test]
    async fn console_queries_take_turns_per_database() {
        let (a, b) = (turn("turns-a").await, turn("turns-a").await);
        assert!(a.is_ok() && b.is_ok());
        // Another database has its own turns.
        let other = turn("turns-b").await;
        assert!(other.is_ok());
        // A third query on the first waits for a turn, then is shed.
        let started = Instant::now();
        let Err(err) = turn("turns-a").await else { panic!("a third turn") };
        assert!(started.elapsed() >= TURN_WAIT);
        assert_eq!(err.code().as_str(), "overloaded");
        // A turn given back is taken by the next query.
        drop(a);
        let next = turn("turns-a").await;
        assert!(next.is_ok());
        drop((b, next, other));
        let turns = TURNS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!turns.contains_key("turns-a") && !turns.contains_key("turns-b"), "unused entries are dropped");
    }

    #[test]
    fn value_rules() {
        assert_eq!(json_value(16, Some("t".into())), Value::Bool(true));
        assert_eq!(json_value(23, Some("42".into())), serde_json::json!(42));
        assert_eq!(json_value(20, Some("9007199254740993".into())), serde_json::json!("9007199254740993"));
        assert_eq!(json_value(701, Some("1.5".into())), serde_json::json!(1.5));
        assert_eq!(json_value(701, Some("NaN".into())), serde_json::json!("NaN"));
        assert_eq!(json_value(701, Some("Infinity".into())), serde_json::json!("Infinity"));
        assert_eq!(json_value(1700, Some("1.10".into())), serde_json::json!("1.10"));
        assert_eq!(json_value(25, None), Value::Null);
        let tag = StatementResult { command_tag: "INSERT 0 5".into(), ..Default::default() };
        assert_eq!(row_count(&tag, &Rows::new(&Answers::default().begin(None), false)), 5);
    }

    async fn said(rows: Rows<'_>, columns: &[QueryColumn]) -> String {
        let rest = Rest { row_count: rows.count, truncated: true, command_tag: "SELECT", duration_ms: 3 };
        let answer = rows.finish(columns, &rest).unwrap().into_response();
        let bytes = axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn rows_are_written_as_they_arrive() {
        let columns = [23, 25, 16].map(|type_oid| Column { name: "c".into(), type_oid });
        let row = |n: &str, text: Option<&str>| vec![Some(n.to_owned()), text.map(str::to_owned), Some("t".to_owned())];
        let answers = Answers::default();
        let place = answers.begin(None);
        let mut rows = Rows::new(&place, true);
        assert!(rows.keep(&columns, row("7", Some("a \"b\"\n\u{1}"))));
        assert!(rows.keep(&columns, row("8", None)));
        // Six bytes of the answer for each of its own: it would fit as it was sent, and does not as it is answered.
        assert!(!rows.keep(&columns, row("9", Some(&"\u{1}".repeat(RESULT_MAX_BYTES / 4)))));
        assert_eq!((rows.count, rows.text.length()), (2, r#"[7,"a \"b\"\n\u0001",true],[8,null,true]"#.len()));
        let named = [QueryColumn { name: "\"n\"".into(), type_name: "int4".into() }];
        assert_eq!(
            said(rows, &named).await,
            concat!(
                r#"{"columns":[{"name":"\"n\"","type":"int4"}],"rows":[[7,"a \"b\"\n\u0001",true],[8,null,true]],"#,
                r#""row_count":2,"truncated":true,"command_tag":"SELECT","duration_ms":3}"#
            )
        );
        assert_eq!(
            said(Rows::new(&place, true), &[]).await,
            r#"{"columns":[],"rows":[],"row_count":0,"truncated":true,"command_tag":"SELECT","duration_ms":3}"#
        );
    }

    #[test]
    fn without_room_a_read_has_no_answer_and_a_write_the_rows_it_has() {
        const HALF: usize = 512 * 1024;
        let columns = [Column { name: "c".into(), type_oid: 25 }];
        // Somebody else leaves a mebibyte of the room.
        let answers = Answers::default();
        let other = answers.begin(Some(uuid::Uuid::nil()));
        let used = BYTES_MAX - FOR_SHORT - 2 * HALF;
        assert!(other.grow(used));
        for read_only in [true, false] {
            let place = answers.begin(None);
            let mut rows = Rows::new(&place, read_only);
            let mut push = |bytes: usize| rows.keep(&columns, vec![Some("x".repeat(bytes))]);
            assert!(push(10) && push(HALF) && !push(HALF), "read only: {read_only}");
            let kept = if read_only { (0, true, 0) } else { (HALF + 10 + 2 * 4 + 1, false, 3 * HALF / 2) };
            assert_eq!((rows.text.length(), rows.shed, answers.held() - used), kept);
            // A long row is there twice.
            let mut rows = Rows::new(&place, read_only);
            assert_eq!((rows.room(HALF), rows.room(HALF + 1), rows.gives_up()), (true, false, read_only));
        }
        // Nothing is left: a short result needs no room, whoever has it all.
        assert!(other.grow(BYTES_MAX));
        for read_only in [true, false] {
            let place = answers.begin(None);
            let mut rows = Rows::new(&place, read_only);
            let mut push = |bytes: usize| rows.keep(&columns, vec![Some("x".repeat(bytes))]);
            assert!(push(10) && !push(100_000), "read only: {read_only}");
            assert_eq!((rows.count, rows.shed), (1, read_only));
        }
    }
}
