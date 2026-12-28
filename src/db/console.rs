//! SQL console and schema browser (database.md "SQL console and table
//! viewer"), run through a router's `control` listener in trusted mode.

use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

use crate::db::control;
use crate::db::migrations::LOCKED_SCHEMAS;
use crate::db::pgwire::{Column, PgConn, PgError, StatementResult, TakeRows, builtin_type_name};
use crate::db::spec::DATABASE_NAME;
use crate::db::sqlscan;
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
    max_rows: i64,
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
    fn new(place: &'a Place, read_only: bool, max_rows: u32) -> Self {
        let (text, max_rows) = (JsonText::default(), i64::from(max_rows));
        Self { text, count: 0, max_rows, place, left: 0, beside: 0, read_only, shed: false }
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
        self.count < self.max_rows && self.has_room(self.text.length() + 2 * length)
    }

    /// `false`: the answer has no room for this row, in [`RESULT_MAX_BYTES`] or on the server, and is as it was before,
    /// or there is no answer.
    fn keep(&mut self, columns: &[Column], row: Vec<Option<String>>) -> bool {
        let before = self.text.length();
        let kept = self.count < self.max_rows && self.put(columns, row).is_ok();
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

/// Rows returned. Of a statement that writes the count at the end of its tag (`INSERT 0 5`), however many of its rows
/// are in the answer.
fn row_count(result: &StatementResult, rows: &Rows<'_>) -> i64 {
    let mut tag = result.command_tag.split(' ');
    let wrote = matches!(tag.next(), Some("INSERT" | "UPDATE" | "DELETE" | "MERGE"));
    if !wrote && !result.columns.is_empty() {
        return rows.count;
    }
    tag.next_back().and_then(|n| n.parse().ok()).unwrap_or(0)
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
        let mut rows = Rows::new(req.place, req.read_only, req.max_rows);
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
                    let sent = if sqlscan::writes_rows(req.sql) { u32::MAX } else { req.max_rows };
                    conn.run_into(&[req.sql], 0, sent, RESULT_MAX_BYTES, &mut rows).await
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

/// A schema and a table as they are answered, but for the list that comes last: the tables of the one, the columns of
/// the other.
#[derive(Serialize)]
struct SchemaHead<'a> {
    name: &'a str,
    locked: bool,
}

#[derive(Serialize)]
struct TableHead<'a> {
    name: &'a str,
    kind: &'static str,
    rows_estimate: Option<i64>,
    size_bytes: Option<i64>,
}

#[derive(Serialize)]
struct SchemaColumn<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    type_name: &'a str,
    nullable: bool,
    primary_key: bool,
    default: Option<&'a str>,
}

/// What the table viewer lists: only what its role (`readonly`) can read,
/// so a locked schema it has no access to is not offered at all.
/// By schema and table, in the order of their names; a schema without a table has one row too.
/// The second value: `realtime` as the agent has made it, and not a project's own of that name.
const COLUMNS_SQL: &str = "SELECT n.nspname::text, \
           n.nspname = 'realtime' AND (SELECT o.rolsuper FROM pg_catalog.pg_roles o WHERE o.oid = n.nspowner), \
           c.relname::text, c.relkind::text, \
           CASE WHEN c.reltuples < 0 THEN NULL ELSE c.reltuples::int8 END, \
           CASE WHEN c.relkind IN ('r', 'm', 'p') THEN pg_catalog.pg_total_relation_size(c.oid) END, \
           a.attname::text, t.typname::text, NOT a.attnotnull, \
           EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indrelid = c.oid AND i.indisprimary \
                   AND a.attnum = ANY (i.indkey)), \
           pg_catalog.left(pg_catalog.pg_get_expr(d.adbin, d.adrelid), 501) \
    FROM pg_catalog.pg_namespace n \
    LEFT JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relkind IN ('r', 'v', 'm', 'p') \
         AND pg_catalog.has_table_privilege(c.oid, 'SELECT') \
    LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped \
    LEFT JOIN pg_catalog.pg_type t ON t.oid = a.atttypid \
    LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum \
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast') \
      AND n.nspname NOT LIKE 'pg\\_temp\\_%' AND n.nspname NOT LIKE 'pg\\_toast\\_temp\\_%' \
      AND pg_catalog.has_schema_privilege(n.oid, 'USAGE') \
    ORDER BY n.nspname, c.relname, a.attnum";

/// So many characters of a column's default are answered, and `…` where there is more ([`COLUMNS_SQL`] asks for one
/// more).
const DEFAULT_MAX: usize = 500;
/// At most this many columns are listed.
const SCHEMA_MAX_ROWS: u32 = 50_000;
/// And at most this much of them, as they are answered: about 300 bytes for each of so many. It is what one person may
/// have of the large answers ([`crate::http::answers`]), so that there is always room for it once the others are gone.
const SCHEMA_MAX_BYTES: usize = 4 * RESULT_MAX_BYTES;

fn kind_name(relkind: &str) -> &'static str {
    match relkind {
        "v" => "view",
        "m" => "materialized_view",
        "p" => "partitioned_table",
        _ => "table",
    }
}

/// The schema as text of the answer, written while its columns arrive in the order of [`COLUMNS_SQL`]: as values they
/// would be there beside it.
struct Schemas<'a> {
    text: JsonText,
    place: &'a Place,
    /// The schema that is being written, and its table.
    schema: Option<String>,
    table: Option<String>,
    /// The server had no room for them.
    shed: bool,
}

impl<'a> Schemas<'a> {
    fn new(place: &'a Place) -> Self {
        Self { text: JsonText::default(), place, schema: None, table: None, shed: false }
    }

    /// An object up to the `list` that comes last in it.
    fn begin(&mut self, object: &impl Serialize, list: &str) -> std::io::Result<()> {
        let object = serde_json::to_vec(object)?;
        self.text.write_all(&object[..object.len() - 1])?;
        write!(self.text, ",\"{list}\":[")
    }

    /// What ends the schema that is being written.
    fn end(&self) -> &'static [u8] {
        match (&self.schema, &self.table) {
            (None, _) => b"",
            (Some(_), None) => b"]}",
            (Some(_), Some(_)) => b"]}]}",
        }
    }

    fn put(&mut self, row: Vec<Option<String>>) -> std::io::Result<()> {
        let mut row = row.into_iter();
        let mut next = || row.next().flatten();
        let (Some(schema), ours, table, relkind) = (next(), next(), next(), next()) else { return Ok(()) };
        let locked = LOCKED_SCHEMAS.contains(&schema.as_str()) || ours.as_deref() == Some("t");
        if locked && table.is_none() {
            // A platform schema with nothing the viewer may read is not offered.
            return Ok(());
        }
        if self.schema.as_ref() != Some(&schema) {
            self.text.write_all(self.end())?;
            if self.schema.is_some() {
                self.text.write_all(b",")?;
            }
            self.begin(&SchemaHead { name: &schema, locked }, "tables")?;
            (self.schema, self.table) = (Some(schema), None);
        }
        let Some(table) = table else { return Ok(()) };
        let rows_estimate = next().and_then(|v| v.parse().ok());
        let size_bytes = next().and_then(|v| v.parse().ok());
        let first = self.table.as_ref() != Some(&table);
        if first {
            if self.table.is_some() {
                self.text.write_all(b"]},")?;
            }
            let kind = kind_name(relkind.as_deref().unwrap_or_default());
            self.begin(&TableHead { name: &table, kind, rows_estimate, size_bytes }, "columns")?;
            self.table = Some(table);
        }
        let (name, type_name, nullable, primary_key, mut default) = (next(), next(), next(), next(), next());
        let Some(name) = name else { return Ok(()) };
        if !first {
            self.text.write_all(b",")?;
        }
        if let Some(text) = &mut default
            && let Some((end, _)) = text.char_indices().nth(DEFAULT_MAX)
        {
            text.replace_range(end.., "…");
        }
        let column = SchemaColumn {
            name: &name,
            type_name: type_name.as_deref().unwrap_or_default(),
            nullable: nullable.as_deref() == Some("t"),
            primary_key: primary_key.as_deref() == Some("t"),
            default: default.as_deref(),
        };
        Ok(serde_json::to_writer(&mut self.text, &column)?)
    }

    fn finish(mut self) -> std::io::Result<JsonText> {
        self.text.before.extend_from_slice(br#"{"schemas":["#);
        self.text.write_all(self.end())?;
        self.text.write_all(b"]}")?;
        Ok(self.text)
    }
}

impl TakeRows for Schemas<'_> {
    fn keep(&mut self, _: &[Column], row: Vec<Option<String>>) -> bool {
        // One column more is some KiB at most: its names have up to 63 bytes each, and its default is cut.
        if self.text.length() > SCHEMA_MAX_BYTES || self.put(row).is_err() {
            return false;
        }
        self.shed = !self.place.grow(self.text.length());
        if self.shed {
            self.text = JsonText::default();
            self.place.leave();
        }
        !self.shed
    }

    fn gives_up(&self) -> bool {
        self.shed
    }
}

pub async fn schema(state: &AppState, db_ref: &str, place: &Place) -> AppResult<JsonText> {
    // It holds one of the router's session connections like any console query.
    let _turn = turn(db_ref).await?;
    let work = async {
        let mut conn = open(state, db_ref, "readonly").await?;
        let mut schemas = Schemas::new(place);
        let result = conn.run_into(&[COLUMNS_SQL], 0, SCHEMA_MAX_ROWS, SCHEMA_MAX_BYTES, &mut schemas).await;
        if schemas.shed {
            return Err(no_room());
        }
        result.map_err(map_error)?;
        conn.close().await;
        schemas.finish().map_err(AppError::internal)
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
    }

    #[test]
    fn the_count_of_a_statement_that_writes_is_of_all_its_rows() {
        let place = Answers::default().begin(None);
        let rows = Rows { count: 2, ..Rows::new(&place, false, 10) };
        for (tag, returned, count) in [
            ("INSERT 0 5", false, 5),
            ("INSERT 0 5", true, 5),
            ("DELETE 7", true, 7),
            ("COPY 3", false, 3),
            ("SELECT 1000", true, 2),
            ("EXPLAIN", true, 2),
            ("VACUUM", false, 0),
        ] {
            let columns = if returned { vec![Column { name: "c".into(), type_oid: 25 }] } else { Vec::new() };
            let result = StatementResult { command_tag: tag.into(), columns, ..Default::default() };
            assert_eq!(row_count(&result, &rows), count, "{tag}");
        }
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
        let mut rows = Rows::new(&place, true, 10);
        assert!(rows.keep(&columns, row("7", Some("a \"b\"\n\u{1}"))));
        assert!(rows.keep(&columns, row("8", None)));
        // Six bytes of the answer for each of its own: it would fit as it was sent, and does not as it is answered.
        assert!(!rows.keep(&columns, row("9", Some(&"\u{1}".repeat(RESULT_MAX_BYTES / 4)))));
        assert_eq!((rows.count, rows.text.length()), (2, r#"[7,"a \"b\"\n\u0001",true],[8,null,true]"#.len()));
        // More than were asked for are not taken, whatever there is room for.
        rows.max_rows = 2;
        assert!(!rows.room(100_000) && !rows.keep(&columns, row("9", None)) && !rows.gives_up());
        let named = [QueryColumn { name: "\"n\"".into(), type_name: "int4".into() }];
        assert_eq!(
            said(rows, &named).await,
            concat!(
                r#"{"columns":[{"name":"\"n\"","type":"int4"}],"rows":[[7,"a \"b\"\n\u0001",true],[8,null,true]],"#,
                r#""row_count":2,"truncated":true,"command_tag":"SELECT","duration_ms":3}"#
            )
        );
        assert_eq!(
            said(Rows::new(&place, true, 10), &[]).await,
            r#"{"columns":[],"rows":[],"row_count":0,"truncated":true,"command_tag":"SELECT","duration_ms":3}"#
        );
    }

    /// Rows as [`COLUMNS_SQL`] answers them.
    fn columns() -> Vec<Vec<Option<String>>> {
        [
            "app|f|",
            "app_2|f|t \"1\"|r|7|8192|id|int4|f|t|nextval('t'::regclass)",
            "app_2|f|t \"1\"|r|7|8192|n\u{1}|text|t|f|",
            "app_2|f|t2|p|||at|timestamptz|t|f|now()",
            "auth|f|",
            "billing|f|orders|v|||id|int8|t|f|",
            "public|f|empty|r|0|0|||||",
            "public|f|seen|m|1|16384|n|int4|t|f|",
            "realtime|t|messages|r|||topic|text|f|f|",
        ]
        .iter()
        .map(|row| row.split('|').map(|value| (!value.is_empty()).then(|| value.to_owned())).collect())
        .collect()
    }

    #[tokio::test]
    async fn a_schema_is_written_as_its_columns_arrive() {
        let answers = Answers::default();
        let place = answers.begin(None);
        let read = async |rows: Vec<Vec<Option<String>>>| -> Value {
            let mut schemas = Schemas::new(&place);
            assert!(rows.into_iter().all(|row| schemas.keep(&[], row)));
            let answer = schemas.finish().unwrap().into_response();
            serde_json::from_slice(&axum::body::to_bytes(answer.into_body(), usize::MAX).await.unwrap()).unwrap()
        };
        let column = |name: &str, kind: &str, nullable: bool, primary_key: bool, default: Option<&str>| {
            serde_json::json!({
                "name": name, "type": kind, "nullable": nullable, "primary_key": primary_key, "default": default,
            })
        };
        assert_eq!(
            read(columns()).await,
            serde_json::json!({ "schemas": [
                { "name": "app", "locked": false, "tables": [] },
                { "name": "app_2", "locked": false, "tables": [
                    { "name": "t \"1\"", "kind": "table", "rows_estimate": 7, "size_bytes": 8192, "columns": [
                        column("id", "int4", false, true, Some("nextval('t'::regclass)")),
                        column("n\u{1}", "text", true, false, None),
                    ] },
                    { "name": "t2", "kind": "partitioned_table", "rows_estimate": null, "size_bytes": null, "columns": [
                        column("at", "timestamptz", true, false, Some("now()")),
                    ] },
                ] },
                { "name": "billing", "locked": true, "tables": [
                    { "name": "orders", "kind": "view", "rows_estimate": null, "size_bytes": null, "columns": [
                        column("id", "int8", true, false, None),
                    ] },
                ] },
                { "name": "public", "locked": false, "tables": [
                    { "name": "empty", "kind": "table", "rows_estimate": 0, "size_bytes": 0, "columns": [] },
                    { "name": "seen", "kind": "materialized_view", "rows_estimate": 1, "size_bytes": 16384, "columns": [
                        column("n", "int4", true, false, None),
                    ] },
                ] },
                { "name": "realtime", "locked": true, "tables": [
                    { "name": "messages", "kind": "table", "rows_estimate": null, "size_bytes": null, "columns": [
                        column("topic", "text", false, false, None),
                    ] },
                ] },
            ] })
        );
        for (sent, answered) in [(500, "é".repeat(500)), (501, "é".repeat(500) + "…")] {
            let mut row = columns()[1].clone();
            row[10] = Some("é".repeat(sent));
            assert_eq!(read(vec![row]).await["schemas"][0]["tables"][0]["columns"][0]["default"], answered);
        }
        assert_eq!(read(Vec::new()).await, serde_json::json!({ "schemas": [] }));
        assert_eq!(read(columns()[4..5].to_vec()).await, serde_json::json!({ "schemas": [] }));
    }

    #[test]
    fn a_schema_is_counted_as_it_is_written() {
        // Six bytes of the answer for each of its own.
        let row = |at: usize| {
            let text = |value: &str| Some(value.to_owned());
            let default = Some("\u{1}".repeat(500));
            vec![
                text("s"),
                text("f"),
                text("t"),
                text("r"),
                None,
                None,
                Some(at.to_string()),
                text("int4"),
                text("t"),
                None,
                default,
            ]
        };
        let answers = Answers::default();
        let place = answers.begin(None);
        let mut schemas = Schemas::new(&place);
        let kept = (0..50_000).take_while(|at| schemas.keep(&[], row(*at))).count();
        let length = schemas.text.length();
        assert!(!schemas.shed && (SCHEMA_MAX_BYTES..SCHEMA_MAX_BYTES + 4000).contains(&length), "{kept}: {length}");
        assert!(kept * 3000 < length && length <= answers.held());
        // Somebody else has nearly all: there is no answer, and nothing of it is held.
        place.leave();
        let other = answers.begin(Some(uuid::Uuid::nil()));
        assert!(other.grow(BYTES_MAX - 2 * FOR_SHORT));
        let mut schemas = Schemas::new(&place);
        assert!((0..50_000).any(|at| !schemas.keep(&[], row(at))) && schemas.gives_up());
        assert_eq!((schemas.text.length(), answers.held()), (0, BYTES_MAX - 2 * FOR_SHORT));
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
            let mut rows = Rows::new(&place, read_only, 10);
            let mut push = |bytes: usize| rows.keep(&columns, vec![Some("x".repeat(bytes))]);
            assert!(push(10) && push(HALF) && !push(HALF), "read only: {read_only}");
            let kept = if read_only { (0, true, 0) } else { (HALF + 10 + 2 * 4 + 1, false, 3 * HALF / 2) };
            assert_eq!((rows.text.length(), rows.shed, answers.held() - used), kept);
            // A long row is there twice.
            let mut rows = Rows::new(&place, read_only, 10);
            assert_eq!((rows.room(HALF), rows.room(HALF + 1), rows.gives_up()), (true, false, read_only));
        }
        // Nothing is left: a short result needs no room, whoever has it all.
        assert!(other.grow(BYTES_MAX));
        for read_only in [true, false] {
            let place = answers.begin(None);
            let mut rows = Rows::new(&place, read_only, 10);
            let mut push = |bytes: usize| rows.keep(&columns, vec![Some("x".repeat(bytes))]);
            assert!(push(10) && !push(100_000), "read only: {read_only}");
            assert_eq!((rows.count, rows.shed), (1, read_only));
        }
    }
}
