//! A minimal Postgres frontend (protocol 3.0) for the SQL console and the
//! schema browser: startup, SCRAM-SHA-256, and the extended query protocol
//! with text-format results.
//!
//! It also streams `COPY` for imports (migration.md): one message at a time
//! in, a 64 KiB buffer out, so a table of any size passes through bounded
//! memory.
//!
//! Why not a full client library: the console must return every value in
//! its text form (JSON value rules in database.md), run exactly one statement
//! (the extended protocol's Parse refuses several), and bound rows and bytes
//! while reading. That is a few hundred lines on top of the wire format.

use std::collections::HashMap;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::db::scram::{ClientSecret, ScramClient};

/// Largest backend message accepted (a single row or value larger than this
/// ends the session).
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum PgError {
    Io(std::io::Error),
    /// The server answered with an ErrorResponse.
    Server(Box<ServerError>),
    Protocol(String),
}

impl std::fmt::Display for PgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "i/o: {e}"),
            Self::Server(e) => write!(f, "{} ({})", e.message, e.code),
            Self::Protocol(e) => write!(f, "protocol: {e}"),
        }
    }
}

impl From<std::io::Error> for PgError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Fields of an ErrorResponse that clients may see.
///
/// `Debug` (what logs print) leaves `detail` out: Postgres puts row values
/// there (`Key (email)=(…)`, `Failing row contains (…)`), i.e. users'
/// emails and possibly hashes.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ServerError {
    pub severity: String,
    pub code: String,
    pub message: String,
    pub detail: Option<String>,
    pub hint: Option<String>,
    /// 1-based character position in the statement.
    pub position: Option<u32>,
    /// The constraint a violation names.
    pub constraint: Option<String>,
}

impl std::fmt::Debug for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerError")
            .field("severity", &self.severity)
            .field("code", &self.code)
            .field("message", &self.message)
            .field("detail", &self.detail.as_ref().map(|_| "<omitted>"))
            .field("hint", &self.hint)
            .field("position", &self.position)
            .field("constraint", &self.constraint)
            .finish()
    }
}

fn parse_error(body: &[u8]) -> ServerError {
    let mut err = ServerError::default();
    for field in body.split(|b| *b == 0) {
        let Some((&kind, value)) = field.split_first() else { continue };
        let value = String::from_utf8_lossy(value).into_owned();
        match kind {
            b'V' => err.severity = value,
            b'S' if err.severity.is_empty() => err.severity = value,
            b'C' => err.code = value,
            b'M' => err.message = value,
            b'D' => err.detail = Some(value),
            b'H' => err.hint = Some(value),
            b'P' => err.position = value.parse().ok(),
            b'n' => err.constraint = Some(value),
            _ => {}
        }
    }
    err
}

/// One backend message.
pub struct Message {
    pub tag: u8,
    pub body: Vec<u8>,
}

/// A column of a RowDescription.
#[derive(Clone, Debug)]
pub struct Column {
    pub name: String,
    pub type_oid: u32,
}

/// What one statement produced.
#[derive(Debug, Default)]
pub struct StatementResult {
    pub columns: Vec<Column>,
    /// Text values (`None` = SQL NULL).
    pub rows: Vec<Vec<Option<String>>>,
    pub command_tag: String,
    /// More rows existed than `max_rows`, or the byte budget ran out.
    pub truncated: bool,
}

/// One statement of a [`PgConn::pipeline`]: SQL with text parameters
/// (`None` = NULL). Parameter types are inferred by the server, so the SQL
/// casts where a literal alone would be ambiguous (`$1::uuid`).
#[derive(Clone, Debug)]
pub struct Statement<'a> {
    pub sql: &'a str,
    pub params: Vec<Option<String>>,
}

/// Transaction state the server reported with its last ReadyForQuery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    Idle,
    InTransaction,
    Failed,
}

/// One step of reading a `COPY … TO STDOUT`.
#[derive(Debug)]
pub enum CopyOut {
    /// One `CopyData` payload (a row in text format).
    Data(Vec<u8>),
    /// The copy ended: rows the server reported.
    Done(u64),
}

/// `CopyData` bytes buffered before they are written to the stream.
const COPY_BUFFER: usize = 64 * 1024;

pub struct PgConn<S> {
    stream: S,
    buf: Vec<u8>,
    /// Pending `CopyData` of a `COPY … FROM STDIN`.
    out: Vec<u8>,
    pub parameters: HashMap<String, String>,
    /// As of the last ReadyForQuery a [`PgConn::pipeline`] read.
    pub tx_status: TxStatus,
}

fn put_cstr(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

fn put_message(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    let len = u32::try_from(body.len() + 4).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
}

/// StartupMessage (protocol 3.0) with `params`.
pub fn startup_message(params: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(&196_608u32.to_be_bytes());
    for (k, v) in params {
        put_cstr(&mut body, k);
        put_cstr(&mut body, v);
    }
    body.push(0);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&u32::try_from(body.len() + 4).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn read_u32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn read_i32(b: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn read_u16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn read_cstr(b: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let end = at + b.get(at..)?.iter().position(|c| *c == 0)?;
    Some((&b[at..end], end + 1))
}

/// Rows of a CommandComplete tag such as `COPY 42`.
fn command_rows(body: &[u8]) -> u64 {
    let (tag, _) = read_cstr(body, 0).unwrap_or((b"", 0));
    std::str::from_utf8(tag).ok().and_then(|t| t.rsplit(' ').next()).and_then(|n| n.parse().ok()).unwrap_or(0)
}

fn protocol(what: impl Into<String>) -> PgError {
    PgError::Protocol(what.into())
}

fn parse_row_description(body: &[u8]) -> Result<Vec<Column>, PgError> {
    let count = read_u16(body, 0).ok_or_else(|| protocol("short RowDescription"))?;
    let mut at = 2;
    let mut columns = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (name, next) = read_cstr(body, at).ok_or_else(|| protocol("bad RowDescription"))?;
        let type_oid = read_u32(body, next + 6).ok_or_else(|| protocol("bad RowDescription"))?;
        columns.push(Column { name: String::from_utf8_lossy(name).into_owned(), type_oid });
        at = next + 18;
    }
    Ok(columns)
}

/// DataRow → text values; also returns the payload size.
fn parse_data_row(body: &[u8]) -> Result<(Vec<Option<String>>, usize), PgError> {
    let count = read_u16(body, 0).ok_or_else(|| protocol("short DataRow"))?;
    let mut at = 2;
    let mut values = Vec::with_capacity(usize::from(count));
    let mut size = 0;
    for _ in 0..count {
        let len = read_i32(body, at).ok_or_else(|| protocol("bad DataRow"))?;
        at += 4;
        if len < 0 {
            values.push(None);
            continue;
        }
        let len = usize::try_from(len).map_err(|_| protocol("bad DataRow"))?;
        let raw = body.get(at..at + len).ok_or_else(|| protocol("bad DataRow"))?;
        size += len;
        values.push(Some(String::from_utf8_lossy(raw).into_owned()));
        at += len;
    }
    Ok((values, size))
}

impl<S: AsyncRead + AsyncWrite + Unpin> PgConn<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(8192),
            out: Vec::new(),
            parameters: HashMap::new(),
            tx_status: TxStatus::Idle,
        }
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    pub async fn send(&mut self, bytes: &[u8]) -> Result<(), PgError> {
        self.stream.write_all(bytes).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Reads one backend message (NoticeResponse and ParameterStatus are
    /// consumed here).
    pub async fn recv(&mut self) -> Result<Message, PgError> {
        loop {
            let mut header = [0u8; 5];
            self.stream.read_exact(&mut header).await?;
            let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
            if !(4..=MAX_MESSAGE).contains(&len) {
                return Err(protocol(format!("message of {len} bytes")));
            }
            self.buf.clear();
            self.buf.resize(len - 4, 0);
            self.stream.read_exact(&mut self.buf).await?;
            match header[0] {
                b'N' => continue,
                b'S' => {
                    if let Some((k, next)) = read_cstr(&self.buf, 0)
                        && let Some((v, _)) = read_cstr(&self.buf, next)
                        && self.parameters.len() < 64
                    {
                        self.parameters
                            .insert(String::from_utf8_lossy(k).into_owned(), String::from_utf8_lossy(v).into_owned());
                    }
                    continue;
                }
                tag => return Ok(Message { tag, body: std::mem::take(&mut self.buf) }),
            }
        }
    }

    /// Sends the StartupMessage and authenticates (trust or SCRAM-SHA-256),
    /// then waits for ReadyForQuery.
    pub async fn startup(&mut self, params: &[(&str, &str)], secret: Option<ClientSecret<'_>>) -> Result<(), PgError> {
        self.send(&startup_message(params)).await?;
        let mut scram: Option<ScramClient> = None;
        loop {
            let msg = self.recv().await?;
            match msg.tag {
                b'R' => {
                    let code = read_u32(&msg.body, 0).ok_or_else(|| protocol("short Authentication"))?;
                    match code {
                        0 => {}
                        10 => {
                            let offers_scram = msg.body[4..].split(|b| *b == 0).any(|m| m == b"SCRAM-SHA-256");
                            if !offers_scram || secret.is_none() {
                                return Err(protocol("SCRAM-SHA-256 not offered or no credentials"));
                            }
                            let client = ScramClient::new().map_err(|e| protocol(e.to_string()))?;
                            let first = client.client_first();
                            let mut body = Vec::new();
                            put_cstr(&mut body, "SCRAM-SHA-256");
                            body.extend_from_slice(&i32::try_from(first.len()).unwrap_or(0).to_be_bytes());
                            body.extend_from_slice(first.as_bytes());
                            let mut out = Vec::new();
                            put_message(&mut out, b'p', &body);
                            self.send(&out).await?;
                            scram = Some(client);
                        }
                        11 => {
                            let (Some(client), Some(secret)) = (scram.as_mut(), secret.as_ref()) else {
                                return Err(protocol("unexpected SASLContinue"));
                            };
                            let server_first = String::from_utf8_lossy(&msg.body[4..]).into_owned();
                            let last = client.client_final(&server_first, secret).map_err(|e| protocol(e.0))?;
                            let mut out = Vec::new();
                            put_message(&mut out, b'p', last.as_bytes());
                            self.send(&out).await?;
                        }
                        12 => {
                            let Some(client) = scram.as_ref() else {
                                return Err(protocol("unexpected SASLFinal"));
                            };
                            client
                                .verify_server(&String::from_utf8_lossy(&msg.body[4..]))
                                .map_err(|e| protocol(e.0))?;
                        }
                        other => return Err(protocol(format!("unsupported authentication method {other}"))),
                    }
                }
                b'K' => {}
                b'Z' => return Ok(()),
                b'E' => return Err(PgError::Server(Box::new(parse_error(&msg.body)))),
                other => return Err(protocol(format!("unexpected message {:?} during startup", char::from(other)))),
            }
        }
    }

    /// Queues Parse + Bind (text results) + Describe portal + Execute.
    fn queue_statement(out: &mut Vec<u8>, sql: &str, max_rows: u32, describe: bool) {
        let mut body = Vec::with_capacity(sql.len() + 8);
        put_cstr(&mut body, "");
        put_cstr(&mut body, sql);
        body.extend_from_slice(&0u16.to_be_bytes());
        put_message(out, b'P', &body);
        // Bind: unnamed portal and statement, no parameters, all results text.
        let mut bind = Vec::with_capacity(12);
        put_cstr(&mut bind, "");
        put_cstr(&mut bind, "");
        bind.extend_from_slice(&0u16.to_be_bytes());
        bind.extend_from_slice(&0u16.to_be_bytes());
        bind.extend_from_slice(&1u16.to_be_bytes());
        bind.extend_from_slice(&0u16.to_be_bytes());
        put_message(out, b'B', &bind);
        if describe {
            put_message(out, b'D', b"P\0");
        }
        let mut exec = Vec::with_capacity(5);
        put_cstr(&mut exec, "");
        exec.extend_from_slice(&max_rows.to_be_bytes());
        put_message(out, b'E', &exec);
    }

    /// Runs `statements` in one pipeline ending in Sync. Only the statement
    /// at `capture` keeps its rows (at most `max_rows`, `max_bytes` of
    /// values). The first error is returned after ReadyForQuery.
    pub async fn run(
        &mut self,
        statements: &[&str],
        capture: usize,
        max_rows: u32,
        max_bytes: usize,
    ) -> Result<StatementResult, PgError> {
        let mut out = Vec::new();
        for (i, sql) in statements.iter().enumerate() {
            // One extra row tells whether more existed.
            let limit = if i == capture { max_rows.saturating_add(1) } else { 0 };
            Self::queue_statement(&mut out, sql, limit, i == capture);
        }
        put_message(&mut out, b'S', &[]);
        self.send(&out).await?;

        let mut index = 0usize;
        let mut result = StatementResult::default();
        let mut bytes = 0usize;
        let mut error: Option<ServerError> = None;
        loop {
            let msg = self.recv().await?;
            match msg.tag {
                b'1' | b'2' | b'n' => {}
                b'T' => {
                    if index == capture {
                        result.columns = parse_row_description(&msg.body)?;
                    }
                }
                b'D' => {
                    if index != capture {
                        continue;
                    }
                    if result.rows.len() >= max_rows as usize || bytes > max_bytes {
                        result.truncated = true;
                        continue;
                    }
                    let (values, size) = parse_data_row(&msg.body)?;
                    bytes += size;
                    if bytes > max_bytes {
                        result.truncated = true;
                        continue;
                    }
                    result.rows.push(values);
                }
                b'C' | b'I' | b's' => {
                    if index == capture {
                        if msg.tag == b'C' {
                            let (tag, _) = read_cstr(&msg.body, 0).unwrap_or((b"", 0));
                            result.command_tag = String::from_utf8_lossy(tag).into_owned();
                        } else if msg.tag == b's' {
                            // PortalSuspended: more rows than max_rows + 1.
                            result.truncated = true;
                            result.command_tag = format!("SELECT {}", result.rows.len());
                        }
                    }
                    index += 1;
                }
                b'E' => {
                    if error.is_none() {
                        error = Some(parse_error(&msg.body));
                    }
                }
                b'Z' => break,
                other => return Err(protocol(format!("unexpected message {:?}", char::from(other)))),
            }
        }
        match error {
            Some(err) => Err(PgError::Server(Box::new(err))),
            None => Ok(result),
        }
    }

    /// Runs `statements` with their parameters in one round trip ending in
    /// Sync: outside a transaction block they form one implicit transaction
    /// (all or nothing). Every statement keeps its rows, as text; a statement
    /// answering more than `max_rows` rows is a protocol error (callers bound
    /// their queries with `LIMIT`). The first server error is returned after
    /// ReadyForQuery, so the connection stays usable.
    pub async fn pipeline(
        &mut self,
        statements: &[Statement<'_>],
        max_rows: usize,
    ) -> Result<Vec<StatementResult>, PgError> {
        let mut out = Vec::with_capacity(256);
        for statement in statements {
            Self::queue_bound(&mut out, statement)?;
        }
        put_message(&mut out, b'S', &[]);
        self.send(&out).await?;

        let mut results: Vec<StatementResult> = Vec::with_capacity(statements.len());
        let mut current = StatementResult::default();
        let mut error: Option<ServerError> = None;
        let mut overflow = false;
        loop {
            let msg = self.recv().await?;
            match msg.tag {
                b'1' | b'2' | b'n' => {}
                b'T' => current.columns = parse_row_description(&msg.body)?,
                b'D' => {
                    if current.rows.len() >= max_rows {
                        overflow = true;
                        continue;
                    }
                    current.rows.push(parse_data_row(&msg.body)?.0);
                }
                b'C' | b'I' => {
                    if msg.tag == b'C' {
                        let (tag, _) = read_cstr(&msg.body, 0).unwrap_or((b"", 0));
                        current.command_tag = String::from_utf8_lossy(tag).into_owned();
                    }
                    results.push(std::mem::take(&mut current));
                }
                b'E' => {
                    if error.is_none() {
                        error = Some(parse_error(&msg.body));
                    }
                }
                b'Z' => {
                    self.tx_status = match msg.body.first() {
                        Some(b'I') => TxStatus::Idle,
                        Some(b'T') => TxStatus::InTransaction,
                        _ => TxStatus::Failed,
                    };
                    break;
                }
                other => return Err(protocol(format!("unexpected message {:?}", char::from(other)))),
            }
        }
        match error {
            Some(err) => Err(PgError::Server(Box::new(err))),
            None if overflow => Err(protocol(format!("a statement answered more than {max_rows} rows"))),
            None if results.len() != statements.len() => Err(protocol("fewer results than statements")),
            None => Ok(results),
        }
    }

    /// Queues Parse + Bind (text parameters and results) + Describe portal +
    /// Execute (all rows) of one statement.
    fn queue_bound(out: &mut Vec<u8>, statement: &Statement<'_>) -> Result<(), PgError> {
        let count = u16::try_from(statement.params.len()).map_err(|_| protocol("too many parameters"))?;
        let mut parse = Vec::with_capacity(statement.sql.len() + 8);
        put_cstr(&mut parse, "");
        put_cstr(&mut parse, statement.sql);
        parse.extend_from_slice(&0u16.to_be_bytes());
        put_message(out, b'P', &parse);
        let mut bind = Vec::with_capacity(16 + statement.params.iter().flatten().map(|p| p.len() + 4).sum::<usize>());
        put_cstr(&mut bind, "");
        put_cstr(&mut bind, "");
        // No parameter format codes: all text.
        bind.extend_from_slice(&0u16.to_be_bytes());
        bind.extend_from_slice(&count.to_be_bytes());
        for param in &statement.params {
            match param {
                Some(value) => {
                    let len = i32::try_from(value.len()).map_err(|_| protocol("parameter too large"))?;
                    bind.extend_from_slice(&len.to_be_bytes());
                    bind.extend_from_slice(value.as_bytes());
                }
                None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
            }
        }
        // One result format code: text.
        bind.extend_from_slice(&1u16.to_be_bytes());
        bind.extend_from_slice(&0u16.to_be_bytes());
        put_message(out, b'B', &bind);
        put_message(out, b'D', b"P\0");
        let mut exec = Vec::with_capacity(5);
        put_cstr(&mut exec, "");
        exec.extend_from_slice(&0u32.to_be_bytes());
        put_message(out, b'E', &exec);
        Ok(())
    }

    fn set_tx_status(&mut self, body: &[u8]) {
        self.tx_status = match body.first() {
            Some(b'I') => TxStatus::Idle,
            Some(b'T') => TxStatus::InTransaction,
            _ => TxStatus::Failed,
        };
    }

    async fn send_query(&mut self, sql: &str) -> Result<(), PgError> {
        let mut body = Vec::with_capacity(sql.len() + 1);
        put_cstr(&mut body, sql);
        let mut out = Vec::with_capacity(body.len() + 5);
        put_message(&mut out, b'Q', &body);
        self.send(&out).await
    }

    /// Runs `sql` with the simple query protocol and discards any rows.
    /// The server runs every statement in the string, so `sql` must be text
    /// the caller built itself (transaction control, `SET`, savepoints, a
    /// `COPY` with quoted identifiers), never text from elsewhere.
    pub async fn simple(&mut self, sql: &str) -> Result<(), PgError> {
        self.send_query(sql).await?;
        let mut error: Option<ServerError> = None;
        loop {
            let msg = self.recv().await?;
            match msg.tag {
                b'C' | b'I' | b'T' | b'D' => {}
                b'E' => {
                    if error.is_none() {
                        error = Some(parse_error(&msg.body));
                    }
                }
                b'Z' => {
                    self.set_tx_status(&msg.body);
                    break;
                }
                other => return Err(protocol(format!("unexpected message {:?}", char::from(other)))),
            }
        }
        match error {
            Some(err) => Err(PgError::Server(Box::new(err))),
            None => Ok(()),
        }
    }

    /// Waits for `want` (CopyOutResponse `H` or CopyInResponse `G`) after a
    /// COPY query; an error ends at ReadyForQuery and is returned.
    async fn copy_response(&mut self, want: u8) -> Result<(), PgError> {
        let mut error: Option<ServerError> = None;
        loop {
            let msg = self.recv().await?;
            match msg.tag {
                tag if tag == want && error.is_none() => return Ok(()),
                b'E' => {
                    if error.is_none() {
                        error = Some(parse_error(&msg.body));
                    }
                }
                b'Z' => {
                    self.set_tx_status(&msg.body);
                    return Err(match error {
                        Some(err) => PgError::Server(Box::new(err)),
                        None => protocol("the statement did not start a COPY"),
                    });
                }
                b'C' | b'I' => {}
                other => return Err(protocol(format!("unexpected message {:?}", char::from(other)))),
            }
        }
    }

    /// Starts `COPY … TO STDOUT` (`sql` built by the caller, see [`Self::simple`]);
    /// read it with [`Self::copy_out_next`] to the end.
    pub async fn copy_out_start(&mut self, sql: &str) -> Result<(), PgError> {
        self.send_query(sql).await?;
        self.copy_response(b'H').await
    }

    /// The next row of a started `COPY … TO STDOUT`, or its end.
    pub async fn copy_out_next(&mut self) -> Result<CopyOut, PgError> {
        let mut rows = 0u64;
        let mut error: Option<ServerError> = None;
        loop {
            let msg = self.recv().await?;
            match msg.tag {
                b'd' if error.is_none() => return Ok(CopyOut::Data(msg.body)),
                b'd' | b'c' => {}
                b'C' => rows = command_rows(&msg.body),
                b'E' => {
                    if error.is_none() {
                        error = Some(parse_error(&msg.body));
                    }
                }
                b'Z' => {
                    self.set_tx_status(&msg.body);
                    return match error {
                        Some(err) => Err(PgError::Server(Box::new(err))),
                        None => Ok(CopyOut::Done(rows)),
                    };
                }
                other => return Err(protocol(format!("unexpected message {:?} in COPY", char::from(other)))),
            }
        }
    }

    /// Starts `COPY … FROM STDIN` (`sql` built by the caller); send rows with
    /// [`Self::copy_in_data`], end with [`Self::copy_in_finish`] or
    /// [`Self::copy_in_fail`].
    pub async fn copy_in_start(&mut self, sql: &str) -> Result<(), PgError> {
        self.out.clear();
        self.send_query(sql).await?;
        self.copy_response(b'G').await
    }

    /// Queues one `CopyData` message; writes once [`COPY_BUFFER`] is full.
    pub async fn copy_in_data(&mut self, data: &[u8]) -> Result<(), PgError> {
        if data.len() + 5 > MAX_MESSAGE {
            return Err(protocol("COPY row too large"));
        }
        put_message(&mut self.out, b'd', data);
        if self.out.len() >= COPY_BUFFER {
            self.stream.write_all(&self.out).await?;
            self.stream.flush().await?;
            self.out.clear();
        }
        Ok(())
    }

    /// Sends CopyDone and returns the rows the server wrote.
    pub async fn copy_in_finish(&mut self) -> Result<u64, PgError> {
        put_message(&mut self.out, b'c', &[]);
        let out = std::mem::take(&mut self.out);
        self.send(&out).await?;
        self.out = out;
        self.out.clear();
        let mut rows = 0u64;
        let mut error: Option<ServerError> = None;
        loop {
            let msg = self.recv().await?;
            match msg.tag {
                b'C' => rows = command_rows(&msg.body),
                b'E' => {
                    if error.is_none() {
                        error = Some(parse_error(&msg.body));
                    }
                }
                b'Z' => {
                    self.set_tx_status(&msg.body);
                    return match error {
                        Some(err) => Err(PgError::Server(Box::new(err))),
                        None => Ok(rows),
                    };
                }
                other => return Err(protocol(format!("unexpected message {:?} after COPY", char::from(other)))),
            }
        }
    }

    /// Aborts a started `COPY … FROM STDIN` (CopyFail); the server answers
    /// with an error, which is expected and swallowed.
    pub async fn copy_in_fail(&mut self, reason: &str) -> Result<(), PgError> {
        self.out.clear();
        let mut body = Vec::with_capacity(reason.len() + 1);
        put_cstr(&mut body, reason);
        let mut out = Vec::with_capacity(body.len() + 5);
        put_message(&mut out, b'f', &body);
        self.send(&out).await?;
        loop {
            let msg = self.recv().await?;
            match msg.tag {
                b'Z' => {
                    self.set_tx_status(&msg.body);
                    return Ok(());
                }
                b'E' | b'C' => {}
                other => return Err(protocol(format!("unexpected message {:?} after CopyFail", char::from(other)))),
            }
        }
    }

    /// Terminate (best effort).
    pub async fn close(mut self) {
        let mut out = Vec::new();
        put_message(&mut out, b'X', &[]);
        let _ = self.stream.write_all(&out).await;
        let _ = self.stream.shutdown().await;
    }
}

/// Postgres type names (`pg_type.typname`) of common built-in OIDs.
pub fn builtin_type_name(oid: u32) -> Option<&'static str> {
    Some(match oid {
        16 => "bool",
        17 => "bytea",
        18 => "char",
        19 => "name",
        20 => "int8",
        21 => "int2",
        23 => "int4",
        24 => "regproc",
        25 => "text",
        26 => "oid",
        114 => "json",
        142 => "xml",
        600 => "point",
        650 => "cidr",
        700 => "float4",
        701 => "float8",
        790 => "money",
        829 => "macaddr",
        869 => "inet",
        1000 => "_bool",
        1001 => "_bytea",
        1005 => "_int2",
        1007 => "_int4",
        1009 => "_text",
        1014 => "_bpchar",
        1015 => "_varchar",
        1016 => "_int8",
        1021 => "_float4",
        1022 => "_float8",
        1042 => "bpchar",
        1043 => "varchar",
        1082 => "date",
        1083 => "time",
        1114 => "timestamp",
        1115 => "_timestamp",
        1182 => "_date",
        1184 => "timestamptz",
        1185 => "_timestamptz",
        1186 => "interval",
        1231 => "_numeric",
        1266 => "timetz",
        1560 => "bit",
        1562 => "varbit",
        1700 => "numeric",
        2205 => "regclass",
        2249 => "record",
        2278 => "void",
        2950 => "uuid",
        2951 => "_uuid",
        3614 => "tsvector",
        3802 => "jsonb",
        3807 => "_jsonb",
        3904 => "int4range",
        3926 => "int8range",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn debug_leaves_row_values_out() {
        let err = ServerError {
            code: "23505".to_owned(),
            message: "duplicate key value violates unique constraint \"users_email_key\"".to_owned(),
            detail: Some("Key (email)=(ana@example.test) already exists.".to_owned()),
            constraint: Some("users_email_key".to_owned()),
            ..Default::default()
        };
        let printed = format!("{err:?}");
        assert!(!printed.contains("ana@example.test"), "{printed}");
        assert!(printed.contains("23505") && printed.contains("users_email_key"), "{printed}");
    }

    use super::*;

    #[test]
    fn error_fields() {
        let body = b"SERROR\0VERROR\0C42601\0Msyntax error at or near \"SELEC\"\0P1\0\0";
        let err = parse_error(body);
        assert_eq!(err.code, "42601");
        assert_eq!(err.position, Some(1));
        assert_eq!(err.severity, "ERROR");
        assert!(err.message.starts_with("syntax error"));
    }

    #[test]
    fn rows_and_descriptions() {
        let mut body = Vec::new();
        body.extend_from_slice(&2u16.to_be_bytes());
        for (name, oid) in [("id", 23u32), ("note", 25)] {
            put_cstr(&mut body, name);
            body.extend_from_slice(&0u32.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes());
            body.extend_from_slice(&oid.to_be_bytes());
            body.extend_from_slice(&[0u8; 8]);
        }
        let cols = parse_row_description(&body).unwrap_or_default();
        assert_eq!(cols.len(), 2);
        assert_eq!((cols[1].name.as_str(), cols[1].type_oid), ("note", 25));

        let mut row = Vec::new();
        row.extend_from_slice(&2u16.to_be_bytes());
        row.extend_from_slice(&1i32.to_be_bytes());
        row.push(b'7');
        row.extend_from_slice(&(-1i32).to_be_bytes());
        let (values, size) = parse_data_row(&row).unwrap_or_default();
        assert_eq!(values, vec![Some("7".to_owned()), None]);
        assert_eq!(size, 1);
        assert!(parse_data_row(&row[..5]).is_err());
    }
}
