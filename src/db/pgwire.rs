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
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::task::{Context, Waker};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::db::scram::{ClientSecret, ScramClient};

/// Largest backend message accepted (a single row or value larger than this
/// ends the session).
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;
/// So much of an error is read into memory. Postgres repeats a value in it whole, however long it is; what an error is
/// and how its text begins come first.
const ERROR_MAX: usize = 64 * 1024;
/// A longer row of [`PgConn::run_into`] is read only if there is room for it, and none that is longer leaves its memory
/// to the connection.
const LONG: usize = 64 * 1024;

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
    pub body: Bytes,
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

/// Takes the rows of a pipeline's last statement, each as it arrives ([`PgConn::pipeline_into`]).
pub type TakeRow<'a> = dyn FnMut(Vec<Option<String>>) + Send + 'a;

/// Takes the rows of [`PgConn::run_into`], each as it arrives.
pub trait TakeRows: Send {
    /// Whether a long row of `length` bytes may be read into memory, where it is there twice for a moment.
    fn room(&mut self, _length: usize) -> bool {
        true
    }

    /// Takes a row, beside the statement's columns. `false`: there was no room for it, and it is asked no more.
    fn keep(&mut self, columns: &[Column], row: Vec<Option<String>>) -> bool;

    /// Nobody waits for the rest of the answer once a row was not taken: the connection is given up with it.
    fn gives_up(&self) -> bool {
        false
    }
}

impl<F: FnMut(&[Column], Vec<Option<String>>) -> bool + Send> TakeRows for F {
    fn keep(&mut self, columns: &[Column], row: Vec<Option<String>>) -> bool {
        self(columns, row)
    }
}

/// Transaction state the server reported with its last ReadyForQuery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    Idle,
    InTransaction,
    Failed,
    /// None: a request was sent and its answer not read to the end. A call
    /// that was dropped on its way leaves the connection like this for good.
    Owed,
}

/// One step of reading a `COPY … TO STDOUT`.
#[derive(Debug)]
pub enum CopyOut {
    /// One `CopyData` payload (a row in text format).
    Data(Bytes),
    /// The copy ended: rows the server reported.
    Done(u64),
}

/// `CopyData` bytes buffered before they are written to the stream.
const COPY_BUFFER: usize = 64 * 1024;

pub struct PgConn<S> {
    stream: S,
    /// What came from the server and was not taken out yet: only whole
    /// messages are, so a read that is cut off loses nothing.
    input: BytesMut,
    /// The longest row that is read into memory. Of a longer one only the
    /// message's head is: it comes without a body.
    row_max: usize,
    /// Bytes of such a message that are still to come, or to be taken out.
    passed_over: usize,
    /// The answer that is owed, while one is ([`TxStatus::Owed`]).
    owed: Option<Owed>,
    /// Pending `CopyData` of a `COPY … FROM STDIN`.
    out: Vec<u8>,
    /// As of the last ReadyForQuery; [`TxStatus::Owed`] from a request on
    /// until its own was read.
    pub tx_status: TxStatus,
    /// The statements [`PgConn::pipeline`] names on this connection, once
    /// [`PgConn::name_statements`] turned that on.
    named: Option<Named>,
    /// Parse messages [`PgConn::pipeline`] sent (tests count them).
    parses: u64,
}

/// What a request's answer still has to be read for, kept in the
/// connection so that reading can go on where a caller was cut off
/// ([`PgConn::settle`]). The rows are the caller's and are not kept here.
struct Owed {
    /// The request reached the stream whole (written and flushed).
    written: bool,
    /// The transaction state before the request.
    started: TxStatus,
    /// The server waits for `COPY` data: no answer ends without it.
    copy_in: bool,
    /// The name each Parse makes (`None`: unnamed), and each Close ends.
    parsed: Vec<Option<u64>>,
    closed: Vec<u64>,
    parse_completes: usize,
    close_completes: usize,
    /// An error said the server lost names ([`names_in_doubt`]).
    doubt: bool,
}

/// Names a connection keeps at most: the least recently used one is closed
/// when another is made. A name's plans take about 170 KB in the server
/// process (400 KB for a 6 KB statement), so 20 stay under 4 MiB per
/// connection; getUser, refresh and a password sign-in need 18.
pub const NAMED_MAX: usize = 20;
/// Texts seen once that are remembered, by a hash, to be named at their
/// second use.
const SEEN_MAX: usize = 256;

/// The named statements of one connection. A name lives on its server
/// connection only: nothing here outlives it or goes to another one.
#[derive(Default)]
struct Named {
    /// A statement's text → its name's number and its last use.
    names: HashMap<String, (u64, u64)>,
    /// Hashes of texts used once, with that use. A collision only names a
    /// text one use early.
    seen: HashMap<u64, u64>,
    /// Names whose Close was not confirmed: closed again first in the next
    /// pipeline (closing a name that does not exist is no error).
    closing: Vec<u64>,
    /// Counts uses: what "least recently" compares.
    clock: u64,
    /// The last number a name got; numbers are never used twice.
    last: u64,
}

/// What [`Named::take`] decided for one statement.
enum Use {
    /// Its name exists: Bind only.
    Bound(u64),
    /// Second use: Parse under this new name (after closing the evicted one).
    Make { name: u64, evicted: Option<u64> },
    /// First use: unnamed, as without names.
    Once,
}

impl Named {
    fn take(&mut self, sql: &str) -> Use {
        self.clock += 1;
        let clock = self.clock;
        if let Some((name, used)) = self.names.get_mut(sql) {
            *used = clock;
            return Use::Bound(*name);
        }
        let mut hasher = std::hash::DefaultHasher::new();
        sql.hash(&mut hasher);
        let hash = hasher.finish();
        if self.seen.remove(&hash).is_none() {
            if self.seen.len() >= SEEN_MAX
                && let Some(oldest) = self.seen.iter().min_by_key(|(_, used)| **used).map(|(hash, _)| *hash)
            {
                self.seen.remove(&oldest);
            }
            self.seen.insert(hash, clock);
            return Use::Once;
        }
        let mut evicted = None;
        if self.names.len() >= NAMED_MAX
            && let Some(oldest) = self.names.iter().min_by_key(|(_, (_, used))| *used).map(|(sql, _)| sql.clone())
        {
            evicted = self.names.remove(&oldest).map(|(name, _)| name);
        }
        self.last += 1;
        self.names.insert(sql.to_owned(), (self.last, clock));
        Use::Make { name: self.last, evicted }
    }

    /// Forgets a name whose Parse did not complete.
    fn forget(&mut self, name: u64) {
        self.names.retain(|_, (n, _)| *n != name);
    }

    /// Every name is in doubt: all are closed in the next pipeline and
    /// forgotten here, and what was seen starts over.
    fn reset(&mut self) {
        let names = std::mem::take(&mut self.names);
        self.closing.extend(names.into_values().map(|(name, _)| name));
        self.seen.clear();
    }
}

fn statement_name(name: u64) -> String {
    format!("s{name}")
}

/// The server ended the transaction because it and another waited for each
/// other.
pub const DEADLOCK_DETECTED: &str = "40P01";

/// The server no longer has a name this connection made (`26000`), or a
/// named statement's result changed its shape (`0A000` "cached plan must
/// not change result type").
fn names_in_doubt(err: &ServerError) -> bool {
    err.code == "26000" || (err.code == "0A000" && err.message.contains("cached plan"))
}

/// A statement that opens or ends a transaction block: a pipeline with one
/// is not run again.
fn controls_transaction(sql: &str) -> bool {
    let word = sql.trim_start().split(|c: char| !c.is_ascii_alphabetic()).next().unwrap_or("");
    ["BEGIN", "START", "COMMIT", "END", "ROLLBACK", "ABORT", "SAVEPOINT", "RELEASE", "PREPARE"]
        .iter()
        .any(|w| word.eq_ignore_ascii_case(w))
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

/// DataRow → text values.
fn parse_data_row(body: &[u8]) -> Result<Vec<Option<String>>, PgError> {
    let count = read_u16(body, 0).ok_or_else(|| protocol("short DataRow"))?;
    let mut at = 2;
    let mut values = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let len = read_i32(body, at).ok_or_else(|| protocol("bad DataRow"))?;
        at += 4;
        if len < 0 {
            values.push(None);
            continue;
        }
        let len = usize::try_from(len).map_err(|_| protocol("bad DataRow"))?;
        let raw = body.get(at..at + len).ok_or_else(|| protocol("bad DataRow"))?;
        values.push(Some(String::from_utf8_lossy(raw).into_owned()));
        at += len;
    }
    Ok(values)
}

impl<S: AsyncRead + AsyncWrite + Unpin> PgConn<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            input: BytesMut::with_capacity(8192),
            row_max: MAX_MESSAGE,
            passed_over: 0,
            owed: None,
            out: Vec::new(),
            tx_status: TxStatus::Idle,
            named: None,
            parses: 0,
        }
    }

    /// From now on [`PgConn::pipeline`] names a statement at its second use
    /// on this connection and then only binds it, so the server parses and
    /// plans it once, not at every call. Its results carry no columns
    /// (no Describe). For a connection that is the same server session for
    /// as long as it lives, and whose statements come from the program.
    pub fn name_statements(&mut self) {
        self.named.get_or_insert_with(Named::default);
    }

    /// Parse messages [`PgConn::pipeline`] sent on this connection.
    pub fn parses(&self) -> u64 {
        self.parses
    }

    /// Named statements this connection holds.
    pub fn named(&self) -> usize {
        self.named.as_ref().map_or(0, |named| named.names.len())
    }

    pub fn into_inner(self) -> S {
        self.stream
    }

    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub async fn send(&mut self, bytes: &[u8]) -> Result<(), PgError> {
        self.stream.write_all(bytes).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Every request begins here. What comes next on the wire is the answer
    /// to it, and to nothing else: until that answer was read to its end
    /// (by its caller, or by [`PgConn::settle`] when the caller went away),
    /// this connection sends no other request, and no pool may take it back.
    fn begin_request(&mut self, parsed: Vec<Option<u64>>, closed: Vec<u64>) -> Result<(), PgError> {
        if self.owed.is_some() {
            return Err(protocol("the answer to an earlier request was not read to its end"));
        }
        self.owed = Some(Owed {
            written: false,
            started: self.tx_status,
            copy_in: false,
            parsed,
            closed,
            parse_completes: 0,
            close_completes: 0,
            doubt: false,
        });
        self.tx_status = TxStatus::Owed;
        self.row_max = MAX_MESSAGE;
        Ok(())
    }

    /// Writes a request's bytes; it counts as written once they are flushed.
    async fn send_request(&mut self, bytes: &[u8]) -> Result<(), PgError> {
        self.send(bytes).await?;
        if let Some(owed) = &mut self.owed {
            owed.written = true;
        }
        Ok(())
    }

    /// The owed answer can be read to its end without its caller: the
    /// request went out whole, outside a transaction block, and the server
    /// is not waiting for `COPY` data.
    pub fn settles(&self) -> bool {
        self.owed.as_ref().is_some_and(|o| o.written && o.started == TxStatus::Idle && !o.copy_in)
    }

    /// Reads the owed answer to its ReadyForQuery and drops its rows; the
    /// names and the transaction state end as if its caller had read it.
    /// Nothing owed: nothing to do.
    pub async fn settle(&mut self) -> Result<(), PgError> {
        if self.owed.is_none() {
            return Ok(());
        }
        if !self.settles() {
            return Err(protocol("this answer cannot be read without its caller"));
        }
        loop {
            let msg = self.recv().await?;
            if self.note(&msg) {
                return Ok(());
            }
            if self.owed.as_ref().is_some_and(|o| o.copy_in) {
                return Err(protocol("the server waits for COPY data"));
            }
        }
    }

    /// What every message of an owed answer means for the connection,
    /// whoever reads it: completes are counted, an error that lost names is
    /// remembered, and ReadyForQuery ends the answer (true).
    fn note(&mut self, msg: &Message) -> bool {
        let Some(owed) = &mut self.owed else { return false };
        match msg.tag {
            b'1' => owed.parse_completes += 1,
            b'3' => owed.close_completes += 1,
            b'G' => owed.copy_in = true,
            b'E' => {
                if self.named.is_some() && names_in_doubt(&parse_error(&msg.body)) {
                    owed.doubt = true;
                }
            }
            b'Z' => {
                let Some(owed) = self.owed.take() else { return true };
                self.set_tx_status(&msg.body);
                // After an error the server skipped the rest: a name whose
                // Parse did not complete does not exist, one whose Close did
                // not still does. (A name made in a transaction that rolled
                // back exists.)
                if let Some(named) = &mut self.named {
                    for name in owed.parsed.iter().skip(owed.parse_completes).flatten() {
                        named.forget(*name);
                    }
                    named.closing.extend(owed.closed.iter().skip(owed.close_completes));
                    if owed.doubt {
                        named.reset();
                    }
                }
                return true;
            }
            _ => {}
        }
        false
    }

    /// Nothing came since the last answer. An idle connection hears nothing until its other side
    /// ends it (its router was replaced, the server restarted), and then it must not get another
    /// request. Looks without waiting.
    pub fn quiet(&mut self) -> bool {
        let mut byte = [0; 1];
        let mut look = Context::from_waker(Waker::noop());
        self.input.is_empty()
            && Pin::new(&mut self.stream).poll_read(&mut look, &mut ReadBuf::new(&mut byte)).is_pending()
    }

    /// Takes one whole message out of the input, if one is there.
    fn take_message(&mut self) -> Result<Option<(u8, Bytes)>, PgError> {
        let over = self.passed_over.min(self.input.len());
        self.input.advance(over);
        self.passed_over -= over;
        if self.input.len() < 5 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.input[1], self.input[2], self.input[3], self.input[4]]) as usize;
        if !(4..=MAX_MESSAGE).contains(&len) {
            return Err(protocol(format!("message of {len} bytes")));
        }
        let (tag, body) = (self.input[0], len - 4);
        let taken = match tag {
            b'D' if body > self.row_max => 0,
            // Nobody looks at what a server notes on the way.
            b'N' | b'S' => 0,
            b'E' => body.min(ERROR_MAX),
            _ => body,
        };
        if self.input.len() < 5 + taken {
            self.input.reserve(5 + taken - self.input.len());
            return Ok(None);
        }
        self.input.advance(5);
        self.passed_over = body - taken;
        Ok(Some((tag, self.take(taken))))
    }

    /// The next `length` bytes of the input. The memory of a long message goes with it: what came after it has its own.
    fn take(&mut self, length: usize) -> Bytes {
        let taken = self.input.split_to(length).freeze();
        if length > LONG {
            self.input = BytesMut::from(&self.input[..]);
        }
        taken
    }

    /// The message that is being passed over, after all. It may be cut off anywhere, like [`PgConn::recv`].
    async fn not_passed_over(&mut self) -> Result<Bytes, PgError> {
        while self.input.len() < self.passed_over {
            self.input.reserve(self.passed_over - self.input.len());
            if self.stream.read_buf(&mut self.input).await? == 0 {
                return Err(PgError::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)));
            }
        }
        let length = std::mem::take(&mut self.passed_over);
        Ok(self.take(length))
    }

    /// Reads one backend message (NoticeResponse and ParameterStatus are
    /// passed over). It may be cut off anywhere: what was read stays in
    /// the input for the next call.
    pub async fn recv(&mut self) -> Result<Message, PgError> {
        loop {
            let Some((tag, body)) = self.take_message()? else {
                if self.input.capacity() - self.input.len() < 4096 {
                    self.input.reserve(8192);
                }
                if self.stream.read_buf(&mut self.input).await? == 0 {
                    return Err(PgError::Io(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)));
                }
                continue;
            };
            if !matches!(tag, b'N' | b'S') {
                return Ok(Message { tag, body });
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
    /// at `capture` keeps its rows (at most `max_rows`, and `max_bytes` as
    /// they are sent: four bytes for each value, NULL too, and its text). The
    /// first error is returned after ReadyForQuery.
    pub async fn run(
        &mut self,
        statements: &[&str],
        capture: usize,
        max_rows: u32,
        max_bytes: usize,
    ) -> Result<StatementResult, PgError> {
        let mut rows = Vec::new();
        let mut keep = |_: &[Column], row| {
            rows.push(row);
            true
        };
        let mut result = self.run_into(statements, capture, max_rows, max_bytes, &mut keep).await?;
        result.rows = rows;
        Ok(result)
    }

    /// [`PgConn::run`], with the rows given to `rows` one by one instead of
    /// kept in the result. What it was given counts for nothing when this
    /// returns an error. A row longer than `max_bytes`, or that `rows` has
    /// no room for, is not read into memory. With `u32::MAX` for `max_rows`
    /// the server sends all: of a statement that writes the tag says how many
    /// rows there were only at their end.
    pub async fn run_into(
        &mut self,
        statements: &[&str],
        capture: usize,
        max_rows: u32,
        max_bytes: usize,
        into: &mut dyn TakeRows,
    ) -> Result<StatementResult, PgError> {
        self.begin_request(Vec::new(), Vec::new())?;
        let mut out = Vec::new();
        for (i, sql) in statements.iter().enumerate() {
            // One extra row tells whether more existed. None: all are sent.
            let limit = if i == capture { max_rows.checked_add(1).unwrap_or(0) } else { 0 };
            Self::queue_statement(&mut out, sql, limit, i == capture);
        }
        put_message(&mut out, b'S', &[]);
        self.row_max = LONG;
        self.send_request(&out).await?;

        let mut index = 0usize;
        let mut result = StatementResult::default();
        let (mut rows, mut bytes) = (0u32, 0usize);
        let mut error: Option<ServerError> = None;
        loop {
            let msg = self.recv().await?;
            self.note(&msg);
            match msg.tag {
                b'1' | b'2' | b'n' => {}
                b'T' => {
                    if index == capture {
                        result.columns = parse_row_description(&msg.body)?;
                    }
                }
                b'D' => {
                    if index != capture || result.truncated {
                        continue;
                    }
                    let (mut body, long) = (msg.body, self.passed_over);
                    bytes += body.len() + long;
                    let mut kept = rows < max_rows && bytes <= max_bytes;
                    if kept && long > 0 {
                        kept = into.room(long);
                        if kept {
                            body = self.not_passed_over().await?;
                        }
                    }
                    if kept {
                        let row = parse_data_row(&body)?;
                        drop(body);
                        kept = into.keep(&result.columns, row);
                    }
                    if kept {
                        rows += 1;
                        continue;
                    }
                    if into.gives_up() {
                        return Err(protocol("nobody waits for the rest of this answer"));
                    }
                    result.truncated = true;
                    self.row_max = 0;
                }
                b'C' | b'I' | b's' => {
                    if index == capture {
                        if msg.tag == b'C' {
                            let (tag, _) = read_cstr(&msg.body, 0).unwrap_or((b"", 0));
                            result.command_tag = String::from_utf8_lossy(tag).into_owned();
                        } else if msg.tag == b's' {
                            // PortalSuspended: more rows than max_rows + 1.
                            result.truncated = true;
                            result.command_tag = format!("SELECT {rows}");
                        }
                    }
                    index += 1;
                }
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
            None => Ok(result),
        }
    }

    /// Runs `statements` with their parameters in one round trip ending in
    /// Sync: outside a transaction block they form one implicit transaction
    /// (all or nothing). Every statement keeps its rows, as text; a statement
    /// answering more than `max_rows` rows is a protocol error (callers bound
    /// their queries with `LIMIT`). The first server error is returned after
    /// ReadyForQuery, so the connection stays usable.
    ///
    /// A pipeline that ran as its own implicit transaction (so nothing of it
    /// stayed) runs once more when the server ended it because it and another
    /// transaction waited for each other, and, with
    /// [`PgConn::name_statements`], when the server lost a name; all names
    /// are forgotten then. Inside a transaction block these are errors like
    /// any other.
    pub async fn pipeline(
        &mut self,
        statements: &[Statement<'_>],
        max_rows: usize,
    ) -> Result<Vec<StatementResult>, PgError> {
        self.pipeline_into(statements, max_rows, None).await
    }

    /// [`PgConn::pipeline`], with the rows of the last statement given to
    /// `last` one by one instead of kept in its result, and not counted
    /// against `max_rows`: for an answer too large to be held twice. What it
    /// was given counts for nothing when this returns an error. A pipeline
    /// that runs again has given it nothing before: a lost name is noticed
    /// before the first row, and after a deadlock, which any row may meet,
    /// one with `last` does not run again.
    pub async fn pipeline_into(
        &mut self,
        statements: &[Statement<'_>],
        max_rows: usize,
        mut last: Option<&mut TakeRow<'_>>,
    ) -> Result<Vec<StatementResult>, PgError> {
        let started = self.tx_status;
        let kept = last.is_none();
        match self.pipeline_once(statements, max_rows, last.as_deref_mut()).await {
            // The names were forgotten when the answer ended ([`PgConn::note`]).
            Err(PgError::Server(err))
                if (kept && err.code == DEADLOCK_DETECTED) || (self.named.is_some() && names_in_doubt(&err)) =>
            {
                let alone = started == TxStatus::Idle
                    && self.tx_status == TxStatus::Idle
                    && !statements.iter().any(|s| controls_transaction(s.sql));
                if alone { self.pipeline_once(statements, max_rows, last).await } else { Err(PgError::Server(err)) }
            }
            other => other,
        }
    }

    async fn pipeline_once(
        &mut self,
        statements: &[Statement<'_>],
        max_rows: usize,
        mut last: Option<&mut TakeRow<'_>>,
    ) -> Result<Vec<StatementResult>, PgError> {
        self.begin_request(Vec::new(), Vec::new())?;
        let mut out = Vec::with_capacity(256);
        // The name each Parse makes (`None`: unnamed) and each Close ends, in order.
        let mut parsed: Vec<Option<u64>> = Vec::with_capacity(statements.len());
        let mut closed: Vec<u64> = Vec::new();
        if let Some(named) = &mut self.named {
            closed = std::mem::take(&mut named.closing);
        }
        for name in &closed {
            Self::queue_close(&mut out, *name);
        }
        let describe = self.named.is_none();
        for statement in statements {
            let decided = self.named.as_mut().map_or(Use::Once, |named| named.take(statement.sql));
            match decided {
                Use::Bound(name) => Self::queue_bound(&mut out, statement, &statement_name(name), describe)?,
                Use::Make { name, evicted } => {
                    if let Some(evicted) = evicted {
                        Self::queue_close(&mut out, evicted);
                        closed.push(evicted);
                    }
                    let text = statement_name(name);
                    Self::queue_parse(&mut out, &text, statement.sql);
                    parsed.push(Some(name));
                    Self::queue_bound(&mut out, statement, &text, describe)?;
                }
                Use::Once => {
                    Self::queue_parse(&mut out, "", statement.sql);
                    parsed.push(None);
                    Self::queue_bound(&mut out, statement, "", describe)?;
                }
            }
        }
        put_message(&mut out, b'S', &[]);
        self.parses += parsed.len() as u64;
        if let Some(owed) = &mut self.owed {
            (owed.parsed, owed.closed) = (parsed, closed);
        }
        self.send_request(&out).await?;

        let mut results: Vec<StatementResult> = Vec::with_capacity(statements.len());
        let mut current = StatementResult::default();
        let mut error: Option<ServerError> = None;
        let mut overflow = false;
        loop {
            let msg = self.recv().await?;
            // Completes, names and the end are the connection's ([`PgConn::note`]).
            self.note(&msg);
            match msg.tag {
                b'1' | b'3' | b'2' | b'n' => {}
                b'T' => current.columns = parse_row_description(&msg.body)?,
                b'D' => match last.as_deref_mut().filter(|_| results.len() + 1 == statements.len()) {
                    Some(take) => take(parse_data_row(&msg.body)?),
                    None if current.rows.len() >= max_rows => overflow = true,
                    None => current.rows.push(parse_data_row(&msg.body)?),
                },
                b'C' | b'I' if results.len() < statements.len() => {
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
                b'Z' => break,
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

    /// Queues Parse of `sql` as the statement `name` (`""`: unnamed); the
    /// server infers the parameters' types.
    fn queue_parse(out: &mut Vec<u8>, name: &str, sql: &str) {
        let mut parse = Vec::with_capacity(sql.len() + name.len() + 8);
        put_cstr(&mut parse, name);
        put_cstr(&mut parse, sql);
        parse.extend_from_slice(&0u16.to_be_bytes());
        put_message(out, b'P', &parse);
    }

    /// Queues Close of the named statement `name`.
    fn queue_close(out: &mut Vec<u8>, name: u64) {
        let mut close = Vec::with_capacity(12);
        close.push(b'S');
        put_cstr(&mut close, &statement_name(name));
        put_message(out, b'C', &close);
    }

    /// Queues Bind of the statement `name` (text parameters and results),
    /// Describe portal when `describe`, and Execute (all rows).
    fn queue_bound(out: &mut Vec<u8>, statement: &Statement<'_>, name: &str, describe: bool) -> Result<(), PgError> {
        let count = u16::try_from(statement.params.len()).map_err(|_| protocol("too many parameters"))?;
        let mut bind = Vec::with_capacity(16 + statement.params.iter().flatten().map(|p| p.len() + 4).sum::<usize>());
        put_cstr(&mut bind, "");
        put_cstr(&mut bind, name);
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
        if describe {
            put_message(out, b'D', b"P\0");
        }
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
        self.begin_request(Vec::new(), Vec::new())?;
        let mut body = Vec::with_capacity(sql.len() + 1);
        put_cstr(&mut body, sql);
        let mut out = Vec::with_capacity(body.len() + 5);
        put_message(&mut out, b'Q', &body);
        self.send_request(&out).await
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
            self.note(&msg);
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
            self.note(&msg);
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
            self.note(&msg);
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
            self.note(&msg);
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
            self.note(&msg);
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

    #[tokio::test]
    async fn an_idle_connection_is_quiet_until_its_other_side_ends_it() {
        let (ours, mut theirs) = tokio::io::duplex(64);
        let mut conn = PgConn::new(ours);
        assert!(conn.quiet() && conn.quiet(), "looking takes nothing away");
        assert!(theirs.write_all(b"E").await.is_ok());
        assert!(!conn.quiet(), "a last word");

        let (ours, theirs) = tokio::io::duplex(64);
        let mut conn = PgConn::new(ours);
        drop(theirs);
        assert!(!conn.quiet(), "closed without one");
    }

    #[test]
    fn a_statement_is_named_at_its_second_use() {
        let mut named = Named::default();
        assert!(matches!(named.take("SELECT 1"), Use::Once));
        let Use::Make { name, evicted: None } = named.take("SELECT 1") else { panic!("second use: named") };
        for _ in 0..8 {
            assert!(matches!(named.take("SELECT 1"), Use::Bound(n) if n == name));
        }
        named.forget(name);
        assert!(matches!(named.take("SELECT 1"), Use::Once), "a forgotten name starts over");
    }

    #[test]
    fn the_least_recently_used_name_is_closed_at_the_limit() {
        let mut named = Named::default();
        let texts: Vec<String> = (0..=NAMED_MAX).map(|i| format!("SELECT {i}")).collect();
        let mut names = Vec::new();
        for text in &texts[..NAMED_MAX] {
            named.take(text);
            let Use::Make { name, evicted: None } = named.take(text) else { panic!("{text}: named, none closed") };
            names.push(name);
        }
        // The first one is used again: the second is now the least recently used.
        assert!(matches!(named.take(&texts[0]), Use::Bound(n) if n == names[0]));
        named.take(&texts[NAMED_MAX]);
        let Use::Make { evicted, .. } = named.take(&texts[NAMED_MAX]) else { panic!("the 33rd is named") };
        assert_eq!(evicted, Some(names[1]));
        assert_eq!(named.names.len(), NAMED_MAX);
        named.reset();
        assert!(named.names.is_empty() && named.closing.len() == NAMED_MAX, "all closed in the next pipeline");
        assert!(matches!(named.take(&texts[0]), Use::Once));
    }

    #[test]
    fn transaction_control_is_recognised() {
        for sql in ["BEGIN", "begin isolation level serializable", " COMMIT", "ROLLBACK", "SAVEPOINT a", "END"] {
            assert!(controls_transaction(sql), "{sql}");
        }
        for sql in ["SELECT 1", "UPDATE t SET ended = true", "WITH b AS (SELECT 1) SELECT * FROM b"] {
            assert!(!controls_transaction(sql), "{sql}");
        }
    }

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
        assert!(parse_data_row(&row).is_ok_and(|values| values == [Some("7".to_owned()), None]));
        assert!(parse_data_row(&row[..5]).is_err());
    }

    /// What a result may hold is counted in bytes as they were sent: a value without a text takes memory too.
    #[tokio::test]
    async fn a_value_without_a_text_counts_towards_the_result() {
        for value in [&(-1i32).to_be_bytes()[..], &0i32.to_be_bytes()] {
            let row = [&3u16.to_be_bytes()[..], value, value, value].concat();
            let mut answer = Vec::new();
            for _ in 0..5 {
                put_message(&mut answer, b'D', &row);
            }
            put_message(&mut answer, b'C', b"SELECT 5\0");
            put_message(&mut answer, b'Z', b"I");
            let (near, mut far) = tokio::io::duplex(4096);
            let mut conn = PgConn::new(near);
            for (max_bytes, kept) in [(5 * row.len(), 5), (4 * row.len(), 4), (row.len(), 1), (0, 0)] {
                assert!(far.write_all(&answer).await.is_ok());
                let result = conn.run(&["SELECT"], 0, 10, max_bytes).await;
                assert!(result.is_ok_and(|r| (r.rows.len(), r.truncated) == (kept, kept < 5)), "{max_bytes}");
            }
        }
    }

    /// A row that is longer than the result may be is passed over, and what follows it is read as ever.
    #[tokio::test]
    async fn a_row_without_room_is_not_read_into_memory() {
        const MOST: usize = 1 << 16;
        let (near, mut far) = tokio::io::duplex(4096);
        let mut conn = PgConn::new(near);
        for (lengths, kept) in [(&[10u32, 1 << 20, 10][..], (1, true)), (&[10, 10][..], (2, false))] {
            let mut answer = Vec::new();
            for length in lengths {
                let mut row = [&1u16.to_be_bytes()[..], &length.to_be_bytes()[..]].concat();
                row.resize(row.len() + *length as usize, b'x');
                put_message(&mut answer, b'D', &row);
            }
            put_message(&mut answer, b'C', b"SELECT 3\0");
            put_message(&mut answer, b'Z', b"I");
            let (sent, result) = tokio::join!(far.write_all(&answer), conn.run(&["SELECT"], 0, 10, MOST));
            assert!(sent.is_ok() && result.is_ok_and(|r| (r.rows.len(), r.truncated) == kept), "{lengths:?}");
            assert!(conn.input.capacity() < MOST, "{} bytes kept for reading", conn.input.capacity());
        }
    }

    /// Rows that have as much room as `left`, in bytes of the long ones.
    struct Few {
        left: usize,
        given_up: bool,
        kept: Vec<usize>,
    }

    impl TakeRows for Few {
        fn room(&mut self, length: usize) -> bool {
            let left = self.left.checked_sub(length);
            self.left = left.unwrap_or_default();
            left.is_some()
        }

        fn keep(&mut self, _: &[Column], row: Vec<Option<String>>) -> bool {
            self.kept.push(row[0].as_ref().map_or(0, String::len));
            true
        }

        fn gives_up(&self) -> bool {
            self.given_up
        }
    }

    /// A long row is read once there is room for it, and leaves no memory behind. Without room it is passed over, with
    /// all that follow, or the answer is not read any further.
    #[tokio::test]
    async fn a_long_row_asks_for_its_room() {
        const ROW: usize = 1 << 20;
        // With its head it is as long as one may be without asking.
        const FITS: usize = LONG - 6;
        let mut answer = Vec::new();
        for length in [10, ROW, FITS, ROW, 10] {
            let mut row = [&1u16.to_be_bytes()[..], &u32::try_from(length).unwrap_or(0).to_be_bytes()[..]].concat();
            row.resize(row.len() + length, b'x');
            put_message(&mut answer, b'D', &row);
        }
        put_message(&mut answer, b'C', b"SELECT 5\0");
        put_message(&mut answer, b'Z', b"I");
        for (left, all) in [(3 * ROW, &[10, ROW, FITS, ROW, 10][..]), (2 * ROW, &[10, ROW, FITS][..]), (ROW, &[10][..])]
        {
            for given_up in [false, true] {
                let (near, mut far) = tokio::io::duplex(4096);
                let mut conn = PgConn::new(near);
                let mut few = Few { left, given_up, kept: Vec::new() };
                let run = async {
                    let result = conn.run_into(&["SELECT"], 0, 10, 1 << 24, &mut few).await;
                    let capacity = conn.input.capacity();
                    drop(conn);
                    (result, capacity)
                };
                let (_, (result, capacity)) = tokio::join!(far.write_all(&answer), run);
                assert_eq!(few.kept, all, "room for {left} bytes");
                match result {
                    Ok(result) => assert_eq!((result.truncated, given_up && all.len() < 5), (all.len() < 5, false)),
                    Err(_) => assert!(given_up && all.len() < 5),
                }
                assert!(capacity < 4 * LONG, "{capacity} bytes kept for reading");
            }
        }
    }

    /// Of an error as long as a message may be only the beginning is, and nothing of a notice.
    #[tokio::test]
    async fn an_error_is_not_read_into_memory_whole() {
        let (near, mut far) = tokio::io::duplex(4096);
        let mut conn = PgConn::new(near);
        for length in [10, ERROR_MAX, MAX_MESSAGE - 100] {
            let said = "x".repeat(length);
            let mut answer = Vec::new();
            put_message(&mut answer, b'N', format!("SNOTICE\0C00000\0M{said}\0\0").as_bytes());
            put_message(&mut answer, b'E', format!("SERROR\0VERROR\0C22P02\0M{said}\0Dmore\0\0").as_bytes());
            put_message(&mut answer, b'Z', b"I");
            let (sent, result) = tokio::join!(far.write_all(&answer), conn.run(&["SELECT"], 0, 10, 100));
            let Err(PgError::Server(err)) = result else { panic!("no error of the server") };
            assert!(sent.is_ok() && err.code == "22P02" && said.starts_with(&err.message));
            assert!((length.min(ERROR_MAX - 100)..=ERROR_MAX).contains(&err.message.len()), "{}", err.message.len());
            assert_eq!(err.detail.is_some(), length == 10);
            assert!(conn.input.capacity() < 4 * ERROR_MAX, "{} bytes kept for reading", conn.input.capacity());
        }
    }

    /// A call that is dropped with any part of its answer read: the rest is nobody else's.
    #[tokio::test]
    async fn an_answer_not_read_to_its_end_is_nobody_elses() {
        let ask = || [Statement { sql: "SELECT 1", params: Vec::new() }];
        let mut answer = Vec::new();
        put_message(&mut answer, b'1', &[]);
        put_message(&mut answer, b'2', &[]);
        put_message(&mut answer, b'D', &[0, 1, 0, 0, 0, 1, b'7']);
        put_message(&mut answer, b'C', b"SELECT 1\0");
        put_message(&mut answer, b'Z', b"I");
        for read in 0..answer.len() {
            let (near, mut far) = tokio::io::duplex(4096);
            let mut conn = PgConn::new(near);
            assert!(far.write_all(&answer[..read]).await.is_ok());
            let cut = tokio::time::timeout(std::time::Duration::ZERO, conn.pipeline(&ask(), 10)).await;
            assert!(cut.is_err(), "{read} bytes are not the whole answer");
            assert_eq!(conn.tx_status, TxStatus::Owed, "after {read} bytes");
            assert!(far.write_all(&answer[read..]).await.is_ok());
            assert!(conn.pipeline(&ask(), 10).await.is_err(), "after {read} bytes");
            assert!(conn.run(&["SELECT 1"], 0, 10, 100).await.is_err(), "after {read} bytes");
            assert!(conn.simple("SELECT 1").await.is_err(), "after {read} bytes");
            assert_eq!(conn.tx_status, TxStatus::Owed, "after {read} bytes");
        }
        // Settled, the connection serves the next request with its own answer.
        let mut other = Vec::new();
        put_message(&mut other, b'1', &[]);
        put_message(&mut other, b'2', &[]);
        put_message(&mut other, b'D', &[0, 1, 0, 0, 0, 1, b'8']);
        put_message(&mut other, b'C', b"SELECT 1\0");
        put_message(&mut other, b'Z', b"I");
        for read in 0..answer.len() {
            let (near, mut far) = tokio::io::duplex(4096);
            let mut conn = PgConn::new(near);
            assert!(far.write_all(&answer[..read]).await.is_ok());
            let cut = tokio::time::timeout(std::time::Duration::ZERO, conn.pipeline(&ask(), 10)).await;
            assert!(cut.is_err(), "{read} bytes are not the whole answer");
            assert!(conn.settles(), "after {read} bytes");
            assert!(far.write_all(&answer[read..]).await.is_ok());
            assert!(far.write_all(&other).await.is_ok());
            assert!(conn.settle().await.is_ok(), "after {read} bytes");
            assert_eq!(conn.tx_status, TxStatus::Idle, "after {read} bytes");
            let next = conn.pipeline(&ask(), 10).await;
            assert!(next.is_ok_and(|r| r[0].rows == [[Some("8".to_owned())]]), "after {read} bytes");
        }
        // Read to its end, it leaves the connection ready for the next request.
        let (near, mut far) = tokio::io::duplex(4096);
        let mut conn = PgConn::new(near);
        for _ in 0..2 {
            assert!(far.write_all(&answer).await.is_ok());
            assert!(conn.pipeline(&ask(), 10).await.is_ok_and(|r| r[0].rows == [[Some("7".to_owned())]]));
            assert_eq!(conn.tx_status, TxStatus::Idle);
        }
    }

    #[tokio::test]
    async fn a_statement_has_one_result() {
        let (near, mut far) = tokio::io::duplex(4096);
        let mut conn = PgConn::new(near);
        let mut answer = Vec::new();
        for _ in 0..2 {
            put_message(&mut answer, b'C', b"SELECT 0\0");
        }
        assert!(far.write_all(&answer).await.is_ok());
        let ask = [Statement { sql: "SELECT 1", params: Vec::new() }];
        let answered = tokio::time::timeout(std::time::Duration::ZERO, conn.pipeline(&ask, 10)).await;
        assert!(answered.is_ok_and(|results| results.is_err()), "the second one is not waited past");
    }

    #[tokio::test]
    async fn the_last_statements_rows_are_given_away_as_they_arrive() {
        let ask = || ["SELECT 1", "SELECT n FROM three"].map(|sql| Statement { sql, params: Vec::new() });
        let mut answer = Vec::new();
        for (rows, tag) in [(&b"7"[..], &b"SELECT 1\0"[..]), (&b"123"[..], &b"SELECT 3\0"[..])] {
            put_message(&mut answer, b'1', &[]);
            put_message(&mut answer, b'2', &[]);
            for value in rows {
                put_message(&mut answer, b'D', &[0, 1, 0, 0, 0, 1, *value]);
            }
            put_message(&mut answer, b'C', tag);
        }
        put_message(&mut answer, b'Z', b"I");
        let (near, mut far) = tokio::io::duplex(4096);
        let mut conn = PgConn::new(near);
        assert!(far.write_all(&answer).await.is_ok());
        // `max_rows` is what a result may hold: not what is given away.
        let mut given = Vec::new();
        let results = conn.pipeline_into(&ask(), 1, Some(&mut |row| given.extend(row))).await.unwrap_or_default();
        assert_eq!(given, ["1", "2", "3"].map(|n| Some(n.to_owned())));
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].rows, [[Some("7".to_owned())]]);
        assert!(results[1].rows.is_empty());
        assert_eq!(results[1].command_tag, "SELECT 3");
        // Kept in the result, three are too many.
        assert!(far.write_all(&answer).await.is_ok());
        assert!(conn.pipeline(&ask(), 1).await.is_err());
        assert_eq!(conn.tx_status, TxStatus::Idle, "read to its end all the same");
    }

    /// The answer of a pipeline that makes a name: `ok` says whether its Parse completed (else the
    /// server answers `code` and skips the rest).
    fn making_answer(ok: bool, code: &str) -> Vec<u8> {
        let mut answer = Vec::new();
        if ok {
            put_message(&mut answer, b'1', &[]);
            put_message(&mut answer, b'2', &[]);
            put_message(&mut answer, b'D', &[0, 1, 0, 0, 0, 1, b'7']);
            put_message(&mut answer, b'C', b"SELECT 1\0");
        } else {
            let mut error = Vec::new();
            for (field, value) in [(b'S', "ERROR"), (b'C', code), (b'M', "no")] {
                error.push(field);
                put_cstr(&mut error, value);
            }
            error.push(0);
            put_message(&mut answer, b'E', &error);
        }
        put_message(&mut answer, b'Z', b"I");
        answer
    }

    /// A cut answer that makes a name, settled: the name exists exactly when its Parse completed,
    /// and an error that lost names forgets them all.
    #[tokio::test]
    async fn a_settled_answer_leaves_the_names_as_its_caller_would() {
        let ask = || [Statement { sql: "SELECT 1", params: Vec::new() }];
        for (ok, code, names) in [(true, "", 1), (false, "42601", 0), (false, "26000", 0)] {
            let answer = making_answer(ok, code);
            for read in 0..answer.len() {
                let (near, mut far) = tokio::io::duplex(1 << 16);
                let mut conn = PgConn::new(near);
                conn.name_statements();
                // The first use is unnamed; the second makes the name.
                assert!(far.write_all(&making_answer(true, "")).await.is_ok());
                assert!(conn.pipeline(&ask(), 10).await.is_ok());
                assert!(far.write_all(&answer[..read]).await.is_ok());
                let cut = tokio::time::timeout(std::time::Duration::ZERO, conn.pipeline(&ask(), 10)).await;
                assert!(cut.is_err(), "{code} {read}");
                assert!(far.write_all(&answer[read..]).await.is_ok());
                assert!(conn.settle().await.is_ok(), "{code} {read}");
                assert_eq!((conn.named(), conn.parses(), conn.tx_status), (names, 2, TxStatus::Idle), "{code} {read}");
                // The next use binds the name when it exists, and makes it again when not.
                assert!(far.write_all(&making_answer(true, "")).await.is_ok());
                assert!(conn.pipeline(&ask(), 10).await.is_ok(), "{code} {read}");
                assert_eq!(conn.parses(), if names == 1 { 2 } else { 3 }, "{code} {read}");
            }
        }
    }

    /// Nothing stays of a transaction that the server ended for a deadlock: a pipeline of its own runs once more.
    #[tokio::test]
    async fn a_pipeline_runs_once_more_after_a_deadlock() {
        for (control, second, right) in [("SELECT 2", true, true), ("SELECT 2", false, false), ("COMMIT", true, false)]
        {
            let ask = ["SELECT 1", control].map(|sql| Statement { sql, params: Vec::new() });
            let (near, mut far) = tokio::io::duplex(1 << 16);
            let mut conn = PgConn::new(near);
            let mut answer = making_answer(true, "");
            // The second statement answers as the first, before the end of both.
            let end = answer.split_off(answer.len() - 6);
            answer.extend([answer.clone(), end].concat());
            let again = if second { answer } else { making_answer(false, DEADLOCK_DETECTED) };
            assert!(far.write_all(&making_answer(false, DEADLOCK_DETECTED)).await.is_ok());
            assert!(far.write_all(&again).await.is_ok());
            let done = conn.pipeline(&ask, 10).await;
            assert_eq!(done.is_ok_and(|results| results.len() == 2), right, "{control} {second}");
        }
    }

    /// A request cut off while it was being written is not settled: what the server got of it is
    /// unknown.
    #[tokio::test]
    async fn a_request_cut_while_written_is_not_settled() {
        let (near, _far) = tokio::io::duplex(8);
        let mut conn = PgConn::new(near);
        let ask = [Statement { sql: "SELECT 1", params: Vec::new() }];
        let cut = tokio::time::timeout(std::time::Duration::ZERO, conn.pipeline(&ask, 10)).await;
        assert!(cut.is_err());
        assert_eq!(conn.tx_status, TxStatus::Owed);
        assert!(!conn.settles());
        assert!(conn.settle().await.is_err());
    }

    /// A message read in pieces comes out whole, and a long one too.
    #[tokio::test]
    async fn messages_come_out_whole_whatever_the_reads() {
        let mut wire = Vec::new();
        put_message(&mut wire, b'D', &[0, 1, 0, 0, 0, 1, b'7']);
        put_message(&mut wire, b'C', "x".repeat(100_000).as_bytes());
        let (near, mut far) = tokio::io::duplex(3);
        let mut conn = PgConn::new(near);
        let writer = tokio::spawn(async move { far.write_all(&wire).await.is_ok() });
        let first = conn.recv().await;
        assert!(first.is_ok_and(|m| m.tag == b'D' && m.body[..] == [0, 1, 0, 0, 0, 1, b'7']));
        let second = conn.recv().await;
        assert!(second.is_ok_and(|m| m.tag == b'C' && m.body.len() == 100_000));
        assert!(writer.await.is_ok_and(|ok| ok));
    }
}
