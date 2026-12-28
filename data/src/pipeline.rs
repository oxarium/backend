//! One request's exchange with the database, written in one go and read as it comes back.
//!
//! **Segment A** (one implicit transaction, up to its `Sync`): the settings statement, then the
//! planned statement. Everything up to a `Sync` is one implicit transaction: the settings are made
//! with `set_config(…, true)`, so they hold for the planned statement and end with the
//! transaction, and an error anywhere is rolled back at the `Sync`. There is no `BEGIN` and no
//! `COMMIT`: after a `BEGIN` an error would leave a failed transaction open past the `Sync`, and
//! the next segment would fail with it. The answer is safe once A's `ReadyForQuery` says idle:
//! deferred constraints report between the last `CommandComplete` and it.
//!
//! **Segment B** (written right behind A, up to a `Sync` of its own): all that a statement can leave in a
//! session goes ([`CLEAR`]), then `LISTEN pgrst` again. It runs after an error in A too, and nothing of
//! the request waits for it. A connection whose B did not end cleanly is closed.
//!
//! Every request sets every variable, `role` and the claims included, so nothing that a function
//! left in the session with `set_config(…, false)` reaches the next caller.
//!
//! What every request runs beside its own statement is prepared once per connection ([`Own`]). A function's SQL
//! can prepare and drop statements as well, so all names of a connection begin with a random tag, and nobody finds
//! the statement that the next caller runs: only the superuser lists what is prepared (the node agent sees to
//! that), and a name stands in no query text, where another session could read it. A function that drops all of
//! them ends the connection, because B no longer finds its own.

use crate::wire::{self, Out, ServerError, WireError, frontend};

/// Every variable of a request, for this transaction only: `$also` goes to the end of the list.
macro_rules! settings_sql {
    ($also:literal) => {
        concat!(
            "SELECT set_config('role', $1, true), set_config('request.jwt.claims', $2, true), ",
            "set_config('request.jwt.claim.sub', $3, true), set_config('request.method', $4, true), ",
            "set_config('request.path', $5, true), set_config('request.headers', $6, true), ",
            "set_config('request.cookies', $7, true), set_config('statement_timeout', $8, true), ",
            "set_config('search_path', $9, true), set_config('work_mem', $10, true)",
            $also
        )
    };
}

/// The settings statement of a request that may write, and of one that only reads. Whether the first may write is the
/// database's to say (`default_transaction_read_only`, on while it has no room), so it sets no mode: Postgres refuses
/// `off` after a transaction's first query, and functions that only read have to go on. A statement of its own costs
/// less than an expression that chooses: Postgres prepares every call in it anew for each request.
const SETTINGS: [&str; 2] = [settings_sql!(""), settings_sql!(", set_config('transaction_read_only', 'on', true)")];

/// Segment B: what a request may have left in the session goes, as with `DISCARD ALL` (which cannot stand
/// beside other statements and would take what is prepared): settings, held cursors, temporary tables and the
/// last numbers taken from sequences, locks, channels. `true`: only a request that could write leaves it;
/// Postgres refuses both in a read-only transaction.
const CLEAR: [(&str, bool); 7] = [
    ("RESET ALL", false),
    ("CLOSE ALL", false),
    ("DISCARD TEMP", true),
    ("DISCARD SEQUENCES", true),
    ("SELECT pg_advisory_unlock_all()", false),
    ("UNLISTEN *", false),
    ("LISTEN pgrst", false),
];

/// How many statements a connection prepares for itself: [`SETTINGS`] and [`CLEAR`].
const OWN: usize = SETTINGS.len() + CLEAR.len();

const TEXT: u32 = 25;

/// What a connection prepares for itself, and segment B made of it.
pub struct Own {
    /// What the names of all statements on this connection begin with.
    pub tag: String,
    /// The names of [`SETTINGS`].
    settings: [String; 2],
    /// Segment B after a request that only reads, and after one that can write.
    clear: [Box<[u8]>; 2],
    /// It is prepared.
    pub prepared: bool,
}

impl Own {
    /// `tag`: random, and short enough for a name (Postgres cuts one after 63 bytes).
    pub fn new(tag: String) -> Result<Self, WireError> {
        let clear = |written| -> Result<Box<[u8]>, WireError> {
            let mut out = Out::default();
            for (i, _) in CLEAR.iter().enumerate().filter(|(_, (_, only_written))| written || !only_written) {
                frontend::bind(&mut out, &clearing(&tag, i), std::iter::empty())?;
                frontend::execute(&mut out);
            }
            frontend::sync(&mut out);
            Ok(out.pieces().flatten().copied().collect())
        };
        let settings = [format!("{tag}w"), format!("{tag}r")];
        Ok(Self { settings, clear: [clear(false)?, clear(true)?], tag, prepared: false })
    }

    fn prepare(&self, out: &mut Out<'_>) -> Result<(), WireError> {
        for (name, sql) in self.settings.iter().zip(SETTINGS) {
            frontend::parse(out, name, sql, &[TEXT; 10])?;
        }
        for (i, (sql, _)) in CLEAR.iter().enumerate() {
            frontend::parse(out, &clearing(&self.tag, i), sql, &[])?;
        }
        Ok(())
    }
}

/// The name of a statement of [`CLEAR`]. (Those of the settings end with other letters, a planned statement's with a
/// number.)
fn clearing(tag: &str, i: usize) -> String {
    format!("{tag}c{i}")
}

/// The variables of one request.
#[derive(Debug, Clone, Copy)]
pub struct Settings<'a> {
    pub role: &'a str,
    /// `request.jwt.claims`, a JSON object.
    pub claims: &'a str,
    /// The user's id; empty for `anon` and `service_role`.
    pub sub: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    /// `request.headers` and `request.cookies`, JSON objects.
    pub headers: &'a str,
    pub cookies: &'a str,
    pub statement_timeout_ms: u64,
    pub search_path: &'a str,
    pub work_mem: &'a str,
    pub read_only: bool,
}

impl Settings<'_> {
    /// `statement_timeout` as Postgres reads it: made before the exchange is written ([`write`]).
    pub fn timeout(&self) -> String {
        format!("{}ms", self.statement_timeout_ms)
    }
}

/// The planned statement: prepared under `name` unless the connection has it already
/// ([`crate::statements`]), after closing the one that makes room for it.
#[derive(Debug, Clone, Copy)]
pub struct Statement<'a> {
    pub name: &'a str,
    pub sql: &'a str,
    pub types: &'a [u32],
    pub prepare: bool,
    pub close: Option<&'a str>,
}

/// Writes the whole exchange of a request: segment A, then segment B. `timeout`: [`Settings::timeout`].
pub fn write<'p>(
    out: &mut Out<'p>,
    own: &Own,
    s: &Settings<'p>,
    timeout: &'p str,
    statement: &Statement<'p>,
    params: impl ExactSizeIterator<Item = Option<&'p [u8]>>,
) -> Result<(), WireError> {
    if !own.prepared {
        own.prepare(out)?;
    }
    let values: [&'p str; 10] =
        [s.role, s.claims, s.sub, s.method, s.path, s.headers, s.cookies, timeout, s.search_path, s.work_mem];
    frontend::bind(out, &own.settings[usize::from(s.read_only)], values.iter().map(|v| Some(v.as_bytes())))?;
    frontend::execute(out);
    if let Some(old) = statement.close {
        frontend::close_statement(out, old)?;
    }
    if statement.prepare {
        frontend::parse(out, statement.name, statement.sql, statement.types)?;
    }
    frontend::bind(out, statement.name, params)?;
    frontend::execute(out);
    frontend::sync(out);
    if statement.name.is_empty() {
        // It would keep its text and plan until the next unnamed one.
        frontend::close_statement(out, "")?;
    }
    out.written(&own.clear[usize::from(!s.read_only)]);
    Ok(())
}

/// One of many reads that go out together ([`write_reads`]).
#[derive(Debug, Clone, Copy)]
pub struct Read<'a> {
    /// `read_only` is not looked at: all of them only read.
    pub settings: Settings<'a>,
    pub sql: &'a str,
    pub types: &'a [u32],
    pub params: &'a [&'a str],
}

impl Read<'_> {
    fn asks_as(&self, other: &Self) -> bool {
        self.sql == other.sql && self.types == other.types
    }
}

/// Writes many reads in one go, then segment B. Each is a segment A of its own that ends with the first two statements
/// of [`CLEAR`]: what a function of the project's has set or left open does not reach the next one, which may be
/// somebody else's. What else can be left in a read-only transaction holds nobody else up, and goes with segment B.
///
/// Their statements are prepared for these reads alone, each of them in front of the first that needs it: there the role
/// is set that may name the table. `timeouts`: [`Settings::timeout`] of each.
pub fn write_reads<'p>(
    out: &mut Out<'p>,
    own: &Own,
    reads: &'p [Read<'p>],
    timeouts: &'p [String],
) -> Result<(), WireError> {
    if !own.prepared {
        own.prepare(out)?;
    }
    let name = |n: usize| format!("{}m{n}", own.tag);
    let mut statements: Vec<&Read<'_>> = Vec::new();
    for (read, timeout) in reads.iter().zip(timeouts) {
        let s = &read.settings;
        let values: [&'p str; 10] =
            [s.role, s.claims, s.sub, s.method, s.path, s.headers, s.cookies, timeout, s.search_path, s.work_mem];
        frontend::bind(out, &own.settings[1], values.iter().map(|v| Some(v.as_bytes())))?;
        frontend::execute(out);
        let known = statements.iter().position(|other| other.asks_as(read));
        let statement = name(known.unwrap_or(statements.len()));
        if known.is_none() {
            frontend::parse(out, &statement, read.sql, read.types)?;
            statements.push(read);
        }
        frontend::bind(out, &statement, read.params.iter().map(|v| Some(v.as_bytes())))?;
        frontend::execute(out);
        for i in 0..2 {
            frontend::bind(out, &clearing(&own.tag, i), std::iter::empty())?;
            frontend::execute(out);
        }
        frontend::sync(out);
    }
    for n in 0..statements.len() {
        frontend::close_statement(out, &name(n))?;
    }
    out.written(&own.clear[0]);
    Ok(())
}

/// Which of these reads has the statement of the read at `at` prepared.
pub fn prepares(reads: &[Read<'_>], at: usize) -> usize {
    reads.iter().position(|other| other.asks_as(&reads[at])).unwrap_or(at)
}

/// What a message of the exchange means to the caller.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing to do (a completion, a parameter status, a notice).
    Nothing,
    /// The message is a row of the planned statement.
    Row,
    /// The planned statement completed with this tag; its rows are all there. Not yet safe to
    /// answer: see [`Step::Answered`].
    Completed(String),
    /// Segment A ended. `Ok`: committed, the answer may go out. `Err`: the error that ended it,
    /// rolled back.
    Answered(Result<(), Box<ServerError>>),
    /// Segment B ended. `true`: the connection is clean and may serve the next request.
    Cleared(bool),
    /// `NOTIFY pgrst` came: the schema cache of this database is to be reloaded.
    SchemaChanged,
}

/// Why the exchange cannot go on on this connection.
#[derive(Debug, PartialEq, Eq)]
pub enum Broken {
    /// The server or the router ended the connection (`FATAL`, e.g. `57P01` when a router stops).
    Ended(Box<ServerError>),
    /// A message that does not belong here.
    Protocol(WireError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Segment A; how many of its two statements completed.
    A(u8),
    /// A failed: everything up to its `ReadyForQuery` is skipped by the server.
    AFailed,
    B,
    Done,
}

/// The types of the project's own have numbers from this on (Postgres' `FirstNormalObjectId`).
const OWN_TYPES: u32 = 16384;

/// Reads the messages of one exchange in order.
#[derive(Debug)]
pub struct Exchange<'a> {
    stage: Stage,
    /// The `Parse` messages that were sent in A: the connection's own, and all of them.
    own: usize,
    parses: usize,
    /// The types of the planned statement's parameters.
    types: &'a [u32],
    /// The planned statement's `Bind` completed.
    pub bound: bool,
    /// `ParseComplete` messages seen in A: the statements that are now prepared.
    parsed: usize,
    /// `CloseComplete` seen in A: the statement that made room is gone. After an error the server
    /// skips the `Close` with the rest of the segment.
    pub closed: bool,
    error: Option<Box<ServerError>>,
    b_clean: bool,
}

impl Default for Exchange<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> Exchange<'a> {
    pub fn new() -> Self {
        Self {
            stage: Stage::A(0),
            own: 0,
            parses: 0,
            types: &[],
            bound: false,
            parsed: 0,
            closed: false,
            error: None,
            b_clean: true,
        }
    }

    /// The exchange that sends `statement` ([`write`]) on a connection whose own are prepared or not.
    pub fn of(own_prepared: bool, statement: &Statement<'a>) -> Self {
        let own = if own_prepared { 0 } else { OWN };
        Self { own, parses: own + usize::from(statement.prepare), types: statement.types, ..Self::new() }
    }

    /// Whether the connection's own statements are prepared now.
    pub fn own_prepared(&self) -> bool {
        self.parsed >= self.own
    }

    /// Whether this exchange prepared the planned statement.
    pub fn prepared(&self) -> bool {
        self.parsed > self.own
    }

    /// Whether an error that comes now came before anything stored was read ([`ServerError::early`]).
    ///
    /// - The settings hold what the request brought, and a `Parse` runs nothing of the project's.
    /// - A `Bind` reads the parameters, each by its type, and then the statement is planned. Planning runs the
    ///   project's functions where it can (a `STABLE` one, to estimate a condition), and so does reading a
    ///   value of a type of its own (a domain's check). Only a value that a type of Postgres' own refused is
    ///   the request's for certain.
    fn is_early(&self, e: &ServerError) -> bool {
        match self.stage {
            Stage::A(0) => true,
            Stage::A(1) if self.parsed < self.parses => true,
            Stage::A(1) if !self.bound => {
                e.parameter().and_then(|n| self.types.get(n)).is_some_and(|t| (1..OWN_TYPES).contains(t))
            }
            _ => false,
        }
    }

    /// Whether segment B has ended.
    pub fn done(&self) -> bool {
        self.stage == Stage::Done
    }

    /// Whether a row that comes now is one of the planned statement.
    pub fn answers(&self) -> bool {
        self.stage == Stage::A(1)
    }

    /// An `ErrorResponse`, read.
    pub fn failed(&mut self, mut e: ServerError) -> Result<Step, Broken> {
        e.early = self.is_early(&e);
        let e = Box::new(e);
        if e.is_fatal() {
            return Err(Broken::Ended(e));
        }
        match self.stage {
            Stage::A(_) => {
                self.error = Some(e);
                self.stage = Stage::AFailed;
            }
            Stage::B => self.b_clean = false,
            Stage::AFailed | Stage::Done => return Err(Broken::Protocol(WireError("an error out of turn"))),
        }
        Ok(Step::Nothing)
    }

    /// A message: its tag and its body.
    pub fn on(&mut self, tag: u8, body: &[u8]) -> Result<Step, Broken> {
        let protocol = |what| Err(Broken::Protocol(WireError(what)));
        match tag {
            // A parameter status, a notice: anywhere.
            b'S' | b'N' => return Ok(Step::Nothing),
            b'A' => {
                let channel = wire::notification_channel(body).map_err(Broken::Protocol)?;
                return Ok(if channel == b"pgrst" { Step::SchemaChanged } else { Step::Nothing });
            }
            b'E' => return self.failed(wire::server_error(body).map_err(Broken::Protocol)?),
            _ => {}
        }
        match (self.stage, tag) {
            (Stage::A(_), b'1') => {
                self.parsed += 1;
                Ok(Step::Nothing)
            }
            (Stage::A(n), b'2') => {
                self.bound = n == 1;
                Ok(Step::Nothing)
            }
            (Stage::A(_), b'3') => {
                self.closed = true;
                Ok(Step::Nothing)
            }
            // The settings statement's one row.
            (Stage::A(0), b'D') => Ok(Step::Nothing),
            (Stage::A(1), b'D') => Ok(Step::Row),
            (Stage::A(0), b'C') => {
                self.stage = Stage::A(1);
                Ok(Step::Nothing)
            }
            (Stage::A(1), b'C') => {
                self.stage = Stage::A(2);
                let tag = body.strip_suffix(b"\0").unwrap_or(body);
                Ok(Step::Completed(String::from_utf8_lossy(tag).into_owned()))
            }
            (Stage::A(2) | Stage::AFailed, b'Z') => {
                let status = wire::ready_status(body).map_err(Broken::Protocol)?;
                self.stage = Stage::B;
                match self.error.take() {
                    Some(e) if status == b'I' => Ok(Step::Answered(Err(e))),
                    None if status == b'I' => Ok(Step::Answered(Ok(()))),
                    _ => protocol("segment A did not end idle"),
                }
            }
            // Each of its statements is bound and completes, one gives a row; the unnamed statement is closed.
            (Stage::B, b'2' | b'C' | b'D' | b'3') => Ok(Step::Nothing),
            (Stage::B, b'Z') => {
                let status = wire::ready_status(body).map_err(Broken::Protocol)?;
                self.stage = Stage::Done;
                Ok(Step::Cleared(self.b_clean && status == b'I'))
            }
            _ => protocol("a message out of turn"),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::collections::HashMap;

    use bytes::BytesMut;

    use super::{Broken, Exchange, OWN, Own, Settings, Statement, Step, write};
    use crate::wire::{Out, take};

    fn settings() -> Settings<'static> {
        Settings {
            role: "anon",
            claims: r#"{"role":"anon"}"#,
            sub: "",
            method: "GET",
            path: "/notes",
            headers: "{}",
            cookies: "{}",
            statement_timeout_ms: 3000,
            search_path: "public",
            work_mem: "4MB",
            read_only: true,
        }
    }

    type Msg = (u8, &'static [u8]);

    fn msg(tag: u8, body: &'static [u8]) -> Msg {
        (tag, body)
    }

    fn on(x: &mut Exchange<'_>, m: Msg) -> Result<Step, Broken> {
        x.on(m.0, m.1)
    }

    /// What one exchange sends: the tags, and of each statement that runs its text, as far as `known` has it.
    fn sent(
        prepared: bool,
        read_only: bool,
        st: &Statement<'static>,
        known: &mut HashMap<String, String>,
    ) -> (String, Vec<String>) {
        let own = Own { prepared, ..Own::new("t-".to_owned()).unwrap() };
        let (mut out, s) = (Out::default(), Settings { read_only, ..settings() });
        write(&mut out, &own, &s, "3000ms", st, [Some(&b"7"[..])].into_iter()).unwrap();
        let mut buf = out.pieces().flatten().copied().collect::<BytesMut>();
        let (mut tags, mut ran) = (String::new(), Vec::new());
        while let Some(m) = take(&mut buf).unwrap() {
            tags.push(char::from(m.tag));
            let mut texts = m.body.split(|b| *b == 0).map(|t| String::from_utf8_lossy(t).into_owned());
            let (first, second) = (texts.next().unwrap(), texts.next().unwrap_or_default());
            match m.tag {
                b'P' => {
                    known.insert(first, second);
                }
                b'B' => ran.push(known[&second].clone()),
                _ => {}
            }
        }
        (tags, ran)
    }

    #[test]
    fn the_exchange_is_two_segments_without_begin_or_commit() {
        let mut known = HashMap::new();
        let st = Statement { name: "t-1", sql: "SELECT $1::int8", types: &[20], prepare: true, close: Some("t-0") };
        let (tags, ran) = sent(false, false, &st, &mut known);
        // The connection's own first; the statement that makes room is closed before the Parse.
        assert_eq!(tags, format!("{}BECPBES{}S", "P".repeat(OWN), "BE".repeat(7)));
        assert!(ran[0].starts_with("SELECT set_config('role', $1, true)"), "{}", ran[0]);
        assert!(!ran[0].contains("transaction_read_only"), "whether it may write is the database's to say");
        let clear = [
            "RESET ALL",
            "CLOSE ALL",
            "DISCARD TEMP",
            "DISCARD SEQUENCES",
            "SELECT pg_advisory_unlock_all()",
            "UNLISTEN *",
            "LISTEN pgrst",
        ];
        assert_eq!(ran[1], "SELECT $1::int8");
        assert_eq!(ran[2..], clear);
        assert!(known.values().all(|sql| !sql.contains("BEGIN") && !sql.contains("COMMIT")));

        // What is prepared is not parsed again. A request that cannot write says so, and leaves less.
        let written = ran[0].clone();
        let again = Statement { prepare: false, close: None, ..st };
        let (tags, ran) = sent(true, true, &again, &mut known);
        assert_eq!(tags, format!("BEBES{}S", "BE".repeat(5)));
        assert_eq!(ran[0], format!("{written}, set_config('transaction_read_only', 'on', true)"));
        assert_eq!(ran[2..], [clear[0], clear[1], clear[4], clear[5], clear[6]]);

        // Nothing else would drop the unnamed statement.
        let (tags, ran) = sent(true, true, &Statement { name: "", sql: "SELECT 'long'", ..st }, &mut known);
        assert_eq!((tags, ran[1].as_str()), (format!("BECPBESC{}S", "BE".repeat(5)), "SELECT 'long'"));
    }

    #[test]
    fn rows_then_answered_then_cleared() {
        let mut x = Exchange::new();
        let steps: Vec<Step> = [
            msg(b'1', b""),
            msg(b'2', b""),
            msg(b'D', b"\0\x01\0\0\0\x01x"),
            msg(b'C', b"SELECT 1\0"),
            msg(b'1', b""),
            msg(b'2', b""),
            msg(b'D', b"\0\x01\0\0\0\x01y"),
            msg(b'C', b"SELECT 1\0"),
            msg(b'Z', b"I"),
            msg(b'3', b""),
            msg(b'2', b""),
            msg(b'C', b"RESET\0"),
            msg(b'2', b""),
            msg(b'D', b""),
            msg(b'C', b"SELECT 1\0"),
            msg(b'2', b""),
            msg(b'C', b"LISTEN\0"),
            msg(b'Z', b"I"),
        ]
        .into_iter()
        .map(|m| on(&mut x, m).unwrap())
        .filter(|s| *s != Step::Nothing)
        .collect();
        assert_eq!(
            steps,
            vec![Step::Row, Step::Completed("SELECT 1".to_owned()), Step::Answered(Ok(())), Step::Cleared(true),]
        );
        assert!(x.prepared() && x.done());
    }

    #[test]
    fn an_error_in_a_is_answered_and_b_still_clears() {
        let mut x = Exchange::new();
        on(&mut x, msg(b'2', b"")).unwrap();
        on(&mut x, msg(b'D', b"\0\0")).unwrap();
        on(&mut x, msg(b'C', b"SELECT 1\0")).unwrap();
        on(&mut x, msg(b'2', b"")).unwrap();
        on(&mut x, msg(b'E', b"VERROR\0C42501\0Mpermission denied\0\0")).unwrap();
        match on(&mut x, msg(b'Z', b"I")).unwrap() {
            Step::Answered(Err(e)) => assert_eq!(e.code, "42501"),
            other => panic!("{other:?}"),
        }
        on(&mut x, msg(b'C', b"RESET\0")).unwrap();
        assert_eq!(on(&mut x, msg(b'Z', b"I")).unwrap(), Step::Cleared(true));
    }

    #[test]
    fn an_error_is_early_until_something_stored_can_be_read() {
        const PARAMETER: &[u8] = b"VERROR\0C22P02\0Mbad\0Wunnamed portal parameter $2 = '...'\0\0";
        const PLANNING: &[u8] = b"VERROR\0C22P02\0Mbad\0WPL/pgSQL function most() line 1 at RETURN\0\0";
        const NESTED: &[u8] =
            b"VERROR\0C22P02\0Mbad\0WPL/pgSQL function f(text) line 1 at RETURN\nunnamed portal parameter $2 = '...'\0\0";
        // The connection's own are prepared: Bind, row and end of the settings, then the statement's Parse and Bind.
        let (parsed, bound) = (msg(b'1', b""), msg(b'2', b""));
        let settings = [msg(b'2', b""), msg(b'D', b"\0\0"), msg(b'C', b"SELECT 1\0")];
        let of = |own_prepared, prepare, types: &'static [u32], before: &[Msg], error| {
            let statement = Statement { name: "q", sql: "", types, prepare, close: None };
            let mut x = Exchange::of(own_prepared, &statement);
            before.iter().for_each(|m| assert_eq!(on(&mut x, *m).unwrap(), Step::Nothing));
            on(&mut x, msg(b'E', error)).unwrap();
            let Step::Answered(Err(e)) = on(&mut x, msg(b'Z', b"I")).unwrap() else { panic!("an error") };
            e.early
        };
        let after = |more: &[&Msg]| settings.iter().chain(more.iter().copied()).copied().collect::<Vec<_>>();
        assert!(of(true, true, &[23, 23], &[], PLANNING), "the settings");
        assert!(of(true, true, &[23, 23], &after(&[]), PLANNING), "Parse");
        assert!(of(true, true, &[23, 23], &after(&[&parsed]), PARAMETER), "a parameter of a type of Postgres'");
        assert!(of(true, false, &[23, 23], &after(&[]), PARAMETER), "the same, prepared before");
        assert!(!of(true, true, &[23, 16500], &after(&[&parsed]), PARAMETER), "of a type of the project's own");
        assert!(!of(true, true, &[23, 0], &after(&[&parsed]), PARAMETER), "of a type that Postgres chose");
        assert!(!of(true, true, &[23], &after(&[&parsed]), PARAMETER), "one that was not sent");
        assert!(!of(true, true, &[23, 23], &after(&[&parsed]), NESTED), "a function that read it");
        assert!(!of(true, true, &[23, 23], &after(&[&parsed]), PLANNING), "planning");
        assert!(!of(true, false, &[23, 23], &after(&[]), PLANNING), "planning, prepared before");
        assert!(!of(true, true, &[23, 23], &after(&[&parsed, &bound]), PARAMETER), "it runs");
        // The connection's own come first, when they are not prepared yet.
        let first = [&[parsed; OWN][..], &settings].concat();
        assert!(of(false, true, &[], &first, PLANNING), "Parse, after the connection's own");
        assert!(!of(false, false, &[], &first, PLANNING), "planning, after the connection's own");
    }

    #[test]
    fn a_farewell_ends_and_a_dirty_b_is_not_clean() {
        let mut x = Exchange::new();
        match on(&mut x, msg(b'E', b"VFATAL\0C57P01\0Mterminating connection\0\0")) {
            Err(Broken::Ended(e)) => assert_eq!(e.code, "57P01"),
            other => panic!("{other:?}"),
        }
        let mut x = Exchange::new();
        on(&mut x, msg(b'E', b"VERROR\0C57014\0Mcanceled\0\0")).unwrap();
        on(&mut x, msg(b'Z', b"I")).unwrap();
        on(&mut x, msg(b'E', b"VERROR\0C25P02\0Mfailed\0\0")).unwrap();
        assert_eq!(on(&mut x, msg(b'Z', b"E")).unwrap(), Step::Cleared(false));
        let mut x = Exchange::new();
        assert!(on(&mut x, msg(b'Z', b"I")).is_err(), "A cannot end before its statements");
        let mut x = Exchange::new();
        on(&mut x, msg(b'C', b"SELECT 1\0")).unwrap();
        on(&mut x, msg(b'C', b"SELECT 1\0")).unwrap();
        assert!(on(&mut x, msg(b'Z', b"T")).is_err(), "A must end idle");
    }
}
