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
//! **Segment B** (a simple query of its own, written right behind A): all that a statement can leave in a
//! session goes ([`CLEAR_SQL`]), then `LISTEN pgrst` again. It runs after an error in A too, and nothing of
//! the request waits for it. A connection whose B did not end cleanly is closed.
//!
//! Every request sets every variable, `role` and the claims included, so nothing that a function
//! left in the session with `set_config(…, false)` reaches the next caller.
//!
//! A function's SQL can prepare and drop statements as well, so all names of a connection begin with a random tag
//! ([`Own`]), and nobody finds the statement that the next caller runs: only the superuser lists what is prepared
//! (the node agent sees to that), and a name stands in no query text, where another session could read it.

use bytes::Bytes;

use crate::wire::{self, Message, Out, ServerError, WireError, frontend};

/// Every variable of a request, for this transaction only.
pub const SETTINGS_SQL: &str = "SELECT set_config('role', $1, true), set_config('request.jwt.claims', $2, true), \
     set_config('request.jwt.claim.sub', $3, true), set_config('request.method', $4, true), \
     set_config('request.path', $5, true), set_config('request.headers', $6, true), \
     set_config('request.cookies', $7, true), set_config('statement_timeout', $8, true), \
     set_config('search_path', $9, true), set_config('work_mem', $10, true), \
     set_config('transaction_read_only', $11, true)";

/// Segment B: what a request may have left in the session goes, as with `DISCARD ALL` (which cannot stand
/// beside other statements and would take what is prepared): settings, held cursors, locks, channels.
pub const CLEAR_SQL: &str = "RESET ALL; CLOSE ALL; SELECT pg_advisory_unlock_all(); UNLISTEN *; LISTEN pgrst";

/// The same after a request that could write, with its temporary tables and the last numbers it took from
/// sequences. Postgres refuses both in a read-only transaction.
pub const CLEAR_WRITTEN_SQL: &str = "RESET ALL; CLOSE ALL; DISCARD TEMP; DISCARD SEQUENCES; \
    SELECT pg_advisory_unlock_all(); UNLISTEN *; LISTEN pgrst";

const TEXT: u32 = 25;

/// What a connection prepares for itself, once: the settings statement.
pub struct Own {
    /// What the names of all statements on this connection begin with.
    pub tag: String,
    /// The settings statement's name. (A planned statement's ends with a number.)
    settings: String,
    /// It is prepared.
    pub prepared: bool,
}

impl Own {
    /// `tag`: random, and short enough for a name (Postgres cuts one after 63 bytes).
    pub fn new(tag: String) -> Self {
        Self { settings: format!("{tag}s"), tag, prepared: false }
    }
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
        frontend::parse(out, &own.settings, SETTINGS_SQL, &[TEXT; 11])?;
    }
    let read_only = if s.read_only { "on" } else { "off" };
    let values: [&'p str; 11] = [
        s.role,
        s.claims,
        s.sub,
        s.method,
        s.path,
        s.headers,
        s.cookies,
        timeout,
        s.search_path,
        s.work_mem,
        read_only,
    ];
    frontend::bind(out, &own.settings, values.iter().map(|v| Some(v.as_bytes())))?;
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
    frontend::query(out, if s.read_only { CLEAR_SQL } else { CLEAR_WRITTEN_SQL })
}

/// What a message of the exchange means to the caller.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing to do (a completion, a parameter status, a notice).
    Nothing,
    /// A row of the planned statement (a `DataRow` body).
    Row(Bytes),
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
    /// The `Parse` messages that were sent in A, and the types of the planned statement's parameters.
    parses: u8,
    types: &'a [u32],
    /// The planned statement's `Bind` completed.
    pub bound: bool,
    /// `ParseComplete` messages seen in A: the statements that are now prepared.
    pub parsed: u8,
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
            parses: 0,
            types: &[],
            bound: false,
            parsed: 0,
            closed: false,
            error: None,
            b_clean: true,
        }
    }

    /// The exchange that sends `statement` ([`write`]).
    pub fn of(settings_prepared: bool, statement: &Statement<'a>) -> Self {
        let parses = u8::from(!settings_prepared) + u8::from(statement.prepare);
        Self { parses, types: statement.types, ..Self::new() }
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

    pub fn on(&mut self, m: &Message) -> Result<Step, Broken> {
        let protocol = |what| Err(Broken::Protocol(WireError(what)));
        match m.tag {
            // A parameter status, a notice: anywhere.
            b'S' | b'N' => return Ok(Step::Nothing),
            b'A' => {
                let channel = wire::notification_channel(&m.body).map_err(Broken::Protocol)?;
                return Ok(if channel == b"pgrst" { Step::SchemaChanged } else { Step::Nothing });
            }
            b'E' => return self.failed(wire::server_error(&m.body).map_err(Broken::Protocol)?),
            _ => {}
        }
        match (self.stage, m.tag) {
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
            (Stage::A(1), b'D') => Ok(Step::Row(m.body.clone())),
            (Stage::A(0), b'C') => {
                self.stage = Stage::A(1);
                Ok(Step::Nothing)
            }
            (Stage::A(1), b'C') => {
                self.stage = Stage::A(2);
                let tag = m.body.strip_suffix(b"\0").unwrap_or(&m.body);
                Ok(Step::Completed(String::from_utf8_lossy(tag).into_owned()))
            }
            (Stage::A(2) | Stage::AFailed, b'Z') => {
                let status = wire::ready_status(&m.body).map_err(Broken::Protocol)?;
                self.stage = Stage::B;
                match self.error.take() {
                    Some(e) if status == b'I' => Ok(Step::Answered(Err(e))),
                    None if status == b'I' => Ok(Step::Answered(Ok(()))),
                    _ => protocol("segment A did not end idle"),
                }
            }
            (Stage::B, b'C' | b'T' | b'D') => Ok(Step::Nothing),
            (Stage::B, b'Z') => {
                let status = wire::ready_status(&m.body).map_err(Broken::Protocol)?;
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

    use bytes::{Bytes, BytesMut};

    use super::{Broken, Exchange, Own, Settings, Statement, Step, write};
    use crate::wire::{Message, Out, take};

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

    fn msg(tag: u8, body: &'static [u8]) -> Message {
        Message { tag, body: Bytes::from_static(body) }
    }

    #[test]
    fn the_exchange_is_two_segments_without_begin_or_commit() {
        let sent = |prepared, read_only, st: &Statement<'static>| {
            let own = Own { prepared, ..Own::new("t-".to_owned()) };
            let (mut out, s) = (Out::default(), Settings { read_only, ..settings() });
            write(&mut out, &own, &s, "3000ms", st, [Some(&b"7"[..])].into_iter()).unwrap();
            out.pieces().flatten().copied().collect::<BytesMut>()
        };
        let st = Statement { name: "q1", sql: "SELECT $1::int8", types: &[20], prepare: true, close: Some("q0") };
        let mut buf = sent(false, false, &st);
        let mut tags = Vec::new();
        while let Some(m) = take(&mut buf).unwrap() {
            tags.push(m.tag);
            if m.tag == b'Q' {
                let clear = "RESET ALL; CLOSE ALL; DISCARD TEMP; DISCARD SEQUENCES; SELECT pg_advisory_unlock_all(); \
                    UNLISTEN *; LISTEN pgrst\0";
                assert_eq!(&m.body[..], clear.as_bytes());
            }
            let text = String::from_utf8_lossy(&m.body).to_uppercase();
            assert!(!text.contains("BEGIN") && !text.contains("COMMIT"));
        }
        assert_eq!(tags, b"PBECPBESQ", "the statement that makes room is closed before the Parse");
        let mut again = sent(true, true, &Statement { prepare: false, close: None, ..st });
        let mut tags = Vec::new();
        while let Some(m) = take(&mut again).unwrap() {
            tags.push(m.tag);
            if m.tag == b'Q' {
                let clear = "RESET ALL; CLOSE ALL; SELECT pg_advisory_unlock_all(); UNLISTEN *; LISTEN pgrst\0";
                assert_eq!(&m.body[..], clear.as_bytes(), "a request that cannot write leaves less");
            }
        }
        assert_eq!(tags, b"BEBESQ", "what is prepared is not parsed again");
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
            msg(b'C', b"RESET\0"),
            msg(b'T', b""),
            msg(b'D', b""),
            msg(b'C', b"SELECT 1\0"),
            msg(b'C', b"UNLISTEN\0"),
            msg(b'C', b"LISTEN\0"),
            msg(b'Z', b"I"),
        ]
        .iter()
        .map(|m| x.on(m).unwrap())
        .filter(|s| *s != Step::Nothing)
        .collect();
        assert_eq!(
            steps,
            vec![
                Step::Row(Bytes::from_static(b"\0\x01\0\0\0\x01y")),
                Step::Completed("SELECT 1".to_owned()),
                Step::Answered(Ok(())),
                Step::Cleared(true),
            ]
        );
        assert_eq!(x.parsed, 2);
        assert!(x.done());
    }

    #[test]
    fn an_error_in_a_is_answered_and_b_still_clears() {
        let mut x = Exchange::new();
        x.on(&msg(b'2', b"")).unwrap();
        x.on(&msg(b'D', b"\0\0")).unwrap();
        x.on(&msg(b'C', b"SELECT 1\0")).unwrap();
        x.on(&msg(b'2', b"")).unwrap();
        x.on(&msg(b'E', b"VERROR\0C42501\0Mpermission denied\0\0")).unwrap();
        match x.on(&msg(b'Z', b"I")).unwrap() {
            Step::Answered(Err(e)) => assert_eq!(e.code, "42501"),
            other => panic!("{other:?}"),
        }
        x.on(&msg(b'C', b"RESET\0")).unwrap();
        assert_eq!(x.on(&msg(b'Z', b"I")).unwrap(), Step::Cleared(true));
    }

    #[test]
    fn an_error_is_early_until_something_stored_can_be_read() {
        const PARAMETER: &[u8] = b"VERROR\0C22P02\0Mbad\0Wunnamed portal parameter $2 = '...'\0\0";
        const PLANNING: &[u8] = b"VERROR\0C22P02\0Mbad\0WPL/pgSQL function most() line 1 at RETURN\0\0";
        const NESTED: &[u8] =
            b"VERROR\0C22P02\0Mbad\0WPL/pgSQL function f(text) line 1 at RETURN\nunnamed portal parameter $2 = '...'\0\0";
        // The settings are prepared already: Bind, row and end of them, then the statement's Parse, Bind and row.
        let (parsed, bound) = (msg(b'1', b""), msg(b'2', b""));
        let settings = [msg(b'2', b""), msg(b'D', b"\0\0"), msg(b'C', b"SELECT 1\0")];
        let of = |settings_prepared, prepare, types: &'static [u32], before: &[Message], error| {
            let statement = Statement { name: "q", sql: "", types, prepare, close: None };
            let mut x = Exchange::of(settings_prepared, &statement);
            before.iter().for_each(|m| assert_eq!(x.on(m).unwrap(), Step::Nothing));
            x.on(&msg(b'E', error)).unwrap();
            let Step::Answered(Err(e)) = x.on(&msg(b'Z', b"I")).unwrap() else { panic!("an error") };
            e.early
        };
        let after = |more: &[&Message]| settings.iter().chain(more.iter().copied()).cloned().collect::<Vec<_>>();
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
        // The settings' own Parse comes first, when they are not prepared yet.
        let first = [&[parsed.clone()][..], &settings].concat();
        assert!(of(false, true, &[], &first, PLANNING), "Parse, after the settings'");
        assert!(!of(false, false, &[], &first, PLANNING), "planning, after the settings'");
    }

    #[test]
    fn a_farewell_ends_and_a_dirty_b_is_not_clean() {
        let mut x = Exchange::new();
        match x.on(&msg(b'E', b"VFATAL\0C57P01\0Mterminating connection\0\0")) {
            Err(Broken::Ended(e)) => assert_eq!(e.code, "57P01"),
            other => panic!("{other:?}"),
        }
        let mut x = Exchange::new();
        x.on(&msg(b'E', b"VERROR\0C57014\0Mcanceled\0\0")).unwrap();
        x.on(&msg(b'Z', b"I")).unwrap();
        x.on(&msg(b'E', b"VERROR\0C25P02\0Mfailed\0\0")).unwrap();
        assert_eq!(x.on(&msg(b'Z', b"E")).unwrap(), Step::Cleared(false));
        let mut x = Exchange::new();
        assert!(x.on(&msg(b'Z', b"I")).is_err(), "A cannot end before its statements");
        let mut x = Exchange::new();
        x.on(&msg(b'C', b"SELECT 1\0")).unwrap();
        x.on(&msg(b'C', b"SELECT 1\0")).unwrap();
        assert!(x.on(&msg(b'Z', b"T")).is_err(), "A must end idle");
    }
}
