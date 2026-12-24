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
//! **Segment B** (a simple query of its own, written right behind A): `RESET ALL`, the advisory
//! locks, `UNLISTEN *`, then `LISTEN pgrst` again. It runs after an error in A too, and nothing of
//! the request waits for it. A connection whose B did not end cleanly is closed.
//!
//! Every request sets every variable, `role` and the claims included, so nothing that a function
//! left in the session with `set_config(…, false)` reaches the next caller.

use bytes::{Bytes, BytesMut};

use crate::wire::{self, Message, ServerError, WireError, frontend};

/// The settings statement's name; it is prepared once per connection.
pub const SETTINGS: &str = "oxa_settings";

/// Every variable of a request, for this transaction only.
pub const SETTINGS_SQL: &str = "SELECT set_config('role', $1, true), set_config('request.jwt.claims', $2, true), \
     set_config('request.jwt.claim.sub', $3, true), set_config('request.method', $4, true), \
     set_config('request.path', $5, true), set_config('request.headers', $6, true), \
     set_config('request.cookies', $7, true), set_config('statement_timeout', $8, true), \
     set_config('search_path', $9, true), set_config('work_mem', $10, true), \
     set_config('transaction_read_only', $11, true)";

/// Segment B: what a request may have left in the session goes.
pub const CLEAR_SQL: &str = "RESET ALL; SELECT pg_advisory_unlock_all(); UNLISTEN *; LISTEN pgrst";

const TEXT: u32 = 25;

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

/// Writes the whole exchange of a request: segment A, then segment B.
pub fn write<'p>(
    buf: &mut BytesMut,
    settings_prepared: bool,
    settings: &Settings<'_>,
    statement: &Statement<'_>,
    params: impl ExactSizeIterator<Item = Option<&'p [u8]>>,
) -> Result<(), WireError> {
    let start = buf.len();
    let result = write_inner(buf, settings_prepared, settings, statement, params);
    if result.is_err() {
        buf.truncate(start);
    }
    result
}

fn write_inner<'p>(
    buf: &mut BytesMut,
    settings_prepared: bool,
    s: &Settings<'_>,
    statement: &Statement<'_>,
    params: impl ExactSizeIterator<Item = Option<&'p [u8]>>,
) -> Result<(), WireError> {
    if !settings_prepared {
        frontend::parse(buf, SETTINGS, SETTINGS_SQL, &[TEXT; 11])?;
    }
    let timeout = format!("{}ms", s.statement_timeout_ms);
    let read_only = if s.read_only { "on" } else { "off" };
    let values: [&str; 11] = [
        s.role,
        s.claims,
        s.sub,
        s.method,
        s.path,
        s.headers,
        s.cookies,
        &timeout,
        s.search_path,
        s.work_mem,
        read_only,
    ];
    frontend::bind(buf, SETTINGS, values.iter().map(|v| Some(v.as_bytes())))?;
    frontend::execute(buf);
    if let Some(old) = statement.close {
        frontend::close_statement(buf, old)?;
    }
    if statement.prepare {
        frontend::parse(buf, statement.name, statement.sql, statement.types)?;
    }
    frontend::bind(buf, statement.name, params)?;
    frontend::execute(buf);
    frontend::sync(buf);
    frontend::query(buf, CLEAR_SQL)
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

/// Reads the messages of one exchange in order.
#[derive(Debug)]
pub struct Exchange {
    stage: Stage,
    /// `ParseComplete` messages seen in A: the statements that are now prepared.
    pub parsed: u8,
    /// `CloseComplete` seen in A: the statement that made room is gone. After an error the server
    /// skips the `Close` with the rest of the segment.
    pub closed: bool,
    error: Option<Box<ServerError>>,
    b_clean: bool,
}

impl Default for Exchange {
    fn default() -> Self {
        Self::new()
    }
}

impl Exchange {
    pub fn new() -> Self {
        Self { stage: Stage::A(0), parsed: 0, closed: false, error: None, b_clean: true }
    }

    /// Whether segment B has ended.
    pub fn done(&self) -> bool {
        self.stage == Stage::Done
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
            b'E' => {
                let e = Box::new(wire::server_error(&m.body).map_err(Broken::Protocol)?);
                if e.is_fatal() {
                    return Err(Broken::Ended(e));
                }
                match self.stage {
                    Stage::A(_) => {
                        self.error = Some(e);
                        self.stage = Stage::AFailed;
                    }
                    Stage::B => self.b_clean = false,
                    Stage::AFailed | Stage::Done => return protocol("an error out of turn"),
                }
                return Ok(Step::Nothing);
            }
            _ => {}
        }
        match (self.stage, m.tag) {
            (Stage::A(_), b'1') => {
                self.parsed += 1;
                Ok(Step::Nothing)
            }
            (Stage::A(_), b'2') => Ok(Step::Nothing),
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

    use super::{Broken, Exchange, Settings, Statement, Step, write};
    use crate::wire::{Message, take};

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
        let mut buf = BytesMut::new();
        let st = Statement { name: "q1", sql: "SELECT $1::int8", types: &[20], prepare: true, close: Some("q0") };
        write(&mut buf, false, &settings(), &st, [Some(&b"7"[..])].into_iter()).unwrap();
        let mut tags = Vec::new();
        while let Some(m) = take(&mut buf).unwrap() {
            tags.push(m.tag);
            if m.tag == b'Q' {
                assert_eq!(&m.body[..], b"RESET ALL; SELECT pg_advisory_unlock_all(); UNLISTEN *; LISTEN pgrst\0");
            }
            let text = String::from_utf8_lossy(&m.body).to_uppercase();
            assert!(!text.contains("BEGIN") && !text.contains("COMMIT"));
        }
        assert_eq!(tags, b"PBECPBESQ", "the statement that makes room is closed before the Parse");
        let mut again = BytesMut::new();
        let st = Statement { prepare: false, close: None, ..st };
        write(&mut again, true, &settings(), &st, [Some(&b"7"[..])].into_iter()).unwrap();
        let mut tags = Vec::new();
        while let Some(m) = take(&mut again).unwrap() {
            tags.push(m.tag);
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
