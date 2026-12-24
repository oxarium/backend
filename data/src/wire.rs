//! The Postgres wire protocol (3.0) as the Data API speaks it to a DB router: the few frontend
//! messages it sends, and the framing and fields of what comes back. Pure code: bytes in a buffer,
//! no I/O.
//!
//! Why our own and not the backend's `db/pgwire.rs`: that one collects rows as text into memory
//! for the console; here a row's JSON goes on to the client as the bytes Postgres sent, and the
//! whole exchange of a request is written before anything is read. What both need, the framing,
//! is a few lines.

use bytes::{Buf, BufMut, Bytes, BytesMut};

/// The largest message taken from a server. A row larger than the answer's limit (8 MiB) never
/// comes, because the plan checks a row's size before it builds it.
pub const MAX_MESSAGE: usize = 16 << 20;

/// What cannot be written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub &'static str);

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for WireError {}

/// Frontend messages. A name or SQL text with a NUL byte is refused: it would end the string early
/// and the rest would be read as the next field.
pub mod frontend {
    use super::{BufMut, BytesMut, WireError};

    fn cstr(buf: &mut BytesMut, s: &str) -> Result<(), WireError> {
        if s.as_bytes().contains(&0) {
            return Err(WireError("a NUL byte in a name or statement"));
        }
        buf.put_slice(s.as_bytes());
        buf.put_u8(0);
        Ok(())
    }

    /// Writes `tag`, a length placeholder, the body, then the length.
    fn message(
        buf: &mut BytesMut,
        tag: Option<u8>,
        body: impl FnOnce(&mut BytesMut) -> Result<(), WireError>,
    ) -> Result<(), WireError> {
        let start = buf.len();
        if let Some(tag) = tag {
            buf.put_u8(tag);
        }
        let at = buf.len();
        buf.put_i32(0);
        if let Err(e) = body(buf) {
            buf.truncate(start);
            return Err(e);
        }
        let Ok(len) = i32::try_from(buf.len() - at) else {
            buf.truncate(start);
            return Err(WireError("a message too large"));
        };
        buf[at..at + 4].copy_from_slice(&len.to_be_bytes());
        Ok(())
    }

    /// `StartupMessage`, protocol 3.0.
    pub fn startup(buf: &mut BytesMut, params: &[(&str, &str)]) -> Result<(), WireError> {
        message(buf, None, |b| {
            b.put_i32(196_608);
            for (k, v) in params {
                cstr(b, k)?;
                cstr(b, v)?;
            }
            b.put_u8(0);
            Ok(())
        })
    }

    /// `Parse` of a named statement with its parameters' types.
    pub fn parse(buf: &mut BytesMut, name: &str, sql: &str, types: &[u32]) -> Result<(), WireError> {
        let n = i16::try_from(types.len()).map_err(|_| WireError("too many parameters"))?;
        message(buf, Some(b'P'), |b| {
            cstr(b, name)?;
            cstr(b, sql)?;
            b.put_i16(n);
            for t in types {
                b.put_u32(*t);
            }
            Ok(())
        })
    }

    /// `Bind` of the unnamed portal to `statement`: every parameter and every result column in text.
    /// `None` is SQL null.
    pub fn bind<'a>(
        buf: &mut BytesMut,
        statement: &str,
        params: impl ExactSizeIterator<Item = Option<&'a [u8]>>,
    ) -> Result<(), WireError> {
        let n = i16::try_from(params.len()).map_err(|_| WireError("too many parameters"))?;
        message(buf, Some(b'B'), |b| {
            b.put_u8(0);
            cstr(b, statement)?;
            b.put_i16(0);
            b.put_i16(n);
            for p in params {
                match p {
                    None => b.put_i32(-1),
                    Some(v) => {
                        b.put_i32(i32::try_from(v.len()).map_err(|_| WireError("a parameter too large"))?);
                        b.put_slice(v);
                    }
                }
            }
            b.put_i16(0);
            Ok(())
        })
    }

    /// `Execute` of the unnamed portal, all rows.
    pub fn execute(buf: &mut BytesMut) {
        buf.put_slice(&[b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0]);
    }

    /// `Sync`: the end of an implicit transaction, and of a segment that an error skips to.
    pub fn sync(buf: &mut BytesMut) {
        buf.put_slice(&[b'S', 0, 0, 0, 4]);
    }

    /// `Query` (the simple protocol).
    pub fn query(buf: &mut BytesMut, sql: &str) -> Result<(), WireError> {
        message(buf, Some(b'Q'), |b| cstr(b, sql))
    }

    /// `Close` of a named statement.
    pub fn close_statement(buf: &mut BytesMut, name: &str) -> Result<(), WireError> {
        message(buf, Some(b'C'), |b| {
            b.put_u8(b'S');
            cstr(b, name)
        })
    }

    /// `CancelRequest` with the key a `BackendKeyData` gave (its body: process id and secret).
    pub fn cancel_request(buf: &mut BytesMut, key: &[u8]) -> Result<(), WireError> {
        message(buf, None, |b| {
            b.put_i32(80_877_102);
            b.put_slice(key);
            Ok(())
        })
    }

    /// `Terminate`.
    pub fn terminate(buf: &mut BytesMut) {
        buf.put_slice(&[b'X', 0, 0, 0, 4]);
    }
}

/// One backend message: its tag and its body (without the length).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub tag: u8,
    pub body: Bytes,
}

/// Takes one whole message from the front of `buf`; `None` while it is not all there.
pub fn take(buf: &mut BytesMut) -> Result<Option<Message>, WireError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let tag = buf[0];
    let len = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let Ok(len) = usize::try_from(len) else { return Err(WireError("a negative message length")) };
    if len < 4 {
        return Err(WireError("a message length below 4"));
    }
    if len > MAX_MESSAGE {
        return Err(WireError("a message larger than the limit"));
    }
    if buf.len() < 1 + len {
        // The rest of it will fit without a second allocation.
        buf.reserve(1 + len - buf.len());
        return Ok(None);
    }
    let mut whole = buf.split_to(1 + len);
    whole.advance(5);
    Ok(Some(Message { tag, body: whole.freeze() }))
}

/// The fields of an `ErrorResponse` or a `NoticeResponse` that are used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerError {
    /// The severity, not localized (`V`): `ERROR`, `FATAL`, `PANIC`.
    pub severity: String,
    pub code: String,
    pub message: String,
    pub detail: Option<String>,
    pub hint: Option<String>,
    pub constraint: Option<String>,
}

impl ServerError {
    /// A severity that ends the connection.
    pub fn is_fatal(&self) -> bool {
        self.severity == "FATAL" || self.severity == "PANIC"
    }
}

/// Reads an `ErrorResponse` or `NoticeResponse` body.
pub fn server_error(body: &[u8]) -> Result<ServerError, WireError> {
    let mut e = ServerError::default();
    let mut rest = body;
    let mut localized = None;
    loop {
        let Some((&field, tail)) = rest.split_first() else { return Err(WireError("an error without its end")) };
        if field == 0 {
            break;
        }
        let Some(end) = tail.iter().position(|&b| b == 0) else { return Err(WireError("an unterminated field")) };
        let value = String::from_utf8_lossy(&tail[..end]).into_owned();
        rest = &tail[end + 1..];
        match field {
            b'V' => e.severity = value,
            b'S' => localized = Some(value),
            b'C' => e.code = value,
            b'M' => e.message = value,
            b'D' => e.detail = Some(value),
            b'H' => e.hint = Some(value),
            b'n' => e.constraint = Some(value),
            _ => {}
        }
    }
    if e.severity.is_empty() {
        e.severity = localized.unwrap_or_default();
    }
    Ok(e)
}

/// The transaction status of a `ReadyForQuery`: `I` idle, `T` in a transaction, `E` in a failed
/// one.
pub fn ready_status(body: &[u8]) -> Result<u8, WireError> {
    match body {
        [s @ (b'I' | b'T' | b'E')] => Ok(*s),
        _ => Err(WireError("a ReadyForQuery with an unknown status")),
    }
}

/// The code of an `Authentication` message (0: ok).
pub fn auth_code(body: &[u8]) -> Result<i32, WireError> {
    match body {
        [a, b, c, d, ..] => Ok(i32::from_be_bytes([*a, *b, *c, *d])),
        _ => Err(WireError("a short Authentication message")),
    }
}

/// A `DataRow`'s values, as slices of its body (`None`: null).
pub fn data_row(body: &Bytes) -> Result<Vec<Option<Bytes>>, WireError> {
    let mut b = body.clone();
    if b.remaining() < 2 {
        return Err(WireError("a short DataRow"));
    }
    let n = b.get_i16();
    let n = usize::try_from(n).map_err(|_| WireError("a negative column count"))?;
    let mut values = Vec::with_capacity(n);
    for _ in 0..n {
        if b.remaining() < 4 {
            return Err(WireError("a DataRow cut short"));
        }
        let len = b.get_i32();
        if len < 0 {
            values.push(None);
            continue;
        }
        let len = len as usize;
        if b.remaining() < len {
            return Err(WireError("a DataRow value cut short"));
        }
        values.push(Some(b.split_to(len)));
    }
    Ok(values)
}

/// The channel of a `NotificationResponse`.
pub fn notification_channel(body: &[u8]) -> Result<&[u8], WireError> {
    let rest = body.get(4..).ok_or(WireError("a short NotificationResponse"))?;
    let end = rest.iter().position(|&b| b == 0).ok_or(WireError("an unterminated channel"))?;
    Ok(&rest[..end])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use bytes::{BufMut, BytesMut};

    use super::{data_row, frontend, server_error, take};

    #[test]
    fn messages_are_framed_and_a_nul_is_refused() {
        let mut buf = BytesMut::new();
        frontend::query(&mut buf, "SELECT 1").unwrap();
        assert_eq!(&buf[..], b"Q\0\0\0\x0dSELECT 1\0");
        let before = buf.len();
        assert!(frontend::query(&mut buf, "SELECT 1\0; DROP TABLE t").is_err());
        assert!(frontend::parse(&mut buf, "a\0b", "SELECT 1", &[]).is_err());
        assert_eq!(buf.len(), before, "nothing of a refused message stays");
        frontend::sync(&mut buf);
        frontend::execute(&mut buf);
        assert_eq!(&buf[before..], b"S\0\0\0\x04E\0\0\0\x09\0\0\0\0\0");
    }

    #[test]
    fn bind_writes_nulls_and_values() {
        let mut buf = BytesMut::new();
        frontend::bind(&mut buf, "s1", [Some(&b"ab"[..]), None].into_iter()).unwrap();
        assert_eq!(&buf[..], b"B\0\0\0\x18\0s1\0\0\0\0\x02\0\0\0\x02ab\xff\xff\xff\xff\0\0");
    }

    #[test]
    fn whole_messages_are_taken_and_parts_wait() {
        let mut buf = BytesMut::new();
        buf.put_slice(b"Z\0\0\0\x05IC\0\0\0");
        let m = take(&mut buf).unwrap().unwrap();
        assert_eq!((m.tag, &m.body[..]), (b'Z', &b"I"[..]));
        assert!(take(&mut buf).unwrap().is_none());
        buf.put_slice(b"\x0dSELECT 1\0");
        let m = take(&mut buf).unwrap().unwrap();
        assert_eq!((m.tag, &m.body[..]), (b'C', &b"SELECT 1\0"[..]));
        let mut bad = BytesMut::from(&b"D\x7f\0\0\0"[..]);
        assert!(take(&mut bad).is_err(), "a length past the limit");
        let mut bad = BytesMut::from(&b"D\0\0\0\x02"[..]);
        assert!(take(&mut bad).is_err(), "a length below 4");
    }

    #[test]
    fn rows_and_errors_are_read() {
        let body = bytes::Bytes::from_static(b"\0\x02\0\0\0\x01x\xff\xff\xff\xff");
        let row = data_row(&body).unwrap();
        assert_eq!(row, vec![Some(bytes::Bytes::from_static(b"x")), None]);
        assert!(data_row(&bytes::Bytes::from_static(b"\0\x01\0\0\0\x05ab")).is_err());
        let e = server_error(b"SERROR\0VERROR\0C42501\0Mpermission denied\0\0").unwrap();
        assert_eq!((e.severity.as_str(), e.code.as_str(), e.message.as_str()), ("ERROR", "42501", "permission denied"));
        assert!(!e.is_fatal());
        assert!(server_error(b"C42501").is_err());
    }
}
