//! The Postgres wire protocol (3.0) as the Data API speaks it to a DB router: the few frontend
//! messages it sends, and the framing and fields of what comes back. Pure code: bytes in a buffer,
//! no I/O.
//!
//! What a server says has no length that this service chose: a function can raise an error or a notice
//! of any size. So a message is looked at before it is there ([`head`]), only small ones are taken
//! whole, and an error keeps the beginning of each of its fields ([`Fields`]).
//!
//! Why our own and not the backend's `db/pgwire.rs`: that one collects rows as text into memory
//! for the console; here a row's JSON goes on to the client as the bytes Postgres sent, and the
//! whole exchange of a request is written before anything is read. What both need, the framing,
//! is a few lines.

use bytes::{Buf, BufMut, Bytes, BytesMut};

/// The largest message taken whole. Rows, errors and what nobody asked for may be longer
/// ([`crate::conn`]); nothing else ever is.
pub const MAX_MESSAGE: usize = 64 << 10;
/// The most of one field of an error that is kept; what is longer ends with "…".
pub const FIELD_MAX: usize = 8 << 10;

/// What cannot be written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError(pub &'static str);

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for WireError {}

/// Messages on their way to the server. A long text is not copied among the others: it stays where it is
/// and is sent from there.
#[derive(Default)]
pub struct Out<'a> {
    near: BytesMut,
    /// The long texts, each with the place in `near` where it comes.
    far: Vec<(usize, &'a [u8])>,
}

/// A text up to this size is always copied: a piece of its own costs more than the copy.
const COPIED: usize = 1 << 10;
/// Longer ones, up to this size (a TLS record), only while all of it is less than [`NEAR_MAX`].
const RECORD: usize = 16 << 10;
/// The size past which a buffer of messages is not kept for the next.
pub const NEAR_MAX: usize = 64 << 10;

impl<'a> Out<'a> {
    /// On top of a buffer that was used before.
    pub fn new(near: BytesMut) -> Self {
        Self { near, far: Vec::new() }
    }

    fn text(&mut self, text: &'a [u8]) {
        if text.len() <= COPIED || (text.len() <= RECORD && self.near.len() + text.len() <= NEAR_MAX) {
            self.near.put_slice(text);
        } else {
            self.far.push((self.near.len(), text));
        }
    }

    /// Messages that were written before.
    pub fn written(&mut self, messages: &[u8]) {
        self.near.put_slice(messages);
    }

    /// Bytes in all.
    fn len(&self) -> usize {
        self.near.len() + self.far.iter().map(|(_, t)| t.len()).sum::<usize>()
    }

    /// The pieces in the order they are sent.
    pub fn pieces(&self) -> impl Iterator<Item = &[u8]> {
        let mut from = 0;
        let far = self.far.iter().flat_map(move |&(at, text)| {
            let near = &self.near[from..at];
            from = at;
            [near, text]
        });
        let last = self.far.last().map_or(0, |&(at, _)| at);
        far.chain(std::iter::once(&self.near[last..])).filter(|p| !p.is_empty())
    }

    /// The buffer again, empty; a large one is let go.
    pub fn into_buffer(self) -> BytesMut {
        let mut near = self.near;
        near.clear();
        if near.capacity() > NEAR_MAX { BytesMut::new() } else { near }
    }
}

/// Frontend messages. A name or SQL text with a NUL byte is refused: it would end the string early
/// and the rest would be read as the next field.
pub mod frontend {
    use super::{BufMut, BytesMut, Out, WireError};

    const NUL: WireError = WireError("a NUL byte in a name or statement");

    fn cstr<'a>(buf: &mut Out<'a>, s: &'a str) -> Result<(), WireError> {
        if s.as_bytes().contains(&0) {
            return Err(NUL);
        }
        buf.text(s.as_bytes());
        buf.near.put_u8(0);
        Ok(())
    }

    /// A statement's name: short, so it is always copied.
    fn name(buf: &mut Out<'_>, s: &str) -> Result<(), WireError> {
        if s.as_bytes().contains(&0) {
            return Err(NUL);
        }
        buf.near.put_slice(s.as_bytes());
        buf.near.put_u8(0);
        Ok(())
    }

    /// Writes `tag`, a length placeholder, the body, then the length.
    fn message<'a>(
        buf: &mut Out<'a>,
        tag: Option<u8>,
        body: impl FnOnce(&mut Out<'a>) -> Result<(), WireError>,
    ) -> Result<(), WireError> {
        let (near, far, before) = (buf.near.len(), buf.far.len(), buf.len());
        if let Some(tag) = tag {
            buf.near.put_u8(tag);
        }
        let at = buf.near.len();
        buf.near.put_i32(0);
        let written = body(buf).and_then(|()| {
            i32::try_from(buf.len() - before - usize::from(tag.is_some())).map_err(|_| WireError("a message too large"))
        });
        match written {
            Ok(len) => {
                buf.near[at..at + 4].copy_from_slice(&len.to_be_bytes());
                Ok(())
            }
            Err(e) => {
                buf.near.truncate(near);
                buf.far.truncate(far);
                Err(e)
            }
        }
    }

    /// `StartupMessage`, protocol 3.0.
    pub fn startup<'a>(buf: &mut Out<'a>, params: &[(&'a str, &'a str)]) -> Result<(), WireError> {
        message(buf, None, |b| {
            b.near.put_i32(196_608);
            for &(k, v) in params {
                cstr(b, k)?;
                cstr(b, v)?;
            }
            b.near.put_u8(0);
            Ok(())
        })
    }

    /// `Parse` of a named statement with its parameters' types.
    pub fn parse<'a>(buf: &mut Out<'a>, statement: &str, sql: &'a str, types: &[u32]) -> Result<(), WireError> {
        let n = i16::try_from(types.len()).map_err(|_| WireError("too many parameters"))?;
        message(buf, Some(b'P'), |b| {
            name(b, statement)?;
            cstr(b, sql)?;
            b.near.put_i16(n);
            for t in types {
                b.near.put_u32(*t);
            }
            Ok(())
        })
    }

    /// `Bind` of the unnamed portal to `statement`: every parameter and every result column in text.
    /// `None` is SQL null.
    pub fn bind<'a>(
        buf: &mut Out<'a>,
        statement: &str,
        params: impl ExactSizeIterator<Item = Option<&'a [u8]>>,
    ) -> Result<(), WireError> {
        let n = i16::try_from(params.len()).map_err(|_| WireError("too many parameters"))?;
        message(buf, Some(b'B'), |b| {
            b.near.put_u8(0);
            name(b, statement)?;
            b.near.put_i16(0);
            b.near.put_i16(n);
            for p in params {
                match p {
                    None => b.near.put_i32(-1),
                    Some(v) => {
                        b.near.put_i32(i32::try_from(v.len()).map_err(|_| WireError("a parameter too large"))?);
                        b.text(v);
                    }
                }
            }
            b.near.put_i16(0);
            Ok(())
        })
    }

    /// `Execute` of the unnamed portal, all rows.
    pub fn execute(buf: &mut Out<'_>) {
        buf.near.put_slice(&[b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0]);
    }

    /// `Sync`: the end of an implicit transaction, and of a segment that an error skips to.
    pub fn sync(buf: &mut Out<'_>) {
        buf.near.put_slice(&[b'S', 0, 0, 0, 4]);
    }

    /// `Query` (the simple protocol).
    pub fn query<'a>(buf: &mut Out<'a>, sql: &'a str) -> Result<(), WireError> {
        message(buf, Some(b'Q'), |b| cstr(b, sql))
    }

    /// `Close` of a statement; the unnamed one has an empty name.
    pub fn close_statement(buf: &mut Out<'_>, statement: &str) -> Result<(), WireError> {
        message(buf, Some(b'C'), |b| {
            b.near.put_u8(b'S');
            name(b, statement)
        })
    }

    /// `CancelRequest` with the key a `BackendKeyData` gave (its body: process id and secret), all that is
    /// said on a connection of its own.
    pub fn cancel_request(key: &[u8]) -> Result<BytesMut, WireError> {
        let mut buf = Out::default();
        message(&mut buf, None, |b| {
            b.near.put_i32(80_877_102);
            b.near.put_slice(key);
            Ok(())
        })?;
        Ok(buf.near)
    }

    /// `Terminate`.
    pub fn terminate(buf: &mut Out<'_>) {
        buf.near.put_slice(&[b'X', 0, 0, 0, 4]);
    }
}

/// One backend message: its tag and its body (without the length).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub tag: u8,
    pub body: Bytes,
}

/// What stands in front of a message's body: the tag and the length.
pub const HEAD: usize = 5;

/// The tag of the message at the front of `buf` and the length of its body, which need not be there yet;
/// `None` while they are not there themselves.
pub fn head(buf: &[u8]) -> Result<Option<(u8, usize)>, WireError> {
    let [tag, a, b, c, d, ..] = *buf else { return Ok(None) };
    let Ok(len) = usize::try_from(i32::from_be_bytes([a, b, c, d])) else {
        return Err(WireError("a negative message length"));
    };
    match len.checked_sub(4) {
        Some(body) => Ok(Some((tag, body))),
        None => Err(WireError("a message length below 4")),
    }
}

/// Takes one whole message from the front of `buf`; `None` while it is not all there.
pub fn take(buf: &mut BytesMut) -> Result<Option<Message>, WireError> {
    let Some((tag, len)) = head(buf)? else { return Ok(None) };
    if len > MAX_MESSAGE {
        return Err(WireError("a message larger than the limit"));
    }
    if buf.len() < HEAD + len {
        // The rest of it will fit without a second allocation.
        buf.reserve(HEAD + len - buf.len());
        return Ok(None);
    }
    let mut whole = buf.split_to(HEAD + len);
    whole.advance(HEAD);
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
    /// Where it came up: the innermost place first, a line each.
    pub context: Option<String>,
    /// What a constraint's error names.
    pub table: Option<String>,
    pub column: Option<String>,
    pub data_type: Option<String>,
    pub constraint: Option<String>,
    /// It came before anything stored was read, so it can quote only the request and the schema's names
    /// ([`crate::pipeline::Exchange`] knows).
    pub early: bool,
}

impl ServerError {
    /// A severity that ends the connection.
    pub fn is_fatal(&self) -> bool {
        self.severity == "FATAL" || self.severity == "PANIC"
    }

    /// The parameter (from 0) that could not be read, if the error came up in reading it and not in a function
    /// that ran meanwhile: that one's line would stand first.
    pub fn parameter(&self) -> Option<usize> {
        let number = self.context.as_deref()?.strip_prefix("unnamed portal parameter $")?;
        number.split(|c: char| !c.is_ascii_digit()).next()?.parse::<usize>().ok()?.checked_sub(1)
    }
}

/// Reads an `ErrorResponse` or `NoticeResponse` body.
pub fn server_error(body: &[u8]) -> Result<ServerError, WireError> {
    let mut fields = Fields::default();
    fields.read(body);
    fields.end()
}

/// The fields of an error, read as its body comes, in pieces of any size: at most [`FIELD_MAX`] bytes of
/// each are kept.
#[derive(Debug, Default)]
pub struct Fields {
    error: ServerError,
    /// The severity in the server's language, for a server that sends no other.
    localized: String,
    /// The field under way: its code, what is kept of it, and whether it had more.
    field: Option<u8>,
    value: Vec<u8>,
    cut: bool,
    ended: bool,
}

impl Fields {
    pub fn read(&mut self, mut piece: &[u8]) {
        while !self.ended && !piece.is_empty() {
            let Some(field) = self.field else {
                self.field = Some(piece[0]).filter(|f| *f != 0);
                self.ended = self.field.is_none();
                piece = &piece[1..];
                continue;
            };
            let end = piece.iter().position(|&b| b == 0);
            let text = &piece[..end.unwrap_or(piece.len())];
            let kept = text.len().min(FIELD_MAX - self.value.len());
            self.value.extend_from_slice(&text[..kept]);
            self.cut |= kept < text.len();
            piece = &piece[end.map_or(piece.len(), |e| e + 1)..];
            if end.is_some() {
                let value = self.text();
                self.field = None;
                let e = &mut self.error;
                match field {
                    b'V' => e.severity = value,
                    b'S' => self.localized = value,
                    b'C' => e.code = value,
                    b'M' => e.message = value,
                    b'D' => e.detail = Some(value),
                    b'H' => e.hint = Some(value),
                    b'W' => e.context = Some(value),
                    b't' => e.table = Some(value),
                    b'c' => e.column = Some(value),
                    b'd' => e.data_type = Some(value),
                    b'n' => e.constraint = Some(value),
                    _ => {}
                }
            }
        }
    }

    /// The value that ended, and nothing kept for the next.
    fn text(&mut self) -> String {
        let mut value = std::mem::take(&mut self.value);
        let cut = std::mem::take(&mut self.cut);
        if cut
            && let Err(e) = std::str::from_utf8(&value)
            && e.error_len().is_none()
        {
            // It was cut within a character.
            value.truncate(e.valid_up_to());
        }
        let mut text = String::from_utf8_lossy(&value).into_owned();
        if cut {
            text.push('\u{2026}');
        }
        text
    }

    /// The error, once all of its body was read.
    pub fn end(mut self) -> Result<ServerError, WireError> {
        if !self.ended {
            return Err(WireError("an error without its end"));
        }
        if self.error.severity.is_empty() {
            self.error.severity = self.localized;
        }
        Ok(self.error)
    }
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

    use super::{FIELD_MAX, Fields, NEAR_MAX, Out, RECORD, data_row, frontend, server_error, take};

    fn sent(out: &Out<'_>) -> Vec<u8> {
        out.pieces().flatten().copied().collect()
    }

    #[test]
    fn messages_are_framed_and_a_nul_is_refused() {
        let mut out = Out::default();
        frontend::query(&mut out, "SELECT 1").unwrap();
        assert_eq!(sent(&out), b"Q\0\0\0\x0dSELECT 1\0");
        let before = out.len();
        let long = "x".repeat(RECORD + 1);
        assert!(frontend::query(&mut out, "SELECT 1\0; DROP TABLE t").is_err());
        assert!(frontend::parse(&mut out, "a\0b", "SELECT 1", &[]).is_err());
        assert!(frontend::startup(&mut out, &[(&long, "a\0b")]).is_err());
        assert_eq!(out.len(), before, "nothing of a refused message stays");
        frontend::sync(&mut out);
        frontend::execute(&mut out);
        assert_eq!(&sent(&out)[before..], b"S\0\0\0\x04E\0\0\0\x09\0\0\0\0\0");
    }

    #[test]
    fn bind_writes_nulls_and_values() {
        let mut out = Out::default();
        frontend::bind(&mut out, "s1", [Some(&b"ab"[..]), None].into_iter()).unwrap();
        assert_eq!(sent(&out), b"B\0\0\0\x18\0s1\0\0\0\0\x02\0\0\0\x02ab\xff\xff\xff\xff\0\0");
    }

    #[test]
    fn a_long_text_is_sent_from_where_it_is() {
        let texts: Vec<Vec<u8>> = [10, 2000, RECORD, RECORD + 1, 100_000, 3].map(|n| vec![b'v'; n]).into();
        let mut out = Out::default();
        frontend::sync(&mut out);
        frontend::bind(&mut out, "s", texts.iter().map(|t| Some(&t[..]))).unwrap();
        frontend::sync(&mut out);
        let far: Vec<&[u8]> = out.far.iter().map(|f| f.1).collect();
        assert_eq!(far, [&texts[3][..], &texts[4][..]], "only these are not copied");
        // The same messages as from a buffer that holds all of it.
        let whole = sent(&out);
        let mut buf = BytesMut::from(&whole[5..]);
        let (tag, len) = super::head(&buf).unwrap().unwrap();
        assert_eq!((tag, len), (b'B', whole.len() - 15));
        let mut at = 5 + 1 + 2 + 2 + 2;
        for t in &texts {
            assert_eq!(&buf[at..at + 4], u32::try_from(t.len()).unwrap().to_be_bytes());
            assert_eq!(&buf[at + 4..at + 4 + t.len()], &t[..]);
            at += 4 + t.len();
        }
        assert_eq!(&buf.split_off(at + 2)[..], b"S\0\0\0\x04");
        // Many of a middling size are copied only up to a size in all, and a large buffer is not kept.
        let texts = vec![vec![b'v'; RECORD]; 40];
        let mut out = Out::new(out.into_buffer());
        frontend::bind(&mut out, "s", texts.iter().map(|t| Some(&t[..]))).unwrap();
        assert!(out.near.len() <= NEAR_MAX + 400 && out.far.len() > 30, "{} {}", out.near.len(), out.far.len());
        assert_eq!(sent(&out).len(), out.len());
        let few = Out::new(BytesMut::with_capacity(4096)).into_buffer();
        assert!(few.capacity() >= 4096, "a small one is used again");
        assert_eq!(Out::new(BytesMut::with_capacity(NEAR_MAX + 1)).into_buffer().capacity(), 0);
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
        assert!(server_error(b"C42501\0").is_err());
    }

    #[test]
    fn an_error_is_read_in_any_pieces_and_its_fields_are_cut() {
        let long = "\u{e9}".repeat(FIELD_MAX);
        let body = format!("SFEHLER\0C42501\0M{long}\0Dshort\0H{}\0\0", "h".repeat(FIELD_MAX));
        let whole = server_error(body.as_bytes()).unwrap();
        assert_eq!((whole.severity.as_str(), whole.code.as_str()), ("FEHLER", "42501"));
        assert_eq!(whole.detail.as_deref(), Some("short"));
        assert_eq!(whole.hint.map(|h| h.len()), Some(FIELD_MAX), "as long as may be: whole");
        assert_eq!(whole.message, format!("{}\u{2026}", "\u{e9}".repeat(FIELD_MAX / 2)));
        // An odd number of bytes in front: the cut falls within a character.
        let odd = server_error(format!("Mx{long}\0\0").as_bytes()).unwrap().message;
        assert_eq!(odd, format!("x{}\u{2026}", "\u{e9}".repeat(FIELD_MAX / 2 - 1)));
        for size in [1, 2, 3, 1000, 8192] {
            let mut fields = Fields::default();
            body.as_bytes().chunks(size).for_each(|c| fields.read(c));
            assert_eq!(fields.end().unwrap(), server_error(body.as_bytes()).unwrap(), "{size} at a time");
        }
    }
}
