//! A connection to the database through a DB router's `data` listener: startup, then exchanges
//! ([`crate::pipeline`]), one at a time.
//!
//! The router logs it in upstream; `oxa-data` holds no password, so any authentication request
//! but "ok" ends the connection.
//!
//! The read buffer holds small messages. A larger one is looked at by its tag and length first: a row of the
//! answer is charged and then read into a buffer of its own, an error is read for the beginnings of its
//! fields, and what the answer does not need (a notice, a setting that changed) is read and dropped.

use std::future::poll_fn;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use data_encoding::BASE64URL_NOPAD;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::Receive;
use crate::budget::{Charge, PART, Patience, Room};
use crate::pipeline::{self, Broken, Exchange, Own, Read, Settings, Statement, Step};
use crate::wire::{self, Fields, Message, Out, ServerError, WireError, frontend};

#[derive(Debug)]
pub enum ConnError {
    Io(std::io::Error),
    Wire(WireError),
    /// The server refused or ended the connection.
    Server(Box<ServerError>),
    /// The other side asked for a password: never ours to give.
    AuthAsked,
    /// The handshake failed (also: not a DB router's certificate).
    Tls(std::io::Error),
    Timeout,
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "i/o: {e}"),
            Self::Wire(e) => write!(f, "protocol: {e}"),
            Self::Server(e) => write!(f, "{} ({})", e.message, e.code),
            Self::AuthAsked => f.write_str("the server asked for a password"),
            Self::Tls(e) => write!(f, "tls: {e}"),
            Self::Timeout => f.write_str("timed out"),
        }
    }
}

impl std::error::Error for ConnError {}

impl From<std::io::Error> for ConnError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<WireError> for ConnError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}

impl From<Broken> for ConnError {
    fn from(b: Broken) -> Self {
        match b {
            Broken::Ended(e) => Self::Server(e),
            Broken::Protocol(e) => Self::Wire(e),
        }
    }
}

/// What one exchange gave, all of it in memory (tests and small answers; the server streams).
#[derive(Debug)]
pub struct Outcome {
    /// The planned statement's rows (`DataRow` bodies).
    pub rows: Vec<Bytes>,
    pub tag: Option<String>,
    pub answered: Result<(), Box<ServerError>>,
    /// Segment B ended cleanly: the connection may serve again.
    pub clean: bool,
    pub schema_changed: bool,
    /// The planned statement's `Parse` completed (it was sent and is prepared now).
    pub parsed: bool,
    /// Its `Bind` completed: an error that came after it is the statement's own.
    pub bound: bool,
    /// The `Close` sent in front of it completed.
    pub closed: bool,
    /// What the rows hold in the budget of bytes (when they were charged).
    pub charge: Charge,
    /// The rows were read and dropped.
    pub dropped: Option<Dropped>,
    /// So many of them that the rest was left: the statement still runs, and the connection is of no use.
    pub left: bool,
}

/// What came of one of many reads ([`Conn::reads`]).
#[derive(Debug)]
pub enum Answer {
    /// Its rows (`DataRow` bodies).
    Rows(Vec<Bytes>),
    Refused(Box<ServerError>),
    /// There was no room for its rows.
    Dropped,
}

/// What came of many reads.
#[derive(Debug)]
pub struct Reads {
    pub answers: Vec<Answer>,
    /// What the rows hold in the budget of bytes.
    pub charge: Charge,
    /// The connection may serve again.
    pub clean: bool,
    pub schema_changed: bool,
}

/// Why an answer's rows are not here though its statement ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// No room in the budget in time.
    NoRoom,
    /// More of them than [`Room::max`].
    TooLarge,
}

/// A row up to this size stays a piece of the read buffer. A longer one is copied out of it, because a piece
/// keeps the whole buffer: a page of rows of 3 KiB would hold a third more than it is charged for.
const SHARED: usize = 1 << 10;

/// What a read still sends after its rows are dropped is read to the end up to this much, which costs less than
/// another connection. Past it the statement is given up.
const DROPPED_MAX: usize = 8 << 20;

/// The rows of an exchange as they arrive, charged and counted.
#[derive(Default)]
struct Rows<'a> {
    rows: Vec<Bytes>,
    /// None: neither charged nor counted (tests).
    room: Option<(Patience<'a>, usize)>,
    charge: Charge,
    uncharged: usize,
    dropped: Option<Dropped>,
    /// How many bytes were not taken.
    past: usize,
}

impl Rows<'_> {
    /// Takes a row of `len` bytes if no charge is due for it: several small ones are charged together.
    fn takes(&mut self, len: usize) -> bool {
        let Some((_, left)) = &mut self.room else { return true };
        let uncharged = self.uncharged + len + size_of::<Bytes>();
        if self.dropped.is_some() || len > *left || uncharged >= PART {
            return false;
        }
        *left -= len;
        self.uncharged = uncharged;
        true
    }

    /// Takes a row that [`Self::takes`] did not, if there is room for it. `here`: it was read already.
    async fn charges(&mut self, len: usize, here: bool) -> bool {
        let Some((room, left)) = &mut self.room else { return true };
        if self.dropped.is_some() {
            self.past += len;
            return false;
        }
        let holds = self.uncharged + if here { len } else { 0 };
        self.uncharged += len + size_of::<Bytes>();
        let why = if len > *left {
            Dropped::TooLarge
        } else if let Some(charge) = room.charge(self.uncharged, holds).await {
            *left -= len;
            self.charge.merge(charge);
            self.uncharged = 0;
            return true;
        } else {
            Dropped::NoRoom
        };
        self.dropped = Some(why);
        self.past = len;
        self.rows = Vec::new();
        self.charge = Charge::default();
        false
    }
}

pub struct Conn<S> {
    stream: S,
    rbuf: BytesMut,
    wbuf: BytesMut,
    /// What it prepares for itself.
    pub own: Own,
    /// The cancel key the router gave (`BackendKeyData`).
    pub cancel_key: Option<Bytes>,
    /// The router it goes through: a cancel goes there, with the key.
    pub origin: Option<SocketAddr>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    /// Sends the startup message and reads up to the first `ReadyForQuery`.
    pub async fn start(stream: S, params: &[(&str, &str)]) -> Result<Self, ConnError> {
        let mut tag = [0; 16];
        SystemRandom::new().fill(&mut tag).map_err(|_| std::io::Error::other("no random numbers"))?;
        let mut conn = Self {
            stream,
            rbuf: BytesMut::with_capacity(8192),
            wbuf: BytesMut::with_capacity(1024),
            own: Own::new(BASE64URL_NOPAD.encode(&tag))?,
            cancel_key: None,
            origin: None,
        };
        let mut out = conn.out();
        frontend::startup(&mut out, params)?;
        conn.send(out).await?;
        loop {
            let m = conn.recv().await?;
            match m.tag {
                b'R' => {
                    if wire::auth_code(&m.body)? != 0 {
                        return Err(ConnError::AuthAsked);
                    }
                }
                b'K' => conn.cancel_key = Some(m.body.clone()),
                b'S' | b'N' => {}
                b'E' => return Err(ConnError::Server(Box::new(wire::server_error(&m.body)?))),
                b'Z' => return Ok(conn),
                _ => return Err(ConnError::Wire(WireError("an unexpected message at startup"))),
            }
        }
    }

    /// The next whole message (at most [`wire::MAX_MESSAGE`]).
    pub async fn recv(&mut self) -> Result<Message, ConnError> {
        loop {
            if let Some(m) = wire::take(&mut self.rbuf)? {
                return Ok(m);
            }
            self.fill().await?;
        }
    }

    async fn fill(&mut self) -> Result<(), ConnError> {
        match self.stream.read_buf(&mut self.rbuf).await? {
            0 => Err(ConnError::Io(std::io::ErrorKind::UnexpectedEof.into())),
            _ => Ok(()),
        }
    }

    /// The body of the message in front, in a buffer of its own that is as large as it is.
    async fn body(&mut self, len: usize) -> Result<Bytes, ConnError> {
        self.rbuf.advance(wire::HEAD);
        let mut body = BytesMut::with_capacity(len);
        let here = self.rbuf.len().min(len);
        body.extend_from_slice(&self.rbuf[..here]);
        self.rbuf.advance(here);
        while body.len() < len {
            let left = len - body.len();
            if self.stream.read_buf(&mut (&mut body).limit(left)).await? == 0 {
                return Err(ConnError::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
        }
        Ok(body.freeze())
    }

    /// The body of the message in front, given on in pieces as it comes; nothing of it is kept here.
    async fn pieces(&mut self, len: usize, mut each: impl FnMut(&[u8])) -> Result<(), ConnError> {
        self.rbuf.advance(wire::HEAD);
        let mut left = len;
        while left > 0 {
            if self.rbuf.is_empty() {
                self.fill().await?;
            }
            let n = self.rbuf.len().min(left);
            each(&self.rbuf[..n]);
            self.rbuf.advance(n);
            left -= n;
        }
        Ok(())
    }

    fn out<'a>(&mut self) -> Out<'a> {
        Out::new(std::mem::take(&mut self.wbuf))
    }

    async fn send(&mut self, out: Out<'_>) -> Result<(), ConnError> {
        for piece in out.pieces() {
            self.stream.write_all(piece).await?;
        }
        self.wbuf = out.into_buffer();
        self.stream.flush().await?;
        Ok(())
    }

    /// One whole exchange, read into memory (tests).
    pub async fn exchange(
        &mut self,
        settings: &Settings<'_>,
        statement: &Statement<'_>,
        params: &[Option<&[u8]>],
    ) -> Result<Outcome, ConnError> {
        self.exchange_charged(settings, statement, params, None).await
    }

    /// One whole exchange, its rows charged to the budget of bytes: a large one before it is read. Waiting
    /// for room leaves the rest in the socket (Postgres waits); without room in time, or past the most
    /// that an answer may have, the rows are dropped as they come and the exchange is read to its end, so
    /// the connection stays usable. A read that goes on for long after that is left ([`Outcome::left`]); a
    /// write runs to its end.
    pub async fn exchange_charged(
        &mut self,
        settings: &Settings<'_>,
        statement: &Statement<'_>,
        params: &[Option<&[u8]>],
        room: Option<Room<'_>>,
    ) -> Result<Outcome, ConnError> {
        let timeout = settings.timeout();
        let mut messages = self.out();
        let params = params.iter().copied();
        crate::pipeline::write(&mut messages, &self.own, settings, &timeout, statement, params)?;
        self.send(messages).await?;
        let mut x = Exchange::of(self.own.prepared, statement);
        let mut out = Outcome {
            rows: Vec::new(),
            tag: None,
            answered: Ok(()),
            clean: false,
            schema_changed: false,
            parsed: false,
            bound: false,
            closed: false,
            charge: Charge::default(),
            dropped: None,
            left: false,
        };
        let mut rows = Rows { room: room.map(|r| (Patience::of(r), r.max)), ..Rows::default() };
        while !x.done() {
            let Some((tag, len)) = wire::head(&self.rbuf)? else {
                self.fill().await?;
                continue;
            };
            // A small message is read where it stands in the buffer.
            let small = len <= PART;
            if small && self.rbuf.len() < wire::HEAD + len {
                self.rbuf.reserve(wire::HEAD + len - self.rbuf.len());
                self.fill().await?;
                continue;
            }
            let step = match tag {
                b'D' if x.answers() => Step::Row,
                _ if small => {
                    let step = x.on(tag, &self.rbuf[wire::HEAD..wire::HEAD + len])?;
                    self.rbuf.advance(wire::HEAD + len);
                    step
                }
                b'E' => {
                    let mut fields = Fields::default();
                    self.pieces(len, |piece| fields.read(piece)).await?;
                    x.failed(fields.end()?)?
                }
                b'D' | b'N' | b'S' => {
                    self.pieces(len, |_| {}).await?;
                    x.on(tag, &[])?
                }
                _ => return Err(WireError("a message larger than the limit").into()),
            };
            match step {
                Step::Nothing => {}
                Step::Row => {
                    if rows.takes(len) || rows.charges(len, small).await {
                        let row = if len > SHARED {
                            self.body(len).await?
                        } else {
                            self.rbuf.advance(wire::HEAD);
                            self.rbuf.split_to(len).freeze()
                        };
                        rows.rows.push(row);
                    } else if settings.read_only && rows.past > DROPPED_MAX {
                        out.left = true;
                        break;
                    } else {
                        self.pieces(len, |_| {}).await?;
                    }
                }
                Step::Completed(tag) => out.tag = Some(tag),
                Step::Answered(r) => out.answered = r,
                Step::Cleared(clean) => out.clean = clean,
                Step::SchemaChanged => out.schema_changed = true,
            }
        }
        (out.rows, out.charge, out.dropped) = (rows.rows, rows.charge, rows.dropped);
        self.own.prepared = x.own_prepared();
        out.parsed = x.prepared();
        out.bound = x.bound;
        out.closed = x.closed;
        Ok(out)
    }

    /// Sends `out` and reads what comes back meanwhile: the server takes no more of it while its answers to the
    /// beginning find no room.
    async fn send_and_read(&mut self, out: Out<'_>, most: usize) -> Result<(), ConnError> {
        let (stream, rbuf) = (&mut self.stream, &mut self.rbuf);
        let mut pieces = out.pieces();
        let mut piece: &[u8] = &[];
        poll_fn(|cx| {
            loop {
                if piece.is_empty() {
                    match pieces.next() {
                        Some(next) => piece = next,
                        None => return Pin::new(&mut *stream).poll_flush(cx),
                    }
                    continue;
                }
                match Pin::new(&mut *stream).poll_write(cx, piece) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(n)) => {
                        piece = &piece[n..];
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {}
                }
                if rbuf.len() > most {
                    return Poll::Ready(Err(std::io::Error::other("too much came back at once")));
                }
                let mut chunk = [0; 4096];
                let mut read = ReadBuf::new(&mut chunk);
                match Pin::new(&mut *stream).poll_read(cx, &mut read) {
                    Poll::Ready(Ok(())) if read.filled().is_empty() => {
                        return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
                    }
                    Poll::Ready(Ok(())) => rbuf.extend_from_slice(read.filled()),
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        })
        .await?;
        drop(pieces);
        self.wbuf = out.into_buffer();
        Ok(())
    }

    /// Many reads in one go ([`pipeline::write_reads`]), each in a transaction of its own: an error is that read's
    /// alone. Their rows are charged as they come. Those that find no room are read and dropped, and so are all that
    /// come after them.
    pub async fn reads(&mut self, reads: &[Read<'_>], room: Room<'_>) -> Result<Reads, ConnError> {
        let timeouts: Vec<String> = reads.iter().map(|read| read.settings.timeout()).collect();
        let mut messages = self.out();
        pipeline::write_reads(&mut messages, &self.own, reads, &timeouts)?;
        self.send_and_read(messages, room.max).await?;
        let mut rows = Rows { room: Some((Patience::of(room), room.max)), ..Rows::default() };
        let (mut answers, mut parsed) = (Vec::with_capacity(reads.len()), vec![false; reads.len()]);
        let (mut own, mut clean, mut schema_changed) = (self.own.prepared, true, false);
        let mut charge = Charge::default();
        // The last part is segment B.
        while answers.len() <= reads.len() {
            let at = answers.len();
            let (mut completed, mut error, mut mine, mut whole) = (0, None, Vec::new(), true);
            loop {
                let Some((tag, len)) = wire::head(&self.rbuf)? else {
                    self.fill().await?;
                    continue;
                };
                let small = len <= PART;
                if small && self.rbuf.len() < wire::HEAD + len {
                    self.rbuf.reserve(wire::HEAD + len - self.rbuf.len());
                    self.fill().await?;
                    continue;
                }
                if tag == b'D' && completed == 1 && at < reads.len() {
                    if rows.takes(len) || rows.charges(len, small).await {
                        // Copied: a piece of the buffer would keep all of it.
                        mine.push(self.body(len).await?);
                    } else {
                        whole = false;
                        self.pieces(len, |_| {}).await?;
                    }
                    continue;
                }
                let mut fields = Fields::default();
                let (mut channel, mut status) = (false, None);
                if small {
                    let body = &self.rbuf[wire::HEAD..wire::HEAD + len];
                    match tag {
                        b'E' => fields.read(body),
                        b'A' => channel = wire::notification_channel(body)? == b"pgrst",
                        b'Z' => status = Some(wire::ready_status(body)?),
                        _ => {}
                    }
                    self.rbuf.advance(wire::HEAD + len);
                } else {
                    self.pieces(len, |piece| {
                        if tag == b'E' {
                            fields.read(piece)
                        }
                    })
                    .await?;
                }
                match tag {
                    b'E' => {
                        let e = Box::new(fields.end()?);
                        if e.is_fatal() {
                            return Err(ConnError::Server(e));
                        }
                        error = Some(e);
                    }
                    b'A' => schema_changed |= channel,
                    // The connection's own come before the first settings.
                    b'1' if completed == 1 && at < reads.len() => parsed[at] = true,
                    b'C' => completed += 1,
                    b'Z' if status == Some(b'I') => break,
                    b'1' | b'2' | b'3' | b'D' | b'N' | b'S' => {}
                    _ => return Err(WireError("a message out of turn").into()),
                }
            }
            if at == reads.len() {
                clean &= error.is_none();
                break;
            }
            own |= at == 0 && completed > 0;
            charge.merge(std::mem::take(&mut rows.charge));
            answers.push(match error {
                None if whole => Answer::Rows(mine),
                None => Answer::Dropped,
                Some(e) => {
                    // Without its statement a read says only that there is none.
                    let first = pipeline::prepares(reads, at);
                    match answers.get(first) {
                        Some(Answer::Refused(why)) if !parsed[first] => Answer::Refused(why.clone()),
                        _ => Answer::Refused(e),
                    }
                }
            });
        }
        self.own.prepared = own;
        Ok(Reads { answers, charge, clean, schema_changed })
    }

    /// A simple query, its errors ignored, read to its `ReadyForQuery` (setting up tests).
    pub async fn simple(&mut self, sql: &str) -> Result<Option<Box<ServerError>>, ConnError> {
        let mut out = self.out();
        frontend::query(&mut out, sql)?;
        self.send(out).await?;
        let mut error = None;
        loop {
            let m = self.recv().await?;
            match m.tag {
                b'E' => {
                    let e = Box::new(wire::server_error(&m.body)?);
                    if e.is_fatal() {
                        return Err(ConnError::Server(e));
                    }
                    error = Some(e);
                }
                b'Z' => return Ok(error),
                _ => {}
            }
        }
    }

    /// The first value of the first row of a simple query (setting up a connection), or the error
    /// it ended with; read to its `ReadyForQuery`.
    pub async fn query_value(&mut self, sql: &str) -> Result<Result<Option<Bytes>, Box<ServerError>>, ConnError> {
        let mut out = self.out();
        frontend::query(&mut out, sql)?;
        self.send(out).await?;
        let mut answer = Ok(None);
        loop {
            let m = self.recv().await?;
            match m.tag {
                b'D' => {
                    if let Ok(None) = answer {
                        answer = Ok(wire::data_row(&m.body)?.into_iter().next().flatten());
                    }
                }
                b'E' => {
                    let e = Box::new(wire::server_error(&m.body)?);
                    if e.is_fatal() {
                        return Err(ConnError::Server(e));
                    }
                    answer = Err(e);
                }
                b'Z' => return Ok(answer),
                _ => {}
            }
        }
    }

    /// Looks at an idle connection before it is used again, without waiting: whether `NOTIFY pgrst`
    /// was heard. A farewell, EOF or anything a request did not ask for is an error, and nothing of
    /// a request has been sent then, so the request may take another connection.
    pub fn look(&mut self) -> Result<bool, ConnError> {
        let mut heard = false;
        loop {
            while let Some(m) = wire::take(&mut self.rbuf)? {
                match m.tag {
                    b'A' => heard |= wire::notification_channel(&m.body)? == b"pgrst",
                    b'S' | b'N' => {}
                    b'E' => return Err(ConnError::Server(Box::new(wire::server_error(&m.body)?))),
                    _ => return Err(ConnError::Wire(WireError("an unexpected message on an idle connection"))),
                }
            }
            let mut chunk = [0u8; 4096];
            let mut buf = ReadBuf::new(&mut chunk);
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            match Pin::new(&mut self.stream).poll_read(&mut cx, &mut buf) {
                Poll::Pending => return Ok(heard),
                Poll::Ready(Err(e)) => return Err(e.into()),
                Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                    return Err(ConnError::Io(std::io::ErrorKind::UnexpectedEof.into()));
                }
                Poll::Ready(Ok(())) => self.rbuf.extend_from_slice(buf.filled()),
            }
        }
    }

    /// Says goodbye.
    pub async fn close(mut self) -> Result<(), ConnError> {
        let mut out = self.out();
        frontend::terminate(&mut out);
        self.send(out).await
    }
}

/// Opens the connection under a [`Conn`]. Its rows are read when there is room for them; without a limit megabytes of
/// each large answer would wait for that in the kernel, and a server with little memory has no room for them there.
pub async fn open(addr: SocketAddr, receive: Receive) -> std::io::Result<TcpStream> {
    let socket = crate::socket(addr)?;
    if receive == Receive::Little {
        socket.set_recv_buffer_size(crate::RECEIVE_ROWS)?;
    }
    socket.connect(addr).await
}

/// A connection to a database through a DB router's `data` listener.
pub struct Dialed {
    pub conn: Conn<TlsStream<TcpStream>>,
    /// The router instance that answered (from its certificate).
    pub router: String,
}

/// TCP, TLS with the router's certificate, the preamble line, then the startup: within `within`.
pub async fn dial(
    tls: Arc<rustls::ClientConfig>,
    addr: SocketAddr,
    db_ref: &str,
    login: &str,
    within: Duration,
    receive: Receive,
) -> Result<Dialed, ConnError> {
    tokio::time::timeout(within, dial_inner(tls, addr, db_ref, login, receive)).await.map_err(|_| ConnError::Timeout)?
}

async fn dial_inner(
    tls: Arc<rustls::ClientConfig>,
    addr: SocketAddr,
    db_ref: &str,
    login: &str,
    receive: Receive,
) -> Result<Dialed, ConnError> {
    let tcp = open(addr, receive).await?;
    tcp.set_nodelay(true)?;
    let name = ServerName::try_from(crate::tls::ROUTER_NAME).map_err(|_| ConnError::Wire(WireError("server name")))?;
    let mut stream = TlsConnector::from(tls).connect(name, tcp).await.map_err(ConnError::Tls)?;
    let router = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .and_then(|c| crate::tls::router_instance(c))
        .ok_or(ConnError::Wire(WireError("no router certificate")))?;
    // serde_json escapes the values: nothing of them can end the line or add a field.
    let mut line = serde_json::json!({ "mode": "data", "ref": db_ref, "login": login }).to_string();
    line.push('\n');
    stream.write_all(line.as_bytes()).await?;
    let mut conn =
        Conn::start(stream, &[("user", login), ("database", "main"), ("application_name", "oxa-data")]).await?;
    conn.origin = Some(addr);
    Ok(Dialed { conn, router })
}

/// Asks the router to cancel what runs on the connection that `key` belongs to: a short connection
/// of its own (`{"mode":"cancel"}`, then a `CancelRequest`).
pub async fn cancel(
    tls: Arc<rustls::ClientConfig>,
    addr: SocketAddr,
    key: &[u8],
    within: Duration,
) -> Result<(), ConnError> {
    let run = async {
        let tcp = TcpStream::connect(addr).await?;
        let name =
            ServerName::try_from(crate::tls::ROUTER_NAME).map_err(|_| ConnError::Wire(WireError("server name")))?;
        let mut stream = TlsConnector::from(tls).connect(name, tcp).await.map_err(ConnError::Tls)?;
        let mut buf = BytesMut::from(&b"{\"mode\":\"cancel\"}\n"[..]);
        buf.extend_from_slice(&frontend::cancel_request(key)?);
        stream.write_all(&buf).await?;
        stream.flush().await?;
        // The router closes it when done.
        let mut rest = [0u8; 64];
        let _ = stream.read(&mut rest).await;
        Ok(())
    };
    tokio::time::timeout(within, run).await.map_err(|_| ConnError::Timeout)?
}
