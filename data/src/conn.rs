//! A connection to the database through a DB router's `data` listener: startup, then exchanges
//! ([`crate::pipeline`]), one at a time.
//!
//! The router logs it in upstream; `oxa-data` holds no password, so any authentication request
//! but "ok" ends the connection.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::pipeline::{Broken, Exchange, Settings, Statement, Step};
use crate::wire::{self, Message, ServerError, WireError, frontend};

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
    /// The `Close` sent in front of it completed.
    pub closed: bool,
    /// What the rows hold in the budget of bytes (when they were charged).
    pub charge: crate::budget::Charge,
    /// No room in the budget for the rows: they were read and dropped, the answer is `503`.
    pub over_budget: bool,
}

pub struct Conn<S> {
    stream: S,
    rbuf: BytesMut,
    wbuf: BytesMut,
    /// The settings statement is prepared on this connection.
    pub settings_prepared: bool,
    /// The cancel key the router gave (`BackendKeyData`).
    pub cancel_key: Option<Bytes>,
    /// The router it goes through: a cancel goes there, with the key.
    pub origin: Option<SocketAddr>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    /// Sends the startup message and reads up to the first `ReadyForQuery`.
    pub async fn start(stream: S, params: &[(&str, &str)]) -> Result<Self, ConnError> {
        let mut conn = Self {
            stream,
            rbuf: BytesMut::with_capacity(8192),
            wbuf: BytesMut::with_capacity(1024),
            settings_prepared: false,
            cancel_key: None,
            origin: None,
        };
        frontend::startup(&mut conn.wbuf, params)?;
        conn.flush().await?;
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

    /// The next whole message.
    pub async fn recv(&mut self) -> Result<Message, ConnError> {
        loop {
            if let Some(m) = wire::take(&mut self.rbuf)? {
                return Ok(m);
            }
            if self.stream.read_buf(&mut self.rbuf).await? == 0 {
                return Err(ConnError::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
        }
    }

    async fn flush(&mut self) -> Result<(), ConnError> {
        self.stream.write_all(&self.wbuf).await?;
        self.wbuf.clear();
        self.stream.flush().await?;
        Ok(())
    }

    /// One whole exchange, read into memory.
    pub async fn exchange<'p>(
        &mut self,
        settings: &Settings<'_>,
        statement: &Statement<'_>,
        params: impl ExactSizeIterator<Item = Option<&'p [u8]>>,
    ) -> Result<Outcome, ConnError> {
        self.exchange_charged(settings, statement, params, None).await
    }

    /// One whole exchange, its rows charged to the budget of bytes as they arrive. Waiting for room
    /// leaves the rest in the socket (Postgres waits); without room in time the rows are dropped as
    /// they come and the exchange is read to its end, so the connection stays usable.
    pub async fn exchange_charged<'p>(
        &mut self,
        settings: &Settings<'_>,
        statement: &Statement<'_>,
        params: impl ExactSizeIterator<Item = Option<&'p [u8]>>,
        rows: Option<crate::budget::Rows<'_>>,
    ) -> Result<Outcome, ConnError> {
        crate::pipeline::write(&mut self.wbuf, self.settings_prepared, settings, statement, params)?;
        self.flush().await?;
        let mut x = Exchange::new();
        let mut out = Outcome {
            rows: Vec::new(),
            tag: None,
            answered: Ok(()),
            clean: false,
            schema_changed: false,
            parsed: false,
            closed: false,
            charge: crate::budget::Charge::default(),
            over_budget: false,
        };
        let mut uncharged = 0usize;
        let mut room = rows.map(|r| crate::budget::Patience::new(r.budget, r.project, r.wait));
        let settings_parse = u8::from(!self.settings_prepared);
        while !x.done() {
            let m = self.recv().await?;
            match x.on(&m)? {
                Step::Nothing => {}
                Step::Row(body) => {
                    if out.over_budget {
                        continue;
                    }
                    uncharged += body.len() + size_of::<Bytes>();
                    out.rows.push(body);
                    if let Some(room) = &mut room
                        && uncharged >= crate::budget::PART
                    {
                        match room.charge(uncharged).await {
                            Some(c) => out.charge.merge(c),
                            None => {
                                out.over_budget = true;
                                out.rows = Vec::new();
                                out.charge = crate::budget::Charge::default();
                            }
                        }
                        uncharged = 0;
                    }
                }
                Step::Completed(tag) => out.tag = Some(tag),
                Step::Answered(r) => out.answered = r,
                Step::Cleared(clean) => out.clean = clean,
                Step::SchemaChanged => out.schema_changed = true,
            }
        }
        // The settings statement is the first Parse when it was sent.
        if !self.settings_prepared && x.parsed > 0 {
            self.settings_prepared = true;
        }
        out.parsed = statement.prepare && x.parsed > settings_parse;
        out.closed = x.closed;
        Ok(out)
    }

    /// A simple query, its errors ignored, read to its `ReadyForQuery` (setting up tests).
    pub async fn simple(&mut self, sql: &str) -> Result<Option<Box<ServerError>>, ConnError> {
        frontend::query(&mut self.wbuf, sql)?;
        self.flush().await?;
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
        frontend::query(&mut self.wbuf, sql)?;
        self.flush().await?;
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
        frontend::terminate(&mut self.wbuf);
        self.flush().await
    }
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
) -> Result<Dialed, ConnError> {
    tokio::time::timeout(within, dial_inner(tls, addr, db_ref, login)).await.map_err(|_| ConnError::Timeout)?
}

async fn dial_inner(
    tls: Arc<rustls::ClientConfig>,
    addr: SocketAddr,
    db_ref: &str,
    login: &str,
) -> Result<Dialed, ConnError> {
    let tcp = TcpStream::connect(addr).await?;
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
        let mut buf = BytesMut::new();
        buf.extend_from_slice(b"{\"mode\":\"cancel\"}\n");
        frontend::cancel_request(&mut buf, key)?;
        stream.write_all(&buf).await?;
        stream.flush().await?;
        // The router closes it when done.
        let mut rest = [0u8; 64];
        let _ = stream.read(&mut rest).await;
        Ok(())
    };
    tokio::time::timeout(within, run).await.map_err(|_| ConnError::Timeout)?
}
