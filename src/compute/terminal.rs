//! A terminal in a running container (contract exec.md): the console joins the WebSocket of a person with the stream
//! that the server of the container opens for it, in the process that has the person. It looks into nothing that is
//! typed or printed and keeps nothing of it. One piece each way is all it holds: whoever reads slowly slows the program
//! down.

use std::collections::HashMap;
use std::io::{self, Cursor};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout};
use tokio_rustls::server::TlsStream;
use uuid::Uuid;

use crate::compute::model::{StartTerminal, Window};
use crate::db::tunnel::{CLOSE_NORMAL, CLOSE_POLICY, TunnelSlots};
use crate::error::{AppError, AppResult};
use crate::repo::commands::START_S;

pub const SUBPROTOCOL: &str = "oxarium-exec.v1";
/// The `Upgrade` of a server's stream.
pub const UPGRADE: &str = "oxarium-exec";
/// The longest message of a client: its first one, with a command and with `env`, JSON-escaped.
pub const MESSAGE_MAX: usize = 256 * 1024;
/// Every other text of it is short.
const TEXT_MAX: usize = 1024;
/// So much a piece carries at most, either way.
const PIECE_MAX: usize = 32 * 1024;

// The channels of a piece.
const STDIN: u8 = 0;
const STDOUT: u8 = 1;
const STDERR: u8 = 2;
/// What the two ends say to each other, as JSON. Only between the console and a server: to a client it is text.
const CONTROL: u8 = 3;

/// So long a client has for its first message.
const FIRST_WORD: Duration = Duration::from_secs(10);
/// So long a client has to take the last output of a program, as long as the kernel waits for one that takes nothing
/// ([`crate::server`]).
pub const LAST_OUTPUT: Duration = Duration::from_secs(300);
/// And so long, when there was none.
pub const LAST_WORD: Duration = Duration::from_secs(10);
/// So long a server has to hear that a stream is over.
const FAREWELL: Duration = Duration::from_secs(1);

/// How much of what is typed the kernel takes ahead of what it can send, as at the other end. For a program that reads
/// nothing it would hold up to 4 MiB of each terminal, and nobody counts that.
#[cfg(target_os = "linux")]
const UNSENT: u32 = 128 * 1024;

/// How often things are done, and how long a terminal may be quiet.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// A server has so long to begin with it: a little longer than its own clock says, for a word that is on its way.
    pub begin: Duration,
    /// A ping for whatever stands in between: it would close a quiet connection.
    pub ping: Duration,
    /// So often there is one while what the client sends is stuck. Nobody reads its connection then, and only what is
    /// written there tells that it has gone.
    pub stuck: Duration,
    /// Nothing has gone either way for so long: it ends.
    pub idle: Duration,
    /// A look at whether whoever has opened it may still have it.
    pub look: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            begin: Duration::from_secs(START_S as u64 + 2),
            ping: Duration::from_secs(25),
            stuck: Duration::from_secs(5),
            idle: Duration::from_secs(30 * 60),
            look: Duration::from_secs(30),
        }
    }
}

/// The stream of a server, behind what has come of it already.
pub type Stream = (Bytes, TlsStream<TcpStream>);

/// Who waits for the stream of an operation, and from which node.
type Waiting = HashMap<Uuid, (Uuid, oneshot::Sender<Stream>)>;

fn lock(waiting: &Mutex<Waiting>) -> MutexGuard<'_, Waiting> {
    waiting.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The terminals of this process of the console.
pub struct Terminals {
    /// This process: the stream of a terminal has to come to the one that has its client.
    pub console: Uuid,
    /// The open ones of each person and token.
    pub open: TunnelSlots,
    /// Those that are told that they have too many.
    pub refused: TunnelSlots,
    waiting: Arc<Mutex<Waiting>>,
    /// Tests are in more of a hurry.
    pub pace: OnceLock<Pace>,
}

impl Default for Terminals {
    fn default() -> Self {
        Self {
            console: Uuid::now_v7(),
            open: TunnelSlots::default(),
            refused: TunnelSlots::default(),
            waiting: Arc::default(),
            pace: OnceLock::new(),
        }
    }
}

impl Terminals {
    pub fn pace(&self) -> Pace {
        *self.pace.get_or_init(Pace::default)
    }

    /// Waits for the stream that a node opens for its operation `id`.
    pub fn expect(&self, id: Uuid, node_id: Uuid) -> Expected {
        let (there, stream) = oneshot::channel();
        lock(&self.waiting).insert(id, (node_id, there));
        Expected { id, waiting: Arc::clone(&self.waiting), stream }
    }

    /// Whoever waits for the stream that `node_id` opens for `id`. It can be asked for once.
    pub fn take(&self, id: Uuid, node_id: Uuid) -> Option<oneshot::Sender<Stream>> {
        let mut waiting = lock(&self.waiting);
        if waiting.get(&id)?.0 != node_id {
            return None;
        }
        waiting.remove(&id).map(|(_, there)| there).filter(|there| !there.is_closed())
    }
}

/// The stream of a server that has still to come. Nobody can open it any more once this is dropped.
pub struct Expected {
    id: Uuid,
    waiting: Arc<Mutex<Waiting>>,
    pub stream: oneshot::Receiver<Stream>,
}

impl Expected {
    /// Nobody can open it from now on. `false`: somebody is about to have opened it.
    pub fn give_up(&self) -> bool {
        lock(&self.waiting).remove(&self.id).is_some()
    }
}

impl Drop for Expected {
    fn drop(&mut self) {
        self.give_up();
    }
}

/// Why a terminal has ended.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    /// The server has said how its process ended.
    Process { exit_code: Option<i32>, problem: Option<String> },
    /// The stream of the server broke off.
    Lost,
    /// Its client is gone.
    Client,
    /// The client said something that is no message of the protocol.
    Unreadable,
    /// Nothing went either way for too long.
    Idle,
    /// Whoever opened it may not have it any longer.
    Access,
    /// This process of the console stops.
    Console,
}

// ------------------------------------------------------------------ the client

/// The WebSocket of a person at a terminal, or of a program in their place.
pub struct Client {
    to: SplitSink<WebSocket, Message>,
    from: SplitStream<WebSocket>,
    /// What it has said before its process was there. Nothing more is read then.
    early: Option<Message>,
}

impl Client {
    pub fn new(socket: WebSocket) -> Self {
        let (to, from) = socket.split();
        Self { to, from, early: None }
    }

    /// The next message, but for those that only keep the connection open.
    async fn next(from: &mut SplitStream<WebSocket>) -> Option<Message> {
        loop {
            match from.next().await {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Close(_)) | Err(_)) | None => return None,
                Some(Ok(message)) => return Some(message),
            }
        }
    }

    /// Its first message: what it wants to start. `None`: it has gone.
    pub async fn start(&mut self) -> Option<AppResult<StartTerminal>> {
        #[derive(Deserialize)]
        struct First {
            start: StartTerminal,
        }
        match timeout(FIRST_WORD, Self::next(&mut self.from)).await {
            // What is wrong with it is not said: that would repeat a part of it, and it has secrets.
            Ok(Some(Message::Text(text))) => Some(
                serde_json::from_str::<First>(&text)
                    .map(|first| first.start)
                    .map_err(|_| AppError::field("start", "invalid_format")),
            ),
            Ok(None) => None,
            Ok(Some(_)) | Err(_) => Some(Err(AppError::field("start", "required"))),
        }
    }

    /// Ends when it is gone. The first thing that it says meanwhile is kept for its process.
    pub async fn gone(&mut self) {
        if self.early.is_none() {
            self.early = Self::next(&mut self.from).await;
        }
        if self.early.is_some() {
            std::future::pending::<()>().await;
        }
    }

    /// Says the last word, and closes. What the client still sends is read and dropped until it has closed as well:
    /// with that unread, the kernel would take back what is on its way to the client.
    async fn finish(mut self, last: String, code: u16, within: Duration) {
        let closing = async {
            let close = Message::Close(Some(CloseFrame { code, reason: "".into() }));
            if self.to.send(Message::Text(last.into())).await.is_ok() && self.to.send(close).await.is_ok() {
                while let Some(Ok(_)) = self.from.next().await {}
            }
        };
        let _ = timeout(within, closing).await;
    }

    pub async fn refuse(self, refusal: &AppError, request_id: &str) {
        let problem = refusal.to_json(request_id);
        self.finish(format!(r#"{{"refused":{}}}"#, String::from_utf8_lossy(&problem)), CLOSE_POLICY, LAST_WORD).await;
    }

    pub async fn ended(self, exit_code: Option<i32>, problem: Option<&str>, within: Duration) {
        let ended = json!({ "ended": { "exit_code": exit_code, "problem": problem } });
        self.finish(ended.to_string(), CLOSE_NORMAL, within).await;
    }
}

// ------------------------------------------------------------------ both ways

/// What a client says of its terminal.
#[derive(Deserialize)]
struct FromClient {
    /// A [`Window`]. A page that nobody sees may give sizes that are none: they change nothing.
    resize: Option<Value>,
    eof: Option<bool>,
    pause: Option<bool>,
}

/// What a server says of a process.
#[derive(Deserialize)]
struct FromServer {
    started: Option<IgnoredAny>,
    ended: Option<Ended>,
}

#[derive(Deserialize)]
struct Ended {
    exit_code: Option<i32>,
    problem: Option<String>,
}

/// Of a piece that goes to or comes from a server: its channel, and how long its content is.
const HEAD: usize = 5;

/// One piece as a server reads it.
fn piece(channel: u8, content: &[u8]) -> Vec<u8> {
    let mut piece = Vec::with_capacity(HEAD + content.len());
    piece.push(channel);
    piece.extend_from_slice(&(content.len() as u32).to_be_bytes());
    piece.extend_from_slice(content);
    piece
}

/// The pieces of a server, one after the other.
struct Pieces<R> {
    from: R,
    head: [u8; HEAD],
    /// So much of the next one is there, its head included.
    have: usize,
    /// Its channel and then its content, as a client gets them.
    piece: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Pieces<R> {
    fn new(from: R) -> Self {
        Self { from, head: [0; HEAD], have: 0, piece: Vec::new() }
    }

    /// The next one, `None` at the end. What is there of it stays when this is dropped before it is whole.
    async fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        while self.have < HEAD {
            let read = self.from.read(&mut self.head[self.have..]).await?;
            if read == 0 {
                return if self.have == 0 { Ok(None) } else { Err(io::ErrorKind::UnexpectedEof.into()) };
            }
            self.have += read;
            if self.have == HEAD {
                let [channel, length @ ..] = self.head;
                let length = u32::from_be_bytes(length) as usize;
                if length > PIECE_MAX {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.piece = vec![0; 1 + length];
                self.piece[0] = channel;
            }
        }
        while self.have + 1 < HEAD + self.piece.len() {
            let at = self.have + 1 - HEAD;
            let read = self.from.read(&mut self.piece[at..]).await?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.have += read;
        }
        self.have = 0;
        Ok(Some(std::mem::take(&mut self.piece)))
    }
}

/// Whether a client wants a pause, and whether what it sends is stuck. While that is so there is no pause: the program
/// may wait for somebody to take its output before it reads on, and then nobody would ever hear the end of the pause.
#[derive(Clone, Copy, Default)]
struct Hold {
    paused: bool,
    stuck: bool,
}

/// What the two ways of a terminal know of each other.
struct Between {
    /// When something last went either way.
    moved: Mutex<Instant>,
    hold: watch::Sender<Hold>,
    started: AtomicBool,
}

impl Between {
    fn moves(&self) {
        *self.moved.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    async fn idle(&self, idle: Duration) -> End {
        loop {
            let until = *self.moved.lock().unwrap_or_else(PoisonError::into_inner) + idle;
            if Instant::now() >= until {
                return End::Idle;
            }
            tokio::time::sleep_until(until).await;
        }
    }

    /// From the server to the client.
    async fn down(
        &self,
        from: impl AsyncRead + Unpin,
        to: &mut SplitSink<WebSocket, Message>,
        instance_id: Uuid,
        pace: Pace,
    ) -> End {
        let mut pieces = Pieces::new(from);
        let mut hold = self.hold.subscribe();
        let mut pinged = Instant::now();
        loop {
            let Hold { paused, stuck } = *hold.borrow_and_update();
            let next = pinged + if stuck { pace.stuck } else { pace.ping };
            let message = tokio::select! {
                piece = pieces.next(), if !paused || stuck => {
                    self.moves();
                    let Ok(Some(piece)) = piece else { return End::Lost };
                    match piece.split_first() {
                        Some((&(STDOUT | STDERR), [])) => continue,
                        Some((&(STDOUT | STDERR), _)) => Message::Binary(piece.into()),
                        // What a newer agent says and this console does not know is no reason to end.
                        Some((&CONTROL, said)) => match serde_json::from_slice(said) {
                            Ok(FromServer { ended: Some(Ended { exit_code, problem }), .. }) => {
                                return End::Process { exit_code, problem };
                            }
                            Ok(FromServer { started: Some(_), .. }) => {
                                self.started.store(true, Ordering::Relaxed);
                                Message::Text(json!({ "started": { "instance_id": instance_id } }).to_string().into())
                            }
                            _ => continue,
                        },
                        _ => return End::Lost,
                    }
                }
                _ = hold.changed() => continue,
                () = tokio::time::sleep_until(next) => {
                    pinged = Instant::now();
                    Message::Ping(Bytes::new())
                }
            };
            if to.send(message).await.is_err() {
                return End::Client;
            }
        }
    }

    /// From the client to the server.
    async fn up(
        &self,
        from: &mut SplitStream<WebSocket>,
        early: &mut Option<Message>,
        to: &mut (impl AsyncWrite + Unpin),
    ) -> End {
        // Whether the program can still read, and whether the server still takes anything.
        let (mut open, mut there) = (true, true);
        loop {
            let message = match early.take() {
                Some(message) => message,
                None => match Client::next(from).await {
                    Some(message) => message,
                    None => return End::Client,
                },
            };
            self.moves();
            let piece = match message {
                Message::Binary(bytes) => match bytes.split_first() {
                    Some((&STDIN, typed)) if typed.len() <= PIECE_MAX => {
                        if typed.is_empty() || !open {
                            continue;
                        }
                        piece(STDIN, typed)
                    }
                    _ => return End::Unreadable,
                },
                Message::Text(text) if text.len() <= TEXT_MAX => match serde_json::from_str(&text) {
                    Ok(FromClient { pause: Some(paused), .. }) => {
                        self.hold.send_modify(|hold| hold.paused = paused);
                        continue;
                    }
                    Ok(FromClient { resize: Some(window), .. }) => match serde_json::from_value::<Window>(window) {
                        Ok(window) if window.fits() => {
                            piece(CONTROL, json!({ "resize": window }).to_string().as_bytes())
                        }
                        _ => continue,
                    },
                    Ok(FromClient { eof: Some(true), .. }) => {
                        open = false;
                        piece(CONTROL, json!({ "eof": true }).to_string().as_bytes())
                    }
                    _ => return End::Unreadable,
                },
                _ => return End::Unreadable,
            };
            // Once the server takes nothing more, the other way has the end of it.
            there = there && self.sent(to, &piece).await.is_ok();
        }
    }

    /// Sends one piece to the server. When that takes a while, the client's input is stuck.
    async fn sent(&self, to: &mut (impl AsyncWrite + Unpin), piece: &[u8]) -> io::Result<()> {
        let sending = async {
            to.write_all(piece).await?;
            to.flush().await
        };
        tokio::pin!(sending);
        tokio::select! {
            biased;
            sent = sending.as_mut() => return sent,
            () = std::future::ready(()) => {}
        }
        self.hold.send_modify(|hold| hold.stuck = true);
        let sent = sending.await;
        self.hold.send_modify(|hold| hold.stuck = false);
        sent
    }
}

/// Joins a client with the stream of its server, until one of them ends or `other` does. With that the stream is closed
/// and the process ended. Whether it had started comes along.
pub async fn join(
    client: &mut Client,
    (early, server): Stream,
    instance_id: Uuid,
    pace: Pace,
    other: impl Future<Output = End>,
) -> (End, bool) {
    #[cfg(target_os = "linux")]
    if let Err(err) = socket2::SockRef::from(server.get_ref().0).set_tcp_notsent_lowat(UNSENT) {
        tracing::debug!(error = %err, "cannot limit how much of a terminal's input the kernel holds");
    }
    let (from_server, mut to_server) = tokio::io::split(server);
    let from_server = Cursor::new(early).chain(from_server);
    let between = Between {
        moved: Mutex::new(Instant::now()),
        hold: watch::Sender::new(Hold::default()),
        started: AtomicBool::new(false),
    };
    let end = tokio::select! {
        end = between.down(from_server, &mut client.to, instance_id, pace) => end,
        end = between.up(&mut client.from, &mut client.early, &mut to_server) => end,
        end = between.idle(pace.idle) => end,
        end = other => end,
    };
    let _ = timeout(FAREWELL, to_server.shutdown()).await;
    (end, between.started.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pieces_come_whole_however_they_arrive() {
        let sent = [piece(STDOUT, b"hi"), piece(CONTROL, b"{}"), piece(STDERR, b""), piece(STDOUT, &[7; PIECE_MAX])];
        let (mut server, client) = tokio::io::duplex(1);
        let bytes = sent.concat();
        let sending = tokio::spawn(async move { server.write_all(&bytes).await.unwrap() });
        let mut pieces = Pieces::new(client);
        let mut came = Vec::new();
        loop {
            // Whoever waits is interrupted all the time, by a ping or by a pause.
            tokio::select! {
                biased;
                piece = pieces.next() => match piece.unwrap() {
                    Some(piece) => came.push(piece),
                    None => break,
                },
                () = tokio::task::yield_now() => {}
            }
        }
        sending.await.unwrap();
        let content = |piece: &Vec<u8>| (piece[0], piece[1..].to_vec());
        let expected = [(STDOUT, b"hi".to_vec()), (CONTROL, b"{}".to_vec()), (STDERR, vec![])];
        assert_eq!(came.iter().take(3).map(content).collect::<Vec<_>>(), expected);
        assert_eq!((came.len(), came[3].len()), (4, 1 + PIECE_MAX));
    }

    #[tokio::test]
    async fn what_is_no_piece_ends_the_stream() {
        let of = |bytes: Vec<u8>| async move { Pieces::new(bytes.as_slice()).next().await.map_err(|err| err.kind()) };
        assert_eq!(of(vec![]).await, Ok(None));
        let mut long = piece(STDOUT, &[0; PIECE_MAX + 1]);
        assert_eq!(of(long.clone()).await, Err(io::ErrorKind::InvalidData));
        long[1] = 0xff;
        assert_eq!(of(long).await, Err(io::ErrorKind::InvalidData));
        for cut in [1, HEAD, HEAD + 1] {
            assert_eq!(of(piece(STDOUT, b"hi")[..cut].to_vec()).await, Err(io::ErrorKind::UnexpectedEof), "{cut}");
        }
    }

    #[test]
    fn a_stream_is_for_whoever_waits_for_it() {
        let terminals = Terminals::default();
        let (id, node, other) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let expected = terminals.expect(id, node);
        assert!(terminals.take(id, other).is_none(), "not its server");
        assert!(terminals.take(other, node).is_none(), "nobody waits for this one");
        assert!(terminals.take(id, node).is_some());
        assert!(terminals.take(id, node).is_none(), "only once");
        assert!(!expected.give_up(), "it was on its way");
        drop(terminals.expect(id, node));
        assert!(terminals.take(id, node).is_none(), "nobody waits any more");
        assert!(terminals.expect(id, node).give_up());
        assert!(lock(&terminals.waiting).is_empty());
    }
}
