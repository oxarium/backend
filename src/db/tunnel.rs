//! The CLI tunnel (database.md DB-10): a WebSocket (subprotocol
//! `oxarium-tunnel.v1`, binary frames of raw bytes) piped to a router's
//! `control` listener in `relay` mode. The end user authenticates inside
//! the tunnel with a temporary login, so the router applies normal SCRAM.
//!
//! Close codes: `1000` upstream closed or idle timeout, `1008` a text frame
//! (policy), `1011` relay failure.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};
use tokio_rustls::client::TlsStream;
use uuid::Uuid;

pub const SUBPROTOCOL: &str = "oxarium-tunnel.v1";
/// Open tunnels per account (or token) on this instance.
pub const PER_ACTOR: usize = 4;
pub const IDLE: Duration = Duration::from_secs(30 * 60);
const BUF: usize = 16 * 1024;

pub const CLOSE_NORMAL: u16 = 1000;
pub const CLOSE_POLICY: u16 = 1008;
pub const CLOSE_ERROR: u16 = 1011;

/// Counts open tunnels per actor.
#[derive(Default)]
pub struct TunnelSlots {
    open: Arc<Mutex<HashMap<Uuid, usize>>>,
}

/// Frees its slot when dropped.
pub struct Slot {
    open: Arc<Mutex<HashMap<Uuid, usize>>>,
    actor: Uuid,
}

impl TunnelSlots {
    /// A slot, or `None` at the limit.
    pub fn acquire(&self, actor: Uuid) -> Option<Slot> {
        self.acquire_of(actor, PER_ACTOR)
    }

    /// The same for one that may have `most`.
    pub fn acquire_of(&self, actor: Uuid, most: usize) -> Option<Slot> {
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        let count = open.entry(actor).or_insert(0);
        if *count >= most {
            return None;
        }
        *count += 1;
        Some(Slot { open: Arc::clone(&self.open), actor })
    }

    pub fn open_for(&self, actor: Uuid) -> usize {
        self.open.lock().unwrap_or_else(|p| p.into_inner()).get(&actor).copied().unwrap_or(0)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = open.get_mut(&self.actor) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.actor);
            }
        }
    }
}

/// What a finished tunnel reports for its audit event.
#[derive(Debug, Clone, Copy, Default)]
pub struct Totals {
    /// Bytes from the client to the database.
    pub bytes_in: u64,
    /// Bytes from the database to the client.
    pub bytes_out: u64,
    pub close_code: u16,
}

/// How a tunnel ends: the code for its client, and the reason if there is still somebody to tell it to.
type End = (u16, Option<&'static str>);

/// When something last went through a tunnel, whichever way.
struct Moved(Mutex<Instant>);

impl Moved {
    fn now(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// Returns once nothing has for `idle`.
    async fn rests(&self, idle: Duration) -> End {
        loop {
            let until = *self.0.lock().unwrap_or_else(PoisonError::into_inner) + idle;
            if Instant::now() >= until {
                return (CLOSE_NORMAL, Some("idle"));
            }
            tokio::time::sleep_until(until).await;
        }
    }
}

/// From the client to the database.
async fn up(
    mut client: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
    database: &mut (impl AsyncWrite + Unpin),
    bytes: &mut u64,
    moved: &Moved,
) -> End {
    let mut takes = true;
    loop {
        let message = client.next().await;
        moved.now();
        match message {
            Some(Ok(Message::Binary(piece))) => {
                *bytes += piece.len() as u64;
                // Once the database takes nothing more, the other way has its last words and the end.
                takes = takes && database.write_all(&piece).await.is_ok() && database.flush().await.is_ok();
                moved.now();
            }
            Some(Ok(Message::Text(_))) => return (CLOSE_POLICY, Some("binary frames only")),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Close(_))) | None => return (CLOSE_NORMAL, None),
            Some(Err(_)) => return (CLOSE_ERROR, None),
        }
    }
}

/// From the database to the client.
async fn down(
    mut database: impl AsyncRead + Unpin,
    client: &mut (impl Sink<Message> + Unpin),
    bytes: &mut u64,
    moved: &Moved,
) -> End {
    let mut buf = vec![0u8; BUF];
    loop {
        let read = database.read(&mut buf).await;
        moved.now();
        match read {
            Ok(0) => return (CLOSE_NORMAL, Some("database closed the connection")),
            Ok(n) => {
                *bytes += n as u64;
                let piece = axum::body::Bytes::copy_from_slice(&buf[..n]);
                if client.send(Message::Binary(piece)).await.is_err() {
                    return (CLOSE_NORMAL, None);
                }
                moved.now();
            }
            Err(_) => return (CLOSE_ERROR, Some("upstream read failed")),
        }
    }
}

/// Pipes bytes both ways until either side closes or nothing has moved for `idle` ([`IDLE`]).
pub async fn relay(socket: WebSocket, upstream: TlsStream<TcpStream>, idle: Duration) -> Totals {
    let (to_client, from_client) = socket.split();
    carry(from_client, to_client, upstream, idle).await
}

/// Neither way waits for the other: a database that nobody takes the answers from reads no more questions, and then
/// both would wait for ever.
async fn carry(
    from_client: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
    mut to_client: impl Sink<Message> + Unpin,
    upstream: impl AsyncRead + AsyncWrite,
    idle: Duration,
) -> Totals {
    let (from_database, mut to_database) = tokio::io::split(upstream);
    let moved = Moved(Mutex::new(Instant::now()));
    let mut totals = Totals::default();
    let (code, reason) = tokio::select! {
        end = up(from_client, &mut to_database, &mut totals.bytes_in, &moved) => end,
        end = down(from_database, &mut to_client, &mut totals.bytes_out, &moved) => end,
        end = moved.rests(idle) => end,
    };
    totals.close_code = code;
    if let Some(reason) = reason {
        let frame = CloseFrame { code, reason: reason.into() };
        let _ = timeout(Duration::from_secs(5), to_client.send(Message::Close(Some(frame)))).await;
    }
    let _ = timeout(Duration::from_secs(2), to_database.shutdown()).await;
    totals
}

#[cfg(test)]
mod tests {
    use futures_util::{sink, stream};
    use tokio::io::{DuplexStream, duplex};
    use tokio::sync::mpsc;

    use super::*;

    const SOON: Duration = Duration::from_secs(20);

    /// A client that sends these pieces, one after the other without a pause, and stays.
    fn sends(pieces: Vec<Vec<u8>>) -> impl Stream<Item = Result<Message, axum::Error>> + Unpin {
        let pieces = pieces.into_iter().map(|piece| Ok(Message::Binary(piece.into())));
        stream::iter(pieces).chain(stream::pending())
    }

    /// What a client gets, in order.
    fn takes() -> (impl Sink<Message> + Unpin, mpsc::UnboundedReceiver<Message>) {
        let (to, got) = mpsc::unbounded_channel();
        let sink = sink::unfold(to, |to, message| async move { to.send(message).map(|()| to) });
        (Box::pin(sink), got)
    }

    /// The bytes and the last word of what a client got.
    fn read(mut got: mpsc::UnboundedReceiver<Message>) -> (Vec<u8>, Option<(u16, String)>) {
        let (mut bytes, mut end) = (Vec::new(), None);
        while let Ok(message) = got.try_recv() {
            match message {
                Message::Binary(piece) => bytes.extend_from_slice(&piece),
                Message::Close(Some(frame)) => end = Some((frame.code, frame.reason.to_string())),
                other => panic!("{other:?}"),
            }
        }
        (bytes, end)
    }

    /// Reads a little, answers with twice as much, and reads on once that is taken. Ends after `most` bytes.
    async fn answers_at_length(mut connection: DuplexStream, most: usize) {
        let (mut buf, mut have) = ([0; 512], 0);
        while have < most {
            let n = connection.read(&mut buf).await.unwrap();
            have += n;
            for _ in 0..2 {
                connection.write_all(&buf[..n]).await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn long_answers_come_while_the_client_still_asks() {
        let (upstream, database) = duplex(1024);
        let asked = 64 * 4096;
        let database = tokio::spawn(answers_at_length(database, asked));
        let (to_client, got) = takes();
        let pieces = (0..64).map(|n| vec![n; 4096]).collect();
        let totals = timeout(SOON, carry(sends(pieces), to_client, upstream, SOON * 2)).await.unwrap();
        database.await.unwrap();
        assert_eq!((totals.bytes_in, totals.bytes_out), (asked as u64, 2 * asked as u64));
        let (bytes, end) = read(got);
        assert_eq!(bytes.len(), 2 * asked);
        assert!(bytes.is_sorted(), "in the order of the questions");
        assert_eq!(end, Some((CLOSE_NORMAL, "database closed the connection".to_owned())));
        assert_eq!(totals.close_code, CLOSE_NORMAL);
    }

    #[tokio::test]
    async fn a_tunnel_in_which_nothing_moves_ends_also_when_it_is_full() {
        for pieces in [vec![], vec![vec![7; 4096]]] {
            // A database that takes 1 KiB and then neither reads nor writes.
            let (upstream, _database) = duplex(1024);
            let (to_client, got) = takes();
            let carried = carry(sends(pieces), to_client, upstream, Duration::from_millis(200));
            let totals = timeout(SOON, carried).await.unwrap();
            assert_eq!(totals.close_code, CLOSE_NORMAL);
            assert_eq!(read(got), (vec![], Some((CLOSE_NORMAL, "idle".to_owned()))));
        }
    }

    #[tokio::test]
    async fn the_last_words_of_a_database_that_takes_nothing_more_arrive() {
        let (nowhere, gone) = duplex(16);
        drop(gone);
        let (says, mut database) = duplex(1024);
        let (to_client, got) = takes();
        let last_words = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            database.write_all(b"too many connections").await.unwrap();
            drop(database);
        };
        let carried = carry(sends(vec![b"hello".to_vec()]), to_client, tokio::io::join(says, nowhere), SOON);
        let (totals, ()) = tokio::join!(carried, last_words);
        let closed = (CLOSE_NORMAL, "database closed the connection".to_owned());
        assert_eq!(read(got), (b"too many connections".to_vec(), Some(closed)));
        assert_eq!((totals.bytes_in, totals.bytes_out), (5, 20));
    }

    #[tokio::test]
    async fn a_client_ends_its_tunnel() {
        let text = || Ok(Message::Text("hello".into()));
        let broken = || Err(axum::Error::new(std::io::Error::other("broken")));
        for (last, code, says) in [
            (vec![], CLOSE_NORMAL, None),
            (vec![Ok(Message::Close(None))], CLOSE_NORMAL, None),
            (vec![text()], CLOSE_POLICY, Some((CLOSE_POLICY, "binary frames only".to_owned()))),
            (vec![broken()], CLOSE_ERROR, None),
        ] {
            let (upstream, mut database) = duplex(1024);
            let (to_client, got) = takes();
            let client = stream::iter([Ok(Message::Binary("hi".into())), Ok(Message::Ping("".into()))]);
            let totals =
                timeout(SOON, carry(client.chain(stream::iter(last)), to_client, upstream, SOON)).await.unwrap();
            assert_eq!((totals.close_code, totals.bytes_in, totals.bytes_out), (code, 2, 0));
            assert_eq!(read(got), (vec![], says));
            let mut heard = Vec::new();
            timeout(SOON, database.read_to_end(&mut heard)).await.unwrap().unwrap();
            assert_eq!(heard, b"hi");
        }
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn slots_limit_per_actor() {
        let slots = TunnelSlots::default();
        let a = Uuid::now_v7();
        let held: Vec<Slot> = (0..PER_ACTOR).map(|_| slots.acquire(a).expect("slot")).collect();
        assert!(slots.acquire(a).is_none());
        assert!(slots.acquire(Uuid::now_v7()).is_some());
        drop(held);
        assert_eq!(slots.open_for(a), 0);
        assert!(slots.acquire(a).is_some());
    }
}
