//! One budget of bytes for the process (`docs/data-api.md` "Limits"): request bodies being read and
//! answers not yet sent are charged to it, so that neither many slow senders nor many slow readers
//! can make the process hold more than it has. A project holds at most half of it, so that one
//! project's flood leaves the others room.
//!
//! - What is charged is what has arrived or been built, never what a header announces.
//! - A body is charged frame by frame: room for the next part is taken before it is read, so a
//!   request that waits for room holds nothing of its body yet (it stays in the socket).
//! - The rows of an answer are charged as they arrive from the database, the answer built from them
//!   goes on with that charge ([`Charged`]), and what the HTTP connection has taken but not yet
//!   written stays charged until the socket has it ([`Ledger`], [`Timed`]). An answer that nobody
//!   takes is ended by [`Timed`]: the connection closes and the charge goes back.
//! - Small answers (under [`SMALL`]) are not charged: errors and single rows; the connection bound
//!   caps them.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// The process's budget by default.
pub const BYTES: usize = 24 << 20;
/// Answers under this are not charged.
pub const SMALL: usize = 16 << 10;
/// Room asked for before each part of a body is read.
pub const PART: usize = 16 << 10;
/// What an answer gives back each time the client takes a part.
const CHUNK: usize = 64 << 10;
/// An answer that the client does not take for this long ends its connection.
pub const UNREAD: Duration = Duration::from_secs(30);

pub struct Budget {
    total: Arc<Semaphore>,
    per_project: usize,
}

impl Budget {
    pub fn new(bytes: usize) -> Self {
        let bytes = bytes.clamp(2 * PART, u32::MAX as usize);
        Self { total: Arc::new(Semaphore::new(bytes)), per_project: bytes / 2 }
    }

    /// A project's share: at most half of the budget.
    pub fn project(&self) -> Arc<Semaphore> {
        Arc::new(Semaphore::new(self.per_project))
    }

    /// Bytes free in the whole budget now.
    pub fn free(&self) -> usize {
        self.total.available_permits()
    }

    /// `n` bytes for a project (or for no project), waiting until `until` for room; `None` when
    /// there is none by then, or when `n` can never fit.
    pub async fn charge(&self, project: Option<&Arc<Semaphore>>, n: usize, until: Instant) -> Option<Charge> {
        if n > self.per_project {
            return None;
        }
        let n32 = u32::try_from(n).ok()?;
        let wait = async {
            // The project's share first: one project's waiters never hold the whole budget.
            let own = match project {
                Some(p) => Some(p.clone().acquire_many_owned(n32).await.ok()?),
                None => None,
            };
            let total = self.total.clone().acquire_many_owned(n32).await.ok()?;
            Some(Charge { total: Some(total), own })
        };
        tokio::time::timeout_at(until, wait).await.ok().flatten()
    }
}

/// Bytes held in the budget; given back when dropped (or in parts, [`Charge::give_back`]).
#[derive(Debug, Default)]
pub struct Charge {
    total: Option<OwnedSemaphorePermit>,
    own: Option<OwnedSemaphorePermit>,
}

impl Charge {
    pub fn bytes(&self) -> usize {
        self.total.as_ref().map_or(0, OwnedSemaphorePermit::num_permits)
    }

    /// Adds another charge to this one.
    pub fn merge(&mut self, other: Charge) {
        fn join(a: &mut Option<OwnedSemaphorePermit>, b: Option<OwnedSemaphorePermit>) {
            match (a.as_mut(), b) {
                (Some(a), Some(b)) => a.merge(b),
                (None, b) => *a = b,
                (Some(_), None) => {}
            }
        }
        join(&mut self.total, other.total);
        join(&mut self.own, other.own);
    }

    /// Takes `n` bytes of this charge out as a charge of its own (fewer if it holds fewer).
    pub fn split(&mut self, n: usize) -> Charge {
        let n = n.min(self.bytes());
        let total = self.total.as_mut().and_then(|t| t.split(n));
        let own = self.own.as_mut().and_then(|o| {
            let n = n.min(o.num_permits());
            o.split(n)
        });
        Charge { total, own }
    }

    /// Gives `n` bytes back now (fewer if it holds fewer).
    pub fn give_back(&mut self, n: usize) {
        let n = n.min(self.bytes());
        if let Some(t) = self.total.as_mut() {
            drop(t.split(n));
        }
        if let Some(o) = self.own.as_mut() {
            let n = n.min(o.num_permits());
            drop(o.split(n));
        }
    }
}

/// Where the rows of an answer are charged as they arrive from the database.
#[derive(Clone, Copy)]
pub struct Rows<'a> {
    pub budget: &'a Budget,
    pub project: &'a Arc<Semaphore>,
    /// How long it waits for room before the answer is given up (`503`).
    pub wait: Duration,
}

/// Why a body was not read.
#[derive(Debug, PartialEq, Eq)]
pub enum BodyError {
    /// No room in the budget in time: `503`.
    NoRoom,
    /// Larger than `max`: `413`.
    TooLarge,
    /// It did not arrive within the time given: `408`.
    Late,
    /// The client broke it off.
    Broken,
}

/// Reads a body of at most `max` bytes by `until`, charging what it takes; room is waited for at
/// most `room_until` each time.
pub async fn read_body<B>(
    budget: &Budget,
    project: &Arc<Semaphore>,
    body: B,
    max: usize,
    until: Instant,
    room_until: Duration,
) -> Result<(Bytes, Charge), BodyError>
where
    B: hyper::body::Body<Data = Bytes>,
{
    let mut body = std::pin::pin!(body);
    let mut held = Charge::default();
    let mut all: Vec<u8> = Vec::new();
    loop {
        // Room for the next part before it is read: one that waits leaves it in the socket. A byte
        // more than `max` never fits, so a buffer of `max` needs none to see the end.
        if all.len() == all.capacity() && all.len() < max {
            grow(budget, project, &mut all, &mut held, 1, max, room_until).await?;
        }
        let frame = match tokio::time::timeout_at(until, body.as_mut().frame()).await {
            Err(_) => return Err(BodyError::Late),
            Ok(None) => break,
            Ok(Some(Err(_))) => return Err(BodyError::Broken),
            Ok(Some(Ok(frame))) => frame,
        };
        let Ok(data) = frame.into_data() else { continue };
        if data.len() > max - all.len() {
            return Err(BodyError::TooLarge);
        }
        if data.len() > all.capacity() - all.len() {
            grow(budget, project, &mut all, &mut held, data.len(), max, room_until).await?;
        }
        // Copied, never kept: a part is a piece of the connection's read buffer, and a few bytes
        // of it would hold all of that buffer.
        all.extend_from_slice(&data);
    }
    Ok((Bytes::from(all), held))
}

/// Makes room for `more` bytes in a body's buffer (at most `max` in all). The charge is what the
/// buffer takes, not what is in it: at most a quarter more, or a [`PART`].
async fn grow(
    budget: &Budget,
    project: &Arc<Semaphore>,
    all: &mut Vec<u8>,
    held: &mut Charge,
    more: usize,
    max: usize,
    wait: Duration,
) -> Result<(), BodyError> {
    let step = more.max(PART).max(all.capacity() / 4);
    let size = (all.len() + step).min(max).max(all.len() + more);
    let charge =
        budget.charge(Some(project), size - held.bytes(), Instant::now() + wait).await.ok_or(BodyError::NoRoom)?;
    held.merge(charge);
    all.reserve_exact(size - all.len());
    Ok(())
}

/// Reads the rest of a body that is refused, at most `max` bytes and for at most `within`, and keeps
/// nothing of it. A connection closed with unread bytes is reset, and the reset can overtake the
/// answer: the client would see a broken connection in place of its `401`.
pub async fn drain<B>(body: B, max: usize, within: Duration)
where
    B: hyper::body::Body<Data = Bytes>,
{
    let mut body = std::pin::pin!(body);
    let mut left = max;
    let rest = async {
        while let Some(Ok(frame)) = body.as_mut().frame().await {
            let n = frame.data_ref().map_or(0, Bytes::len);
            if n > left {
                break;
            }
            left -= n;
        }
    };
    let _ = tokio::time::timeout(within, rest).await;
}

/// What a connection has taken of its answers but not yet written to its socket: charged until
/// [`Timed`] has written it. One per connection, shared by its stream and its requests.
#[derive(Default)]
pub struct Ledger {
    held: Mutex<Charge>,
}

impl Ledger {
    fn hold(&self, part: Charge) {
        self.held.lock().unwrap_or_else(PoisonError::into_inner).merge(part);
    }

    fn written(&self, n: usize) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.bytes() > 0 {
            held.give_back(n);
        }
    }

    pub fn bytes(&self) -> usize {
        self.held.lock().unwrap_or_else(PoisonError::into_inner).bytes()
    }
}

/// An answer's body that holds its charge until the client has taken it, part by part.
pub struct Charged {
    rest: Bytes,
    charge: Charge,
    ledger: Option<Arc<Ledger>>,
}

impl Charged {
    pub fn new(body: Bytes, charge: Charge, ledger: Option<Arc<Ledger>>) -> Self {
        Self { rest: body, charge, ledger }
    }

    pub fn plain(body: Bytes) -> Self {
        Self { rest: body, charge: Charge::default(), ledger: None }
    }
}

impl hyper::body::Body for Charged {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        if self.rest.is_empty() {
            self.charge = Charge::default();
            return Poll::Ready(None);
        }
        let n = self.rest.len().min(CHUNK);
        let part = self.rest.split_to(n);
        // What the connection takes now stays charged until it is written to the socket.
        let taken = self.charge.split(n);
        if let Some(ledger) = &self.ledger {
            ledger.hold(taken);
        }
        Poll::Ready(Some(Ok(hyper::body::Frame::data(part))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.rest.len() as u64)
    }
}

/// A connection's stream that fails a write which could not go on for [`UNREAD`] (or the time
/// given): a client that does not take its answer loses the connection, and the answer's charge
/// goes back.
pub struct Timed<S> {
    inner: S,
    after: Duration,
    stuck: Option<Pin<Box<tokio::time::Sleep>>>,
    ledger: Arc<Ledger>,
}

impl<S> Timed<S> {
    pub fn new(inner: S, after: Duration) -> Self {
        Self { inner, after, stuck: None, ledger: Arc::new(Ledger::default()) }
    }

    /// The connection's ledger: put it in each request's extensions ([`Service::handle`] takes it
    /// from there).
    ///
    /// [`Service::handle`]: crate::server::Service::handle
    pub fn ledger(&self) -> Arc<Ledger> {
        self.ledger.clone()
    }

    fn wrote(&mut self, r: &Poll<std::io::Result<usize>>) {
        if let Poll::Ready(Ok(n)) = r {
            self.ledger.written(*n);
        }
    }

    fn pending(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let after = self.after;
        let sleep = self.stuck.get_or_insert_with(|| Box::pin(tokio::time::sleep(after)));
        match sleep.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(std::io::ErrorKind::TimedOut.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Timed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Timed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Pending => self.pending(cx).map(|r| r.map(|()| 0)),
            done => {
                self.stuck = None;
                self.wrote(&done);
                done
            }
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write_vectored(cx, bufs) {
            Poll::Pending => self.pending(cx).map(|r| r.map(|()| 0)),
            done => {
                self.stuck = None;
                self.wrote(&done);
                done
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => self.pending(cx),
            done => {
                self.stuck = None;
                done
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[tokio::test]
    async fn a_project_holds_at_most_half_and_what_is_given_back_is_free_again() {
        let budget = Budget::new(64 << 10);
        let (a, b) = (budget.project(), budget.project());
        let soon = || Instant::now() + Duration::from_millis(50);
        let mut first = budget.charge(Some(&a), 32 << 10, soon()).await.unwrap();
        assert!(budget.charge(Some(&a), 1, soon()).await.is_none(), "A's half is used");
        let second = budget.charge(Some(&b), 32 << 10, soon()).await.unwrap();
        assert_eq!(budget.free(), 0);
        assert!(budget.charge(None, 1, soon()).await.is_none());
        first.give_back(1 << 10);
        assert_eq!(budget.free(), 1 << 10);
        assert!(budget.charge(Some(&a), 1 << 10, soon()).await.is_some());
        drop(second);
        assert!(budget.charge(Some(&b), 40 << 10, soon()).await.is_none(), "never more than half");
    }

    #[tokio::test]
    async fn a_body_is_charged_as_it_arrives_and_bounded() {
        let budget = Budget::new(1 << 20);
        let a = budget.project();
        let body = http_body_util::Full::new(Bytes::from(vec![7u8; 100 << 10]));
        let until = Instant::now() + Duration::from_secs(1);
        let (bytes, charge) = read_body(&budget, &a, body, 1 << 20, until, Duration::from_millis(50)).await.unwrap();
        assert_eq!(bytes.len(), 100 << 10);
        assert!((100 << 10..=125 << 10).contains(&charge.bytes()), "a quarter more at most: {}", charge.bytes());
        assert_eq!(budget.free(), (1 << 20) - charge.bytes());
        drop(charge);
        // Exactly `max` is taken, a byte more is not.
        let full = http_body_util::Full::new(Bytes::from(vec![7u8; 100 << 10]));
        assert!(read_body(&budget, &a, full, 100 << 10, until, Duration::from_millis(50)).await.is_ok());
        let big = http_body_util::Full::new(Bytes::from(vec![7u8; 200 << 10]));
        let err = read_body(&budget, &a, big, 100 << 10, until, Duration::from_millis(50)).await.err();
        assert_eq!(err, Some(BodyError::TooLarge));
        assert_eq!(budget.free(), 1 << 20, "nothing held after a refusal");
    }

    /// Bodies whose parts are a few bytes each, every one a piece of a large buffer.
    #[tokio::test]
    async fn small_parts_of_large_buffers_are_not_kept() {
        let budget = Budget::new(1 << 20);
        let a = budget.project();
        let buffers: Vec<Bytes> = (0..3000).map(|_| Bytes::from(vec![b'x'; 64])).collect();
        let parts = buffers.iter().map(|b| Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(b.slice(..10))));
        let body = Parts(parts.collect::<Vec<_>>().into_iter());
        let until = Instant::now() + Duration::from_secs(5);
        let (bytes, charge) = read_body(&budget, &a, body, 1 << 20, until, Duration::from_millis(50)).await.unwrap();
        assert_eq!(bytes.len(), 30_000);
        assert!(charge.bytes() >= 30_000 && charge.bytes() <= 30_000 + PART, "{}", charge.bytes());
        assert!(buffers.iter().all(Bytes::is_unique), "nothing holds the buffers");
    }

    struct Parts(std::vec::IntoIter<Result<hyper::body::Frame<Bytes>, std::convert::Infallible>>);

    impl hyper::body::Body for Parts {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            Poll::Ready(self.0.next())
        }
    }

    #[tokio::test]
    async fn an_answer_gives_its_charge_back_as_it_is_taken() {
        let budget = Budget::new(1 << 20);
        let charge = budget.charge(None, 200 << 10, Instant::now() + Duration::from_millis(50)).await.unwrap();
        let ledger = Arc::new(Ledger::default());
        let mut body = Charged::new(Bytes::from(vec![1u8; 200 << 10]), charge, Some(ledger.clone()));
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first.len(), CHUNK);
        assert_eq!(budget.free(), (1 << 20) - (200 << 10), "taken but not written: still charged");
        assert_eq!(ledger.bytes(), CHUNK);
        ledger.written(CHUNK);
        assert_eq!(budget.free(), (1 << 20) - (200 << 10) + CHUNK);
        let rest = body.collect().await.unwrap().to_bytes();
        assert_eq!(rest.len(), (200 << 10) - CHUNK);
        ledger.written(200 << 10);
        assert_eq!(budget.free(), 1 << 20);
    }
}
