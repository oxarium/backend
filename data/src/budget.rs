//! One budget of bytes for the process (`docs/data-api.md` "Limits"): request bodies being read and
//! answers not yet sent are charged to it, so that neither many slow senders nor many slow readers
//! can make the process hold more than it has. A project holds at most half of it, so that one
//! project's flood leaves the others room.
//!
//! - What is charged is what has arrived or been built, never what a header announces.
//! - A request that has no room yet reads nothing of its body (it stays in the socket). One that
//!   reads is charged for its connection's buffers ([`READER`]) and for the buffer its body is in.
//! - The rows of an answer are charged as they arrive from the database, and the answer built from
//!   them goes on with that charge ([`Charged`]). It is one piece of memory, free only when its last
//!   byte is written, so the charge goes back then and not before ([`Ledger`], [`Timed`]). An
//!   answer that nobody takes is ended by [`Timed`]: the connection closes, the charge goes back.
//! - What a connection holds besides is bounded by [`Timed`]: hyper doubles its read buffer after
//!   every read that fills it, up to the largest head, and a read of [`READ`] never does.
//! - Small answers (under [`SMALL`]) are not charged: errors and single rows; the connection bound
//!   caps them.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, Take};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// The process's budget by default.
pub const BYTES: usize = 24 << 20;
/// Answers under this are not charged.
pub const SMALL: usize = 16 << 10;
/// Rows are charged each time this much of them has arrived.
pub const PART: usize = 16 << 10;
/// What a connection takes while a body is read from it: hyper's read buffer (8 KiB) and the part
/// before, still in hand.
pub const READER: usize = 16 << 10;
/// A body arrives into pieces of this size: all alike, so that what one leaves the next can use. (One
/// buffer that grows leaves holes of every size, and the allocator keeps them.)
const SEGMENT: usize = 8 << 10;
/// The most that one read takes from a connection: a byte less than hyper's first buffer.
const READ: u64 = 8191;
/// How many may wait for room at a time. A request that waits holds what its connection has read
/// already (hyper reads one part ahead), so past that it is refused at once.
const WAITING: usize = 128;
/// How many refused bodies are read to their end at a time ([`drain`]).
const DRAINS: usize = 128;
/// The part of an answer that the connection takes at a time.
const CHUNK: usize = 64 << 10;
/// An answer that the client does not take for this long ends its connection.
pub const UNREAD: Duration = Duration::from_secs(30);

pub struct Budget {
    total: Arc<Semaphore>,
    per_project: usize,
    waiting: Semaphore,
    drains: Semaphore,
}

impl Budget {
    pub fn new(bytes: usize) -> Self {
        let bytes = bytes.clamp(2 * PART, u32::MAX as usize);
        Self {
            total: Arc::new(Semaphore::new(bytes)),
            per_project: bytes / 2,
            waiting: Semaphore::new(WAITING),
            drains: Semaphore::new(DRAINS),
        }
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
    /// there is none by then, when `n` can never fit, or when [`WAITING`] others wait already.
    pub async fn charge(&self, project: Option<&Arc<Semaphore>>, n: usize, until: Instant) -> Option<Charge> {
        if n > self.per_project {
            return None;
        }
        let n32 = u32::try_from(n).ok()?;
        let now = || {
            let own = match project {
                Some(p) => Some(p.clone().try_acquire_many_owned(n32).ok()?),
                None => None,
            };
            let total = self.total.clone().try_acquire_many_owned(n32).ok()?;
            Some(Charge { total: Some(total), own })
        };
        if let Some(charge) = now() {
            return Some(charge);
        }
        let _place = self.waiting.try_acquire().ok()?;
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
    /// How long it waits for room, in all, before the answer is given up (`503`).
    pub wait: Duration,
    /// It is given up by then in any case: before the statement's own time is over.
    pub by: Instant,
}

/// One request's waits for room: as long as `wait` in all, not each time.
pub struct Patience<'a> {
    budget: &'a Budget,
    project: &'a Arc<Semaphore>,
    left: Duration,
    by: Option<Instant>,
}

impl<'a> Patience<'a> {
    pub fn new(budget: &'a Budget, project: &'a Arc<Semaphore>, wait: Duration) -> Self {
        Self { budget, project, left: wait, by: None }
    }

    pub fn of(rows: Rows<'a>) -> Self {
        Self { budget: rows.budget, project: rows.project, left: rows.wait, by: Some(rows.by) }
    }

    pub async fn charge(&mut self, n: usize) -> Option<Charge> {
        let started = Instant::now();
        let until = started + self.left;
        let until = self.by.map_or(until, |by| by.min(until));
        let charge = self.budget.charge(Some(self.project), n, until).await;
        self.left = self.left.saturating_sub(started.elapsed());
        charge
    }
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

/// Reads a body of at most `max` bytes by `until`, charged for what it takes. It waits for room at
/// most `wait` in all.
pub async fn read_body<B>(
    budget: &Budget,
    project: &Arc<Semaphore>,
    body: B,
    max: usize,
    until: Instant,
    wait: Duration,
) -> Result<(Bytes, Charge), BodyError>
where
    B: hyper::body::Body<Data = Bytes>,
{
    let mut room = Patience::new(budget, project, wait);
    // Before the first read, and until the last.
    let _reader = room.charge(READER).await.ok_or(BodyError::NoRoom)?;
    let mut body = std::pin::pin!(body);
    let mut held = Charge::default();
    let mut parts: Vec<Vec<u8>> = Vec::new();
    let mut len = 0;
    loop {
        let frame = match tokio::time::timeout_at(until, body.as_mut().frame()).await {
            Err(_) => return Err(BodyError::Late),
            Ok(None) => return Ok((joined(parts, len), held)),
            Ok(Some(Err(_))) => return Err(BodyError::Broken),
            Ok(Some(Ok(frame))) => frame,
        };
        let Ok(data) = frame.into_data() else { continue };
        len += data.len();
        if len > max {
            return Err(BodyError::TooLarge);
        }
        // Copied, never kept: a part is a piece of the connection's read buffer, and a few bytes
        // of it would hold all of that buffer.
        if parts.is_empty() && body.is_end_stream() {
            // Whole in one part, as most are.
            held.merge(room.charge(len).await.ok_or(BodyError::NoRoom)?);
            return Ok((Bytes::copy_from_slice(&data), held));
        }
        let mut rest = &data[..];
        while !rest.is_empty() {
            let free = parts.last().map_or(0, |p| p.capacity() - p.len());
            if free == 0 {
                held.merge(room.charge(SEGMENT).await.ok_or(BodyError::NoRoom)?);
                parts.push(Vec::with_capacity(SEGMENT));
                continue;
            }
            let (now, later) = rest.split_at(free.min(rest.len()));
            if let Some(part) = parts.last_mut() {
                part.extend_from_slice(now);
            }
            rest = later;
        }
    }
}

/// The parts as one piece, each let go once it is copied.
fn joined(parts: Vec<Vec<u8>>, len: usize) -> Bytes {
    let mut all = Vec::with_capacity(len);
    for part in parts {
        all.extend_from_slice(&part);
    }
    Bytes::from(all)
}

/// Reads the rest of a body that is refused, at most `max` bytes and for at most `within`, and keeps
/// nothing of it. A connection closed with unread bytes is reset, and the reset can overtake the
/// answer: the client would see a broken connection in place of its `401`. Only [`DRAINS`] at a time;
/// past that the connection is closed as it is.
pub async fn drain<B>(budget: &Budget, body: B, max: usize, within: Duration)
where
    B: hyper::body::Body<Data = Bytes>,
{
    let Ok(_place) = budget.drains.try_acquire() else { return };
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

/// The answers a connection has taken whole but not yet written to its socket: charged until
/// [`Timed`] has written them. One per connection, shared by its stream and its requests.
#[derive(Default)]
pub struct Ledger {
    taken: Mutex<Taken>,
}

#[derive(Default)]
struct Taken {
    /// Bytes taken and not yet written.
    unwritten: usize,
    /// The charge of the answers whose last part was taken.
    held: Charge,
}

impl Ledger {
    /// The connection took a part of an answer; with the last part goes the answer's charge.
    fn take(&self, part: usize, last: Charge) {
        let mut taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        taken.unwritten += part;
        taken.held.merge(last);
    }

    /// The socket took `n` bytes (heads too: they only bring the end a few hundred bytes nearer).
    fn written(&self, n: usize) {
        let mut taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        taken.unwritten = taken.unwritten.saturating_sub(n);
        if taken.unwritten == 0 {
            taken.held = Charge::default();
        }
    }

    pub fn bytes(&self) -> usize {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner).held.bytes()
    }
}

/// An answer's body, given to the connection part by part. It holds its charge until the last part
/// is taken, then the connection's [`Ledger`] does until that is written.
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
        let last = if self.rest.is_empty() { std::mem::take(&mut self.charge) } else { Charge::default() };
        if let Some(ledger) = &self.ledger {
            ledger.take(n, last);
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
/// goes back. One read takes at most [`READ`].
pub struct Timed<S> {
    inner: Take<S>,
    after: Duration,
    stuck: Option<Pin<Box<tokio::time::Sleep>>>,
    ledger: Arc<Ledger>,
}

impl<S: AsyncRead> Timed<S> {
    pub fn new(inner: S, after: Duration) -> Self {
        Self { inner: inner.take(READ), after, stuck: None, ledger: Arc::new(Ledger::default()) }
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
        self.inner.set_limit(READ);
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Timed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match Pin::new(self.inner.get_mut()).poll_write(cx, buf) {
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
        match Pin::new(self.inner.get_mut()).poll_write_vectored(cx, bufs) {
            Poll::Pending => self.pending(cx).map(|r| r.map(|()| 0)),
            done => {
                self.stuck = None;
                self.wrote(&done);
                done
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.get_ref().is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(self.inner.get_mut()).poll_flush(cx) {
            Poll::Pending => self.pending(cx),
            done => {
                self.stuck = None;
                done
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_shutdown(cx)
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
        assert_eq!(charge.bytes(), 100 << 10, "one part: exactly its size");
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

    #[tokio::test]
    async fn only_so_many_wait_for_room() {
        let budget = Arc::new(Budget::new(64 << 10));
        let a = budget.project();
        let all = budget.charge(Some(&a), 32 << 10, Instant::now()).await.unwrap();
        let until = Instant::now() + Duration::from_secs(60);
        let mut waiters = tokio::task::JoinSet::new();
        for _ in 0..WAITING {
            let (budget, a) = (budget.clone(), a.clone());
            waiters.spawn(async move { budget.charge(Some(&a), 1, until).await.is_some() });
        }
        while budget.waiting.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        assert!(budget.charge(Some(&a), 1, until).await.is_none(), "refused at once");
        let b = budget.project();
        assert!(budget.charge(Some(&b), 1 << 10, until).await.is_some(), "another project has room and need not wait");
        drop(all);
        assert!(waiters.join_all().await.into_iter().all(|got| got), "the others get theirs");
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
        assert!((30_000..=30_000 + SEGMENT).contains(&charge.bytes()), "a segment more at most: {}", charge.bytes());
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
    async fn an_answer_gives_its_charge_back_when_it_is_written() {
        let budget = Budget::new(1 << 20);
        let charge = budget.charge(None, 200 << 10, Instant::now() + Duration::from_millis(50)).await.unwrap();
        let ledger = Arc::new(Ledger::default());
        let mut body = Charged::new(Bytes::from(vec![1u8; 200 << 10]), charge, Some(ledger.clone()));
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first.len(), CHUNK);
        ledger.written(CHUNK);
        assert_eq!(budget.free(), (1 << 20) - (200 << 10), "one piece of memory: charged whole to its end");
        let rest = body.collect().await.unwrap().to_bytes();
        assert_eq!(rest.len(), (200 << 10) - CHUNK);
        assert_eq!((budget.free(), ledger.bytes()), ((1 << 20) - (200 << 10), 200 << 10), "taken, not written");
        ledger.written(rest.len() - 1);
        assert_eq!(ledger.bytes(), 200 << 10);
        ledger.written(1);
        assert_eq!(budget.free(), 1 << 20);
    }
}
