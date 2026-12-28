//! One budget of bytes for the process (`docs/data-api.md` "Limits"): request bodies being read and
//! answers not yet sent are charged to it, so that neither many slow senders nor many slow readers
//! can make the process hold more than it has. A project holds at most half of it, so that one
//! project's flood leaves the others room.
//!
//! - What is charged is what has arrived or been built, never what a request's header announces.
//! - A request that has no room yet reads nothing of its body (it stays in the socket). One that
//!   reads is charged for its connection's buffers ([`READER`]) and for the buffer its body is in.
//! - What a request turns into is charged like what it brings: its head when that is large ([`head`]),
//!   and its statement with the parameters and settings while it waits and runs. The task that runs it
//!   holds these charges, so they last as long as it does, also when its client has gone.
//! - The rows of an answer are charged as they arrive from the database, a large one before it is
//!   read. The answer is put together from them part by part as the client takes it ([`Payload`],
//!   [`Charged`]), so a page is never there twice, and a row's charge goes back when what holds it is
//!   written ([`Ledger`], [`Timed`]). An answer that nobody takes is ended by [`Timed`]: the
//!   connection closes, the charge goes back.
//! - What waits for room is charged to nobody yet, so it is counted by what it holds ([`WAITING`]).
//! - What a connection holds besides is bounded by [`Timed`]: hyper doubles its read buffer after
//!   every read that fills it, up to the largest head, and a read of [`READ`] never does.
//! - A head that is larger than a connection's first buffer counts while it is read: only [`HEADS`] of them
//!   are at a time. It is no project's yet, so it is not in the budget, where heads without an end could take
//!   the room of all projects. When its request is known the project pays for it.
//! - Small answers (under [`SMALL`]) are not charged: errors and single rows; the connection bound
//!   caps them.

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, Take};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// The process's budget by default. The process has 64 MiB; a thousand connections with a request
/// each take about 25 beside this (tests/attack.rs), and half of it holds the largest answer (8).
pub const BYTES: usize = 18 << 20;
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
const READ: usize = 8191;
/// The most that all who wait for room hold meanwhile, charged to nobody: past that a request is refused
/// at once.
const WAITING: usize = 1 << 20;
/// What a request that waits counts for at least: what its connection has read already (hyper reads one
/// part ahead).
const WAITER: usize = 8 << 10;
/// The most that the connections hold whose refused bodies are read to their end ([`drain`]).
const DRAINS: usize = 1 << 20;
/// What hyper has room for in its buffer before each read. A head that came with the first read fits the first
/// buffer of its connection, which every connection has.
const HEAD_FREE: usize = 8 << 10;
/// Larger heads that are read at a time, of all connections: up to 64 KiB of buffer each. A router sends a head
/// that it has whole, so one is read in microseconds.
pub const HEADS: usize = 32;
/// The part of an answer that the connection takes at a time.
const CHUNK: usize = 64 << 10;
/// An answer that the client does not take for this long ends its connection.
pub const UNREAD: Duration = Duration::from_secs(30);

pub struct Budget {
    total: Arc<Semaphore>,
    per_project: usize,
    waiting: Semaphore,
    drains: Semaphore,
    heads: Arc<Semaphore>,
}

impl Budget {
    pub fn new(bytes: usize) -> Self {
        let bytes = bytes.clamp(2 * PART, u32::MAX as usize);
        Self {
            total: Arc::new(Semaphore::new(bytes)),
            per_project: bytes / 2,
            waiting: Semaphore::new(WAITING),
            drains: Semaphore::new(DRAINS),
            heads: Arc::new(Semaphore::new(HEADS)),
        }
    }

    /// The places of the larger heads, for [`Timed`].
    pub fn heads(&self) -> Arc<Semaphore> {
        self.heads.clone()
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
    /// there is none by then, when `n` can never fit, or when those who wait hold [`WAITING`] already.
    /// `holds`: what the caller has already of what it asks room for, or beside it, while it waits.
    pub async fn charge(
        &self,
        project: Option<&Arc<Semaphore>>,
        n: usize,
        holds: usize,
        until: Instant,
    ) -> Option<Charge> {
        if n > self.per_project {
            return None;
        }
        if let Some(charge) = self.now(project, n) {
            return Some(charge);
        }
        let n32 = u32::try_from(n).ok()?;
        let _place = self.waiting.try_acquire_many(u32::try_from(holds.max(WAITER)).ok()?).ok()?;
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

    /// The same without waiting: `None` when they are not free now.
    pub fn now(&self, project: Option<&Arc<Semaphore>>, n: usize) -> Option<Charge> {
        let n = u32::try_from(n).ok()?;
        let own = match project {
            Some(p) => Some(p.clone().try_acquire_many_owned(n).ok()?),
            None => None,
        };
        let total = self.total.clone().try_acquire_many_owned(n).ok()?;
        Some(Charge { total: Some(total), own })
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
    fn split(&mut self, n: usize) -> Charge {
        let n = n.min(self.bytes());
        let total = self.total.as_mut().and_then(|t| t.split(n));
        let own = self.own.as_mut().and_then(|o| o.split(n.min(o.num_permits())));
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
pub struct Room<'a> {
    pub budget: &'a Budget,
    pub project: &'a Arc<Semaphore>,
    /// How long it waits for room, in all, before the answer is given up (`503`).
    pub wait: Duration,
    /// It is given up by then in any case: before the statement's own time is over.
    pub by: Instant,
    /// The most bytes of rows: past that the answer is refused, however much room there is.
    pub max: usize,
}

/// One request's waits: as long as `wait` in all, not each time.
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

    pub fn of(rows: Room<'a>) -> Self {
        Self { budget: rows.budget, project: rows.project, left: rows.wait, by: Some(rows.by) }
    }

    /// As [`Budget::charge`].
    pub async fn charge(&mut self, n: usize, holds: usize) -> Option<Charge> {
        let started = Instant::now();
        let until = started + self.left;
        let until = self.by.map_or(until, |by| by.min(until));
        let charge = self.budget.charge(Some(self.project), n, holds, until).await;
        self.left = self.left.saturating_sub(started.elapsed());
        charge
    }

    /// Waits for something else out of the same time; `None` when it did not come.
    pub async fn wait<T>(&mut self, what: impl Future<Output = T>) -> Option<T> {
        let started = Instant::now();
        let came = tokio::time::timeout(self.left, what).await.ok();
        self.left = self.left.saturating_sub(started.elapsed());
        came
    }

    /// How long it may still wait.
    pub fn left(&self) -> Duration {
        self.left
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

/// Reads a body of at most `max` bytes by `until`, charged for what it takes.
pub async fn read_body<B>(
    room: &mut Patience<'_>,
    body: B,
    max: usize,
    until: Instant,
) -> Result<(Bytes, Charge), BodyError>
where
    B: hyper::body::Body<Data = Bytes>,
{
    // Before the first read, and until the last.
    let _reader = room.charge(READER, 0).await.ok_or(BodyError::NoRoom)?;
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
            held.merge(room.charge(len, 0).await.ok_or(BodyError::NoRoom)?);
            return Ok((Bytes::copy_from_slice(&data), held));
        }
        let mut rest = &data[..];
        while !rest.is_empty() {
            let free = parts.last().map_or(0, |p| p.capacity() - p.len());
            if free == 0 {
                held.merge(room.charge(SEGMENT, 0).await.ok_or(BodyError::NoRoom)?);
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
/// answer: the client would see a broken connection in place of its `401`. Only while the connections it
/// does this for hold less than [`DRAINS`] in all, this one `holds`; past that it is closed as it is.
pub async fn drain<B>(budget: &Budget, body: B, max: usize, holds: usize, within: Duration)
where
    B: hyper::body::Body<Data = Bytes>,
{
    let Ok(holds) = u32::try_from(holds.max(WAITER)) else { return };
    let Ok(_place) = budget.drains.try_acquire_many(holds) else { return };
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

/// Where a connection is ([`Ledger`]): it brought no request yet,
const NEW: u8 = 0;
/// one is under way, and what is read is its body,
const UNDER_WAY: u8 = 1;
/// its answer is there, so that the next read is of another head,
const ANSWERED: u8 = 2;
/// or such a head is read.
const NEXT: u8 = 3;

/// What a connection's stream and its requests know of each other: how much was read of a head, and what the
/// connection has taken of its answers and not yet written to its socket, charged until [`Timed`] has written
/// it, and whether anything still waits there. One per connection.
#[derive(Default)]
pub struct Ledger {
    /// Parts in the order they are written, with what each holds; the last one also has its request's place.
    taken: Mutex<VecDeque<(usize, Charge, Option<OwnedSemaphorePermit>)>>,
    /// [`NEW`] and the others. Only the connection's own task looks at this and at `read`.
    at: AtomicU8,
    /// What was read of a head that is larger than the first buffer; 0 of any other.
    read: AtomicUsize,
    /// The place of such a head ([`HEADS`]), until it is charged to its project or the connection ends.
    place: Mutex<Option<OwnedSemaphorePermit>>,
    /// Whether something of the answers so far has not left yet. Only the connection's own task looks at this, too.
    waits: AtomicBool,
}

impl Ledger {
    /// A request begins, and carries this ledger ([`Service::handle`] takes it from there): to be called in the
    /// moment that its head is complete, for what is read from here on is its body.
    ///
    /// [`Service::handle`]: crate::server::Service::handle
    pub fn begins<B>(self: &Arc<Self>, req: &mut hyper::Request<B>) {
        self.at.store(UNDER_WAY, Ordering::Relaxed);
        req.extensions_mut().insert(self.clone());
    }

    /// What the head of the request under way takes beside the first buffer: the connection's read buffer, which
    /// stays as large for as long as the connection is open. It has room for [`HEAD_FREE`] more before each
    /// read, in whatever pieces the head came, and doubles for it.
    pub fn head(&self) -> usize {
        match self.read.load(Ordering::Relaxed) {
            0 => 0,
            read => (read + HEAD_FREE).next_power_of_two(),
        }
    }

    /// The request's answer is there.
    pub fn answered(&self) {
        self.at.store(ANSWERED, Ordering::Relaxed);
    }

    /// Resolves when all answers so far have left. For what is a part of the connection's own task, which is woken
    /// then ([`Timed`]).
    pub async fn left(&self) {
        poll_fn(|_| if self.waits.load(Ordering::Relaxed) { Poll::Pending } else { Poll::Ready(()) }).await;
    }

    /// The socket has taken all that there was. `true`: something had to wait for that.
    fn flushed(&self) -> bool {
        self.waits.swap(false, Ordering::Relaxed)
    }

    /// Whether the connection has brought a request.
    pub fn asked(&self) -> bool {
        self.at.load(Ordering::Relaxed) != NEW
    }

    /// Someone else counts the head from here on.
    pub fn leaves_the_heads(&self) {
        *self.place.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn take(&self, part: usize, charge: Charge, place: Option<OwnedSemaphorePermit>) {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner).push_back((part, charge, place));
    }

    /// The socket took `n` bytes (heads too: they only bring the end a few hundred bytes nearer).
    fn written(&self, mut n: usize) {
        let mut taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some((left, ..)) = taken.front_mut() {
            if *left > n {
                *left -= n;
                return;
            }
            n -= *left;
            taken.pop_front();
        }
    }

    pub fn bytes(&self) -> usize {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner).iter().map(|(_, c, _)| c.bytes()).sum()
    }
}

/// An answer's bytes: one piece, or rows still as the database sent them.
#[derive(Debug)]
pub enum Payload {
    Whole(Bytes),
    Rows(Box<Rows>),
}

/// Rows of JSON with commas between them, as an array or without its brackets.
#[derive(Debug)]
pub struct Rows {
    rows: std::vec::IntoIter<Bytes>,
    /// What is left of the row under way, and how long it was.
    row: Bytes,
    whole: usize,
    brackets: bool,
    begun: bool,
    /// Bytes left in all.
    len: usize,
}

impl From<Bytes> for Payload {
    fn from(b: Bytes) -> Self {
        Self::Whole(b)
    }
}

impl Payload {
    pub fn rows(rows: Vec<Bytes>, brackets: bool) -> Self {
        let commas = rows.len().saturating_sub(1);
        let len = rows.iter().map(Bytes::len).sum::<usize>() + commas + if brackets { 2 } else { 0 };
        let rows = rows.into_iter();
        Self::Rows(Box::new(Rows { rows, row: Bytes::new(), whole: 0, brackets, begun: false, len }))
    }

    /// Bytes left.
    pub fn len(&self) -> usize {
        match self {
            Self::Whole(b) => b.len(),
            Self::Rows(r) => r.len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// At most the next `max` bytes, and how many of the rows' bytes are free once these are written. The
    /// last part has none left to say: with it everything is.
    pub fn part(&mut self, max: usize) -> (Bytes, usize) {
        match self {
            Self::Whole(b) => (b.split_to(b.len().min(max)), 0),
            Self::Rows(r) => r.part(max),
        }
    }
}

impl Rows {
    /// Short rows are put together, and each is let go when it is copied. One that is longer than a part is
    /// not there twice: it goes out in pieces of its own buffer, which is free with the last of them.
    fn part(&mut self, max: usize) -> (Bytes, usize) {
        let size = self.len.min(max);
        let mut out = BytesMut::new();
        let mut free = 0;
        while out.len() < size {
            if self.row.is_empty() {
                let before = self.next();
                if out.capacity() == 0 {
                    out.reserve(if self.whole > max { 1 } else { size });
                }
                out.extend(before);
                continue;
            }
            if self.whole > max {
                if !out.is_empty() {
                    break;
                }
                let piece = self.row.split_to(self.row.len().min(max));
                self.len -= piece.len();
                return (piece, if self.row.is_empty() { self.whole } else { 0 });
            }
            if out.capacity() == 0 {
                out.reserve(size);
            }
            let n = self.row.len().min(size - out.len());
            out.put(self.row.split_to(n));
            if self.row.is_empty() {
                free += self.whole;
            }
        }
        self.len -= out.len();
        (out.freeze(), free)
    }

    /// Goes on to the next row; what stands before it, or at the end.
    fn next(&mut self) -> Option<u8> {
        let first = !std::mem::replace(&mut self.begun, true);
        let row = self.rows.next();
        let before = match (first, &row) {
            (true, _) => self.brackets.then_some(b'['),
            (false, Some(_)) => Some(b','),
            (false, None) => Some(b']'),
        };
        self.row = row.unwrap_or_default();
        self.whole = self.row.len();
        before
    }
}

/// An answer's body, given to the connection part by part. It holds the charge of what is left;
/// that of a part goes to the connection's [`Ledger`] until it is written.
pub struct Charged {
    rest: Payload,
    charge: Charge,
    ledger: Option<Arc<Ledger>>,
    /// Its request's place and the charge of its head. They go with the last part: the connection and its
    /// buffer are the request's until that is written.
    request: (Option<OwnedSemaphorePermit>, Charge),
}

impl Charged {
    pub fn new(body: Payload, charge: Charge, ledger: Option<Arc<Ledger>>) -> Self {
        Self { rest: body, charge, ledger, request: Default::default() }
    }

    pub fn plain(body: Payload) -> Self {
        Self::new(body, Charge::default(), None)
    }

    pub fn keep(&mut self, place: Option<OwnedSemaphorePermit>, head: Charge) {
        self.request = (place, head);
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
            return Poll::Ready(None);
        }
        let (part, free) = self.rest.part(CHUNK);
        let (charge, place) = if self.rest.is_empty() {
            let (place, head) = std::mem::take(&mut self.request);
            let mut charge = std::mem::take(&mut self.charge);
            charge.merge(head);
            (charge, place)
        } else {
            (self.charge.split(free), None)
        };
        if let Some(ledger) = &self.ledger {
            ledger.take(part.len(), charge, place);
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

/// Waits for a place among the larger heads.
type Waits = Pin<Box<dyn Future<Output = Option<OwnedSemaphorePermit>> + Send>>;

/// A connection's stream that fails a write which could not go on for [`UNREAD`] (or the time
/// given): a client that does not take its answer loses the connection, and the answer's charge
/// goes back. One read takes at most [`READ`]. What a head has beyond that is read when there is a place for
/// it ([`HEADS`]); until then it stays in the socket, and the server's time for a head goes on.
pub struct Timed<S> {
    inner: Take<S>,
    after: Duration,
    stuck: Option<Pin<Box<tokio::time::Sleep>>>,
    ledger: Arc<Ledger>,
    /// Bytes read since the last answer: until its request is under way, all of them are a head's.
    read: usize,
    heads: Arc<Semaphore>,
    waits: Option<Waits>,
}

impl<S: AsyncRead> Timed<S> {
    /// `heads`: those of [`Budget::heads`].
    pub fn new(inner: S, after: Duration, heads: Arc<Semaphore>) -> Self {
        let ledger = Arc::new(Ledger::default());
        Self { inner: inner.take(READ as u64), after, stuck: None, ledger, read: 0, heads, waits: None }
    }

    /// The stream itself, once the connection is no HTTP any more.
    pub fn into_inner(self) -> S {
        self.inner.into_inner()
    }

    /// The connection's ledger: each of its requests begins there ([`Ledger::begins`]).
    pub fn ledger(&self) -> Arc<Ledger> {
        self.ledger.clone()
    }

    /// Whether the next read is of a head that is larger than the first buffer.
    fn large_head(&mut self) -> bool {
        match self.ledger.at.load(Ordering::Relaxed) {
            UNDER_WAY => return false,
            ANSWERED => {
                self.ledger.at.store(NEXT, Ordering::Relaxed);
                self.read = 0;
            }
            _ => {}
        }
        self.read >= READ
    }

    /// A place for such a head: from then on the ledger has it.
    fn poll_place(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.ledger.read.load(Ordering::Relaxed) > 0 {
            return Poll::Ready(());
        }
        let waits = self.waits.get_or_insert_with(|| {
            let heads = self.heads.clone();
            Box::pin(async move { heads.acquire_owned().await.ok() })
        });
        let place = ready!(waits.as_mut().poll(cx));
        self.waits = None;
        self.ledger.read.store(self.read, Ordering::Relaxed);
        *self.ledger.place.lock().unwrap_or_else(PoisonError::into_inner) = place;
        Poll::Ready(())
    }

    /// What came of a write of `given` bytes.
    fn wrote(&mut self, given: usize, r: &Poll<std::io::Result<usize>>) {
        if let Poll::Ready(Ok(n)) = r {
            self.ledger.written(*n);
            if *n < given {
                self.ledger.waits.store(true, Ordering::Relaxed);
            }
        }
    }

    /// The socket takes nothing now.
    fn pending(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.ledger.waits.store(true, Ordering::Relaxed);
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
        let large = self.large_head();
        if large {
            ready!(self.poll_place(cx));
        }
        self.inner.set_limit(READ as u64);
        let before = buf.filled().len();
        let done = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.read += buf.filled().len() - before;
        if large {
            self.ledger.read.store(self.read, Ordering::Relaxed);
        }
        done
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Timed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match Pin::new(self.inner.get_mut()).poll_write(cx, buf) {
            Poll::Pending => self.pending(cx).map(|r| r.map(|()| 0)),
            done => {
                self.stuck = None;
                self.wrote(buf.len(), &done);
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
                self.wrote(bufs.iter().map(|buf| buf.len()).sum(), &done);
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
                if self.ledger.flushed() {
                    // A request that was sent ahead may wait for this, and nothing else wakes its connection.
                    cx.waker().wake_by_ref();
                }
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
        let mut first = budget.charge(Some(&a), 32 << 10, 0, soon()).await.unwrap();
        assert!(budget.charge(Some(&a), 1, 0, soon()).await.is_none(), "A's half is used");
        let second = budget.charge(Some(&b), 32 << 10, 0, soon()).await.unwrap();
        assert_eq!(budget.free(), 0);
        assert!(budget.charge(None, 1, 0, soon()).await.is_none());
        first.give_back(1 << 10);
        assert_eq!(budget.free(), 1 << 10);
        assert!(budget.charge(Some(&a), 1 << 10, 0, soon()).await.is_some());
        drop(second);
        assert!(budget.charge(Some(&b), 40 << 10, 0, soon()).await.is_none(), "never more than half");
    }

    #[tokio::test]
    async fn all_waits_of_a_request_are_one() {
        let budget = Budget::new(64 << 10);
        let a = budget.project();
        let _all = budget.charge(Some(&a), 32 << 10, 0, Instant::now()).await.unwrap();
        let mut room = Patience::new(&budget, &a, Duration::from_millis(80));
        let second = tokio::time::sleep(Duration::from_millis(30));
        assert_eq!(room.wait(second).await, Some(()));
        assert!(room.left() <= Duration::from_millis(50), "{:?}", room.left());
        assert!(room.charge(1, 0).await.is_none());
        assert_eq!(room.left(), Duration::ZERO);
        assert!(room.wait(std::future::pending::<()>()).await.is_none(), "no time is left");
        assert_eq!(room.wait(std::future::ready(7)).await, Some(7), "what is there needs none");
    }

    #[tokio::test]
    async fn a_body_is_charged_as_it_arrives_and_bounded() {
        let budget = Budget::new(1 << 20);
        let a = budget.project();
        let mut room = Patience::new(&budget, &a, Duration::from_millis(50));
        let body = http_body_util::Full::new(Bytes::from(vec![7u8; 100 << 10]));
        let until = Instant::now() + Duration::from_secs(1);
        let (bytes, charge) = read_body(&mut room, body, 1 << 20, until).await.unwrap();
        assert_eq!(bytes.len(), 100 << 10);
        assert_eq!(charge.bytes(), 100 << 10, "one part: exactly its size");
        assert_eq!(budget.free(), (1 << 20) - charge.bytes());
        drop(charge);
        // Exactly `max` is taken, a byte more is not.
        let full = http_body_util::Full::new(Bytes::from(vec![7u8; 100 << 10]));
        assert!(read_body(&mut room, full, 100 << 10, until).await.is_ok());
        let big = http_body_util::Full::new(Bytes::from(vec![7u8; 200 << 10]));
        let err = read_body(&mut room, big, 100 << 10, until).await.err();
        assert_eq!(err, Some(BodyError::TooLarge));
        assert_eq!(budget.free(), 1 << 20, "nothing held after a refusal");
    }

    #[test]
    fn rows_are_the_same_in_any_parts() {
        let rows = |n: usize| (0..n).map(|i| Bytes::from(format!(r#"{{"id":{i}}}"#))).collect::<Vec<_>>();
        for (n, brackets, whole) in [
            (0, true, "[]"),
            (0, false, ""),
            (1, true, r#"[{"id":0}]"#),
            (1, false, r#"{"id":0}"#),
            (3, true, r#"[{"id":0},{"id":1},{"id":2}]"#),
        ] {
            for max in 1..=whole.len() + 1 {
                let mut page = Payload::rows(rows(n), brackets);
                assert_eq!(page.len(), whole.len());
                let mut out = Vec::new();
                let mut let_go = 0;
                while !page.is_empty() {
                    let (part, free) = page.part(max);
                    assert!(!part.is_empty() && part.len() <= max);
                    out.extend_from_slice(&part);
                    let_go += free;
                }
                assert_eq!(String::from_utf8(out).unwrap(), whole, "{max} at a time");
                assert_eq!(let_go, rows(n).iter().map(Bytes::len).sum::<usize>(), "every row once");
            }
        }
    }

    #[tokio::test]
    async fn those_who_wait_hold_only_so_much() {
        let budget = Arc::new(Budget::new(64 << 10));
        let a = budget.project();
        let all = budget.charge(Some(&a), 32 << 10, 0, Instant::now()).await.unwrap();
        let until = Instant::now() + Duration::from_secs(60);
        let mut waiters = tokio::task::JoinSet::new();
        let mut wait = |holds: usize| {
            let (budget, a) = (budget.clone(), a.clone());
            waiters.spawn(async move { budget.charge(Some(&a), 1, holds, until).await.is_some() });
        };
        // One that holds 256 KiB counts for that; those that hold nothing for a connection's buffer.
        wait(256 << 10);
        for _ in 0..(WAITING - (256 << 10)) / WAITER {
            wait(0);
        }
        while budget.waiting.available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        assert!(budget.charge(Some(&a), 1, 0, until).await.is_none(), "refused at once");
        let b = budget.project();
        assert!(
            budget.charge(Some(&b), 1 << 10, 0, until).await.is_some(),
            "another project has room and need not wait"
        );
        drop(all);
        assert!(waiters.join_all().await.into_iter().all(|got| got), "the others get theirs");
        assert_eq!(budget.waiting.available_permits(), WAITING);
    }

    #[test]
    fn a_head_weighs_what_its_connection_keeps_for_it() {
        let head = |read: usize| Ledger { read: AtomicUsize::new(read), ..Ledger::default() }.head();
        assert_eq!(head(0), 0, "every connection has a buffer of 8 KiB");
        assert_eq!((head(9 << 10), head(24 << 10), head(25 << 10)), (32 << 10, 32 << 10, 64 << 10));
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
        let mut room = Patience::new(&budget, &a, Duration::from_millis(50));
        let (bytes, charge) = read_body(&mut room, body, 1 << 20, until).await.unwrap();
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
        let charge = budget.charge(None, 200 << 10, 0, Instant::now() + Duration::from_millis(50)).await.unwrap();
        let ledger = Arc::new(Ledger::default());
        let mut body = Charged::new(Bytes::from(vec![1u8; 200 << 10]).into(), charge, Some(ledger.clone()));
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

        // Rows go part by part.
        let rows = vec![Bytes::from(vec![b'1'; 1 << 10]); 200];
        let page = Payload::rows(rows, true);
        let len = page.len();
        let charge = budget.charge(None, len, 0, Instant::now()).await.unwrap();
        let mut body = Charged::new(page, charge, Some(ledger.clone()));
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!((first.len(), ledger.bytes()), (CHUNK, 63 << 10), "the rows that are whole in it");
        ledger.written(CHUNK);
        assert_eq!(budget.free(), (1 << 20) - len + (63 << 10), "written: given back");
        drop(body);
        assert_eq!(budget.free(), 1 << 20);
    }

    /// The connection and its buffer are the request's until its answer is written, not until it is taken.
    #[tokio::test]
    async fn a_requests_head_and_place_go_with_the_last_byte_of_its_answer() {
        let budget = Budget::new(1 << 20);
        let places = Arc::new(Semaphore::new(1));
        let ledger = Arc::new(Ledger::default());
        let mut body = Charged::new(Bytes::from(vec![1u8; 100]).into(), Charge::default(), Some(ledger.clone()));
        let head = budget.charge(None, 64 << 10, 0, Instant::now()).await.unwrap();
        body.keep(places.clone().try_acquire_owned().ok(), head);
        let part = body.frame().await.unwrap().unwrap().into_data().unwrap();
        drop(body);
        assert_eq!((budget.free(), places.available_permits()), ((1 << 20) - (64 << 10), 0), "taken, not written");
        ledger.written(part.len());
        assert_eq!((budget.free(), places.available_permits()), (1 << 20, 1));
    }

    /// The server's side of a connection with `sent` bytes on the way.
    async fn connection(
        heads: &Arc<Semaphore>,
        sent: usize,
    ) -> (tokio::io::DuplexStream, Timed<tokio::io::DuplexStream>) {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        tokio::io::AsyncWriteExt::write_all(&mut client, &vec![b'x'; sent]).await.unwrap();
        (client, Timed::new(server, UNREAD, heads.clone()))
    }

    /// Whether `n` bytes more are read, and nothing has to be waited for.
    async fn reads(s: &mut Timed<tokio::io::DuplexStream>, n: usize) -> bool {
        let mut buf = vec![0u8; n];
        tokio::time::timeout(Duration::from_millis(50), s.read_exact(&mut buf)).await.is_ok()
    }

    #[tokio::test]
    async fn a_head_larger_than_the_first_buffer_needs_a_place() {
        let heads = Arc::new(Semaphore::new(1));
        let (_one, mut one) = connection(&heads, 200 << 10).await;
        let (_other, mut other) = connection(&heads, 200 << 10).await;
        assert!(reads(&mut one, READ).await && reads(&mut other, READ).await);
        assert_eq!(heads.available_permits(), 1, "the first buffer is every connection's");
        assert!(reads(&mut one, 20_000).await);
        assert_eq!(heads.available_permits(), 0);
        assert!(!reads(&mut other, 1).await, "there is no other place");
        let ledger = one.ledger();
        ledger.begins(&mut hyper::Request::new(()));
        assert_eq!(ledger.head(), 64 << 10, "28 KiB and room for 8 more");
        ledger.leaves_the_heads();
        assert!(reads(&mut other, 1).await, "the first one is its project's now");
        assert!(reads(&mut one, 100_000).await, "a body needs none");
        drop(other);
        assert_eq!(heads.available_permits(), 1, "a connection that ends has none");
    }

    #[tokio::test]
    async fn small_heads_and_bodies_need_no_place() {
        let heads = Arc::new(Semaphore::new(0));
        let (_client, mut stream) = connection(&heads, 200 << 10).await;
        let ledger = stream.ledger();
        assert!(!ledger.asked());
        for _ in 0..3 {
            assert!(reads(&mut stream, 5000).await);
            ledger.begins(&mut hyper::Request::new(()));
            assert_eq!((ledger.head(), ledger.asked()), (0, true));
            assert!(reads(&mut stream, 30_000).await);
            ledger.answered();
        }
        assert!(reads(&mut stream, READ).await, "what came before counts for no other head");
        assert!(!reads(&mut stream, 1).await);
    }

    /// A row that is longer than a part is one buffer until its last byte is written, and never there twice.
    #[tokio::test]
    async fn a_long_row_is_charged_to_its_end() {
        let budget = Budget::new(1 << 20);
        let ledger = Arc::new(Ledger::default());
        let long = Bytes::from(vec![b'1'; 200 << 10]);
        let at = long.as_ptr();
        let page = Payload::rows(vec![long, Bytes::from_static(b"2")], true);
        let len = page.len();
        let charge = budget.charge(None, len, 0, Instant::now()).await.unwrap();
        let mut body = Charged::new(page, charge, Some(ledger.clone()));
        let mut next = async || body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&next().await[..], b"[");
        let mut sent = 0;
        while sent < 200 << 10 {
            assert_eq!(budget.free(), (1 << 20) - len, "{sent} bytes are written, and none is free");
            let piece = next().await;
            assert_eq!(piece.as_ptr(), at.wrapping_add(sent), "a piece of the row itself");
            sent += piece.len();
            ledger.written(piece.len() + usize::from(sent == piece.len()));
        }
        assert_eq!(budget.free(), (1 << 20) - len + (200 << 10));
        assert_eq!(&next().await[..], b",2]");
        ledger.written(3);
        assert_eq!(budget.free(), 1 << 20);
    }
}
