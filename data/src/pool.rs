//! `pool.data` connections of one database and login (`docs/data-api.md` "Limits").
//!
//! - At most `size` are out or idle at once; a request waits for a place (the caller bounds the
//!   wait).
//! - Waiting is first come, first served: a connection that comes back goes to the request that has
//!   waited longest, and a request that arrives while others wait queues behind them (it does not
//!   take an idle connection from under them).
//! - The two logins of a database share one cap ([`Pool::sharing`]): `oxa_service` may take what is
//!   free but not the last place, which stays for `authenticator` (visitors go first). A request
//!   that finds the cap full closes an idle connection of the other login to take its place.
//! - An idle connection is looked at before it serves again ([`Conn::look`]): a farewell or EOF
//!   drops it, and so does `NOTIFY pgrst` after it marked the schema cache stale.
//! - Idle for [`IDLE`] it is closed, so the database can sleep.
//! - A replaced DB router is noticed by its farewell alone (`57P01`, also on an idle connection):
//!   a router that is upgraded in place keeps its instance id and its address, so neither tells.
//! - A new connection is set up with `LISTEN pgrst` and reads `_platform.data_api_version()`, which
//!   the caller compares with its cache: a change that committed while no connection listened.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError, oneshot};

use crate::conn::{Conn, ConnError};
use crate::statements::Prepared;

/// Closed after this long idle.
pub const IDLE: Duration = Duration::from_secs(30);

/// How often a request that waits under a full shared cap looks again for an idle connection of
/// the other login.
const ROOM_AGAIN: Duration = Duration::from_millis(20);

/// What a new connection runs before its first request.
pub const SETUP_SQL: &str = "LISTEN pgrst; SELECT _platform.data_api_version()";

/// Opens a connection: through a DB router in the service, straight to Postgres in tests.
pub trait Dial: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// The connection, started.
    fn dial(&self) -> impl Future<Output = Result<Conn<Self::Stream>, ConnError>> + Send;
}

/// A connection with what belongs to it.
pub struct Pooled<S> {
    pub conn: Conn<S>,
    pub prepared: Prepared,
    idle_since: Instant,
}

/// What can close one of its idle connections to make room under a shared cap.
pub trait Room: Send + Sync {
    /// Closes the oldest idle connection; whether there was one.
    fn close_one_idle(&self) -> bool;
}

pub struct Pool<D: Dial> {
    dial: D,
    size: usize,
    /// One per connection, idle or out.
    places: Arc<Semaphore>,
    /// The database's cap that this pool shares with the other login's.
    shared: Option<Arc<Semaphore>>,
    /// The other login's pool, whose idle connections may make room under the shared cap (weak:
    /// the two pools point at each other).
    room: OnceLock<Weak<dyn Room>>,
    /// The idle connections and the requests that wait for one, under one lock: a connection that
    /// comes back finds a waiter or the idle list, never neither.
    shelf: Mutex<Shelf<D::Stream>>,
    /// `NOTIFY pgrst` was heard on one of its connections.
    stale: AtomicBool,
    /// Requests that found no idle connection and no place, since the last [`Pool::take_waited`].
    waited: AtomicU64,
}

struct Idle<S> {
    pooled: Pooled<S>,
    place: Place,
}

struct Shelf<S> {
    /// LIFO: the oldest first.
    idle: Vec<Idle<S>>,
    /// The oldest first; a dropped receiver (its request gave up) is skipped.
    waiting: VecDeque<oneshot::Sender<Idle<S>>>,
}

impl<S> Shelf<S> {
    /// Whether a request still waits.
    fn waits(&self) -> bool {
        self.waiting.iter().any(|w| !w.is_closed())
    }

    /// Hands a connection to the request that has waited longest and still waits; back when none.
    fn hand(&mut self, mut idle: Idle<S>) -> Option<Idle<S>> {
        while let Some(waiter) = self.waiting.pop_front() {
            match waiter.send(idle) {
                Ok(()) => return None,
                Err(back) => idle = back,
            }
        }
        Some(idle)
    }
}

/// A connection's place: in its pool, and under the database's shared cap.
pub struct Place {
    _own: OwnedSemaphorePermit,
    _shared: Option<OwnedSemaphorePermit>,
}

/// A connection out of the pool, with its place. [`Pool::put`] gives it back; dropped, it is closed
/// and its place is free.
pub struct Lease<S> {
    pub pooled: Pooled<S>,
    /// What `_platform.data_api_version()` said, for a new connection.
    pub version: Option<Bytes>,
    place: Place,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding it leaves the data whole (pushes and pops only).
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl<D: Dial> Pool<D> {
    pub fn new(dial: D, size: usize) -> Self {
        let size = size.max(1);
        Self {
            dial,
            size,
            places: Arc::new(Semaphore::new(size)),
            shared: None,
            room: OnceLock::new(),
            shelf: Mutex::new(Shelf { idle: Vec::new(), waiting: VecDeque::new() }),
            stale: AtomicBool::new(false),
            waited: AtomicU64::new(0),
        }
    }

    /// A pool of at most `size` under the database's `cap`, which the other login's pool shares.
    pub fn sharing(dial: D, cap: Arc<Semaphore>, size: usize) -> Self {
        Self { shared: Some(cap), ..Self::new(dial, size) }
    }

    /// Lets a request that finds the shared cap full close an idle connection of `other` (set once).
    pub fn give_room(&self, other: Weak<dyn Room>) {
        let _ = self.room.set(other);
    }

    fn room(&self) -> Option<Arc<dyn Room>> {
        self.room.get().and_then(Weak::upgrade)
    }

    /// A place now, if there is one in the pool and under the cap.
    fn try_place(&self) -> Result<Option<Place>, ConnError> {
        let own = match self.places.clone().try_acquire_owned() {
            Ok(own) => own,
            Err(TryAcquireError::NoPermits) => return Ok(None),
            Err(TryAcquireError::Closed) => return Err(ConnError::Timeout),
        };
        let shared = match &self.shared {
            None => None,
            Some(cap) => match cap.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(TryAcquireError::NoPermits) => {
                    // The cap is full: an idle connection of the other login gives its place.
                    if !self.room().is_some_and(|r| r.close_one_idle()) {
                        return Ok(None);
                    }
                    match cap.clone().try_acquire_owned() {
                        Ok(p) => Some(p),
                        Err(TryAcquireError::NoPermits) => return Ok(None),
                        Err(TryAcquireError::Closed) => return Err(ConnError::Timeout),
                    }
                }
                Err(TryAcquireError::Closed) => return Err(ConnError::Timeout),
            },
        };
        Ok(Some(Place { _own: own, _shared: shared }))
    }

    /// Waits for a place in the pool, then under the cap.
    async fn place(&self) -> Result<Place, ConnError> {
        let own = self.places.clone().acquire_owned().await.map_err(|_| ConnError::Timeout)?;
        let shared = match &self.shared {
            None => None,
            Some(cap) => Some(cap.clone().acquire_owned().await.map_err(|_| ConnError::Timeout)?),
        };
        Ok(Place { _own: own, _shared: shared })
    }

    /// Whether `NOTIFY pgrst` was heard since the last call (then the cache reloads).
    pub fn take_stale(&self) -> bool {
        self.stale.swap(false, Ordering::AcqRel)
    }

    fn usable(&self, pooled: &Pooled<D::Stream>, now: Instant) -> bool {
        now.duration_since(pooled.idle_since) < IDLE
    }

    /// A connection: an idle one that passes the look, else a new one while there is a place, else
    /// it waits for one to come back or a place to free up.
    pub async fn get(&self) -> Result<Lease<D::Stream>, ConnError> {
        self.get_for(std::future::pending()).await
    }

    /// The same for somebody who may go away: `gone` ends then, and who still waits is given up. A
    /// connection that is being opened is opened all the same: going away makes no work for the database.
    pub async fn get_for(&self, gone: impl Future<Output = ()>) -> Result<Lease<D::Stream>, ConnError> {
        let mut gone = std::pin::pin!(gone);
        let mut waited = false;
        'look: loop {
            // An idle connection, if nobody waits ahead.
            loop {
                let next = {
                    let mut shelf = lock(&self.shelf);
                    if shelf.waits() { None } else { shelf.idle.pop() }
                };
                let Some(idle) = next else { break };
                if let Some(lease) = self.take(idle, Instant::now()) {
                    return Ok(lease);
                }
            }
            if let Some(place) = self.try_place()? {
                return self.open(place).await;
            }
            if !waited {
                waited = true;
                self.waited.fetch_add(1, Ordering::Relaxed);
            }
            // In the queue, under the lock: a connection put back since the look above is on the
            // idle list (and goes to whoever waits longest) or was handed to a waiter.
            let mut rx = {
                let mut shelf = lock(&self.shelf);
                if let Some(idle) = shelf.idle.pop() {
                    match shelf.hand(idle) {
                        None => continue 'look,
                        Some(idle) => {
                            drop(shelf);
                            match self.take(idle, Instant::now()) {
                                Some(lease) => return Ok(lease),
                                None => continue 'look,
                            }
                        }
                    }
                }
                let (tx, rx) = oneshot::channel();
                shelf.waiting.push_back(tx);
                rx
            };
            let place = loop {
                tokio::select! {
                    got = &mut rx => {
                        if let Ok(idle) = got
                            && let Some(lease) = self.take(idle, Instant::now())
                        {
                            return Ok(lease);
                        }
                        continue 'look;
                    }
                    place = self.place() => break place,
                    () = &mut gone => {
                        // A connection handed over meanwhile is for the next.
                        rx.close();
                        if let Ok(idle) = rx.try_recv() {
                            self.shelve(idle);
                        }
                        return Err(ConnError::Timeout);
                    }
                    // The other login's connections may go idle meanwhile: look again, still queued.
                    () = tokio::time::sleep(ROOM_AGAIN), if self.room.get().is_some() => {
                        if let Some(place) = self.try_place()? {
                            break Ok(place);
                        }
                    }
                }
            };
            // A place came first: a connection handed over meanwhile is used, not dropped with the
            // receiver (its place is then freed with this one).
            rx.close();
            if let Ok(idle) = rx.try_recv()
                && let Some(lease) = self.take(idle, Instant::now())
            {
                return Ok(lease);
            }
            return self.open(place?).await;
        }
    }

    /// An idle connection, if it passes the look: idle too long, a farewell or EOF, it is closed
    /// and its place freed.
    fn take(&self, idle: Idle<D::Stream>, now: Instant) -> Option<Lease<D::Stream>> {
        let Idle { mut pooled, place } = idle;
        if !self.usable(&pooled, now) {
            spawn_close(pooled);
            return None;
        }
        match pooled.conn.look() {
            Ok(heard) => {
                if heard {
                    self.stale.store(true, Ordering::Release);
                }
                Some(Lease { pooled, version: None, place })
            }
            // Nothing was sent; it is dropped with its place.
            Err(_) => None,
        }
    }

    async fn open(&self, place: Place) -> Result<Lease<D::Stream>, ConnError> {
        let mut conn = self.dial.dial().await?;
        let version = conn.query_value(SETUP_SQL).await?.map_err(ConnError::Server)?;
        let pooled = Pooled { prepared: Prepared::new(&conn.own.tag), conn, idle_since: Instant::now() };
        Ok(Lease { pooled, version, place })
    }

    /// Gives a connection back after a request whose segment B ended cleanly.
    pub fn put(&self, lease: Lease<D::Stream>) {
        let Lease { mut pooled, place, .. } = lease;
        pooled.idle_since = Instant::now();
        self.shelve(Idle { pooled, place });
    }

    /// To the request that has waited longest, else among the idle ones.
    fn shelve(&self, idle: Idle<D::Stream>) {
        let mut shelf = lock(&self.shelf);
        if let Some(idle) = shelf.hand(idle) {
            shelf.idle.push(idle);
        }
    }

    /// Closes what was idle too long; how many are left idle.
    pub fn sweep(&self, now: Instant) -> usize {
        let mut shelf = lock(&self.shelf);
        shelf.waiting.retain(|w| !w.is_closed());
        let (keep, close): (Vec<_>, Vec<_>) = shelf.idle.drain(..).partition(|i| self.usable(&i.pooled, now));
        shelf.idle = keep;
        for i in close {
            spawn_close(i.pooled);
        }
        shelf.idle.len()
    }

    /// Connections out now.
    pub fn out(&self) -> usize {
        let idle = lock(&self.shelf).idle.len();
        (self.size - self.places.available_permits()).saturating_sub(idle)
    }

    /// Requests that waited for a connection since the last call.
    pub fn take_waited(&self) -> u64 {
        self.waited.swap(0, Ordering::Relaxed)
    }

    /// What opens its connections.
    pub fn dialer(&self) -> &D {
        &self.dial
    }

    /// Idle connections now.
    pub fn idle(&self) -> usize {
        lock(&self.shelf).idle.len()
    }
}

impl<D: Dial> Room for Pool<D> {
    fn close_one_idle(&self) -> bool {
        let oldest = {
            let mut shelf = lock(&self.shelf);
            // The vector is LIFO: the oldest is first.
            (!shelf.idle.is_empty()).then(|| shelf.idle.remove(0))
        };
        match oldest {
            Some(Idle { pooled, place }) => {
                drop(place);
                spawn_close(pooled);
                true
            }
            None => false,
        }
    }
}

/// Says goodbye in the background (a `Terminate`, so Postgres logs no lost connection); within a
/// second, or the connection is just dropped.
fn spawn_close<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(pooled: Pooled<S>) {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(1), pooled.conn.close()).await;
        });
    }
}
