//! `pool.data` connections of one database and login (`docs/data-api.md` "Limits").
//!
//! - At most `size` are out or idle at once; a request waits for a place (the caller bounds the
//!   wait).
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

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError};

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
    idle: Mutex<Vec<Idle<D::Stream>>>,
    /// A connection came back.
    returned: Notify,
    /// `NOTIFY pgrst` was heard on one of its connections.
    stale: AtomicBool,
    /// Requests that found no idle connection and no place, since the last [`Pool::take_waited`].
    waited: AtomicU64,
}

struct Idle<S> {
    pooled: Pooled<S>,
    place: Place,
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
            idle: Mutex::new(Vec::new()),
            returned: Notify::new(),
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
        let mut waited = false;
        loop {
            let returned = self.returned.notified();
            let now = Instant::now();
            loop {
                // Not in the `while let`: its guard would be held through the body.
                let next = lock(&self.idle).pop();
                let Some(Idle { mut pooled, place }) = next else { break };
                if !self.usable(&pooled, now) {
                    spawn_close(pooled);
                    continue;
                }
                match pooled.conn.look() {
                    Ok(heard) => {
                        if heard {
                            self.stale.store(true, Ordering::Release);
                        }
                        return Ok(Lease { pooled, version: None, place });
                    }
                    // A farewell, EOF: nothing was sent; it is dropped with its place.
                    Err(_) => drop(place),
                }
            }
            let place = match self.try_place()? {
                Some(place) => place,
                None => {
                    if !waited {
                        waited = true;
                        self.waited.fetch_add(1, Ordering::Relaxed);
                    }
                    tokio::select! {
                        () = returned => continue,
                        place = self.place() => place?,
                        // The other login's connections may go idle meanwhile: look again.
                        () = tokio::time::sleep(ROOM_AGAIN), if self.room.get().is_some() => continue,
                    }
                }
            };
            return self.open(place).await;
        }
    }

    async fn open(&self, place: Place) -> Result<Lease<D::Stream>, ConnError> {
        let mut conn = self.dial.dial().await?;
        let version = conn.query_value(SETUP_SQL).await?.map_err(ConnError::Server)?;
        let pooled = Pooled { conn, prepared: Prepared::default(), idle_since: Instant::now() };
        Ok(Lease { pooled, version, place })
    }

    /// Gives a connection back after a request whose segment B ended cleanly.
    pub fn put(&self, lease: Lease<D::Stream>) {
        let Lease { mut pooled, place, .. } = lease;
        pooled.idle_since = Instant::now();
        lock(&self.idle).push(Idle { pooled, place });
        self.returned.notify_one();
    }

    /// Closes what was idle too long; how many are left idle.
    pub fn sweep(&self, now: Instant) -> usize {
        let mut idle = lock(&self.idle);
        let (keep, close): (Vec<_>, Vec<_>) = idle.drain(..).partition(|i| self.usable(&i.pooled, now));
        *idle = keep;
        for i in close {
            spawn_close(i.pooled);
        }
        idle.len()
    }

    /// Connections out now.
    pub fn out(&self) -> usize {
        let idle = lock(&self.idle).len();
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
        lock(&self.idle).len()
    }
}

impl<D: Dial> Room for Pool<D> {
    fn close_one_idle(&self) -> bool {
        let oldest = {
            let mut idle = lock(&self.idle);
            // The vector is LIFO: the oldest is first.
            (!idle.is_empty()).then(|| idle.remove(0))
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
