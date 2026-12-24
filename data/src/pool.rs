//! `pool.data` connections of one database and login (`docs/data-api.md` "Limits").
//!
//! - At most `size` are out or idle at once; a request waits for a place (the caller bounds the
//!   wait).
//! - An idle connection is looked at before it serves again ([`Conn::look`]): a farewell or EOF
//!   drops it, and so does `NOTIFY pgrst` after it marked the schema cache stale.
//! - Idle for [`IDLE`] it is closed, so the database can sleep.
//! - A replaced DB router is noticed by its farewell alone (`57P01`, also on an idle connection):
//!   a router that is upgraded in place keeps its instance id and its address, so neither tells.
//! - A new connection is set up with `LISTEN pgrst` and reads `_platform.data_api_version()`, which
//!   the caller compares with its cache: a change that committed while no connection listened.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError};

use crate::conn::{Conn, ConnError};
use crate::statements::Prepared;

/// Closed after this long idle.
pub const IDLE: Duration = Duration::from_secs(30);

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

pub struct Pool<D: Dial> {
    dial: D,
    size: usize,
    /// One per connection, idle or out.
    places: Arc<Semaphore>,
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
    place: OwnedSemaphorePermit,
}

/// A connection out of the pool, with its place. [`Pool::put`] gives it back; dropped, it is closed
/// and its place is free.
pub struct Lease<S> {
    pub pooled: Pooled<S>,
    /// What `_platform.data_api_version()` said, for a new connection.
    pub version: Option<Bytes>,
    place: OwnedSemaphorePermit,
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
            idle: Mutex::new(Vec::new()),
            returned: Notify::new(),
            stale: AtomicBool::new(false),
            waited: AtomicU64::new(0),
        }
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
            let place = match self.places.clone().try_acquire_owned() {
                Ok(place) => place,
                Err(TryAcquireError::Closed) => return Err(ConnError::Timeout),
                Err(TryAcquireError::NoPermits) => {
                    if !waited {
                        waited = true;
                        self.waited.fetch_add(1, Ordering::Relaxed);
                    }
                    tokio::select! {
                        () = returned => continue,
                        place = self.places.clone().acquire_owned() => match place {
                            Ok(place) => place,
                            Err(_) => return Err(ConnError::Timeout),
                        },
                    }
                }
            };
            return self.open(place).await;
        }
    }

    async fn open(&self, place: OwnedSemaphorePermit) -> Result<Lease<D::Stream>, ConnError> {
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

/// Says goodbye in the background (a `Terminate`, so Postgres logs no lost connection); within a
/// second, or the connection is just dropped.
fn spawn_close<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(pooled: Pooled<S>) {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(1), pooled.conn.close()).await;
        });
    }
}
