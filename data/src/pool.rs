//! `pool.data` connections of one database and login (`docs/data-api.md` "Limits").
//!
//! - At most `size` are out or idle at once; a request waits for a place (the caller bounds the
//!   wait).
//! - An idle connection is looked at before it serves again ([`Conn::look`]): a farewell or EOF
//!   drops it, and so does `NOTIFY pgrst` after it marked the schema cache stale.
//! - Idle for [`IDLE`] it is closed, so the database can sleep.
//! - Each connection knows the DB router instance it goes through. One whose instance left the
//!   snapshot more than [`ROUTER_GONE`] ago serves no new request and closes when it comes back.
//! - A new connection is set up with `LISTEN pgrst` and reads `_platform.data_api_version()`, which
//!   the caller compares with its cache: a change that committed while no connection listened.

use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError};

use crate::conn::{Conn, ConnError};
use crate::statements::Prepared;

/// Closed after this long idle.
pub const IDLE: Duration = Duration::from_secs(30);

/// How long a connection through a router that left the snapshot may still be handed out.
pub const ROUTER_GONE: Duration = Duration::from_secs(1);

/// What a new connection runs before its first request.
pub const SETUP_SQL: &str = "LISTEN pgrst; SELECT _platform.data_api_version()";

/// Opens a connection: through a DB router in the service, straight to Postgres in tests.
pub trait Dial: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// The connection, started, and the router instance it goes through.
    fn dial(&self) -> impl Future<Output = Result<(Conn<Self::Stream>, String), ConnError>> + Send;
}

/// A connection with what belongs to it.
pub struct Pooled<S> {
    pub conn: Conn<S>,
    pub router: String,
    pub prepared: Prepared,
    idle_since: Instant,
}

struct Routers {
    live: HashSet<String>,
    /// When the set last lost an instance.
    changed: Instant,
}

pub struct Pool<D: Dial> {
    dial: D,
    size: usize,
    /// One per connection, idle or out.
    places: Arc<Semaphore>,
    idle: Mutex<Vec<Idle<D::Stream>>>,
    /// A connection came back.
    returned: Notify,
    routers: Mutex<Option<Routers>>,
    /// `NOTIFY pgrst` was heard on one of its connections.
    stale: AtomicBool,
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
            routers: Mutex::new(None),
            stale: AtomicBool::new(false),
        }
    }

    /// Whether `NOTIFY pgrst` was heard since the last call (then the cache reloads).
    pub fn take_stale(&self) -> bool {
        self.stale.swap(false, Ordering::AcqRel)
    }

    /// The router instances of the newest snapshot.
    pub fn set_routers(&self, live: HashSet<String>, now: Instant) {
        let mut routers = lock(&self.routers);
        let changed = match routers.as_ref() {
            Some(r) if r.live.iter().all(|i| live.contains(i)) => r.changed,
            _ => now,
        };
        *routers = Some(Routers { live, changed });
    }

    /// Whether a connection through `router` may serve a new request.
    fn router_serves(&self, router: &str, now: Instant) -> bool {
        match lock(&self.routers).as_ref() {
            Some(r) => r.live.contains(router) || now.duration_since(r.changed) < ROUTER_GONE,
            None => true,
        }
    }

    fn usable(&self, pooled: &Pooled<D::Stream>, now: Instant) -> bool {
        now.duration_since(pooled.idle_since) < IDLE && self.router_serves(&pooled.router, now)
    }

    /// A connection: an idle one that passes the look, else a new one while there is a place, else
    /// it waits for one to come back or a place to free up.
    pub async fn get(&self) -> Result<Lease<D::Stream>, ConnError> {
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
        let (mut conn, router) = self.dial.dial().await?;
        let version = conn.query_value(SETUP_SQL).await?.map_err(ConnError::Server)?;
        let pooled = Pooled { conn, router, prepared: Prepared::default(), idle_since: Instant::now() };
        Ok(Lease { pooled, version, place })
    }

    /// Gives a connection back after a request whose segment B ended cleanly. One whose router is
    /// gone is closed instead.
    pub fn put(&self, lease: Lease<D::Stream>) {
        let Lease { mut pooled, place, .. } = lease;
        let now = Instant::now();
        if self.router_serves(&pooled.router, now) {
            pooled.idle_since = now;
            lock(&self.idle).push(Idle { pooled, place });
        } else {
            spawn_close(pooled);
            drop(place);
        }
        self.returned.notify_one();
    }

    /// Closes what was idle too long or goes through a router that is gone; how many are left idle.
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
