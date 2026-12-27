//! The control-plane pool: a type of our own over sqlx's.
//!
//! sqlx gives a dropped connection back in a task of its own, after a ping,
//! and pings an idle one again before it hands it out: a statement on a
//! `PgPool` costs three round trips, and a statement right after another finds
//! nothing idle and opens a connection. [`Db`] keeps the connections that are
//! ready on a stack of its own:
//!
//! - a statement that ended well, or with an error of the database (a
//!   constraint, a serialization failure), puts its connection back at once,
//!   without a round trip;
//! - any other error, and a future dropped in the middle, give it back the
//!   slow way: a task pings it, which waits out whatever the statement left,
//!   rolls back a transaction left open, and stacks it then or closes it;
//! - they are used in a fixed order, the one that was opened first before the
//!   others ([`Seat`]): the ones beyond the steady need stay unused, as small
//!   as new ones, and go after [`Settings::idle`];
//! - one that waited more than [`Settings::ping_after`] is pinged before use;
//! - [`Settings::min_open`] stay open from the start on, a background task
//!   replaces one that reached its lifetime before it closes it, and nothing
//!   is closed for being surplus: a request opens a connection only when all
//!   are in use and the maximum is not reached;
//! - one of those that did something and then nothing for [`Settings::idle`]
//!   is replaced as well: its server process keeps what it learned of
//!   statements and tables (up to 10 MiB) for as long as it lives;
//! - what a pass says that comes once a minute is not kept prepared
//!   ([`seldom`]);
//! - a fair semaphore of `max_connections` permits decides who works, so a
//!   waiter hears of a connection that is ready on the stack, in the order it
//!   came.
//!
//! sqlx's own pool only opens connections (its backoff, its timeout): every
//! connection taken from it is marked `close_on_drop`, so none ever waits in
//! sqlx's idle queue, and the stack knows the age of each. A connection with
//! an open transaction never reaches the stack.

use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use futures_util::TryStreamExt;
use futures_util::future::BoxFuture;
use futures_util::stream::BoxStream;
use sqlx::error::BoxDynError;
use sqlx::pool::PoolConnection;
use sqlx::postgres::{PgArguments, PgConnectOptions, PgConnection, PgPoolOptions, PgTransactionManager};
use sqlx::{Connection, Database, Either, Execute, Executor, PgPool, Postgres, SqlStr};
use sqlx_core::ext::async_stream::TryAsyncStream;
use sqlx_core::transaction::TransactionManager;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

type QueryResult = <Postgres as Database>::QueryResult;
type Row = <Postgres as Database>::Row;
type Statement = <Postgres as Database>::Statement;
type TypeInfo = <Postgres as Database>::TypeInfo;

/// How the pool behaves; [`Settings::new`] has the production values.
#[derive(Clone, Debug)]
pub struct Settings {
    pub max_connections: u32,
    /// Open from the start on (at most `max_connections`).
    pub min_open: u32,
    /// A connection is replaced after this long (the replacement opens first).
    pub lifetime: Duration,
    /// A connection that nothing used for this long goes; one of `min_open` is replaced by a fresh one.
    pub idle: Duration,
    /// How long a caller waits for a connection before `PoolTimedOut`.
    pub acquire_timeout: Duration,
    /// A ready connection that waited longer than this is pinged before use.
    pub ping_after: Duration,
    /// How often the keeper looks at the stack.
    pub keeper_every: Duration,
}

impl Settings {
    pub fn new(max_connections: u32, lifetime: Duration) -> Self {
        let max_connections = max_connections.max(1);
        Self {
            max_connections,
            min_open: 3.min(max_connections),
            lifetime,
            idle: Duration::from_secs(600),
            acquire_timeout: Duration::from_secs(15),
            ping_after: Duration::from_secs(1),
            keeper_every: Duration::from_secs(1),
        }
    }
}

/// The control-plane pool. Cheap to clone; `&Db` is an [`Executor`].
#[derive(Clone)]
pub struct Db(Arc<Inner>);

struct Inner {
    /// Opens connections; never holds an idle one (see the module comment).
    pool: PgPool,
    settings: Mutex<Settings>,
    permits: Arc<Semaphore>,
    stack: Mutex<Stack>,
    keeper: Arc<Notify>,
    closed: AtomicBool,
    opened: AtomicU64,
    replaced: AtomicU64,
    refreshed: AtomicU64,
    idle_closed: AtomicU64,
    /// When the keeper was last woken for an old connection, in ms since `started`.
    woken: AtomicU64,
    started: Instant,
}

/// A connection's place in the order they are used in, and when it was opened.
///
/// With the one that came back last first, two that work at the same moment change places. Something
/// overlaps every minute, so all of them had the whole work in turn, and the server process of each
/// kept all of it: 14 MiB, for a second one that a server at rest needs for a few statements.
#[derive(Clone, Copy)]
struct Seat {
    /// The lowest goes first. A replacement takes over the place.
    place: u64,
    born: Instant,
}

#[derive(Default)]
struct Stack {
    /// The one to use next last ([`Stack::put`]).
    ready: Vec<Ready>,
    /// The last place given.
    places: u64,
    in_use: u32,
    /// Being opened by the keeper.
    opening: u32,
    /// Replacements the keeper opened for connections that were in use when
    /// their lifetime passed: that many come back to be closed.
    owed: u32,
    /// The connections in use: the keeper replaces one past its lifetime while it is in
    /// use too (under a steady load a connection is on the stack only for moments).
    out: Vec<Seat>,
}

impl Stack {
    /// The place of a connection that replaces none: behind all the others.
    fn newcomer(&mut self, born: Instant) -> Seat {
        self.places += 1;
        Seat { place: self.places, born }
    }

    fn put(&mut self, entry: Ready) {
        let at = self.ready.partition_point(|r| r.seat.place > entry.seat.place);
        self.ready.insert(at, entry);
    }

    fn lend(&mut self, seat: Seat) {
        self.out.push(seat);
    }

    fn back(&mut self, seat: Seat) {
        if let Some(i) = self.out.iter().position(|s| s.born == seat.born) {
            self.out.swap_remove(i);
        }
    }
}

struct Ready {
    conn: PoolConnection<Postgres>,
    seat: Seat,
    since: Instant,
    /// Somebody had it: its server process is no longer as small as a new one.
    used: bool,
}

impl Stack {
    fn open(&self) -> u32 {
        self.in_use.saturating_add(u32::try_from(self.ready.len()).unwrap_or(u32::MAX))
    }

    /// Which ready connection rests the longest, of those that `which` takes and nothing used for `idle`.
    fn resting(&self, idle: Duration, which: impl Fn(&Ready) -> bool) -> Option<usize> {
        self.ready
            .iter()
            .enumerate()
            .filter(|(_, r)| r.since.elapsed() >= idle && which(r))
            .min_by_key(|(_, r)| r.since)
            .map(|(i, _)| i)
    }
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stack = self.stack();
        f.debug_struct("Db").field("in_use", &stack.in_use).field("ready", &stack.ready.len()).finish_non_exhaustive()
    }
}

impl Db {
    /// Opens the first connection (an error when the database cannot be
    /// reached) and starts the keeper, which opens the rest of `min_open`.
    pub async fn connect_with(options: PgConnectOptions, settings: Settings) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            // One more than ours: a replacement opens before the old one closes.
            .max_connections(settings.max_connections.saturating_add(1))
            .min_connections(0)
            .acquire_timeout(settings.acquire_timeout)
            .idle_timeout(None)
            .max_lifetime(None)
            .test_before_acquire(false)
            .connect_lazy_with(options);
        let db = Self(Arc::new(Inner {
            pool,
            permits: Arc::new(Semaphore::new(settings.max_connections as usize)),
            settings: Mutex::new(settings),
            stack: Mutex::new(Stack::default()),
            keeper: Arc::new(Notify::new()),
            closed: AtomicBool::new(false),
            opened: AtomicU64::new(0),
            replaced: AtomicU64::new(0),
            refreshed: AtomicU64::new(0),
            idle_closed: AtomicU64::new(0),
            woken: AtomicU64::new(0),
            started: Instant::now(),
        }));
        match db.open_one().await {
            Ok((conn, born)) => {
                let mut stack = db.stack();
                let seat = stack.newcomer(born);
                stack.put(Ready { conn, seat, since: Instant::now(), used: false });
            }
            Err(err) => {
                db.0.pool.close().await;
                return Err(err);
            }
        }
        tokio::spawn(keep(Arc::downgrade(&db.0), db.0.keeper.clone()));
        Ok(db)
    }

    fn stack(&self) -> MutexGuard<'_, Stack> {
        self.0.stack.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn settings(&self) -> Settings {
        self.0.settings.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Tests: shorter `idle`, `lifetime` and keeper period.
    #[doc(hidden)]
    pub fn lower_times(&self, idle: Duration, lifetime: Duration, keeper_every: Duration) {
        let mut settings = self.0.settings.lock().unwrap_or_else(PoisonError::into_inner);
        settings.idle = idle;
        settings.lifetime = lifetime;
        settings.keeper_every = keeper_every;
        drop(settings);
        self.0.keeper.notify_one();
    }

    async fn open_one(&self) -> Result<(PoolConnection<Postgres>, Instant), sqlx::Error> {
        let mut conn = self.0.pool.acquire().await?;
        // Never back into sqlx's idle queue: dropped, it closes.
        conn.close_on_drop();
        self.0.opened.fetch_add(1, Ordering::Relaxed);
        Ok((conn, Instant::now()))
    }

    /// A connection for one caller: the newest ready one, or a new one when
    /// none is ready (all open ones are then in use, and the permit says the
    /// maximum is not reached).
    pub async fn acquire(&self) -> Result<Conn, sqlx::Error> {
        if self.is_closed() {
            return Err(sqlx::Error::PoolClosed);
        }
        let settings = self.settings();
        let deadline = tokio::time::Instant::now() + settings.acquire_timeout;
        let permit = match tokio::time::timeout_at(deadline, self.0.permits.clone().acquire_owned()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => return Err(sqlx::Error::PoolClosed),
            Err(_) => return Err(sqlx::Error::PoolTimedOut),
        };
        // Counted in use from here on; the slot gives it back if this future is dropped.
        let mut slot = Slot { db: self.clone(), permit: Some(permit), counted: true, lent: None };
        self.stack().in_use += 1;
        loop {
            let ready = self.stack().ready.pop();
            let Some(mut ready) = ready else { break };
            if ready.since.elapsed() > settings.ping_after {
                // While its ping runs it counts as gone: a caller that gives up now closes it.
                let was_owed = self.forget_old(ready.seat, &settings);
                if let Err(err) = ready.conn.ping().await {
                    tracing::debug!(error = %err, "a ready database connection failed its ping; closed");
                    continue;
                }
                if was_owed {
                    self.stack().owed += 1;
                }
            }
            return Ok(self.lend(ready.conn, ready.seat, &mut slot));
        }
        match tokio::time::timeout_at(deadline, self.open_one()).await {
            Ok(Ok((conn, born))) => {
                let seat = self.stack().newcomer(born);
                Ok(self.lend(conn, seat, &mut slot))
            }
            Ok(Err(err)) => Err(err),
            Err(_) => Err(sqlx::Error::PoolTimedOut),
        }
    }

    /// A transaction on a connection of its own ([`Tx`]).
    pub async fn begin(&self) -> Result<Tx, sqlx::Error> {
        let mut conn = self.acquire().await?;
        PgTransactionManager::begin(&mut *conn, None).await?;
        Ok(Tx { conn })
    }

    /// A connection that closes instead of being given back went away while
    /// a replacement was owed for it: that one is no longer owed.
    /// Whether one was owed.
    fn forget_old(&self, seat: Seat, settings: &Settings) -> bool {
        if seat.born.elapsed() < settings.lifetime {
            return false;
        }
        let mut stack = self.stack();
        let owed = stack.owed > 0;
        stack.owed = stack.owed.saturating_sub(1);
        owed
    }

    fn lend(&self, conn: PoolConnection<Postgres>, seat: Seat, slot: &mut Slot) -> Conn {
        self.stack().lend(seat);
        let mut slot = slot.take();
        slot.lent = Some(seat);
        Conn { conn: Some(conn), seat, slot: Some(slot), closes: false }
    }

    /// The fast way back: on the stack at once.
    fn stack_up(&self, conn: PoolConnection<Postgres>, seat: Seat, slot: Slot) {
        let settings = self.settings();
        let old = seat.born.elapsed() >= settings.lifetime;
        let mut stack = self.stack();
        stack.in_use = stack.in_use.saturating_sub(1);
        stack.back(seat);
        if self.is_closed() || (old && stack.owed > 0) {
            if old {
                stack.owed = stack.owed.saturating_sub(1);
            }
            drop(stack);
            slot.release();
            drop(conn);
            return;
        }
        stack.put(Ready { conn, seat, since: Instant::now(), used: true });
        drop(stack);
        // After the push: the next waiter finds it on the stack.
        slot.release();
        if old {
            self.wake_keeper();
        }
    }

    /// Wakes the keeper for a connection past its lifetime, at most once a second: while every
    /// connection is in use, each one coming back old would wake it otherwise.
    fn wake_keeper(&self) {
        let now = u64::try_from(self.0.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = self.0.woken.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 1000
            && self.0.woken.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            self.0.keeper.notify_one();
        }
    }

    /// The slow way back, as sqlx gives a connection back: a task rolls back
    /// what is left open and pings it (which waits out a statement the caller
    /// stopped waiting for), then stacks it, or closes it. The slot is held
    /// until then, so a waiter is served from the stack, not by a new
    /// connection.
    fn slow(&self, mut conn: PoolConnection<Postgres>, seat: Seat, slot: Slot) {
        let db = self.clone();
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            // No runtime to close it in (shutdown): the socket just goes.
            drop(conn.detach());
            drop(slot);
            return;
        };
        runtime.spawn(async move {
            if PgTransactionManager::get_transaction_depth(&*conn) > 0 {
                PgTransactionManager::start_rollback(&mut *conn);
            }
            match conn.ping().await {
                Ok(()) if PgTransactionManager::get_transaction_depth(&*conn) == 0 => db.stack_up(conn, seat, slot),
                outcome => {
                    if let Err(err) = outcome {
                        tracing::debug!(error = %err, "a database connection failed its ping on the way back; closed");
                    }
                    db.forget_old(seat, &db.settings());
                    drop(slot);
                    drop(conn);
                }
            }
        });
    }

    /// Open connections: in use plus ready.
    pub fn size(&self) -> u32 {
        self.stack().open()
    }

    /// Ready connections, waiting on the stack.
    pub fn num_idle(&self) -> usize {
        self.stack().ready.len()
    }

    pub fn in_use(&self) -> u32 {
        self.stack().in_use
    }

    pub fn max_connections(&self) -> u32 {
        self.settings().max_connections
    }

    /// Connections opened since the start (tests).
    pub fn opened(&self) -> u64 {
        self.0.opened.load(Ordering::Relaxed)
    }

    /// Connections replaced at their lifetime since the start (tests).
    pub fn replaced(&self) -> u64 {
        self.0.replaced.load(Ordering::Relaxed)
    }

    /// Connections replaced after a rest since the start (tests).
    pub fn refreshed(&self) -> u64 {
        self.0.refreshed.load(Ordering::Relaxed)
    }

    /// Connections closed after `idle` unused (tests).
    pub fn idle_closed(&self) -> u64 {
        self.0.idle_closed.load(Ordering::Relaxed)
    }

    pub fn connect_options(&self) -> Arc<PgConnectOptions> {
        self.0.pool.connect_options()
    }

    pub fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::Acquire)
    }

    /// Closes the ready connections, then the pool. A connection still in use
    /// closes when it comes back; nothing waits for it.
    pub async fn close(&self) {
        self.0.closed.store(true, Ordering::Release);
        self.0.permits.close();
        self.0.keeper.notify_one();
        let ready = std::mem::take(&mut self.stack().ready);
        for entry in ready {
            entry.conn.close().await.ok();
        }
        // sqlx's close waits for every connection it handed out.
        tokio::time::timeout(Duration::from_secs(5), self.0.pool.close()).await.ok();
    }
}

/// The keeper: opens up to `min_open`, replaces a connection that reached its
/// lifetime (the new one first), closes one beyond `min_open` that nothing
/// used for `idle`, and replaces one within it. Holds the pool only while it
/// works, so the pool goes when its last handle does; ends with it.
async fn keep(inner: Weak<Inner>, wake: Arc<Notify>) {
    loop {
        let every = {
            let Some(inner) = inner.upgrade() else { return };
            let db = Db(inner);
            if db.is_closed() {
                return;
            }
            let settings = db.settings();
            db.fill(&settings).await;
            db.replace_old(&settings).await;
            db.close_idle(&settings).await;
            db.refresh_idle(&settings).await;
            settings.keeper_every
        };
        tokio::select! {
            () = wake.notified() => {}
            () = tokio::time::sleep(every) => {}
        }
    }
}

impl Db {
    async fn fill(&self, settings: &Settings) {
        loop {
            {
                let mut stack = self.stack();
                if self.is_closed() || stack.open().saturating_add(stack.opening) >= settings.min_open {
                    return;
                }
                stack.opening += 1;
            }
            let opened = self.open_one().await;
            let mut stack = self.stack();
            stack.opening = stack.opening.saturating_sub(1);
            match opened {
                Ok((conn, born)) => {
                    let seat = stack.newcomer(born);
                    stack.put(Ready { conn, seat, since: Instant::now(), used: false });
                }
                Err(err) => {
                    drop(stack);
                    tracing::warn!(error = %err, "cannot open a database connection; the keeper tries again");
                    return;
                }
            }
        }
    }

    async fn replace_old(&self, settings: &Settings) {
        loop {
            {
                let mut stack = self.stack();
                let old = |seat: &Seat| seat.born.elapsed() >= settings.lifetime;
                let ready_old = stack.ready.iter().filter(|r| old(&r.seat)).count();
                let lent_old = stack.out.iter().filter(|s| old(s)).count();
                // Old ones not yet covered by a replacement (`owed`), ready or in use.
                let uncovered = (ready_old + lent_old).saturating_sub(stack.owed as usize);
                // sqlx's pool holds one more than ours: room for one replacement at a time.
                let full = stack.open() > settings.max_connections;
                if self.is_closed() || uncovered == 0 || stack.opening > 0 || full {
                    return;
                }
                stack.opening += 1;
            }
            let opened = self.open_one().await;
            {
                let mut stack = self.stack();
                stack.opening = stack.opening.saturating_sub(1);
            }
            let (conn, born) = match opened {
                Ok(opened) => opened,
                Err(err) => {
                    tracing::warn!(error = %err, "cannot open a replacement database connection; the keeper tries again");
                    return;
                }
            };
            self.0.replaced.fetch_add(1, Ordering::Relaxed);
            // The guard lives in this block only: it is never held across an await.
            let retired = {
                let mut stack = self.stack();
                let oldest = stack
                    .ready
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.seat.born.elapsed() >= settings.lifetime)
                    .min_by_key(|(_, r)| r.seat.born)
                    .map(|(i, _)| i);
                match oldest {
                    Some(i) => {
                        let old = stack.ready.remove(i);
                        let seat = Seat { born, ..old.seat };
                        stack.put(Ready { conn, seat, since: old.since, used: false });
                        Some(old)
                    }
                    None => {
                        // Taken meanwhile: it closes when it comes back, and the fresh one has its place.
                        let taken = stack.out.iter().min_by_key(|s| s.born).copied();
                        let seat = taken.map_or_else(|| stack.newcomer(born), |old| Seat { born, ..old });
                        stack.put(Ready { conn, seat, since: Instant::now(), used: false });
                        stack.owed += 1;
                        None
                    }
                }
            };
            if let Some(old) = retired {
                old.conn.close().await.ok();
            }
        }
    }

    async fn close_idle(&self, settings: &Settings) {
        loop {
            let idle = {
                let mut stack = self.stack();
                if stack.open() <= settings.min_open {
                    return;
                }
                match stack.resting(settings.idle, |_| true) {
                    Some(i) => stack.ready.remove(i),
                    None => return,
                }
            };
            self.0.idle_closed.fetch_add(1, Ordering::Relaxed);
            idle.conn.close().await.ok();
        }
    }

    /// Replaces one of `min_open` that somebody had and that nothing has used for `idle`: what its server process
    /// keeps goes only with the process. The fresh one opens first, and stays until somebody had it.
    async fn refresh_idle(&self, settings: &Settings) {
        loop {
            {
                let mut stack = self.stack();
                let full = stack.open() > settings.max_connections;
                let rests = stack.resting(settings.idle, |r| r.used).is_some();
                if self.is_closed() || !rests || stack.opening > 0 || full {
                    return;
                }
                stack.opening += 1;
            }
            let opened = self.open_one().await;
            let left = {
                let mut stack = self.stack();
                stack.opening = stack.opening.saturating_sub(1);
                // Without a fresh one the old one stays; the keeper tries again.
                let Ok((conn, born)) = opened else { return };
                match stack.resting(settings.idle, |r| r.used) {
                    Some(i) => {
                        let old = stack.ready.remove(i);
                        let seat = Seat { born, ..old.seat };
                        stack.put(Ready { conn, seat, since: old.since, used: false });
                        self.0.refreshed.fetch_add(1, Ordering::Relaxed);
                        old.conn
                    }
                    // Somebody has it again.
                    None => conn,
                }
            };
            left.close().await.ok();
        }
    }
}

/// A caller's claim: its permit and its place in the count of connections in
/// use. Dropped without [`Slot::release`] (a future dropped while it waited
/// for a connection) it gives both back.
struct Slot {
    db: Db,
    permit: Option<OwnedSemaphorePermit>,
    counted: bool,
    /// The connection it was lent with (`Stack::out`).
    lent: Option<Seat>,
}

impl Slot {
    fn take(&mut self) -> Self {
        let taken = Self { db: self.db.clone(), permit: self.permit.take(), counted: self.counted, lent: self.lent };
        self.counted = false;
        self.lent = None;
        taken
    }

    /// The count was already brought down with the stack's lock held.
    fn release(mut self) {
        self.counted = false;
        drop(self.permit.take());
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if self.counted {
            let mut stack = self.db.stack();
            stack.in_use = stack.in_use.saturating_sub(1);
            if let Some(seat) = self.lent {
                stack.back(seat);
            }
        }
    }
}

/// A connection taken from [`Db`]. [`Conn::done`] puts it back at once; a
/// plain drop gives it back the slow way.
pub struct Conn {
    conn: Option<PoolConnection<Postgres>>,
    seat: Seat,
    slot: Option<Slot>,
    /// Holds session state (a session lock): closes instead of going back.
    closes: bool,
}

impl Conn {
    /// From now on the connection closes instead of going back, however it
    /// ends (a future dropped in the middle too): for session state such as
    /// a session lock. [`Conn::reuse`] lifts it once that state is gone.
    pub fn close_on_drop(&mut self) {
        self.closes = true;
    }

    /// The session state is gone: the connection may go back again.
    pub fn reuse(&mut self) {
        self.closes = false;
    }

    /// Closes it without waiting (from `done` or a drop).
    fn discard(&mut self) {
        if let (Some(conn), Some(slot)) = (self.conn.take(), self.slot.take()) {
            slot.db.forget_old(self.seat, &slot.db.settings());
            drop(slot);
            // `close_on_drop` (sqlx's): it closes in a task of sqlx's own.
            drop(conn);
        }
    }

    /// Back on the stack, without a round trip; the slow way when a
    /// transaction is still open on it.
    pub fn done(mut self) {
        if self.closes {
            self.discard();
            return;
        }
        if let (Some(conn), Some(slot)) = (self.conn.take(), self.slot.take()) {
            let db = slot.db.clone();
            if PgTransactionManager::get_transaction_depth(&*conn) == 0 {
                db.stack_up(conn, self.seat, slot);
            } else {
                db.slow(conn, self.seat, slot);
            }
        }
    }

    /// Closes the connection instead of giving it back (after a failure that
    /// may have left session state behind, such as a session lock).
    pub async fn close(mut self) {
        if let (Some(conn), Some(slot)) = (self.conn.take(), self.slot.take()) {
            slot.db.forget_old(self.seat, &slot.db.settings());
            conn.close().await.ok();
            drop(slot);
        }
    }

    /// Back after a statement: at once when it ended well or with an error
    /// of the database, which leaves the connection as it was; the slow way
    /// otherwise.
    fn settle<T>(self, outcome: Result<T, sqlx::Error>) -> Result<T, sqlx::Error> {
        match &outcome {
            Ok(_) | Err(sqlx::Error::Database(_)) => self.done(),
            Err(_) => drop(self),
        }
        outcome
    }

    fn raw(&self) -> &PgConnection {
        match &self.conn {
            Some(conn) => conn,
            None => unreachable!("a connection is there until it goes back"),
        }
    }

    fn raw_mut(&mut self) -> &mut PgConnection {
        match &mut self.conn {
            Some(conn) => conn,
            None => unreachable!("a connection is there until it goes back"),
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        if self.closes {
            self.discard();
            return;
        }
        if let (Some(conn), Some(slot)) = (self.conn.take(), self.slot.take()) {
            let db = slot.db.clone();
            db.slow(conn, self.seat, slot);
        }
    }
}

impl Deref for Conn {
    type Target = PgConnection;
    fn deref(&self) -> &PgConnection {
        self.raw()
    }
}

impl DerefMut for Conn {
    fn deref_mut(&mut self) -> &mut PgConnection {
        self.raw_mut()
    }
}

impl fmt::Debug for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conn").finish_non_exhaustive()
    }
}

/// A transaction of [`Db::begin`], with sqlx's own transaction manager. After
/// `commit` the connection goes on the stack; dropped without one, it is
/// rolled back and given back the slow way.
pub struct Tx {
    conn: Conn,
}

impl Tx {
    pub async fn commit(self) -> Result<(), sqlx::Error> {
        let Tx { mut conn } = self;
        PgTransactionManager::commit(&mut *conn).await?;
        conn.done();
        Ok(())
    }

    pub async fn rollback(self) -> Result<(), sqlx::Error> {
        let Tx { mut conn } = self;
        PgTransactionManager::rollback(&mut *conn).await?;
        conn.done();
        Ok(())
    }
}

impl Deref for Tx {
    type Target = PgConnection;
    fn deref(&self) -> &PgConnection {
        &self.conn
    }
}

impl DerefMut for Tx {
    fn deref_mut(&mut self) -> &mut PgConnection {
        &mut self.conn
    }
}

impl fmt::Debug for Tx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tx").finish_non_exhaustive()
    }
}

tokio::task_local! {
    /// What the pass in progress has said so far ([`seldom`]).
    static SAID: RefCell<HashSet<SqlStr>>;
}

/// Runs a pass that comes once a minute, or once: what it says on the pool is not kept prepared.
///
/// A connection keeps the last hundred statements, and its server process keeps the plan of each
/// (60 KiB). The passes say more than that every minute: they filled it with plans that lay there for
/// a minute, pushed out what requests use, and were prepared again all the same.
///
/// What a pass says a second time is kept: the steps for each workspace or app cost what they did.
pub async fn seldom<F: Future>(pass: F) -> F::Output {
    // On the heap: the passes are large, and by value they are on the stack once more.
    SAID.scope(RefCell::default(), Box::pin(pass)).await
}

/// Whether what is said now stays prepared.
fn stays(sql: &SqlStr) -> bool {
    SAID.try_with(|said| !said.borrow_mut().insert(sql.clone())).unwrap_or(true)
}

/// What a caller says on the pool.
struct Said {
    sql: SqlStr,
    statement: Option<Statement>,
    arguments: Option<Result<Option<PgArguments>, BoxDynError>>,
    persistent: bool,
}

impl Said {
    fn new<'q>(mut query: impl Execute<'q, Postgres>) -> Self {
        let statement = query.statement().cloned();
        let arguments = Some(query.take_arguments());
        let persistent = query.persistent();
        let sql = query.sql();
        let persistent = persistent && stays(&sql);
        Self { sql, statement, arguments, persistent }
    }
}

impl<'q> Execute<'q, Postgres> for Said {
    fn sql(self) -> SqlStr {
        self.sql
    }

    fn statement(&self) -> Option<&Statement> {
        self.statement.as_ref()
    }

    fn take_arguments(&mut self) -> Result<Option<PgArguments>, BoxDynError> {
        self.arguments.take().unwrap_or(Ok(None))
    }

    fn persistent(&self) -> bool {
        self.persistent
    }
}

impl<'p> Executor<'p> for &'_ Db {
    type Database = Postgres;

    fn execute<'e, 'q: 'e, E>(self, query: E) -> BoxFuture<'e, Result<QueryResult, sqlx::Error>>
    where
        E: 'q + Execute<'q, Postgres>,
    {
        let (db, said) = (self.clone(), Said::new(query));
        Box::pin(async move {
            let mut conn = db.acquire().await?;
            let outcome = Executor::execute(&mut *conn, said).await;
            conn.settle(outcome)
        })
    }

    fn fetch_all<'e, 'q: 'e, E>(self, query: E) -> BoxFuture<'e, Result<Vec<Row>, sqlx::Error>>
    where
        E: 'q + Execute<'q, Postgres>,
    {
        let (db, said) = (self.clone(), Said::new(query));
        Box::pin(async move {
            let mut conn = db.acquire().await?;
            let outcome = Executor::fetch_all(&mut *conn, said).await;
            conn.settle(outcome)
        })
    }

    fn fetch_many<'e, 'q: 'e, E>(self, query: E) -> BoxStream<'e, Result<Either<QueryResult, Row>, sqlx::Error>>
    where
        E: 'q + Execute<'q, Postgres>,
    {
        let (db, said) = (self.clone(), Said::new(query));
        Box::pin(TryAsyncStream::new(move |yielder| async move {
            let mut conn = db.acquire().await?;
            let outcome = {
                let mut steps = Executor::fetch_many(&mut *conn, said);
                loop {
                    match steps.try_next().await {
                        Ok(Some(step)) => yielder.r#yield(step).await,
                        Ok(None) => break Ok(()),
                        Err(err) => break Err(err),
                    }
                }
            };
            conn.settle(outcome)
        }))
    }

    fn fetch_optional<'e, 'q: 'e, E>(self, query: E) -> BoxFuture<'e, Result<Option<Row>, sqlx::Error>>
    where
        E: 'q + Execute<'q, Postgres>,
    {
        let (db, said) = (self.clone(), Said::new(query));
        Box::pin(async move {
            let mut conn = db.acquire().await?;
            let outcome = Executor::fetch_optional(&mut *conn, said).await;
            conn.settle(outcome)
        })
    }

    fn prepare_with<'e>(self, sql: SqlStr, parameters: &'e [TypeInfo]) -> BoxFuture<'e, Result<Statement, sqlx::Error>>
    where
        'p: 'e,
    {
        let db = self.clone();
        Box::pin(async move {
            let mut conn = db.acquire().await?;
            let outcome = Executor::prepare_with(&mut *conn, sql, parameters).await;
            conn.settle(outcome)
        })
    }

    fn describe<'e>(self, sql: SqlStr) -> BoxFuture<'e, Result<sqlx::Describe<Postgres>, sqlx::Error>> {
        let db = self.clone();
        Box::pin(async move {
            let mut conn = db.acquire().await?;
            let outcome = Executor::describe(&mut *conn, sql).await;
            conn.settle(outcome)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_stay_open_unless_the_maximum_is_smaller() {
        assert_eq!(Settings::new(5, Duration::from_secs(1800)).min_open, 3);
        assert_eq!(Settings::new(2, Duration::from_secs(1800)).min_open, 2);
        assert_eq!(Settings::new(0, Duration::from_secs(1800)).max_connections, 1);
    }
}
