//! The control-plane pool keeps what its traffic needs (plus one spare
//! connection in a pool of more than [`SMALL_POOL`]) and gives the rest
//! back: a connection that has worked holds ~9 MiB of its server's memory
//! within a minute (1 GB servers).
//!
//! sqlx hands idle connections out oldest first, so light periodic work keeps
//! every connection of a past burst warm, and `idle_timeout` never fires.
//! Sampling the idle count every few seconds misses the surplus whenever the
//! samples meet the periodic jobs, which all start with the process. So the
//! pool's own hooks see every hand-out and every return instead:
//!
//! - **demand** is the number of connections in use, averaged over `over`
//!   (an exponential average of the exact count between events);
//! - a connection that comes back is closed ([`stays`]) when the spares
//!   already wait idle, the pool holds more than `ceil(demand)` plus the
//!   spares, and the connection is older than `min_age`.
//!
//! A burst keeps its connections while they are busy and for `min_age`
//! after, a steady load raises the demand and keeps its connections (no
//! churn), and the pool never waits for a connection it could open: the
//! maximum is unchanged.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

/// The largest pool that keeps no spare (the default of `DB_MAX_CONNECTIONS`).
pub const SMALL_POOL: u32 = 5;

/// Idle connections kept beyond the demand: none in a small pool, where
/// background work takes turns (`turns.rs`) and a request that finds every
/// connection busy opens one; one above.
pub fn spare(max_connections: u32) -> u32 {
    u32::from(max_connections > SMALL_POOL)
}

/// Whether a connection that comes back to the pool stays open: `size`
/// counts it, `idle` does not, `demand` is the average in use.
pub fn stays(max_connections: u32, size: u32, idle: u32, demand: f64, age: Duration, min_age: Duration) -> bool {
    let spare = spare(max_connections);
    let wanted = (demand.ceil() as u32).saturating_add(spare).max(1);
    idle < spare || size <= wanted || age < min_age
}

/// The demand of one pool, fed by its hooks ([`options`]).
pub struct Demand {
    pool: OnceLock<Weak<PgPool>>,
    over: f64,
    min_age: Duration,
    average: Mutex<Average>,
    opened: AtomicU64,
    closed: AtomicU64,
}

struct Average {
    at: Instant,
    in_use: u32,
    mean: f64,
}

impl Demand {
    /// Production: `Demand::new(Duration::from_secs(60), Duration::from_secs(10))`.
    pub fn new(over: Duration, min_age: Duration) -> Arc<Self> {
        Arc::new(Self {
            pool: OnceLock::new(),
            over: over.as_secs_f64().max(0.001),
            min_age,
            average: Mutex::new(Average { at: Instant::now(), in_use: 0, mean: 0.0 }),
            opened: AtomicU64::new(0),
            closed: AtomicU64::new(0),
        })
    }

    /// Lets the hooks read the pool's counts. The hooks hold it weakly (no
    /// cycle through the pool's own options); a task holds it until the pool
    /// is closed, then the hooks keep every connection.
    pub fn attach(&self, pool: &PgPool) {
        let shared = Arc::new(pool.clone());
        if self.pool.set(Arc::downgrade(&shared)).is_err() {
            return;
        }
        tokio::spawn(async move {
            shared.close_event().await;
        });
    }

    /// Connections opened since the start (for tests).
    pub fn opened(&self) -> u64 {
        self.opened.load(Ordering::Relaxed)
    }

    /// Connections closed as surplus since the start (for tests).
    pub fn closed(&self) -> u64 {
        self.closed.load(Ordering::Relaxed)
    }

    /// The average demand right now.
    pub fn demand(&self) -> f64 {
        let in_use = self.pool().map_or(0, |pool| in_use(&pool));
        self.step(in_use)
    }

    fn pool(&self) -> Option<Arc<PgPool>> {
        self.pool.get()?.upgrade()
    }

    /// Moves the average to now with the count held since the last event,
    /// records `in_use` from now on, and returns the average.
    fn step(&self, in_use: u32) -> f64 {
        let mut average = self.average.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(average.at).as_secs_f64();
        let held = f64::from(average.in_use);
        average.mean = held + (average.mean - held) * (-elapsed / self.over).exp();
        average.at = now;
        average.in_use = in_use;
        average.mean
    }

    fn handed_out(&self) {
        if let Some(pool) = self.pool() {
            self.step(in_use(&pool));
        }
    }

    /// Whether a connection that comes back stays open.
    fn keep(&self, age: Duration) -> bool {
        let Some(pool) = self.pool() else { return true };
        let size = pool.size();
        let idle = u32::try_from(pool.num_idle()).unwrap_or(u32::MAX);
        // The returning connection still counts as in use; from now on it does not.
        let mean = self.step(in_use(&pool).saturating_sub(1));
        let keep = stays(pool.options().get_max_connections(), size, idle, mean, age, self.min_age);
        if !keep {
            self.closed.fetch_add(1, Ordering::Relaxed);
        }
        keep
    }
}

fn in_use(pool: &PgPool) -> u32 {
    pool.size().saturating_sub(u32::try_from(pool.num_idle()).unwrap_or(u32::MAX))
}

/// Pool options with the hooks of `demand`; the caller adds timeouts and
/// connects, then calls [`Demand::attach`].
pub fn options(demand: &Arc<Demand>, max_connections: u32) -> PgPoolOptions {
    let (out, fresh, back) = (demand.clone(), demand.clone(), demand.clone());
    PgPoolOptions::new()
        .max_connections(max_connections)
        .min_connections(1)
        .before_acquire(move |_conn, _meta| {
            out.handed_out();
            Box::pin(async { Ok::<bool, sqlx::Error>(true) })
        })
        .after_connect(move |_conn, _meta| {
            fresh.opened.fetch_add(1, Ordering::Relaxed);
            fresh.handed_out();
            Box::pin(async { Ok::<(), sqlx::Error>(()) })
        })
        .after_release(move |_conn, meta| {
            let keep = back.keep(meta.age);
            Box::pin(async move { Ok::<bool, sqlx::Error>(keep) })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_average_follows_the_count_held_between_events() {
        let demand = Demand::new(Duration::from_millis(100), Duration::ZERO);
        assert!(demand.step(3) < 0.01, "starts at zero");
        std::thread::sleep(Duration::from_millis(300));
        let mean = demand.step(0);
        assert!(mean > 2.5 && mean <= 3.0, "{mean}");
        std::thread::sleep(Duration::from_millis(300));
        assert!(demand.step(0) < 0.5);
    }

    #[test]
    fn a_small_pool_keeps_no_spare_and_a_large_one_keeps_one() {
        let (old, young, min_age) = (Duration::from_secs(30), Duration::from_secs(3), Duration::from_secs(10));
        // Pool of 5, demand ~1: a second connection goes back once it is old enough.
        assert!(!stays(5, 2, 1, 0.8, old, min_age));
        assert!(stays(5, 2, 1, 0.8, young, min_age), "younger than min_age");
        assert!(stays(5, 1, 0, 0.0, old, min_age), "the last one stays");
        assert!(stays(5, 2, 1, 1.2, old, min_age), "demand above one keeps two");
        assert_eq!(spare(1), 0);
        assert_eq!(spare(5), 0);
        // Pool of 20: one idle spare beyond the demand.
        assert_eq!(spare(6), 1);
        assert!(stays(20, 2, 0, 0.8, old, min_age), "no spare waits yet");
        assert!(stays(20, 2, 1, 0.8, old, min_age), "demand 1 plus the spare");
        assert!(!stays(20, 3, 2, 0.8, old, min_age));
    }

    #[test]
    fn without_a_pool_every_connection_stays() {
        let demand = Demand::new(Duration::from_secs(1), Duration::ZERO);
        assert!(demand.keep(Duration::from_secs(3600)));
        assert_eq!(demand.closed(), 0);
    }
}
