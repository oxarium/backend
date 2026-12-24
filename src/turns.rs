//! Background work takes turns on the control-plane pool.
//!
//! Every connection that has worked holds ~9 MiB of its server's memory for
//! as long as it stays open, and a connection opened for a moment stays for
//! `min_age` (`spare.rs`). The background loops all start with the process,
//! so without turns the scheduler, the health sweep, maintenance, alerts and
//! the rest ask for a connection in the same millisecond and keep several
//! open. With turns they queue for [`Turns`]: one permit per five pool
//! connections (one at the default of five), so normal traffic is served by
//! one connection.
//!
//! - A turn covers control-plane database work only: never a call to another
//!   server (an agent, S3, ACME, mail, Telegram, a webhook, a Workspace DB),
//!   a password hash or a sleep. The other loops wait behind it, and a deploy
//!   waits for the scheduler.
//! - A request never takes a turn: when it meets a pass, the pool opens it a
//!   connection of its own, as before.
//! - A task never takes a second turn while it holds one: it would wait for
//!   itself. Debug builds panic there (tests find it); release builds log it
//!   and go on without waiting, inside the turn already held.
//! - A turn is given back when it is dropped, also when the pass fails or is
//!   refused a connection.
//! - The ways out to other servers call [`outside`] first (`outbound`, the
//!   S3 client, the analytics forwarder, Workspace DB connections, password
//!   hashes): it ends the turn of the task that calls, so a pass never makes
//!   the others wait on a slow server. The rest of that pass runs without a
//!   turn; it does not take one again, so it never waits for a turn while it
//!   holds row locks another pass may wait for.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::Id;

/// Pool connections per background turn.
pub const CONNECTIONS_PER_TURN: u32 = 5;

/// A turn held longer is logged with its name: every other pass waited behind it.
pub const LONG: Duration = Duration::from_secs(1);

/// The turns of one process.
pub struct Turns {
    permits: Arc<Semaphore>,
    size: usize,
}

/// One turn, given back when dropped (or earlier, by [`outside`]).
#[must_use = "a turn is given back when it is dropped"]
pub struct Turn {
    /// The task and the number of its turn, when it runs in a task: the turn is in [`HOLDERS`].
    held: Option<(Id, u64)>,
    /// The turn, outside a task.
    local: Option<Held>,
}

/// A turn that is held: its permit, who took it and since when.
struct Held {
    number: u64,
    name: &'static str,
    since: Instant,
    _permit: OwnedSemaphorePermit,
}

impl Held {
    /// Gives the turn back; says so when it was held long.
    fn end(self) {
        let held = self.since.elapsed();
        if held > LONG {
            tracing::warn!(turn = self.name, held_ms = held.as_millis() as u64, "a background turn was held long");
        }
    }
}

/// The tasks that hold a turn now.
static HOLDERS: Mutex<Option<HashMap<Id, Held>>> = Mutex::new(None);
static NUMBER: AtomicU64 = AtomicU64::new(0);

fn holders<T>(f: impl FnOnce(&mut HashMap<Id, Held>) -> T) -> T {
    let mut guard = HOLDERS.lock().unwrap_or_else(PoisonError::into_inner);
    f(guard.get_or_insert_with(HashMap::new))
}

impl Turns {
    /// `max_connections.div_ceil(5)` turns, at least one.
    pub fn new(max_connections: u32) -> Self {
        let size = usize::try_from(max_connections.div_ceil(CONNECTIONS_PER_TURN).max(1)).unwrap_or(1);
        Self { permits: Arc::new(Semaphore::new(size)), size }
    }

    /// How many passes may work at once.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Turns free right now (for tests and metrics).
    pub fn available(&self) -> usize {
        self.permits.available_permits()
    }

    /// Waits for a turn. `name` says whose it is when it is held long ([`LONG`]).
    pub async fn take(&self, name: &'static str) -> Turn {
        let task = tokio::task::try_id();
        if task.is_some_and(holds) {
            if cfg!(debug_assertions) {
                panic!("a second background turn in one task ({name}): it would wait for itself");
            }
            tracing::error!(turn = name, "a second background turn in one task; going on in the first");
            return Turn { held: None, local: None };
        }
        // The semaphore is never closed.
        let Ok(permit) = self.permits.clone().acquire_owned().await else { return Turn { held: None, local: None } };
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let held = Held { number, name, since: Instant::now(), _permit: permit };
        match task {
            Some(task) => {
                let replaced = holders(|h| h.insert(task, held));
                drop(replaced);
                Turn { held: Some((task, number)), local: None }
            }
            None => Turn { held: None, local: Some(held) },
        }
    }
}

fn holds(task: Id) -> bool {
    holders(|h| h.contains_key(&task))
}

/// Whether the current task holds a turn.
pub fn held() -> bool {
    tokio::task::try_id().is_some_and(holds)
}

/// Ends the current task's turn, if it holds one: call before talking to
/// another server, hashing a password or sleeping.
pub fn outside() {
    if let Some(task) = tokio::task::try_id()
        && let Some(held) = holders(|h| h.remove(&task))
    {
        held.end();
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some((task, number)) = self.held
            && let Some(held) =
                holders(|h| if h.get(&task).is_some_and(|held| held.number == number) { h.remove(&task) } else { None })
        {
            held.end();
        }
        if let Some(held) = self.local.take() {
            held.end();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_turn_per_five_connections() {
        assert_eq!(Turns::new(1).size(), 1);
        assert_eq!(Turns::new(5).size(), 1);
        assert_eq!(Turns::new(6).size(), 2);
        assert_eq!(Turns::new(20).size(), 4);
        assert_eq!(Turns::new(0).size(), 1);
    }

    #[tokio::test]
    async fn a_turn_is_given_back_when_dropped() {
        let turns = Arc::new(Turns::new(5));
        let inner = turns.clone();
        tokio::spawn(async move {
            let turn = inner.take("test").await;
            assert!(held());
            assert_eq!(inner.available(), 0);
            drop(turn);
            assert!(!held());
        })
        .await
        .unwrap();
        assert_eq!(turns.available(), 1);
    }

    #[tokio::test]
    async fn a_call_outside_ends_the_turn_and_a_later_one_is_its_own() {
        let turns = Arc::new(Turns::new(5));
        let inner = turns.clone();
        tokio::spawn(async move {
            let first = inner.take("test").await;
            outside();
            assert!(!held());
            assert_eq!(inner.available(), 1, "given back before the call");
            // Not nested: the first one ended.
            let second = inner.take("test").await;
            drop(first);
            assert!(held(), "dropping the ended turn leaves the new one");
            drop(second);
            assert!(!held());
        })
        .await
        .unwrap();
        assert_eq!(turns.available(), 1);
    }

    #[tokio::test]
    #[cfg(debug_assertions)]
    async fn a_second_turn_in_one_task_panics() {
        let turns = Arc::new(Turns::new(5));
        let inner = turns.clone();
        let nested = tokio::spawn(async move {
            let _first = inner.take("test").await;
            let _second = inner.take("test").await;
        })
        .await;
        assert!(nested.is_err_and(|e| e.is_panic()));
        // The panic dropped the first turn too.
        assert_eq!(turns.available(), 1);
    }
}
