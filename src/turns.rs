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

use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::Id;

/// Pool connections per background turn.
pub const CONNECTIONS_PER_TURN: u32 = 5;

/// The turns of one process.
pub struct Turns {
    permits: Arc<Semaphore>,
    size: usize,
}

/// One turn, given back when dropped.
#[must_use = "a turn is given back when it is dropped"]
pub struct Turn {
    _permit: Option<OwnedSemaphorePermit>,
    task: Option<Id>,
}

/// The tasks that hold a turn now.
static HOLDERS: Mutex<Option<HashSet<Id>>> = Mutex::new(None);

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

    /// Waits for a turn.
    pub async fn take(&self) -> Turn {
        let task = tokio::task::try_id();
        if let Some(task) = task
            && holds(task)
        {
            if cfg!(debug_assertions) {
                panic!("a second background turn in one task: it would wait for itself");
            }
            tracing::error!("a second background turn in one task; going on in the first");
            return Turn { _permit: None, task: None };
        }
        // The semaphore is never closed.
        let permit = self.permits.clone().acquire_owned().await.ok();
        if let Some(task) = task {
            HOLDERS.lock().unwrap_or_else(PoisonError::into_inner).get_or_insert_with(HashSet::new).insert(task);
        }
        Turn { _permit: permit, task }
    }
}

fn holds(task: Id) -> bool {
    HOLDERS.lock().unwrap_or_else(PoisonError::into_inner).as_ref().is_some_and(|holders| holders.contains(&task))
}

/// Whether the current task holds a turn.
pub fn held() -> bool {
    tokio::task::try_id().is_some_and(holds)
}

impl Drop for Turn {
    fn drop(&mut self) {
        if let Some(task) = self.task
            && let Some(holders) = HOLDERS.lock().unwrap_or_else(PoisonError::into_inner).as_mut()
        {
            holders.remove(&task);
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
            let turn = inner.take().await;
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
    #[cfg(debug_assertions)]
    async fn a_second_turn_in_one_task_panics() {
        let turns = Arc::new(Turns::new(5));
        let inner = turns.clone();
        let nested = tokio::spawn(async move {
            let _first = inner.take().await;
            let _second = inner.take().await;
        })
        .await;
        assert!(nested.is_err_and(|e| e.is_panic()));
        // The panic dropped the first turn too.
        assert_eq!(turns.available(), 1);
    }
}
