//! The memory of the hashes. Each needs 7 MiB, and fresh memory costs it a
//! sixth of its time: the system zeroes and maps 1,792 pages for it. So while
//! hashes follow each other within [`KEPT`], the memory of one waits for the
//! next; a hash that comes alone takes and returns its own, and nothing stays.
//!
//! Never more pieces than hashes that ran at once (`PASSWORD_HASH_CONCURRENCY`).
//! What waits is the state after the last pass: trying a password against it
//! costs the whole hash, as against the stored one. The next hash writes every
//! block before it reads it.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use argon2::Block;

/// How long memory waits for the next hash.
pub(super) const KEPT: Duration = Duration::from_secs(1);

pub(super) type Blocks = Box<[Block]>;

#[derive(Default)]
pub(super) struct Memory(Mutex<State>);

#[derive(Default)]
struct State {
    /// Memory no hash uses, the last one given back at the end.
    free: Vec<(Blocks, Instant)>,
    /// When the last hash ended.
    last: Option<Instant>,
    /// A task is there to give `free` back to the system.
    swept: bool,
}

impl Memory {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Memory of `blocks` blocks for one hash; `None` for a hash that comes alone.
    pub(super) fn take(&self, blocks: usize) -> Option<Blocks> {
        let mut state = self.state();
        if let Some((memory, _)) = state.free.pop() {
            return Some(memory);
        }
        let follows = state.last.is_some_and(|last| last.elapsed() < KEPT);
        drop(state);
        follows.then(|| vec![Block::new(); blocks].into_boxed_slice())
    }

    /// After every hash, with the memory [`Self::take`] gave it. Needs the runtime.
    pub(super) fn give_back(self: &Arc<Self>, memory: Option<Blocks>) {
        let now = Instant::now();
        let mut state = self.state();
        state.last = Some(now);
        let Some(memory) = memory else { return };
        state.free.push((memory, now));
        if !std::mem::replace(&mut state.swept, true) {
            tokio::spawn(sweep(Arc::downgrade(self)));
        }
    }

    /// Pieces of memory that wait for a hash.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.state().free.len()
    }
}

/// Gives back to the system what no hash took for [`KEPT`]; ends when nothing waits.
async fn sweep(memory: Weak<Memory>) {
    loop {
        tokio::time::sleep(KEPT).await;
        let Some(memory) = memory.upgrade() else { return };
        let mut state = memory.state();
        let old: Vec<_> = state.free.extract_if(.., |(_, since)| since.elapsed() >= KEPT).collect();
        state.swept = !state.free.is_empty();
        let more = state.swept;
        drop(state);
        // Outside the lock: returning 7 MiB takes the system longer than a hash should wait here.
        drop(old);
        if !more {
            return;
        }
    }
}
