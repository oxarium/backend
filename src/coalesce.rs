//! One post-commit bump of a single-row counter, shared by concurrent changes.
//!
//! `fleet_state.routes_generation` and `fleet_state.peers_version` are single
//! rows. Bumping them inside every changing transaction holds the row until
//! that transaction's COMMIT and serializes all of them (on a slow disk, behind
//! each other's fsync). So changes commit first and then call
//! [`Coalescer::bump`]: it returns once a bump that *started after the call*
//! has finished (that bump is ordered after the caller's commit, so readers
//! that see the new counter see the change), and callers that arrive while a
//! bump runs share the next one. One bump per counter is in flight per replica.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct Coalescer {
    requested: AtomicU64,
    /// Highest request covered by a finished bump; held while a bump runs.
    served: tokio::sync::Mutex<u64>,
}

impl Coalescer {
    /// Runs `run` unless a bump that started after this call already
    /// covered it. `Ok(true)`: this call ran the bump. On error nothing is
    /// marked covered (the next caller bumps again).
    pub async fn bump<E, Fut>(&self, run: impl FnOnce() -> Fut) -> Result<bool, E>
    where
        Fut: Future<Output = Result<(), E>>,
    {
        let ticket = self.requested.fetch_add(1, Ordering::SeqCst) + 1;
        let mut served = self.served.lock().await;
        if *served >= ticket {
            return Ok(false);
        }
        // Every request counted so far was made before this bump starts.
        let upto = self.requested.load(Ordering::SeqCst);
        run().await?;
        *served = upto;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;

    use super::*;

    #[derive(Default)]
    struct Counter {
        /// Incremented when a bump starts.
        started: AtomicU64,
        /// The start number of the last bump that finished.
        finished: AtomicU64,
    }

    async fn bump(coalescer: &Coalescer, counter: &Counter) -> bool {
        let ran = coalescer
            .bump(|| async {
                let n = counter.started.fetch_add(1, Ordering::SeqCst) + 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
                counter.finished.store(n, Ordering::SeqCst);
                Ok::<_, ()>(())
            })
            .await;
        ran.unwrap_or(false)
    }

    #[tokio::test]
    async fn sequential_calls_each_bump() {
        let (coalescer, counter) = (Coalescer::default(), Counter::default());
        assert!(bump(&coalescer, &counter).await);
        assert!(bump(&coalescer, &counter).await);
        assert_eq!(counter.started.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn concurrent_calls_share_bumps_that_start_after_them() {
        let coalescer = Arc::new(Coalescer::default());
        let counter = Arc::new(Counter::default());
        let mut tasks = Vec::new();
        for i in 0..64u64 {
            let (coalescer, counter) = (coalescer.clone(), counter.clone());
            tasks.push(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(i % 8 * 5)).await;
                // Bumps started before this call may not cover it.
                let before = counter.started.load(Ordering::SeqCst);
                bump(&coalescer, &counter).await;
                let finished = counter.finished.load(Ordering::SeqCst);
                assert!(finished > before, "returned before a bump that started after the call finished");
            }));
        }
        for task in tasks {
            assert!(task.await.is_ok());
        }
        let bumps = counter.started.load(Ordering::SeqCst);
        assert!((1..64).contains(&bumps), "{bumps} bumps for 64 concurrent calls");
    }

    #[tokio::test]
    async fn a_failed_bump_covers_nobody() {
        let coalescer = Coalescer::default();
        assert_eq!(coalescer.bump(|| async { Err::<(), _>("down") }).await, Err("down"));
        assert_eq!(coalescer.bump(|| async { Ok::<_, ()>(()) }).await, Ok(true));
    }
}
