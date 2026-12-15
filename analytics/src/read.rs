//! Readers: connections cloned from the writer's database (they see what it
//! commits), at most 4 queries at once and 2 per environment, each
//! interrupted after 10 seconds (contract/insights.md "Answers", Limits).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use duckdb::Connection;
use serde_json::Value;
use uuid::Uuid;

use crate::query::Failed;

pub const PER_PROCESS: usize = 4;
pub const PER_ENVIRONMENT: u8 = 2;
pub const TIME_LIMIT: Duration = Duration::from_secs(10);

pub enum Refused {
    /// The environment already runs its 2 queries: `429`.
    Environment,
    /// The process runs its 4: `503` with `Retry-After`.
    Busy,
}

pub enum Outcome {
    Done(Result<Value, Failed>),
    Refused(Refused),
}

pub struct Readers {
    base: Mutex<Connection>,
    idle: Mutex<Vec<Connection>>,
    slots: tokio::sync::Semaphore,
    running: Mutex<HashMap<Uuid, u8>>,
    data: PathBuf,
}

/// Gives the environment's slot back however the query ends.
struct Slot<'a>(&'a Readers, Uuid);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut running = self.0.running.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = running.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                running.remove(&self.1);
            }
        }
    }
}

impl Readers {
    /// The data directory.
    pub fn data(&self) -> &std::path::Path {
        &self.data
    }

    pub fn new(base: Connection, data: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            base: Mutex::new(base),
            idle: Mutex::default(),
            slots: tokio::sync::Semaphore::new(PER_PROCESS),
            running: Mutex::default(),
            data,
        })
    }

    fn connection(&self) -> Result<Connection, Failed> {
        if let Some(c) = self.idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner).pop() {
            return Ok(c);
        }
        let base = self.base.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        base.try_clone().map_err(|e| Failed::Internal(format!("reader connection: {e}")))
    }

    pub async fn run<F>(self: &Arc<Self>, environment: Uuid, f: F) -> Outcome
    where
        F: FnOnce(&mut Connection, &Path) -> Result<Value, Failed> + Send + 'static,
    {
        {
            let mut running = self.running.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let n = running.entry(environment).or_insert(0);
            if *n >= PER_ENVIRONMENT {
                return Outcome::Refused(Refused::Environment);
            }
            *n += 1;
        }
        let _slot = Slot(self, environment);
        let Ok(_permit) = self.slots.try_acquire() else { return Outcome::Refused(Refused::Busy) };
        let mut conn = match self.connection() {
            Ok(c) => c,
            Err(e) => return Outcome::Done(Err(e)),
        };
        let interrupt = conn.interrupt_handle();
        let data = self.data.clone();
        let mut task = tokio::task::spawn_blocking(move || {
            let result = f(&mut conn, &data);
            (conn, result)
        });
        let joined = match tokio::time::timeout(TIME_LIMIT, &mut task).await {
            Ok(joined) => joined,
            Err(_) => {
                interrupt.interrupt();
                task.await
            }
        };
        match joined {
            Ok((conn, result)) => {
                // A connection is kept unless its query failed oddly.
                if !matches!(result, Err(Failed::Internal(_))) {
                    self.idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(conn);
                }
                Outcome::Done(result)
            }
            Err(e) => Outcome::Done(Err(Failed::Internal(format!("reader task: {e}")))),
        }
    }
}
