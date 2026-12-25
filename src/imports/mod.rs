//! Imports from Biome, Supabase and Vercel (migration.md, MG-01–MG-04).
//!
//! The API ([`crate::service::imports`]) creates an import and its preview
//! environment and reads Vercel while the token is in the request; a worker
//! here runs the rest as a job: the Supabase dump and restore, the
//! verification, and after an approval the cutover. One job runs at a time
//! per replica (bounded memory: two connections and one message), leased
//! for 60 s and renewed; a job whose lease lapses is taken over by any
//! replica and run again (the restore is one transaction, the other steps
//! are idempotent).

pub mod accounts;
pub mod biome;
pub mod catalog;
pub mod job;
pub mod report;
pub mod restore;
pub mod source;
pub mod users;
pub mod vercel;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

use crate::state::AppState;

/// Attempts at one job before it fails as `interrupted`.
pub const MAX_ATTEMPTS: i32 = 3;
/// The worker looks for work at least this often (other replicas' jobs,
/// lapsed leases).
const POLL: Duration = Duration::from_secs(10);

/// Why a job stopped: a code of migration.md's table and a short text that
/// never holds a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobError {
    pub code: &'static str,
    pub message: String,
}

impl JobError {
    pub fn new(code: &'static str, message: &str) -> Self {
        Self { code, message: report::clip(message) }
    }

    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!(error = %err, "import job failed");
        Self::new("internal", "An internal error stopped the import.")
    }
}

impl From<crate::error::AppError> for JobError {
    fn from(err: crate::error::AppError) -> Self {
        Self::internal(err)
    }
}

impl From<sqlx::Error> for JobError {
    fn from(err: sqlx::Error) -> Self {
        Self::internal(err)
    }
}

/// Per-replica state of the import worker.
#[derive(Default)]
pub struct Imports {
    kick: Notify,
}

impl Imports {
    /// Wakes this replica's worker (a job was queued here).
    pub fn kick(&self) {
        self.kick.notify_one();
    }
}

pub fn spawn_worker(state: &AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(run(state.clone()))
}

/// Runs claimable jobs one after the other until none is left; returns
/// how many ran.
pub async fn run_pending(state: &AppState) -> usize {
    let mut ran = 0;
    loop {
        // The claim in a background turn; the job talks to other servers without one.
        let claimed = {
            let _turn = state.turns.take("import claim").await;
            crate::repo::imports::claim(&state.db).await
        };
        match claimed {
            Ok(Some(row)) => {
                job::run(state, row).await;
                ran += 1;
            }
            Ok(None) => return ran,
            Err(err) => {
                tracing::warn!(error = %err, "import claim failed");
                return ran;
            }
        }
    }
}

/// Runs the worker until the task is aborted.
pub async fn run(state: AppState) {
    let imports: Arc<Imports> = state.imports.clone();
    loop {
        run_pending(&state).await;
        let _ = tokio::time::timeout(POLL, imports.kick.notified()).await;
    }
}

/// Minute maintenance: imports whose approval was rejected or expired go
/// back to `ready`; imports not cut over within 7 days expire.
pub async fn maintenance(state: &AppState) {
    match crate::repo::imports::release_undecided(&state.db).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(count = n, "imports back to ready after an undecided cutover"),
        Err(err) => tracing::warn!(error = %err, "import approval sweep failed"),
    }
    match crate::repo::imports::due_to_expire(&state.db).await {
        Ok(ids) => {
            for id in ids {
                if let Err(err) = crate::service::imports::expire(state, id).await {
                    tracing::warn!(error = %err, import = %id, "import expiry failed");
                }
            }
        }
        Err(err) => tracing::warn!(error = %err, "import expiry sweep failed"),
    }
}
