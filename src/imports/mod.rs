//! Imports from Biome, Supabase and Vercel (migration.md, MG-01–MG-04).
//!
//! The API ([`crate::service::imports`]) creates an import and its preview
//! environment and reads Vercel while the token is in the request; a worker
//! here runs the rest as a job: the Supabase dump and restore, the
//! verification, and after an approval the cutover. A replica runs
//! [`AT_A_TIME`] jobs (each has two connections and one message in memory),
//! a workspace one: nobody's slow source keeps the others waiting. A job is
//! leased for 60 s and renewed; one whose lease lapses is taken over by any
//! replica and run again (the restore is one transaction, the other steps
//! are idempotent). After a cutover the worker looks at the source once a
//! minute, for the sessions that came along and wait here ([`follow`]).

pub mod access;
pub mod accounts;
pub mod biome;
pub mod catalog;
pub mod follow;
pub mod job;
pub mod limits;
pub mod names;
pub mod passkeys;
pub mod realtime;
pub mod report;
pub mod restore;
pub mod sessions;
pub mod source;
pub mod unmet;
pub mod users;
pub mod vercel;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinSet;

use crate::repo::imports::ImportRow;
use crate::state::AppState;

/// Attempts at one job before it fails as `interrupted`.
pub const MAX_ATTEMPTS: i32 = 3;
/// Jobs that a replica runs at a time.
const AT_A_TIME: usize = 2;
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

/// Takes a job that may run now. In a background turn, which ends before
/// the job begins: that one talks to other servers.
async fn claim(state: &AppState) -> Option<ImportRow> {
    let _turn = state.turns.take("import claim").await;
    crate::repo::imports::claim(&state.db).await.unwrap_or_else(|err| {
        tracing::warn!(error = %err, "import claim failed");
        None
    })
}

/// Runs claimable jobs one after the other until none is left; returns
/// how many ran.
pub async fn run_pending(state: &AppState) -> usize {
    let mut ran = 0;
    while let Some(row) = claim(state).await {
        job::run(state, row).await;
        ran += 1;
    }
    ran
}

/// Runs the worker until the task is aborted, and its jobs end with it.
pub async fn run(state: AppState) {
    let imports: Arc<Imports> = state.imports.clone();
    let (mut jobs, mut looks) = (JoinSet::new(), JoinSet::new());
    // Whose sources are looked at.
    let mut busy = Vec::new();
    loop {
        while jobs.len() < AT_A_TIME
            && let Some(row) = claim(&state).await
        {
            let state = state.clone();
            jobs.spawn(async move { job::run(&state, row).await });
        }
        while looks.len() < follow::AT_A_TIME
            && let Some(due) = follow::due(&state, &busy).await
        {
            busy.push(due.workspace_id);
            let state = state.clone();
            looks.spawn(async move {
                follow::look(&state, &due).await;
                due.workspace_id
            });
        }
        tokio::select! {
            () = imports.kick.notified() => {}
            Some(ended) = jobs.join_next() => {
                if let Err(err) = ended {
                    // Its lease lapses, and the job is run again.
                    tracing::error!(error = %err, "an import job stopped");
                }
            }
            Some(ended) = looks.join_next() => match ended {
                Ok(workspace) => busy.retain(|other| *other != workspace),
                Err(err) => {
                    // It does not say whose it was.
                    busy.clear();
                    tracing::error!(error = %err, "a look at an import's source stopped");
                }
            },
            () = tokio::time::sleep(POLL) => {}
        }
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
