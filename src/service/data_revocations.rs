//! Revocations for the Data API (fleet-protocol.md "`GET /agent/v1/data/revocations`"): tokens that
//! `oxa-data` must refuse before they expire, because their session ended or their account was
//! closed. Only for projects with the Data API on; for every other project ending a session costs
//! nothing more than before, because which projects have it on is known here without a query
//! ([`OnProjects`], read again when the setting changes anywhere).
//!
//! Callers (sign-out, a new password, a reused refresh token, a session ended on the account page or
//! in the console, a ban, a deletion) call [`sessions_ended`] after their change is committed, with
//! the session ids the statement returned, and [`account_closed`] before and after a ban or a
//! deletion. Neither returns an error: the entry is written within 1 s, or logged and written in
//! the background until the longest token lifetime has passed.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use uuid::Uuid;

use crate::domain::EnvironmentKind;
use crate::enduser::token::TOKEN_TTL_S;
use crate::state::AppState;

/// NOTIFY channel: the Data API was switched on or off for a project (payload: the project id).
pub const PROJECTS_CHANNEL: &str = "oxarium_data_projects";
/// NOTIFY channel: new revocations (payload: the newest `seq`), for the long-poll.
pub const REVOCATIONS_CHANNEL: &str = "oxarium_data_revocations";
/// How long the request that ended a session waits for its entry.
const WAIT: Duration = Duration::from_secs(1);
/// Entries are kept this long after they were written: the longest token lifetime and a minute.
pub const KEEP_S: i64 = TOKEN_TTL_S + 60;
/// Entries being retried in the background at once; beyond that one is logged and given up (the
/// token's own end, 10 minutes, is then the limit, as when the control plane dies).
const RETRIES_MAX: usize = 1024;

/// Which sessions ended: in one project, or in every project of a workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Project(Uuid),
    Workspace(Uuid),
}

/// The projects with the Data API switched on, as (workspace, project), on this replica.
#[derive(Default)]
pub struct OnProjects {
    on: RwLock<Arc<Vec<(Uuid, Uuid)>>>,
    /// False until the first read (and after a failed one): then every scope may have it on.
    known: AtomicBool,
    retrying: AtomicUsize,
}

impl OnProjects {
    fn read(&self) -> Arc<Vec<(Uuid, Uuid)>> {
        match self.on.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Whether a project of the scope may have the Data API on (true while not known).
    pub fn may_have(&self, scope: Scope) -> bool {
        if !self.known.load(Ordering::Acquire) {
            return true;
        }
        let on = self.read();
        match scope {
            Scope::Project(id) => on.iter().any(|(_, project)| *project == id),
            Scope::Workspace(id) => on.iter().any(|(workspace, _)| *workspace == id),
        }
    }

    fn set(&self, rows: Vec<(Uuid, Uuid)>) {
        match self.on.write() {
            Ok(mut guard) => *guard = Arc::new(rows),
            Err(poisoned) => *poisoned.into_inner() = Arc::new(rows),
        }
        self.known.store(true, Ordering::Release);
    }

    fn forget(&self) {
        self.known.store(false, Ordering::Release);
    }
}

/// Reads which projects have the Data API on (at the start, when the setting changed on any
/// replica, after a lost LISTEN connection). A failed read leaves "not known": entries are then
/// written wherever the database says the API is on.
pub async fn refresh(state: &AppState) {
    let rows: Result<Vec<(Uuid, Uuid)>, sqlx::Error> = sqlx::query_as(
        "SELECT p.workspace_id, d.project_id FROM project_data_api d JOIN projects p ON p.id = d.project_id \
         WHERE d.enabled",
    )
    .fetch_all(&state.db)
    .await;
    match rows {
        Ok(rows) => state.data_on.set(rows),
        Err(err) => {
            state.data_on.forget();
            tracing::warn!(error = %err, "cannot read which projects have the Data API on");
        }
    }
}

enum Entry {
    Sessions(Scope, Option<EnvironmentKind>, Arc<[Uuid]>),
    Account(Uuid, Uuid),
}

/// Sessions ended (sign-out, a new password, a reused refresh token, ended on the account page or in
/// the console): `oxa-data` refuses their tokens issued up to now, with `env` only those of that
/// kind of environment: a preview ends what was signed in there, and production's tokens may hang
/// on the same session. Call it after the change is committed, with the ids the statement returned.
pub async fn sessions_ended(state: &AppState, scope: Scope, env: Option<EnvironmentKind>, session_ids: &[Uuid]) {
    if session_ids.is_empty() || !state.data_on.may_have(scope) {
        return;
    }
    record(state, Entry::Sessions(scope, env, session_ids.into())).await;
}

/// An account is banned or deleted: every token of it issued up to now is refused. Call it before
/// the change and again after it is committed.
pub async fn account_closed(state: &AppState, project_id: Uuid, sub: Uuid) {
    if !state.data_on.may_have(Scope::Project(project_id)) {
        return;
    }
    record(state, Entry::Account(project_id, sub)).await;
}

async fn record(state: &AppState, entry: Entry) {
    match tokio::time::timeout(WAIT, write(state, &entry)).await {
        Ok(Ok(())) => return,
        Ok(Err(err)) => tracing::warn!(error = %err, "a Data API revocation could not be written; retrying"),
        Err(_) => tracing::warn!("a Data API revocation took longer than 1 s; retrying in the background"),
    }
    if state.data_on.retrying.fetch_add(1, Ordering::AcqRel) >= RETRIES_MAX {
        state.data_on.retrying.fetch_sub(1, Ordering::AcqRel);
        tracing::error!("too many Data API revocations waiting: one is given up (its tokens end within 10 minutes)");
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        retry(&state, &entry).await;
        state.data_on.retrying.fetch_sub(1, Ordering::AcqRel);
    });
}

async fn retry(state: &AppState, entry: &Entry) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(TOKEN_TTL_S as u64);
    let mut pause = Duration::from_millis(500);
    loop {
        tokio::time::sleep(pause).await;
        let result = {
            let _turn = state.turns.take("data revocation").await;
            write(state, entry).await
        };
        match result {
            Ok(()) => {
                tracing::info!("a Data API revocation was written after a retry");
                return;
            }
            Err(err) if tokio::time::Instant::now() + pause >= deadline => {
                tracing::error!(error = %err, "a Data API revocation was given up: its tokens have ended by now");
                return;
            }
            Err(err) => tracing::warn!(error = %err, "a Data API revocation could not be written; retrying"),
        }
        pause = (pause * 2).min(Duration::from_secs(30));
    }
}

/// One statement: the entries for the projects of the scope that have the API on (checked in the same
/// statement), and the NOTIFY for the long-poll when there was one.
async fn write(state: &AppState, entry: &Entry) -> Result<(), sqlx::Error> {
    const NOTIFY: &str = "SELECT pg_notify($1, max(seq)::text) FROM written HAVING count(*) > 0";
    let query = match entry {
        Entry::Sessions(Scope::Project(project), env, ids) => sqlx::query(sqlx::AssertSqlSafe(format!(
            "WITH written AS (INSERT INTO data_revocations (project_id, session_ids, env, before) \
               SELECT d.project_id, $3, $4, now() FROM project_data_api d WHERE d.project_id = $2 AND d.enabled \
               RETURNING seq) {NOTIFY}"
        )))
        .bind(REVOCATIONS_CHANNEL)
        .bind(*project)
        .bind(ids.to_vec())
        .bind(env.map(EnvironmentKind::as_str)),
        Entry::Sessions(Scope::Workspace(workspace), env, ids) => sqlx::query(sqlx::AssertSqlSafe(format!(
            "WITH written AS (INSERT INTO data_revocations (project_id, session_ids, env, before) \
               SELECT d.project_id, $3, $4, now() FROM project_data_api d JOIN projects p ON p.id = d.project_id \
               WHERE p.workspace_id = $2 AND d.enabled \
               RETURNING seq) {NOTIFY}"
        )))
        .bind(REVOCATIONS_CHANNEL)
        .bind(*workspace)
        .bind(ids.to_vec())
        .bind(env.map(EnvironmentKind::as_str)),
        Entry::Account(project, sub) => sqlx::query(sqlx::AssertSqlSafe(format!(
            "WITH written AS (INSERT INTO data_revocations (project_id, sub, before) \
               SELECT d.project_id, $3, now() FROM project_data_api d WHERE d.project_id = $2 AND d.enabled \
               RETURNING seq) {NOTIFY}"
        )))
        .bind(REVOCATIONS_CHANNEL)
        .bind(*project)
        .bind(*sub),
    };
    query.execute(&state.db).await.map(|_| ())
}

/// Deletes the entries no token can need any more (a minute after the longest token lifetime).
pub async fn prune(state: &AppState) -> Result<u64, sqlx::Error> {
    let done = sqlx::query("DELETE FROM data_revocations WHERE created_at < now() - make_interval(secs => $1)")
        .bind(KEEP_S as f64)
        .execute(&state.db)
        .await?;
    Ok(done.rows_affected())
}
