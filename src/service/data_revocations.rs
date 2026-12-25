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

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

use crate::domain::EnvironmentKind;
use crate::enduser::token::TOKEN_TTL_S;
use crate::error::{AppError, AppResult};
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
/// Taken (for the transaction) by every statement that writes entries, before it draws `seq`: so
/// `seq` is in commit order, and a long-poll that answered up to `seq` n never misses a lower one
/// that commits later. Writers with a NOTIFY commit one after the other anyway.
pub const SEQ_LOCK: i64 = 0x6461_7461_0001;
/// Entries in one answer at most; `seq` then says where the next one starts.
const ANSWER_MAX: i64 = 10_000;
/// Long-polls waiting at once (a `data` instance holds one).
const WAITERS_MAX: usize = 256;
/// Session ids in one entry at most (fleet-protocol.md): a global sign-out, a new password or a ban
/// ends many sessions at once; split like this, one entry, one snapshot and one answer of the
/// long-poll have a known upper size.
pub const IDS_PER_ENTRY: i64 = 1000;

/// Which sessions ended: in one project, or in every project of a workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Project(Uuid),
    Workspace(Uuid),
}

/// The projects with the Data API switched on, as (workspace, project), on this replica, and the
/// newest revocation it heard of (for the long-poll).
pub struct OnProjects {
    on: RwLock<Arc<Vec<(Uuid, Uuid)>>>,
    /// False until the first read (and after a failed one): then every scope may have it on.
    known: AtomicBool,
    retrying: AtomicUsize,
    newest: watch::Sender<i64>,
    pruned_at: AtomicI64,
}

impl Default for OnProjects {
    fn default() -> Self {
        Self {
            on: RwLock::default(),
            known: AtomicBool::new(false),
            retrying: AtomicUsize::new(0),
            newest: watch::Sender::new(0),
            pruned_at: AtomicI64::new(0),
        }
    }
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

    /// The LISTEN connection is lost: until the set is read again, every project may have it on.
    pub fn forget(&self) {
        self.known.store(false, Ordering::Release);
    }

    /// A revocation was written (its NOTIFY, on any replica): wakes the long-polls.
    pub fn heard(&self, seq: i64) {
        self.newest.send_if_modified(|newest| {
            if seq > *newest {
                *newest = seq;
                true
            } else {
                false
            }
        });
    }
}

/// Reads which projects have the Data API on: at the start, when the setting changed on any replica
/// (its NOTIFY), once the LISTEN connection is back (it forgets the set the moment it is lost), and
/// on the replica that switched it on, after the commit and before anything lets `oxa-data` serve
/// the project ([`switched`]). A failed read leaves "not known": entries are then written wherever
/// the database says the API is on.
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

/// Wakes the long-polls of `oxa-data` that are held on this replica when something is newer than what they
/// wait for: once the LISTEN connection is back, for what was written while nothing was heard. Without it a
/// session that ended in that moment would stay good until the poll's own end.
pub async fn catch_up(state: &AppState) {
    let newest: Result<(Option<i64>, i64), sqlx::Error> =
        sqlx::query_as("SELECT (SELECT max(seq) FROM data_revocations), data_generation FROM fleet_state")
            .fetch_one(&state.db)
            .await;
    match newest {
        Ok((seq, generation)) => {
            state.data_on.heard(seq.unwrap_or(0));
            state.data_snapshots.heard(generation);
        }
        Err(err) => tracing::warn!(error = %err, "cannot read what is new for the Data API's long-polls"),
    }
}

/// After a change of the setting is committed. Switching on: this replica reads the set again first,
/// so a sign-out here right after the answer writes its entry; only then `data_generation` moves,
/// which is what makes `oxa-data` serve the project. Other replicas get the setting's NOTIFY with
/// the commit (milliseconds; one that lost its LISTEN connection treats every project as on until it
/// has read the set again), and `oxa-data` cannot serve the project sooner than the database's new
/// `authenticator` login, which the agent makes after its next long-poll and reports back.
pub async fn switched(state: &AppState, turned_on: bool) {
    // Switching off, and a change of the settings, moved the generation in their own commit (0109).
    if !turned_on {
        return;
    }
    refresh(state).await;
    if let Err(err) = crate::repo::data_api::bump_generation(&state.db).await {
        // The agent's report of the database's login moves it again.
        tracing::warn!(error = %err, "the Data API's generation could not be moved");
    }
}

/// One revocation, with `before` taken once when it was asked for: a retry minutes later must not
/// refuse the tokens of an account that was opened again and signed in meanwhile. The process'
/// clock, as the tokens' `iat` is.
enum Entry {
    Sessions(Scope, Option<EnvironmentKind>, Arc<[Uuid]>, OffsetDateTime),
    Account(Uuid, Uuid, OffsetDateTime),
}

/// Sessions ended (sign-out, a new password, a reused refresh token, ended on the account page or in
/// the console): `oxa-data` refuses their tokens issued up to now, with `env` only those of that
/// kind of environment: a preview ends what was signed in there, and production's tokens may hang
/// on the same session. Call it after the change is committed, with the ids the statement returned.
pub async fn sessions_ended(state: &AppState, scope: Scope, env: Option<EnvironmentKind>, session_ids: &[Uuid]) {
    if session_ids.is_empty() || !state.data_on.may_have(scope) {
        return;
    }
    record(state, Entry::Sessions(scope, env, session_ids.into(), OffsetDateTime::now_utc())).await;
}

/// An account is banned or deleted: every token of it issued up to now is refused. Call it before
/// the change and again after it is committed.
pub async fn account_closed(state: &AppState, project_id: Uuid, sub: Uuid) {
    if !state.data_on.may_have(Scope::Project(project_id)) {
        return;
    }
    record(state, Entry::Account(project_id, sub, OffsetDateTime::now_utc())).await;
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
/// statement), session ids split into rows of [`IDS_PER_ENTRY`], and the NOTIFY for the long-poll
/// when there was one.
async fn write(state: &AppState, entry: &Entry) -> Result<(), sqlx::Error> {
    const NOTIFY: &str = "SELECT pg_notify($1, max(seq)::text) FROM written HAVING count(*) > 0";
    // Materialized and joined into the INSERT's rows: no row reaches the INSERT (where the identity
    // is drawn) before the lock is held.
    let gate = format!("gate AS MATERIALIZED (SELECT pg_advisory_xact_lock({SEQ_LOCK}) AS locked)");
    let query = match entry {
        Entry::Sessions(scope, env, ids, before) => {
            let (join, by) = match scope {
                Scope::Project(_) => ("", "d.project_id = $2"),
                Scope::Workspace(_) => ("JOIN projects p ON p.id = d.project_id", "p.workspace_id = $2"),
            };
            let id = match scope {
                Scope::Project(id) | Scope::Workspace(id) => *id,
            };
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "WITH {gate}, written AS (INSERT INTO data_revocations (project_id, session_ids, env, before) \
                   SELECT d.project_id, array_agg(u.id ORDER BY u.n), $6, $4 \
                   FROM gate CROSS JOIN project_data_api d {join} \
                   CROSS JOIN unnest($3::uuid[]) WITH ORDINALITY AS u(id, n) \
                   WHERE {by} AND d.enabled \
                   GROUP BY d.project_id, (u.n - 1) / $5 \
                   RETURNING seq) {NOTIFY}"
            )))
            .bind(REVOCATIONS_CHANNEL)
            .bind(id)
            .bind(ids.to_vec())
            .bind(*before)
            .bind(IDS_PER_ENTRY)
            .bind(env.map(EnvironmentKind::as_str))
        }
        Entry::Account(project, sub, before) => sqlx::query(sqlx::AssertSqlSafe(format!(
            "WITH {gate}, written AS (INSERT INTO data_revocations (project_id, sub, before) \
               SELECT d.project_id, $3, $4 FROM gate CROSS JOIN project_data_api d \
               WHERE d.project_id = $2 AND d.enabled \
               RETURNING seq) {NOTIFY}"
        )))
        .bind(REVOCATIONS_CHANNEL)
        .bind(*project)
        .bind(*sub)
        .bind(*before),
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

#[derive(Serialize)]
struct Answer {
    seq: i64,
    entries: Vec<AnswerEntry>,
}

#[derive(Serialize)]
struct AnswerEntry {
    project_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_ids: Option<Vec<Uuid>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub: Option<Uuid>,
    /// `production` or `preview`: only tokens of that kind of address; absent: both.
    #[serde(skip_serializing_if = "Option::is_none")]
    env: Option<String>,
    /// Whole seconds: a token's `iat` up to and including this second is refused.
    #[serde(with = "time::serde::rfc3339")]
    before: OffsetDateTime,
}

/// `GET /agent/v1/data/revocations?since=&wait=`: everything a still valid token could need without
/// `since`; with it, what came after (`seq` is in commit order: [`SEQ_LOCK`]), as
/// soon as there is something newer than `since`.
pub async fn long_poll(
    state: &AppState,
    since: Option<i64>,
    wait: Duration,
    slot: Option<&crate::http::inflight::Slot>,
) -> AppResult<Option<Vec<u8>>> {
    prune_now_and_then(state).await;
    if let Some(since) = since {
        let mut rx = state.data_on.newest.subscribe();
        if state.data_on.newest.receiver_count() > WAITERS_MAX {
            return Err(AppError::rate_limited(1));
        }
        let newest: Option<i64> =
            sqlx::query_scalar("SELECT max(seq) FROM data_revocations").fetch_one(&state.db).await?;
        state.data_on.heard(newest.unwrap_or(0));
        if *rx.borrow_and_update() <= since {
            if let Some(slot) = slot {
                slot.release();
            }
            let mut shutdown = state.fleet.shutdown.subscribe();
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                if *shutdown.borrow() {
                    return Ok(None);
                }
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow_and_update() > since {
                            break;
                        }
                    }
                    () = tokio::time::sleep_until(deadline) => return Ok(None),
                    _ = shutdown.changed() => return Ok(None),
                }
            }
            if let Some(slot) = slot {
                slot.reacquire().await?;
            }
        }
    }
    type Row = (i64, Uuid, Option<Vec<Uuid>>, Option<Uuid>, Option<String>, OffsetDateTime);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT seq, project_id, session_ids, sub, env, before FROM data_revocations \
         WHERE created_at > now() - make_interval(secs => $1) \
           AND ($2::bigint IS NULL OR seq > $2) \
         ORDER BY seq LIMIT $3",
    )
    .bind(KEEP_S as f64)
    .bind(since)
    .bind(ANSWER_MAX)
    .fetch_all(&state.db)
    .await?;
    let seq = rows.iter().map(|r| r.0).max().unwrap_or(0).max(since.unwrap_or(0));
    let entries = rows
        .into_iter()
        .map(|(_, project_id, session_ids, sub, env, before)| AnswerEntry {
            project_id,
            session_ids,
            sub,
            env,
            before: before.replace_nanosecond(0).unwrap_or(before),
        })
        .collect();
    serde_json::to_vec(&Answer { seq, entries }).map(Some).map_err(|e| AppError::internal(e.to_string()))
}

/// At most once a minute per replica, from the long-poll: entries no token can need any more.
async fn prune_now_and_then(state: &AppState) {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let last = state.data_on.pruned_at.load(Ordering::Acquire);
    if now - last < 60
        || state.data_on.pruned_at.compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire).is_err()
    {
        return;
    }
    if let Err(err) = prune(state).await {
        tracing::warn!(error = %err, "pruning the Data API's revocations failed");
    }
}
