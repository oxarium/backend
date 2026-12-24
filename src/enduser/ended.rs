//! Sessions that ended, told to the Data API (fleet-protocol.md "Data API
//! service"): the one place in `enduser` that does it.
//!
//! Every statement that ends sessions because somebody is signed out
//! returns what it ended as rows `{ id, project }` (SQL of
//! [`ended_row`]): `project` is the project whose tokens of that session
//! are no longer good, null when the session itself went and it was the
//! person's single sign-on (every project of the workspace). The caller
//! collects them in an [`Ended`] and calls [`Ended::tell`] once the change
//! is committed and no connection of the Workspace DB is held: a refresh
//! beside the sign-out can issue a token until the commit. For a project
//! without the Data API that costs nothing: no query, no round trip.

use serde::Deserialize;
use uuid::Uuid;

use crate::db::pgwire::StatementResult;
use crate::service::data_revocations::{self as revocations, Scope};
use crate::state::AppState;
use crate::wsdb::{DbResult, rows};

/// One row of what a statement ended: the session `id` (SQL) and the
/// project (SQL of a uuid, null: the whole workspace).
pub fn ended_row(id: &str, project: &str) -> String {
    format!("jsonb_build_object('id', {id}, 'project', {project})")
}

/// Ends the sessions matching `condition` (SQL over the sessions) and
/// returns them; a session's refresh tokens go with it.
pub fn sessions_sql(condition: &str) -> String {
    format!(
        "WITH ended AS (DELETE FROM auth_private.sessions WHERE {condition} RETURNING id, project_id) \
         SELECT {} FROM ended",
        ended_row("id", "project_id")
    )
}

/// Deletes the refresh tokens matching `condition` (SQL over the tokens)
/// and returns their sessions in the tokens' projects.
pub fn tokens_sql(condition: &str) -> String {
    format!(
        "WITH gone AS (DELETE FROM auth_private.refresh_tokens WHERE {condition} RETURNING session_id, project_id) \
         SELECT DISTINCT {} FROM gone",
        ended_row("session_id", "project_id")
    )
}

#[derive(Debug, Deserialize)]
struct Row {
    id: Uuid,
    project: Option<Uuid>,
}

/// Sessions ended by one call, to tell after its commit.
#[derive(Debug, Default)]
#[must_use = "ended sessions are told to the Data API after the commit"]
pub struct Ended {
    sessions: Vec<(Uuid, Option<Uuid>)>,
}

impl Ended {
    /// What a statement of [`ended_row`]s returned.
    pub fn of(result: Option<&StatementResult>) -> DbResult<Self> {
        let rows: Vec<Row> = result.map(rows).transpose()?.unwrap_or_default();
        Ok(Self { sessions: rows.into_iter().map(|r| (r.id, r.project)).collect() })
    }

    /// One session of `project` (`None`: of the whole workspace).
    pub fn session(id: Uuid, project: Option<Uuid>) -> Self {
        Self { sessions: vec![(id, project)] }
    }

    pub fn add(&mut self, other: Ended) {
        self.sessions.extend(other.sessions);
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// [`Ended::tell`] from a task of its own, for a caller that still holds
    /// its connection (the change is committed): it waits for nothing.
    pub fn tell_later(self, state: &AppState, workspace_id: Uuid) {
        if self.is_empty() {
            return;
        }
        let state = state.clone();
        tokio::spawn(async move { self.tell(&state, workspace_id).await });
    }

    /// Tells the Data API, one entry per project (or one for the
    /// workspace). Call it after the commit, with no connection held.
    pub async fn tell(self, state: &AppState, workspace_id: Uuid) {
        let mut scopes: Vec<(Scope, Vec<Uuid>)> = Vec::new();
        for (id, project) in self.sessions {
            let scope = project.map_or(Scope::Workspace(workspace_id), Scope::Project);
            match scopes.iter_mut().find(|(s, _)| *s == scope) {
                Some((_, ids)) if !ids.contains(&id) => ids.push(id),
                Some(_) => {}
                None => scopes.push((scope, vec![id])),
            }
        }
        for (scope, ids) in scopes {
            revocations::sessions_ended(state, scope, &ids).await;
        }
    }
}

/// The account `sub` of `project` is banned or deleted: every token of it
/// issued up to now is refused. Before the change and again after its
/// commit, with no connection held.
pub async fn account_closed(state: &AppState, project: Uuid, sub: Uuid) {
    revocations::account_closed(state, project, sub).await;
}
