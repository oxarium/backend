//! Sessions that ended, told to the Data API (fleet-protocol.md "Data API
//! service"): the one place in `enduser` that does it.
//!
//! Every statement that ends sessions because somebody is signed out
//! returns what it ended as rows `{ id, project, env }` (SQL of
//! [`ended_row`]): `project` is the project whose tokens of that session
//! are no longer good, null when the session itself went and it was the
//! person's single sign-on (every project of the workspace); `env` is set
//! when only production's or only the previews' tokens of it are meant. The
//! caller collects them in an [`Ended`] and calls [`Ended::tell`] once the
//! change is committed and no connection of the Workspace DB is held: a
//! refresh beside the sign-out can issue a token until the commit. For a
//! project without the Data API that costs nothing: no query, no round trip.
//!
//! A refresh locks its user, its session and then its token
//! ([`super::store::lock_refresh`]), in the order in which these go. So
//! whoever holds the session has waited for every refresh that had begun and
//! sees the tokens that they left, and no other begins before the commit.

use serde::Deserialize;
use uuid::Uuid;

use crate::db::pgwire::StatementResult;
use crate::domain::EnvironmentKind;
use crate::service::data_revocations::{self as revocations, Scope};
use crate::state::AppState;
use crate::wsdb::{Conn, DbResult, first, rows, statement};

/// So many ended sessions a statement returns at the most, though it ends all of them: with more rows than a caller may
/// get ([`crate::wsdb`]) the call would fail, and after a restore those of a whole workspace end at once. What it does
/// not name ends by itself at the Data API, within ten minutes.
pub const TOLD_MAX: usize = 10_000;

/// One row of what a statement ended, each part as SQL: the session, the
/// project (null: the whole workspace) and the kind of environment (null:
/// production's tokens and the previews').
pub fn ended_row(id: &str, project: &str, env: &str) -> String {
    format!("jsonb_build_object('id', {id}, 'project', {project}, 'env', {env})")
}

/// Locks the sessions of the refresh tokens matching `condition` (SQL over
/// the tokens) that can still be used. It stands in front of whatever deletes
/// tokens without their session, as a statement of its own: only a later one
/// sees what a refresh left that this one waited for. It answers how many.
pub fn held_sql(condition: &str) -> String {
    format!(
        "SELECT count(*) FROM (SELECT 1 FROM auth_private.sessions \
                                WHERE id IN (SELECT session_id FROM auth_private.refresh_tokens \
                                              WHERE {condition} AND rotated_at IS NULL) \
                                ORDER BY id FOR UPDATE) held"
    )
}

/// Ends the sessions matching `condition` (SQL over the sessions) and
/// returns them, of more than [`TOLD_MAX`] those used last; a session's
/// refresh tokens go with it.
pub fn sessions_sql(condition: &str) -> String {
    format!(
        "WITH ended AS (DELETE FROM auth_private.sessions WHERE {condition} RETURNING id, project_id, last_seen_at) \
         SELECT {} FROM ended ORDER BY last_seen_at DESC LIMIT {TOLD_MAX}",
        ended_row("id", "project_id", "NULL")
    )
}

/// Ends every session of the workspace, with its codes and tokens, in one transaction. Answers how many there were, and
/// the [`TOLD_MAX`] used last.
///
/// The tables are emptied as a whole, which takes the same time for any number: a `DELETE` looks for what refers to
/// each session, and with some hundred thousand that is longer than a statement may take. No row of theirs has a
/// trigger. A table that refers to one of them and is not named here makes it fail.
pub async fn every_session(conn: &mut Conn) -> DbResult<(u64, Ended)> {
    // A restore may go back to before one of them, or before the sign-in.
    let there: Vec<String> = conn
        .query(
            "SELECT to_jsonb(t) FROM unnest(ARRAY['auth_private.sessions', 'auth_private.grants', \
                                                  'auth_private.refresh_tokens']) t WHERE to_regclass(t) IS NOT NULL",
            Vec::new(),
        )
        .await?;
    let (mut sessions, mut ended) = (0, Ended::default());
    if there.is_empty() {
        return Ok((sessions, ended));
    }
    conn.begin().await?;
    conn.execute("SET LOCAL lock_timeout = '5s'", Vec::new()).await?;
    if there.iter().any(|table| table == "auth_private.sessions") {
        // The project's column came later than the table: through the row it may be missing.
        let last = format!(
            "SELECT {} FROM (SELECT * FROM auth_private.sessions ORDER BY last_seen_at DESC LIMIT {TOLD_MAX}) s",
            ended_row("s.id", "to_jsonb(s) -> 'project_id'", "NULL")
        );
        let count = "SELECT count(*) FROM auth_private.sessions";
        let mut results = conn.run(&[statement(count, Vec::new()), statement(&last, Vec::new())]).await?.into_iter();
        sessions = first(results.next())?.unwrap_or(0);
        ended = Ended::of(results.next().as_ref())?;
    }
    conn.execute(&format!("TRUNCATE {}", there.join(", ")), Vec::new()).await?;
    conn.commit().await?;
    Ok((sessions, ended))
}

/// Deletes the refresh tokens matching `condition` (SQL over the tokens)
/// and returns their sessions in the tokens' projects, [`TOLD_MAX`] at the
/// most. After [`held_sql`].
pub fn tokens_sql(condition: &str) -> String {
    format!(
        "WITH gone AS (DELETE FROM auth_private.refresh_tokens WHERE {condition} RETURNING session_id, project_id) \
         SELECT DISTINCT {} FROM gone LIMIT {TOLD_MAX}",
        ended_row("session_id", "project_id", "NULL")
    )
}

/// Deletes the refresh tokens of one family (`family`: SQL of its id) and
/// returns its session in its project, for the kind of environment it was
/// made for: what else hangs on the session goes on. After [`held_sql`].
pub fn family_sql(family: &str) -> String {
    format!(
        "WITH gone AS (DELETE FROM auth_private.refresh_tokens WHERE family_id = {family} \
                       RETURNING session_id, project_id, env) \
         SELECT DISTINCT {} FROM gone",
        ended_row("session_id", "project_id", "env")
    )
}

#[derive(Debug, Deserialize)]
struct Row {
    id: Uuid,
    project: Option<Uuid>,
    env: Option<EnvironmentKind>,
}

/// Sessions ended by one call, to tell after its commit.
#[derive(Debug, Default)]
#[must_use = "ended sessions are told to the Data API after the commit"]
pub struct Ended {
    sessions: Vec<Row>,
}

impl Ended {
    /// What a statement of [`ended_row`]s returned.
    pub fn of(result: Option<&StatementResult>) -> DbResult<Self> {
        Ok(Self { sessions: result.map(rows).transpose()?.unwrap_or_default() })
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
    /// workspace) and kind of environment. Call it after the commit, with
    /// no connection held.
    pub async fn tell(self, state: &AppState, workspace_id: Uuid) {
        let mut told: Vec<(Scope, Option<EnvironmentKind>, Vec<Uuid>)> = Vec::new();
        for Row { id, project, env } in self.sessions {
            let scope = project.map_or(Scope::Workspace(workspace_id), Scope::Project);
            match told.iter_mut().find(|(s, e, _)| (*s, *e) == (scope, env)) {
                Some((.., ids)) => ids.push(id),
                None => told.push((scope, env, vec![id])),
            }
        }
        for (scope, env, mut ids) in told {
            ids.sort_unstable();
            ids.dedup();
            revocations::sessions_ended(state, scope, env, &ids).await;
        }
    }
}

/// The account `sub` of `project` is banned or deleted: every token of it
/// issued up to now is refused. Before the change and again after its
/// commit, with no connection held.
pub async fn account_closed(state: &AppState, project: Uuid, sub: Uuid) {
    revocations::account_closed(state, project, sub).await;
}
