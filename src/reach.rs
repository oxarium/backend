//! Whether each Workspace DB answers the control plane, and since when (insights.md "Status page",
//! auth.md "Readiness"). While one does not, nobody signs in to its workspace's apps. The status
//! page, the sign-in settings, the installation page, the alert `sign_in_unavailable` and the
//! installer say so.
//!
//! - **Found out where it happens.** [`crate::wsdb::WsDb::acquire`] notes a connection that does not
//!   open. The outbox relay goes to every Workspace DB with sign-in that is awake on each sweep, so
//!   a broken one is known within seconds, also when nobody signs in.
//! - **A sign-in that works pays nothing for it:** it reads one atomic of its own database's pool
//!   ([`Noted`]), no lock and no query. That a database answers is written down by the relay, once,
//!   and by whoever reaches one again that was silent.
//! - **Tried again** ([`again`]) by one replica at a time, also one that fell asleep meanwhile: only
//!   a try that works says that it is over. It wakes that database once.
//! - **Not counted:** this replica's own pool being full, and an error of the platform's own
//!   database. Neither says anything about the Workspace DB.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::db::pgwire::PgError;
use crate::repo;
use crate::state::AppState;

/// A Workspace DB that does not answer is tried again this long after the last try.
const AGAIN_AFTER: Duration = Duration::from_secs(15);
/// How many are tried at once, beside each other in one task: so many connections at most.
const AT_ONCE: i64 = 8;
/// One that changes its mind all the time is written down this often at most, by each replica.
const HOLD: Duration = Duration::from_secs(30);
/// The installation page names this many workspaces.
const LISTED: i64 = 50;

/// Why there is no connection to a Workspace DB. Each is true whenever it is said; what it takes
/// longer to find out than the platform waits is [`Reason::Database`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// It does not answer: it starts, it is gone or full, or it says nothing in time.
    Database,
    /// No database router runs, or none can be reached.
    Router,
    /// The login of the platform is refused, by the router or the database.
    Refused,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Router => "router",
            Self::Refused => "refused",
        }
    }

    /// Of a login that did not work, through a router that was reached.
    pub fn of(err: &PgError) -> Self {
        match err {
            PgError::Server(e) if matches!(e.code.as_str(), "28000" | "28P01" | "3D000") => Self::Refused,
            _ => Self::Database,
        }
    }
}

const UNKNOWN: u8 = 0;
const ANSWERS: u8 = 1;
const SILENT: u8 = 2;

/// What this replica wrote down last of one Workspace DB: nothing is written twice. It lives with
/// that database's connections.
#[derive(Default)]
pub struct Noted {
    last: AtomicU8,
    /// When it was last written that it is silent, or that it answers again.
    at: Mutex<Option<Instant>>,
}

impl Noted {
    fn at(&self) -> MutexGuard<'_, Option<Instant>> {
        self.at.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// There is a connection: whether that is news, which it then no longer is. Of a database that
    /// nobody wrote about yet only for the one who writes the `first` word.
    fn answers(&self, first: bool, now: Instant) -> bool {
        let last = self.last.load(Ordering::Relaxed);
        if last == ANSWERS || (last == UNKNOWN && !first) {
            return false;
        }
        let mut at = self.at();
        let last = self.last.swap(ANSWERS, Ordering::Relaxed);
        if last == SILENT {
            *at = Some(now);
        }
        last != ANSWERS
    }

    /// There is none: whether to write that. Again and again while it lasts, because another
    /// replica may have reached it meanwhile and written that.
    fn silent(&self, now: Instant) -> bool {
        let mut at = self.at();
        if at.is_some_and(|at| now.duration_since(at) < HOLD) {
            return false;
        }
        *at = Some(now);
        self.last.store(SILENT, Ordering::Relaxed);
        true
    }

    /// It could not be written: the next one writes it.
    fn forget(&self) {
        let mut at = self.at();
        *at = None;
        self.last.store(UNKNOWN, Ordering::Relaxed);
    }
}

/// A connection to the Workspace DB `db_ref` is there. `first`: this is the relay, whose part it is
/// to write that down of a database that nobody wrote about yet.
pub fn answers(state: &AppState, db_ref: &str, noted: &Arc<Noted>, first: bool) {
    if noted.answers(first, Instant::now()) {
        write_soon(state, db_ref, noted, None);
    }
}

/// There is none, for this `reason`.
pub fn silent(state: &AppState, db_ref: &str, noted: &Arc<Noted>, reason: Reason) {
    if noted.silent(Instant::now()) {
        write_soon(state, db_ref, noted, Some(reason));
    }
}

/// Off the request.
fn write_soon(state: &AppState, db_ref: &str, noted: &Arc<Noted>, reason: Option<Reason>) {
    let (state, db_ref, noted) = (state.clone(), db_ref.to_owned(), noted.clone());
    tokio::spawn(async move {
        if !write(&state, &db_ref, reason).await {
            noted.forget();
        }
    });
}

/// Writes it down; `false` when that failed.
async fn write(state: &AppState, db_ref: &str, reason: Option<Reason>) -> bool {
    let news = {
        let _turn = state.turns.take("workspace database reach").await;
        repo::reach::note(&state.db, db_ref, reason.map(Reason::as_str)).await
    };
    match (news, reason) {
        (Ok(None), _) => {}
        (Ok(Some(_)), Some(reason)) => {
            tracing::warn!(db_ref, reason = reason.as_str(), "a Workspace DB does not answer");
        }
        (Ok(Some(lasted)), None) => {
            if let Some(after_s) = lasted {
                tracing::info!(db_ref, after_s, "a Workspace DB answers again");
                crate::alerts::poke();
            }
        }
        (Err(err), _) => {
            tracing::warn!(db_ref, error = %err, "whether a Workspace DB answers was not written down");
            return false;
        }
    }
    true
}

/// Tries those again that did not answer, and those that failed, a few beside each other.
pub async fn again(state: &AppState) {
    let due = {
        let _turn = state.turns.take("silent workspace databases").await;
        repo::reach::claim(&state.db, AGAIN_AFTER.as_secs_f64(), AT_ONCE).await
    };
    let due = match due {
        Ok(due) => due,
        Err(err) => {
            tracing::warn!(error = %err, "looking for silent Workspace DBs failed");
            return;
        }
    };
    let tried = due.iter().map(|db_ref| async move { (db_ref, state.wsdb.acquire(state, db_ref).await.is_ok()) });
    // Written here too: another replica may have found it silent, which this one never knew. One
    // after the other, because a task holds one background turn at a time.
    for (db_ref, answers) in futures_util::future::join_all(tried).await {
        if answers {
            write(state, db_ref, None).await;
        }
    }
}

/// Sign-in that does not work, for the workspace's own settings (`WorkspaceAuth.unavailable`).
#[derive(Clone, Debug, Serialize)]
pub struct Unavailable {
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
    pub reason: String,
}

/// Since when the workspace's end users cannot sign in because its database does not answer.
pub async fn unavailable(state: &AppState, workspace_id: Uuid) -> Result<Option<Unavailable>, sqlx::Error> {
    let silent = repo::reach::silent_since(&state.db, workspace_id).await?;
    Ok(silent.map(|(since, reason)| Unavailable { since, reason }))
}

/// A workspace on the installation page.
#[derive(Debug, Serialize)]
pub struct UnavailableWorkspace {
    pub workspace_id: Uuid,
    pub workspace_name: String,
    #[serde(flatten)]
    pub unavailable: Unavailable,
}

/// `GET /v1/instance/sign-in`: how many workspaces have sign-in, and where it does not work.
#[derive(Debug, Serialize)]
pub struct SignIns {
    pub workspaces: i64,
    pub unavailable: Vec<UnavailableWorkspace>,
}

pub async fn sign_ins(state: &AppState) -> Result<SignIns, sqlx::Error> {
    let (workspaces, _) = repo::reach::counts(&state.db).await?;
    let silent = repo::reach::silent(&state.db, LISTED).await?;
    let unavailable = silent
        .into_iter()
        .map(|s| UnavailableWorkspace {
            workspace_id: s.workspace_id,
            workspace_name: s.workspace_name,
            unavailable: Unavailable { since: s.since, reason: s.reason },
        })
        .collect();
    Ok(SignIns { workspaces, unavailable })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::pgwire::ServerError;

    #[test]
    fn why_a_login_did_not_work() {
        let answered = |code: &str| {
            let error = ServerError { code: code.to_owned(), ..ServerError::default() };
            Reason::of(&PgError::Server(Box::new(error))).as_str()
        };
        for code in ["28000", "28P01", "3D000"] {
            assert_eq!(answered(code), "refused", "{code}");
        }
        // Full: the router says so after 10 s, and the platform has given up by then. One word for both.
        for code in ["57P03", "53300", "08006"] {
            assert_eq!(answered(code), "database", "{code}");
        }
        assert_eq!(Reason::of(&PgError::Protocol("cut".to_owned())), Reason::Database);
    }

    /// Nothing is written twice, a change is written at once, and one that changes its mind at
    /// every connection once in [`HOLD`].
    #[test]
    fn only_news_is_written() {
        let noted = Noted::default();
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        assert!(!noted.answers(false, at(0)), "a sign-in that works writes nothing");
        assert!(noted.answers(true, at(0)), "the relay's word, once");
        assert!(!noted.answers(true, at(1)));
        assert!(noted.silent(at(2)), "it stops to answer");
        assert!(!noted.silent(at(3)), "still silent");
        assert!(noted.silent(at(32)), "another replica may have reached it");
        assert!(noted.answers(false, at(33)), "whoever reaches it says so");
        assert!(!noted.answers(false, at(34)));
        assert!(!noted.silent(at(35)), "it changes its mind");
        assert!(noted.silent(at(63)));

        noted.forget();
        assert!(noted.silent(at(64)), "it was not written");
    }
}
