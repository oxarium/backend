//! One Postgres for the apps of a workspace (contract `apps.md` "Managed services"): a role and a
//! database in it for each service of a compose file that is a plain Postgres.
//!
//! A release says what its file wants ([`ensure`]) until that is there, and at its end which
//! services it uses ([`release`]).

use sqlx::PgConnection;
use uuid::Uuid;

use crate::effects::Effects;
use crate::error::AppResult;
use crate::state::AppState;

/// The Postgres of a compose file, in the words that the app will say to it.
pub struct Wish<'a> {
    pub user: &'a str,
    pub database: &'a str,
    pub password: &'a str,
    /// Extensions that only an administrator can create.
    pub extensions: &'a [&'a str],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It is being made: ask again in the next pass.
    Pending,
    /// It is there with everything in the wish.
    Ready,
    /// In words for a person. Asking again may give another answer.
    Failed(String),
    /// Databases are off on this server, and this service has none here yet.
    Off,
}

/// Whether this server can give an app a database of the shared Postgres.
pub fn available(_state: &AppState) -> bool {
    false
}

/// The database that `service` of this environment wants. The environment's row is locked by the
/// caller; no row of `databases` is.
pub async fn ensure(
    _conn: &mut PgConnection,
    _state: &AppState,
    _effects: &mut Effects,
    _environment_id: Uuid,
    _service: &str,
    _wish: &Wish<'_>,
) -> AppResult<Outcome> {
    Ok(Outcome::Off)
}

/// Locks and keeps every database of this environment whose service is not in `keep`. Its sessions
/// end, so the containers that used it are gone by then.
pub async fn release(
    _conn: &mut PgConnection,
    _effects: &mut Effects,
    _environment_id: Uuid,
    _keep: &[&str],
) -> AppResult<()> {
    Ok(())
}
