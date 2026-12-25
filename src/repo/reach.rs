//! `database_reach`: whether each Workspace DB answers the control plane, and since when
//! ([`crate::reach`]).
//!
//! One that is being restored or moved, or waits for its turn after a server was lost, is not
//! expected to answer: nothing is noted of it, and what was noted before is forgotten, so that the
//! time starts anew when it is back.

use sqlx::PgExecutor;
use time::OffsetDateTime;
use uuid::Uuid;

/// The Workspace DBs (`d`) that should answer because end users sign in there (`a`). One that
/// failed is among them: that nobody can sign in is what this is about.
macro_rules! expected_to_answer {
    () => {
        "databases d JOIN workspace_auth a ON a.workspace_id = d.workspace_id AND a.enabled \
                      AND d.kind = 'workspace' AND d.status IN ('ready', 'failed') AND d.op IS NULL \
                      AND d.maintenance->>'reason' IS DISTINCT FROM 'node_lost'"
    };
}

/// The workspaces (`w`) whose end users cannot sign in, because their Workspace DB does not answer
/// (`r`).
macro_rules! silent_sign_ins {
    () => {
        concat!(
            expected_to_answer!(),
            " JOIN database_reach r ON r.database_id = d.id AND NOT r.answers \
              JOIN workspaces w ON w.id = d.workspace_id"
        )
    };
}

/// Why. What a router answers about a database that failed says nothing more than that.
macro_rules! silent_reason {
    () => {
        "CASE WHEN d.status = 'failed' THEN 'database' ELSE r.reason END"
    };
}

/// Notes that the Workspace DB `db_ref` answers (no `reason`), or why it does not. `Some` when that
/// is news, with the seconds it had been the other way if that was noted.
pub async fn note(
    db: impl PgExecutor<'_>,
    db_ref: &str,
    reason: Option<&str>,
) -> Result<Option<Option<i64>>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "WITH expected AS (SELECT d.id FROM ",
        expected_to_answer!(),
        " WHERE d.ref = $1), \
              before AS (SELECT r.answers, r.since FROM database_reach r JOIN expected e ON e.id = r.database_id) \
         INSERT INTO database_reach AS r (database_id, answers, reason) \
         SELECT id, $2::text IS NULL, $2 FROM expected \
         ON CONFLICT (database_id) DO UPDATE \
            SET answers = excluded.answers, reason = excluded.reason, checked_at = now(), \
                since = CASE WHEN r.answers = excluded.answers THEN r.since ELSE now() END \
          WHERE r.answers <> excluded.answers OR r.reason IS DISTINCT FROM excluded.reason \
         RETURNING (SELECT extract(epoch FROM now() - b.since)::bigint FROM before b WHERE b.answers <> r.answers)",
    ))
    .bind(db_ref)
    .bind(reason)
    .fetch_optional(db)
    .await
}

/// Claims up to `limit` Workspace DBs to try again, the last try over `every` seconds ago, the
/// longest ago first; one replica gets each. Those that did not answer, and those that failed: the
/// outbox relay passes over these, so nobody else would find out. One that is not expected to
/// answer any more is forgotten. Their refs.
pub async fn claim(db: impl PgExecutor<'_>, every: f64, limit: i64) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "WITH gone AS (DELETE FROM database_reach r \
                        WHERE NOT r.answers AND NOT EXISTS (SELECT 1 FROM ",
        expected_to_answer!(),
        " WHERE d.id = r.database_id)), \
              due AS (SELECT d.id, d.ref, r.database_id IS NULL AS new FROM ",
        expected_to_answer!(),
        "               LEFT JOIN database_reach r ON r.database_id = d.id \
                        LEFT JOIN instances i ON i.id = d.instance_id \
                       WHERE (r.answers IS FALSE OR d.status = 'failed' AND i.state IS DISTINCT FROM 'sleeping') \
                         AND COALESCE(r.checked_at < now() - make_interval(secs => $1), true) \
                       ORDER BY r.checked_at NULLS FIRST LIMIT $2), \
              claimed AS (UPDATE database_reach r SET checked_at = now() FROM due \
                           WHERE r.database_id = due.id AND r.checked_at < now() - make_interval(secs => $1) \
                          RETURNING due.ref) \
         SELECT ref FROM claimed UNION ALL SELECT ref FROM due WHERE new",
    ))
    .bind(every)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// A workspace whose end users cannot sign in.
#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub struct SilentSignIn {
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub since: OffsetDateTime,
    pub reason: String,
}

/// The workspaces whose end users cannot sign in, those it is so the longest first.
pub async fn silent(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<SilentSignIn>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT w.id AS workspace_id, w.name AS workspace_name, r.since, ",
        silent_reason!(),
        " AS reason FROM ",
        silent_sign_ins!(),
        " ORDER BY r.since, w.id LIMIT $1"
    ))
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Since when the end users of this workspace cannot sign in, and why.
pub async fn silent_since(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
) -> Result<Option<(OffsetDateTime, String)>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT r.since, ", silent_reason!(), " FROM ", silent_sign_ins!(), " WHERE w.id = $1"))
        .bind(workspace_id)
        .fetch_optional(db)
        .await
}

/// How many workspaces have sign-in on and a Workspace DB that should answer, and how many of these
/// do not answer.
pub async fn counts(db: impl PgExecutor<'_>) -> Result<(i64, i64), sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT count(*), count(*) FILTER (WHERE r.answers IS FALSE) FROM ",
        expected_to_answer!(),
        " LEFT JOIN database_reach r ON r.database_id = d.id"
    ))
    .fetch_one(db)
    .await
}
