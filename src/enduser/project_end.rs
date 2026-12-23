//! A deleted project's accounts end too (docs/auth-parity.md "An account ends
//! in one place"): the deletion records the project ([`record`]) in its own
//! transaction, and [`tick`] ends what the Workspace DB holds of it in small
//! batches, holders first, until nothing is left; then the record goes. A
//! restart goes on where the last batch stopped. No events (the project is
//! gone); orders and ledger entries stay for the books.

use sqlx::PgConnection;
use uuid::Uuid;

use crate::params;
use crate::state::AppState;
use crate::wsdb::{Conn, DbResult, rows, statement};

/// Rows per table and batch.
pub const BATCH: i64 = 500;
/// Projects per minute.
const PROJECTS: i64 = 20;

/// The project's own rows besides the accounts, deleted by `project_id`.
const TABLES: &[&str] = &[
    "auth.identities",
    "auth_private.project_passwords",
    "auth_private.refresh_tokens",
    "auth_private.grants",
    "auth_private.challenges",
    "auth_private.account_events",
    "auth_private.sessions",
    "auth_private.kept_bans",
    "auth.user_attributes",
];

/// The consent `c` already left its row in `ended_accounts`.
const RECORDED: &str = "EXISTS (SELECT 1 FROM auth_private.ended_accounts e \
                         WHERE e.project_id = c.project_id AND e.account_id = coalesce(c.subject, c.user_id))";

/// Records, in the deleting transaction, that the project's accounts end.
pub async fn record(conn: &mut PgConnection, workspace_id: Uuid, project_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO auth_project_ends (project_id, workspace_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(project_id)
        .bind(workspace_id)
        .execute(conn)
        .await
        .map(|_| ())
}

/// One batch of the project's rows; `true` when nothing of it is left.
/// Each account first leaves its row in `ended_accounts` (as
/// [`super::member::end_statements`] does: its id is never given out again).
/// Holders that have only this project go next, with everything of theirs;
/// then at most `limit` rows per table; the accounts of persons last, after
/// their rows.
pub async fn end_batch(conn: &mut Conn, project: Uuid, limit: i64) -> DbResult<bool> {
    let holders = &format!(
        "DELETE FROM auth.users u WHERE u.id = ANY(ARRAY( \
                     SELECT c.user_id FROM auth.consents c JOIN auth.users h ON h.id = c.user_id \
                      WHERE c.project_id = $1 AND h.email IS NULL AND {RECORDED} \
                        AND NOT EXISTS (SELECT 1 FROM auth.consents o \
                                         WHERE o.user_id = c.user_id AND o.project_id <> $1) \
                      LIMIT $2::bigint))"
    );
    let deletes: Vec<String> = TABLES
        .iter()
        .map(|t| {
            format!(
                "DELETE FROM {t} WHERE ctid = ANY(ARRAY(SELECT ctid FROM {t} WHERE project_id = $1 LIMIT $2::bigint))"
            )
        })
        .collect();
    // A holder's consent goes with the holder above, never alone.
    let accounts = &format!(
        "DELETE FROM auth.consents WHERE ctid = ANY(ARRAY( \
                      SELECT c.ctid FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
                       WHERE c.project_id = $1 AND {RECORDED} \
                         AND (u.email IS NOT NULL \
                              OR EXISTS (SELECT 1 FROM auth.consents o \
                                          WHERE o.user_id = c.user_id AND o.project_id <> $1)) \
                       LIMIT $2::bigint))"
    );
    let left = format!(
        "SELECT jsonb_build_object('left', EXISTS (SELECT 1 FROM auth.consents WHERE project_id = $1){})",
        TABLES.iter().map(|t| format!(" OR EXISTS (SELECT 1 FROM {t} WHERE project_id = $1)")).collect::<String>()
    );
    let ended = "INSERT INTO auth_private.ended_accounts (key, project_id, account_id) \
                 SELECT gen_random_uuid(), c.project_id, coalesce(c.subject, c.user_id) FROM auth.consents c \
                  WHERE c.project_id = $1 \
                    AND NOT EXISTS (SELECT 1 FROM auth_private.ended_accounts e \
                                     WHERE e.project_id = $1 AND e.account_id = coalesce(c.subject, c.user_id)) \
                  LIMIT $2::bigint \
                 ON CONFLICT DO NOTHING";
    let mut pipeline = vec![statement(ended, params![project, limit]), statement(holders, params![project, limit])];
    pipeline.extend(deletes.iter().map(|sql| statement(sql, params![project, limit])));
    pipeline.push(statement(accounts, params![project, limit]));
    pipeline.push(statement(&left, params![project]));
    #[derive(serde::Deserialize)]
    struct Left {
        left: bool,
    }
    let results = conn.run(&pipeline).await?;
    let left = results.last().map(rows::<Left>).transpose()?.and_then(|r| r.into_iter().next());
    Ok(left.is_some_and(|l| !l.left))
}

/// The minute job: one batch for each recorded project, oldest first.
pub async fn tick(state: &AppState) {
    let due: Vec<(Uuid, Uuid)> =
        match sqlx::query_as("SELECT project_id, workspace_id FROM auth_project_ends ORDER BY recorded_at LIMIT $1")
            .bind(PROJECTS)
            .fetch_all(&state.db)
            .await
        {
            Ok(due) => due,
            Err(err) => {
                tracing::warn!(error = %err, "deleted projects' accounts not read");
                return;
            }
        };
    for (project, workspace) in due {
        if let Err(err) = run_one(state, workspace, project, BATCH).await {
            tracing::warn!(%project, %workspace, error = %err, "a deleted project's accounts did not end yet");
            let error: String = err.to_string().chars().take(500).collect();
            let _ = sqlx::query(
                "UPDATE auth_project_ends SET attempts = attempts + 1, last_error = $2 WHERE project_id = $1",
            )
            .bind(project)
            .bind(error)
            .execute(&state.db)
            .await;
        }
    }
}

/// One batch of one recorded project; the record goes once nothing is left,
/// or when the workspace has no Workspace DB any more.
pub async fn run_one(state: &AppState, workspace: Uuid, project: Uuid, limit: i64) -> crate::error::AppResult<bool> {
    let database = crate::repo::enduser::workspace_database(&state.db, workspace, super::schema::LATEST).await?;
    let done = match database {
        None => true,
        Some(_) => {
            let mut conn = super::connect(state, workspace).await?;
            end_batch(&mut conn, project, limit).await?
        }
    };
    if done {
        sqlx::query("DELETE FROM auth_project_ends WHERE project_id = $1").bind(project).execute(&state.db).await?;
    }
    Ok(done)
}
