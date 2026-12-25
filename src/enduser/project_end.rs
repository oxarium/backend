//! A deleted project's accounts end too (docs/auth-parity.md "An account ends
//! in one place"): the deletion records the project ([`record`]) in its own
//! transaction, and [`tick`] ends its accounts with the function that ends
//! one ([`super::member::end_statements`]), [`BATCH`] accounts per
//! transaction, then what belongs to no account by `project_id`; then the
//! record goes. A restart goes on where the last batch stopped. No events
//! (the project is gone); orders and ledger entries stay for the books.

use std::time::Duration;

use sqlx::PgConnection;
use uuid::Uuid;

use super::member::{PROJECT_TABLES, end_statements};
use crate::params;
use crate::state::AppState;
use crate::wsdb::{Conn, DbResult, rows, statement};

/// Accounts per batch (one transaction), and rows per table and batch of
/// what belongs to no account.
pub const BATCH: i64 = 500;
/// Projects per minute, each at least one batch.
const PROJECTS: i64 = 20;
/// Time of one tick: as many batches as fit, at least one per project.
const TICK: Duration = Duration::from_secs(5);

/// Records, in the deleting transaction, that the project's accounts end.
pub async fn record(conn: &mut PgConnection, workspace_id: Uuid, project_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO auth_project_ends (project_id, workspace_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(project_id)
        .bind(workspace_id)
        .execute(conn)
        .await
        .map(|_| ())
}

/// One batch: up to `limit` accounts end, each with a key of its own, in one
/// transaction. When none is left, what belongs to no account goes by
/// `project_id` (old rows of earlier accounts, kept bans, codes without a
/// user, the project's attributes), `limit` rows per table, and the project
/// leaves every shared attribute's `writers`. `true` when nothing of the
/// project is left.
pub async fn end_batch(conn: &mut Conn, project: Uuid, limit: i64) -> DbResult<bool> {
    #[derive(serde::Deserialize)]
    struct Users {
        users: Vec<Uuid>,
    }
    let found: Users = conn
        .query_one(
            "SELECT jsonb_build_object('users', coalesce(jsonb_agg(user_id), '[]'::jsonb)) \
               FROM (SELECT user_id FROM auth.consents WHERE project_id = $1 LIMIT $2::bigint) a",
            params![project, limit],
        )
        .await?;
    if !found.users.is_empty() {
        let keys: Vec<Uuid> = found.users.iter().map(|_| Uuid::now_v7()).collect();
        let statements = end_statements(project, &found.users, &keys);
        let pipeline: Vec<_> = statements.iter().map(|(sql, p)| statement(sql, p.clone())).collect();
        conn.run(&pipeline).await?;
        return Ok(false);
    }
    let tables: Vec<&str> = PROJECT_TABLES
        .iter()
        .copied()
        .filter(|t| !t.starts_with("billing."))
        .chain(["auth_private.sessions", "auth.user_attributes", "auth_private.kept_bans", "auth.attributes"])
        .collect();
    let deletes: Vec<String> = tables
        .iter()
        .map(|t| {
            format!(
                "DELETE FROM {t} WHERE ctid = ANY(ARRAY(SELECT ctid FROM {t} WHERE project_id = $1 LIMIT $2::bigint))"
            )
        })
        .collect();
    let left = format!(
        "SELECT jsonb_build_object('left', EXISTS (SELECT 1 FROM auth.consents WHERE project_id = $1){})",
        tables.iter().map(|t| format!(" OR EXISTS (SELECT 1 FROM {t} WHERE project_id = $1)")).collect::<String>()
    );
    let mut pipeline: Vec<_> = deletes.iter().map(|sql| statement(sql, params![project, limit])).collect();
    pipeline.push(statement(
        "UPDATE auth.attributes SET writers = array_remove(writers, $1::uuid) WHERE $1::uuid = ANY(writers)",
        params![project],
    ));
    pipeline.push(statement(&left, params![project]));
    #[derive(serde::Deserialize)]
    struct Left {
        left: bool,
    }
    let results = conn.run(&pipeline).await?;
    let left = results.last().map(rows::<Left>).transpose()?.and_then(|r| r.into_iter().next());
    Ok(left.is_some_and(|l| !l.left))
}

/// The minute job: for each recorded project, oldest first, batches until
/// it is done or the tick's time is up; at least one each.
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
    let started = tokio::time::Instant::now();
    for (project, workspace) in due {
        loop {
            let work = run_one(state, workspace, project, BATCH);
            match crate::jobs::at_workspace("deleted project's accounts", workspace, work).await {
                Some(Ok(false)) if started.elapsed() < TICK => continue,
                Some(Ok(_)) | None => break,
                Some(Err(err)) => {
                    tracing::warn!(%project, %workspace, error = %err, "a deleted project's accounts did not end yet");
                    let error: String = err.to_string().chars().take(500).collect();
                    let _ = sqlx::query(
                        "UPDATE auth_project_ends SET attempts = attempts + 1, last_error = $2 WHERE project_id = $1",
                    )
                    .bind(project)
                    .bind(error)
                    .execute(&state.db)
                    .await;
                    break;
                }
            }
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
