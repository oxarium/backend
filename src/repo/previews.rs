//! Preview environments that follow a branch.

use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

/// Preview environments of a project (created by hand or for a branch).
pub async fn count(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM environments WHERE project_id = $1 AND kind = 'preview'")
        .bind(project_id)
        .fetch_one(db)
        .await
}

pub async fn of_branch(db: impl PgExecutor<'_>, project_id: Uuid, branch: &str) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM environments WHERE project_id = $1 AND git_branch = $2 AND auto_created AND kind = 'preview' \
          ORDER BY id LIMIT 1",
    )
    .bind(project_id)
    .bind(branch)
    .fetch_optional(db)
    .await
}

pub async fn insert(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    project_id: Uuid,
    name: &str,
    branch: &str,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO environments (id, project_id, workspace_id, name, kind, git_branch, auto_created) \
         VALUES ($1, $2, $3, $4, 'preview', $5, true) RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(project_id)
    .bind(workspace_id)
    .bind(name)
    .bind(branch)
    .fetch_one(conn)
    .await
}

pub async fn is_auto_created(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT auto_created FROM environments WHERE id = $1")
        .bind(environment_id)
        .fetch_optional(db)
        .await
        .map(|v: Option<bool>| v.unwrap_or(false))
}

/// The user variables of an environment, sealed: (key, key id, blob, whether builds see it). Without the keys that were
/// made for it: whoever begins with these variables gets keys of its own.
pub async fn user_variables(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Vec<(String, String, Vec<u8>, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT key, value_key_id, value_sealed, build FROM variables \
         WHERE environment_id = $1 AND NOT managed AND NOT made ORDER BY key",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// Auto-created previews with no deployment and no request for their
/// project's `preview_ttl_days`.
pub async fn idle(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id
          WHERE e.kind = 'preview' AND e.auto_created
            AND greatest(
                    e.created_at,
                    (SELECT max(d.created_at) FROM deployments d WHERE d.environment_id = e.id),
                    (SELECT max(s.last_request_at) FROM http_service_stats s
                       JOIN service_runtimes r ON r.id = s.runtime_id WHERE r.environment_id = e.id)
                ) < now() - make_interval(days => p.preview_ttl_days)
          ORDER BY e.created_at LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}
