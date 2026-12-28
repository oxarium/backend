//! Deploy settings of a project and image retention.

use sqlx::{FromRow, PgConnection, PgExecutor};
use uuid::Uuid;

#[derive(Debug, Clone, FromRow)]
pub struct DeploySettingsRow {
    pub production_deploys: String,
    pub preview_variables_from: Option<Uuid>,
    pub preview_ttl_days: i32,
    /// Who may make sandboxes: `off`, `people` or `people_and_app`.
    pub sandboxes: String,
}

pub async fn deploy_settings(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
) -> Result<Option<DeploySettingsRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT production_deploys, preview_variables_from, preview_ttl_days, sandboxes FROM projects WHERE id = $1",
    )
    .bind(project_id)
    .fetch_optional(db)
    .await
}

pub async fn set_deploy_settings(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    row: &DeploySettingsRow,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE projects SET production_deploys = $2, preview_variables_from = $3, preview_ttl_days = $4, \
                sandboxes = $5, updated_at = now() WHERE id = $1",
    )
    .bind(project_id)
    .bind(&row.production_deploys)
    .bind(row.preview_variables_from)
    .bind(row.preview_ttl_days)
    .bind(&row.sandboxes)
    .execute(db)
    .await
    .map(|_| ())
}

/// Whether production deployments of the project wait for an admin.
pub async fn production_needs_approval(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT production_deploys = 'approval' FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_optional(db)
        .await
        .map(|v: Option<bool>| v.unwrap_or(false))
}

/// The environment `preview_variables_from` may name: one of the project.
pub async fn environment_in_project(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    environment_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM environments WHERE id = $2 AND project_id = $1)")
        .bind(project_id)
        .bind(environment_id)
        .fetch_one(db)
        .await
}

// ------------------------------------------------------------------ image retention

/// Ready deployments beyond the `keep` most recent of their environment
/// (never the one being served), oldest first: (deployment, environment).
pub async fn past_retention(db: impl PgExecutor<'_>, keep: i64, limit: i64) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "WITH ranked AS (
             SELECT d.id, d.environment_id, d.created_at, d.images_pruned_at,
                    row_number() OVER (PARTITION BY d.environment_id ORDER BY d.number DESC) AS rank
               FROM deployments d WHERE d.status = 'ready')
         SELECT r.id, r.environment_id
           FROM ranked r JOIN environments e ON e.id = r.environment_id
          WHERE r.rank > $1 AND r.images_pruned_at IS NULL AND r.id IS DISTINCT FROM e.active_deployment_id
          ORDER BY r.created_at LIMIT $2",
    )
    .bind(keep)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Marks a deployment as past retention unless it is served (again).
pub async fn mark_pruned(conn: &mut PgConnection, deployment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE deployments d SET images_pruned_at = now()
          WHERE d.id = $1 AND d.status = 'ready' AND d.images_pruned_at IS NULL
            AND NOT EXISTS (SELECT 1 FROM environments e WHERE e.active_deployment_id = d.id)",
    )
    .bind(deployment_id)
    .execute(conn)
    .await
    .map(|r| r.rows_affected() > 0)
}

pub async fn is_pruned(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT images_pruned_at IS NOT NULL FROM deployments WHERE id = $1")
        .bind(deployment_id)
        .fetch_optional(db)
        .await
        .map(|v: Option<bool>| v.unwrap_or(false))
}

/// Deployments whose manifests are still to be deleted.
pub async fn to_delete(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM deployments WHERE images_pruned_at IS NOT NULL AND images_deleted_at IS NULL \
          ORDER BY images_pruned_at LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Images of a pruned deployment that no deployment which may still run
/// them names (another kept one, or one on its way to a release).
pub async fn unreferenced_images(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT s.image FROM deployment_services s
          WHERE s.deployment_id = $1 AND s.image IS NOT NULL
            AND NOT EXISTS (
                SELECT 1 FROM deployment_services o JOIN deployments d ON d.id = o.deployment_id
                 WHERE o.image = s.image AND d.id <> $1 AND d.images_pruned_at IS NULL
                   AND d.status NOT IN ('failed', 'canceled', 'superseded'))",
    )
    .bind(deployment_id)
    .fetch_all(db)
    .await
}

pub async fn mark_deleted(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET images_deleted_at = now() WHERE id = $1")
        .bind(deployment_id)
        .execute(db)
        .await
        .map(|_| ())
}
