use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::Project;

#[derive(Debug, Clone, FromRow)]
pub struct ProjectRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub name: String,
    pub slug: String,
    #[sqlx(rename = "ref")]
    pub project_ref: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    /// It was made for an app (`project_apps`): one of the catalogue, or a compose file.
    pub is_app: bool,
    pub app_slug: Option<String>,
    pub app_name: Option<String>,
}

impl From<ProjectRow> for Project {
    fn from(r: ProjectRow) -> Self {
        Project {
            id: r.id,
            workspace_id: r.workspace_id,
            name: r.name,
            slug: r.slug,
            project_ref: r.project_ref,
            created_at: r.created_at,
            updated_at: r.updated_at,
            app: None,
        }
    }
}

macro_rules! project_select {
    ($from:literal) => {
        concat!(
            "SELECT p.id, p.workspace_id, p.name, p.slug, p.ref, p.created_at, p.updated_at, \
                    a.project_id IS NOT NULL AS is_app, a.slug AS app_slug, a.name AS app_name \
             FROM ",
            $from,
            " p LEFT JOIN project_apps a ON a.project_id = p.id "
        )
    };
}

/// Unique violation on `projects_workspace_slug_key` means the name is taken.
pub const SLUG_CONSTRAINT: &str = "projects_workspace_slug_key";

pub async fn insert(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    name: &str,
    slug: &str,
    project_ref: &str,
) -> Result<ProjectRow, sqlx::Error> {
    sqlx::query_as(
        "INSERT INTO projects (id, workspace_id, name, slug, ref) VALUES ($1, $2, $3, $4, $5) \
         RETURNING id, workspace_id, name, slug, ref, created_at, updated_at, \
                   false AS is_app, NULL::text AS app_slug, NULL::text AS app_name",
    )
    .bind(Uuid::now_v7())
    .bind(workspace_id)
    .bind(name)
    .bind(slug)
    .bind(project_ref)
    .fetch_one(db)
    .await
}

/// Locks the project row (serializes changes of its set of services).
pub async fn lock(conn: &mut sqlx::PgConnection, id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM projects WHERE id = $1 FOR NO KEY UPDATE").bind(id).fetch_optional(conn).await
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ProjectRow>, sqlx::Error> {
    sqlx::query_as(concat!(project_select!("projects"), "WHERE p.id = $1")).bind(id).fetch_optional(db).await
}

/// Keyset page, newest first. `only` restricts to one project (pinned tokens).
pub async fn list(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    only: Option<Uuid>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<ProjectRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        project_select!("projects"),
        "WHERE p.workspace_id = $1 AND ($2::uuid IS NULL OR p.id = $2) AND ($3::uuid IS NULL OR p.id < $3) \
         ORDER BY p.id DESC LIMIT $4"
    ))
    .bind(workspace_id)
    .bind(only)
    .bind(before)
    .bind(limit)
    .fetch_all(db)
    .await
}

pub async fn rename(
    db: impl PgExecutor<'_>,
    id: Uuid,
    name: &str,
    slug: &str,
) -> Result<Option<ProjectRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "WITH renamed AS (UPDATE projects SET name = $2, slug = $3, updated_at = now() WHERE id = $1 RETURNING *) ",
        project_select!("renamed")
    ))
    .bind(id)
    .bind(name)
    .bind(slug)
    .fetch_optional(db)
    .await
}

pub async fn delete(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM projects WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

/// Which of `ids` are projects of the workspace.
pub async fn ids_in_workspace(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    ids: &[Uuid],
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM projects WHERE workspace_id = $1 AND id = ANY($2)")
        .bind(workspace_id)
        .bind(ids)
        .fetch_all(db)
        .await
}
