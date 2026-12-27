use sqlx::{FromRow, PgConnection, PgExecutor};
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
}

/// A project as the API shows it. Every call inside a project reads the project, so [`get`] does without the app.
#[derive(Debug, Clone, FromRow)]
pub struct ShownRow {
    #[sqlx(flatten)]
    pub project: ProjectRow,
    /// It was made for an app (`project_apps`): one of the catalogue, or a compose file.
    pub is_app: bool,
    pub app_slug: Option<String>,
    pub app_name: Option<String>,
}

/// A project that has just been made.
impl From<ProjectRow> for ShownRow {
    fn from(project: ProjectRow) -> Self {
        Self { project, is_app: false, app_slug: None, app_name: None }
    }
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

macro_rules! shown_select {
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
         RETURNING id, workspace_id, name, slug, ref, created_at, updated_at",
    )
    .bind(Uuid::now_v7())
    .bind(workspace_id)
    .bind(name)
    .bind(slug)
    .bind(project_ref)
    .fetch_one(db)
    .await
}

/// The project that an add-on is inside ([`crate::repo::addons`]), with the environment that it runs in. Both are
/// hidden: whoever looks for a project or an environment by its id does not find them.
pub async fn insert_addon(
    db: impl PgExecutor<'_>,
    parent: &super::compute::EnvRow,
    name: &str,
    project_ref: &str,
) -> Result<(Uuid, Uuid), sqlx::Error> {
    sqlx::query_as(
        "WITH made AS (INSERT INTO projects (id, workspace_id, name, slug, ref, addon_of) \
                       VALUES ($1, $2, $3, 'addon-' || $4, $4, $5) RETURNING id, workspace_id) \
         INSERT INTO environments (id, project_id, workspace_id, name, kind) \
         SELECT $6, id, workspace_id, $7, $8 FROM made RETURNING project_id, id",
    )
    .bind(Uuid::now_v7())
    .bind(parent.workspace_id)
    .bind(name)
    .bind(project_ref)
    .bind(parent.id)
    .bind(Uuid::now_v7())
    .bind(&parent.name)
    .bind(parent.kind.as_str())
    .fetch_one(db)
    .await
}

/// The project that an add-on was added to, by the one that it is inside.
pub async fn added_to(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT o.project_id FROM projects p JOIN environments o ON o.id = p.addon_of WHERE p.id = $1")
        .bind(id)
        .fetch_optional(db)
        .await
}

/// Locks the project row (serializes changes of its set of services).
pub async fn lock(conn: &mut sqlx::PgConnection, id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM projects WHERE id = $1 FOR NO KEY UPDATE").bind(id).fetch_optional(conn).await
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ProjectRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, workspace_id, name, slug, ref, created_at, updated_at FROM projects \
         WHERE id = $1 AND addon_of IS NULL",
    )
    .bind(id)
    .fetch_optional(db)
    .await
}

pub async fn get_shown(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ShownRow>, sqlx::Error> {
    sqlx::query_as(concat!(shown_select!("projects"), "WHERE p.id = $1 AND p.addon_of IS NULL"))
        .bind(id)
        .fetch_optional(db)
        .await
}

/// Keyset page, newest first. `only` restricts to one project (pinned tokens).
pub async fn list(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    only: Option<Uuid>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<ShownRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        shown_select!("projects"),
        "WHERE p.workspace_id = $1 AND p.addon_of IS NULL AND ($2::uuid IS NULL OR p.id = $2) \
           AND ($3::uuid IS NULL OR p.id < $3) \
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
) -> Result<Option<ShownRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "WITH renamed AS (UPDATE projects SET name = $2, slug = $3, updated_at = now() WHERE id = $1 RETURNING *) ",
        shown_select!("renamed")
    ))
    .bind(id)
    .bind(name)
    .bind(slug)
    .fetch_optional(db)
    .await
}

/// The project whose API host has the name `label` of its own.
pub async fn with_api_label(db: impl PgExecutor<'_>, label: &str) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM projects WHERE api_label = $1").bind(label).fetch_optional(db).await
}

/// Names the project's API host `label`, unless another project has that name; whether it did.
pub async fn take_api_label(conn: &mut PgConnection, id: Uuid, label: &str) -> Result<bool, sqlx::Error> {
    // Whoever asks for the same name at the same time waits here, and then finds it taken.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('api_label:' || $1, 0))")
        .bind(label)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "UPDATE projects SET api_label = $2, updated_at = now() \
          WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM projects o WHERE o.api_label = $2 AND o.id <> $1)",
    )
    .bind(id)
    .bind(label)
    .execute(conn)
    .await
    .map(|done| done.rows_affected() == 1)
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
    sqlx::query_scalar("SELECT id FROM projects WHERE workspace_id = $1 AND id = ANY($2) AND addon_of IS NULL")
        .bind(workspace_id)
        .bind(ids)
        .fetch_all(db)
        .await
}
