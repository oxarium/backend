use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::EnvironmentKind;
use crate::models::Environment;

pub const NAME_CONSTRAINT: &str = "environments_project_name_key";
pub const PRODUCTION_NAME: &str = "production";

/// An environment with what authorization needs to know about it.
#[derive(Debug, Clone, FromRow)]
pub struct EnvironmentRef {
    pub id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub project_name: String,
    pub name: String,
    #[sqlx(try_from = "String")]
    pub kind: EnvironmentKind,
}

#[derive(FromRow)]
struct EnvironmentRow {
    id: Uuid,
    project_id: Uuid,
    name: String,
    #[sqlx(try_from = "String")]
    kind: EnvironmentKind,
    variables_count: i64,
    git_branch: Option<String>,
    auto_created: bool,
    active_deployment_id: Option<Uuid>,
    created_at: OffsetDateTime,
}

impl From<EnvironmentRow> for Environment {
    fn from(r: EnvironmentRow) -> Self {
        Environment {
            id: r.id,
            project_id: r.project_id,
            name: r.name,
            kind: r.kind,
            variables_count: r.variables_count,
            git_branch: r.git_branch,
            auto_created: r.auto_created,
            active_deployment_id: r.active_deployment_id,
            created_at: r.created_at,
        }
    }
}

pub async fn insert(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    project_id: Uuid,
    name: &str,
    kind: EnvironmentKind,
) -> Result<Environment, sqlx::Error> {
    let row: EnvironmentRow = sqlx::query_as(
        "INSERT INTO environments (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, $4, $5) \
         RETURNING id, project_id, name, kind, 0::bigint AS variables_count, git_branch, auto_created, \
                   active_deployment_id, created_at",
    )
    .bind(Uuid::now_v7())
    .bind(project_id)
    .bind(workspace_id)
    .bind(name)
    .bind(kind.as_str())
    .fetch_one(db)
    .await?;
    Ok(row.into())
}

/// Production first, then previews by name; variable counts in the same query.
pub async fn list(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<Environment>, sqlx::Error> {
    let rows: Vec<EnvironmentRow> = sqlx::query_as(
        "SELECT e.id, e.project_id, e.name, e.kind, e.created_at, e.git_branch, e.auto_created, \
                e.active_deployment_id, \
                (SELECT count(*) FROM variables v WHERE v.environment_id = e.id) AS variables_count \
         FROM environments e WHERE e.project_id = $1 \
         ORDER BY (e.kind = 'production') DESC, e.name",
    )
    .bind(project_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(Environment::from).collect())
}

macro_rules! ref_select {
    () => {
        "SELECT e.id, e.project_id, e.workspace_id, p.name AS project_name, e.name, e.kind \
         FROM environments e JOIN projects p ON p.id = e.project_id "
    };
}

/// An environment that somebody has made. That of an add-on is found with [`inside`] only.
pub async fn get_ref(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<EnvironmentRef>, sqlx::Error> {
    sqlx::query_as(concat!(ref_select!(), "WHERE e.id = $1 AND p.addon_of IS NULL")).bind(id).fetch_optional(db).await
}

/// Any environment, for what is the same with an add-on's.
pub async fn inside(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<EnvironmentRef>, sqlx::Error> {
    sqlx::query_as(concat!(ref_select!(), "WHERE e.id = $1")).bind(id).fetch_optional(db).await
}

pub async fn delete(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM environments WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}
