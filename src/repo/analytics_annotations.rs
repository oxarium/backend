//! Analytics annotations (`analytics_annotations`), and the deployments to
//! production shown with them.

use serde_json::Value;
use sqlx::{FromRow, PgExecutor};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

#[derive(Debug, FromRow)]
pub struct AnnotationRow {
    pub id: Uuid,
    pub on_date: Date,
    pub body: String,
    pub created_by_type: String,
    pub created_by_name: String,
    pub created_at: OffsetDateTime,
}

pub async fn list(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    from: Date,
    to: Date,
) -> Result<Vec<AnnotationRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, on_date, body, created_by_type, created_by_name, created_at FROM analytics_annotations \
         WHERE project_id = $1 AND on_date BETWEEN $2 AND $3 ORDER BY on_date, created_at LIMIT 1000",
    )
    .bind(project_id)
    .bind(from)
    .bind(to)
    .fetch_all(db)
    .await
}

pub async fn count(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM analytics_annotations WHERE project_id = $1")
        .bind(project_id)
        .fetch_one(db)
        .await
}

pub struct NewAnnotation<'a> {
    pub id: Uuid,
    pub project_id: Uuid,
    pub on_date: Date,
    pub body: &'a str,
    pub created_by_type: &'a str,
    pub created_by_id: Option<Uuid>,
    pub created_by_name: &'a str,
}

pub async fn insert(db: impl PgExecutor<'_>, a: &NewAnnotation<'_>) -> Result<AnnotationRow, sqlx::Error> {
    sqlx::query_as(
        "INSERT INTO analytics_annotations (id, project_id, on_date, body, created_by_type, created_by_id, created_by_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         RETURNING id, on_date, body, created_by_type, created_by_name, created_at",
    )
    .bind(a.id)
    .bind(a.project_id)
    .bind(a.on_date)
    .bind(a.body)
    .bind(a.created_by_type)
    .bind(a.created_by_id)
    .bind(a.created_by_name)
    .fetch_one(db)
    .await
}

/// The removed note, if it was the project's.
pub async fn delete(db: impl PgExecutor<'_>, project_id: Uuid, id: Uuid) -> Result<Option<AnnotationRow>, sqlx::Error> {
    sqlx::query_as(
        "DELETE FROM analytics_annotations WHERE project_id = $1 AND id = $2 \
         RETURNING id, on_date, body, created_by_type, created_by_name, created_at",
    )
    .bind(project_id)
    .bind(id)
    .fetch_optional(db)
    .await
}

#[derive(Debug, FromRow)]
pub struct DeployRow {
    pub id: Uuid,
    pub number: i32,
    pub on_date: Date,
    pub switched_at: OffsetDateTime,
    pub git: Option<Value>,
    pub source_kind: Option<String>,
    pub created_by_name: String,
}

/// Releases that went live in the project's production environment, by
/// their local date in `time_zone`.
pub async fn deployments(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    time_zone: &str,
    from: Date,
    to: Date,
) -> Result<Vec<DeployRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.number, (d.switched_at AT TIME ZONE $2)::date AS on_date, d.switched_at, d.git, d.source_kind, \
                d.created_by_name \
         FROM deployments d JOIN environments e ON e.id = d.environment_id \
         WHERE d.project_id = $1 AND e.kind = 'production' AND d.switched_at IS NOT NULL \
           AND d.status IN ('ready', 'superseded') \
           AND (d.switched_at AT TIME ZONE $2)::date BETWEEN $3 AND $4 \
         ORDER BY d.switched_at LIMIT 1000",
    )
    .bind(project_id)
    .bind(time_zone)
    .bind(from)
    .bind(to)
    .fetch_all(db)
    .await
}
