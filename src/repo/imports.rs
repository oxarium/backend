//! Imports (migration.md). The sealed source and the staged variables are
//! written once, read only by the job, and erased whenever an import ends.

use futures_util::TryStreamExt;
use serde::Serialize;
use serde_json::Value;
use serde_json::value::RawValue;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::domain::Actor;
use crate::validation::{Page, PageRequest};

/// States in which a worker holds the import.
pub const RUNNING: &[&str] = &["importing", "verifying", "cutting_over"];
/// States after which nothing changes any more.
pub const ENDED: &[&str] = &["completed", "failed", "canceled", "expired"];
/// A worker's lease, renewed while it runs.
pub const LEASE_S: i32 = 60;
/// Bytes of reports after which a page of imports ends.
const PAGE_REPORTS: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, FromRow)]
pub struct ImportRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub preview_environment_id: Option<Uuid>,
    pub sources: Vec<String>,
    pub state: String,
    pub request_cutover: bool,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    /// As text: it is long for a source of many objects.
    pub report: Json<Box<RawValue>>,
    pub source_key_id: Option<String>,
    pub source_sealed: Option<Vec<u8>>,
    pub approval_id: Option<Uuid>,
    pub attempts: i32,
    pub created_by_type: String,
    pub created_by_id: Option<Uuid>,
    pub created_by_name: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub ready_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
}

impl ImportRow {
    pub fn has(&self, source: &str) -> bool {
        self.sources.iter().any(|s| s == source)
    }

    pub fn created_by(&self) -> Actor {
        Actor::from_columns(&self.created_by_type, self.created_by_id, self.created_by_name.clone())
    }

    pub fn ended(&self) -> bool {
        ENDED.contains(&self.state.as_str())
    }
}

const COLUMNS: &str = "id, workspace_id, project_id, preview_environment_id, sources, state, request_cutover, \
     error_code, error_message, report, source_key_id, source_sealed, approval_id, attempts, created_by_type, \
     created_by_id, created_by_name, created_at, updated_at, ready_at, finished_at";

pub struct NewImport<'a> {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub preview_environment_id: Option<Uuid>,
    pub sources: Vec<String>,
    pub state: &'a str,
    pub request_cutover: bool,
    pub error: Option<(&'a str, &'a str)>,
    pub report: &'a Value,
    pub source: Option<&'a Sealed>,
    pub created_by: &'a Actor,
}

pub async fn insert(db: impl PgExecutor<'_>, n: &NewImport<'_>) -> Result<ImportRow, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO imports (id, workspace_id, project_id, preview_environment_id, sources, state, request_cutover, \
                              error_code, error_message, report, source_key_id, source_sealed, created_by_type, \
                              created_by_id, created_by_name, finished_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
                 CASE WHEN $6 = ANY ($16::text[]) THEN now() END) \
         RETURNING {COLUMNS}"
    )))
    .bind(n.id)
    .bind(n.workspace_id)
    .bind(n.project_id)
    .bind(n.preview_environment_id)
    .bind(&n.sources)
    .bind(n.state)
    .bind(n.request_cutover)
    .bind(n.error.map(|e| e.0))
    .bind(n.error.map(|e| e.1))
    .bind(n.report)
    .bind(n.source.map(|s| s.key_id.as_str()))
    .bind(n.source.map(|s| s.blob.as_slice()))
    .bind(n.created_by.kind.as_str())
    .bind(n.created_by.id)
    .bind(&n.created_by.name)
    .bind(ENDED)
    .fetch_one(db)
    .await
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ImportRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLUMNS} FROM imports WHERE id = $1")))
        .bind(id)
        .fetch_optional(db)
        .await
}

pub async fn lock(conn: &mut PgConnection, id: Uuid) -> Result<Option<ImportRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLUMNS} FROM imports WHERE id = $1 FOR UPDATE")))
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// Newest first (`id` is a UUIDv7), keyset-paginated. A page whose reports pass [`PAGE_REPORTS`] ends there, however
/// many imports it was to have.
pub async fn list(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    mut page: PageRequest,
) -> Result<Page<ImportRow>, sqlx::Error> {
    let sql = format!(
        "SELECT {COLUMNS} FROM imports WHERE project_id = $1 AND ($2::uuid IS NULL OR id < $2) \
         ORDER BY id DESC LIMIT $3"
    );
    let mut found = sqlx::query_as::<_, ImportRow>(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(page.before)
        .bind(page.fetch_limit())
        .fetch(db);
    let (mut rows, mut reports) = (Vec::new(), 0);
    while let Some(row) = found.try_next().await? {
        let full = reports > PAGE_REPORTS;
        reports += row.report.get().len();
        rows.push(row);
        if full {
            // This row is no part of the page: it says that there is more.
            page.limit = i64::try_from(rows.len() - 1).unwrap_or(page.limit);
            break;
        }
    }
    Ok(Page::from_rows(rows, page, |r| r.id))
}

/// Takes the oldest queued job, or one whose worker stopped renewing its
/// lease, and leases it to the caller (`attempts` + 1).
pub async fn claim(db: impl PgExecutor<'_>) -> Result<Option<ImportRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE imports SET \
           state = CASE WHEN state IN ('queued', 'verifying') THEN 'importing' \
                        WHEN state = 'cutover_queued' THEN 'cutting_over' ELSE state END, \
           attempts = attempts + 1, lease_until = now() + make_interval(secs => $1), updated_at = now() \
         WHERE id = (SELECT id FROM imports \
                      WHERE state IN ('queued', 'cutover_queued') \
                         OR (state IN ('importing', 'verifying', 'cutting_over') AND lease_until < now()) \
                      ORDER BY lease_until NULLS FIRST, id LIMIT 1 FOR UPDATE SKIP LOCKED) \
         RETURNING {COLUMNS}"
    )))
    .bind(f64::from(LEASE_S))
    .fetch_optional(db)
    .await
}

/// Renews the lease while the job runs; `false`: the job is no longer ours
/// (canceled, or taken over after a lost lease).
pub async fn renew(db: impl PgExecutor<'_>, id: Uuid, attempts: i32) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE imports SET lease_until = now() + make_interval(secs => $3) \
         WHERE id = $1 AND attempts = $2 AND state IN ('importing', 'verifying', 'cutting_over')",
    )
    .bind(id)
    .bind(attempts)
    .bind(f64::from(LEASE_S))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Stores the report of a running job (only while the job is still ours).
pub async fn save_report(
    db: impl PgExecutor<'_>,
    id: Uuid,
    attempts: i32,
    report: &(impl Serialize + Sync),
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE imports SET report = $3, updated_at = now() \
         WHERE id = $1 AND attempts = $2 AND state IN ('importing', 'verifying', 'cutting_over')",
    )
    .bind(id)
    .bind(attempts)
    .bind(Json(report))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn set_state(db: impl PgExecutor<'_>, id: Uuid, state: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE imports SET state = $2, updated_at = now(), \
                ready_at = CASE WHEN $2 = 'ready' AND ready_at IS NULL THEN now() ELSE ready_at END, \
                lease_until = CASE WHEN $2 = ANY ($3::text[]) THEN lease_until END, \
                finished_at = CASE WHEN $2 = ANY ($4::text[]) THEN now() END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(state)
    .bind(RUNNING)
    .bind(ENDED)
    .execute(db)
    .await
    .map(|_| ())
}

/// Records an error (`None` clears it).
pub async fn set_error(db: impl PgExecutor<'_>, id: Uuid, error: Option<(&str, &str)>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE imports SET error_code = $2, error_message = $3, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(error.map(|e| e.0))
        .bind(error.map(|e| e.1))
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_approval(db: impl PgExecutor<'_>, id: Uuid, approval_id: Option<Uuid>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE imports SET approval_id = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(approval_id)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_report(
    db: impl PgExecutor<'_>,
    id: Uuid,
    report: &(impl Serialize + Sync),
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE imports SET report = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(Json(report))
        .execute(db)
        .await
        .map(|_| ())
}

/// Resets the attempts of a job queued again (a new cutover).
pub async fn requeue(db: impl PgExecutor<'_>, id: Uuid, state: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE imports SET state = $2, attempts = 0, lease_until = NULL, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(state)
        .execute(db)
        .await
        .map(|_| ())
}

/// Erases every secret the import holds.
pub async fn erase_secrets(conn: &mut PgConnection, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE imports SET source_key_id = NULL, source_sealed = NULL WHERE id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM import_variables WHERE import_id = $1").bind(id).execute(&mut *conn).await?;
    Ok(())
}

pub async fn stage_variable(db: impl PgExecutor<'_>, id: Uuid, key: &str, sealed: &Sealed) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO import_variables (import_id, key, value_key_id, value_sealed) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (import_id, key) DO UPDATE SET value_key_id = EXCLUDED.value_key_id, \
                                                    value_sealed = EXCLUDED.value_sealed",
    )
    .bind(id)
    .bind(key)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

#[derive(FromRow)]
pub struct StagedVariable {
    pub key: String,
    pub value_key_id: String,
    pub value_sealed: Vec<u8>,
}

pub async fn staged_variables(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<StagedVariable>, sqlx::Error> {
    sqlx::query_as("SELECT key, value_key_id, value_sealed FROM import_variables WHERE import_id = $1 ORDER BY key")
        .bind(id)
        .fetch_all(db)
        .await
}

pub async fn production_environment(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM environments WHERE project_id = $1 AND kind = 'production'")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

/// Imports waiting for a cutover that expire now (7 days after `ready`).
pub async fn due_to_expire(db: impl PgExecutor<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM imports WHERE state IN ('ready', 'awaiting_approval') \
           AND ready_at < now() - interval '7 days' ORDER BY ready_at LIMIT 100",
    )
    .fetch_all(db)
    .await
}

/// Imports whose cutover approval was rejected or expired: back to `ready`.
pub async fn release_undecided(db: impl PgExecutor<'_>) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "UPDATE imports i SET state = 'ready', updated_at = now() FROM approvals a \
         WHERE a.id = i.approval_id AND i.state = 'awaiting_approval' \
           AND (a.status IN ('rejected', 'expired') OR (a.status = 'pending' AND a.expires_at <= now()))",
    )
    .execute(db)
    .await
    .map(|r| r.rows_affected())
}

pub async fn service_id(db: impl PgExecutor<'_>, project_id: Uuid, name: &str) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM services WHERE project_id = $1 AND name = $2")
        .bind(project_id)
        .bind(name)
        .fetch_optional(db)
        .await
}
