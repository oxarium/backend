//! Approvals. The sealed pending value is written once and only ever read by
//! [`lock_for_decision`]; it is cleared whenever an approval leaves `pending`.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::domain::{Actor, ApprovalAction, ApprovalStatus};
use crate::models::{Approval, ApprovalResource};

pub const TTL_DAYS: i32 = 7;

#[derive(FromRow)]
struct ApprovalRow {
    id: Uuid,
    workspace_id: Uuid,
    project_id: Uuid,
    project_name: String,
    environment_id: Uuid,
    environment_name: String,
    #[sqlx(try_from = "String")]
    action: ApprovalAction,
    key: String,
    replaces_existing: bool,
    #[sqlx(try_from = "String")]
    status: ApprovalStatus,
    requested_by_type: String,
    requested_by_id: Option<Uuid>,
    requested_by_name: String,
    requested_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    decided_by_type: Option<String>,
    decided_by_id: Option<Uuid>,
    decided_by_name: Option<String>,
    decided_at: Option<OffsetDateTime>,
    note: Option<String>,
    reason: Option<String>,
}

impl From<ApprovalRow> for Approval {
    fn from(r: ApprovalRow) -> Self {
        let decided_by = match (r.decided_by_type, r.decided_by_name) {
            (Some(kind), Some(name)) => Some(Actor::from_columns(&kind, r.decided_by_id, name)),
            _ => None,
        };
        Approval {
            id: r.id,
            workspace_id: r.workspace_id,
            status: r.status,
            action: r.action,
            resource: ApprovalResource {
                project_id: r.project_id,
                project_name: r.project_name,
                environment_id: r.environment_id,
                environment_name: r.environment_name,
                key: r.key,
                replaces_existing: r.replaces_existing,
            },
            requested_by: Actor::from_columns(&r.requested_by_type, r.requested_by_id, r.requested_by_name),
            requested_at: r.requested_at,
            expires_at: r.expires_at,
            decided_by,
            decided_at: r.decided_at,
            note: r.note,
            reason: r.reason,
        }
    }
}

pub struct NewApproval<'a> {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub action: ApprovalAction,
    pub key: &'a str,
    pub replaces_existing: bool,
    pub value: Option<&'a Sealed>,
    pub requested_by: &'a Actor,
    /// `X-Change-Reason` of the requesting call.
    pub reason: Option<&'a str>,
}

pub async fn insert(conn: &mut PgConnection, a: &NewApproval<'_>) -> Result<Approval, sqlx::Error> {
    sqlx::query(
        "INSERT INTO approvals (id, workspace_id, project_id, environment_id, action, key, replaces_existing, \
                                value_key_id, value_sealed, requested_by_type, requested_by_id, requested_by_name, \
                                expires_at, reason) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now() + make_interval(days => $13), $14)",
    )
    .bind(a.id)
    .bind(a.workspace_id)
    .bind(a.project_id)
    .bind(a.environment_id)
    .bind(a.action.as_str())
    .bind(a.key)
    .bind(a.replaces_existing)
    .bind(a.value.map(|v| v.key_id.as_str()))
    .bind(a.value.map(|v| v.blob.as_slice()))
    .bind(a.requested_by.kind.as_str())
    .bind(a.requested_by.id)
    .bind(&a.requested_by.name)
    .bind(TTL_DAYS)
    .bind(a.reason)
    .execute(&mut *conn)
    .await?;
    get(&mut *conn, a.id).await?.ok_or(sqlx::Error::RowNotFound)
}

/// Approval as clients see it; a pending approval past its expiry reads as
/// `expired` even before the background sweep persists that.
pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<Approval>, sqlx::Error> {
    let row: Option<ApprovalRow> = sqlx::query_as(
        "SELECT a.id, a.workspace_id, a.project_id, p.name AS project_name, a.environment_id, \
                e.name AS environment_name, a.action, a.key, a.replaces_existing, \
                CASE WHEN a.status = 'pending' AND a.expires_at <= now() THEN 'expired' ELSE a.status END AS status, \
                a.requested_by_type, a.requested_by_id, a.requested_by_name, a.requested_at, a.expires_at, \
                a.decided_by_type, a.decided_by_id, a.decided_by_name, a.decided_at, a.note, a.reason \
         FROM approvals a JOIN projects p ON p.id = a.project_id JOIN environments e ON e.id = a.environment_id \
         WHERE a.id = $1",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(Approval::from))
}

pub async fn list(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    project: Option<Uuid>,
    status: Option<ApprovalStatus>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<Approval>, sqlx::Error> {
    let rows: Vec<ApprovalRow> = sqlx::query_as(
        "SELECT a.id, a.workspace_id, a.project_id, p.name AS project_name, a.environment_id, \
                e.name AS environment_name, a.action, a.key, a.replaces_existing, \
                CASE WHEN a.status = 'pending' AND a.expires_at <= now() THEN 'expired' ELSE a.status END AS status, \
                a.requested_by_type, a.requested_by_id, a.requested_by_name, a.requested_at, a.expires_at, \
                a.decided_by_type, a.decided_by_id, a.decided_by_name, a.decided_at, a.note, a.reason \
         FROM approvals a JOIN projects p ON p.id = a.project_id JOIN environments e ON e.id = a.environment_id \
         WHERE a.workspace_id = $1 \
           AND ($2::uuid IS NULL OR a.project_id = $2) \
           AND ($3::uuid IS NULL OR a.id < $3) \
           AND ($4::text IS NULL \
                OR (a.status = $4 AND ($4 <> 'pending' OR a.expires_at > now())) \
                OR ($4 = 'expired' AND a.status = 'pending' AND a.expires_at <= now())) \
         ORDER BY a.id DESC LIMIT $5",
    )
    .bind(workspace_id)
    .bind(project)
    .bind(before)
    .bind(status.map(|s| s.as_str()))
    .bind(limit)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(Approval::from).collect())
}

/// Locked view of an approval for approve/reject (includes the sealed value).
#[derive(Debug, FromRow)]
pub struct Locked {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    #[sqlx(try_from = "String")]
    pub action: ApprovalAction,
    pub key: String,
    pub value_key_id: Option<String>,
    pub value_sealed: Option<Vec<u8>>,
    #[sqlx(try_from = "String")]
    pub status: ApprovalStatus,
    pub is_expired: bool,
    pub requested_by_type: String,
    pub requested_by_id: Option<Uuid>,
    pub requested_by_name: String,
}

pub async fn lock_for_decision(conn: &mut PgConnection, id: Uuid) -> Result<Option<Locked>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, workspace_id, project_id, environment_id, action, key, value_key_id, value_sealed, status, \
                expires_at <= now() AS is_expired, requested_by_type, requested_by_id, requested_by_name \
         FROM approvals WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn decide(
    db: impl PgExecutor<'_>,
    id: Uuid,
    status: ApprovalStatus,
    by: &Actor,
    note: Option<&str>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE approvals SET status = $2, decided_by_type = $3, decided_by_id = $4, decided_by_name = $5, \
                decided_at = now(), note = $6, value_key_id = NULL, value_sealed = NULL \
         WHERE id = $1 AND status = 'pending'",
    )
    .bind(id)
    .bind(status.as_str())
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .bind(note)
    .execute(db)
    .await
    .map(|_| ())
}

/// Persists expiry of due pending approvals (all, or just `only`), clears
/// their sealed values and writes `approval.expired` audit events, atomically.
pub async fn expire_due(db: impl PgExecutor<'_>, only: Option<Uuid>) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "WITH expired AS ( \
           UPDATE approvals SET status = 'expired', value_key_id = NULL, value_sealed = NULL, decided_at = expires_at \
           WHERE status = 'pending' AND expires_at <= now() AND ($1::uuid IS NULL OR id = $1) \
           RETURNING id, workspace_id, project_id, environment_id, action, key) \
         INSERT INTO audit_events (workspace_id, actor_type, actor_id, actor_name, action, resource_type, \
                                   resource_id, resource_name, project_id, metadata) \
         SELECT workspace_id, 'system', NULL, 'system', 'approval.expired', 'approval', id::text, key, project_id, \
                jsonb_build_object('approval_action', action, 'environment_id', environment_id, 'key', key) \
         FROM expired",
    )
    .bind(only)
    .execute(db)
    .await?;
    Ok(done.rows_affected())
}
