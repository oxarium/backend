//! Approvals. The sealed pending value is written once and only ever read by
//! [`lock_for_decision`]; it is cleared whenever an approval leaves `pending`.

use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::domain::{Actor, ApprovalAction, ApprovalStatus, EnvironmentKind};
use crate::models::{Approval, ApprovalResource};
use crate::text;

pub const TTL_DAYS: i32 = 7;
/// As much as an approval says, in characters.
const DETAIL_MAX: usize = 300;

#[derive(FromRow)]
struct ApprovalRow {
    id: Uuid,
    workspace_id: Uuid,
    project_id: Option<Uuid>,
    project_name: Option<String>,
    environment_id: Option<Uuid>,
    environment_name: Option<String>,
    environment_kind: Option<String>,
    #[sqlx(try_from = "String")]
    action: ApprovalAction,
    key: Option<String>,
    replaces_existing: bool,
    database_id: Option<Uuid>,
    database_ref: Option<String>,
    deployment_id: Option<Uuid>,
    service_id: Option<Uuid>,
    addon_id: Option<Uuid>,
    data_api: Option<Value>,
    detail: Option<String>,
    exec: Option<Value>,
    sql: Option<String>,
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
                environment_kind: r.environment_kind.as_deref().and_then(EnvironmentKind::parse),
                key: r.key,
                replaces_existing: r.replaces_existing,
                database_id: r.database_id,
                database_ref: r.database_ref,
                deployment_id: r.deployment_id,
                service_id: r.service_id,
                addon_id: r.addon_id,
                data_api: r.data_api,
                detail: r.detail,
                exec: r.exec,
                sql: r.sql,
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
    /// `None` only for a workspace-level `ledger.adjust` or `billing.connection`.
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    pub action: ApprovalAction,
    /// `variable.*` only.
    pub key: Option<&'a str>,
    pub replaces_existing: bool,
    pub value: Option<&'a Sealed>,
    pub requested_by: &'a Actor,
    /// `X-Change-Reason` of the requesting call.
    pub reason: Option<&'a str>,
    /// `database.*` only.
    pub database: Option<DatabaseTarget<'a>>,
    /// `deployment.*` and `service.*`; of `variable.set` whether builds see it.
    pub compute: Option<ComputeTarget>,
    /// `billing.*` and `ledger.adjust` only.
    pub billing: Option<BillingTarget>,
    /// `user.ban`, `user.unban`, `auth.passkeys` and `data_api.update` only.
    pub end_user: Option<EndUserTarget>,
}

/// What a `user.ban` or `user.unban` approval is about: an account of the
/// project, by its id (never its address). `auth.passkeys`: another name
/// for the project's passkeys. A `data_api.update` is about the project's
/// setting for its end users.
pub struct EndUserTarget {
    /// Shown to approvers ([`DETAIL_MAX`]).
    pub detail: String,
    /// What to apply on approval: the account and the ban, the name, or the setting before and after.
    pub params: Value,
}

/// What a money write held for approval is about (billing.md "Approvals of a
/// token's money writes"). Credentials go in [`NewApproval::value`], sealed.
pub struct BillingTarget {
    /// Shown to approvers ([`DETAIL_MAX`]); never a credential.
    pub detail: String,
    /// The request to run on approval, without credentials.
    pub params: Value,
}

/// What a `deployment.release` or `service.*` approval is about, and what a `variable.set` says beside the value.
pub struct ComputeTarget {
    pub deployment_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    /// Shown to approvers ([`DETAIL_MAX`]).
    pub detail: String,
    /// What to apply on approval. Of a `service.exec`: what approvers read of it, whole.
    pub params: Value,
    /// `service.exec`: the MAC of the call that it fits.
    pub fingerprint: Option<[u8; 32]>,
}

/// What a `database.*` approval is about.
pub struct DatabaseTarget<'a> {
    pub id: Uuid,
    pub db_ref: &'a str,
    /// Shown to approvers ([`DETAIL_MAX`]).
    pub detail: String,
    /// What to apply on approval (restore target, role, extension). Of a `database.query`: the whole statement (`sql`),
    /// which approvers read.
    pub params: Value,
    /// Retry-gated actions: SHA-256 of the normalized request.
    pub fingerprint: Option<[u8; 32]>,
}

pub async fn insert(conn: &mut PgConnection, a: &NewApproval<'_>) -> Result<Approval, sqlx::Error> {
    let detail = (a.database.as_ref().map(|d| d.detail.as_str()))
        .or(a.compute.as_ref().map(|c| c.detail.as_str()))
        .or(a.billing.as_ref().map(|b| b.detail.as_str()))
        .or(a.end_user.as_ref().map(|e| e.detail.as_str()))
        .map(|detail| text::beginning(detail, DETAIL_MAX));
    sqlx::query(
        "INSERT INTO approvals (id, workspace_id, project_id, environment_id, action, key, replaces_existing, \
                                value_key_id, value_sealed, requested_by_type, requested_by_id, requested_by_name, \
                                expires_at, reason, database_id, database_ref, detail, params, fingerprint, \
                                deployment_id, service_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now() + make_interval(days => $13), $14, \
                 $15, $16, $17, $18, $19, $20, $21)",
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
    .bind(a.database.as_ref().map(|d| d.id))
    .bind(a.database.as_ref().map(|d| d.db_ref))
    .bind(detail)
    .bind(
        a.database
            .as_ref()
            .map(|d| &d.params)
            .or(a.compute.as_ref().map(|c| &c.params))
            .or(a.billing.as_ref().map(|b| &b.params))
            .or(a.end_user.as_ref().map(|e| &e.params)),
    )
    .bind(
        a.database
            .as_ref()
            .and_then(|d| d.fingerprint)
            .or(a.compute.as_ref().and_then(|c| c.fingerprint))
            .map(|f| f.to_vec()),
    )
    .bind(a.compute.as_ref().and_then(|c| c.deployment_id))
    .bind(a.compute.as_ref().and_then(|c| c.service_id))
    .execute(&mut *conn)
    .await?;
    get(&mut *conn, a.id).await?.ok_or(sqlx::Error::RowNotFound)
}

/// Approvals as clients see them; a pending one past its expiry reads as `expired` even before the background sweep
/// persists that. One about an add-on (addons.md) is shown where the add-on was added.
macro_rules! approval_select {
    ($detail:literal, $exec:literal, $sql:literal) => {
        concat!(
            "SELECT a.id, a.workspace_id, coalesce(q.id, a.project_id) AS project_id, \
                    coalesce(q.name, p.name) AS project_name, coalesce(o.id, a.environment_id) AS environment_id, \
                    coalesce(o.name, e.name) AS environment_name, coalesce(o.kind, e.kind) AS environment_kind, \
                    a.action, a.key, a.replaces_existing, a.database_id, a.database_ref, a.deployment_id, \
                    a.service_id, CASE WHEN o.id IS NOT NULL THEN p.id END AS addon_id, \
                    CASE WHEN a.action = 'data_api.update' THEN a.params -> 'after' END AS data_api, ",
            $detail,
            " AS detail, ",
            $exec,
            " AS exec, ",
            $sql,
            " AS sql, \
                    CASE WHEN a.status = 'pending' AND a.expires_at <= now() THEN 'expired' ELSE a.status END \
                      AS status, a.requested_by_type, a.requested_by_id, a.requested_by_name, a.requested_at, \
                    a.expires_at, a.decided_by_type, a.decided_by_id, a.decided_by_name, a.decided_at, a.note, \
                    a.reason \
             FROM approvals a LEFT JOIN projects p ON p.id = a.project_id \
             LEFT JOIN environments e ON e.id = a.environment_id \
             LEFT JOIN environments o ON o.id = p.addon_of LEFT JOIN projects q ON q.id = o.project_id "
        )
    };
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<Approval>, sqlx::Error> {
    let row: Option<ApprovalRow> = sqlx::query_as(concat!(
        approval_select!(
            "coalesce(CASE WHEN a.action = 'deployment.release' THEN a.params ->> 'detail' END, a.detail)",
            "CASE WHEN a.action = 'service.exec' THEN a.params END",
            "CASE WHEN a.action = 'database.query' THEN a.params ->> 'sql' END"
        ),
        "WHERE a.id = $1"
    ))
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(Approval::from))
}

/// What was asked for, as its action has it.
pub async fn params(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<Value>, sqlx::Error> {
    sqlx::query_scalar("SELECT params FROM approvals WHERE id = $1").bind(id).fetch_one(db).await
}

/// `project`: those about its add-ons are among them.
pub async fn list(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    project: Option<Uuid>,
    status: Option<ApprovalStatus>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<Approval>, sqlx::Error> {
    let rows: Vec<ApprovalRow> = sqlx::query_as(concat!(
        approval_select!("a.detail", "NULL::jsonb", "NULL::text"),
        "WHERE a.workspace_id = $1 \
           AND ($2::uuid IS NULL OR a.project_id = $2 OR o.project_id = $2) \
           AND ($3::uuid IS NULL OR a.id < $3) \
           AND ($4::text IS NULL \
                OR (a.status = $4 AND ($4 <> 'pending' OR a.expires_at > now())) \
                OR ($4 = 'expired' AND a.status = 'pending' AND a.expires_at <= now())) \
         ORDER BY a.id DESC LIMIT $5"
    ))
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
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    #[sqlx(try_from = "String")]
    pub action: ApprovalAction,
    pub key: Option<String>,
    pub database_id: Option<Uuid>,
    pub deployment_id: Option<Uuid>,
    pub service_id: Option<Uuid>,
    pub params: Option<Value>,
    pub value_key_id: Option<String>,
    pub value_sealed: Option<Vec<u8>>,
    #[sqlx(try_from = "String")]
    pub status: ApprovalStatus,
    pub is_expired: bool,
    pub requested_by_type: String,
    pub requested_by_id: Option<Uuid>,
    pub requested_by_name: String,
    pub reason: Option<String>,
}

impl Locked {
    /// The project of an approval that must have one (all but workspace money writes).
    pub fn project(&self) -> Result<Uuid, crate::error::AppError> {
        self.project_id.ok_or_else(|| crate::error::AppError::internal("approval without a project"))
    }

    /// The environment of an approval that must have one.
    pub fn environment(&self) -> Result<Uuid, crate::error::AppError> {
        self.environment_id.ok_or_else(|| crate::error::AppError::internal("approval without an environment"))
    }

    /// Name shown in audit events about the approval.
    pub fn subject(&self) -> &str {
        self.key.as_deref().unwrap_or(self.action.as_str())
    }
}

pub async fn lock_for_decision(conn: &mut PgConnection, id: Uuid) -> Result<Option<Locked>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, workspace_id, project_id, environment_id, action, key, database_id, deployment_id, \
                service_id, params, value_key_id, \
                value_sealed, status, expires_at <= now() AS is_expired, requested_by_type, requested_by_id, \
                requested_by_name, reason \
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
           RETURNING id, workspace_id, project_id, environment_id, action, key, database_id, deployment_id, \
                     service_id) \
         INSERT INTO audit_events (workspace_id, actor_type, actor_id, actor_name, action, resource_type, \
                                   resource_id, resource_name, project_id, metadata) \
         SELECT workspace_id, 'system', NULL, 'system', 'approval.expired', 'approval', id::text, \
                COALESCE(key, action), project_id, \
                jsonb_strip_nulls(jsonb_build_object('approval_action', action, 'environment_id', environment_id, \
                                                     'key', key, 'database_id', database_id, \
                                                     'deployment_id', deployment_id, 'service_id', service_id)) \
         FROM expired",
    )
    .bind(only)
    .execute(db)
    .await;
    // Recorded unless it never reached the database (repo::audit::noted).
    if !matches!(done, Err(sqlx::Error::PoolTimedOut)) {
        crate::http::inflight::note_change_recorded();
    }
    Ok(done?.rows_affected())
}

/// A pending money write of the same requester with the same dedupe value
/// (a ledger move's `Idempotency-Key`): a repeated request finds it.
pub async fn pending_with_dedupe(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    action: ApprovalAction,
    requested_by_id: Uuid,
    dedupe: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM approvals \
          WHERE workspace_id = $1 AND action = $2 AND requested_by_id = $3 AND status = 'pending' \
            AND expires_at > now() AND params->>'dedupe' = $4 \
          ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace_id)
    .bind(action.as_str())
    .bind(requested_by_id)
    .bind(dedupe)
    .fetch_optional(db)
    .await
}

/// Consumes an approved retry-gated approval (`X-Approval-Id`): single use,
/// within 1 h of approval, same action, database or service, request and requester.
pub async fn consume_retry(
    db: impl PgExecutor<'_>,
    id: Uuid,
    action: ApprovalAction,
    of: Uuid,
    fingerprint: &[u8; 32],
    requester: &Actor,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE approvals SET consumed_at = now() \
         WHERE id = $1 AND status = 'approved' AND consumed_at IS NULL AND decided_at > now() - interval '1 hour' \
           AND action = $2 AND $3 IN (database_id, service_id) AND fingerprint = $4 \
           AND requested_by_type = $5 AND requested_by_id IS NOT DISTINCT FROM $6",
    )
    .bind(id)
    .bind(action.as_str())
    .bind(of)
    .bind(fingerprint.as_slice())
    .bind(requester.kind.as_str())
    .bind(requester.id)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Somebody has said yes to something that certainly did not happen: these can be used within their hour after all.
pub async fn give_back(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE approvals SET consumed_at = NULL WHERE id = ANY($1)").bind(ids).execute(db).await.map(|_| ())
}
