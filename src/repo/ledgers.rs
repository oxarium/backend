//! Ledger definitions (billing.md "Ledger"; control-plane database).

use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

pub const NAME_CONSTRAINT: &str = "ledgers_name_key";
/// Ledgers a workspace may define.
pub const MAX_PER_WORKSPACE: i64 = 20;

#[derive(Clone, Debug, FromRow)]
pub struct LedgerRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub name: String,
    pub unit: String,
    pub scale: i32,
    pub scope: String,
    pub project_id: Option<Uuid>,
    pub allow_negative: bool,
    pub min_balance: i64,
    pub credit_by: String,
    pub integrity_status: String,
    pub integrity_checked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl LedgerRow {
    /// The lowest balance a debit may leave.
    pub fn floor(&self) -> i64 {
        if self.allow_negative { self.min_balance } else { 0 }
    }

    /// Whether `project_id` may read and debit this ledger.
    pub fn in_scope_of(&self, project_id: Uuid) -> bool {
        self.project_id.is_none_or(|own| own == project_id)
    }
}

macro_rules! columns {
    () => {
        "id, workspace_id, name, unit, scale, scope, project_id, allow_negative, min_balance, credit_by, \
         integrity_status, integrity_checked_at, created_at"
    };
}

pub struct NewLedger<'a> {
    pub workspace_id: Uuid,
    pub name: &'a str,
    pub unit: &'a str,
    pub scale: i32,
    pub scope: &'a str,
    pub project_id: Option<Uuid>,
    pub allow_negative: bool,
    pub min_balance: i64,
    pub credit_by: &'a str,
}

pub async fn insert(db: impl PgExecutor<'_>, l: &NewLedger<'_>) -> Result<LedgerRow, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO ledgers (id, workspace_id, name, unit, scale, scope, project_id, allow_negative, min_balance, \
                              credit_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING ",
        columns!()
    ))
    .bind(Uuid::now_v7())
    .bind(l.workspace_id)
    .bind(l.name)
    .bind(l.unit)
    .bind(l.scale)
    .bind(l.scope)
    .bind(l.project_id)
    .bind(l.allow_negative)
    .bind(l.min_balance)
    .bind(l.credit_by)
    .fetch_one(db)
    .await
}

pub async fn count(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM ledgers WHERE workspace_id = $1").bind(workspace_id).fetch_one(db).await
}

pub async fn list(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<LedgerRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", columns!(), " FROM ledgers WHERE workspace_id = $1 ORDER BY name"))
        .bind(workspace_id)
        .fetch_all(db)
        .await
}

pub async fn get(db: impl PgExecutor<'_>, workspace_id: Uuid, name: &str) -> Result<Option<LedgerRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", columns!(), " FROM ledgers WHERE workspace_id = $1 AND name = $2"))
        .bind(workspace_id)
        .bind(name)
        .fetch_optional(db)
        .await
}

/// The same row, locked until the transaction ends (delete and update).
pub async fn lock(db: impl PgExecutor<'_>, workspace_id: Uuid, name: &str) -> Result<Option<LedgerRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", columns!(), " FROM ledgers WHERE workspace_id = $1 AND name = $2 FOR UPDATE"))
        .bind(workspace_id)
        .bind(name)
        .fetch_optional(db)
        .await
}

pub async fn update(
    db: impl PgExecutor<'_>,
    id: Uuid,
    allow_negative: bool,
    min_balance: i64,
    credit_by: &str,
) -> Result<LedgerRow, sqlx::Error> {
    sqlx::query_as(concat!(
        "UPDATE ledgers SET allow_negative = $2, min_balance = $3, credit_by = $4, updated_at = now() \
          WHERE id = $1 RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(allow_negative)
    .bind(min_balance)
    .bind(credit_by)
    .fetch_one(db)
    .await
}

pub async fn delete(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM ledgers WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

/// Records the nightly check's verdict for every ledger of the workspace:
/// `failed` for the names in `failed`, `ok` for the rest. Returns the names
/// that turned to `failed` now (to audit once).
pub async fn record_integrity(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    failed: &[String],
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "WITH before AS (SELECT id, name, integrity_status FROM ledgers WHERE workspace_id = $1 FOR UPDATE), \
              changed AS (UPDATE ledgers l \
                             SET integrity_status = CASE WHEN l.name = ANY($2) THEN 'failed' ELSE 'ok' END, \
                                 integrity_checked_at = now() \
                            FROM before b WHERE l.id = b.id \
                       RETURNING l.name, l.integrity_status AS now, b.integrity_status AS was) \
         SELECT name FROM changed WHERE now = 'failed' AND was <> 'failed' ORDER BY name",
    )
    .bind(workspace_id)
    .bind(failed)
    .fetch_all(db)
    .await
}
