//! Instance operators.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::Actor;
use crate::models::Operator;

pub async fn insert(db: impl PgExecutor<'_>, account_id: Uuid, by: &Actor) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO operators (account_id, granted_by_type, granted_by_id, granted_by_name) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (account_id) DO NOTHING",
    )
    .bind(account_id)
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn is_operator(db: impl PgExecutor<'_>, account_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM operators WHERE account_id = $1)")
        .bind(account_id)
        .fetch_one(db)
        .await
}

/// Locks every operator row (serializes grant/revoke for the last-operator
/// rule) and returns the account ids.
pub async fn lock_all(conn: &mut PgConnection) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT account_id FROM operators ORDER BY account_id FOR UPDATE").fetch_all(conn).await
}

pub async fn delete(db: impl PgExecutor<'_>, account_id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM operators WHERE account_id = $1").bind(account_id).execute(db).await?;
    Ok(done.rows_affected() == 1)
}

#[derive(FromRow)]
struct OperatorRow {
    account_id: Uuid,
    email: String,
    name: String,
    mfa_enabled: bool,
    granted_at: OffsetDateTime,
}

impl From<OperatorRow> for Operator {
    fn from(r: OperatorRow) -> Self {
        Operator {
            account_id: r.account_id,
            email: r.email,
            name: r.name,
            mfa_enabled: r.mfa_enabled,
            granted_at: r.granted_at,
        }
    }
}

pub async fn list(db: impl PgExecutor<'_>) -> Result<Vec<Operator>, sqlx::Error> {
    let rows: Vec<OperatorRow> = sqlx::query_as(
        "SELECT o.account_id, a.email, a.name, a.mfa_enabled, o.granted_at \
         FROM operators o JOIN accounts a ON a.id = o.account_id ORDER BY o.granted_at, o.account_id",
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(Operator::from).collect())
}

pub async fn get(db: impl PgExecutor<'_>, account_id: Uuid) -> Result<Option<Operator>, sqlx::Error> {
    let row: Option<OperatorRow> = sqlx::query_as(
        "SELECT o.account_id, a.email, a.name, a.mfa_enabled, o.granted_at \
         FROM operators o JOIN accounts a ON a.id = o.account_id WHERE o.account_id = $1",
    )
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(Operator::from))
}
