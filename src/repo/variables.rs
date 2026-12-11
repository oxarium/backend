//! Variables. Only sealed values are ever written; no query here reads a
//! value back except [`exists`], which reads nothing but a boolean.

use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::domain::Actor;
use crate::models::Variable;

#[derive(FromRow)]
struct VariableRow {
    key: String,
    updated_at: OffsetDateTime,
    updated_by_type: String,
    updated_by_id: Option<Uuid>,
    updated_by_name: String,
}

impl From<VariableRow> for Variable {
    fn from(r: VariableRow) -> Self {
        Variable {
            key: r.key,
            updated_at: r.updated_at,
            updated_by: Actor::from_columns(&r.updated_by_type, r.updated_by_id, r.updated_by_name),
        }
    }
}

pub async fn list(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<Variable>, sqlx::Error> {
    let rows: Vec<VariableRow> = sqlx::query_as(
        "SELECT key, updated_at, updated_by_type, updated_by_id, updated_by_name \
         FROM variables WHERE environment_id = $1 ORDER BY key",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(Variable::from).collect())
}

pub async fn exists(db: impl PgExecutor<'_>, environment_id: Uuid, key: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM variables WHERE environment_id = $1 AND key = $2)")
        .bind(environment_id)
        .bind(key)
        .fetch_one(db)
        .await
}

/// Creates or replaces; returns the variable and whether it was created.
pub async fn upsert(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    key: &str,
    sealed: &Sealed,
    by: &Actor,
) -> Result<(Variable, bool), sqlx::Error> {
    #[derive(FromRow)]
    struct Upserted {
        #[sqlx(flatten)]
        row: VariableRow,
        created: bool,
    }
    let out: Upserted = sqlx::query_as(
        "INSERT INTO variables (environment_id, key, value_key_id, value_sealed, updated_by_type, updated_by_id, \
                                updated_by_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (environment_id, key) DO UPDATE SET \
           value_key_id = EXCLUDED.value_key_id, value_sealed = EXCLUDED.value_sealed, updated_at = now(), \
           updated_by_type = EXCLUDED.updated_by_type, updated_by_id = EXCLUDED.updated_by_id, \
           updated_by_name = EXCLUDED.updated_by_name \
         RETURNING key, updated_at, updated_by_type, updated_by_id, updated_by_name, (xmax = 0) AS created",
    )
    .bind(environment_id)
    .bind(key)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .fetch_one(db)
    .await?;
    Ok((out.row.into(), out.created))
}

pub async fn delete(db: impl PgExecutor<'_>, environment_id: Uuid, key: &str) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM variables WHERE environment_id = $1 AND key = $2")
        .bind(environment_id)
        .bind(key)
        .execute(db)
        .await?;
    Ok(done.rows_affected() == 1)
}
