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
    managed: bool,
    updated_at: OffsetDateTime,
    updated_by_type: String,
    updated_by_id: Option<Uuid>,
    updated_by_name: String,
}

impl From<VariableRow> for Variable {
    fn from(r: VariableRow) -> Self {
        Variable {
            key: r.key,
            managed: r.managed,
            updated_at: r.updated_at,
            updated_by: Actor::from_columns(&r.updated_by_type, r.updated_by_id, r.updated_by_name),
        }
    }
}

pub async fn list(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<Variable>, sqlx::Error> {
    let rows: Vec<VariableRow> = sqlx::query_as(
        "SELECT key, managed, updated_at, updated_by_type, updated_by_id, updated_by_name \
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

/// Whether `key` is a platform-managed variable of the environment.
pub async fn is_managed(db: impl PgExecutor<'_>, environment_id: Uuid, key: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM variables WHERE environment_id = $1 AND key = $2 AND managed)")
        .bind(environment_id)
        .bind(key)
        .fetch_one(db)
        .await
}

/// Creates or replaces a user variable; returns the variable and whether it
/// was created, or `None` if `key` is managed (left untouched).
pub async fn upsert(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    key: &str,
    sealed: &Sealed,
    by: &Actor,
) -> Result<Option<(Variable, bool)>, sqlx::Error> {
    #[derive(FromRow)]
    struct Upserted {
        #[sqlx(flatten)]
        row: VariableRow,
        created: bool,
    }
    let out: Option<Upserted> = sqlx::query_as(
        "INSERT INTO variables (environment_id, key, value_key_id, value_sealed, updated_by_type, updated_by_id, \
                                updated_by_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (environment_id, key) DO UPDATE SET \
           value_key_id = EXCLUDED.value_key_id, value_sealed = EXCLUDED.value_sealed, updated_at = now(), \
           updated_by_type = EXCLUDED.updated_by_type, updated_by_id = EXCLUDED.updated_by_id, \
           updated_by_name = EXCLUDED.updated_by_name \
         WHERE NOT variables.managed \
         RETURNING key, managed, updated_at, updated_by_type, updated_by_id, updated_by_name, (xmax = 0) AS created",
    )
    .bind(environment_id)
    .bind(key)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .fetch_optional(db)
    .await?;
    Ok(out.map(|out| (out.row.into(), out.created)))
}

/// Deletes a user variable (managed ones are left untouched).
pub async fn delete(db: impl PgExecutor<'_>, environment_id: Uuid, key: &str) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM variables WHERE environment_id = $1 AND key = $2 AND NOT managed")
        .bind(environment_id)
        .bind(key)
        .execute(db)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// Writes a managed variable (taking over a user variable of the same key).
pub async fn upsert_managed(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    key: &str,
    sealed: &Sealed,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO variables (environment_id, key, value_key_id, value_sealed, managed, updated_by_type, \
                                updated_by_id, updated_by_name) \
         VALUES ($1, $2, $3, $4, true, 'system', NULL, 'system') \
         ON CONFLICT (environment_id, key) DO UPDATE SET \
           value_key_id = EXCLUDED.value_key_id, value_sealed = EXCLUDED.value_sealed, managed = true, \
           updated_at = now(), updated_by_type = 'system', updated_by_id = NULL, updated_by_name = 'system'",
    )
    .bind(environment_id)
    .bind(key)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

/// The managed variable `key` of every environment that has it: the environment, the sealed value
/// and the workspace's slug.
pub async fn managed_everywhere(
    db: impl PgExecutor<'_>,
    key: &str,
) -> Result<Vec<(Uuid, String, Vec<u8>, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT v.environment_id, v.value_key_id, v.value_sealed, w.slug FROM variables v \
           JOIN environments e ON e.id = v.environment_id JOIN projects p ON p.id = e.project_id \
           JOIN workspaces w ON w.id = p.workspace_id \
          WHERE v.key = $1 AND v.managed ORDER BY v.environment_id",
    )
    .bind(key)
    .fetch_all(db)
    .await
}

/// Removes managed variables `keys` from the environments.
pub async fn delete_managed(
    db: impl PgExecutor<'_>,
    environment_ids: &[Uuid],
    keys: &[&str],
) -> Result<u64, sqlx::Error> {
    let done = sqlx::query("DELETE FROM variables WHERE environment_id = ANY($1) AND key = ANY($2) AND managed")
        .bind(environment_ids)
        .bind(keys)
        .execute(db)
        .await?;
    Ok(done.rows_affected())
}
