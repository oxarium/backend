//! Variables. Only sealed values are ever written; no query here reads a
//! value back except [`exists`], which reads nothing but a boolean.

use std::collections::BTreeMap;

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::domain::Actor;
use crate::models::{AddonRef, Variable};
use crate::validation::is_public_key;

#[derive(FromRow)]
struct VariableRow {
    key: String,
    managed: bool,
    addon_id: Option<Uuid>,
    addon_name: Option<String>,
    build: bool,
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
            addon: r.addon_id.zip(r.addon_name).map(|(id, name)| AddonRef { id, name }),
            build: r.build && !r.managed,
            updated_at: r.updated_at,
            updated_by: Actor::from_columns(&r.updated_by_type, r.updated_by_id, r.updated_by_name),
        }
    }
}

pub async fn list(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<Variable>, sqlx::Error> {
    let rows: Vec<VariableRow> = sqlx::query_as(
        "SELECT v.key, v.managed, v.addon_id, a.name AS addon_name, v.build, v.updated_at, v.updated_by_type, \
                v.updated_by_id, v.updated_by_name \
         FROM variables v LEFT JOIN addons a ON a.id = v.addon_id WHERE v.environment_id = $1 ORDER BY v.key",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(Variable::from).collect())
}

pub async fn count(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM variables WHERE environment_id = $1")
        .bind(environment_id)
        .fetch_one(db)
        .await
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
/// was created, or `None` if `key` is managed (left untouched). `build`: whether builds see it. Without it
/// everything stays as it is, and they see a new one when its name is a public one.
pub async fn upsert(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    key: &str,
    sealed: &Sealed,
    by: &Actor,
    build: Option<bool>,
) -> Result<Option<(Variable, bool)>, sqlx::Error> {
    #[derive(FromRow)]
    struct Upserted {
        #[sqlx(flatten)]
        row: VariableRow,
        created: bool,
    }
    let out: Option<Upserted> = sqlx::query_as(
        "INSERT INTO variables (environment_id, key, value_key_id, value_sealed, updated_by_type, updated_by_id, \
                                updated_by_name, build) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, COALESCE($8, $9)) \
         ON CONFLICT (environment_id, key) DO UPDATE SET \
           value_key_id = EXCLUDED.value_key_id, value_sealed = EXCLUDED.value_sealed, updated_at = now(), \
           updated_by_type = EXCLUDED.updated_by_type, updated_by_id = EXCLUDED.updated_by_id, \
           updated_by_name = EXCLUDED.updated_by_name, made = false, build = COALESCE($8, variables.build) \
         WHERE NOT variables.managed \
         RETURNING key, managed, addon_id, NULL::text AS addon_name, build, updated_at, updated_by_type, updated_by_id, \
                   updated_by_name, (xmax = 0) AS created",
    )
    .bind(environment_id)
    .bind(key)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .bind(build)
    .bind(is_public_key(key))
    .fetch_optional(db)
    .await?;
    Ok(out.map(|out| (out.row.into(), out.created)))
}

/// Lets builds see a user variable, or no longer. `None`: there is no such one.
pub async fn set_build(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    key: &str,
    build: bool,
) -> Result<Option<Variable>, sqlx::Error> {
    let row: Option<VariableRow> = sqlx::query_as(
        "UPDATE variables SET build = $3 WHERE environment_id = $1 AND key = $2 AND NOT managed \
         RETURNING key, managed, addon_id, NULL::text AS addon_name, build, updated_at, updated_by_type, updated_by_id, \
                   updated_by_name",
    )
    .bind(environment_id)
    .bind(key)
    .bind(build)
    .fetch_optional(db)
    .await?;
    Ok(row.map(Variable::from))
}

/// Lets builds see these user variables of an environment. Answers with those that they did not see before.
pub async fn show_to_builds(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    keys: &[String],
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE variables SET build = true \
         WHERE environment_id = $1 AND key = ANY($2) AND NOT managed AND NOT build RETURNING key",
    )
    .bind(environment_id)
    .bind(keys)
    .fetch_all(db)
    .await
}

/// A user variable of an environment, for a build there.
#[derive(FromRow)]
pub struct OfABuild {
    pub key: String,
    /// `None`: builds do not see it.
    pub value_key_id: Option<String>,
    pub value_sealed: Option<Vec<u8>>,
    pub updated_at: OffsetDateTime,
}

pub async fn for_a_build(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<OfABuild>, sqlx::Error> {
    sqlx::query_as(
        "SELECT key, CASE WHEN build THEN value_key_id END AS value_key_id, \
                CASE WHEN build THEN value_sealed END AS value_sealed, updated_at \
         FROM variables WHERE environment_id = $1 AND NOT managed ORDER BY key",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// The names of an environment's variables, and whether the platform has written them itself.
pub async fn keys(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<BTreeMap<String, bool>, sqlx::Error> {
    let rows: Vec<(String, bool)> =
        sqlx::query_as("SELECT key, managed AND addon_id IS NULL FROM variables WHERE environment_id = $1")
            .bind(environment_id)
            .fetch_all(db)
            .await?;
    Ok(rows.into_iter().collect())
}

/// Creates a user variable. `false`: the environment has one of this name, and it stays.
/// `made`: a random key that nobody has thought of.
pub async fn add(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    key: &str,
    sealed: &Sealed,
    by: &Actor,
    made: bool,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO variables (environment_id, key, value_key_id, value_sealed, updated_by_type, updated_by_id, \
                                updated_by_name, made, build) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (environment_id, key) DO NOTHING",
    )
    .bind(environment_id)
    .bind(key)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .bind(made)
    .bind(is_public_key(key))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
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

/// Writes a managed variable of the platform (taking over a user variable of the same key). `false`: an add-on gives
/// one of this name, and that one stays.
pub async fn upsert_managed(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    key: &str,
    sealed: &Sealed,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO variables (environment_id, key, value_key_id, value_sealed, managed, updated_by_type, \
                                updated_by_id, updated_by_name) \
         VALUES ($1, $2, $3, $4, true, 'system', NULL, 'system') \
         ON CONFLICT (environment_id, key) DO UPDATE SET \
           value_key_id = EXCLUDED.value_key_id, value_sealed = EXCLUDED.value_sealed, managed = true, \
           updated_at = now(), updated_by_type = 'system', updated_by_id = NULL, updated_by_name = 'system', \
           made = false, build = false \
         WHERE variables.addon_id IS NULL",
    )
    .bind(environment_id)
    .bind(key)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Writes a managed variable anew that still is what the caller read (`was`, sealed); `false`: somebody has changed it.
/// One that nothing which runs there is told of does not count (`counts`), as in [`add_managed_uncounted`].
pub async fn replace_managed(
    conn: &mut PgConnection,
    environment_id: Uuid,
    key: &str,
    was: &[u8],
    sealed: &Sealed,
    counts: bool,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE variables SET value_key_id = $4, value_sealed = $5, updated_at = now(), updated_by_type = 'system', \
                              updated_by_id = NULL, updated_by_name = 'system' \
          WHERE environment_id = $1 AND key = $2 AND managed AND value_sealed = $3",
    )
    .bind(environment_id)
    .bind(key)
    .bind(was)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(&mut *conn)
    .await?;
    let written = done.rows_affected() == 1;
    if written && !counts {
        uncount(conn, environment_id, 1).await?;
    }
    Ok(written)
}

/// Takes back from the environment's count of changes what this transaction has added to it by writing `count`
/// variables that nothing which runs there is told of. Why: see [`add_managed_uncounted`].
pub async fn uncount(db: impl PgExecutor<'_>, environment_id: Uuid, count: usize) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE environment_versions SET variables = variables - $2 WHERE environment_id = $1")
        .bind(environment_id)
        .bind(count as i64)
        .execute(db)
        .await
        .map(|_| ())
}

/// Adds managed variables that everything which runs can do without. A variable of that name
/// that an environment has stays, also one that a person wrote.
///
/// Each environment's count of changes ends where it was, in the same transaction. So whatever is
/// measured by it has the same answer as before: whether an app is behind its variables, whether
/// a release in progress took them before a rotation, whether an old password may end.
pub async fn add_managed_uncounted(
    conn: &mut PgConnection,
    variables: &[(Uuid, &str, Sealed)],
) -> Result<(), sqlx::Error> {
    let environments: Vec<Uuid> = variables.iter().map(|(environment_id, ..)| *environment_id).collect();
    let keys: Vec<&str> = variables.iter().map(|(_, key, _)| *key).collect();
    let key_ids: Vec<&str> = variables.iter().map(|(.., sealed)| sealed.key_id.as_str()).collect();
    let blobs: Vec<&[u8]> = variables.iter().map(|(.., sealed)| sealed.blob.as_slice()).collect();
    let added: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO variables (environment_id, key, value_key_id, value_sealed, managed, updated_by_type, \
                                updated_by_id, updated_by_name) \
         SELECT environment_id, key, key_id, blob, true, 'system', NULL, 'system' \
           FROM unnest($1::uuid[], $2::text[], $3::text[], $4::bytea[]) AS n (environment_id, key, key_id, blob) \
         ON CONFLICT (environment_id, key) DO NOTHING RETURNING environment_id",
    )
    .bind(environments)
    .bind(keys)
    .bind(key_ids)
    .bind(blobs)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE environment_versions v SET variables = v.variables - n.added \
           FROM (SELECT id, count(*) AS added FROM unnest($1::uuid[]) AS id GROUP BY id) n \
          WHERE v.environment_id = n.id",
    )
    .bind(added)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// Removes managed variables `keys` of the platform from the environments.
pub async fn delete_managed(
    db: impl PgExecutor<'_>,
    environment_ids: &[Uuid],
    keys: &[String],
) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM variables WHERE environment_id = ANY($1) AND key = ANY($2) AND managed AND addon_id IS NULL",
    )
    .bind(environment_ids)
    .bind(keys)
    .execute(db)
    .await?;
    Ok(done.rows_affected())
}
