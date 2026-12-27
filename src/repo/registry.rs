//! Instance secrets and registry pull credentials.

use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;

pub async fn secret(db: impl PgExecutor<'_>, name: &str) -> Result<Option<(String, Vec<u8>)>, sqlx::Error> {
    sqlx::query_as("SELECT key_id, sealed FROM instance_secrets WHERE name = $1").bind(name).fetch_optional(db).await
}

/// Whether a node of the system pool reports its disk almost full
/// (`nodes.disk_high`, fleet-protocol.md): the registry on a self-hosted
/// server lives there.
pub async fn system_disk_high(db: impl PgExecutor<'_>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM nodes WHERE pool = 'system' AND status <> 'removed' AND disk_high)",
    )
    .fetch_one(db)
    .await
}

/// Stores the secret unless another replica was first.
pub async fn init_secret(db: impl PgExecutor<'_>, name: &str, sealed: &Sealed) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO instance_secrets (name, key_id, sealed) VALUES ($1, $2, $3) ON CONFLICT (name) DO NOTHING")
        .bind(name)
        .bind(&sealed.key_id)
        .bind(&sealed.blob)
        .execute(db)
        .await
        .map(|_| ())
}

#[derive(Debug, FromRow)]
pub struct CredentialRow {
    pub host: String,
    pub username: String,
    pub updated_at: OffsetDateTime,
}

pub async fn credentials(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<CredentialRow>, sqlx::Error> {
    sqlx::query_as("SELECT host, username, updated_at FROM registry_credentials WHERE project_id = $1 ORDER BY host")
        .bind(project_id)
        .fetch_all(db)
        .await
}

pub async fn credential_count(db: impl PgExecutor<'_>, project_id: Uuid, except: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM registry_credentials WHERE project_id = $1 AND host <> $2")
        .bind(project_id)
        .bind(except)
        .fetch_one(db)
        .await
}

pub async fn put_credential(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    host: &str,
    username: &str,
    sealed: &Sealed,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO registry_credentials (project_id, host, username, key_id, password_sealed)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (project_id, host) DO UPDATE
            SET username = EXCLUDED.username, key_id = EXCLUDED.key_id,
                password_sealed = EXCLUDED.password_sealed, updated_at = now()",
    )
    .bind(project_id)
    .bind(host)
    .bind(username)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn delete_credential(db: impl PgExecutor<'_>, project_id: Uuid, host: &str) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM registry_credentials WHERE project_id = $1 AND host = $2")
        .bind(project_id)
        .bind(host)
        .execute(db)
        .await
        .map(|r| r.rows_affected() > 0)
}

/// A sealed credential of the project a deployment belongs to.
#[derive(Debug, FromRow)]
pub struct SealedCredential {
    pub deployment_id: Uuid,
    pub project_id: Uuid,
    pub host: String,
    pub username: String,
    pub key_id: String,
    pub password_sealed: Vec<u8>,
}

pub async fn credentials_of_deployments(
    db: impl PgExecutor<'_>,
    deployment_ids: &[Uuid],
) -> Result<Vec<SealedCredential>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id AS deployment_id, e.project_id, c.host, c.username, c.key_id, c.password_sealed
           FROM deployments d
           JOIN environments e ON e.id = d.environment_id
           JOIN registry_credentials c ON c.project_id = e.project_id
          WHERE d.id = ANY($1)",
    )
    .bind(deployment_ids)
    .fetch_all(db)
    .await
}

/// The project a registry repository (`<project ref>/<service>`) belongs to.
pub async fn project_by_ref(db: impl PgExecutor<'_>, project_ref: &str) -> Result<Option<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as("SELECT id, workspace_id FROM projects WHERE ref = $1 AND addon_of IS NULL")
        .bind(project_ref)
        .fetch_optional(db)
        .await
}
