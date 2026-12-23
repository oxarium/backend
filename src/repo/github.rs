//! GitHub App state: signed-state nonces, installations, repository links,
//! webhook deliveries.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;

pub async fn put_secret(db: impl PgExecutor<'_>, name: &str, sealed: &Sealed) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO instance_secrets (name, key_id, sealed) VALUES ($1, $2, $3) \
         ON CONFLICT (name) DO UPDATE SET key_id = EXCLUDED.key_id, sealed = EXCLUDED.sealed",
    )
    .bind(name)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn delete_secret(db: impl PgExecutor<'_>, name: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM instance_secrets WHERE name = $1").bind(name).execute(db).await.map(|_| ())
}

/// Uses the nonce of a signed state (single use): the signature already
/// binds purpose, account, workspace and expiry, so issuing a state writes
/// nothing (the listing that issues one is a read). Nonces stored by
/// earlier releases at issue time are used here too. `None` when the nonce
/// was used before.
pub async fn consume_state(
    db: &crate::pool::Db,
    nonce: &str,
    purpose: &str,
    account_id: Uuid,
    workspace_id: Option<Uuid>,
    expires_at: OffsetDateTime,
) -> Result<Option<Option<Uuid>>, sqlx::Error> {
    sqlx::query("DELETE FROM github_states WHERE expires_at < now() - interval '1 hour'").execute(db).await?;
    sqlx::query_scalar(
        "WITH stored AS ( \
             UPDATE github_states SET used_at = now() \
             WHERE nonce = $1 AND purpose = $2 AND account_id = $3 AND used_at IS NULL AND expires_at > now() \
             RETURNING workspace_id), \
         fresh AS ( \
             INSERT INTO github_states (nonce, purpose, account_id, workspace_id, expires_at, used_at) \
             SELECT $1, $2, $3, $4, $5, now() WHERE NOT EXISTS (SELECT 1 FROM stored) AND $5 > now() \
             ON CONFLICT (nonce) DO NOTHING \
             RETURNING workspace_id) \
         SELECT workspace_id FROM stored UNION ALL SELECT workspace_id FROM fresh",
    )
    .bind(nonce)
    .bind(purpose)
    .bind(account_id)
    .bind(workspace_id)
    .bind(expires_at)
    .fetch_optional(db)
    .await
}

#[derive(Debug, FromRow)]
pub struct InstallationRow {
    pub installation_id: i64,
    pub workspace_id: Uuid,
    pub account_login: String,
    pub account_type: String,
    pub repository_selection: String,
    pub suspended: bool,
    pub linked_at: OffsetDateTime,
}

pub async fn installations(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<InstallationRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT installation_id, workspace_id, account_login, account_type, repository_selection, suspended, linked_at FROM github_installations WHERE workspace_id = $1 ORDER BY linked_at",
    )
    .bind(workspace_id)
    .fetch_all(db)
    .await
}

pub async fn installation(db: impl PgExecutor<'_>, id: i64) -> Result<Option<InstallationRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT installation_id, workspace_id, account_login, account_type, repository_selection, suspended, linked_at FROM github_installations WHERE installation_id = $1",
    )
        .bind(id)
        .fetch_optional(db)
        .await
}

/// Links the installation; `None` when another workspace has it.
pub async fn link_installation(
    db: impl PgExecutor<'_>,
    id: i64,
    workspace_id: Uuid,
    login: &str,
    account_type: &str,
    selection: &str,
    suspended: bool,
) -> Result<Option<InstallationRow>, sqlx::Error> {
    sqlx::query_as(
        "INSERT INTO github_installations (installation_id, workspace_id, account_login, account_type, \
                                           repository_selection, suspended) VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (installation_id) DO UPDATE SET account_login = EXCLUDED.account_login, \
             repository_selection = EXCLUDED.repository_selection, suspended = EXCLUDED.suspended \
         WHERE github_installations.workspace_id = EXCLUDED.workspace_id RETURNING installation_id, workspace_id, account_login, account_type, repository_selection, suspended, linked_at",
    )
    .bind(id)
    .bind(workspace_id)
    .bind(login)
    .bind(account_type)
    .bind(selection)
    .bind(suspended)
    .fetch_optional(db)
    .await
}

pub async fn delete_installation(
    db: impl PgExecutor<'_>,
    id: i64,
    workspace_id: Option<Uuid>,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "DELETE FROM github_installations WHERE installation_id = $1 AND ($2::uuid IS NULL OR workspace_id = $2)",
    )
    .bind(id)
    .bind(workspace_id)
    .execute(db)
    .await
    .map(|r| r.rows_affected() == 1)
}

pub async fn set_suspended(db: impl PgExecutor<'_>, id: i64, suspended: bool) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE github_installations SET suspended = $2 WHERE installation_id = $1")
        .bind(id)
        .bind(suspended)
        .execute(db)
        .await
        .map(|_| ())
}

#[derive(Debug, Clone, FromRow)]
pub struct LinkRow {
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub installation_id: i64,
    pub repository: String,
    pub production_branch: String,
    pub previews: String,
    pub linked_by_type: String,
    pub linked_by_id: Option<Uuid>,
    pub linked_by_name: String,
    pub linked_at: OffsetDateTime,
}

pub async fn link(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<LinkRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT l.project_id, l.workspace_id, l.installation_id, l.repository, l.production_branch, l.previews, l.linked_by_type, l.linked_by_id, l.linked_by_name, l.linked_at FROM repository_links l WHERE l.project_id = $1",
    )
        .bind(project_id)
        .fetch_optional(db)
        .await
}

/// Links of a repository of an installation that is not suspended.
pub async fn links_of_repository(
    db: impl PgExecutor<'_>,
    installation_id: i64,
    repository: &str,
) -> Result<Vec<LinkRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT l.project_id, l.workspace_id, l.installation_id, l.repository, l.production_branch, l.previews, l.linked_by_type, l.linked_by_id, l.linked_by_name, l.linked_at FROM repository_links l JOIN github_installations i USING (installation_id) \
         WHERE l.installation_id = $1 AND lower(l.repository) = lower($2) AND NOT i.suspended ORDER BY l.project_id",
    )
    .bind(installation_id)
    .bind(repository)
    .fetch_all(db)
    .await
}

pub struct NewLink<'a> {
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub installation_id: i64,
    pub repository: &'a str,
    pub production_branch: &'a str,
    pub previews: &'a str,
    pub by: &'a crate::domain::Actor,
}

pub async fn put_link(db: impl PgExecutor<'_>, l: &NewLink<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO repository_links (project_id, workspace_id, installation_id, repository, production_branch, \
                                       previews, linked_by_type, linked_by_id, linked_by_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (project_id) DO UPDATE SET installation_id = EXCLUDED.installation_id, \
             repository = EXCLUDED.repository, production_branch = EXCLUDED.production_branch, \
             previews = EXCLUDED.previews, linked_by_type = EXCLUDED.linked_by_type, \
             linked_by_id = EXCLUDED.linked_by_id, linked_by_name = EXCLUDED.linked_by_name, linked_at = now()",
    )
    .bind(l.project_id)
    .bind(l.workspace_id)
    .bind(l.installation_id)
    .bind(l.repository)
    .bind(l.production_branch)
    .bind(l.previews)
    .bind(l.by.kind.as_str())
    .bind(l.by.id)
    .bind(&l.by.name)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn delete_link(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("DELETE FROM repository_links WHERE project_id = $1 RETURNING repository")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

/// Records a delivery; `false` when it was seen before.
pub async fn record_delivery(conn: &mut PgConnection, delivery_id: &str) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM github_deliveries WHERE received_at < now() - interval '7 days'")
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO github_deliveries (delivery_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(delivery_id)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected() == 1)
}

pub async fn set_trigger(db: impl PgExecutor<'_>, deployment_id: Uuid, trigger: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE deployments SET trigger = $2 WHERE id = $1")
        .bind(deployment_id)
        .bind(trigger)
        .execute(db)
        .await
        .map(|_| ())
}
