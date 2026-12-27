use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::fill_random;
use crate::domain::Role;
use crate::error::{AppError, AppResult};
use crate::models::{Workspace, WorkspaceSummary};

#[derive(Debug, Clone, FromRow)]
pub struct WorkspaceRow {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub created_at: OffsetDateTime,
    /// `active`, `pending_payment`, `grace` or `suspended` (platform-billing.md "Prepaid plans").
    pub status: String,
    /// `IDR` or `USD`; none when made with platform billing off (platform-billing.md "Currencies").
    pub currency: Option<String>,
    /// When a workspace pending deletion is purged (leaving.md).
    pub purge_at: Option<OffsetDateTime>,
}

impl WorkspaceRow {
    pub fn with_role(self, role: Role) -> Workspace {
        Workspace {
            id: self.id,
            name: self.name,
            slug: self.slug,
            role,
            created_at: self.created_at,
            status: self.status,
            currency: self.currency,
            purge_at: self.purge_at,
            checkout: None,
        }
    }
}

#[derive(FromRow)]
struct WorkspaceWithRole {
    id: Uuid,
    name: String,
    slug: String,
    created_at: OffsetDateTime,
    status: String,
    currency: Option<String>,
    purge_at: Option<OffsetDateTime>,
    #[sqlx(try_from = "String")]
    role: Role,
}

/// Sets the currency a workspace pays in (platform-billing.md "Currencies").
pub async fn set_currency(db: impl sqlx::PgExecutor<'_>, id: Uuid, currency: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE workspaces SET currency = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(currency)
        .execute(db)
        .await
        .map(|_| ())
}

/// Workspace slugs are globally unique; collisions get a random suffix.
pub async fn insert(conn: &mut PgConnection, name: &str, base_slug: &str) -> AppResult<WorkspaceRow> {
    let base = if base_slug.is_empty() { "workspace" } else { base_slug };
    for attempt in 0..8 {
        let slug = if attempt == 0 { base.to_owned() } else { format!("{base}-{}", random_suffix()?) };
        let row: Option<WorkspaceRow> = sqlx::query_as(
            "INSERT INTO workspaces (id, name, slug) VALUES ($1, $2, $3) \
             ON CONFLICT (slug) DO NOTHING RETURNING id, name, slug, created_at, status, currency, purge_at",
        )
        .bind(Uuid::now_v7())
        .bind(name)
        .bind(&slug)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(row) = row {
            return Ok(row);
        }
    }
    Err(AppError::internal("could not allocate a unique workspace slug"))
}

fn random_suffix() -> AppResult<String> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 6];
    fill_random(&mut bytes)?;
    Ok(bytes.iter().map(|b| char::from(ALPHABET[usize::from(*b) % ALPHABET.len()])).collect())
}

pub async fn list_for_account(db: impl PgExecutor<'_>, account_id: Uuid) -> Result<Vec<Workspace>, sqlx::Error> {
    let rows: Vec<WorkspaceWithRole> = sqlx::query_as(
        "SELECT w.id, w.name, w.slug, w.created_at, w.status, w.currency, w.purge_at, m.role \
         FROM memberships m JOIN workspaces w ON w.id = m.workspace_id \
         WHERE m.account_id = $1 ORDER BY w.created_at, w.id",
    )
    .bind(account_id)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Workspace {
            id: r.id,
            name: r.name,
            slug: r.slug,
            role: r.role,
            created_at: r.created_at,
            status: r.status,
            currency: r.currency,
            purge_at: r.purge_at,
            checkout: None,
        })
        .collect())
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<WorkspaceRow>, sqlx::Error> {
    sqlx::query_as("SELECT id, name, slug, created_at, status, currency, purge_at FROM workspaces WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await
}

/// Row-locks the workspace: serialises membership changes (last-owner rule).
pub async fn lock(conn: &mut PgConnection, id: Uuid) -> Result<Option<WorkspaceRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, name, slug, created_at, status, currency, purge_at FROM workspaces WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(conn)
    .await
}

pub async fn rename(db: impl PgExecutor<'_>, id: Uuid, name: &str) -> Result<Option<WorkspaceRow>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE workspaces SET name = $2, updated_at = now() WHERE id = $1 RETURNING id, name, slug, created_at, status, currency, purge_at",
    )
    .bind(id)
    .bind(name)
    .fetch_optional(db)
    .await
}

pub async fn delete(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    crate::policy::forget_roles();
    sqlx::query("DELETE FROM workspaces WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

#[derive(FromRow)]
struct SummaryRow {
    projects: i64,
    members: i64,
    pending_approvals: i64,
    active_tokens: i64,
}

pub async fn summary(db: impl PgExecutor<'_>, id: Uuid) -> Result<WorkspaceSummary, sqlx::Error> {
    let row: SummaryRow = sqlx::query_as(
        "SELECT \
           (SELECT count(*) FROM projects WHERE workspace_id = $1 AND addon_of IS NULL) AS projects, \
           (SELECT count(*) FROM memberships WHERE workspace_id = $1) AS members, \
           (SELECT count(*) FROM approvals WHERE workspace_id = $1 AND status = 'pending' AND expires_at > now()) \
             AS pending_approvals, \
           (SELECT count(*) FROM api_tokens WHERE workspace_id = $1 AND revoked_at IS NULL \
              AND (expires_at IS NULL OR expires_at > now())) AS active_tokens",
    )
    .bind(id)
    .fetch_one(db)
    .await?;
    Ok(WorkspaceSummary {
        projects: row.projects,
        members: row.members,
        pending_approvals: row.pending_approvals,
        active_tokens: row.active_tokens,
    })
}
