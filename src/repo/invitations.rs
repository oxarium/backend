use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{Actor, Role};
use crate::models::Invitation;

pub const TTL_DAYS: i32 = 7;

#[derive(Debug, FromRow)]
pub struct InvitationRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub email: String,
    #[sqlx(try_from = "String")]
    pub role: Role,
    pub invited_by_type: String,
    pub invited_by_id: Option<Uuid>,
    pub invited_by_name: String,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl From<InvitationRow> for Invitation {
    fn from(r: InvitationRow) -> Self {
        Invitation {
            id: r.id,
            email: r.email,
            role: r.role,
            invited_by: Actor::from_columns(&r.invited_by_type, r.invited_by_id, r.invited_by_name),
            expires_at: r.expires_at,
            created_at: r.created_at,
        }
    }
}

/// Removes expired, never-accepted invitations for an email so it can be re-invited.
pub async fn purge_expired_for(conn: &mut PgConnection, workspace_id: Uuid, email: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM invitations WHERE workspace_id = $1 AND email = $2 AND accepted_at IS NULL AND expires_at <= now()",
    )
    .bind(workspace_id)
    .bind(email)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Inserts an invitation; an open invitation for the same email surfaces as a
/// unique violation on `invitations_open_email_key`.
pub async fn insert(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    email: &str,
    role: Role,
    token_hash: &[u8; 32],
    invited_by: &Actor,
) -> Result<InvitationRow, sqlx::Error> {
    sqlx::query_as(
        "INSERT INTO invitations (id, workspace_id, email, role, token_hash, invited_by_type, invited_by_id, \
                                  invited_by_name, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(days => $9)) \
         RETURNING id, workspace_id, email, role, invited_by_type, invited_by_id, invited_by_name, created_at, expires_at",
    )
    .bind(Uuid::now_v7())
    .bind(workspace_id)
    .bind(email)
    .bind(role.as_str())
    .bind(&token_hash[..])
    .bind(invited_by.kind.as_str())
    .bind(invited_by.id)
    .bind(&invited_by.name)
    .bind(TTL_DAYS)
    .fetch_one(db)
    .await
}

pub async fn list_pending(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<Invitation>, sqlx::Error> {
    let rows: Vec<InvitationRow> = sqlx::query_as(
        "SELECT id, workspace_id, email, role, invited_by_type, invited_by_id, invited_by_name, created_at, expires_at \
         FROM invitations WHERE workspace_id = $1 AND accepted_at IS NULL AND expires_at > now() \
         ORDER BY created_at DESC",
    )
    .bind(workspace_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(Invitation::from).collect())
}

/// Deletes an open invitation of the workspace; returns it when found.
pub async fn delete_pending(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    id: Uuid,
) -> Result<Option<InvitationRow>, sqlx::Error> {
    sqlx::query_as(
        "DELETE FROM invitations WHERE id = $1 AND workspace_id = $2 AND accepted_at IS NULL \
         RETURNING id, workspace_id, email, role, invited_by_type, invited_by_id, invited_by_name, created_at, expires_at",
    )
    .bind(id)
    .bind(workspace_id)
    .fetch_optional(db)
    .await
}

#[derive(Debug, FromRow)]
pub struct OpenInvitation {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub email: String,
    #[sqlx(try_from = "String")]
    pub role: Role,
    pub expires_at: OffsetDateTime,
}

/// Finds an open (unaccepted, unexpired) invitation by token hash.
pub async fn find_open(db: impl PgExecutor<'_>, token_hash: &[u8; 32]) -> Result<Option<OpenInvitation>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.id, i.workspace_id, w.name AS workspace_name, i.email, i.role, i.expires_at \
         FROM invitations i JOIN workspaces w ON w.id = i.workspace_id \
         WHERE i.token_hash = $1 AND i.accepted_at IS NULL AND i.expires_at > now()",
    )
    .bind(&token_hash[..])
    .fetch_optional(db)
    .await
}

/// Locks an open invitation for acceptance.
pub async fn lock_open(conn: &mut PgConnection, token_hash: &[u8; 32]) -> Result<Option<OpenInvitation>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.id, i.workspace_id, w.name AS workspace_name, i.email, i.role, i.expires_at \
         FROM invitations i JOIN workspaces w ON w.id = i.workspace_id \
         WHERE i.token_hash = $1 AND i.accepted_at IS NULL AND i.expires_at > now() FOR UPDATE OF i",
    )
    .bind(&token_hash[..])
    .fetch_optional(conn)
    .await
}

pub async fn mark_accepted(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE invitations SET accepted_at = now() WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}
