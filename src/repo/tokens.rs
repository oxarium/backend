use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{Actor, Role, ScopeSet};
use crate::models::ApiToken;

#[derive(Debug, FromRow)]
struct TokenRow {
    id: Uuid,
    name: String,
    prefix: String,
    #[sqlx(try_from = "Vec<String>")]
    scopes: ScopeSet,
    project_id: Option<Uuid>,
    expires_at: Option<OffsetDateTime>,
    last_used_at: Option<OffsetDateTime>,
    created_by: Uuid,
    created_by_name: String,
    created_at: OffsetDateTime,
}

impl From<TokenRow> for ApiToken {
    fn from(r: TokenRow) -> Self {
        ApiToken {
            id: r.id,
            name: r.name,
            prefix: r.prefix,
            scopes: r.scopes,
            project_id: r.project_id,
            expires_at: r.expires_at,
            last_used_at: r.last_used_at,
            created_by: Actor::account(r.created_by, &r.created_by_name),
            created_at: r.created_at,
        }
    }
}

pub struct NewToken<'a> {
    pub workspace_id: Uuid,
    pub name: &'a str,
    pub token_hash: &'a [u8; 32],
    pub prefix: &'a str,
    pub scopes: ScopeSet,
    pub project_id: Option<Uuid>,
    pub expires_in_days: Option<i32>,
    pub created_by: Uuid,
    pub created_by_name: &'a str,
}

pub async fn insert(db: impl PgExecutor<'_>, t: &NewToken<'_>) -> Result<ApiToken, sqlx::Error> {
    let row: TokenRow = sqlx::query_as(
        "INSERT INTO api_tokens (id, workspace_id, name, token_hash, prefix, scopes, project_id, expires_at, \
                                 created_by, created_by_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, \
                 CASE WHEN $8::int IS NULL THEN NULL ELSE now() + make_interval(days => $8::int) END, $9, $10) \
         RETURNING id, name, prefix, scopes, project_id, expires_at, last_used_at, created_by, created_by_name, created_at",
    )
    .bind(Uuid::now_v7())
    .bind(t.workspace_id)
    .bind(t.name)
    .bind(&t.token_hash[..])
    .bind(t.prefix)
    .bind(t.scopes.to_strings())
    .bind(t.project_id)
    .bind(t.expires_in_days)
    .bind(t.created_by)
    .bind(t.created_by_name)
    .fetch_one(db)
    .await?;
    Ok(row.into())
}

/// Active (not revoked, not expired) tokens of a workspace.
pub async fn list_active(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<ApiToken>, sqlx::Error> {
    let rows: Vec<TokenRow> = sqlx::query_as(
        "SELECT id, name, prefix, scopes, project_id, expires_at, last_used_at, created_by, created_by_name, created_at \
         FROM api_tokens \
         WHERE workspace_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()) \
         ORDER BY created_at DESC",
    )
    .bind(workspace_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(ApiToken::from).collect())
}

/// Revokes an active token of the workspace; returns its name when found.
pub async fn revoke(db: impl PgExecutor<'_>, workspace_id: Uuid, id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE api_tokens SET revoked_at = now() \
         WHERE id = $1 AND workspace_id = $2 AND revoked_at IS NULL RETURNING name",
    )
    .bind(id)
    .bind(workspace_id)
    .fetch_optional(db)
    .await
}

/// Revokes every token `creator` made in the workspace (creator left).
pub async fn revoke_by_creator(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    creator: Uuid,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE api_tokens SET revoked_at = now() \
         WHERE workspace_id = $1 AND created_by = $2 AND revoked_at IS NULL RETURNING id",
    )
    .bind(workspace_id)
    .bind(creator)
    .fetch_all(db)
    .await
}

/// Token authentication lookup, joined with the creator's current membership:
/// a token whose creator is no longer a member does not authenticate.
#[derive(Debug, Clone, FromRow)]
pub struct TokenAuth {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub name: String,
    #[sqlx(try_from = "Vec<String>")]
    pub scopes: ScopeSet,
    pub project_id: Option<Uuid>,
    pub expires_at: Option<OffsetDateTime>,
    pub last_used_at: Option<OffsetDateTime>,
    pub created_by: Uuid,
    #[sqlx(try_from = "String")]
    pub creator_role: Role,
}

macro_rules! live {
    ($by:literal) => {
        concat!(
            "SELECT t.id, t.workspace_id, t.name, t.scopes, t.project_id, t.expires_at, t.last_used_at, t.created_by, \
                    m.role AS creator_role \
             FROM api_tokens t \
             JOIN memberships m ON m.workspace_id = t.workspace_id AND m.account_id = t.created_by \
             JOIN accounts a ON a.id = t.created_by AND a.disabled_at IS NULL \
             WHERE t.",
            $by,
            " = $1 AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())"
        )
    };
}

pub async fn authenticate(db: impl PgExecutor<'_>, token_hash: &[u8; 32]) -> Result<Option<TokenAuth>, sqlx::Error> {
    sqlx::query_as(live!("token_hash")).bind(&token_hash[..]).fetch_optional(db).await
}

/// The same one again, later.
pub async fn by_id(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<TokenAuth>, sqlx::Error> {
    sqlx::query_as(live!("id")).bind(id).fetch_optional(db).await
}

/// Sets `last_used_at` only if the token was never used; `true` exactly once
/// per token, even under concurrent first requests.
pub async fn mark_first_use(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("UPDATE api_tokens SET last_used_at = now() WHERE id = $1 AND last_used_at IS NULL")
        .bind(id)
        .execute(db)
        .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn touch(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE api_tokens SET last_used_at = now() WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

/// One token of a workspace (for `GET /v1/auth/token`).
pub async fn get(db: impl PgExecutor<'_>, workspace_id: Uuid, id: Uuid) -> Result<Option<ApiToken>, sqlx::Error> {
    let row: Option<TokenRow> = sqlx::query_as(
        "SELECT id, name, prefix, scopes, project_id, expires_at, last_used_at, created_by, created_by_name, created_at \
         FROM api_tokens WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace_id)
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(ApiToken::from))
}
