use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::Role;
use crate::models::Member;

pub async fn role_of(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    account_id: Uuid,
) -> Result<Option<Role>, sqlx::Error> {
    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM memberships WHERE workspace_id = $1 AND account_id = $2")
            .bind(workspace_id)
            .bind(account_id)
            .fetch_optional(db)
            .await?;
    Ok(role.and_then(|r| Role::parse(&r)))
}

#[derive(FromRow)]
struct MemberRow {
    account_id: Uuid,
    email: String,
    name: String,
    #[sqlx(try_from = "String")]
    role: Role,
    joined_at: OffsetDateTime,
}

impl From<MemberRow> for Member {
    fn from(r: MemberRow) -> Self {
        Member { account_id: r.account_id, email: r.email, name: r.name, role: r.role, joined_at: r.joined_at }
    }
}

pub async fn list(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<Member>, sqlx::Error> {
    let rows: Vec<MemberRow> = sqlx::query_as(
        "SELECT m.account_id, a.email, a.name, m.role, m.joined_at \
         FROM memberships m JOIN accounts a ON a.id = m.account_id \
         WHERE m.workspace_id = $1 ORDER BY m.joined_at, m.account_id",
    )
    .bind(workspace_id)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(Member::from).collect())
}

pub async fn get(db: impl PgExecutor<'_>, workspace_id: Uuid, account_id: Uuid) -> Result<Option<Member>, sqlx::Error> {
    let row: Option<MemberRow> = sqlx::query_as(
        "SELECT m.account_id, a.email, a.name, m.role, m.joined_at \
         FROM memberships m JOIN accounts a ON a.id = m.account_id \
         WHERE m.workspace_id = $1 AND m.account_id = $2",
    )
    .bind(workspace_id)
    .bind(account_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(Member::from))
}

/// Adds a member; `false` if the account already belongs to the workspace.
pub async fn insert(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    account_id: Uuid,
    role: Role,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO memberships (workspace_id, account_id, role) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id)
    .bind(account_id)
    .bind(role.as_str())
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn update_role(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    account_id: Uuid,
    role: Role,
) -> Result<(), sqlx::Error> {
    crate::policy::forget_roles();
    sqlx::query("UPDATE memberships SET role = $3 WHERE workspace_id = $1 AND account_id = $2")
        .bind(workspace_id)
        .bind(account_id)
        .bind(role.as_str())
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn delete(db: impl PgExecutor<'_>, workspace_id: Uuid, account_id: Uuid) -> Result<(), sqlx::Error> {
    crate::policy::forget_roles();
    sqlx::query("DELETE FROM memberships WHERE workspace_id = $1 AND account_id = $2")
        .bind(workspace_id)
        .bind(account_id)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn count_owners(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM memberships WHERE workspace_id = $1 AND role = 'owner'")
        .bind(workspace_id)
        .fetch_one(db)
        .await
}

/// Whether an account with this email already belongs to the workspace.
pub async fn email_is_member(db: impl PgExecutor<'_>, workspace_id: Uuid, email: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id \
                        WHERE m.workspace_id = $1 AND a.email = $2)",
    )
    .bind(workspace_id)
    .bind(email)
    .fetch_one(db)
    .await
}
