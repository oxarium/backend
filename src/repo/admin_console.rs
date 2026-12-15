//! Reads and changes of the cloud admin console (contract admin.md) across all customers.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

/// `%q%` for `ILIKE … ESCAPE '\'`: the operator's text matched literally.
pub fn contains_pattern(q: &str) -> String {
    let mut out = String::with_capacity(q.len() + 2);
    out.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

#[derive(Debug, Clone, FromRow)]
pub struct AccountRow {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub operator: bool,
    pub mfa_enabled: bool,
    pub disabled_at: Option<OffsetDateTime>,
    pub workspaces: i64,
    pub last_seen_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

macro_rules! account_columns {
    () => {
        "a.id, a.email, a.name, \
         EXISTS (SELECT 1 FROM operators o WHERE o.account_id = a.id) AS operator, a.mfa_enabled, a.disabled_at, \
         (SELECT count(*) FROM memberships m WHERE m.account_id = a.id) AS workspaces, \
         (SELECT max(s.last_seen_at) FROM sessions s WHERE s.account_id = a.id) AS last_seen_at, a.created_at"
    };
}

pub struct AccountFilter<'a> {
    pub pattern: Option<&'a str>,
    pub disabled: Option<bool>,
    pub operator: Option<bool>,
    pub before: Option<Uuid>,
    pub limit: i64,
}

pub async fn list_accounts(db: impl PgExecutor<'_>, f: &AccountFilter<'_>) -> Result<Vec<AccountRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        account_columns!(),
        " FROM accounts a \
          WHERE ($1::uuid IS NULL OR a.id < $1) \
            AND ($2::text IS NULL OR a.email ILIKE $2 ESCAPE '\\' OR a.name ILIKE $2 ESCAPE '\\') \
            AND ($3::boolean IS NULL OR (a.disabled_at IS NOT NULL) = $3) \
            AND ($4::boolean IS NULL OR EXISTS (SELECT 1 FROM operators o WHERE o.account_id = a.id) = $4) \
          ORDER BY a.id DESC LIMIT $5"
    ))
    .bind(f.before)
    .bind(f.pattern)
    .bind(f.disabled)
    .bind(f.operator)
    .bind(f.limit)
    .fetch_all(db)
    .await
}

pub async fn get_account(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<AccountRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", account_columns!(), " FROM accounts a WHERE a.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

#[derive(Debug, Clone, FromRow)]
pub struct AccountWorkspace {
    pub id: Uuid,
    pub name: String,
    pub role: String,
}

pub async fn account_workspaces(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<AccountWorkspace>, sqlx::Error> {
    sqlx::query_as(
        "SELECT w.id, w.name, m.role FROM memberships m JOIN workspaces w ON w.id = m.workspace_id \
          WHERE m.account_id = $1 ORDER BY w.name, w.id",
    )
    .bind(id)
    .fetch_all(db)
    .await
}

/// Live console sessions of an account.
pub async fn live_sessions(db: impl PgExecutor<'_>, id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE account_id = $1 AND expires_at > now() \
            AND last_seen_at > now() - make_interval(days => $2)",
    )
    .bind(id)
    .bind(super::sessions::IDLE_TTL_DAYS)
    .fetch_one(db)
    .await
}

/// Sets or clears `disabled_at`; false when it already had that state.
pub async fn set_disabled(conn: &mut PgConnection, id: Uuid, disabled: bool) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE accounts SET disabled_at = CASE WHEN $2 THEN now() END, updated_at = now() \
          WHERE id = $1 AND (disabled_at IS NOT NULL) <> $2",
    )
    .bind(id)
    .bind(disabled)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn is_disabled(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts WHERE id = $1 AND disabled_at IS NOT NULL)")
        .bind(id)
        .fetch_one(db)
        .await
}

/// Ends every console session of an account; the number ended.
pub async fn end_sessions(db: impl PgExecutor<'_>, id: Uuid) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM sessions WHERE account_id = $1").bind(id).execute(db).await?.rows_affected())
}

/// An `admin.viewed` event for this operator and target within the hour (one an hour is kept).
pub async fn viewed_recently(
    db: impl PgExecutor<'_>,
    operator_id: Uuid,
    resource_type: &str,
    resource_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_events WHERE workspace_id IS NULL AND action = 'admin.viewed' \
            AND actor_id = $1 AND resource_type = $2 AND resource_id = $3 \
            AND occurred_at > now() - interval '1 hour')",
    )
    .bind(operator_id)
    .bind(resource_type)
    .bind(resource_id.to_string())
    .fetch_one(db)
    .await
}

#[cfg(test)]
mod tests {
    use super::contains_pattern;

    #[test]
    fn search_text_is_matched_literally() {
        assert_eq!(contains_pattern("ann"), "%ann%");
        assert_eq!(contains_pattern("50%_a\\b"), "%50\\%\\_a\\\\b%");
    }
}
