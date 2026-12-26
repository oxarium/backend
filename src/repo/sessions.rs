use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::models::Session;

/// Absolute session lifetime.
pub const ABSOLUTE_TTL_DAYS: i32 = 30;
/// Idle timeout: a session unused for this long is dead.
pub const IDLE_TTL_DAYS: i32 = 7;

#[derive(Debug, Clone, FromRow)]
pub struct SessionLookup {
    pub session_id: Uuid,
    pub account_id: Uuid,
    pub email: String,
    pub name: String,
    pub last_seen_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub confirmed_at: OffsetDateTime,
    pub mfa_enabled: bool,
    pub operator: bool,
    pub privileged: bool,
}

pub async fn insert(
    db: impl PgExecutor<'_>,
    account_id: Uuid,
    token_hash: &[u8; 32],
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO sessions (id, account_id, token_hash, expires_at, ip, user_agent, confirmed_at) \
         VALUES ($1, $2, $3, now() + make_interval(days => $4), $5, $6, now())",
    )
    .bind(id)
    .bind(account_id)
    .bind(&token_hash[..])
    .bind(ABSOLUTE_TTL_DAYS)
    .bind(ip)
    .bind(user_agent)
    .execute(db)
    .await?;
    Ok(id)
}

/// A live session (absolute and idle expiry enforced in SQL) by one of its columns.
macro_rules! live {
    ($by:literal) => {
        concat!(
            "SELECT s.id AS session_id, s.account_id, a.email, a.name, s.last_seen_at, s.expires_at, s.confirmed_at, \
                    a.mfa_enabled, \
                    EXISTS (SELECT 1 FROM operators o WHERE o.account_id = a.id) AS operator, \
                    EXISTS (SELECT 1 FROM memberships m WHERE m.account_id = a.id AND m.role IN ('owner', 'admin')) \
                        AS privileged \
             FROM sessions s JOIN accounts a ON a.id = s.account_id \
             WHERE s.",
            $by,
            " = $1 AND s.expires_at > now() AND a.disabled_at IS NULL \
               AND s.last_seen_at > now() - make_interval(days => $2)"
        )
    };
}

/// Looks up a live session.
pub async fn lookup(db: impl PgExecutor<'_>, token_hash: &[u8; 32]) -> Result<Option<SessionLookup>, sqlx::Error> {
    sqlx::query_as(live!("token_hash")).bind(&token_hash[..]).bind(IDLE_TTL_DAYS).fetch_optional(db).await
}

/// The same one again, later.
pub async fn by_id(db: impl PgExecutor<'_>, session_id: Uuid) -> Result<Option<SessionLookup>, sqlx::Error> {
    sqlx::query_as(live!("id")).bind(session_id).bind(IDLE_TTL_DAYS).fetch_optional(db).await
}

/// A recent sign-in for this session (`POST /v1/auth/confirm`): the time it was stored.
pub async fn confirm(db: impl PgExecutor<'_>, session_id: Uuid) -> Result<Option<OffsetDateTime>, sqlx::Error> {
    sqlx::query_scalar("UPDATE sessions SET confirmed_at = now() WHERE id = $1 RETURNING confirmed_at")
        .bind(session_id)
        .fetch_optional(db)
        .await
}

/// Whether the session signed in or confirmed in the last `minutes`, as stored and by the
/// database's clock (another replica may have confirmed it since it was cached).
pub async fn confirmed_within(db: impl PgExecutor<'_>, session_id: Uuid, minutes: i32) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1 AND confirmed_at > now() - make_interval(mins => $2))",
    )
    .bind(session_id)
    .bind(minutes)
    .fetch_one(db)
    .await
}

pub async fn touch(db: impl PgExecutor<'_>, session_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE sessions SET last_seen_at = now() WHERE id = $1").bind(session_id).execute(db).await.map(|_| ())
}

pub async fn delete_by_hash(db: impl PgExecutor<'_>, token_hash: &[u8; 32]) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sessions WHERE token_hash = $1").bind(&token_hash[..]).execute(db).await.map(|_| ())
}

/// Revokes one of the account's sessions; `false` if it is not theirs.
pub async fn delete_owned(db: impl PgExecutor<'_>, account_id: Uuid, session_id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM sessions WHERE id = $1 AND account_id = $2")
        .bind(session_id)
        .bind(account_id)
        .execute(db)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// Revokes every session of the account except `keep`.
pub async fn delete_others(db: impl PgExecutor<'_>, account_id: Uuid, keep: Uuid) -> Result<u64, sqlx::Error> {
    let done = sqlx::query("DELETE FROM sessions WHERE account_id = $1 AND id <> $2")
        .bind(account_id)
        .bind(keep)
        .execute(db)
        .await?;
    Ok(done.rows_affected())
}

#[derive(FromRow)]
struct SessionRow {
    id: Uuid,
    created_at: OffsetDateTime,
    last_seen_at: OffsetDateTime,
    ip: Option<String>,
    user_agent: Option<String>,
}

pub async fn list_active(
    db: impl PgExecutor<'_>,
    account_id: Uuid,
    current: Uuid,
) -> Result<Vec<Session>, sqlx::Error> {
    let rows: Vec<SessionRow> = sqlx::query_as(
        "SELECT id, created_at, last_seen_at, ip, user_agent FROM sessions \
         WHERE account_id = $1 AND expires_at > now() AND last_seen_at > now() - make_interval(days => $2) \
         ORDER BY last_seen_at DESC",
    )
    .bind(account_id)
    .bind(IDLE_TTL_DAYS)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| Session {
            id: r.id,
            created_at: r.created_at,
            last_seen_at: r.last_seen_at,
            ip: r.ip,
            user_agent: r.user_agent,
            current: r.id == current,
        })
        .collect())
}

pub async fn purge_expired(db: impl PgExecutor<'_>) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM sessions WHERE expires_at <= now() OR last_seen_at <= now() - make_interval(days => $1)",
    )
    .bind(IDLE_TTL_DAYS)
    .execute(db)
    .await?;
    Ok(done.rows_affected())
}
