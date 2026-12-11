//! MFA tickets (second step of login) and recovery codes.

use sqlx::{FromRow, PgConnection, PgExecutor};
use uuid::Uuid;

/// Ticket lifetime.
pub const TICKET_TTL_SECS: i32 = 300;
/// Wrong codes allowed per ticket before it is burned.
pub const TICKET_MAX_ATTEMPTS: i32 = 5;

pub async fn insert_ticket(
    db: impl PgExecutor<'_>,
    account_id: Uuid,
    ticket_hash: &[u8; 32],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO mfa_tickets (id, account_id, ticket_hash, expires_at) \
         VALUES ($1, $2, $3, now() + make_interval(secs => $4))",
    )
    .bind(Uuid::now_v7())
    .bind(account_id)
    .bind(&ticket_hash[..])
    .bind(f64::from(TICKET_TTL_SECS))
    .execute(db)
    .await
    .map(|_| ())
}

#[derive(Debug, FromRow)]
pub struct Ticket {
    pub id: Uuid,
    pub account_id: Uuid,
}

/// Locks a live ticket for the duration of the caller's transaction.
pub async fn lock_ticket(conn: &mut PgConnection, ticket_hash: &[u8; 32]) -> Result<Option<Ticket>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, account_id FROM mfa_tickets \
         WHERE ticket_hash = $1 AND expires_at > now() AND attempts < $2 FOR UPDATE",
    )
    .bind(&ticket_hash[..])
    .bind(TICKET_MAX_ATTEMPTS)
    .fetch_optional(conn)
    .await
}

/// Records a failed attempt; the ticket is deleted once attempts run out.
pub async fn fail_ticket(conn: &mut PgConnection, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE mfa_tickets SET attempts = attempts + 1 WHERE id = $1").bind(id).execute(&mut *conn).await?;
    sqlx::query("DELETE FROM mfa_tickets WHERE id = $1 AND attempts >= $2")
        .bind(id)
        .bind(TICKET_MAX_ATTEMPTS)
        .execute(&mut *conn)
        .await
        .map(|_| ())
}

/// Consumes the ticket (single use).
pub async fn consume_ticket(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM mfa_tickets WHERE id = $1").bind(id).execute(db).await?;
    Ok(done.rows_affected() == 1)
}

pub async fn purge_expired_tickets(db: impl PgExecutor<'_>) -> Result<u64, sqlx::Error> {
    let done = sqlx::query("DELETE FROM mfa_tickets WHERE expires_at <= now()").execute(db).await?;
    Ok(done.rows_affected())
}

/// Replaces all recovery codes of the account with `hashes`.
pub async fn replace_recovery_codes(
    conn: &mut PgConnection,
    account_id: Uuid,
    hashes: &[[u8; 32]],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM recovery_codes WHERE account_id = $1").bind(account_id).execute(&mut *conn).await?;
    let ids: Vec<Uuid> = hashes.iter().map(|_| Uuid::now_v7()).collect();
    let values: Vec<Vec<u8>> = hashes.iter().map(|h| h.to_vec()).collect();
    sqlx::query(
        "INSERT INTO recovery_codes (id, account_id, code_hash) \
         SELECT id, $2, code_hash FROM UNNEST($1::uuid[], $3::bytea[]) AS t(id, code_hash)",
    )
    .bind(&ids)
    .bind(account_id)
    .bind(&values)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

pub async fn delete_recovery_codes(db: impl PgExecutor<'_>, account_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM recovery_codes WHERE account_id = $1").bind(account_id).execute(db).await.map(|_| ())
}

/// Marks a recovery code as used; `false` if unknown or already used.
pub async fn use_recovery_code(
    db: impl PgExecutor<'_>,
    account_id: Uuid,
    code_hash: &[u8; 32],
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE recovery_codes SET used_at = now() WHERE account_id = $1 AND code_hash = $2 AND used_at IS NULL",
    )
    .bind(account_id)
    .bind(&code_hash[..])
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}
