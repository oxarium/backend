//! ACME accounts and orders (compute.md "The ACME client").

use serde_json::Value;
use sqlx::{PgConnection, PgExecutor};

#[derive(Debug, sqlx::FromRow)]
pub struct AccountRow {
    pub account_url: String,
    pub key_key_id: String,
    pub key_sealed: Vec<u8>,
}

pub async fn account(db: impl PgExecutor<'_>, directory_url: &str) -> Result<Option<AccountRow>, sqlx::Error> {
    sqlx::query_as("SELECT account_url, key_key_id, key_sealed FROM acme_accounts WHERE directory_url = $1")
        .bind(directory_url)
        .fetch_optional(db)
        .await
}

/// The first account stored for a directory wins (another replica may have made one meanwhile).
pub async fn insert_account(
    db: impl PgExecutor<'_>,
    directory_url: &str,
    account_url: &str,
    key_key_id: &str,
    key_sealed: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO acme_accounts (directory_url, account_url, key_key_id, key_sealed) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (directory_url) DO NOTHING",
    )
    .bind(directory_url)
    .bind(account_url)
    .bind(key_key_id)
    .bind(key_sealed)
    .execute(db)
    .await
    .map(|_| ())
}

#[derive(Debug, sqlx::FromRow)]
pub struct OrderRow {
    pub directory_url: String,
    pub order_url: String,
    pub finalize_url: String,
    pub challenges: Value,
    pub answered: bool,
    pub key_key_id: String,
    pub key_sealed: Vec<u8>,
}

/// Steps for one hostname exclude each other until the transaction ends.
pub async fn lock_hostname(conn: &mut PgConnection, hostname: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended('acme-order:' || $1, 0))")
        .bind(hostname)
        .fetch_one(conn)
        .await
}

pub async fn order(db: impl PgExecutor<'_>, hostname: &str) -> Result<Option<OrderRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT directory_url, order_url, finalize_url, challenges, answered, key_key_id, key_sealed \
         FROM acme_orders WHERE hostname = $1",
    )
    .bind(hostname)
    .fetch_optional(db)
    .await
}

pub struct NewOrder<'a> {
    pub hostname: &'a str,
    pub directory_url: &'a str,
    pub order_url: &'a str,
    pub finalize_url: &'a str,
    pub challenges: &'a Value,
    pub key_key_id: &'a str,
    pub key_sealed: &'a [u8],
}

pub async fn put_order(db: impl PgExecutor<'_>, o: &NewOrder<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO acme_orders (hostname, directory_url, order_url, finalize_url, challenges, key_key_id, key_sealed) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (hostname) DO UPDATE SET directory_url = $2, order_url = $3, finalize_url = $4, challenges = $5, \
           answered = false, key_key_id = $6, key_sealed = $7, created_at = now(), updated_at = now()",
    )
    .bind(o.hostname)
    .bind(o.directory_url)
    .bind(o.order_url)
    .bind(o.finalize_url)
    .bind(o.challenges)
    .bind(o.key_key_id)
    .bind(o.key_sealed)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn set_answered(db: impl PgExecutor<'_>, hostname: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE acme_orders SET answered = true, updated_at = now() WHERE hostname = $1")
        .bind(hostname)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn delete_order(db: impl PgExecutor<'_>, hostname: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM acme_orders WHERE hostname = $1").bind(hostname).execute(db).await.map(|_| ())
}
