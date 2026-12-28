//! The addresses of sandboxes' ports (migration 0147, contract sandboxes.md "An address for a port").

use sqlx::{FromRow, PgExecutor};
use uuid::Uuid;

/// A port that has an address.
#[derive(Clone, Debug, FromRow)]
pub struct PortRow {
    pub hostname: String,
    pub port: i32,
    pub as_localhost: bool,
}

/// Those of one sandbox. Nobody changes them as long as the caller has its server locked.
pub async fn of(db: impl PgExecutor<'_>, sandbox_id: Uuid) -> Result<Vec<PortRow>, sqlx::Error> {
    sqlx::query_as("SELECT hostname, port, as_localhost FROM sandbox_addresses WHERE sandbox_id = $1 ORDER BY port")
        .bind(sandbox_id)
        .fetch_all(db)
        .await
}

pub async fn insert(db: impl PgExecutor<'_>, sandbox_id: Uuid, new: &PortRow) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO sandbox_addresses (hostname, sandbox_id, port, as_localhost) VALUES ($1, $2, $3, $4)")
        .bind(&new.hostname)
        .bind(sandbox_id)
        .bind(new.port)
        .bind(new.as_localhost)
        .execute(db)
        .await
        .map(|_| ())
}

/// How what listens behind this name is asked from now on.
pub async fn ask_as(db: impl PgExecutor<'_>, hostname: &str, as_localhost: bool) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE sandbox_addresses SET as_localhost = $2 WHERE hostname = $1")
        .bind(hostname)
        .bind(as_localhost)
        .execute(db)
        .await
        .map(|_| ())
}

/// Whether the operator's certificate is good for every name below this domain.
pub async fn all_covered(db: impl PgExecutor<'_>, domain: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM certificates WHERE origin = 'operator' AND '*.' || $1 = ANY (names))",
    )
    .bind(domain)
    .fetch_one(db)
    .await
}
