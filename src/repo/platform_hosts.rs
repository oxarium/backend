//! The platform's own hosts with ACME certificates (compute.md "Platform hosts").

use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;

/// Adds the names that are new; drops the rows of names that went away, with an order under way, and
/// returns their certificates' chains (deleted with them, to be revoked).
pub async fn sync(conn: &mut PgConnection, names: &[String]) -> Result<(u64, Vec<String>), sqlx::Error> {
    let added = sqlx::query("INSERT INTO platform_hosts (hostname) SELECT unnest($1::text[]) ON CONFLICT DO NOTHING")
        .bind(names)
        .execute(&mut *conn)
        .await?
        .rows_affected();
    let gone: Vec<(String, Option<Uuid>)> =
        sqlx::query_as("DELETE FROM platform_hosts WHERE NOT (hostname = ANY($1)) RETURNING hostname, certificate_id")
            .bind(names)
            .fetch_all(&mut *conn)
            .await?;
    let mut chains = Vec::new();
    for (hostname, certificate_id) in gone {
        sqlx::query("DELETE FROM acme_challenges WHERE hostname = $1 AND domain_id IS NULL")
            .bind(&hostname)
            .execute(&mut *conn)
            .await?;
        super::acme::delete_order(&mut *conn, &hostname).await?;
        if let Some(id) = certificate_id {
            let chain: Option<String> =
                sqlx::query_scalar("DELETE FROM certificates WHERE id = $1 AND origin = 'acme' RETURNING chain_pem")
                    .bind(id)
                    .fetch_optional(&mut *conn)
                    .await?;
            chains.extend(chain);
        }
    }
    Ok((added, chains))
}

pub async fn due(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT hostname FROM platform_hosts WHERE next_check_at <= now() ORDER BY next_check_at LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Whether an HTTP router (the system workload `name`) runs.
pub async fn router_serves(db: impl PgExecutor<'_>, name: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM instances i JOIN system_workloads w ON w.id = i.workload_id \
           WHERE w.name = $1 AND i.desired_state = 'running' AND i.state = 'running' AND i.healthy IS NOT FALSE)",
    )
    .bind(name)
    .fetch_one(db)
    .await
}

/// Publishes a challenge for the routers; whether it is new.
pub async fn put_challenge(
    db: impl PgExecutor<'_>,
    hostname: &str,
    token: &str,
    key_authorization: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "INSERT INTO acme_challenges (domain_id, hostname, token, key_authorization) VALUES (NULL, $1, $2, $3) \
         ON CONFLICT (token) DO NOTHING",
    )
    .bind(hostname)
    .bind(token)
    .bind(key_authorization)
    .execute(db)
    .await
    .map(|r| r.rows_affected() > 0)
}

pub async fn clear_challenges(db: impl PgExecutor<'_>, hostname: &str) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM acme_challenges WHERE hostname = $1 AND domain_id IS NULL")
        .bind(hostname)
        .execute(db)
        .await
        .map(|r| r.rows_affected() > 0)
}

pub async fn wait(db: impl PgExecutor<'_>, hostname: &str, seconds: f64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE platform_hosts SET next_check_at = now() + make_interval(secs => $2), updated_at = now() \
         WHERE hostname = $1",
    )
    .bind(hostname)
    .bind(seconds)
    .execute(db)
    .await
    .map(|_| ())
}

/// The next try comes after `once_more_s` when this is the first failure since the last certificate, otherwise after the
/// name's age, within the bounds: the time between tries doubles.
pub async fn failed(
    db: impl PgExecutor<'_>,
    hostname: &str,
    reason: &str,
    once_more_s: Option<f64>,
    at_least_s: f64,
    at_most_s: f64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE platform_hosts SET status = CASE WHEN certificate_id IS NULL THEN 'failed' ELSE status END, \
           status_message = $2, updated_at = now(), next_check_at = now() \
             + coalesce(CASE WHEN status_message IS NULL THEN make_interval(secs => $5) END, \
                        least(greatest(now() - created_at, make_interval(secs => $3)), make_interval(secs => $4))) \
         WHERE hostname = $1",
    )
    .bind(hostname)
    .bind(reason)
    .bind(at_least_s)
    .bind(at_most_s)
    .bind(once_more_s)
    .execute(db)
    .await
    .map(|_| ())
}

/// Stores the new certificate, points the host at it and drops the one it replaces.
pub async fn set_certificate(
    conn: &mut PgConnection,
    hostname: &str,
    certificate_id: Uuid,
    chain_pem: &str,
    key: &Sealed,
    not_after: OffsetDateTime,
    next_check_s: f64,
) -> Result<(), sqlx::Error> {
    let previous: Option<Uuid> =
        sqlx::query_scalar("SELECT certificate_id FROM platform_hosts WHERE hostname = $1 FOR UPDATE")
            .bind(hostname)
            .fetch_optional(&mut *conn)
            .await?
            .flatten();
    sqlx::query(
        "INSERT INTO certificates (id, origin, names, chain_pem, key_key_id, key_sealed, not_after) \
         VALUES ($1, 'acme', ARRAY[$2], $3, $4, $5, $6)",
    )
    .bind(certificate_id)
    .bind(hostname)
    .bind(chain_pem)
    .bind(&key.key_id)
    .bind(&key.blob)
    .bind(not_after)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE platform_hosts SET status = 'active', status_message = NULL, certificate_id = $2, not_after = $3, \
           next_check_at = now() + make_interval(secs => $4), updated_at = now() WHERE hostname = $1",
    )
    .bind(hostname)
    .bind(certificate_id)
    .bind(not_after)
    .bind(next_check_s)
    .execute(&mut *conn)
    .await?;
    if let Some(old) = previous {
        sqlx::query("DELETE FROM certificates WHERE id = $1 AND origin = 'acme'").bind(old).execute(&mut *conn).await?;
    }
    clear_challenges(&mut *conn, hostname).await?;
    Ok(())
}
