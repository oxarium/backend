//! Custom domains, their ACME challenges and certificates.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;

pub const HOSTNAME_CONSTRAINT: &str = "domains_hostname_key";

#[derive(Debug, Clone, FromRow)]
pub struct DomainRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub service_id: Uuid,
    pub hostname: String,
    pub status: String,
    pub status_message: Option<String>,
    pub redirect_to: Option<String>,
    pub verification_token: String,
    pub txt_found: bool,
    pub routing_found: bool,
    pub certificate_id: Option<Uuid>,
    pub certificate_expires_at: Option<OffsetDateTime>,
    pub checked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub environment_kind: String,
    /// The first label of the service's default hostname.
    pub label: String,
}

macro_rules! domain_select {
    () => {
        "SELECT d.id, d.workspace_id, d.project_id, d.environment_id, d.service_id, d.hostname, d.status, \
                d.status_message, d.redirect_to, d.verification_token, d.txt_found, d.routing_found, \
                d.certificate_id, c.not_after AS certificate_expires_at, d.checked_at, d.created_at, \
                e.kind AS environment_kind, \
                coalesce(r.label, free_app_label(d.service_id, d.environment_id, 0)) AS label \
           FROM domains d \
           JOIN environments e ON e.id = d.environment_id \
           LEFT JOIN service_runtimes r ON r.environment_id = d.environment_id AND r.service_id = d.service_id \
           LEFT JOIN certificates c ON c.id = d.certificate_id "
    };
}

pub struct NewDomain<'a> {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub service_id: Uuid,
    pub hostname: &'a str,
    pub redirect_to: Option<&'a str>,
    pub verification_token: &'a str,
}

pub async fn insert(db: impl PgExecutor<'_>, d: &NewDomain<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO domains (id, workspace_id, project_id, environment_id, service_id, hostname, redirect_to, \
                              verification_token) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(d.id)
    .bind(d.workspace_id)
    .bind(d.project_id)
    .bind(d.environment_id)
    .bind(d.service_id)
    .bind(d.hostname)
    .bind(d.redirect_to)
    .bind(d.verification_token)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<DomainRow>, sqlx::Error> {
    sqlx::query_as(concat!(domain_select!(), "WHERE d.id = $1")).bind(id).fetch_optional(db).await
}

pub async fn lock(conn: &mut PgConnection, id: Uuid) -> Result<Option<DomainRow>, sqlx::Error> {
    sqlx::query_as(concat!(domain_select!(), "WHERE d.id = $1 FOR UPDATE OF d")).bind(id).fetch_optional(conn).await
}

pub async fn of_environment(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<DomainRow>, sqlx::Error> {
    sqlx::query_as(concat!(domain_select!(), "WHERE d.environment_id = $1 ORDER BY d.hostname"))
        .bind(environment_id)
        .fetch_all(db)
        .await
}

pub async fn count(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM domains WHERE environment_id = $1")
        .bind(environment_id)
        .fetch_one(db)
        .await
}

/// Domains whose next check is due, least recently checked first.
pub async fn due(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM domains WHERE next_check_at IS NOT NULL AND next_check_at <= now() \
          ORDER BY next_check_at LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// A domain or platform host is due within `seconds` (a certificate step waiting on the CA).
pub async fn due_within(db: impl PgExecutor<'_>, seconds: f64) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM domains WHERE next_check_at <= now() + make_interval(secs => $1)) \
             OR EXISTS (SELECT 1 FROM platform_hosts WHERE next_check_at <= now() + make_interval(secs => $1))",
    )
    .bind(seconds)
    .fetch_one(db)
    .await
}

pub struct Checked<'a> {
    pub status: &'a str,
    pub status_message: Option<&'a str>,
    pub txt_found: bool,
    pub routing_found: bool,
    /// Seconds until the next automatic check; `None`: none is planned.
    pub next_check_s: Option<f64>,
}

pub async fn set_checked(db: impl PgExecutor<'_>, id: Uuid, c: &Checked<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE domains SET status = $2, status_message = $3, txt_found = $4, routing_found = $5, checked_at = now(), \
                next_check_at = now() + make_interval(secs => $6::float8), \
                verified_at = CASE WHEN $4 THEN coalesce(verified_at, now()) ELSE verified_at END \
          WHERE id = $1",
    )
    .bind(id)
    .bind(c.status)
    .bind(c.status_message)
    .bind(c.txt_found)
    .bind(c.routing_found)
    .bind(c.next_check_s)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn delete(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM domains WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

/// Custom hostnames of a service in an environment.
pub async fn hostnames_of_service(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    service_id: Uuid,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT hostname FROM domains WHERE environment_id = $1 AND service_id = $2")
        .bind(environment_id)
        .bind(service_id)
        .fetch_all(db)
        .await
}

// ------------------------------------------------------------------ certificates and challenges

pub async fn put_challenge(
    db: impl PgExecutor<'_>,
    domain_id: Uuid,
    hostname: &str,
    token: &str,
    key_authorization: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "INSERT INTO acme_challenges (domain_id, hostname, token, key_authorization) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (token) DO NOTHING",
    )
    .bind(domain_id)
    .bind(hostname)
    .bind(token)
    .bind(key_authorization)
    .execute(db)
    .await
    .map(|r| r.rows_affected() > 0)
}

pub async fn clear_challenges(db: impl PgExecutor<'_>, domain_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM acme_challenges WHERE domain_id = $1")
        .bind(domain_id)
        .execute(db)
        .await
        .map(|r| r.rows_affected() > 0)
}

/// (hostname, token, key authorization) for the routes snapshot.
pub async fn challenges(db: impl PgExecutor<'_>) -> Result<Vec<(String, String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT hostname, token, key_authorization FROM acme_challenges ORDER BY token").fetch_all(db).await
}

/// Stores an issued certificate and points the domain at it; returns the
/// certificate it replaces.
pub async fn set_certificate(
    conn: &mut PgConnection,
    domain_id: Uuid,
    certificate_id: Uuid,
    hostname: &str,
    chain_pem: &str,
    key: &Sealed,
    not_after: OffsetDateTime,
) -> Result<Option<Uuid>, sqlx::Error> {
    let previous: Option<Uuid> = sqlx::query_scalar("SELECT certificate_id FROM domains WHERE id = $1")
        .bind(domain_id)
        .fetch_one(&mut *conn)
        .await?;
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
    sqlx::query("UPDATE domains SET certificate_id = $2 WHERE id = $1")
        .bind(domain_id)
        .bind(certificate_id)
        .execute(&mut *conn)
        .await?;
    if let Some(old) = previous {
        sqlx::query("DELETE FROM certificates WHERE id = $1 AND origin = 'acme'").bind(old).execute(&mut *conn).await?;
    }
    Ok(previous)
}

/// Deletes the domain's certificate; returns its chain (to revoke it).
pub async fn delete_certificate(conn: &mut PgConnection, certificate_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("DELETE FROM certificates WHERE id = $1 AND origin = 'acme' RETURNING chain_pem")
        .bind(certificate_id)
        .fetch_optional(conn)
        .await
}

/// Hosts of the routes snapshot: (hostname, runtime id, certificate, redirect).
pub async fn route_hosts(
    db: impl PgExecutor<'_>,
) -> Result<Vec<(String, Uuid, Option<Uuid>, Option<String>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.hostname, r.id, d.certificate_id, d.redirect_to \
           FROM domains d \
           JOIN service_runtimes r ON r.environment_id = d.environment_id AND r.service_id = d.service_id \
          WHERE d.status IN ('issuing', 'active') ORDER BY d.hostname",
    )
    .fetch_all(db)
    .await
}

/// Each service's primary custom domain in an environment (compute.md
/// "Variables at run time"): the oldest active one that does not redirect.
pub async fn primary_domains(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT DISTINCT ON (service_id) service_id, hostname FROM domains \
          WHERE environment_id = $1 AND status = 'active' AND redirect_to IS NULL \
          ORDER BY service_id, created_at, hostname",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// Public addresses of the nodes the HTTP routers run on (what an apex domain points at):
/// the `edge` pool, and a `system` node holding a router (a one-box self-hosted install).
pub async fn edge_addresses(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT DISTINCT n.advertise_address FROM nodes n \
          WHERE n.status IN ('ready', 'cordoned') \
            AND (n.pool = 'edge' \
                 OR EXISTS (SELECT 1 FROM instances i JOIN system_workloads w ON w.id = i.workload_id \
                             WHERE i.node_id = n.id AND w.name = $1)) \
          ORDER BY n.advertise_address",
    )
    .bind(crate::compute::ROUTER_WORKLOAD)
    .fetch_all(db)
    .await
}

/// The address of this node, when an HTTP router runs on it.
pub async fn edge_address_of(db: impl PgExecutor<'_>, node: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT n.advertise_address FROM nodes n \
          WHERE n.id = $1 \
            AND EXISTS (SELECT 1 FROM instances i JOIN system_workloads w ON w.id = i.workload_id \
                         WHERE i.node_id = n.id AND w.name = $2)",
    )
    .bind(node)
    .bind(crate::compute::ROUTER_WORKLOAD)
    .fetch_optional(db)
    .await
}

/// Whether the HTTP routers serve a service at this hostname.
pub async fn is_active(db: impl PgExecutor<'_>, hostname: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM domains WHERE hostname = $1 AND status = 'active')")
        .bind(hostname)
        .fetch_one(db)
        .await
}

/// A service of the project that takes requests, with whether it runs in
/// the environment: (name, kind, runtime exists).
pub async fn service_in_environment(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    environment_id: Uuid,
    service_id: Uuid,
) -> Result<Option<(String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT coalesce(r.label, free_app_label(s.id, e.id, 0)), s.kind \
           FROM services s JOIN environments e ON e.id = $2 AND e.project_id = $1 \
           LEFT JOIN service_runtimes r ON r.environment_id = e.id AND r.service_id = s.id \
          WHERE s.id = $3 AND s.project_id = $1",
    )
    .bind(project_id)
    .bind(environment_id)
    .bind(service_id)
    .fetch_optional(db)
    .await
}

/// Public routed services running in an environment: (runtime id, service id, label, since).
pub async fn default_hosts(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
) -> Result<Vec<(Uuid, Uuid, String, OffsetDateTime)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT r.id, s.id, r.label, r.created_at FROM service_runtimes r JOIN services s ON s.id = r.service_id \
          WHERE r.environment_id = $1 AND r.public AND s.kind IN ('web', 'api') ORDER BY s.name",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}
