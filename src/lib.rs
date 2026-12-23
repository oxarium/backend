//! Oxarium control plane API.
//!
//! Layering: `http` (extract, call a service, shape the response) →
//! `service` (business rules, transactions, audit) → `repo` (SQL only).
//! Authorization decisions live in `policy`; errors in `error`.

pub mod alerts;
pub mod analytics;
pub mod audit_queue;
pub mod background;
pub mod billing;
pub mod cache;
pub mod coalesce;
pub mod compute;
pub mod config;
pub mod crypto;
pub mod db;
pub mod domain;
pub mod effects;
pub mod enduser;
pub mod error;
pub mod fleet;
pub mod http;
pub mod imports;
pub mod jobs;
pub mod lang;
pub mod mailer;
pub mod models;
pub mod netutil;
pub mod outbound;
pub mod password;
pub mod platform;
pub mod policy;
pub mod principal;
pub mod ratelimit;
pub mod repo;
pub mod server;
pub mod service;
pub mod spare;
pub mod state;
pub mod status;
pub mod telemetry;
pub mod totp;
pub mod turns;
pub mod validation;
pub mod webhooks;
pub mod wsdb;

use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;

use crate::config::Config;

/// Schema migrations, embedded at compile time and applied at startup.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// The migrator used at startup. It tolerates migrations applied by a newer
/// release (rolling back one version must not need downtime: migrations are
/// expand-only, so an older binary works on the newer schema); plain
/// `MIGRATOR` refuses to start on them.
fn startup_migrator() -> sqlx::migrate::Migrator {
    let mut migrator = sqlx::migrate!("./migrations");
    migrator.set_ignore_missing(true);
    migrator
}

/// Opens the connection pool, retrying for up to `wait` while the database
/// comes up. The pool keeps its demand, plus a spare above
/// [`spare::SMALL_POOL`] (`spare.rs`).
pub async fn connect(config: &Config, wait: Duration) -> Result<PgPool, sqlx::Error> {
    let demand = spare::Demand::new(Duration::from_secs(60), Duration::from_secs(10));
    let pool =
        connect_url(&config.database_url, &demand, config.db_max_connections, config.db_connection_lifetime, wait)
            .await?;
    demand.attach(&pool);
    Ok(pool)
}

/// Prepared statements kept per connection in a pool of up to [`spare::SMALL_POOL`].
pub const SMALL_POOL_STATEMENTS: usize = 16;

/// Whether the URL's query names `option` (`?a=1&option=2`).
fn names_option(url: &str, option: &str) -> bool {
    url.split_once('?').is_some_and(|(_, query)| {
        query.split('&').any(|pair| pair.split_once('=').map_or(pair, |(key, _)| key) == option)
    })
}

async fn connect_url(
    url: &str,
    demand: &std::sync::Arc<spare::Demand>,
    max_connections: u32,
    lifetime: Duration,
    wait: Duration,
) -> Result<PgPool, sqlx::Error> {
    let mut options: PgConnectOptions = url.parse()?;
    // Each prepared statement a connection keeps costs its server process memory: a small
    // pool keeps 16 (1.4 MiB less per connection, measured; no slower), a larger one sqlx's
    // 100. A URL that names `statement-cache-capacity` keeps its own.
    if max_connections <= spare::SMALL_POOL && !names_option(url, "statement-cache-capacity") {
        options = options.statement_cache_capacity(SMALL_POOL_STATEMENTS);
    }
    let options = options.application_name("oxarium-backend");
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let attempt = spare::options(demand, max_connections)
            // Waits out a control-database restart (self-host.md): sqlx keeps
            // reconnecting with backoff until then.
            .acquire_timeout(Duration::from_secs(15))
            // A pool with no traffic at all gives back its connections here;
            // under light periodic work `spare.rs` does it.
            .idle_timeout(Duration::from_secs(60))
            // A busy connection's server process keeps every relation and plan it has seen
            // cached (several MB): replacing it after `lifetime` starts those over.
            .max_lifetime(lifetime)
            .connect_with(options.clone())
            .await;
        match attempt {
            Ok(pool) => return Ok(pool),
            Err(err) if tokio::time::Instant::now() < deadline => {
                tracing::warn!(error = %err, "database not reachable yet, retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Applies migrations and the runtime role's grants.
///
/// With `MIGRATION_DATABASE_URL` the schema owner runs the migrations and
/// then grants the `DATABASE_URL` role DML only (no DDL, no
/// `UPDATE`/`DELETE`/`TRUNCATE` on the audit log). Without it, `DATABASE_URL`
/// does both and a warning is logged: the API then holds owner rights.
pub async fn prepare_database(config: &Config, db: &PgPool, wait: Duration) -> Result<(), String> {
    match config.migration_database_url.as_deref() {
        Some(url) => {
            // A short-lived pool: its demand is never attached, so it keeps every connection.
            let unattached = spare::Demand::new(Duration::from_secs(60), Duration::from_secs(10));
            let owner = connect_url(url, &unattached, 2, Duration::from_secs(1800), wait)
                .await
                .map_err(|e| format!("migration database: {e}"))?;
            startup_migrator().run(&owner).await.map_err(|e| format!("migrations: {e}"))?;
            let (owner_role,): (String,) =
                sqlx::query_as("SELECT current_user::text").fetch_one(&owner).await.map_err(|e| e.to_string())?;
            let (runtime_role,): (String,) =
                sqlx::query_as("SELECT current_user::text").fetch_one(db).await.map_err(|e| e.to_string())?;
            if owner_role == runtime_role {
                tracing::warn!(
                    role = %runtime_role,
                    "MIGRATION_DATABASE_URL and DATABASE_URL use the same role: the API keeps schema-owner rights"
                );
            } else {
                sqlx::query("SELECT oxarium_grant_runtime($1::name)")
                    .bind(&runtime_role)
                    .execute(&owner)
                    .await
                    .map_err(|e| format!("granting the runtime role: {e}"))?;
                tracing::info!(owner = %owner_role, runtime = %runtime_role, "database roles: grants applied");
            }
            owner.close().await;
        }
        None => {
            tracing::warn!(
                "MIGRATION_DATABASE_URL is not set: the API runs migrations and serves with the same database \
                 role (schema-owner rights, audit log mutable by that role); set a separate runtime role in production"
            );
            startup_migrator().run(db).await.map_err(|e| format!("migrations: {e}"))?;
        }
    }
    let (superuser,): (bool,) = sqlx::query_as("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
        .fetch_one(db)
        .await
        .map_err(|e| e.to_string())?;
    if superuser {
        tracing::warn!("DATABASE_URL connects as a superuser: database-level protections do not apply");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_url_names_its_own_statement_cache() {
        let option = "statement-cache-capacity";
        assert!(super::names_option("postgres://u@h/d?statement-cache-capacity=50", option));
        assert!(super::names_option("postgres://u@h/d?sslmode=require&statement-cache-capacity", option));
        assert!(!super::names_option("postgres://u@h/d?sslmode=require", option));
        assert!(!super::names_option("postgres://u@h/statement-cache-capacity", option), "the path is no option");
        assert!(!super::names_option("postgres://u@h/d?x-statement-cache-capacity=1", option));
    }
}
