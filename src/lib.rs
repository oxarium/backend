//! Oxarium control plane API.
//!
//! Layering: `http` (extract, call a service, shape the response) →
//! `service` (business rules, transactions, audit) → `repo` (SQL only).
//! Authorization decisions live in `policy`; errors in `error`.

pub mod alerts;
pub mod analytics;
pub mod apps;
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
pub mod files;
pub mod fleet;
pub mod git;
pub mod http;
pub mod imports;
pub mod in_turn;
pub mod jobs;
pub mod lang;
pub mod limits;
pub mod mailer;
pub mod models;
pub mod names;
pub mod netutil;
pub mod objects;
pub mod one_each;
pub mod outbound;
pub mod password;
pub mod platform;
pub mod platform_backup;
pub mod policy;
pub mod pool;
pub mod principal;
pub mod qr;
pub mod ratelimit;
pub mod reach;
pub mod releases;
pub mod repo;
pub mod sandboxes;
pub mod server;
pub mod service;
pub mod state;
pub mod status;
pub mod telemetry;
pub mod text;
pub mod totp;
pub mod turns;
pub mod validation;
pub mod webhooks;
pub mod wsdb;

use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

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

/// Opens the control-plane pool (`pool.rs`), retrying for up to `wait`
/// while the database comes up.
pub async fn connect(config: &Config, wait: Duration) -> Result<pool::Db, sqlx::Error> {
    let options: PgConnectOptions = config.database_url.parse()?;
    let options = options.application_name("oxarium-backend");
    let settings = pool::Settings::new(config.db_max_connections, config.db_connection_lifetime);
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match pool::Db::connect_with(options.clone(), settings.clone()).await {
            Ok(db) => return Ok(db),
            Err(err) if tokio::time::Instant::now() < deadline => {
                tracing::warn!(error = %err, "database not reachable yet, retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// The schema owner's short-lived pool for the migrations, retrying for up to
/// `wait` while the database comes up.
async fn connect_owner(url: &str, wait: Duration) -> Result<PgPool, sqlx::Error> {
    let options: PgConnectOptions = url.parse()?;
    let options = options.application_name("oxarium-backend");
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let attempt = PgPoolOptions::new()
            .max_connections(2)
            // Waits out a control-database restart (self-host.md).
            .acquire_timeout(Duration::from_secs(15))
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
pub async fn prepare_database(config: &Config, db: &pool::Db, wait: Duration) -> Result<(), String> {
    match config.migration_database_url.as_deref() {
        Some(url) => {
            let owner = connect_owner(url, wait).await.map_err(|e| format!("migration database: {e}"))?;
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
            // The migrator takes a session lock: a connection it failed on is closed, not reused.
            let mut conn = db.acquire().await.map_err(|e| format!("migrations: {e}"))?;
            match startup_migrator().run(&mut *conn).await {
                Ok(()) => conn.done(),
                Err(e) => {
                    conn.close().await;
                    return Err(format!("migrations: {e}"));
                }
            }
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
