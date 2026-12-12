//! The auth runtime's access to a Workspace DB (auth.md "The auth runtime"):
//! through a DB router's `control` listener in trusted mode as `platform`,
//! with a small pool per workspace (at most 4 connections, closed after
//! 60 s idle). Every statement is static SQL with bound parameters.
//!
//! This module is decision `[D 2]`: users, hashes, codes and sessions live
//! in the Workspace DB. Nothing outside it knows where they are stored.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::client::TlsStream;
use uuid::Uuid;

use crate::db::control;
use crate::db::pgwire::{PgConn, PgError};
use crate::db::spec::{DATABASE_NAME, PLATFORM_ROLE};
use crate::error::{AppError, AppResult};
use crate::state::AppState;

pub const POOL_SIZE: usize = 4;
pub const IDLE_CLOSE: Duration = Duration::from_secs(60);
/// A sleeping database wakes within 15 s (database.md "Sleep and wake").
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);
const QUERY_TIMEOUT: Duration = Duration::from_secs(20);
const RESULT_MAX_BYTES: usize = 1024 * 1024;

type Conn = PgConn<TlsStream<TcpStream>>;

struct WorkspacePool {
    permits: Arc<Semaphore>,
    idle: Mutex<Vec<(Conn, Instant)>>,
}

/// The pools of every workspace this replica served lately.
#[derive(Default)]
pub struct Pools {
    map: Mutex<HashMap<Uuid, Arc<WorkspacePool>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // Critical sections are single collection operations.
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Pools {
    fn of(&self, workspace_id: Uuid) -> Arc<WorkspacePool> {
        lock(&self.map)
            .entry(workspace_id)
            .or_insert_with(|| {
                Arc::new(WorkspacePool { permits: Arc::new(Semaphore::new(POOL_SIZE)), idle: Mutex::new(Vec::new()) })
            })
            .clone()
    }

    /// Drops connections idle for 60 s and pools nobody uses.
    pub fn prune(&self) {
        let mut closing = Vec::new();
        lock(&self.map).retain(|_, pool| {
            let mut idle = lock(&pool.idle);
            let mut keep = Vec::with_capacity(idle.len());
            for (conn, since) in idle.drain(..) {
                if since.elapsed() >= IDLE_CLOSE {
                    closing.push(conn);
                } else {
                    keep.push((conn, since));
                }
            }
            *idle = keep;
            !idle.is_empty() || pool.permits.available_permits() < POOL_SIZE
        });
        for conn in closing {
            tokio::spawn(conn.close());
        }
    }

    /// Drops every connection of a workspace (its database changed).
    pub fn forget(&self, workspace_id: Uuid) {
        if let Some(pool) = lock(&self.map).remove(&workspace_id) {
            for (conn, _) in lock(&pool.idle).drain(..) {
                tokio::spawn(conn.close());
            }
        }
    }

    pub fn idle_connections(&self) -> usize {
        lock(&self.map).values().map(|pool| lock(&pool.idle).len()).sum()
    }
}

/// Where a workspace's users are and whether the schema is there.
#[derive(Clone, Debug)]
pub struct Target {
    pub db_ref: String,
}

/// Resolves the Workspace DB of a workspace: `503 database_unavailable`
/// while it is being created, restored, moved, has failed, or the auth
/// schema is not applied yet.
pub async fn target(state: &AppState, workspace_id: Uuid) -> AppResult<Target> {
    if let Some(target) = state.enduser.targets.get(&workspace_id) {
        return Ok(target);
    }
    let row = crate::repo::enduser::workspace_database(&state.db, workspace_id, super::schema::LATEST).await?;
    let Some((db_ref, status, migrated)) = row else { return Err(AppError::database_unavailable()) };
    if !migrated || !matches!(status.as_str(), "ready" | "sleeping") {
        return Err(AppError::database_unavailable());
    }
    let target = Target { db_ref };
    let epoch = state.enduser.targets.epoch();
    state.enduser.targets.insert_if_epoch(epoch, workspace_id, target.clone());
    Ok(target)
}

/// One checked-out connection. Returned to the pool on drop unless a
/// statement failed on the wire or a transaction is still open.
pub struct Db {
    conn: Option<Conn>,
    pool: Arc<WorkspacePool>,
    healthy: bool,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Db {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if self.healthy && !conn.in_transaction() {
                lock(&self.pool.idle).push((conn, Instant::now()));
            } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                // Closing the connection rolls an open transaction back.
                handle.spawn(conn.close());
            }
        }
    }
}

pub async fn connect(state: &AppState, workspace_id: Uuid) -> AppResult<Db> {
    let target = target(state, workspace_id).await?;
    let pool = state.enduser.pools.of(workspace_id);
    let permit = tokio::time::timeout(ACQUIRE_TIMEOUT, pool.permits.clone().acquire_owned())
        .await
        .map_err(|_| AppError::overloaded())?
        .map_err(AppError::internal)?;
    loop {
        let Some((conn, since)) = lock(&pool.idle).pop() else { break };
        if since.elapsed() < IDLE_CLOSE {
            return Ok(Db { conn: Some(conn), pool, healthy: true, _permit: permit });
        }
        tokio::spawn(conn.close());
    }
    let open = async {
        let preamble = control::trusted_preamble(&target.db_ref, PLATFORM_ROLE);
        let stream = control::connect_any(state, &preamble).await.map_err(|_| AppError::database_unavailable())?;
        let mut conn = PgConn::new(stream);
        let user = format!("{PLATFORM_ROLE}.{}", target.db_ref);
        conn.startup(&[("user", &user), ("database", DATABASE_NAME), ("application_name", "oxarium-auth")], None)
            .await
            .map_err(|err| {
                tracing::warn!(error = %err, "workspace database login failed");
                AppError::database_unavailable()
            })?;
        Ok::<_, AppError>(conn)
    };
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, open).await.map_err(|_| AppError::database_unavailable())??;
    Ok(Db { conn: Some(conn), pool, healthy: true, _permit: permit })
}

/// One result row, values in text form.
pub struct Row(Vec<Option<String>>);

impl Row {
    pub fn opt(&self, i: usize) -> Option<&str> {
        self.0.get(i).and_then(Option::as_deref)
    }

    pub fn text(&self, i: usize) -> AppResult<String> {
        self.opt(i).map(str::to_owned).ok_or_else(|| AppError::internal(format_args!("column {i} is null")))
    }

    pub fn uuid(&self, i: usize) -> AppResult<Uuid> {
        self.opt(i)
            .and_then(|v| Uuid::try_parse(v).ok())
            .ok_or_else(|| AppError::internal(format_args!("column {i} is not a uuid")))
    }

    pub fn bool(&self, i: usize) -> bool {
        self.opt(i) == Some("t")
    }

    pub fn int(&self, i: usize) -> AppResult<i64> {
        self.opt(i)
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| AppError::internal(format_args!("column {i} is not an integer")))
    }

    pub fn opt_int(&self, i: usize) -> Option<i64> {
        self.opt(i).and_then(|v| v.parse().ok())
    }

    /// A bytea column (`\x…` text form).
    pub fn bytes(&self, i: usize) -> AppResult<Vec<u8>> {
        self.opt(i)
            .and_then(|v| v.strip_prefix("\\x"))
            .and_then(|hex| data_encoding::HEXLOWER_PERMISSIVE.decode(hex.as_bytes()).ok())
            .ok_or_else(|| AppError::internal(format_args!("column {i} is not bytea")))
    }
}

/// A unique violation (`23505`) surfaces as this marker so callers can
/// treat "somebody else inserted it first" as data, not as a failure.
#[derive(Debug)]
pub struct Conflict;

impl Db {
    async fn run(&mut self, sql: &'static str, params: &[Option<&str>]) -> Result<Vec<Row>, PgError> {
        let Some(conn) = self.conn.as_mut() else {
            return Err(PgError::Protocol("connection already closed".into()));
        };
        match tokio::time::timeout(QUERY_TIMEOUT, conn.query(sql, params, RESULT_MAX_BYTES)).await {
            Ok(Ok(result)) => Ok(result.rows.into_iter().map(Row).collect()),
            Ok(Err(err)) => {
                if !matches!(err, PgError::Server(_)) {
                    self.healthy = false;
                }
                Err(err)
            }
            Err(_) => {
                self.healthy = false;
                Err(PgError::Protocol("statement timed out".into()))
            }
        }
    }

    fn map(err: PgError) -> AppError {
        match err {
            // The SQLSTATE and message name objects, never parameter values.
            PgError::Server(e) => {
                tracing::error!(sqlstate = %e.code, message = %e.message, "workspace database statement failed");
                // Shutdown, crash recovery, cannot connect now, read-only (over quota).
                if matches!(e.code.as_str(), "57P01" | "57P02" | "57P03" | "25006" | "53300") {
                    AppError::database_unavailable()
                } else {
                    AppError::internal("workspace database statement failed")
                }
            }
            PgError::Io(e) => {
                tracing::warn!(error = %e, "workspace database connection lost");
                AppError::database_unavailable()
            }
            PgError::Protocol(e) => {
                tracing::warn!(error = %e, "workspace database protocol error");
                AppError::database_unavailable()
            }
        }
    }

    /// Rows of one statement.
    pub async fn q(&mut self, sql: &'static str, params: &[Option<&str>]) -> AppResult<Vec<Row>> {
        self.run(sql, params).await.map_err(Self::map)
    }

    /// At most one row.
    pub async fn one(&mut self, sql: &'static str, params: &[Option<&str>]) -> AppResult<Option<Row>> {
        Ok(self.q(sql, params).await?.into_iter().next())
    }

    /// Like [`Self::q`], with a unique violation as `Err(Conflict)` inside.
    pub async fn insert(&mut self, sql: &'static str, params: &[Option<&str>]) -> AppResult<Result<Vec<Row>, Conflict>> {
        match self.run(sql, params).await {
            Ok(rows) => Ok(Ok(rows)),
            Err(PgError::Server(e)) if e.code == "23505" => Ok(Err(Conflict)),
            Err(err) => Err(Self::map(err)),
        }
    }

    pub async fn begin(&mut self) -> AppResult<()> {
        self.q("BEGIN", &[]).await.map(|_| ())
    }

    pub async fn commit(&mut self) -> AppResult<()> {
        self.q("COMMIT", &[]).await.map(|_| ())
    }

    pub async fn rollback(&mut self) {
        if self.q("ROLLBACK", &[]).await.is_err() {
            self.healthy = false;
        }
    }
}
