//! One request on a pool's connection, with what may be tried again (`docs/data-api.md` "How a
//! request runs"):
//!
//! - **A farewell or EOF on an idle connection** (the pool's look): nothing was sent, so any
//!   request, a write too, takes another connection.
//! - **The connection broke after the request was sent:** a read is sent once more on another
//!   connection; a write may have committed, so it is not ([`Failure::Lost`]), and the answer is a
//!   `503` that says so and does not ask for the same again.
//! - **A prepared statement went bad:** nothing committed, and the request is sent once more. After DDL
//!   (`0A000`) the connection's statements are dropped on both sides and it goes on. One whose statement is
//!   gone (`26000`: some function's SQL dropped it) is closed and the request takes another.
//! - **The deadline:** the query is cancelled from outside (a function can raise its own
//!   `statement_timeout`), and the connection is closed, never handed on after a cancel. What it
//!   answers within [`CANCEL_GRACE`] counts: a commit that has begun is not cancelled. A write
//!   that does not answer by then may still commit ([`Failure::Lost`]).
//! - **Far more rows than an answer may have:** a read is cancelled in the same way ([`Outcome::left`]).

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;

use crate::budget::Room;
use crate::conn::{ConnError, Outcome, Reads};
use crate::pipeline::{Read, Settings, Statement};
use crate::pool::{Dial, Lease, Pool};
use crate::statements::goes_bad;

/// How long a cancelled query may take to end.
pub const CANCEL_GRACE: Duration = Duration::from_secs(1);
/// `query_canceled`
const CANCELLED: &str = "57014";
/// `invalid_sql_statement_name`: a prepared statement is gone.
const GONE: &str = "26000";

/// Asks for a running query to be cancelled: the connection's key (`BackendKeyData`), sent to where
/// the connection goes.
pub trait Cancel: Send + Sync {
    fn cancel(&self, key: Bytes, origin: Option<SocketAddr>) -> impl Future<Output = ()> + Send;
}

pub struct Request<'a> {
    pub settings: Settings<'a>,
    pub sql: &'a str,
    pub types: &'a [u32],
    pub params: &'a [Option<&'a [u8]>],
    /// It may change data (`settings.read_only` is off): never sent twice.
    pub write: bool,
    /// The longest it waits for a connection (then `503`).
    pub queue: Instant,
    pub deadline: Instant,
    /// Where the rows are charged as they arrive, and how many there may be (none: tests).
    pub rows: Option<Room<'a>>,
}

/// What came back, and what the caller does with the schema cache.
#[derive(Debug)]
pub struct Ran {
    pub outcome: Outcome,
    /// What a new connection read from `_platform.data_api_version()`: compare with the cache's.
    pub version: Option<Bytes>,
}

#[derive(Debug)]
pub enum Failure {
    /// No connection could be had (the router, the database): nothing ran. `503`.
    Unavailable(ConnError),
    /// It was sent, a read twice, and the connection broke before the answer: a write may have
    /// committed. `503`.
    Lost(ConnError),
    /// The deadline passed and the query was cancelled: it has changed nothing.
    Deadline,
}

/// Runs a request. The pool's place is held until it returns.
pub async fn run<D: Dial, C: Cancel>(pool: &Pool<D>, cancel: &C, req: &Request<'_>) -> Result<Ran, Failure> {
    run_for(pool, cancel, req, std::future::pending()).await
}

/// The same for somebody who may go away ([`Pool::get_for`]): a request that still waits for its
/// connection then is given up, one that has it runs to its end.
pub async fn run_for<D: Dial, C: Cancel>(
    pool: &Pool<D>,
    cancel: &C,
    req: &Request<'_>,
    gone: impl Future<Output = ()>,
) -> Result<Ran, Failure> {
    let mut resent_read = false;
    let mut resent_bad = false;
    let mut version = None;
    // Waiting for a place is bounded by the queue; a second try only by the deadline.
    let mut lease = get(pool, req.queue.min(req.deadline), gone).await?;
    // The rows wait for room as long as the queue left of it.
    let left = req.queue.saturating_duration_since(Instant::now());
    let rows = req.rows.map(|room| Room { wait: room.wait.min(left), ..room });
    loop {
        if lease.version.is_some() {
            version = lease.version.take();
        }
        let sent = exchange(&mut lease, cancel, req, rows).await;
        match sent {
            Ok((outcome, close_skipped)) => {
                // Later than this the same codes are the statement's own errors.
                let code = outcome.answered.as_ref().err().filter(|_| !outcome.bound).map(|e| &*e.code);
                let bad = !resent_bad && code.is_some_and(goes_bad);
                let mut keep = outcome.clean && code != Some(GONE);
                if keep && (bad || close_skipped) {
                    keep = resync(&mut lease).await;
                }
                if bad {
                    // Nothing committed: once more, on this connection or another.
                    resent_bad = true;
                    if !keep {
                        drop(lease);
                        lease = get(pool, req.deadline, std::future::pending()).await?;
                    }
                    continue;
                }
                if keep {
                    pool.put(lease);
                }
                return Ok(Ran { outcome, version });
            }
            Err(Sent::Deadline) => return Err(Failure::Deadline),
            Err(Sent::Broken(e)) => {
                drop(lease);
                if req.write || resent_read {
                    return Err(Failure::Lost(e));
                }
                resent_read = true;
                lease = get(pool, req.deadline, std::future::pending()).await?;
            }
        }
    }
}

/// Many reads in one go ([`crate::conn::Conn::reads`]), and the version that a new connection read. When the connection
/// breaks they are sent once more. At `by` they are given up.
pub async fn reads<D: Dial, C: Cancel>(
    pool: &Pool<D>,
    cancel: &C,
    reads: &[Read<'_>],
    room: Room<'_>,
    by: Instant,
) -> Result<(Reads, Option<Bytes>), Failure> {
    let mut version = None;
    let mut again = false;
    loop {
        let mut lease = get(pool, by, std::future::pending()).await?;
        version = lease.version.take().or(version);
        let (key, origin) = (lease.pooled.conn.cancel_key.clone(), lease.pooled.conn.origin);
        match tokio::time::timeout_at(by, lease.pooled.conn.reads(reads, room)).await {
            Ok(Ok(came)) => {
                if came.clean {
                    pool.put(lease);
                }
                return Ok((came, version));
            }
            Ok(Err(e)) if again => return Err(Failure::Lost(e)),
            Ok(Err(_)) => again = true,
            Err(_) => {
                if let Some(key) = key {
                    cancel.cancel(key, origin).await;
                }
                return Err(Failure::Deadline);
            }
        }
    }
}

/// Drops every statement of the connection on both sides, its own too; `false` if the connection cannot
/// serve on.
async fn resync<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(lease: &mut Lease<S>) -> bool {
    match lease.pooled.conn.query_value("DEALLOCATE ALL").await {
        Ok(Ok(_)) => {
            lease.pooled.conn.own.prepared = false;
            lease.pooled.prepared.forget();
            true
        }
        _ => false,
    }
}

async fn get<D: Dial>(
    pool: &Pool<D>,
    deadline: Instant,
    gone: impl Future<Output = ()>,
) -> Result<Lease<D::Stream>, Failure> {
    match tokio::time::timeout_at(deadline, pool.get_for(gone)).await {
        Ok(Ok(lease)) => Ok(lease),
        Ok(Err(e)) => Err(Failure::Unavailable(e)),
        Err(_) => Err(Failure::Unavailable(ConnError::Timeout)),
    }
}

enum Sent {
    Broken(ConnError),
    Deadline,
}

/// The exchange, and whether the `Close` that made room was skipped (an error before it): then the
/// statement it named is still prepared on the server.
async fn exchange<S, C>(
    lease: &mut Lease<S>,
    cancel: &C,
    req: &Request<'_>,
    rows: Option<Room<'_>>,
) -> Result<(Outcome, bool), Sent>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    C: Cancel,
{
    let pooled = &mut lease.pooled;
    let used = pooled.prepared.take(req.sql, req.types);
    let statement = Statement {
        name: &used.name,
        sql: req.sql,
        types: req.types,
        prepare: used.prepare,
        close: used.close.as_deref(),
    };
    let (key, origin) = (pooled.conn.cancel_key.clone(), pooled.conn.origin);
    let mut late = false;
    let result = {
        let fut = pooled.conn.exchange_charged(&req.settings, &statement, req.params, rows);
        tokio::pin!(fut);
        tokio::select! {
            r = &mut fut => Some(r),
            () = tokio::time::sleep_until(req.deadline) => {
                late = true;
                if let Some(key) = &key {
                    cancel.cancel(key.clone(), origin).await;
                }
                tokio::time::timeout(CANCEL_GRACE, &mut fut).await.ok()
            }
        }
    };
    match result {
        None if req.write => Err(Sent::Broken(ConnError::Timeout)),
        Some(Err(e)) if req.write || !late => Err(Sent::Broken(e)),
        None | Some(Err(_)) => Err(Sent::Deadline),
        Some(Ok(outcome)) if late && outcome.answered.as_ref().is_err_and(|e| e.code == CANCELLED) => {
            Err(Sent::Deadline)
        }
        Some(Ok(mut outcome)) => {
            // The cancel may still be on its way: whoever had the connection next would get it.
            outcome.clean &= !late;
            if outcome.left
                && let Some(key) = key
            {
                cancel.cancel(key, origin).await;
            }
            if used.prepare && !outcome.parsed {
                lease.pooled.prepared.failed(req.sql, req.types);
            }
            let close_skipped = used.close.is_some() && !outcome.closed;
            Ok((outcome, close_skipped))
        }
    }
}
