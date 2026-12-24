//! The control plane's own access to a Workspace DB, as the role `platform`
//! (auth.md "Workspace DB changes", billing.md "Where things are stored").
//!
//! A connection goes through a DB router's `control` listener in `trusted`
//! mode ([`crate::db::control`]) and speaks the wire protocol of
//! [`crate::db::pgwire`]. Three rules keep the hot paths short:
//!
//! - **One round trip per operation.** [`Conn::run`] sends every statement
//!   of an operation in one pipeline; outside a transaction block the server
//!   treats it as one implicit transaction. Multi-step work that must look at
//!   intermediate results uses [`Conn::begin`] / [`Conn::commit`].
//! - **Rows are JSON.** A query selects one `jsonb` column per row
//!   (`to_jsonb(t)`, `jsonb_build_object(…)`) and [`Conn::query`] decodes it
//!   with serde: timestamps are RFC 3339 whatever the session's `DateStyle`,
//!   `bigint` stays exact, and no value is parsed by hand.
//! - **Bounded connections.** At most `per_workspace` connections to one
//!   Workspace DB and `total` overall; idle ones are reused, and closed
//!   after [`IDLE_FOR`] by [`WsDb::prune`] or to make room for another
//!   workspace.
//!
//! A DB router that was replaced ends its sessions after seconds, in the
//! middle of whatever they do. [`WsDb::follow_routers`] hears of it before,
//! and its connections serve no new request.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::client::TlsStream;
use uuid::Uuid;

use crate::db::control;
use crate::db::pgwire::{PgConn, PgError, ServerError, Statement, StatementResult, TxStatus};
use crate::error::AppError;
use crate::state::AppState;

tokio::task_local! {
    /// Set for the requests of a preview environment's secret key.
    static PREVIEW_ACCOUNTS: ();
}

/// The setting [`crate::enduser::users::IN_VIEW`] reads.
pub const ACCOUNTS_SETTING: &str = "oxarium.accounts";

/// Runs `work` so that every statement of it sees only the accounts that
/// signed in at a preview: each pipeline first sets
/// [`ACCOUNTS_SETTING`] for its own transaction (no extra round trip). Set
/// once per request, before any handler runs, so no call path can forget
/// it.
pub async fn preview_accounts_only<F: std::future::Future>(work: F) -> F::Output {
    PREVIEW_ACCOUNTS.scope((), work).await
}

/// `work` with the preview view of the current request, wherever it runs
/// (a task of its own does not see the request's task-locals).
pub fn carried<F: std::future::Future>(work: F) -> impl std::future::Future<Output = F::Output> {
    let previews = previews_only();
    async move { if previews { PREVIEW_ACCOUNTS.scope((), work).await } else { work.await } }
}

fn previews_only() -> bool {
    PREVIEW_ACCOUNTS.try_with(|_| ()).is_ok()
}

const PREVIEW_VIEW: &str = "SELECT set_config('oxarium.accounts', 'preview', true)";

/// An idle connection older than this is closed.
pub const IDLE_FOR: Duration = Duration::from_secs(30);
/// How long a caller waits for a connection before `503`.
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the connections through a router that was replaced still serve. Its agent tells it to
/// stop within a good second. Until then it and the new one both take new connections, and nobody
/// knows which one did; from then on it goes on for 6 s.
pub const REPLACED_FOR: Duration = Duration::from_secs(2);
/// Rows one statement may answer (lists page with `LIMIT`, far below this).
const MAX_ROWS: usize = 10_000;
const DATABASE_NAME: &str = "postgres";

pub const UNIQUE_VIOLATION: &str = "23505";

#[derive(Debug)]
pub enum DbError {
    /// No connection: no router, the database is asleep or gone, a timeout.
    Unavailable(String),
    /// The statement failed in the database.
    Server(Box<ServerError>),
    /// A row did not have the expected shape (a bug or a schema mismatch).
    Decode(String),
}

impl DbError {
    /// The unique constraint a failed insert ran into.
    pub fn unique_violation(&self) -> Option<&str> {
        match self {
            Self::Server(e) if e.code == UNIQUE_VIOLATION => Some(e.constraint.as_deref().unwrap_or("")),
            _ => None,
        }
    }

    pub fn sqlstate(&self) -> Option<&str> {
        match self {
            Self::Server(e) => Some(&e.code),
            _ => None,
        }
    }
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(e) => write!(f, "workspace database unavailable: {e}"),
            Self::Server(e) => write!(f, "workspace database: {} ({})", e.message, e.code),
            Self::Decode(e) => write!(f, "workspace database row: {e}"),
        }
    }
}

impl From<DbError> for AppError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::Unavailable(cause) => {
                tracing::warn!(error = %cause, "workspace database unavailable");
                AppError::database_unavailable()
            }
            // Lock and statement timeouts of the role (5 s / 15 s): the
            // database is there but did not answer in time.
            DbError::Server(e) if matches!(e.code.as_str(), "55P03" | "57014" | "53300" | "57P03") => {
                tracing::warn!(sqlstate = %e.code, error = %e.message, "workspace database busy");
                AppError::database_unavailable()
            }
            other => AppError::internal(other),
        }
    }
}

pub type DbResult<T> = Result<T, DbError>;

/// A value as a text parameter.
pub trait ToParam {
    fn to_param(&self) -> Option<String>;
}

macro_rules! display_param {
    ($($t:ty),*) => {$(
        impl ToParam for $t {
            fn to_param(&self) -> Option<String> {
                Some(self.to_string())
            }
        }
    )*};
}
display_param!(i16, i32, i64, u16, u32, bool, Uuid, str, String, serde_json::Value);

impl ToParam for OffsetDateTime {
    fn to_param(&self) -> Option<String> {
        // Formatting a valid date as RFC 3339 only fails beyond year 9999.
        self.format(&Rfc3339).ok()
    }
}

impl<T: ToParam + ?Sized> ToParam for &T {
    fn to_param(&self) -> Option<String> {
        (**self).to_param()
    }
}

impl<T: ToParam> ToParam for Option<T> {
    fn to_param(&self) -> Option<String> {
        self.as_ref().and_then(ToParam::to_param)
    }
}

/// `params![a, b, c]`: the text parameters of a statement.
#[macro_export]
macro_rules! params {
    ($($value:expr),* $(,)?) => {
        vec![$($crate::wsdb::ToParam::to_param(&$value)),*]
    };
}

type Wire = PgConn<TlsStream<TcpStream>>;

/// A DB router that connections go through: one generation of its instance.
struct Via {
    generation: i64,
    /// When it was found to be replaced.
    replaced: OnceLock<Instant>,
}

impl Via {
    fn new(generation: i64) -> Arc<Self> {
        Arc::new(Self { generation, replaced: OnceLock::new() })
    }

    fn mark_replaced(&self) {
        self.replaced.get_or_init(Instant::now);
    }

    fn replaced_within(&self, time: Duration) -> bool {
        self.replaced.get().is_some_and(|at| at.elapsed() < time)
    }

    /// Whether its connections serve no new request any more.
    fn ends(&self) -> bool {
        self.replaced.get().is_some() && !self.replaced_within(REPLACED_FOR)
    }
}

struct Idle {
    wire: Wire,
    via: Arc<Via>,
    since: Instant,
    /// Its share of the instance-wide bound.
    slot: OwnedSemaphorePermit,
}

struct Pool {
    db_ref: String,
    idle: Mutex<Vec<Idle>>,
    permits: Arc<Semaphore>,
    counts: Arc<Counts>,
}

impl Pool {
    /// An idle connection for the next caller. One that its other side ended meanwhile (the
    /// database restarted) or is about to end (its router was replaced) would fail that caller: it
    /// is dropped, like one idle for too long.
    fn reuse(&self) -> Option<Idle> {
        loop {
            let mut idle = lock(&self.idle).pop()?;
            if idle.since.elapsed() < IDLE_FOR && !idle.via.ends() && idle.wire.quiet() {
                return Some(idle);
            }
        }
    }
}

/// Round trips sent and transactions that wrote, since start: the cost of
/// an operation (auth.md "Cost per operation") is the difference.
#[derive(Default)]
struct Counts {
    pipelines: AtomicU64,
    commits: AtomicU64,
    /// Connections whose cut request's answer was read away and that went
    /// back to their pool.
    settled: AtomicU64,
}

/// A statement's command tag says it wrote, or committed a transaction
/// block that may have.
fn writes(tag: &str) -> bool {
    ["INSERT", "UPDATE", "DELETE", "MERGE", "COMMIT"].iter().any(|w| tag.starts_with(w))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Critical sections are single collection operations: a poisoned lock
    // holds consistent data.
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Every pool of this replica.
pub struct WsDb {
    pools: Mutex<HashMap<String, Arc<Pool>>>,
    /// The routers in use, by instance.
    routers: Mutex<HashMap<Uuid, Arc<Via>>>,
    per_workspace: usize,
    total: Arc<Semaphore>,
    counts: Arc<Counts>,
}

impl WsDb {
    pub fn new(per_workspace: usize, total: usize) -> Self {
        Self {
            pools: Mutex::new(HashMap::new()),
            routers: Mutex::default(),
            per_workspace: per_workspace.max(1),
            total: Arc::new(Semaphore::new(total.max(1))),
            counts: Arc::default(),
        }
    }

    fn pool(&self, db_ref: &str) -> Arc<Pool> {
        let mut pools = lock(&self.pools);
        if let Some(pool) = pools.get(db_ref) {
            return pool.clone();
        }
        let pool = Arc::new(Pool {
            db_ref: db_ref.to_owned(),
            idle: Mutex::new(Vec::new()),
            permits: Arc::new(Semaphore::new(self.per_workspace)),
            counts: self.counts.clone(),
        });
        pools.insert(db_ref.to_owned(), pool.clone());
        pool
    }

    /// Takes the longest-idle connection of any pool out, so that its slot
    /// of the instance-wide bound can go to another workspace.
    fn evict_one(&self) -> Option<Idle> {
        let pools = lock(&self.pools);
        let oldest = pools
            .values()
            .filter_map(|pool| lock(&pool.idle).first().map(|idle| (idle.since, pool.clone())))
            .min_by_key(|(since, _)| *since)?;
        let mut idle = lock(&oldest.1.idle);
        (!idle.is_empty()).then(|| idle.remove(0))
    }

    /// Closes connections idle for longer than [`IDLE_FOR`] or through a
    /// replaced router, and forgets pools nobody uses (the maintenance job,
    /// once a minute).
    pub fn prune(&self) {
        let mut pools = lock(&self.pools);
        pools.retain(|_, pool| {
            let mut idle = lock(&pool.idle);
            idle.retain(|conn| conn.since.elapsed() < IDLE_FOR && !conn.via.ends());
            !idle.is_empty() || Arc::strong_count(pool) > 1
        });
    }

    /// What a connection just opened goes through. Until a replaced router has stopped to listen
    /// that may still be the old one: such a connection ends with those opened before.
    fn via(&self, router: Uuid, generation: i64) -> Arc<Via> {
        let mut routers = lock(&self.routers);
        let known = routers.entry(router).or_insert_with(|| Via::new(generation));
        if generation < known.generation {
            // It took long to open, and the router was replaced meanwhile.
            let old = Via::new(generation);
            old.mark_replaced();
            return old;
        }
        if generation > known.generation {
            known.mark_replaced();
            if known.ends() {
                *known = Via::new(generation);
            }
        }
        known.clone()
    }

    /// Looks which of the routers in use were replaced meanwhile, by a new instance or by a new
    /// generation of theirs: after every change of a node's desired state and when a router began
    /// to run, whichever replica heard of it (`fleet/hub.rs`). Without connections it asks nothing.
    pub async fn follow_routers(&self, state: &AppState) {
        let used: Vec<Uuid> = {
            let mut routers = lock(&self.routers);
            // A replaced one stays known for a while: a connection through it may just be opening.
            routers.retain(|_, via| Arc::strong_count(via) > 1 || via.replaced_within(IDLE_FOR));
            routers.iter().filter(|(_, via)| via.replaced.get().is_none()).map(|(id, _)| *id).collect()
        };
        if used.is_empty() {
            return;
        }
        match crate::repo::databases::serving_generations(&state.db, &used).await {
            Ok(placed) => {
                let placed: HashMap<Uuid, i64> = placed.into_iter().collect();
                let routers = lock(&self.routers);
                for (id, via) in used.iter().filter_map(|id| routers.get_key_value(id)) {
                    if placed.get(id).is_none_or(|serving| *serving > via.generation) {
                        via.mark_replaced();
                    }
                }
            }
            Err(err) => tracing::warn!(error = %err, "looking for replaced database routers failed"),
        }
    }

    /// Pipelines sent and transactions that wrote and ended, over every
    /// Workspace DB since start (tests count an operation's cost with them).
    /// "Wrote" is read from the command tags: a write inside the CTEs of a
    /// `WITH … SELECT` is not counted, since its tag is `SELECT n` and the
    /// protocol says nothing more; finding out would cost a query per
    /// pipeline. Tests check such a write in the rows themselves.
    pub fn counts(&self) -> (u64, u64) {
        (self.counts.pipelines.load(Ordering::Relaxed), self.counts.commits.load(Ordering::Relaxed))
    }

    /// Connections given back after their cut request's answer was read
    /// away, since start (tests).
    pub fn settled(&self) -> u64 {
        self.counts.settled.load(Ordering::Relaxed)
    }

    /// Open connections that are idle right now (tests, metrics).
    pub fn idle_connections(&self) -> usize {
        lock(&self.pools).values().map(|pool| lock(&pool.idle).len()).sum()
    }

    /// A `platform` connection to the Workspace DB `db_ref`.
    pub async fn acquire(&self, state: &AppState, db_ref: &str) -> DbResult<Conn> {
        // A Workspace DB is another server: a background pass gives its turn back first.
        crate::turns::outside();
        let pool = self.pool(db_ref);
        let waited = |what: &str| DbError::Unavailable(format!("no {what} within {ACQUIRE_TIMEOUT:?}"));
        let permit = tokio::time::timeout(ACQUIRE_TIMEOUT, pool.permits.clone().acquire_owned())
            .await
            .map_err(|_| waited("connection of this workspace"))?
            .map_err(|_| DbError::Unavailable("pool closed".into()))?;
        if let Some(idle) = pool.reuse() {
            let Idle { wire, via, slot, .. } = idle;
            return Ok(Conn { wire: Some(wire), via, slot: Some(slot), pool, permit: Some(permit) });
        }
        let slot = match self.total.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                // Dropping the evicted connection closes it and frees its slot.
                drop(self.evict_one());
                tokio::time::timeout(ACQUIRE_TIMEOUT, self.total.clone().acquire_owned())
                    .await
                    .map_err(|_| waited("free connection"))?
                    .map_err(|_| DbError::Unavailable("pool closed".into()))?
            }
        };
        let (wire, via) = tokio::time::timeout(ACQUIRE_TIMEOUT, self.open(state, db_ref))
            .await
            .map_err(|_| waited("answer from the database router"))??;
        Ok(Conn { wire: Some(wire), via, slot: Some(slot), pool, permit: Some(permit) })
    }

    async fn open(&self, state: &AppState, db_ref: &str) -> DbResult<(Wire, Arc<Via>)> {
        let role = crate::db::spec::PLATFORM_ROLE;
        let routed = control::connect_any(state, &control::trusted_preamble(db_ref, role))
            .await
            .map_err(|e| DbError::Unavailable(e.to_string()))?;
        let via = self.via(routed.router, routed.generation);
        let mut wire = PgConn::new(routed.stream);
        let user = format!("{role}.{db_ref}");
        wire.startup(&[("user", &user), ("database", DATABASE_NAME), ("application_name", "oxarium-platform")], None)
            .await
            .map_err(|e| DbError::Unavailable(e.to_string()))?;
        // The DB router gives a platform session a server connection of its own for as long as it lives, so a
        // statement named on it stays there: each is parsed and planned once, not at every call.
        wire.name_statements();
        Ok((wire, via))
    }
}

/// A checked-out connection; it returns to its pool when dropped, unless it
/// broke, was left inside a transaction (then it is closed, which rolls
/// the transaction back) or goes through a router that was replaced.
///
/// A request whose client goes away is dropped in the middle of its query,
/// and what that query answers must not reach the next request
/// ([`TxStatus::Owed`]). When the request went out whole, a task reads the
/// rest of the answer away ([`SETTLE_FOR`] at most) and then gives the
/// connection back; otherwise it is closed. Until then the connection keeps
/// its slot and its workspace's permit, so the bounds hold.
pub struct Conn {
    wire: Option<Wire>,
    via: Arc<Via>,
    slot: Option<OwnedSemaphorePermit>,
    pool: Arc<Pool>,
    permit: Option<OwnedSemaphorePermit>,
}

/// How long the rest of a cut request's answer may take to read away.
const SETTLE_FOR: Duration = Duration::from_secs(5);

impl Drop for Conn {
    fn drop(&mut self) {
        let (Some(mut wire), Some(slot)) = (self.wire.take(), self.slot.take()) else { return };
        if self.via.ends() {
            return;
        }
        let via = self.via.clone();
        if wire.tx_status == TxStatus::Idle {
            lock(&self.pool.idle).push(Idle { wire, via, since: Instant::now(), slot });
            return;
        }
        if !wire.settles() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let (pool, permit) = (self.pool.clone(), self.permit.take());
        runtime.spawn(async move {
            let settled = tokio::time::timeout(SETTLE_FOR, wire.settle()).await;
            if matches!(settled, Ok(Ok(()))) && wire.tx_status == TxStatus::Idle {
                pool.counts.settled.fetch_add(1, Ordering::Relaxed);
                lock(&pool.idle).push(Idle { wire, via, since: Instant::now(), slot });
            }
            drop(permit);
        });
    }
}

/// `sql` with its parameters, for [`Conn::run`].
pub fn statement(sql: &str, params: Vec<Option<String>>) -> Statement<'_> {
    Statement { sql, params }
}

/// Decodes the single `jsonb` column of every row.
pub fn rows<T: DeserializeOwned>(result: &StatementResult) -> DbResult<Vec<T>> {
    result
        .rows
        .iter()
        .map(|row| {
            let text = row.first().and_then(Option::as_deref).ok_or_else(|| DbError::Decode("no column".into()))?;
            serde_json::from_str(text).map_err(|e| DbError::Decode(e.to_string()))
        })
        .collect()
}

/// Rows a command changed (`INSERT 0 3`, `UPDATE 3`, `DELETE 3`).
pub fn affected(result: &StatementResult) -> u64 {
    result.command_tag.rsplit(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0)
}

impl Conn {
    /// The Workspace DB this connection belongs to.
    pub fn db_ref(&self) -> &str {
        &self.pool.db_ref
    }

    /// Runs the statements in one round trip (see the module text).
    pub async fn run(&mut self, statements: &[Statement<'_>]) -> DbResult<Vec<StatementResult>> {
        let wire = self.wire.as_mut().ok_or_else(|| DbError::Unavailable("connection closed".into()))?;
        self.pool.counts.pipelines.fetch_add(1, Ordering::Relaxed);
        // The view of a preview's key, local to this pipeline's transaction
        // (or to the open transaction block); never before a `BEGIN`,
        // `COMMIT` or `ROLLBACK` of its own.
        let control = statements.first().is_some_and(|s| matches!(s.sql, "BEGIN" | "COMMIT" | "ROLLBACK"));
        let viewed: Vec<Statement<'_>>;
        let (statements, skip) = if previews_only() && !control && !statements.is_empty() {
            viewed = std::iter::once(Statement { sql: PREVIEW_VIEW, params: Vec::new() })
                .chain(statements.iter().map(|s| Statement { sql: s.sql, params: s.params.clone() }))
                .collect();
            (viewed.as_slice(), 1)
        } else {
            (statements, 0)
        };
        match wire.pipeline(statements, MAX_ROWS).await {
            Ok(mut results) => {
                results.drain(..skip.min(results.len()));
                if wire.tx_status == TxStatus::Idle && results.iter().any(|r| writes(&r.command_tag)) {
                    self.pool.counts.commits.fetch_add(1, Ordering::Relaxed);
                }
                Ok(results)
            }
            Err(PgError::Server(e)) => Err(DbError::Server(e)),
            Err(err) => {
                // The stream is in an unknown state: never reuse it.
                self.wire = None;
                self.slot = None;
                Err(DbError::Unavailable(err.to_string()))
            }
        }
    }

    async fn single(&mut self, sql: &str, params: Vec<Option<String>>) -> DbResult<StatementResult> {
        let mut results = self.run(&[Statement { sql, params }]).await?;
        results.pop().ok_or_else(|| DbError::Decode("no result".into()))
    }

    pub async fn query<T: DeserializeOwned>(&mut self, sql: &str, params: Vec<Option<String>>) -> DbResult<Vec<T>> {
        rows(&self.single(sql, params).await?)
    }

    pub async fn query_opt<T: DeserializeOwned>(
        &mut self,
        sql: &str,
        params: Vec<Option<String>>,
    ) -> DbResult<Option<T>> {
        Ok(self.query(sql, params).await?.into_iter().next())
    }

    pub async fn query_one<T: DeserializeOwned>(&mut self, sql: &str, params: Vec<Option<String>>) -> DbResult<T> {
        self.query_opt(sql, params).await?.ok_or_else(|| DbError::Decode("no row".into()))
    }

    pub async fn execute(&mut self, sql: &str, params: Vec<Option<String>>) -> DbResult<u64> {
        Ok(affected(&self.single(sql, params).await?))
    }

    /// Opens a transaction block: later [`Conn::run`] calls belong to it
    /// until [`Conn::commit`] or [`Conn::rollback`]. A connection dropped
    /// before that is closed, which rolls back.
    pub async fn begin(&mut self) -> DbResult<()> {
        self.single("BEGIN", Vec::new()).await.map(|_| ())
    }

    pub async fn commit(&mut self) -> DbResult<()> {
        self.single("COMMIT", Vec::new()).await.map(|_| ())
    }

    pub async fn rollback(&mut self) -> DbResult<()> {
        self.single("ROLLBACK", Vec::new()).await.map(|_| ())
    }

    /// Parse messages sent on this connection, and the statements it holds
    /// named (tests count them).
    pub fn statements(&self) -> (u64, usize) {
        self.wire.as_ref().map_or((0, 0), |wire| (wire.parses(), wire.named()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_are_text_and_null() {
        let id = Uuid::nil();
        let none: Option<i64> = None;
        let params = params![7i64, "text", id, none, Some(true), serde_json::json!({ "a": 1 })];
        assert_eq!(
            params,
            vec![
                Some("7".to_owned()),
                Some("text".to_owned()),
                Some("00000000-0000-0000-0000-000000000000".to_owned()),
                None,
                Some("true".to_owned()),
                Some("{\"a\":1}".to_owned()),
            ]
        );
        let at = OffsetDateTime::from_unix_timestamp(1_800_000_000).ok();
        assert_eq!(params![at], vec![Some("2027-01-15T08:00:00Z".to_owned())]);
    }

    /// Until a replaced router has stopped to listen, nobody knows which one took a connection.
    #[test]
    fn a_connection_opened_while_a_router_is_replaced_ends_with_the_old_ones() {
        let (db, router) = (WsDb::new(1, 1), Uuid::nil());
        let first = db.via(router, 1);
        assert!(Arc::ptr_eq(&first, &db.via(router, 1)));
        assert!(first.replaced.get().is_none());

        assert!(Arc::ptr_eq(&first, &db.via(router, 2)), "the second one runs, the first may still listen");
        assert!(first.replaced.get().is_some() && !first.ends());

        let ended = Via { generation: 1, replaced: OnceLock::from(Instant::now() - REPLACED_FOR) };
        lock(&db.routers).insert(router, Arc::new(ended));
        let second = db.via(router, 2);
        assert!(second.generation == 2 && Arc::ptr_eq(&second, &db.via(router, 2)));

        let late = db.via(router, 1);
        assert!(late.replaced.get().is_some(), "dialled before the second one ran");
        assert!(second.replaced.get().is_none());
    }

    #[test]
    fn rows_decode_json_and_command_tags_count() {
        #[derive(serde::Deserialize, PartialEq, Debug)]
        struct Row {
            n: i64,
            #[serde(with = "time::serde::rfc3339")]
            at: OffsetDateTime,
        }
        let result = StatementResult {
            rows: vec![vec![Some(r#"{"n": 9007199254740993, "at": "2026-12-13T00:40:00.123456+00:00"}"#.to_owned())]],
            command_tag: "UPDATE 3".to_owned(),
            ..StatementResult::default()
        };
        let decoded: Vec<Row> = rows(&result).unwrap_or_default();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].n, 9_007_199_254_740_993, "bigint beyond 2^53 stays exact");
        assert_eq!(decoded[0].at.unix_timestamp(), 1_797_122_400);
        assert_eq!(affected(&result), 3);
        assert!(rows::<Row>(&StatementResult { rows: vec![vec![None]], ..StatementResult::default() }).is_err());
    }
}
