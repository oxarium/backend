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
//!   `bigint` stays exact, and no value is parsed by hand. The statements of
//!   every sign-in, refresh and `getUser` ask for plain columns instead
//!   ([`columns!`]): building the JSON of one user costs Postgres several
//!   times what finding it does.
//! - **Bounded connections.** At most `per_workspace` connections to one
//!   Workspace DB and `total` overall; idle ones are reused, and closed
//!   after [`IDLE_FOR`] by [`WsDb::prune`] or to make room for another
//!   workspace.
//!
//! A request waits for an answer until its deadline, background work for a
//! limited time ([`answered_within`]).
//!
//! A DB router that was replaced ends its sessions after seconds, in the
//! middle of whatever they do. [`WsDb::follow_routers`] hears of it before,
//! and its connections serve no new request.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::task::Poll;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde_json::value::RawValue;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::client::TlsStream;
use uuid::Uuid;

use crate::db::control;
use crate::db::pgwire::{PgConn, PgError, ServerError, Statement, StatementResult, TakeRow, TxStatus};
use crate::error::{AppError, ErrorCode};
use crate::one_each::{self, Held};
use crate::reach::{self, Noted, Reason};
use crate::state::AppState;

tokio::task_local! {
    /// Set for the requests of a preview environment's secret key.
    static PREVIEW_ACCOUNTS: ();
    /// Set for background work ([`answered_within`]).
    static PATIENCE: Patience;
}

/// How long background work waits for one answer. A database that works has given up on a statement
/// long before (the role's `statement_timeout`).
pub const ANSWER_WITHIN: Duration = Duration::from_secs(60);

struct Patience {
    within: Duration,
    /// An answer did not come in time.
    over: Cell<bool>,
}

/// `work`, as long as every answer it waits for comes `within` that time. When one does not, its
/// connection is closed and the work ends there, whatever it would do next: `None`.
pub async fn answered_within<F: std::future::Future>(within: Duration, work: F) -> Option<F::Output> {
    let answered = async {
        let mut work = std::pin::pin!(work);
        std::future::poll_fn(|cx| match work.as_mut().poll(cx) {
            Poll::Ready(done) => Poll::Ready(Some(done)),
            Poll::Pending if PATIENCE.with(|patience| patience.over.get()) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        })
        .await
    };
    PATIENCE.scope(Patience { within, over: Cell::new(false) }, answered).await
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
            // Its disk is full (the agent makes it read-only a little before that): its state, and no fault of the
            // statement. It takes changes again when there is room.
            DbError::Server(e) if matches!(e.code.as_str(), "25006" | "53100") => {
                tracing::warn!(sqlstate = %e.code, error = %e.message, "workspace database takes no changes");
                AppError::database_unavailable()
                    .with_detail("The workspace database is read-only because its disk is full.")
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
    /// Whether it answers, as this replica wrote it down.
    noted: Arc<Noted>,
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
            noted: Arc::default(),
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
        let one = one_each::Pool::Workspace(Arc::as_ptr(&pool).addr());
        one_each::asks(one);
        let waited = |what: &str| DbError::Unavailable(format!("no {what} within {ACQUIRE_TIMEOUT:?}"));
        let permit = tokio::time::timeout(ACQUIRE_TIMEOUT, pool.permits.clone().acquire_owned())
            .await
            .map_err(|_| waited("connection of this workspace"))?
            .map_err(|_| DbError::Unavailable("pool closed".into()))?;
        if let Some(idle) = pool.reuse() {
            let Idle { wire, via, slot, .. } = idle;
            reach::answers(state, db_ref, &pool.noted, false);
            let held = Held::new(one);
            return Ok(Conn {
                wire: Some(wire),
                via,
                slot: Some(slot),
                pool,
                permit: Some(permit),
                settles: true,
                _held: held,
            });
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
        match self.open(state, db_ref).await {
            Ok((wire, via)) => {
                reach::answers(state, db_ref, &pool.noted, false);
                let held = Held::new(one);
                Ok(Conn {
                    wire: Some(wire),
                    via,
                    slot: Some(slot),
                    pool,
                    permit: Some(permit),
                    settles: true,
                    _held: held,
                })
            }
            Err((err, reason)) => {
                if let Some(reason) = reason {
                    reach::silent(state, db_ref, &pool.noted, reason);
                }
                Err(err)
            }
        }
    }

    /// A new connection, or why the Workspace DB is out of reach. No reason: the error is not
    /// about it (the platform's own database did not say where the routers are).
    async fn open(&self, state: &AppState, db_ref: &str) -> Result<(Wire, Arc<Via>), (DbError, Option<Reason>)> {
        let until = tokio::time::Instant::now() + ACQUIRE_TIMEOUT;
        let late = |reason| {
            (
                DbError::Unavailable(format!("no answer from the database router within {ACQUIRE_TIMEOUT:?}")),
                Some(reason),
            )
        };
        let role = crate::db::spec::PLATFORM_ROLE;
        let preamble = control::trusted_preamble(db_ref, role);
        let routed = tokio::time::timeout_at(until, control::connect_any(state, &preamble))
            .await
            .map_err(|_| late(Reason::Router))?
            .map_err(|e| {
                let reason = (e.code() == ErrorCode::DatabaseNotReady).then_some(Reason::Router);
                (DbError::Unavailable(e.to_string()), reason)
            })?;
        let via = self.via(routed.router, routed.generation);
        let mut wire = PgConn::new(routed.stream);
        let user = format!("{role}.{db_ref}");
        let params = [("user", user.as_str()), ("database", DATABASE_NAME), ("application_name", "oxarium-platform")];
        tokio::time::timeout_at(until, wire.startup(&params, None))
            .await
            .map_err(|_| late(Reason::Database))?
            .map_err(|e| (DbError::Unavailable(e.to_string()), Some(Reason::of(&e))))?;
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
/// connection back; otherwise it is closed, and so is every one after
/// [`Conn::close_when_cut`]. Until then the connection keeps its slot and its
/// workspace's permit, so the bounds hold.
pub struct Conn {
    wire: Option<Wire>,
    via: Arc<Via>,
    slot: Option<OwnedSemaphorePermit>,
    pool: Arc<Pool>,
    permit: Option<OwnedSemaphorePermit>,
    /// The rest of a cut request's answer is read away.
    settles: bool,
    _held: Held,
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
        if !self.settles || !wire.settles() {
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

/// A row of plain columns, read from the left in the order of the select list ([`columns!`]).
pub struct Row {
    columns: std::vec::IntoIter<Option<String>>,
    read: usize,
}

impl Row {
    fn new(columns: Vec<Option<String>>) -> Self {
        Self { columns: columns.into_iter(), read: 0 }
    }

    pub fn get<T: FromRow>(&mut self) -> DbResult<T> {
        T::from_row(self)
    }

    /// The whole row as one `T`: a column that nothing read is an error too.
    fn all<T: FromRow>(mut self) -> DbResult<T> {
        let value = self.get()?;
        match self.columns.len() {
            0 => Ok(value),
            more => Err(DbError::Decode(format!("{more} columns too many"))),
        }
    }

    fn column(&mut self) -> DbResult<Option<String>> {
        self.read += 1;
        self.columns.next().ok_or_else(|| DbError::Decode(format!("no column {}", self.read)))
    }
}

/// What the next columns of a row hold: one of them ([`FromColumn`]), or one for each field ([`columns!`]).
pub trait FromRow: Sized {
    fn from_row(row: &mut Row) -> DbResult<Self>;
}

/// A value of one column, from its text; `None`: it is not one.
pub trait FromColumn: Sized {
    fn from_column(text: Option<String>) -> Option<Self>;
}

impl<T: FromColumn> FromRow for T {
    fn from_row(row: &mut Row) -> DbResult<Self> {
        let text = row.column()?;
        T::from_column(text).ok_or_else(|| DbError::Decode(format!("column {}", row.read)))
    }
}

impl<T: FromColumn> FromColumn for Option<T> {
    fn from_column(text: Option<String>) -> Option<Self> {
        match text {
            Some(text) => T::from_column(Some(text)).map(Some),
            None => Some(None),
        }
    }
}

impl FromColumn for String {
    fn from_column(text: Option<String>) -> Option<Self> {
        text
    }
}

impl FromColumn for bool {
    fn from_column(text: Option<String>) -> Option<Self> {
        match text?.as_str() {
            "t" => Some(true),
            "f" => Some(false),
            _ => None,
        }
    }
}

impl FromColumn for Uuid {
    fn from_column(text: Option<String>) -> Option<Self> {
        Uuid::try_parse(&text?).ok()
    }
}

impl FromColumn for f64 {
    fn from_column(text: Option<String>) -> Option<Self> {
        text?.parse().ok()
    }
}

impl FromColumn for u64 {
    fn from_column(text: Option<String>) -> Option<Self> {
        text?.parse().ok()
    }
}

impl FromColumn for i64 {
    fn from_column(text: Option<String>) -> Option<Self> {
        text?.parse().ok()
    }
}

impl FromColumn for Box<RawValue> {
    fn from_column(text: Option<String>) -> Option<Self> {
        RawValue::from_string(text?).ok()
    }
}

/// A `json` or `jsonb` column, decoded.
pub struct Json<T>(pub T);

impl<T: DeserializeOwned> FromColumn for Json<T> {
    fn from_column(text: Option<String>) -> Option<Self> {
        serde_json::from_str(&text?).ok().map(Json)
    }
}

/// The column for the time `sql` ([`OffsetDateTime`] reads it): its seconds since 1970, because the
/// text of a `timestamptz` follows the session's `DateStyle` and `TimeZone`, which a workspace may set.
pub fn epoch(sql: &str) -> String {
    format!("extract(epoch FROM {sql})")
}

/// `infinity` (a ban without an end) as a time that every client can read: 9999-12-31T23:59:59Z.
const NEVER_S: i64 = 253_402_300_799;

impl FromColumn for OffsetDateTime {
    fn from_column(text: Option<String>) -> Option<Self> {
        let text = text?;
        if text == "Infinity" {
            return OffsetDateTime::from_unix_timestamp(NEVER_S).ok();
        }
        let (sign, text) = text.strip_prefix('-').map_or((1, text.as_str()), |text| (-1, text));
        let (seconds, fraction) = text.split_once('.').unwrap_or((text, "0"));
        let digits =
            |text: &str| if text.bytes().all(|b| b.is_ascii_digit()) { text.parse::<i64>().ok() } else { None };
        let nanos = digits(fraction)? * 10_i64.pow(9_u32.checked_sub(u32::try_from(fraction.len()).ok()?)?);
        let nanos = i128::from(digits(seconds)?) * 1_000_000_000 + i128::from(nanos);
        OffsetDateTime::from_unix_timestamp_nanos(sign * nanos).ok()
    }
}

/// The first row of a statement that answers columns, if it has one.
pub fn first<T: FromRow>(result: Option<StatementResult>) -> DbResult<Option<T>> {
    result.and_then(|result| result.rows.into_iter().next()).map(|columns| Row::new(columns).all()).transpose()
}

/// A struct read from the columns of a row. Each field stands beside the SQL it comes from, an
/// expression or, for a struct of this kind, its `select(…)`; the select list and the reading are
/// made from that one list, so that they cannot differ.
#[macro_export]
macro_rules! columns {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident($($arg:ident: $arg_type:ty),*) {
            $($(#[$field_meta:meta])* $field_vis:vis $field:ident: $type:ty = $sql:expr,)*
        }
    ) => {
        $(#[$meta])*
        $vis struct $name {
            $($(#[$field_meta])* $field_vis $field: $type,)*
        }

        impl $name {
            /// Its part of a select list.
            $vis fn select($($arg: $arg_type),*) -> String {
                [$(String::from($sql)),*].join(", ")
            }
        }

        impl $crate::wsdb::FromRow for $name {
            fn from_row(row: &mut $crate::wsdb::Row) -> $crate::wsdb::DbResult<Self> {
                Ok(Self { $($field: row.get()?,)* })
            }
        }
    };
}

impl Conn {
    /// The Workspace DB this connection belongs to.
    pub fn db_ref(&self) -> &str {
        &self.pool.db_ref
    }

    /// Gives the connection back, as its drop does, while something else takes its time. Whoever goes on afterwards
    /// puts another one in its place.
    pub fn give_back(&mut self) {
        let (via, pool) = (self.via.clone(), self.pool.clone());
        let gone = Self { wire: None, via, slot: None, pool, permit: None, settles: true, _held: Held::default() };
        drop(std::mem::replace(self, gone));
    }

    /// Notes once that this database answers ([`crate::reach`]). A background pass does, so that a
    /// request pays nothing for it.
    pub fn answers(&self, state: &AppState) {
        reach::answers(state, &self.pool.db_ref, &self.pool.noted, true);
    }

    /// From now on, dropped in the middle of a statement, this connection is closed at once: for a
    /// caller who goes because the answer takes too long. Nobody waits for it any more.
    pub fn close_when_cut(&mut self) {
        self.settles = false;
    }

    /// Runs the statements in one round trip (see the module text).
    pub async fn run(&mut self, statements: &[Statement<'_>]) -> DbResult<Vec<StatementResult>> {
        self.run_into(statements, None).await
    }

    /// [`Conn::run`], with the rows of the last statement given to `each` one by one as they arrive:
    /// they are never held together and are in no result. The first error of `each`, or of a row that
    /// is no `T`, is the answer once the rest has been read.
    pub async fn run_each<T: FromRow>(
        &mut self,
        statements: &[Statement<'_>],
        mut each: impl FnMut(T) -> DbResult<()> + Send,
    ) -> DbResult<Vec<StatementResult>> {
        let mut read = Ok(());
        let mut take = |columns| {
            if read.is_ok() {
                read = Row::new(columns).all().and_then(&mut each);
            }
        };
        let results = self.run_into(statements, Some(&mut take)).await?;
        read.map(|()| results)
    }

    async fn run_into(
        &mut self,
        statements: &[Statement<'_>],
        last: Option<&mut TakeRow<'_>>,
    ) -> DbResult<Vec<StatementResult>> {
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
        let within = PATIENCE.try_with(|patience| patience.within).ok();
        let answer = {
            let answer = std::pin::pin!(wire.pipeline_into(statements, MAX_ROWS, last));
            match within {
                None => Some(answer.await),
                Some(within) => tokio::time::timeout(within, answer).await.ok(),
            }
        };
        let Some(answer) = answer else {
            self.wire = None;
            self.slot = None;
            PATIENCE.with(|patience| patience.over.set(true));
            // The work ends here: [`answered_within`] drops it.
            return std::future::pending().await;
        };
        match answer {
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

    /// The first row of a query that answers columns ([`columns!`]).
    pub async fn row<T: FromRow>(&mut self, sql: &str, params: Vec<Option<String>>) -> DbResult<Option<T>> {
        first(Some(self.single(sql, params).await?))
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

    /// What the database's state causes is worth another try; anything else is a fault of ours.
    #[test]
    fn the_databases_state_is_no_fault_of_ours() {
        let answer = |code: &str| {
            let error = ServerError { code: code.to_owned(), ..ServerError::default() };
            AppError::from(DbError::Server(Box::new(error))).code()
        };
        for code in ["55P03", "57014", "53300", "57P03", "25006", "53100"] {
            assert_eq!(answer(code), ErrorCode::DatabaseUnavailable, "{code}");
        }
        for code in ["42601", "23505", "25P02"] {
            assert_eq!(answer(code), ErrorCode::Internal, "{code}");
        }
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

    crate::columns! {
        struct Home(of: &str) {
            city: Option<String> = format!("{of}.city"),
            since: OffsetDateTime = epoch(&format!("{of}.since")),
        }
    }
    crate::columns! {
        struct Person() {
            id: Uuid = "p.id",
            there: bool = "p.there",
            home: Home = Home::select("h"),
            tags: Json<Vec<String>> = "p.tags",
        }
    }

    #[test]
    fn a_row_of_columns_is_read_in_the_order_it_was_asked_for() {
        assert_eq!(Person::select(), "p.id, p.there, h.city, extract(epoch FROM h.since), p.tags");
        let row = |columns: &[Option<&str>]| {
            let rows = vec![columns.iter().map(|column| column.map(str::to_owned)).collect()];
            first::<Person>(Some(StatementResult { rows, ..StatementResult::default() }))
        };
        let id = "0198c0de-0000-7000-8000-000000000001";
        let whole = [Some(id), Some("t"), None, Some("1797122400.123456"), Some(r#"["a", "b"]"#)];
        let person = row(&whole).unwrap_or_default().expect("a person");
        assert_eq!((person.id.to_string().as_str(), person.there, person.home.city), (id, true, None));
        assert_eq!(person.home.since.unix_timestamp_nanos(), 1_797_122_400_123_456_000);
        assert_eq!(person.tags.0, ["a", "b"]);

        assert!(first::<Person>(Some(StatementResult::default())).is_ok_and(|none| none.is_none()));
        assert!(first::<Person>(None).is_ok_and(|none| none.is_none()));
        for (at, wrong) in [(0, None), (0, Some("no id")), (1, Some("true")), (3, None), (4, Some("[1]"))] {
            let mut columns = whole;
            columns[at] = wrong;
            assert!(row(&columns).is_err(), "column {at}: {wrong:?}");
        }
        assert!(row(&whole[..4]).is_err(), "a column is missing");
        assert!(row(&[&whole[..], &[None]].concat()).is_err(), "a column too many");
    }

    #[test]
    fn a_time_is_read_from_its_seconds() {
        let read = |text: &str| OffsetDateTime::from_column(Some(text.to_owned()));
        let nanos = |text: &str| read(text).map(OffsetDateTime::unix_timestamp_nanos);
        assert_eq!(nanos("0"), Some(0));
        assert_eq!(nanos("1797122400.000001"), Some(1_797_122_400_000_001_000));
        assert_eq!(nanos("1797122400.5"), Some(1_797_122_400_500_000_000));
        assert_eq!(nanos("-1.500000"), Some(-1_500_000_000));
        let forever = read("Infinity").and_then(|at| at.format(&Rfc3339).ok());
        assert_eq!(forever.as_deref(), Some("9999-12-31T23:59:59Z"));
        for wrong in ["", "-Infinity", "NaN", "2026-12-25", "1.0000000001", "--1", "1.-5", "+1.+5", "99999999999999999"]
        {
            assert_eq!(nanos(wrong), None, "{wrong:?}");
        }
        assert!(OffsetDateTime::from_column(None).is_none());
    }
}
