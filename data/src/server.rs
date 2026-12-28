//! The HTTP side: a request from an HTTP router to an answer (`docs/data-api.md`).
//!
//! `/rest/v1/<relation>` and `/rest/v1/rpc/<function>` (and both under `/preview/<name>`): the address
//! and path pick the database from the snapshot, the keys and the token pick the role, the schema
//! cache of that database and role resolves the names, the plan is run on a pool's connection, and its
//! rows are the answer.
//!
//! Errors have PostgREST's shape (`code`, `message`, `details`, `hint`). A closed object answers
//! exactly as a missing one: the cache of `anon` and `authenticated` holds open objects only.
//!
//! What is below `/realtime/v1` goes to [`crate::realtime`].

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hyper::header::{HeaderMap, HeaderValue};
use hyper::http::request::Parts;
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode};
use serde_json::{Value, json};
use tokio::time::Instant;

use self::database::Database;
use crate::budget::{self, BodyError, Budget, Charge, Charged, Ledger, Patience, Payload, SMALL, Timed, UNREAD};
use crate::cache::{self, Cache, LoadError};
use crate::conn::Dropped;
use crate::errors::{Told, told};
use crate::parse::{Limits, parse_query};
use crate::plan::{
    ArgValue, Call, Conflict, Count, Expected, Plan, PlanError, PlanLimits, Read, Role, Shape, Write, WriteKind,
    plan_call, plan_read, plan_write,
};
use crate::pool::{Dial, Pool, Room};
use crate::prefer::Preferences;
use crate::realtime::{self, Realtime};
use crate::report::Report;
use crate::revocations::Revocations;
use crate::run::{Cancel, Failure, Request as RunRequest, run_for};
use crate::schema::Schema;
use crate::snapshot::{Routes, Served};
use crate::token::{Caller, Presented, Refused, resolve};
use crate::wire::{ServerError, data_row};

mod database;

/// The longest a statement may run, whatever a project sets or a function sets for itself.
pub const DEADLINE_MS: u64 = 60_000;
/// The external cancel comes this long after the statement timeout (Postgres ends it first).
const CANCEL_AFTER: Duration = Duration::from_millis(250);
/// How long a request waits before `503`, all its waits together: for room, for its turn, for a connection.
pub const QUEUE_WAIT: Duration = Duration::from_secs(2);
/// How long loading a schema cache may take.
const LOAD_WITHIN: Duration = Duration::from_secs(10);
/// How long a write's body may take to arrive.
const BODY_WITHIN: Duration = Duration::from_secs(10);
/// Rows that find no room are given up this long before the statement's time is over: the rest of
/// them is still read, and the answer is `503` and not a timeout.
const ROOM_BEFORE_DEADLINE: Duration = Duration::from_millis(300);
/// Requests of one project at a time, waiting for a connection or for their client included: of the
/// 1,024 connections of the process some are left for the others, however many one project opens.
const PLACES: usize = 640;
/// How long the rest of a refused body is read and dropped, so that the answer arrives.
const DRAIN_WITHIN: Duration = Duration::from_secs(2);
/// A database found not set up for the API is looked at again after this long.
const SETUP_AGAIN: Duration = Duration::from_secs(5);
/// One whose schemas are too large after this long: looking costs it the whole answer.
const TOO_LARGE_AGAIN: Duration = Duration::from_secs(30);
/// What a request takes for its statement, parameters and settings without being charged for it: more than an
/// ordinary one has.
const PLANNED_FREE: usize = 8 << 10;
/// Connections per database, both logins together, when the snapshot carries no `pool_data`.
pub const POOL_DATA: usize = 6;
/// The largest answer.
pub const ANSWER_MAX: usize = 8 << 20;

/// Which of the two logins a pool uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Login {
    /// `authenticator`: `anon` and `authenticated`.
    Authenticator,
    /// `oxa_service`: `service_role`.
    Service,
}

impl Login {
    pub fn name(self) -> &'static str {
        match self {
            Self::Authenticator => "authenticator",
            Self::Service => "oxa_service",
        }
    }
}

/// What opens the connections of a database (through the DB routers in the service).
pub trait Connect: Send + Sync + 'static {
    type D: Dial;
    type C: Cancel + 'static;
    fn dialer(&self, db_ref: &str, login: Login) -> Self::D;
    /// Shared: a request's task holds it while the request runs.
    fn canceller(&self) -> Arc<Self::C>;
}

struct Db<D: Dial> {
    /// The project's share of the budget of bytes.
    bytes: Arc<tokio::sync::Semaphore>,
    /// Its requests under way ([`PLACES`]).
    places: Arc<tokio::sync::Semaphore>,
    /// Whose turn it is to write a long statement ([`crate::plan::long`]).
    turn: tokio::sync::Semaphore,
    /// `pool_data`: the cap of both pools together.
    size: usize,
    user: Arc<Pool<D>>,
    service: Arc<Pool<D>>,
    cache: RwLock<Option<Loaded>>,
    loading: Arc<tokio::sync::Mutex<()>>,
    /// Goes up when a new connection reads another version and when `NOTIFY pgrst` comes: a schema cache that
    /// was loaded before is an old one.
    mark: AtomicU64,
    /// The database cannot be served (`LoadError::Setup`): when it was seen, and why. Requests answer
    /// `503` for a while ([`look_again`]), without a catalogue read each.
    unset: Mutex<Option<(Instant, &'static str)>>,
    /// When a load of the schema cache failed last, for a reason that may be gone the next time.
    failed: Mutex<Option<Instant>>,
}

/// A schema cache, the schemas it was loaded for, and [`Db::mark`] when its load began.
struct Loaded {
    cache: Arc<Cache>,
    schemas: Vec<String>,
    mark: u64,
}

impl<D: Dial> Db<D> {
    /// The schema cache, unless it is an old one or of other schemas.
    fn current(&self, schemas: &[String]) -> Option<Arc<Cache>> {
        let mark = self.mark.load(Ordering::Acquire);
        read(&self.cache).as_ref().filter(|l| l.mark == mark && l.schemas == schemas).map(|l| l.cache.clone())
    }
}

/// Loads the schema cache of a project, and keeps it or what stands against it.
async fn load<D: Dial, C: Cancel>(
    db: Arc<Db<D>>,
    db_ref: String,
    schemas: Vec<String>,
    cancel: Arc<C>,
    budget: Arc<Budget>,
    report: Arc<Report>,
) -> Result<Arc<Cache>, LoadError> {
    let mark = db.mark.load(Ordering::Acquire);
    // An old one serves nobody any more: it is not kept beside the new one.
    *db.cache.write().unwrap_or_else(PoisonError::into_inner) = None;
    let room = budget::Room {
        budget: &budget,
        project: &db.bytes,
        wait: QUEUE_WAIT,
        by: Instant::now() + LOAD_WITHIN,
        max: cache::ANSWER_MAX,
    };
    match cache::load(&db.user, &*cancel, &schemas, room).await {
        Ok(loaded) => {
            let loaded = Arc::new(loaded);
            *db.unset.lock().unwrap_or_else(PoisonError::into_inner) = None;
            report.cleared(&db_ref);
            *db.cache.write().unwrap_or_else(PoisonError::into_inner) =
                Some(Loaded { cache: loaded.clone(), schemas, mark });
            Ok(loaded)
        }
        Err(LoadError::Setup(code)) => {
            tracing::warn!(db = db_ref, error = code, "the database cannot be served by the Data API");
            report.error(&db_ref, code);
            *db.unset.lock().unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), code));
            Err(LoadError::Setup(code))
        }
        Err(e) => {
            tracing::warn!(error = ?e, "the schema cache could not be loaded");
            *db.failed.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
            Err(e)
        }
    }
}

pub struct Service<C: Connect> {
    connect: C,
    routes: RwLock<Option<Arc<Routes>>>,
    revocations: Arc<RwLock<Revocations>>,
    dbs: Mutex<HashMap<String, Arc<Db<C::D>>>>,
    parse_limits: Limits,
    /// Connections per database when the snapshot names none.
    pool_data: usize,
    report: Arc<Report>,
    /// Bodies being read and answers not yet sent ([`crate::budget`]).
    budget: Arc<Budget>,
    realtime: Arc<Realtime>,
}

/// What an answer leaves behind for the one who sends it.
#[derive(Default)]
struct Kept<'a> {
    /// What the request's head takes beside its connection's first buffer ([`Ledger::head`]), and the
    /// charge for it.
    head: usize,
    head_charge: Charge,
    /// Its connection, when it came by one.
    ledger: Option<&'a Arc<Ledger>>,
    /// The database it was for (counted in the report).
    db_ref: Option<String>,
    /// Its place among its project's requests, until the answer is taken.
    place: Option<tokio::sync::OwnedSemaphorePermit>,
    /// Its project's share of the budget of bytes.
    project: Option<Arc<tokio::sync::Semaphore>>,
    /// What its rows hold in the budget.
    held: Charge,
    /// It refuses a secret key that a browser sent: the one answer without a CORS header.
    secret_from_browser: bool,
    /// Its body was read to the end, or cannot be read further.
    body_done: bool,
}

/// What a request asks for, once its address, method and caller are known.
struct Asked<'a> {
    method: &'a Method,
    uri: &'a hyper::Uri,
    headers: &'a HeaderMap,
    /// `/rpc/<function>`, else `relation`.
    function: Option<&'a str>,
    relation: &'a str,
    schema: &'a str,
    role: Role,
    media: Media,
    preferences: &'a Preferences,
    settings: &'a crate::snapshot::Settings,
}

/// What is kept of a request while its statement waits and runs.
struct Planned {
    plan: Plan,
    /// It may write.
    write: bool,
    /// A call's answer.
    shape: Option<Shape>,
    /// The first row of a read's page.
    offset: u64,
    /// What may write looks at it in its statement.
    expected: Expected,
    /// The called function's own `statement_timeout`.
    own_timeout: Option<u64>,
}

/// The settings of a request that are made from it.
struct Texts {
    claims: String,
    sub: String,
    method: String,
    path: String,
    headers: String,
    cookies: String,
    search_path: String,
}

impl Texts {
    fn weight(&self) -> usize {
        [&self.claims, &self.sub, &self.method, &self.path, &self.headers, &self.cookies, &self.search_path]
            .iter()
            .map(|t| t.capacity())
            .sum()
    }
}

/// An answer as it is built.
pub(crate) type Answer = Response<Payload>;
/// An answer as it is sent: charged to the budget until the client has taken it.
pub type Sent = Response<Charged>;

fn read<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
}

impl<C: Connect> Service<C> {
    pub fn new(connect: C, revocations: Arc<RwLock<Revocations>>) -> Self {
        let report = Arc::new(Report::new());
        let limits = realtime::Limits::of(crate::Receive::here());
        let realtime = Arc::new(Realtime::new(limits, revocations.clone(), report.clone()));
        Self {
            connect,
            routes: RwLock::new(None),
            revocations,
            dbs: Mutex::new(HashMap::new()),
            parse_limits: Limits::default(),
            pool_data: POOL_DATA,
            report,
            budget: Arc::new(Budget::new(budget::BYTES)),
            realtime,
        }
    }

    /// Another budget of bytes (tests).
    #[must_use]
    pub fn with_budget(mut self, bytes: usize) -> Self {
        self.budget = Arc::new(Budget::new(bytes));
        self
    }

    /// Other limits for what is below `/realtime/v1` (tests).
    #[must_use]
    pub fn with_realtime(mut self, limits: realtime::Limits) -> Self {
        self.realtime = Arc::new(Realtime::new(limits, self.revocations.clone(), self.report.clone()));
        self
    }

    /// Another cap where the snapshot names none (a measurement beside another server's pool).
    #[must_use]
    pub fn with_pool_data(mut self, size: usize) -> Self {
        self.pool_data = size;
        self
    }

    /// A new snapshot; databases no longer in it lose their pools, and so do those whose
    /// `pool_data` changed (new pools take the new cap; what the old ones hold finishes there).
    pub fn set_routes(&self, routes: Routes) {
        let routes = Arc::new(routes);
        {
            let mut dbs = self.dbs.lock().unwrap_or_else(PoisonError::into_inner);
            dbs.retain(|db_ref, db| {
                routes.pool_data(db_ref).is_some_and(|n| n.map_or(self.pool_data, |n| n as usize) == db.size)
            });
        }
        *self.routes.write().unwrap_or_else(PoisonError::into_inner) = Some(routes.clone());
        self.realtime.follow(&routes, |served| self.database(served));
    }

    /// The database of a project as realtime asks it.
    fn database(&self, served: &Served) -> Arc<dyn realtime::Database> {
        let db = self.db(&served.db.db_ref, served.db.pool_data);
        Arc::new(Database::new(db, self.connect.canceller()))
    }

    /// The sockets of all projects.
    pub fn realtime(&self) -> &Realtime {
        &self.realtime
    }

    pub fn routes(&self) -> Option<Arc<Routes>> {
        read(&self.routes).clone()
    }

    /// Bytes free in the budget now (tests, the report).
    pub fn bytes_free(&self) -> usize {
        self.budget.free()
    }

    /// A connection as the server reads and writes it: a client that does not take its answer loses it.
    pub fn stream<S: tokio::io::AsyncRead>(&self, inner: S) -> Timed<S> {
        Timed::new(inner, UNREAD, self.budget.heads())
    }

    /// What was counted for the report.
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// For the report: requests of a database that waited for a connection since the last call,
    /// and its connections now.
    pub fn pool_counts(&self, db_ref: &str) -> (u64, u64) {
        let db = self.dbs.lock().unwrap_or_else(PoisonError::into_inner).get(db_ref).cloned();
        db.map_or((0, 0), |db| {
            let waited = db.user.take_waited() + db.service.take_waited();
            let open = db.user.out() + db.user.idle() + db.service.out() + db.service.idle();
            (waited, u64::try_from(open).unwrap_or(u64::MAX))
        })
    }

    /// Closes idle connections past their time.
    pub fn sweep(&self) {
        let dbs: Vec<_> = self.dbs.lock().unwrap_or_else(PoisonError::into_inner).values().cloned().collect();
        let now = std::time::Instant::now();
        for db in dbs {
            db.user.sweep(now);
            db.service.sweep(now);
        }
    }

    fn db(&self, db_ref: &str, pool_data: Option<u32>) -> Arc<Db<C::D>> {
        let mut dbs = self.dbs.lock().unwrap_or_else(PoisonError::into_inner);
        dbs.entry(db_ref.to_owned())
            .or_insert_with(|| {
                // One cap for both logins; `oxa_service` leaves the last place to visitors.
                let size = pool_data.map_or(self.pool_data, |n| n as usize).max(1);
                let cap = Arc::new(tokio::sync::Semaphore::new(size));
                let service = Arc::new(Pool::sharing(
                    self.connect.dialer(db_ref, Login::Service),
                    cap.clone(),
                    size.saturating_sub(1).max(1),
                ));
                let user = Arc::new(Pool::sharing(self.connect.dialer(db_ref, Login::Authenticator), cap, size));
                let (u, s): (Arc<dyn Room>, Arc<dyn Room>) = (user.clone(), service.clone());
                user.give_room(Arc::downgrade(&s));
                service.give_room(Arc::downgrade(&u));
                Arc::new(Db {
                    bytes: self.budget.project(),
                    places: Arc::new(tokio::sync::Semaphore::new(PLACES)),
                    turn: tokio::sync::Semaphore::new(1),
                    size,
                    user,
                    service,
                    cache: RwLock::new(None),
                    loading: Arc::default(),
                    mark: AtomicU64::new(0),
                    unset: Mutex::new(None),
                    failed: Mutex::new(None),
                })
            })
            .clone()
    }

    /// The answer while it is known that the database cannot be served ([`look_again`]).
    fn unset(&self, db: &Db<C::D>, db_ref: &str) -> Option<Answer> {
        let (at, code) = (*db.unset.lock().unwrap_or_else(PoisonError::into_inner))?;
        (at.elapsed() < look_again(code)).then(|| {
            self.report.error(db_ref, code);
            not_set_up(code)
        })
    }

    /// The schema cache, loaded when there is none or an old one. One load runs at a time and the others wait. What
    /// it finds out holds for all of them, also that it failed: none waits for longer than one load takes. The load
    /// is a task of its own, so it ends though the client who asked first leaves.
    async fn cache(&self, db: &Arc<Db<C::D>>, db_ref: &str, schemas: &[String]) -> Result<Arc<Cache>, Answer> {
        if let Some(answer) = self.unset(db, db_ref) {
            return Err(answer);
        }
        if db.user.take_stale() | db.service.take_stale() {
            db.mark.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(c) = db.current(schemas) {
            return Ok(c);
        }
        let asked = Instant::now();
        let one = db.loading.clone().lock_owned().await;
        if let Some(c) = db.current(schemas) {
            return Ok(c);
        }
        if let Some(answer) = self.unset(db, db_ref) {
            return Err(answer);
        }
        if db.failed.lock().unwrap_or_else(PoisonError::into_inner).is_some_and(|at| at >= asked) {
            return Err(unavailable(2));
        }
        let (cancel, budget, report) = (self.connect.canceller(), self.budget.clone(), self.report.clone());
        let load = load(db.clone(), db_ref.to_owned(), schemas.to_vec(), cancel, budget, report);
        let loaded = tokio::spawn(async move {
            let _one = one;
            load.await
        });
        match loaded.await {
            Ok(Ok(c)) => Ok(c),
            Ok(Err(LoadError::Setup(code))) => Err(not_set_up(code)),
            Ok(Err(LoadError::NoRoom)) => Err(busy()),
            Ok(Err(_)) | Err(_) => Err(unavailable(2)),
        }
    }

    /// One request. Its body is read only once the request is known to be planned; the answer is
    /// charged to the budget of bytes until it is written, through the connection's
    /// [`Ledger`] when the request carries one in its extensions.
    pub async fn handle<B>(&self, req: Request<B>) -> Result<Sent, Infallible>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (parts, body) = req.into_parts();
        let ledger = parts.extensions.get::<Arc<Ledger>>();
        let head = ledger.map_or(0, |l| l.head());
        let sockets = below("/realtime/v1", parts.uri.path());
        let cors = sockets || below("/rest/v1", parts.uri.path());
        if cors && parts.method == Method::OPTIONS && parts.headers.contains_key("access-control-request-method") {
            if let Some(ledger) = ledger {
                ledger.answered();
            }
            return Ok(last_of(head, preflight()));
        }
        if sockets {
            return Ok(self.below_realtime(parts, body).await);
        }
        let started = Instant::now();
        let mut kept = Kept { head, ledger, ..Kept::default() };
        // Only a write has a body; it is read once the request is known to be planned (`answer`).
        let mut body = std::pin::pin!(body);
        let written = (parts.method == Method::POST || parts.method == Method::PATCH).then_some(body.as_mut());
        let answer =
            self.answer(&parts.method, (parts.uri, parts.headers), written, &mut kept).await.unwrap_or_else(|a| a);
        let mut sent = last_of(head, self.charged(answer, kept.project.as_ref(), kept.held, head, ledger).await);
        let uncharged = head - kept.head_charge.bytes().min(head);
        sent.body_mut().keep(kept.place, kept.head_charge);
        if cors && !kept.secret_from_browser {
            allow_any_origin(sent.headers_mut());
        }
        if let Some(db_ref) = kept.db_ref {
            let status = sent.status().as_u16();
            self.report.answered(&db_ref, status, started.elapsed(), status == 503);
        }
        if !kept.body_done && !body.is_end_stream() {
            budget::drain(&self.budget, body, crate::plan::BODY_MAX, uncharged, DRAIN_WITHIN).await;
        }
        if let Some(ledger) = ledger {
            ledger.answered();
        }
        Ok(sent)
    }

    /// A request below `/realtime/v1`: a handshake, or a message over HTTP. Its answer is always small.
    async fn below_realtime<B>(&self, mut parts: Parts, body: B) -> Sent
    where
        B: hyper::body::Body<Data = Bytes>,
    {
        let ledger = parts.extensions.get::<Arc<Ledger>>().cloned();
        let head = ledger.as_ref().map_or(0, |l| l.head());
        let upgrade = parts.extensions.remove::<OnUpgrade>();
        let mut body = std::pin::pin!(body);
        let answer = match (self.routes(), host_of(&parts.headers)) {
            (None, _) => unavailable(5),
            (Some(routes), host) => match host.and_then(|host| routes.realtime(&host, parts.uri.path())) {
                Some(to) => {
                    let of = (to.served, &self.database(to.served));
                    realtime::answer(&self.realtime, of, to.rest, (&parts, upgrade), body.as_mut()).await
                }
                None => not_found(),
            },
        };
        let charged = ledger.clone().filter(|_| head > 0);
        let mut sent = answer.map(|body| Charged::new(body, Charge::default(), charged));
        if sent.status() != StatusCode::SWITCHING_PROTOCOLS {
            sent = last_of(head, sent);
            if !body.is_end_stream() {
                budget::drain(&self.budget, body, crate::plan::BODY_MAX, head, DRAIN_WITHIN).await;
            }
        }
        if let Some(ledger) = ledger {
            ledger.answered();
        }
        sent
    }

    /// The answer, charged to the budget (to its project's share) until it is taken. `held`: what its rows were
    /// charged as they came. What is no row is large only in an error; `503` when there is no room for that now.
    /// A small answer goes past the `ledger`, unless its request's `head` is charged until the end of it.
    async fn charged(
        &self,
        answer: Answer,
        project: Option<&Arc<tokio::sync::Semaphore>>,
        mut held: Charge,
        head: usize,
        ledger: Option<&Arc<Ledger>>,
    ) -> Sent {
        let small = |body| Charged::new(body, Charge::default(), ledger.filter(|_| head > 0).cloned());
        let (parts, body) = answer.into_parts();
        if body.len() < SMALL {
            return Response::from_parts(parts, small(body));
        }
        held.give_back(held.bytes().saturating_sub(body.len()));
        let more = body.len() - held.bytes();
        if more > 0 {
            match self.budget.charge(project, more, more, Instant::now()).await {
                Some(rest) => held.merge(rest),
                None => return busy().map(small),
            }
        }
        Response::from_parts(parts, Charged::new(body, held, ledger.cloned()))
    }

    async fn answer<B>(
        &self,
        method: &Method,
        said: (hyper::Uri, HeaderMap),
        body: Option<B>,
        kept: &mut Kept<'_>,
    ) -> Result<Answer, Answer>
    where
        B: hyper::body::Body<Data = Bytes>,
    {
        let (uri, headers) = (&said.0, &said.1);
        let path = uri.path();
        if path == "/healthz" {
            let routes = self.routes();
            let body = json!({
                "generation": routes.as_ref().map(|r| r.generation),
                "databases": routes.as_ref().map_or(0, |r| r.databases()),
            });
            return Ok(json_answer(StatusCode::OK, &body));
        }
        let Some(routes) = self.routes() else { return Err(unavailable(5)) };
        let host = host_of(headers).ok_or_else(not_found)?;
        let target = routes.target(&host, path).ok_or_else(not_found)?;
        let served = target.served.clone();
        kept.db_ref = Some(served.db.db_ref.clone());
        // `/rpc/<function>`, else `/<relation>`.
        let function = target.rest.strip_prefix("/rpc/").map(|f| relation_of(&format!("/{f}")).ok_or_else(not_found));
        let function = function.transpose()?;
        let relation = match &function {
            Some(_) => String::new(),
            None => relation_of(target.rest).ok_or_else(not_found)?,
        };
        if function.is_some() && method != Method::GET && method != Method::HEAD && method != Method::POST {
            return Err(error(StatusCode::METHOD_NOT_ALLOWED, "PGRST117", "Unsupported HTTP method".to_owned()));
        }
        let writes = if method == Method::GET || method == Method::HEAD {
            false
        } else if method == Method::POST || method == Method::PATCH || method == Method::DELETE {
            true
        } else {
            return Err(error(StatusCode::METHOD_NOT_ALLOWED, "PGRST117", "Unsupported HTTP method".to_owned()));
        };
        let media = media(headers).map_err(|asked| {
            error(StatusCode::NOT_ACCEPTABLE, "PGRST107", format!("None of these media types are available: {asked}"))
        })?;
        let caller = self.caller(&served, headers, &mut kept.secret_from_browser)?;
        let role = match caller {
            Caller::Anon => Role::Anon,
            Caller::User { .. } => Role::Authenticated,
            Caller::Service => Role::Service,
        };
        // A write knows how many rows it had. To count those of a read takes a look at all of them, which a
        // project may keep from visitors.
        let counts = role != Role::Anon || served.db.settings.anon_exact_count || (writes && function.is_none());
        let preferences = Preferences::read(headers, counts).map_err(refused)?;

        let exposed = crate::catalog::exposed(&served.db.settings.schemas);
        let profile = if writes { "content-profile" } else { "accept-profile" };
        let schema = match headers.get(profile).and_then(|v| v.to_str().ok()) {
            Some(p) if exposed.iter().any(|s| s == p) => p.to_owned(),
            Some(p) => {
                return Err(error_full(
                    StatusCode::NOT_ACCEPTABLE,
                    "PGRST106",
                    format!("Invalid schema: {p}"),
                    None,
                    Some(format!("Only the following schemas are exposed: {}", exposed.join(", "))),
                ));
            }
            None => exposed.first().cloned().ok_or_else(not_found)?,
        };
        let db = self.db(&served.db.db_ref, served.db.pool_data);
        kept.place = Some(db.places.clone().try_acquire_owned().map_err(|_| busy())?);
        kept.project = Some(db.bytes.clone());
        let mut room = Patience::new(&self.budget, &db.bytes, QUEUE_WAIT);
        if kept.head > 0 {
            // It is the project's from here on, also while it waits for room.
            if let Some(ledger) = kept.ledger {
                ledger.leaves_the_heads();
            }
            kept.head_charge = room.charge(kept.head, kept.head).await.ok_or_else(busy)?;
        }
        let cache = self.cache(&db, &served.db.db_ref, &served.db.settings.schemas).await?;
        let timeouts = &served.db.settings.timeouts_ms;
        let (schema_cache, callers_timeout) = match role {
            Role::Anon => (&cache.anon, timeouts.anon),
            Role::Authenticated => (&cache.authenticated, timeouts.authenticated),
            Role::Service => (&cache.service_role, timeouts.service_role),
        };

        // The body last, and only for a request that will be planned: host, path, method, media
        // type, key, token and schema are known, and so is the table or the function's name. What
        // arrives is charged to the project's share of the budget, for as long as it is held.
        let (body, body_charge) = match body {
            None => (None, Charge::default()),
            Some(_) if function.as_ref().is_some_and(|f| schema_cache.functions(&schema, f).next().is_none()) => {
                let name = function.as_deref().unwrap_or_default();
                return Err(refused(crate::plan::no_function(&schema, name, None, true)));
            }
            Some(_) if function.is_none() && schema_cache.find(&schema, &relation).is_none() => {
                return Err(error_with(
                    StatusCode::NOT_FOUND,
                    "PGRST205",
                    format!("Could not find the table '{schema}.{relation}' in the schema cache"),
                    None,
                ));
            }
            Some(body) => {
                let until = Instant::now() + BODY_WITHIN;
                match budget::read_body(&mut room, body, crate::plan::BODY_MAX, until).await {
                    Ok((bytes, charge)) => {
                        kept.body_done = true;
                        (Some(bytes), charge)
                    }
                    Err(BodyError::NoRoom) => return Err(busy()),
                    Err(BodyError::TooLarge) => {
                        return Err(error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "PGRST413",
                            "The request body is too large".to_owned(),
                        ));
                    }
                    Err(BodyError::Late) => {
                        kept.body_done = true;
                        return Err(error(
                            StatusCode::REQUEST_TIMEOUT,
                            "PGRST000",
                            "The request body did not arrive in time".to_owned(),
                        ));
                    }
                    Err(BodyError::Broken) => {
                        kept.body_done = true;
                        return Err(error(
                            StatusCode::BAD_REQUEST,
                            "PGRST102",
                            "The request body could not be read".to_owned(),
                        ));
                    }
                }
            }
        };

        let asked = Asked {
            method,
            uri,
            headers,
            function: function.as_deref(),
            relation: &relation,
            schema: &schema,
            role,
            media,
            preferences: &preferences,
            settings: &served.db.settings,
        };
        // A long statement takes milliseconds to write. A project writes one at a time, so the others' requests come
        // in between however many it sends, and none before there is room for the last.
        let turn = if crate::plan::long(uri.query().unwrap_or(""), schema_cache) {
            Some(room.wait(db.turn.acquire()).await.and_then(Result::ok).ok_or_else(busy)?)
        } else {
            None
        };
        let planned = self.planned(&asked, schema_cache, body.as_ref())?;
        let Planned { plan, write, shape, offset, expected, own_timeout } = planned;
        let role_name = caller.role();
        let (claims, sub) = match caller {
            Caller::User { claims } => (claims.json, claims.sub.unwrap_or_default()),
            Caller::Anon => (r#"{"role":"anon"}"#.to_owned(), String::new()),
            Caller::Service => (r#"{"role":"service_role"}"#.to_owned(), String::new()),
        };
        let texts = Texts {
            claims,
            sub,
            method: method.as_str().to_owned(),
            path: path.to_owned(),
            headers: request_headers(headers),
            cookies: request_cookies(headers),
            search_path: search_path(&schema),
        };
        // From here on the request is its statement, parameters and settings. What its client said is let go, and the
        // buffer of its connection that it was read into. They are charged when they are more than an ordinary one's;
        // the body is let go when no parameter is a piece of it.
        drop(said);
        let body_held = if plan.holds_body() { body_charge.bytes() } else { 0 };
        drop(body);
        let weight = plan.weight() + texts.weight();
        let charge = recharged(&mut room, body_charge, body_held, weight).await.ok_or_else(busy)?;
        drop(turn);

        let timeout_ms = crate::catalog::statement_timeout_ms(own_timeout, callers_timeout, DEADLINE_MS);
        let started = Instant::now();
        let left = room.left();
        let (queue, deadline) = (started + left, started + Duration::from_millis(timeout_ms) + CANCEL_AFTER);
        let pool = if role == Role::Service { db.service.clone() } else { db.user.clone() };
        let cancel = self.connect.canceller();
        let (db_run, cache_version) = (db.clone(), cache.version.clone());
        let (budget, bytes) = (self.budget.clone(), db.bytes.clone());
        let place = kept.place.take();
        // Once taken, a connection finishes its request in a task of its own, even when the client
        // goes away meanwhile (hyper then drops this future): it goes back to the pool clean instead
        // of being closed mid-exchange, and a write that was sent runs to its end. The deadline still
        // bounds it. The task has the request's place and charges, so what it holds counts until it ends.
        // While it still waits for a connection it ends with this future: `_here` goes with it.
        let (_here, gone) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _charge = charge;
            let settings = crate::pipeline::Settings {
                role: role_name,
                claims: &texts.claims,
                sub: &texts.sub,
                method: &texts.method,
                path: &texts.path,
                headers: &texts.headers,
                cookies: &texts.cookies,
                statement_timeout_ms: timeout_ms,
                search_path: &texts.search_path,
                work_mem: "4MB",
                read_only: !write,
            };
            let types: Vec<u32> = plan.params.iter().map(|p| p.type_oid).collect();
            let values: Vec<Option<&[u8]>> = plan.params.iter().map(|p| Some(p.value.as_bytes())).collect();
            let request = RunRequest {
                settings,
                sql: &plan.sql,
                types: &types,
                params: &values,
                write,
                queue,
                deadline,
                rows: Some(budget::Room {
                    budget: &budget,
                    project: &bytes,
                    wait: left,
                    by: deadline - ROOM_BEFORE_DEADLINE,
                    max: ANSWER_MAX,
                }),
            };
            let gone = async { _ = gone.await };
            let ran = run_for(&pool, &*cancel, &request, gone).await;
            if let Ok(ran) = &ran
                && (ran.version.as_ref().is_some_and(|v| cache_version.as_ref() != Some(v))
                    || ran.outcome.schema_changed)
            {
                db_run.mark.fetch_add(1, Ordering::AcqRel);
            }
            (ran, place)
        });
        let Ok((ran, place)) = task.await else {
            if write {
                return Err(lost());
            }
            return Err(error(StatusCode::INTERNAL_SERVER_ERROR, "PGRST000", "the request's task failed".into()));
        };
        kept.place = place;
        let mut ran = match ran {
            Ok(ran) => ran,
            // No connection within the queue's wait, or none could be opened.
            Err(Failure::Unavailable(_)) => return Err(unavailable(2)),
            Err(Failure::Lost(_)) if write => return Err(lost()),
            Err(Failure::Lost(_)) => return Err(unavailable(1)),
            Err(Failure::Deadline) => {
                return Err(error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "57014",
                    "canceling statement due to statement timeout".to_owned(),
                ));
            }
        };
        if let Err(e) = &ran.outcome.answered {
            return Err(expected.refused(e).map_or_else(|| server_error(e, role), refused));
        }
        if let Some(why) = ran.outcome.dropped {
            return Err(without_rows(why, write));
        }
        // The rows' charge goes on with the answer built from them.
        kept.held = std::mem::take(&mut ran.outcome.charge);
        let mut page = rows_body(std::mem::take(&mut ran.outcome.rows), offset).ok_or_else(|| {
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "PGRST000",
                "the database answered what the plan did not ask".into(),
            )
        })?;
        if !write && let Some(e) = expected.refusal(page.rows) {
            return Err(refused(e));
        }
        if let Some(shape) = shape {
            return call_answer(method, shape, page, offset, media, write);
        }
        if writes {
            // An upsert that merges and inserted nothing: 200.
            let merged = method == Method::POST
                && preferences.resolution == Some(Conflict::Merge)
                && page.total.is_some_and(|inserted| inserted == 0);
            let written = rows_written(&page, preferences.representation, ran.outcome.tag.as_deref());
            page.range = written_range(method, written, preferences.count);
            return Ok(write_answer(method, preferences.representation, merged, page, media));
        }
        let status = page.status(offset)?;
        let body = page.body(media);
        let mut answer = Response::new(if method == Method::HEAD { Bytes::new().into() } else { body });
        *answer.status_mut() = status;
        let h = answer.headers_mut();
        h.insert("content-type", media.header());
        if let Ok(v) = HeaderValue::from_str(&page.range) {
            h.insert("content-range", v);
        }
        Ok(answer)
    }

    /// The plan of a request, from all that it says: what is built on the way is gone when this returns, so
    /// only as many requests as there are threads have it at a time.
    fn planned(&self, asked: &Asked<'_>, schema_cache: &Schema, body: Option<&Bytes>) -> Result<Planned, Answer> {
        let &Asked { method, uri, headers, function, relation, schema, role, media, preferences, settings } = asked;
        let writes = method != Method::GET && method != Method::HEAD;
        // A call by GET: the parameters named like an argument of the function are its arguments.
        let mut args: Vec<(String, ArgValue)> = Vec::new();
        let query_text = match function {
            Some(name) if !writes => {
                let names: Vec<&str> =
                    schema_cache.functions(schema, name).flat_map(|f| f.args.iter().map(|a| a.name)).collect();
                let mut rest = Vec::new();
                for pair in uri.query().unwrap_or("").split('&').filter(|p| !p.is_empty()) {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    let key = crate::parse::decode(k)
                        .map_err(|e| error_with(StatusCode::BAD_REQUEST, e.code, e.message, e.details))?;
                    if !key.is_empty() && names.contains(&key.as_str()) {
                        let value = crate::parse::decode(v)
                            .map_err(|e| error_with(StatusCode::BAD_REQUEST, e.code, e.message, e.details))?;
                        // A repeated one is an array.
                        match args.iter_mut().find(|(k, _)| *k == key) {
                            Some((_, ArgValue::Many(items))) => items.push(value),
                            Some((_, first)) => {
                                let ArgValue::Text(text) = std::mem::replace(first, ArgValue::Null) else { continue };
                                *first = ArgValue::Many(vec![text, value]);
                            }
                            None => args.push((key, ArgValue::Text(value))),
                        }
                    } else {
                        rest.push(pair);
                    }
                }
                rest.join("&")
            }
            _ => uri.query().unwrap_or("").to_owned(),
        };
        let mut query = parse_query(&query_text, &self.parse_limits).map_err(|e| {
            let status = if e.code == RANGE_CODE { StatusCode::RANGE_NOT_SATISFIABLE } else { StatusCode::BAD_REQUEST };
            error_with(status, e.code, e.message, e.details)
        })?;
        match range_header(headers) {
            Some(Ok(range)) => apply_range(&mut query, range),
            Some(Err(())) => {
                return Err(error_with(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    RANGE_CODE,
                    "Requested range not satisfiable".to_owned(),
                    Some(
                        "The lower boundary must be lower than or equal to the upper boundary in the Range header."
                            .into(),
                    ),
                ));
            }
            None => {}
        }
        let count = if preferences.count { Count::Exact } else { Count::None };
        let limits =
            PlanLimits { max_rows: settings.max_rows, answer_bytes: ANSWER_MAX as u64, ..PlanLimits::default() };
        // As with PostgREST `max-affected` says nothing of an insert, nor of a read of a table.
        let affects = function.is_some() || method == Method::PATCH || method == Method::DELETE;
        let at_most = preferences.max_affected.filter(|_| affects);
        let expected = Expected { one: media == Media::Object, at_most };
        let offset = || query.offset.iter().find(|o| o.path.is_empty()).map_or(0, |o| o.value);
        if let Some(name) = function {
            let json = body.filter(|b| !b.iter().all(u8::is_ascii_whitespace));
            let mut objects = 1;
            if let Some(json) = json {
                let (named, count) = crate::plan::body_args(json).map_err(refused)?;
                args.extend(named);
                objects = count;
            }
            let empty = Bytes::from_static(b"{}");
            let call = Call {
                schema,
                name,
                args: &args,
                body: json.or(writes.then_some(&empty)),
                objects,
                single_object: preferences.single_object,
                post: writes,
                query: &query,
                count,
                role,
                expected,
            };
            let called = plan_call(schema_cache, &call, &limits).map_err(refused)?;
            return Ok(Planned {
                plan: called.plan,
                // A call runs read-only unless it is a POST of a volatile function.
                write: writes && called.volatile,
                shape: Some(called.shape),
                offset: offset(),
                // One value or one row by its type is always one.
                expected: if called.shape == Shape::Many { expected } else { Expected::default() },
                own_timeout: called.timeout_ms,
            });
        }
        if !writes {
            let read = Read { schema, relation, query: &query, count, role };
            let plan = plan_read(schema_cache, &read, &limits).map_err(refused)?;
            return Ok(Planned { plan, write: false, shape: None, offset: offset(), expected, own_timeout: None });
        }
        let nothing = Bytes::new();
        let read = |array| crate::plan::read_body(body.unwrap_or(&nothing), query.columns.as_deref(), array);
        let written;
        let kind = if method == Method::POST {
            written = read(true).map_err(refused)?;
            WriteKind::Insert { body: &written, conflict: preferences.resolution }
        } else if method == Method::PATCH {
            written = read(false).map_err(refused)?;
            WriteKind::Update { body: &written }
        } else {
            WriteKind::Delete
        };
        let &Preferences { representation, missing_default, count, .. } = preferences;
        let query = &query;
        let spec = Write { schema, relation, query, role, kind, representation, missing_default, count, expected };
        let plan = plan_write(schema_cache, &spec, &limits).map_err(refused)?;
        Ok(Planned { plan, write: true, shape: None, offset: 0, expected, own_timeout: None })
    }

    /// Who calls. `secret_from_browser` is set when it is refused for that: no page may read the
    /// answer.
    fn caller(&self, served: &Served, headers: &HeaderMap, secret_from_browser: &mut bool) -> Result<Caller, Answer> {
        let revocations = read(&self.revocations);
        if revocations.seq.is_none() {
            // A restarted service serves no token before it has read the whole window.
            return Err(unavailable(1));
        }
        let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        let presented = Presented {
            apikey: text("apikey"),
            authorization: text("authorization"),
            from_browser: headers.contains_key("origin") || headers.contains_key("sec-fetch-site"),
        };
        let now = unix_now();
        let now_text = crate::revocations::rfc3339(now);
        let project = served.db.project_id.as_str();
        // The address it came in by says which kind of token it may be, not a claim.
        let preview = !served.db.path.is_empty();
        resolve(served, &presented, now, &now_text, |claims| revocations.revoked(project, preview, claims)).map_err(
            |r| {
                if let Refused::SecretFromBrowser { sha256 } = &r {
                    *secret_from_browser = true;
                    // The data report tells the project's admins (by the key's hash, never the key).
                    self.report.exposed(&served.db.db_ref, sha256, &now_text);
                }
                error(StatusCode::UNAUTHORIZED, "PGRST301", "Invalid API key or token".to_owned())
            },
        )
    }
}

/// The charge of a planned request: `body` bytes of its body's charge stay, and `weight` is added when it is
/// more than [`PLANNED_FREE`]; `None` when there is no room for it in time.
async fn recharged(room: &mut Patience<'_>, mut held: Charge, body: usize, weight: usize) -> Option<Charge> {
    let needs = body + if weight > PLANNED_FREE { weight } else { 0 };
    held.give_back(held.bytes().saturating_sub(needs));
    let more = needs - held.bytes();
    if more > 0 {
        held.merge(room.charge(more, more).await?);
    }
    Some(held)
}

/// The answer to a request whose head took more than its connection's first buffer (`head`) is the last on it:
/// the connection would keep that buffer while it waits for another request.
fn last_of(head: usize, mut answer: Sent) -> Sent {
    if head > 0 {
        answer.headers_mut().insert("connection", HeaderValue::from_static("close"));
    }
    answer
}

/// `<api>…` or `/preview/<name><api>…`, served here or not.
fn below(api: &str, path: &str) -> bool {
    let api = |p: &str| p.strip_prefix(api).is_some_and(|r| r.is_empty() || r.starts_with('/'));
    api(path) || path.strip_prefix("/preview/").and_then(|p| p.find('/').map(|i| &p[i..])).is_some_and(api)
}

/// Any origin may call: no cookie is read or set here, so credentials are never allowed. The
/// answer is the same for every origin (`*`), so it needs no `Vary`.
pub(crate) fn allow_any_origin(headers: &mut HeaderMap) {
    headers.insert("access-control-allow-origin", HeaderValue::from_static("*"));
    headers.insert(
        "access-control-expose-headers",
        HeaderValue::from_static("content-range, content-profile, preference-applied, location, retry-after"),
    );
}

/// The answer to a browser's preflight, the same for every address and key: it is asked without
/// the key, costs no database and is not counted. `authorization` is named because `*` never
/// covers it; `*` covers an app's own headers. Good for two hours, so a page pays for one and not
/// for one per call.
fn preflight() -> Sent {
    let mut answer = Response::new(Charged::plain(Bytes::new().into()));
    *answer.status_mut() = StatusCode::NO_CONTENT;
    let headers = answer.headers_mut();
    allow_any_origin(headers);
    headers.insert("access-control-allow-methods", HeaderValue::from_static("GET, HEAD, POST, PATCH, PUT, DELETE"));
    headers.insert(
        "access-control-allow-headers",
        HeaderValue::from_static(
            "authorization, apikey, content-type, prefer, range, range-unit, accept-profile, content-profile, \
             x-client-info, *",
        ),
    );
    headers.insert("access-control-max-age", HeaderValue::from_static("7200"));
    answer
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The `Host` header without its port, lower case.
fn host_of(headers: &HeaderMap) -> Option<String> {
    let host = headers.get("host")?.to_str().ok()?;
    let host =
        host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h);
    (!host.is_empty() && !host.contains('[')).then(|| host.to_ascii_lowercase())
}

/// `/<relation>`: one segment, percent-decoded.
fn relation_of(rest: &str) -> Option<String> {
    let segment = rest.strip_prefix('/')?;
    if segment.is_empty() || segment.contains('/') {
        return None;
    }
    let bytes = percent_decode(segment)?;
    String::from_utf8(bytes).ok().filter(|s| !s.is_empty())
}

pub(crate) fn percent_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(out)
}

/// `request.headers`: the request's headers by lower-case name; a secret key is left out, so that
/// SQL never sees one.
fn request_headers(headers: &HeaderMap) -> String {
    let mut map = serde_json::Map::new();
    for (name, value) in headers {
        let Ok(v) = value.to_str() else { continue };
        let secret = v.starts_with(crate::token::SECRET_PREFIX)
            || v.split_once(' ').is_some_and(|(_, t)| t.trim().starts_with(crate::token::SECRET_PREFIX));
        if !secret && name.as_str() != "cookie" {
            map.insert(name.as_str().to_owned(), Value::String(v.to_owned()));
        }
    }
    Value::Object(map).to_string()
}

/// `request.cookies`: the `Cookie` header as an object.
fn request_cookies(headers: &HeaderMap) -> String {
    let mut map = serde_json::Map::new();
    for value in headers.get_all("cookie").iter().filter_map(|v| v.to_str().ok()) {
        for pair in value.split(';') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(k.trim().to_owned(), Value::String(v.trim().to_owned()));
            }
        }
    }
    Value::Object(map).to_string()
}

/// The schema asked for, then `public` and the project's extensions (PostgREST's `db-extra-search-path`). An operator is
/// found by this path alone: without the last one two `citext` are compared as `text`. Only the superuser makes anything
/// in `extensions`.
pub(crate) fn search_path(schema: &str) -> String {
    let more = if schema == "public" { "" } else { "\"public\", " };
    format!("\"{}\", {more}\"extensions\"", schema.replace('"', "\"\""))
}

/// The SQLSTATE-like code of a range that cannot be given (416).
const RANGE_CODE: &str = "PGRST103";

/// What a read may give back: JSON, or one object (`application/vnd.pgrst.object+json`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Media {
    Json,
    Object,
}

impl Media {
    fn header(self) -> HeaderValue {
        HeaderValue::from_static(match self {
            Self::Json => "application/json; charset=utf-8",
            Self::Object => "application/vnd.pgrst.object+json; charset=utf-8",
        })
    }
}

/// The media type of the answer from `Accept`, the first in the list this server makes (no
/// `Accept` is JSON); `Err` with the list when it makes none of them (CSV is not made yet).
fn media(headers: &HeaderMap) -> Result<Media, String> {
    let Some(accept) = headers.get("accept") else { return Ok(Media::Json) };
    let text = accept.to_str().unwrap_or("");
    if text.trim().is_empty() {
        return Ok(Media::Json);
    }
    for item in text.split(',') {
        let mt = item.split(';').next().unwrap_or("").trim();
        if ["application/json", "*/*", "application/*"].iter().any(|m| mt.eq_ignore_ascii_case(m)) {
            return Ok(Media::Json);
        }
        if ["application/vnd.pgrst.object+json", "application/vnd.pgrst.object"]
            .iter()
            .any(|m| mt.eq_ignore_ascii_case(m))
        {
            return Ok(Media::Object);
        }
    }
    Err(text.chars().filter(|c| !c.is_control()).take(200).collect())
}

/// The `Range` header as PostgREST reads it (`0-9`, `5-`; anything else is no range): the first
/// row and the last, if given; `Err` when the last comes before the first (416).
fn range_header(headers: &HeaderMap) -> Option<Result<(u64, Option<u64>), ()>> {
    let v = headers.get("range")?.to_str().ok()?;
    let (first, last) = v.split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(first) || !(last.is_empty() || digits(last)) {
        return None;
    }
    let first = first.parse::<u64>().unwrap_or(u64::MAX);
    let last = (!last.is_empty()).then(|| last.parse::<u64>().unwrap_or(u64::MAX));
    Some(if last.is_some_and(|l| l < first) { Err(()) } else { Ok((first, last)) })
}

/// Narrows the top level's `limit` and `offset` to `range`, as PostgREST intersects the two.
fn apply_range(query: &mut crate::parse::Query, (first, last): (u64, Option<u64>)) {
    let top = |list: &[crate::parse::Scoped<u64>]| list.iter().find(|s| s.path.is_empty()).map(|s| s.value);
    let offset = top(&query.offset).unwrap_or(0);
    let end = top(&query.limit).map(|l| offset.saturating_add(l)); // one past the last row
    let from = offset.max(first);
    let to = match (end, last) {
        (Some(e), Some(l)) => Some(e.min(l.saturating_add(1))),
        (Some(e), None) => Some(e),
        (None, Some(l)) => Some(l.saturating_add(1)),
        (None, None) => None,
    };
    query.offset.retain(|s| !s.path.is_empty());
    query.limit.retain(|s| !s.path.is_empty());
    query.offset.push(crate::parse::Scoped { path: Vec::new(), value: from });
    if let Some(to) = to {
        query.limit.push(crate::parse::Scoped { path: Vec::new(), value: to.saturating_sub(from) });
    }
}

/// The answer of a call: nothing (`204`), the one value or row itself, or the rows. `write`: it may have changed
/// something, and an error would say that nothing has, so a page past the end is an empty one.
fn call_answer(
    method: &Method,
    shape: Shape,
    mut page: Page,
    offset: u64,
    media: Media,
    write: bool,
) -> Result<Answer, Answer> {
    let status = match page.status(offset) {
        _ if shape == Shape::Void => StatusCode::NO_CONTENT,
        Err(_) if write => StatusCode::OK,
        status => status?,
    };
    let body = match shape {
        Shape::Void => {
            let mut answer = Response::new(Bytes::new().into());
            *answer.status_mut() = status;
            let range = if page.total.is_some() { "0-0/1" } else { "0-0/*" };
            answer.headers_mut().insert("content-range", HeaderValue::from_static(range));
            return Ok(answer);
        }
        // The array of one without its brackets; `null` when there was no row.
        Shape::One if page.rows == 1 => page.body(Media::Object),
        Shape::One => Bytes::from_static(b"null").into(),
        Shape::Many => page.body(media),
    };
    let mut answer = Response::new(if *method == Method::HEAD { Bytes::new().into() } else { body });
    *answer.status_mut() = status;
    let h = answer.headers_mut();
    h.insert("content-type", media.header());
    if let Ok(v) = HeaderValue::from_str(&page.range) {
        h.insert("content-range", v);
    }
    Ok(answer)
}

/// How many rows a write had: those it gives back, else what its statement counted, else the last word of its
/// command tag (`UPDATE 3`).
fn rows_written(page: &Page, representation: bool, tag: Option<&str>) -> u64 {
    if representation {
        return page.rows;
    }
    let number = match page.json.first() {
        Some(counted) => std::str::from_utf8(counted).ok(),
        None => tag.and_then(|t| t.rsplit(' ').next()),
    };
    number.and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// The `Content-Range` of a write, as PostgREST gives it: an update names its rows, an insert or a delete has only
/// their number, and either says it only when it was asked for (`count`).
fn written_range(method: &Method, written: u64, count: bool) -> String {
    let total = if count { written.to_string() } else { "*".to_owned() };
    match written.checked_sub(1) {
        Some(last) if *method == Method::PATCH => format!("0-{last}/{total}"),
        _ => format!("*/{total}"),
    }
}

/// The answer of a write, as PostgREST gives it: `201` for an insert (`200` for an upsert that
/// only merged), else `200`, or `204` without the rows.
fn write_answer(method: &Method, representation: bool, merged: bool, mut page: Page, media: Media) -> Answer {
    let status = if merged {
        StatusCode::OK
    } else if *method == Method::POST {
        StatusCode::CREATED
    } else if representation {
        StatusCode::OK
    } else {
        StatusCode::NO_CONTENT
    };
    let mut answer = Response::new(if representation { page.body(media) } else { Bytes::new().into() });
    *answer.status_mut() = status;
    let h = answer.headers_mut();
    if representation {
        h.insert("content-type", media.header());
    }
    if let Ok(v) = HeaderValue::from_str(&page.range) {
        h.insert("content-range", v);
    }
    answer
}

/// One page of a read or a call.
struct Page {
    /// The rows, each a JSON object.
    json: Vec<Bytes>,
    range: String,
    rows: u64,
    total: Option<u64>,
}

impl Page {
    /// As PostgREST: with a known total, a page that does not hold every row is partial, and one
    /// that starts past the end cannot be given.
    fn status(&self, offset: u64) -> Result<StatusCode, Answer> {
        match self.total {
            Some(total) if offset > total => {
                let mut a = error_with(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    RANGE_CODE,
                    "Requested range not satisfiable".to_owned(),
                    Some(format!("An offset of {offset} was requested, but there are only {total} rows.")),
                );
                if let Ok(v) = HeaderValue::from_str(&format!("*/{total}")) {
                    a.headers_mut().insert("content-range", v);
                }
                Err(a)
            }
            Some(total) if self.rows < total => Ok(StatusCode::PARTIAL_CONTENT),
            _ => Ok(StatusCode::OK),
        }
    }

    /// The rows as an array, or the one row by itself.
    fn body(&mut self, media: Media) -> Payload {
        Payload::rows(std::mem::take(&mut self.json), media == Media::Json)
    }
}

/// The page of the rows `(total, j)` and its `Content-Range`.
fn rows_body(rows: Vec<Bytes>, offset: u64) -> Option<Page> {
    let mut json = Vec::with_capacity(rows.len());
    let mut total: Option<String> = None;
    for row in rows {
        let values = data_row(&row).ok()?;
        let [t, j]: [Option<Bytes>; 2] = values.try_into().ok()?;
        if total.is_none() {
            total = t.map(|t| String::from_utf8_lossy(&t).into_owned());
        }
        json.extend(j);
    }
    let rows = json.len() as u64;
    let counted = total.as_deref().and_then(|t| t.parse::<u64>().ok());
    let total = total.unwrap_or_else(|| "*".to_owned());
    let range = if rows > 0 { format!("{offset}-{}/{total}", offset + rows - 1) } else { format!("*/{total}") };
    Some(Page { json, range, rows, total: counted })
}

pub(crate) fn json_answer(status: StatusCode, body: &Value) -> Answer {
    let mut answer = Response::new(Bytes::from(body.to_string()).into());
    *answer.status_mut() = status;
    answer.headers_mut().insert("content-type", HeaderValue::from_static("application/json; charset=utf-8"));
    answer
}

fn error_with(status: StatusCode, code: &str, message: String, details: Option<String>) -> Answer {
    error_full(status, code, message, details.map(Value::String), None)
}

fn error_full(status: StatusCode, code: &str, message: String, details: Option<Value>, hint: Option<String>) -> Answer {
    json_answer(status, &json!({ "code": code, "message": message, "details": details, "hint": hint }))
}

fn error(status: StatusCode, code: &str, message: String) -> Answer {
    error_with(status, code, message, None)
}

fn not_found() -> Answer {
    error(StatusCode::NOT_FOUND, "PGRST125", "Invalid path specified in request URL".to_owned())
}

fn refused(e: PlanError) -> Answer {
    error_full(StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST), e.code, e.message, e.details, e.hint)
}

/// When a database that could not be served is looked at again.
fn look_again(code: &str) -> Duration {
    if code == cache::SCHEMA_TOO_LARGE { TOO_LARGE_AGAIN } else { SETUP_AGAIN }
}

/// The database lacks what the platform sets up with the API (the project's state shows it, and
/// the node puts it back at its next start or update), or its schemas are too large.
fn not_set_up(code: &str) -> Answer {
    let message = if code == cache::SCHEMA_TOO_LARGE {
        "The schemas that this Data API exposes are too large for it"
    } else {
        "The Data API is not set up on this database yet. Retrying."
    };
    let mut a = error(StatusCode::SERVICE_UNAVAILABLE, "PGRST002", message.to_owned());
    a.headers_mut().insert("retry-after", HeaderValue::from(look_again(code).as_secs()));
    a
}

/// The statement ran, but its rows are not here. What it wrote is written, so the answer says that, and never
/// asks for the same again.
fn without_rows(why: Dropped, wrote: bool) -> Answer {
    let what = match why {
        Dropped::NoRoom if !wrote => return busy(),
        Dropped::NoRoom => "too much is being answered at once".to_owned(),
        Dropped::TooLarge => {
            format!("the answer is larger than {} MiB: ask for fewer rows or columns", ANSWER_MAX >> 20)
        }
    };
    let message = if wrote { format!("The change was made, but its rows cannot be returned: {what}") } else { what };
    let (status, code) = match why {
        Dropped::NoRoom => (StatusCode::SERVICE_UNAVAILABLE, "PGRST001"),
        Dropped::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "54000"),
    };
    error(status, code, message)
}

/// No room in the budget of bytes within the queue's wait.
fn busy() -> Answer {
    let mut a = error(
        StatusCode::SERVICE_UNAVAILABLE,
        "PGRST001",
        "Too much is being sent or answered at once; try again".to_owned(),
    );
    a.headers_mut().insert("retry-after", HeaderValue::from(1u32));
    a
}

/// A write was sent, and what came of it is not known. Without `Retry-After`: whoever did the same again could
/// do it twice.
fn lost() -> Answer {
    let message =
        "The connection to the database ended before it answered: it is not known whether the change was made";
    error(StatusCode::SERVICE_UNAVAILABLE, "PGRST001", message.to_owned())
}

fn unavailable(retry_after: u32) -> Answer {
    let mut a = error(StatusCode::SERVICE_UNAVAILABLE, "PGRST001", "The database is not available now".to_owned());
    a.headers_mut().insert("retry-after", HeaderValue::from(retry_after));
    a
}

/// The status of a database error: PostgREST's, but for a program limit.
fn error_status(code: &str, role: Role) -> StatusCode {
    match (code, code.get(..2).unwrap_or_default()) {
        ("42501", _) if role == Role::Anon => StatusCode::UNAUTHORIZED,
        ("42501", _) | (_, "0L" | "0P" | "28") => StatusCode::FORBIDDEN,
        ("23503" | "23505", _) => StatusCode::CONFLICT,
        ("25006", _) => StatusCode::METHOD_NOT_ALLOWED,
        ("42P01" | "42883", _) => StatusCode::NOT_FOUND,
        ("P0001", _) => StatusCode::BAD_REQUEST,
        ("42P17" | "53400", _) => StatusCode::INTERNAL_SERVER_ERROR,
        ("57P01", _) | (_, "08" | "53") => StatusCode::SERVICE_UNAVAILABLE,
        // An embed past its cap, for one: a smaller request is answered.
        (_, "54") => StatusCode::PAYLOAD_TOO_LARGE,
        // `RAISE SQLSTATE 'PT402'`: the status that the project's code asks for, if it is an error's.
        (_, "PT") => {
            let asked = code[2..].parse().ok().filter(|s| (400..600).contains(s));
            asked.and_then(|s| StatusCode::from_u16(s).ok()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }
        (_, "09" | "21" | "25" | "2D" | "38" | "39" | "3B" | "40" | "55" | "57" | "58" | "F0" | "HV" | "P0" | "XX") => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        _ => StatusCode::BAD_REQUEST,
    }
}

/// A database error, as far as the caller may know it ([`crate::errors`]).
fn server_error(e: &ServerError, role: Role) -> Answer {
    let Told { message, details, hint } = told(e, role);
    let body = json!({ "code": e.code, "message": message, "details": details, "hint": hint });
    json_answer(error_status(&e.code, role), &body)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    use bytes::{BufMut, Bytes, BytesMut};
    use hyper::StatusCode;
    use hyper::header::{HeaderMap, HeaderValue};
    use tokio::time::Instant;

    use super::{
        Connect, Loaded, Login, Media, Role, Service, apply_range, error_status, host_of, media, range_header,
        relation_of, request_cookies, request_headers, rows_body, search_path,
    };
    use crate::cache::{Cache, SCHEMA_TOO_LARGE};
    use crate::conn::{Conn, ConnError};
    use crate::pool::Dial;
    use crate::revocations::Revocations;
    use crate::run::Cancel;
    use crate::schema::Schema;

    /// A database that cannot be reached, which takes a moment to find out; how often that was tried.
    #[derive(Clone, Default)]
    struct Gone(Arc<AtomicUsize>);

    impl Dial for Gone {
        type Stream = tokio::net::TcpStream;

        async fn dial(&self) -> Result<Conn<Self::Stream>, ConnError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(50)).await;
            Err(ConnError::Timeout)
        }
    }

    impl Cancel for Gone {
        async fn cancel(&self, _key: Bytes, _origin: Option<SocketAddr>) {}
    }

    impl Connect for Gone {
        type D = Self;
        type C = Self;

        fn dialer(&self, _db_ref: &str, _login: Login) -> Self {
            self.clone()
        }

        fn canceller(&self) -> Arc<Self> {
            Arc::new(self.clone())
        }
    }

    #[tokio::test]
    async fn what_a_load_finds_out_holds_for_all_who_waited_for_it() {
        let gone = Gone::default();
        let service = Service::new(gone.clone(), Arc::new(RwLock::new(Revocations::new())));
        let (db, schemas) = (service.db("gone", None), ["public".to_owned()]);
        let ask = || async { service.cache(&db, "gone", &schemas).await.map(|_| ()).unwrap_err() };
        let (a, b, c) = tokio::join!(ask(), ask(), ask());
        assert_eq!([a.status(), b.status(), c.status()], [StatusCode::SERVICE_UNAVAILABLE; 3]);
        assert_eq!(gone.0.load(Ordering::Relaxed), 1, "one load for the three");
        assert_eq!(ask().await.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(gone.0.load(Ordering::Relaxed), 2, "who comes later looks again");

        // Found meanwhile: its schemas are too large.
        let loads = db.loading.lock().await;
        let finds = async {
            tokio::task::yield_now().await;
            *db.unset.lock().unwrap() = Some((Instant::now(), SCHEMA_TOO_LARGE));
            drop(loads);
        };
        let (answer, ()) = tokio::join!(ask(), finds);
        assert_eq!(answer.headers()["retry-after"], "30");
        assert_eq!(gone.0.load(Ordering::Relaxed), 2, "nobody looks again so soon");
    }

    #[tokio::test]
    async fn a_load_ends_though_the_client_who_asked_leaves() {
        let gone = Gone::default();
        let service = Service::new(gone.clone(), Arc::new(RwLock::new(Revocations::new())));
        let (db, schemas) = (service.db("gone", None), ["public".to_owned()]);
        let none = Arc::new(Schema::new());
        let old =
            Arc::new(Cache { version: None, anon: none.clone(), authenticated: none.clone(), service_role: none });
        let kept = Arc::downgrade(&old);
        *db.cache.write().unwrap() = Some(Loaded { cache: old, schemas: schemas.to_vec(), mark: 0 });
        assert!(service.cache(&db, "gone", &schemas).await.is_ok());

        // The schema changes. The first who asks for the new one leaves.
        db.mark.fetch_add(1, Ordering::AcqRel);
        let left = tokio::time::timeout(Duration::from_millis(10), service.cache(&db, "gone", &schemas)).await;
        assert!(left.is_err(), "it had to wait");
        assert!(kept.upgrade().is_none(), "the old cache does not stay beside the new one");
        assert!(service.cache(&db, "gone", &schemas).await.is_err(), "the old cache is not served again");
        assert_eq!(gone.0.load(Ordering::Relaxed), 1, "the load that was begun went on");
    }

    fn row(values: &[Option<&str>]) -> Bytes {
        let mut b = BytesMut::new();
        b.put_i16(i16::try_from(values.len()).unwrap());
        for v in values {
            match v {
                Some(v) => {
                    b.put_i32(i32::try_from(v.len()).unwrap());
                    b.put_slice(v.as_bytes());
                }
                None => b.put_i32(-1),
            }
        }
        b.freeze()
    }

    #[test]
    fn rows_become_the_array_and_the_range() {
        let rows = [row(&[None, Some(r#"{"id":1}"#)]), row(&[None, Some(r#"{"id":2}"#)])];
        let mut page = rows_body(rows.to_vec(), 10).unwrap();
        assert_eq!((page.range.as_str(), page.rows, page.total), ("10-11/*", 2, None));
        assert_eq!(&page.body(Media::Json).part(usize::MAX).0[..], br#"[{"id":1},{"id":2}]"#);
        let page = rows_body(vec![row(&[Some("7"), Some("{}")]), row(&[Some("7"), Some("{}")])], 4).unwrap();
        assert_eq!((page.range.as_str(), page.rows, page.total), ("4-5/7", 2, Some(7)));
        let mut page = rows_body(vec![row(&[Some("0"), None])], 0).unwrap();
        assert_eq!((page.range.as_str(), page.rows, page.total), ("*/0", 0, Some(0)));
        assert_eq!(&page.body(Media::Json).part(usize::MAX).0[..], b"[]");
        let page = rows_body(Vec::new(), 3).unwrap();
        assert_eq!((page.range.as_str(), page.rows, page.total), ("*/*", 0, None));
        assert!(rows_body(vec![row(&[Some("1")])], 0).is_none(), "not the plan's two columns");
    }

    #[test]
    fn an_error_has_postgrests_status() {
        for (code, status) in [
            ("08006", 503),
            ("0LP01", 403),
            ("21000", 500),
            ("22P02", 400),
            ("23502", 400),
            ("23503", 409),
            ("23505", 409),
            ("25006", 405),
            ("25P02", 500),
            ("28000", 403),
            ("40001", 500),
            ("42601", 400),
            ("42703", 400),
            ("42883", 404),
            ("42P01", 404),
            ("42P17", 500),
            ("44000", 400),
            ("53300", 503),
            ("53400", 500),
            ("54000", 413),
            ("57014", 500),
            ("57P01", 503),
            ("P0001", 400),
            ("P0002", 500),
            ("XX000", 500),
            ("OX001", 400),
            ("PT402", 402),
            ("PT599", 599),
            ("PT200", 500),
            ("PT600", 500),
            ("PTabc", 500),
            ("PT", 500),
            ("", 400),
        ] {
            assert_eq!(error_status(code, Role::Authenticated).as_u16(), status, "{code}");
        }
        assert_eq!(error_status("42501", Role::Anon), StatusCode::UNAUTHORIZED);
        assert_eq!(error_status("42501", Role::Authenticated), StatusCode::FORBIDDEN);
    }

    #[test]
    fn accept_and_range_are_read_as_postgrest_reads_them() {
        let with = |name: &'static str, value: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(name, HeaderValue::from_static(value));
            h
        };
        assert_eq!(media(&HeaderMap::new()), Ok(Media::Json));
        assert_eq!(media(&with("accept", "*/*")), Ok(Media::Json));
        assert_eq!(media(&with("accept", "application/vnd.pgrst.object+json;nulls=stripped")), Ok(Media::Object));
        assert_eq!(media(&with("accept", "text/html, application/json;q=0.9")), Ok(Media::Json));
        assert_eq!(media(&with("accept", "text/csv")), Err("text/csv".to_owned()));
        assert_eq!(range_header(&with("range", "0-4")), Some(Ok((0, Some(4)))));
        assert_eq!(range_header(&with("range", "5-")), Some(Ok((5, None))));
        assert_eq!(range_header(&with("range", "4-2")), Some(Err(())));
        assert_eq!(range_header(&with("range", "items=1-2")), None, "PostgREST ignores it");
        assert_eq!(range_header(&with("range", "x")), None);
        let mut q = crate::parse::parse_query("limit=3", &crate::parse::Limits::default()).unwrap();
        apply_range(&mut q, (1, Some(10)));
        assert_eq!((q.offset[0].value, q.limit[0].value), (1, 2), "rows 1 and 2 of 0..3");
        let mut q = crate::parse::parse_query("offset=2&limit=10", &crate::parse::Limits::default()).unwrap();
        apply_range(&mut q, (0, Some(4)));
        assert_eq!((q.offset[0].value, q.limit[0].value), (2, 3), "rows 2..5");
        let mut q = crate::parse::parse_query("", &crate::parse::Limits::default()).unwrap();
        apply_range(&mut q, (5, None));
        assert_eq!((q.offset[0].value, q.limit.len()), (5, 0));
    }

    #[test]
    fn the_request_is_read_carefully() {
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("P4K9.apps.example.com:443"));
        assert_eq!(host_of(&h).as_deref(), Some("p4k9.apps.example.com"));
        assert_eq!(relation_of("/notes").as_deref(), Some("notes"));
        assert_eq!(relation_of("/my%20notes").as_deref(), Some("my notes"));
        assert_eq!(relation_of("/a/b"), None);
        assert_eq!(relation_of("/"), None);
        assert_eq!(relation_of("/%zz"), None);
        h.insert("apikey", HeaderValue::from_static("oxs_secret"));
        h.insert("authorization", HeaderValue::from_static("Bearer oxs_secret"));
        h.insert("x-app", HeaderValue::from_static("1"));
        h.insert("cookie", HeaderValue::from_static("a=1; b = 2"));
        let headers: serde_json::Value = serde_json::from_str(&request_headers(&h)).unwrap();
        assert!(headers.get("apikey").is_none() && headers.get("authorization").is_none(), "no secret key in SQL");
        assert_eq!(headers["x-app"], "1");
        let cookies: serde_json::Value = serde_json::from_str(&request_cookies(&h)).unwrap();
        assert_eq!(cookies["b"], "2");
        assert_eq!(search_path("public"), "\"public\", \"extensions\"");
        assert_eq!(search_path("a\"b"), "\"a\"\"b\", \"public\", \"extensions\"");
    }
}
