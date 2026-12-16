//! The internal API (contract/insights.md "Internal protocol"). Only the
//! backend calls it: over the Unix socket (file permissions) or TCP with the
//! shard's bearer token.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::json;
use tokio::sync::oneshot;

use crate::event::{Incoming, check, micros};
use crate::journeys;
use crate::query::{self, Failed};
use crate::read::{Outcome, Readers, Refused};
use crate::store::{Job, Own, Refused as Unstored, Writer};
use crate::sync::Sync;

/// A batch id seen in the last 10 minutes is answered `202` again and not
/// stored twice (a retry after a lost answer).
const DEDUP_FOR: Duration = Duration::from_secs(600);
const DEDUP_MAX: usize = 20_000;
/// The largest batch: 5 000 events of at most ~1.5 KiB.
pub const MAX_BODY: usize = 8 << 20;

#[derive(Clone)]
pub struct App {
    pub writer: Writer,
    pub readers: Arc<Readers>,
    pub token: Option<Arc<str>>,
    pub shard: Arc<str>,
    /// The bucket copy; none: this shard cannot hand environments over.
    pub sync: Option<Arc<Sync>>,
    /// Batch ids of the last 10 minutes: whether each is stored (or still in flight).
    seen: Arc<Mutex<HashMap<String, (Instant, bool)>>>,
    /// The last (time, appended rows) health saw, and the rate since (events/s).
    rate: Arc<Mutex<(Instant, u64, f64)>>,
    /// Bytes of Parquet on disk, measured at most every minute.
    disk: Arc<Mutex<Option<(Instant, u64)>>>,
}

/// A batch id: new, being stored by an earlier try, or stored.
enum Seen {
    New,
    InFlight,
    Stored,
}

impl App {
    pub fn new(
        writer: Writer,
        readers: Arc<Readers>,
        token: Option<String>,
        shard: String,
        sync: Option<Arc<Sync>>,
    ) -> Self {
        Self {
            writer,
            readers,
            token: token.map(Into::into),
            shard: shard.into(),
            sync,
            seen: Arc::default(),
            rate: Arc::new(Mutex::new((Instant::now(), 0, 0.0))),
            disk: Arc::default(),
        }
    }

    /// What this shard knows of a batch id; a new one is remembered as in flight.
    fn seen(&self, id: &str) -> Seen {
        let mut seen = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if seen.len() >= DEDUP_MAX {
            seen.retain(|_, (at, _)| now.duration_since(*at) < DEDUP_FOR);
        }
        match seen.get(id) {
            Some((at, stored)) if now.duration_since(*at) < DEDUP_FOR => {
                if *stored {
                    Seen::Stored
                } else {
                    Seen::InFlight
                }
            }
            _ => {
                if seen.len() < DEDUP_MAX {
                    seen.insert(id.to_owned(), (now, false));
                }
                Seen::New
            }
        }
    }

    fn stored(&self, id: &str) {
        if let Some(entry) = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get_mut(id) {
            entry.1 = true;
        }
    }

    fn forget(&self, id: &str) {
        self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(id);
    }
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/internal/v1/ingest", post(ingest))
        .route("/internal/v1/health", get(health))
        .route("/internal/v1/flush", post(flush))
        .route("/internal/v1/counts", get(counts))
        .route("/internal/v1/query/query", post(query_general))
        .route("/internal/v1/query/overview", post(query_overview))
        .route("/internal/v1/query/realtime", post(query_realtime))
        .route("/internal/v1/query/funnel", post(query_funnel))
        .route("/internal/v1/query/retention", post(query_retention))
        .route("/internal/v1/query/paths", post(query_paths))
        .route("/internal/v1/query/users", post(query_users))
        .route("/internal/v1/query/user", post(query_user))
        .route("/internal/v1/query/sql", post(query_sql))
        .route("/internal/v1/query/attribution", post(query_attribution))
        .route("/internal/v1/erase", post(erase))
        .route("/internal/v1/retention", post(set_retention))
        .route("/internal/v1/environments/{environment_id}", axum::routing::delete(drop_environment))
        .route("/internal/v1/environments/{environment_id}/files", get(export_files))
        .route("/internal/v1/files/{*path}", get(export_file))
        .route("/internal/v1/upload", post(upload))
        .route("/internal/v1/uploads/start", post(start_uploads))
        .route("/internal/v1/environments", get(environments))
        .route("/internal/v1/environments/{environment_id}/seal", post(seal))
        .route("/internal/v1/environments/{environment_id}/unseal", post(unseal))
        .route("/internal/v1/environments/{environment_id}/release", post(release))
        .route("/internal/v1/environments/{environment_id}/import", post(import))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(app.clone(), auth))
        .with_state(app)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn auth(State(app): State<App>, req: Request, next: Next) -> Response {
    if let Some(token) = &app.token {
        let given = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        let ok = given.and_then(|v| v.strip_prefix("Bearer ")).is_some_and(|g| ct_eq(g.as_bytes(), token.as_bytes()));
        if !ok {
            return problem(StatusCode::UNAUTHORIZED, "unauthenticated", "a valid bearer token is required");
        }
    }
    next.run(req).await
}

fn problem(status: StatusCode, code: &str, detail: &str) -> Response {
    (status, axum::Json(json!({ "code": code, "detail": detail }))).into_response()
}

fn busy() -> Response {
    let mut r = problem(StatusCode::SERVICE_UNAVAILABLE, "busy", "the writer is busy; send again");
    r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    r
}

/// NDJSON, one event per line, `X-Batch-Id` required. `202` once durable.
async fn ingest(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(batch) = headers
        .get("x-batch-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_graphic()))
    else {
        return problem(StatusCode::BAD_REQUEST, "bad_request", "X-Batch-Id (1–64 visible characters) is required");
    };
    // Parsing a batch takes the one HTTP thread for a while: queries would wait behind it.
    let events = match tokio::task::spawn_blocking(move || parse_batch(&body)).await {
        Ok(Ok(events)) => events,
        Ok(Err(why)) => return problem(StatusCode::BAD_REQUEST, "bad_request", &why),
        Err(_) => return busy(),
    };
    match app.seen(batch) {
        Seen::Stored => {
            return (StatusCode::ACCEPTED, axum::Json(json!({ "stored": 0, "duplicate": true }))).into_response();
        }
        // An earlier try may still fail: answer when it is done.
        Seen::InFlight => return busy(),
        Seen::New => {}
    }
    let (tx, rx) = oneshot::channel();
    let received = micros(time::OffsetDateTime::now_utc());
    if app.writer.send(Job::Append(events, received, tx)).is_err() {
        app.forget(batch);
        return busy();
    }
    match rx.await {
        Ok(Ok(stored)) => {
            app.stored(batch);
            (StatusCode::ACCEPTED, axum::Json(json!({ "stored": stored }))).into_response()
        }
        Ok(Err(Unstored::Elsewhere { wrong_shard, sealed })) => {
            app.forget(batch);
            elsewhere(&wrong_shard, &sealed)
        }
        Ok(Err(Unstored::Failed(err))) => {
            app.forget(batch);
            tracing::error!(error = %err, "storing a batch failed");
            busy()
        }
        Err(_) => {
            app.forget(batch);
            busy()
        }
    }
}

/// The events of an NDJSON batch, checked; else why not, by line.
fn parse_batch(body: &[u8]) -> Result<Vec<(Incoming, i64)>, String> {
    let mut events = Vec::new();
    for (n, line) in body.split(|b| *b == b'\n').enumerate() {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let e: Incoming = serde_json::from_slice(line).map_err(|err| format!("line {}: {err}", n + 1))?;
        let at = check(&e).map_err(|why| format!("line {}: {why}", n + 1))?;
        events.push((e, at));
    }
    Ok(events)
}

/// Flushes staged rows to Parquet now (tests, and before an environment's upload).
async fn flush(State(app): State<App>) -> Response {
    let (tx, rx) = oneshot::channel();
    if app.writer.send(Job::Flush(tx)).is_err() {
        return busy();
    }
    match rx.await {
        Ok(Ok(rows)) => axum::Json(json!({ "flushed_rows": rows })).into_response(),
        Ok(Err(err)) => {
            tracing::error!(error = %err, "flush failed");
            problem(StatusCode::INTERNAL_SERVER_ERROR, "internal", "the flush failed")
        }
        Err(_) => busy(),
    }
}

/// Nothing of the batch was stored: `409` when an environment belongs to
/// another shard (the sender reloads its map), else `503` while sealed.
fn elsewhere(wrong_shard: &[uuid::Uuid], sealed: &[uuid::Uuid]) -> Response {
    let body = json!({ "wrong_shard": wrong_shard, "sealed": sealed });
    if wrong_shard.is_empty() {
        let mut r = (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(
                json!({ "code": "sealed", "detail": "an environment is moving; send again", "environments": body }),
            ),
        )
            .into_response();
        r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        r
    } else {
        (StatusCode::CONFLICT, axum::Json(json!({ "code": "wrong_shard", "detail": "an environment is owned by another shard", "environments": body }))).into_response()
    }
}

/// `409 wrong_shard` for a query about an environment that moved away.
fn moved(app: &App, env: uuid::Uuid) -> Option<Response> {
    (app.writer.own(env) == Own::Released).then(|| elsewhere(&[env], &[]))
}

fn no_bucket() -> Response {
    problem(
        StatusCode::CONFLICT,
        "no_bucket",
        "this shard has no bucket (OXA_ANALYTICS_S3_*); it cannot hand environments over",
    )
}

fn failed(what: &str, err: &str) -> Response {
    tracing::error!(error = %err, "{what} failed");
    problem(StatusCode::SERVICE_UNAVAILABLE, "unavailable", &format!("{what} failed; send again"))
}

/// Flushes, then copies every flush not yet in the bucket (a move's first copy).
async fn upload(State(app): State<App>) -> Response {
    let Some(sync) = app.sync.clone() else { return no_bucket() };
    let flushed = match app.writer.ask(Job::Flush).await {
        Ok(Ok(rows)) => rows,
        Ok(Err(e)) | Err(e) => return failed("the flush", &e),
    };
    match sync.upload().await {
        Ok(files) => axum::Json(json!({ "flushed_rows": flushed, "uploaded_files": files })).into_response(),
        Err(e) => failed("the upload", &e),
    }
}

/// Seals or releases (ingest refused from now on), flushes, then uploads.
async fn hand_over(app: App, env: uuid::Uuid, own: Own) -> Response {
    let Some(sync) = app.sync.clone() else { return no_bucket() };
    let flushed = match app.writer.ask(|tx| Job::Own(env, own, tx)).await {
        Ok(Ok(rows)) => rows,
        Ok(Err(e)) | Err(e) => return failed("the flush", &e),
    };
    // A release while uploads are held (the control plane releasing what
    // moved away while this shard was down) uploads nothing: those files stay local.
    let held = sync.stats.held.load(Ordering::Relaxed);
    let uploaded = if own == Own::Released && held { Ok(0) } else { sync.upload().await };
    match uploaded {
        Ok(files) => axum::Json(
            json!({ "environment_id": env, "state": own.as_str(), "flushed_rows": flushed, "uploaded_files": files }),
        )
        .into_response(),
        Err(e) => failed("the upload", &e),
    }
}

async fn seal(State(app): State<App>, Path(env): Path<uuid::Uuid>) -> Response {
    hand_over(app, env, Own::Sealed).await
}

async fn release(State(app): State<App>, Path(env): Path<uuid::Uuid>) -> Response {
    hand_over(app, env, Own::Released).await
}

/// Lets uploads begin: the control plane has released what moved away.
async fn start_uploads(State(app): State<App>) -> Response {
    let Some(sync) = app.sync.clone() else { return no_bucket() };
    sync.start();
    axum::Json(json!({ "held": false })).into_response()
}

/// Every environment with files here, or a state: the control plane
/// compares them with its placements after this shard was away.
/// Events each ingest flush stored, for the platform meter (counts.rs).
async fn counts(State(app): State<App>, axum::extract::RawQuery(q): axum::extract::RawQuery) -> Response {
    let ask = match crate::counts::Ask::parse(q.as_deref()) {
        Ok(ask) => ask,
        Err(why) => return problem(StatusCode::BAD_REQUEST, "bad_request", &why),
    };
    answer(app.readers.run(uuid::Uuid::nil(), move |conn, _| crate::counts::read(conn, &ask)).await)
}

async fn environments(State(app): State<App>) -> Response {
    let mut all: std::collections::BTreeMap<uuid::Uuid, &'static str> = std::collections::BTreeMap::new();
    let events = crate::store::events_dir(app.readers.data());
    for entry in std::fs::read_dir(events).into_iter().flatten().flatten() {
        if let Some(id) = entry.file_name().to_str().and_then(|n| n.strip_prefix("env=")).and_then(|n| n.parse().ok()) {
            all.insert(id, "open");
        }
    }
    for (id, (own, _)) in app.writer.owned.read().unwrap_or_else(std::sync::PoisonError::into_inner).iter() {
        all.insert(*id, own.as_str());
    }
    let list: Vec<_> = all.into_iter().map(|(id, state)| json!({ "id": id, "state": state })).collect();
    axum::Json(json!({ "environments": list })).into_response()
}

/// Takes ingest for the environment again (a move that failed before its flip).
async fn unseal(State(app): State<App>, Path(env): Path<uuid::Uuid>) -> Response {
    match app.writer.ask(|tx| Job::Own(env, Own::Open, tx)).await {
        Ok(Ok(_)) => axum::Json(json!({ "environment_id": env, "state": "open" })).into_response(),
        Ok(Err(e)) | Err(e) => failed("unsealing", &e),
    }
}

/// Downloads the environment's files from the bucket and takes it.
async fn import(State(app): State<App>, Path(env): Path<uuid::Uuid>) -> Response {
    let Some(sync) = app.sync.clone() else { return no_bucket() };
    match sync.import(env).await {
        Ok((files, downloaded)) => axum::Json(
            json!({ "environment_id": env, "state": "open", "files": files, "downloaded_files": downloaded }),
        )
        .into_response(),
        Err(e) => failed("the import", &e),
    }
}

fn answer(outcome: Outcome) -> Response {
    match outcome {
        Outcome::Done(Ok(v)) => axum::Json(v).into_response(),
        Outcome::Done(Err(Failed::Invalid(i))) => problem(StatusCode::UNPROCESSABLE_ENTITY, "invalid", &i.0),
        Outcome::Done(Err(Failed::TooLong)) => problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "query_too_large",
            "the query ran over 10 seconds; narrow the range or the dimensions",
        ),
        Outcome::Done(Err(Failed::Internal(e))) => {
            tracing::error!(error = %e, "query failed");
            problem(StatusCode::INTERNAL_SERVER_ERROR, "internal", "the query failed")
        }
        Outcome::Refused(Refused::Environment) => {
            problem(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "this environment already runs 2 queries")
        }
        Outcome::Refused(Refused::Busy) => {
            let mut r = problem(StatusCode::SERVICE_UNAVAILABLE, "busy", "too many queries at once; send again");
            r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            r
        }
    }
}

fn parse<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    serde_json::from_slice(body).map_err(|e| problem(StatusCode::UNPROCESSABLE_ENTITY, "invalid", &e.to_string()))
}

fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// The general query.
async fn query_general(State(app): State<App>, body: Bytes) -> Response {
    let q: query::Query = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let plan = match query::Plan::new(q, now()) {
        Ok(p) => p,
        Err(i) => return problem(StatusCode::UNPROCESSABLE_ENTITY, "invalid", &i.0),
    };
    let env = plan.environment_id();
    if let Some(r) = moved(&app, env) {
        return r;
    }
    answer(app.readers.run(env, move |conn, data| query::run(conn, data, &plan)).await)
}

/// Erasure (insights.md "Erasure tombstones"): `200 { done }`, `done` once the user's rows
/// are out of every file. The control plane sends it again until then.
async fn erase(State(app): State<App>, body: Bytes) -> Response {
    let r: crate::erase::Erase = match parse(&body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if let Err(why) = r.check() {
        return problem(StatusCode::BAD_REQUEST, "bad_request", &why);
    }
    match app.writer.ask(|tx| Job::Erase(r.clone(), tx)).await {
        Ok(Ok(done)) => axum::Json(json!({ "done": done })).into_response(),
        Ok(Err(e)) | Err(e) => failed("the erasure", &e),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RetentionBody {
    environments: Vec<RetentionOf>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RetentionOf {
    id: uuid::Uuid,
    days: u32,
}

/// Per-environment retention (insights.md "Retention per environment"), applied at once.
async fn set_retention(State(app): State<App>, body: Bytes) -> Response {
    let r: RetentionBody = match parse(&body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if r.environments.len() > 10_000 || r.environments.iter().any(|e| e.days > 3650) {
        return problem(StatusCode::BAD_REQUEST, "bad_request", "at most 10000 environments, days 0 to 3650");
    }
    let envs: Vec<(uuid::Uuid, u32)> = r.environments.iter().map(|e| (e.id, e.days)).collect();
    match app.writer.ask(|tx| Job::Retention(envs.clone(), tx)).await {
        Ok(Ok(days)) => axum::Json(json!({ "environments": envs.len(), "deleted_days": days })).into_response(),
        Ok(Err(e)) | Err(e) => failed("retention", &e),
    }
}

/// Purge (insights.md "Erasure tombstones"): the environment's rows here and in the bucket.
async fn drop_environment(State(app): State<App>, Path(env): Path<uuid::Uuid>) -> Response {
    match app.writer.ask(|tx| Job::Drop(env, tx)).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(e)) | Err(e) => failed("the purge", &e),
    }
}

/// Exports: the environment's files on some days, after the erasure rewrite.
async fn export_files(
    State(app): State<App>,
    Path(env): Path<uuid::Uuid>,
    axum::extract::RawQuery(q): axum::extract::RawQuery,
) -> Response {
    let (from, to) = match crate::export::days(q.as_deref()) {
        Ok(d) => d,
        Err(why) => return problem(StatusCode::BAD_REQUEST, "bad_request", &why),
    };
    if let Some(r) = moved(&app, env) {
        return r;
    }
    if let Err(e) = app.writer.ask(|tx| Job::Rewrite(Some(env), tx)).await.and_then(|r| r) {
        return failed("the rewrite", &e);
    }
    answer(
        app.readers
            .run(env, move |conn, data| {
                let newest: Option<String> = conn
                    .query_row("SELECT max(id) FROM flushes", [], |r| r.get(0))
                    .map_err(|e| Failed::Internal(e.to_string()))?;
                Ok(crate::export::list(data, env, from, to, newest.as_deref()))
            })
            .await,
    )
}

/// One listed file, streamed.
async fn export_file(State(app): State<App>, Path(path): Path<String>) -> Response {
    let Some(local) = crate::export::local(app.readers.data(), &path) else {
        return problem(StatusCode::NOT_FOUND, "not_found", "no such event file here");
    };
    match tokio::fs::File::open(&local).await {
        Ok(file) => (
            [(header::CONTENT_TYPE, "application/vnd.apache.parquet")],
            axum::body::Body::new(crate::export::FileBody::new(file)),
        )
            .into_response(),
        Err(_) => problem(StatusCode::NOT_FOUND, "not_found", "no such event file here"),
    }
}

/// Attribution (contract/insights.md "Attribution").
async fn query_attribution(State(app): State<App>, body: Bytes) -> Response {
    let q: crate::attribution::Attribution = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    if let Some(r) = moved(&app, env) {
        return r;
    }
    answer(app.readers.run(env, move |conn, data| crate::attribution::attribution(conn, data, q, now())).await)
}

async fn query_overview(State(app): State<App>, body: Bytes) -> Response {
    let q: query::Overview = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    if let Some(r) = moved(&app, env) {
        return r;
    }
    answer(app.readers.run(env, move |conn, data| query::overview(conn, data, q, now())).await)
}

async fn query_funnel(State(app): State<App>, body: Bytes) -> Response {
    let q: journeys::Funnel = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    if let Some(r) = moved(&app, env) {
        return r;
    }
    answer(app.readers.run(env, move |conn, data| journeys::funnel(conn, data, q, now())).await)
}

async fn query_retention(State(app): State<App>, body: Bytes) -> Response {
    let q: journeys::Retention = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    if let Some(r) = moved(&app, env) {
        return r;
    }
    answer(app.readers.run(env, move |conn, data| journeys::retention(conn, data, q, now())).await)
}

async fn query_paths(State(app): State<App>, body: Bytes) -> Response {
    let q: journeys::Paths = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    if let Some(r) = moved(&app, env) {
        return r;
    }
    answer(app.readers.run(env, move |conn, data| journeys::paths(conn, data, q, now())).await)
}

/// Identified users (users.rs).
async fn query_users(State(app): State<App>, body: Bytes) -> Response {
    let q: crate::users::Users = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    if let Some(r) = moved(&app, env) {
        return r;
    }
    answer(app.readers.run(env, move |conn, data| crate::users::users(conn, data, q, now())).await)
}

/// One user's timeline (users.rs).
async fn query_user(State(app): State<App>, body: Bytes) -> Response {
    let q: crate::users::User = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    if let Some(r) = moved(&app, env) {
        return r;
    }
    answer(app.readers.run(env, move |conn, data| crate::users::user(conn, data, q, now())).await)
}

async fn query_sql(State(app): State<App>, body: Bytes) -> Response {
    let q: crate::sql::Console = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    if let Some(r) = moved(&app, env) {
        return r;
    }
    answer(
        app.readers
            .run(env, move |conn, data| {
                let newest: Option<String> = conn
                    .query_row("SELECT max(id) FROM flushes", [], |r| r.get(0))
                    .map_err(|e| Failed::Internal(e.to_string()))?;
                let erased = crate::erase::erased(conn, env).map_err(Failed::Internal)?;
                crate::sql::run(data, newest.as_deref(), &erased, &q, crate::read::TIME_LIMIT)
            })
            .await,
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Realtime {
    environment_id: uuid::Uuid,
    /// Read the events of the 30 minutes, not the counts in memory (live.rs).
    #[serde(default)]
    exact: bool,
}

async fn query_realtime(State(app): State<App>, body: Bytes) -> Response {
    let q: Realtime = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    if let Some(r) = moved(&app, env) {
        return r;
    }
    if !q.exact {
        return axum::Json(crate::live::realtime(env, now())).into_response();
    }
    answer(app.readers.run(env, move |conn, data| query::realtime(conn, data, env, now())).await)
}

/// `smaps_rollup` of this process: (PSS, RSS) in KiB.
fn memory_kib() -> (Option<u64>, Option<u64>) {
    let Ok(text) = std::fs::read_to_string("/proc/self/smaps_rollup") else { return (None, None) };
    let field = |name: &str| {
        text.lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
    };
    (field("Pss:"), field("Rss:"))
}

/// Bytes under `dir`.
fn size_of(dir: &std::path::Path) -> u64 {
    let mut total = 0;
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        match entry.metadata() {
            Ok(m) if m.is_dir() => total += size_of(&entry.path()),
            Ok(m) => total += m.len(),
            Err(_) => {}
        }
    }
    total
}

async fn health(State(app): State<App>) -> Response {
    let s = &app.writer.stats;
    // Ingest per second over at least 10 s (placement weighs it).
    let events_per_s = {
        let mut rate = app.rate.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let appended = s.appended_rows.load(Ordering::Relaxed);
        let secs = rate.0.elapsed().as_secs_f64();
        if secs >= 10.0 {
            *rate = (Instant::now(), appended, appended.saturating_sub(rate.1) as f64 / secs);
        }
        rate.2
    };
    let cached = *app.disk.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let disk_bytes = match cached {
        Some((at, bytes)) if at.elapsed() < Duration::from_secs(60) => bytes,
        _ => {
            let dir = crate::store::events_dir(app.readers.data());
            let bytes = tokio::task::spawn_blocking(move || size_of(&dir)).await.unwrap_or(0);
            *app.disk.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((Instant::now(), bytes));
            bytes
        }
    };
    let (pss, rss) = memory_kib();
    let last = s.last_flush_at.load(Ordering::Relaxed);
    let rfc = |unix: i64| {
        (unix > 0)
            .then(|| time::OffsetDateTime::from_unix_timestamp(unix).ok())
            .flatten()
            .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
    };
    let (mut sealed, mut released) = (0, 0);
    for (own, _) in app.writer.owned.read().unwrap_or_else(std::sync::PoisonError::into_inner).values() {
        match own {
            Own::Sealed => sealed += 1,
            Own::Released => released += 1,
            Own::Open => {}
        }
    }
    let bucket = app.sync.as_ref().map(|sync| {
        let st = &sync.stats;
        json!({
            "pending_flushes": st.pending_flushes.load(Ordering::Relaxed),
            "uploaded_files": st.uploaded_files.load(Ordering::Relaxed),
            "last_upload_at": rfc(st.last_upload_at.load(Ordering::Relaxed)),
            "last_error": st.last_error.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone(),
            "held": st.held.load(Ordering::Relaxed),
            "expired_days": st.expired_days.load(Ordering::Relaxed),
        })
    });
    axum::Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "shard": &*app.shard,
        "staged_rows": s.staged_rows.load(Ordering::Relaxed),
        "appended_rows": s.appended_rows.load(Ordering::Relaxed),
        "flushed_rows": s.flushed_rows.load(Ordering::Relaxed),
        "last_flush_at": rfc(last),
        "disk_bytes": disk_bytes,
        "events_per_s": (events_per_s * 10.0).round() / 10.0,
        "bucket": bucket,
        "environments": { "sealed": sealed, "released": released },
        "sessions": s.sessions.load(Ordering::Relaxed),
        "pss_kib": pss,
        "rss_kib": rss,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }
}
