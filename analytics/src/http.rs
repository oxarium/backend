//! The internal API (contract/insights.md "Internal protocol"). Only the
//! backend calls it: over the Unix socket (file permissions) or TCP with the
//! shard's bearer token.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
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
use crate::store::{Job, Writer};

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
    seen: Arc<Mutex<HashMap<String, Instant>>>,
}

impl App {
    pub fn new(writer: Writer, readers: Arc<Readers>, token: Option<String>, shard: String) -> Self {
        Self { writer, readers, token: token.map(Into::into), shard: shard.into(), seen: Arc::default() }
    }

    /// Whether `id` was seen recently; remembers it either way.
    fn seen_before(&self, id: &str) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        if seen.len() >= DEDUP_MAX {
            seen.retain(|_, at| now.duration_since(*at) < DEDUP_FOR);
        }
        match seen.get(id) {
            Some(at) if now.duration_since(*at) < DEDUP_FOR => true,
            _ => {
                if seen.len() < DEDUP_MAX {
                    seen.insert(id.to_owned(), now);
                }
                false
            }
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
        .route("/internal/v1/query/query", post(query_general))
        .route("/internal/v1/query/overview", post(query_overview))
        .route("/internal/v1/query/realtime", post(query_realtime))
        .route("/internal/v1/query/funnel", post(query_funnel))
        .route("/internal/v1/query/retention", post(query_retention))
        .route("/internal/v1/query/paths", post(query_paths))
        .route("/internal/v1/query/sql", post(query_sql))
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
    let mut events = Vec::new();
    for (n, line) in body.split(|b| *b == b'\n').enumerate() {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let e: Incoming = match serde_json::from_slice(line) {
            Ok(e) => e,
            Err(err) => return problem(StatusCode::BAD_REQUEST, "bad_request", &format!("line {}: {err}", n + 1)),
        };
        match check(&e) {
            Ok(at) => events.push((e, at)),
            Err(why) => return problem(StatusCode::BAD_REQUEST, "bad_request", &format!("line {}: {why}", n + 1)),
        }
    }
    if app.seen_before(batch) {
        return (StatusCode::ACCEPTED, axum::Json(json!({ "stored": 0, "duplicate": true }))).into_response();
    }
    let (tx, rx) = oneshot::channel();
    let received = micros(time::OffsetDateTime::now_utc());
    if app.writer.send(Job::Append(events, received, tx)).is_err() {
        app.forget(batch);
        return busy();
    }
    match rx.await {
        Ok(Ok(stored)) => (StatusCode::ACCEPTED, axum::Json(json!({ "stored": stored }))).into_response(),
        Ok(Err(err)) => {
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
    answer(app.readers.run(env, move |conn, data| query::run(conn, data, &plan)).await)
}

async fn query_overview(State(app): State<App>, body: Bytes) -> Response {
    let q: query::Overview = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    answer(app.readers.run(env, move |conn, data| query::overview(conn, data, q, now())).await)
}

async fn query_funnel(State(app): State<App>, body: Bytes) -> Response {
    let q: journeys::Funnel = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    answer(app.readers.run(env, move |conn, data| journeys::funnel(conn, data, q, now())).await)
}

async fn query_retention(State(app): State<App>, body: Bytes) -> Response {
    let q: journeys::Retention = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    answer(app.readers.run(env, move |conn, data| journeys::retention(conn, data, q, now())).await)
}

async fn query_paths(State(app): State<App>, body: Bytes) -> Response {
    let q: journeys::Paths = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    answer(app.readers.run(env, move |conn, data| journeys::paths(conn, data, q, now())).await)
}

async fn query_sql(State(app): State<App>, body: Bytes) -> Response {
    let q: crate::sql::Console = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
    answer(
        app.readers
            .run(env, move |conn, data| {
                let newest: Option<String> = conn
                    .query_row("SELECT max(id) FROM flushes", [], |r| r.get(0))
                    .map_err(|e| Failed::Internal(e.to_string()))?;
                crate::sql::run(data, newest.as_deref(), &q, crate::read::TIME_LIMIT)
            })
            .await,
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Realtime {
    environment_id: uuid::Uuid,
}

async fn query_realtime(State(app): State<App>, body: Bytes) -> Response {
    let q: Realtime = match parse(&body) {
        Ok(q) => q,
        Err(r) => return r,
    };
    let env = q.environment_id;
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

async fn health(State(app): State<App>) -> Response {
    let s = &app.writer.stats;
    let (pss, rss) = memory_kib();
    let last = s.last_flush_at.load(Ordering::Relaxed);
    axum::Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "shard": &*app.shard,
        "staged_rows": s.staged_rows.load(Ordering::Relaxed),
        "appended_rows": s.appended_rows.load(Ordering::Relaxed),
        "flushed_rows": s.flushed_rows.load(Ordering::Relaxed),
        "last_flush_at": (last > 0).then(|| time::OffsetDateTime::from_unix_timestamp(last).ok()
            .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())).flatten(),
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
