//! Reading logs (compute.md "Logs"): bounded search over stored chunks, a
//! deployment's own output, and the live tail. Developers and tokens with
//! `logs:read`; lines never reach audit events.

use std::collections::HashMap;
use std::io::{self, Write};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::compute::ensure_enabled;
use crate::compute::logs::{self, Criteria, Cursor, Scan, Subscription};
use crate::error::{AppError, AppResult, FieldError};
use crate::http::answers::{JsonText, Place};
use crate::policy::{Action, workspace_access};
use crate::principal::{Caller, Principal};
use crate::repo::{self, audit::Resource, logs::Filter};
use crate::service::AuditCtx;
use crate::service::compute::compute_access;
use crate::service::projects::access_within;
use crate::state::AppState;

const DEFAULT_LIMIT: usize = 200;
const MAX_LIMIT: usize = 1000;
const PING_EVERY: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const STREAMS: [&str; 4] = ["stdout", "stderr", "system", "build"];

#[derive(Debug, Default, Deserialize)]
pub struct LogsQuery {
    pub service_id: Option<String>,
    pub deployment_id: Option<String>,
    pub instance_id: Option<String>,
    pub stream: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub q: Option<String>,
    pub direction: Option<String>,
    pub limit: Option<String>,
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LogLine {
    #[serde(with = "time::serde::rfc3339")]
    pub ts: OffsetDateTime,
    pub stream: String,
    pub service_id: Option<Uuid>,
    pub service_name: Option<String>,
    pub instance_id: Option<Uuid>,
    pub deployment_id: Option<Uuid>,
    pub line: String,
}

/// What a page has after its lines.
#[derive(Debug, Serialize)]
struct Rest {
    next_cursor: Option<String>,
    complete: bool,
}

fn id(errors: &mut Vec<FieldError>, field: &'static str, value: Option<&str>) -> Option<Uuid> {
    let parsed = Uuid::try_parse(value?).ok();
    if parsed.is_none() {
        errors.push(FieldError::new(field, "invalid_format"));
    }
    parsed
}

fn instant(errors: &mut Vec<FieldError>, field: &'static str, value: Option<&str>) -> Option<OffsetDateTime> {
    let parsed = OffsetDateTime::parse(value?, &Rfc3339).ok();
    if parsed.is_none() {
        errors.push(FieldError::new(field, "invalid_format"));
    }
    parsed
}

fn limit(errors: &mut Vec<FieldError>, value: Option<&str>) -> usize {
    match value.map(str::parse::<usize>) {
        None => DEFAULT_LIMIT,
        Some(Ok(n)) if (1..=MAX_LIMIT).contains(&n) => n,
        Some(_) => {
            errors.push(FieldError::new("limit", "invalid_value"));
            DEFAULT_LIMIT
        }
    }
}

fn cursor(errors: &mut Vec<FieldError>, value: Option<&str>) -> Option<Cursor> {
    let parsed = value.filter(|v| v.len() <= 256).and_then(Cursor::decode);
    if value.is_some() && parsed.is_none() {
        errors.push(FieldError::new("cursor", "invalid_value"));
    }
    parsed
}

/// Whether the oldest lines come first.
fn forward(errors: &mut Vec<FieldError>, direction: Option<&str>, default: bool) -> bool {
    match direction {
        None => default,
        Some("forward") => true,
        Some("backward") => false,
        Some(_) => {
            errors.push(FieldError::new("direction", "invalid_value"));
            default
        }
    }
}

/// `{ "data": [LogLine], "next_cursor", "complete" }`. Each line is let go of when it is written, so a page is not there
/// twice.
fn written(lines: impl Iterator<Item = LogLine>, rest: &Rest) -> io::Result<JsonText> {
    let mut text = JsonText::default();
    text.write_all(b"{\"data\":[")?;
    for (at, line) in lines.enumerate() {
        if at > 0 {
            text.write_all(b",")?;
        }
        serde_json::to_writer(&mut text, &line)?;
    }
    text.write_all(b"],")?;
    text.write_all(&serde_json::to_vec(rest)?[1..])?;
    Ok(text)
}

async fn page(state: &AppState, project_id: Uuid, scan: Scan, place: &Place) -> AppResult<JsonText> {
    let found = logs::scan(state, scan, place).await?;
    let names: HashMap<Uuid, String> = repo::logs::service_names(&state.db, project_id).await?.into_iter().collect();
    let lines = found.lines.into_iter().map(|line| LogLine {
        ts: line.ts,
        stream: line.stream,
        service_name: line.service_id.and_then(|id| names.get(&id).cloned()),
        service_id: line.service_id,
        instance_id: line.instance_id,
        deployment_id: line.deployment_id,
        line: line.line,
    });
    let rest = Rest { next_cursor: found.next.map(|c| c.encode()), complete: found.complete };
    written(lines, &rest).map_err(AppError::internal)
}

/// The service that is asked for. What is no id is refused later, when the caller has been let in.
fn named(service_id: Option<&str>) -> Option<Uuid> {
    Uuid::try_parse(service_id?).ok()
}

/// `GET /v1/environments/{id}/logs`: runtime logs, newest first by default. Without a service those of the project's
/// own: an add-on's lines are there for whoever asks for them.
pub async fn search(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    q: LogsQuery,
    place: &Place,
) -> AppResult<JsonText> {
    let (env, access) = compute_access(state, caller, environment_id, named(q.service_id.as_deref())).await?;
    access.require_in_project(Action::LogsRead, env.project_id)?;
    ensure_enabled(state)?;
    let mut errors = Vec::new();
    let now = OffsetDateTime::now_utc();
    let since = instant(&mut errors, "since", q.since.as_deref()).unwrap_or(now - time::Duration::hours(1));
    let until = instant(&mut errors, "until", q.until.as_deref()).unwrap_or(now);
    if since > until {
        errors.push(FieldError::new("since", "invalid_value"));
    }
    if q.stream.as_deref().is_some_and(|s| !STREAMS.contains(&s)) {
        errors.push(FieldError::new("stream", "invalid_value"));
    }
    if q.q.as_deref().is_some_and(|text| text.chars().count() > 200) {
        errors.push(FieldError::new("q", "too_long"));
    }
    let forward = forward(&mut errors, q.direction.as_deref(), false);
    let scan = Scan {
        filter: Filter {
            environment_id: Some(env.id),
            service_id: id(&mut errors, "service_id", q.service_id.as_deref()),
            deployment_id: id(&mut errors, "deployment_id", q.deployment_id.as_deref()),
            instance_id: id(&mut errors, "instance_id", q.instance_id.as_deref()),
            runtime: Some(true),
            since: Some(since),
            until: Some(until),
        },
        criteria: Criteria {
            stream: q.stream,
            q: q.q.filter(|text| !text.is_empty()).map(|text| text.to_lowercase()),
            since: Some(since),
            until: Some(until),
        },
        forward,
        limit: limit(&mut errors, q.limit.as_deref()),
        cursor: cursor(&mut errors, q.cursor.as_deref()),
    };
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    page(state, env.project_id, scan, place).await
}

/// `GET /v1/deployments/{id}/logs`: build, migration and release-command
/// output, oldest first by default. Of a deployment that ended without
/// serving also what its services have printed: there stands why.
pub async fn of_deployment(
    state: &AppState,
    caller: &Caller,
    deployment_id: Uuid,
    q: LogsQuery,
    place: &Place,
) -> AppResult<JsonText> {
    let row = repo::compute::deployment(&state.db, deployment_id).await?.ok_or_else(AppError::not_found)?;
    let access = workspace_access(&state.db, &caller.principal, row.workspace_id).await?;
    let access = access_within(state, access, row.project_id).await?;
    access.require_in_project(Action::LogsRead, row.project_id)?;
    ensure_enabled(state)?;
    let mut errors = Vec::new();
    let never_served = row.finished_at.is_some() && row.switched_at.is_none();
    let scan = Scan {
        filter: Filter {
            environment_id: never_served.then_some(row.environment_id),
            deployment_id: Some(deployment_id),
            runtime: (!never_served).then_some(false),
            ..Filter::default()
        },
        criteria: Criteria::default(),
        forward: forward(&mut errors, q.direction.as_deref(), true),
        limit: limit(&mut errors, q.limit.as_deref()),
        cursor: cursor(&mut errors, q.cursor.as_deref()),
    };
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    page(state, row.project_id, scan, place).await
}

fn event(name: &str, data: &impl Serialize) -> Bytes {
    let json = serde_json::to_string(data).unwrap_or_else(|_| "{}".to_owned());
    Bytes::from(format!("event: {name}\ndata: {json}\n\n"))
}

struct Tail {
    state: AppState,
    subscription: Subscription,
    environment_id: Uuid,
    service_id: Option<Uuid>,
    instance_id: Option<Uuid>,
    names: HashMap<Uuid, String>,
    ping: tokio::time::Interval,
    pings: u32,
    idle_until: tokio::time::Instant,
}

impl Tail {
    /// The next event (`None`: the stream ends).
    async fn next(&mut self) -> Option<Bytes> {
        loop {
            tokio::select! {
                received = self.subscription.rx.recv() => match received {
                    Ok(line) => {
                        if self.service_id.is_some_and(|s| line.service_id != Some(s))
                            || self.instance_id.is_some_and(|i| line.instance_id != i)
                        {
                            continue;
                        }
                        self.idle_until = tokio::time::Instant::now() + IDLE_TIMEOUT;
                        let mut line = (*line).clone();
                        line.service_name = line.service_id.and_then(|id| self.names.get(&id).cloned());
                        return Some(event("line", &line));
                    }
                    // Too slow for the stream: the missed lines are in the stored logs.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                },
                _ = self.ping.tick() => {
                    if tokio::time::Instant::now() >= self.idle_until {
                        return None;
                    }
                    self.pings += 1;
                    // Keeps the agents' `log_tails` entries in the future.
                    if self.pings.is_multiple_of(4)
                        && let Err(err) = logs::refresh(&self.state, self.environment_id).await
                    {
                        tracing::warn!(error = ?err, "refreshing log tails failed");
                    }
                    return Some(event("ping", &json!({})));
                }
            }
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct StreamQuery {
    pub service_id: Option<String>,
    pub instance_id: Option<String>,
}

/// `GET /v1/environments/{id}/logs/stream`: Server-Sent Events, `line` per
/// log line and `ping` every 15 s; ends after 15 min without a line.
pub async fn stream(state: &AppState, caller: &Caller, environment_id: Uuid, q: StreamQuery) -> AppResult<Response> {
    let (env, access) = compute_access(state, caller, environment_id, named(q.service_id.as_deref())).await?;
    access.require_in_project(Action::LogsRead, env.project_id)?;
    ensure_enabled(state)?;
    let mut errors = Vec::new();
    let service_id = id(&mut errors, "service_id", q.service_id.as_deref());
    let instance_id = id(&mut errors, "instance_id", q.instance_id.as_deref());
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let account = match &caller.principal {
        Principal::Account(a) => a.account_id,
        Principal::Token(t) => t.token_id,
    };
    let subscription = logs::subscribe(state, env.id, account)?;
    repo::audit::insert(
        &state.db,
        &AuditCtx::from_caller(caller)
            .event(Some(env.workspace_id), "log.tail_opened")
            .resource(Resource::new("environment", env.id, &env.name))
            .project(env.project_id)
            .meta(json!({ "service_id": service_id, "instance_id": instance_id })),
    )
    .await?;
    logs::refresh(state, env.id).await?;
    let names = repo::logs::service_names(&state.db, env.project_id).await?.into_iter().collect();
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let tail = Tail {
        state: state.clone(),
        subscription,
        environment_id: env.id,
        service_id,
        instance_id,
        names,
        ping,
        pings: 0,
        idle_until: tokio::time::Instant::now() + IDLE_TIMEOUT,
    };
    let events = futures_util::stream::unfold(tail, |mut tail| async move {
        tail.next().await.map(|bytes| (Ok::<_, std::convert::Infallible>(bytes), tail))
    });
    Response::builder()
        .header(hyper::header::CONTENT_TYPE, "text/event-stream")
        .header(hyper::header::CACHE_CONTROL, "no-store")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(events))
        .map_err(AppError::internal)
}
