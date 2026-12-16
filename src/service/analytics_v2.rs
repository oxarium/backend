//! Analytics v2 answers (insights.md "Web analytics v2", "Answers"): the
//! backend checks the caller's access to the environment, adds the
//! environment and the project's time zone, and asks the environment's
//! `oxa-analytics` shard. The shard checks the query itself.

use std::time::Duration;

use hyper::body::Bytes;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::analytics::forward;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::analytics::ensure_enabled;
use crate::service::projects::project_access;
use crate::state::AppState;

/// The shard interrupts a query at 10 s; this leaves room for the answer.
const QUERY_TIMEOUT: Duration = Duration::from_secs(15);

/// The answers asked with `POST`.
pub const POST_KINDS: [&str; 7] = ["query", "overview", "funnel", "retention", "paths", "sql", "attribution"];

/// `kind`: one of [`POST_KINDS`], `realtime`, `users` or `user`.
pub async fn ask(state: &AppState, caller: &Caller, environment_id: Uuid, kind: &str, body: Value) -> AppResult<Bytes> {
    ensure_enabled(state)?;
    let embedded = state.analytics.embedded.get().cloned();
    let forward = state.analytics.forwarder(state.config.analytics_v2.as_ref());
    if forward.is_none() && embedded.is_none() {
        return Err(AppError::not_supported("analytics v2"));
    }
    let environment = repo::environments::get_ref(&state.db, environment_id).await?.ok_or_else(AppError::not_found)?;
    let (project, access) = project_access(state, caller, environment.project_id).await?;
    let sql = kind == "sql";
    access.require_in_project(if sql { Action::AnalyticsSql } else { Action::AnalyticsRead }, project.id)?;
    let Value::Object(mut body) = body else {
        return Err(AppError::bad_request("The body must be a JSON object."));
    };
    if body.contains_key("environment_id") {
        return Err(AppError::field("environment_id", "unknown_field"));
    }
    // The statement's hash for the audit log (never its text).
    let statement_hash = if sql {
        let text = body.get("sql").and_then(Value::as_str).unwrap_or_default();
        Some(data_encoding::HEXLOWER.encode(&crate::crypto::sha256(text.as_bytes())))
    } else {
        None
    };
    if !sql && kind != "realtime" && !body.contains_key("time_zone") {
        let settings = repo::analytics::settings(&state.db, project.id).await?;
        body.insert("time_zone".into(), Value::String(settings.time_zone));
    }
    // Embedded (self-host without a shard): answered here (embedded.rs).
    let Some(forward) = forward else {
        let Some(embedded) = embedded else { return Err(AppError::not_supported("analytics v2")) };
        let answer = embedded.answer(&state.db, environment.id, kind, Value::Object(body)).await?;
        return Ok(Bytes::from(serde_json::to_vec(&answer).map_err(AppError::internal)?));
    };
    body.insert("environment_id".into(), Value::String(environment.id.to_string()));
    let request = Bytes::from(serde_json::to_vec(&Value::Object(body)).map_err(AppError::internal)?);
    let path = format!("/internal/v1/query/{kind}");
    // A shard that no longer owns the environment says so (`409`): ask the
    // database where it went, once.
    let mut answer = None;
    for _ in 0..2 {
        let Some(shard) = forward.map.resolve(&state.db, &state.keyring, environment.id).await? else {
            return Err(AppError::analytics_unavailable(5));
        };
        if shard.state == "down" {
            return Err(AppError::analytics_unavailable(30));
        }
        let got =
            match forward::call(&shard, &path, "application/json", None, Some(request.clone()), QUERY_TIMEOUT).await {
                Ok(got) => got,
                Err(err) => {
                    tracing::warn!(error = %err, shard = %shard.name, "oxa-analytics did not answer a query");
                    return Err(AppError::analytics_unavailable(5));
                }
            };
        if got.status == hyper::StatusCode::CONFLICT && got.elsewhere().is_some() {
            forward.map.forget(&[environment.id]);
            continue;
        }
        answer = Some(got);
        break;
    }
    let Some(answer) = answer else { return Err(AppError::analytics_unavailable(1)) };
    if let Some(hash) = statement_hash {
        let duration_ms = serde_json::from_slice::<Value>(&answer.body).ok().and_then(|a| a["duration_ms"].as_u64());
        let audit = AuditCtx::from_caller(caller);
        repo::audit::insert(
            &state.db,
            &audit
                .event(Some(project.workspace_id), "analytics.sql_run")
                .resource(Resource::new("environment", environment.id, &environment.name))
                .project(project.id)
                .meta(json!({ "sql_sha256": hash, "status": answer.status.as_u16(), "duration_ms": duration_ms })),
        )
        .await?;
    }
    match answer.status.as_u16() {
        200 => Ok(answer.body),
        422 => {
            let problem: Map<String, Value> = serde_json::from_slice(&answer.body).unwrap_or_default();
            let detail = problem.get("detail").and_then(Value::as_str).unwrap_or("The query is not valid.").to_owned();
            let code = if problem.get("code").and_then(Value::as_str) == Some("query_too_large") {
                ErrorCode::QueryTooLarge
            } else {
                ErrorCode::ValidationFailed
            };
            Err(AppError::unprocessable(code, detail))
        }
        429 => Err(AppError::rate_limited(1)),
        503 => Err(AppError::analytics_unavailable(answer.retry_after.unwrap_or(1))),
        status => {
            tracing::error!(status, "oxa-analytics answered a query unexpectedly");
            Err(AppError::internal(format!("oxa-analytics answered {status}")))
        }
    }
}
