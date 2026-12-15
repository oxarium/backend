//! Analytics v2 answers (insights.md "Web analytics v2", "Answers"): the
//! backend checks the caller's access to the environment, adds the
//! environment and the project's time zone, and asks the environment's
//! `oxa-analytics` shard. The shard checks the query itself.

use std::time::Duration;

use hyper::body::Bytes;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::analytics::forward;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo;
use crate::service::analytics::ensure_enabled;
use crate::service::projects::project_access;
use crate::state::AppState;

/// The shard interrupts a query at 10 s; this leaves room for the answer.
const QUERY_TIMEOUT: Duration = Duration::from_secs(15);

/// The answers asked with `POST`.
pub const POST_KINDS: [&str; 5] = ["query", "overview", "funnel", "retention", "paths"];

/// `kind`: one of [`POST_KINDS`], or `realtime`.
pub async fn ask(state: &AppState, caller: &Caller, environment_id: Uuid, kind: &str, body: Value) -> AppResult<Bytes> {
    ensure_enabled(state)?;
    let Some(config) = &state.config.analytics_v2 else {
        return Err(AppError::not_supported("analytics v2"));
    };
    let environment = repo::environments::get_ref(&state.db, environment_id).await?.ok_or_else(AppError::not_found)?;
    let (project, access) = project_access(state, caller, environment.project_id).await?;
    access.require_in_project(Action::AnalyticsRead, project.id)?;
    let Value::Object(mut body) = body else {
        return Err(AppError::bad_request("The body must be a JSON object."));
    };
    if body.contains_key("environment_id") {
        return Err(AppError::field("environment_id", "unknown_field"));
    }
    if kind != "realtime" && !body.contains_key("time_zone") {
        let settings = repo::analytics::settings(&state.db, project.id).await?;
        body.insert("time_zone".into(), Value::String(settings.time_zone));
    }
    body.insert("environment_id".into(), Value::String(environment.id.to_string()));
    let request = Bytes::from(serde_json::to_vec(&Value::Object(body)).map_err(AppError::internal)?);
    let path = format!("/internal/v1/query/{kind}");
    let answer = match forward::call(config, &path, "application/json", None, request, QUERY_TIMEOUT).await {
        Ok(answer) => answer,
        Err(err) => {
            tracing::warn!(error = %err, "oxa-analytics did not answer a query");
            return Err(AppError::analytics_unavailable(5));
        }
    };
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
