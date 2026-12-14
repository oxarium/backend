//! `GET /v1/services/{id}/metrics?environment_id=&range=` (OB-01): the same
//! shape as a database's series (insights.md "Services, as built").

use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::repo;
use crate::service::databases::{metrics_range, state_spans};
use crate::state::AppState;

pub async fn metrics(
    state: &AppState,
    caller: &Caller,
    service_id: Uuid,
    environment_id: Uuid,
    range: Option<&str>,
) -> AppResult<Value> {
    let service = repo::compute::service(&state.db, service_id).await?.ok_or_else(AppError::not_found)?;
    let access = workspace_access(&state.db, &caller.principal, service.workspace_id).await?;
    access.ensure_project_visible(service.project_id)?;
    access.require_in_project(Action::MetricsRead, service.project_id)?;
    let (span, step) = metrics_range(range)?;
    let runtime =
        repo::compute::runtime(&state.db, environment_id, service_id).await?.ok_or_else(AppError::not_found)?;
    let points = span.whole_seconds() / step;
    let now = OffsetDateTime::now_utc();
    let last = now.unix_timestamp() - now.unix_timestamp().rem_euclid(step);
    let first = last - (points - 1) * step;
    let from = OffsetDateTime::from_unix_timestamp(first).map_err(AppError::internal)?;
    let step_s = i32::try_from(step).unwrap_or(3600);
    let buckets = repo::service_metrics::buckets(&state.db, runtime.id, step_s, from, step == 3600).await?;
    let n = usize::try_from(points).unwrap_or(0);
    let mut series: [Vec<Value>; 9] = std::array::from_fn(|_| vec![Value::Null; n]);
    for b in &buckets {
        let Ok(i) = usize::try_from((b.bucket.unix_timestamp() - first) / step) else { continue };
        if i >= n {
            continue;
        }
        let values = [
            json!(b.cpu_millis.map(|c| c.round() as i64)),
            json!(b.memory_bytes),
            json!(b.requests),
            json!(b.errors_5xx),
            json!(b.latency_p50_ms),
            json!(b.latency_p95_ms),
            json!(b.bytes_out),
            json!(b.wakes),
            json!(b.restarts),
        ];
        for (s, v) in series.iter_mut().zip(values) {
            s[i] = v;
        }
    }
    let at: Vec<String> = (0..points)
        .filter_map(|k| OffsetDateTime::from_unix_timestamp(first + k * step).ok())
        .map(|t| t.format(&Rfc3339).unwrap_or_default())
        .collect();
    let [cpu, memory, requests, errors, p50, p95, bytes_out, wakes, restarts] = series;
    Ok(json!({
        "service_id": service_id,
        "environment_id": environment_id,
        "range": range.unwrap_or("24h"),
        "step_s": step,
        "at": at,
        "cpu_millis": cpu,
        "memory_bytes": memory,
        "requests": requests,
        "errors_5xx": errors,
        "latency_p50_ms": p50,
        "latency_p95_ms": p95,
        "bytes_out": bytes_out,
        "wakes": wakes,
        "restarts": restarts,
        "states": state_spans(repo::service_metrics::state_events(&state.db, runtime.id, from).await?, from),
    }))
}
