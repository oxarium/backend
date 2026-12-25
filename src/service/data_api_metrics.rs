//! `GET /v1/projects/{id}/data-api/metrics?environment_id=&range=` (insights.md "The Data API, as
//! built"): requests, errors and latency of the Data API in one environment, over the same ranges as
//! the other series.

use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::data_api_metrics::{self as repo, Row};
use crate::service::databases::metrics_range;
use crate::service::projects::project_access;
use crate::state::AppState;

/// The steps that an answer's time is counted in, by their upper bound in milliseconds
/// (fleet-protocol.md "Data API service"). One more takes the rest: those end where the HTTP router
/// stops to wait.
const STEPS_MS: [u32; LATENCY_STEPS] = [
    1, 2, 3, 5, 7, 10, 15, 20, 30, 50, 75, 100, 150, 200, 300, 500, 750, 1000, 2000, 5000, 10_000, 20_000, 30_000,
    60_000, 90_000,
];
pub const LATENCY_STEPS: usize = 25;

#[derive(Debug, Default, Deserialize)]
pub struct MetricsQuery {
    pub environment_id: Option<String>,
    pub range: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DataApiMetrics {
    pub environment_id: Uuid,
    pub range: String,
    pub step_s: i64,
    pub at: Vec<String>,
    pub requests: Vec<Option<i64>>,
    pub errors_4xx: Vec<Option<i64>>,
    pub errors_5xx: Vec<Option<i64>>,
    pub latency_p50_ms: Vec<Option<u32>>,
    pub latency_p95_ms: Vec<Option<u32>>,
    pub totals: Totals,
}

/// The whole range. Its p95 is that of all its answers, not the worst of the buckets.
#[derive(Debug, Serialize)]
pub struct Totals {
    pub requests: i64,
    pub errors_4xx: i64,
    pub errors_5xx: i64,
    pub latency_p50_ms: Option<u32>,
    pub latency_p95_ms: Option<u32>,
}

/// Counts added up.
#[derive(Debug, Default)]
struct Sum {
    requests: i64,
    errors_4xx: i64,
    errors_5xx: i64,
    latency: [i64; LATENCY_STEPS],
}

impl Sum {
    fn add(&mut self, row: &Row) {
        self.requests += row.requests;
        self.errors_4xx += row.errors_4xx;
        self.errors_5xx += row.errors_5xx;
        for (sum, n) in self.latency.iter_mut().zip(&row.latency) {
            *sum += i64::from(*n);
        }
    }

    /// The end of the step that holds the answer which `percent` of all did not take longer than.
    fn latency_ms(&self, percent: i64) -> Option<u32> {
        let all: i64 = self.latency.iter().sum();
        let mut left = (all * percent + 99) / 100;
        for (n, end) in self.latency.iter().zip(STEPS_MS) {
            left -= n;
            if left <= 0 && *n > 0 {
                return Some(end);
            }
        }
        None
    }
}

pub async fn metrics(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    query: MetricsQuery,
) -> AppResult<DataApiMetrics> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::MetricsRead, project.id)?;
    let environment_id = match query.environment_id.as_deref() {
        None | Some("") => return Err(AppError::field("environment_id", "required")),
        Some(raw) => {
            crate::validation::parse_uuid(raw).ok_or_else(|| AppError::field("environment_id", "invalid_format"))?
        }
    };
    let (span, step) = metrics_range(query.range.as_deref())?;
    let mut conn = state.db.acquire().await?;
    let database =
        repo::environment_database(&mut *conn, project.id, environment_id).await?.ok_or_else(AppError::not_found)?;

    let points = span.whole_seconds() / step;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let first = now - now.rem_euclid(step) - (points - 1) * step;
    let from = OffsetDateTime::from_unix_timestamp(first).map_err(AppError::internal)?;
    let n = usize::try_from(points).unwrap_or(0);
    let mut out = DataApiMetrics {
        environment_id,
        range: query.range.unwrap_or_else(|| "24h".to_owned()),
        step_s: step,
        at: (0..points)
            .filter_map(|k| OffsetDateTime::from_unix_timestamp(first + k * step).ok())
            .map(|t| t.format(&Rfc3339).unwrap_or_default())
            .collect(),
        requests: vec![None; n],
        errors_4xx: vec![None; n],
        errors_5xx: vec![None; n],
        latency_p50_ms: vec![None; n],
        latency_p95_ms: vec![None; n],
        totals: Totals { requests: 0, errors_4xx: 0, errors_5xx: 0, latency_p50_ms: None, latency_p95_ms: None },
    };
    // The rows come in the order of time: one bucket's counts and the range's are in memory.
    let mut all = Sum::default();
    if let Some(database_id) = database {
        let mut rows = repo::rows(&mut conn, database_id, from, step == 3600);
        let mut open: Option<(usize, Sum)> = None;
        while let Some(row) = rows.try_next().await? {
            let Ok(i) = usize::try_from((row.bucket.unix_timestamp() - first) / step) else { continue };
            if i >= n {
                // The next bucket began while this was read.
                continue;
            }
            all.add(&row);
            if open.as_ref().is_none_or(|(at, _)| *at != i) {
                if let Some((at, sum)) = open.take() {
                    out.set(at, &sum);
                }
                open = Some((i, Sum::default()));
            }
            if let Some((_, sum)) = open.as_mut() {
                sum.add(&row);
            }
        }
        if let Some((at, sum)) = open {
            out.set(at, &sum);
        }
    }
    conn.done();
    out.totals = Totals {
        requests: all.requests,
        errors_4xx: all.errors_4xx,
        errors_5xx: all.errors_5xx,
        latency_p50_ms: all.latency_ms(50),
        latency_p95_ms: all.latency_ms(95),
    };
    Ok(out)
}

impl DataApiMetrics {
    fn set(&mut self, i: usize, sum: &Sum) {
        self.requests[i] = Some(sum.requests);
        self.errors_4xx[i] = Some(sum.errors_4xx);
        self.errors_5xx[i] = Some(sum.errors_5xx);
        self.latency_p50_ms[i] = sum.latency_ms(50);
        self.latency_p95_ms[i] = sum.latency_ms(95);
    }
}

#[cfg(test)]
mod tests {
    use super::{LATENCY_STEPS, Row, Sum};

    fn of(counts: &[(usize, i32)]) -> Sum {
        let mut latency = vec![0; LATENCY_STEPS];
        for (step, n) in counts {
            latency[*step] = *n;
        }
        let requests = latency.iter().copied().map(i64::from).sum();
        let mut sum = Sum::default();
        let bucket = time::OffsetDateTime::UNIX_EPOCH;
        sum.add(&Row { bucket, requests, errors_4xx: 0, errors_5xx: 0, latency });
        sum
    }

    #[test]
    fn a_latency_is_the_end_of_the_step_that_holds_it() {
        let both = |s: &Sum| (s.latency_ms(50), s.latency_ms(95));
        assert_eq!(both(&Sum::default()), (None, None), "no answer, no latency");
        assert_eq!(both(&of(&[(3, 1)])), (Some(5), Some(5)));
        // 95 of 100 within 5 ms: p95 is there; one more slow one, and it is not.
        assert_eq!(both(&of(&[(3, 95), (18, 5)])), (Some(5), Some(5)));
        assert_eq!(both(&of(&[(3, 94), (18, 6)])), (Some(5), Some(2000)));
        assert_eq!(
            both(&of(&[(0, 1), (24, 1)])),
            (Some(1), Some(90_000)),
            "past the last step: where the router stops"
        );
        // One slow answer in a day of a quiet project is not its p95.
        assert_eq!(both(&of(&[(5, 30), (19, 1)])), (Some(10), Some(10)));
    }

    #[test]
    fn a_shorter_list_ends_in_zeros() {
        let mut sum = of(&[(2, 4)]);
        let bucket = time::OffsetDateTime::UNIX_EPOCH;
        sum.add(&Row { bucket, requests: 1, errors_4xx: 1, errors_5xx: 0, latency: vec![0, 1] });
        assert_eq!((sum.requests, sum.errors_4xx, sum.latency[1], sum.latency[2]), (5, 1, 1, 4));
    }
}
