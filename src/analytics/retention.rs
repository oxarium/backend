//! Retention per environment (contract insights.md "Retention per environment"): the plan in
//! force decides how long an environment's analytics are kept. Nightly at 02:00 UTC every
//! shard is told the days of each environment it holds. Without platform billing nothing is
//! sent and the shard's `OXA_ANALYTICS_RETENTION_DAYS` applies to everything.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use hyper::body::Bytes;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::analytics::forward;
use crate::error::AppResult;
use crate::state::AppState;

/// Team and Enterprise: 25 months.
const LONGEST: u32 = 760;

/// `PLAN_ANALYTICS_RETENTION_DAYS` (`free,paid`, default `30,400`).
fn pair() -> [u32; 2] {
    static PAIR: OnceLock<[u32; 2]> = OnceLock::new();
    *PAIR.get_or_init(|| {
        let raw = std::env::var("PLAN_ANALYTICS_RETENTION_DAYS").ok();
        let parsed = raw.as_deref().and_then(|r| {
            let (a, b) = r.split_once(',')?;
            Some([a.trim().parse().ok()?, b.trim().parse().ok()?])
                .filter(|p: &[u32; 2]| p.iter().all(|d| (1..=3650).contains(d)))
        });
        if raw.as_deref().is_some_and(|r| !r.trim().is_empty()) && parsed.is_none() {
            tracing::warn!("PLAN_ANALYTICS_RETENTION_DAYS is not `free,paid` (days 1–3650): using 30,400");
        }
        parsed.unwrap_or([30, 400])
    })
}

/// The days a plan keeps analytics.
pub fn days_of_plan(plan: &str, paid: bool) -> u32 {
    match plan {
        "team" | "enterprise" => LONGEST,
        _ => pair()[usize::from(paid)],
    }
}

/// The days of a workspace's plan in force; `None` without platform billing.
pub async fn days_of_workspace(state: &AppState, workspace_id: Uuid) -> AppResult<Option<u32>> {
    let limits = crate::platform::limits::of(state, &state.db, workspace_id).await?;
    Ok(limits.map(|l| days_of_plan(&l.plan, l.paid)))
}

/// The minute job: once a day from 02:00 UTC.
pub async fn tick(state: &AppState) {
    static LAST: Mutex<Option<time::Date>> = Mutex::new(None);
    let now = OffsetDateTime::now_utc();
    if now.hour() < 2 {
        return;
    }
    {
        let mut last = LAST.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *last == Some(now.date()) {
            return;
        }
        *last = Some(now.date());
    }
    match run(state).await {
        Ok(n) => tracing::info!(environments = n, "analytics retention sent to the shards"),
        Err(err) => tracing::warn!(error = %err, "analytics retention not sent; tomorrow again"),
    }
}

/// Sends every shard its environments' days, and the recent erasures again. Returns how many
/// environments were told.
pub async fn run(state: &AppState) -> AppResult<usize> {
    let Some(forward) = state.analytics.forwarder(state.config.analytics_v2.as_ref()) else { return Ok(0) };
    forward.map.refresh(&state.db, &state.keyring, true).await?;
    if let Err(err) = super::erasure::resend_recent(state, &forward.map).await {
        tracing::warn!(error = %err, "recent analytics erasures not sent again");
    }
    if !state.config.platform.enabled {
        return Ok(0);
    }
    let places: Vec<(Uuid, Uuid, Uuid)> = sqlx::query_as(
        "SELECT p.environment_id, p.shard_id, pr.workspace_id FROM analytics_placements p \
           JOIN environments e ON e.id = p.environment_id JOIN projects pr ON pr.id = e.project_id",
    )
    .fetch_all(&state.db)
    .await?;
    let mut days: HashMap<Uuid, u32> = HashMap::new();
    let mut by_shard: BTreeMap<Uuid, Vec<serde_json::Value>> = BTreeMap::new();
    for (env, shard, workspace) in &places {
        let d = match days.get(workspace) {
            Some(d) => *d,
            None => {
                let d = days_of_workspace(state, *workspace).await?.unwrap_or(0);
                days.insert(*workspace, d);
                d
            }
        };
        by_shard.entry(*shard).or_default().push(json!({ "id": env, "days": d }));
    }
    let mut told = 0;
    for (shard_id, envs) in by_shard {
        let Some(shard) = forward.map.shard(shard_id) else { continue };
        for chunk in envs.chunks(5000) {
            let body = Bytes::from(json!({ "environments": chunk }).to_string());
            let got = forward::call(
                &shard,
                "/internal/v1/retention",
                "application/json",
                None,
                Some(body),
                Duration::from_secs(120),
            )
            .await
            .map_err(crate::error::AppError::internal)?;
            if !got.status.is_success() {
                return Err(crate::error::AppError::internal(format!("{}: {}", shard.name, got.status)));
            }
            told += chunk.len();
        }
    }
    Ok(told)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_keep_their_days() {
        assert_eq!(days_of_plan("free", false), 30);
        assert_eq!(days_of_plan("pro", true), 400);
        assert_eq!(days_of_plan("team", true), 760);
        assert_eq!(days_of_plan("enterprise", true), 760);
    }
}
