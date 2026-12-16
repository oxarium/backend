//! Analytics v2's stored events feed the `analytics_events` meter (platform-billing.md
//! "Meters"): each shard's ingest flush counts (insights.md `GET /internal/v1/counts`), read
//! after the shard's cursor and stored once per shard, flush, environment and day.

use std::time::Duration;

use serde::Deserialize;
use time::Date;
use uuid::Uuid;

use super::forward;
use super::shards::Shard;
use crate::state::AppState;

const TIMEOUT: Duration = Duration::from_secs(10);
/// Flushes per request; a shard more than this behind catches up a page a minute.
const PAGE: u32 = 500;

#[derive(Debug, Deserialize)]
struct Page {
    counts: Vec<Count>,
    next: String,
}

#[derive(Debug, Deserialize)]
struct Count {
    flush_id: String,
    environment_id: Uuid,
    workspace_id: Option<Uuid>,
    project_id: Option<Uuid>,
    day: String,
    events: i64,
}

/// The minute job: one page of counts from each shard.
pub async fn tick(state: &AppState) {
    let Some(forward) = state.analytics.forwarder(state.config.analytics_v2.as_ref()) else { return };
    if let Err(err) = forward.map.refresh(&state.db, &state.keyring, false).await {
        tracing::warn!(error = %err, "analytics shards not read; counts wait");
        return;
    }
    for shard in forward.map.shards() {
        match read_shard(state, &shard).await {
            Ok(0) => {}
            Ok(n) => tracing::debug!(shard = %shard.name, rows = n, "analytics counts read"),
            Err(err) => tracing::warn!(shard = %shard.name, error = %err, "analytics counts not read; retried"),
        }
    }
    let _ = sqlx::query("DELETE FROM analytics_event_counts WHERE day < current_date - 400").execute(&state.db).await;
}

/// Reads the counts after the shard's cursor and stores them with the cursor in one
/// transaction: a page read twice (a crash between) is stored once.
pub async fn read_shard(state: &AppState, shard: &Shard) -> Result<usize, String> {
    let after: Option<String> = sqlx::query_scalar("SELECT flush_id FROM analytics_count_cursors WHERE shard_id = $1")
        .bind(shard.id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| e.to_string())?;
    let mut path = format!("/internal/v1/counts?limit={PAGE}");
    if let Some(after) = &after {
        path.push_str("&after=");
        path.push_str(after);
    }
    let got = forward::call(shard, &path, "application/json", None, None, TIMEOUT).await?;
    if !got.status.is_success() {
        return Err(format!("{}", got.status));
    }
    let page: Page = serde_json::from_slice(&got.body).map_err(|e| format!("answer: {e}"))?;
    if page.counts.is_empty() || after.as_deref() == Some(page.next.as_str()) {
        return Ok(0);
    }
    let format = time::macros::format_description!("[year]-[month]-[day]");
    let mut tx = state.db.begin().await.map_err(|e| e.to_string())?;
    let mut stored = 0;
    for c in &page.counts {
        let Ok(day) = Date::parse(&c.day, &format) else { continue };
        // The control plane's own record of the environment wins; a deleted one keeps what
        // the shard knew.
        let owner: Option<(Uuid, Uuid)> =
            sqlx::query_as("SELECT workspace_id, project_id FROM environments WHERE id = $1")
                .bind(c.environment_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
        let Some((workspace_id, project_id)) = owner.or(c.workspace_id.zip(c.project_id)) else { continue };
        stored += sqlx::query(
            "INSERT INTO analytics_event_counts (shard_id, flush_id, environment_id, workspace_id, project_id, day, events) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(shard.id)
        .bind(&c.flush_id)
        .bind(c.environment_id)
        .bind(workspace_id)
        .bind(project_id)
        .bind(day)
        .bind(c.events.max(0))
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?
        .rows_affected() as usize;
    }
    sqlx::query(
        "INSERT INTO analytics_count_cursors (shard_id, flush_id) VALUES ($1, $2) \
         ON CONFLICT (shard_id) DO UPDATE SET flush_id = GREATEST(analytics_count_cursors.flush_id, EXCLUDED.flush_id), \
             read_at = now()",
    )
    .bind(shard.id)
    .bind(&page.next)
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(stored)
}
