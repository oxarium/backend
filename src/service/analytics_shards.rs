//! Analytics v2 shards, for operators (insights.md "Shards"): register,
//! list, change and remove shards; move an environment between shards with
//! no lost event; rebuild a dead shard's environments from the bucket; and
//! the health poll that marks shards `down`.

use std::sync::Arc;
use std::time::Duration;

use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::analytics::forward::{self, Forward};
use crate::analytics::shards::{Shard, parse_url};
use crate::crypto::Aad;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::principal::Caller;
use crate::repo::{self, analytics_shards as shards_repo, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

/// A move's steps: a flush and upload, a download, a seal, the last download.
const STEP_TIMEOUT: Duration = Duration::from_secs(300);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);
/// A shard unseen this long is `down`.
const DOWN_AFTER_S: i64 = 180;

fn forwarder(state: &AppState) -> AppResult<Arc<Forward>> {
    state.analytics.forwarder(state.config.analytics_v2.as_ref()).ok_or_else(|| AppError::not_supported("analytics v2"))
}

#[derive(Serialize)]
pub struct ShardView {
    pub id: Uuid,
    pub name: String,
    pub url: String,
    pub region: String,
    pub state: String,
    pub capacity_bytes: i64,
    pub capacity_events_s: i32,
    pub environments: i64,
    /// The last health answer (version, memory, disk, staged rows, last flush and upload).
    pub health: Value,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn view(row: shards_repo::ShardRow, environments: i64) -> ShardView {
    ShardView {
        id: row.id,
        name: row.name,
        url: row.url,
        region: row.region,
        state: row.state,
        capacity_bytes: row.capacity_bytes,
        capacity_events_s: row.capacity_events_s,
        environments,
        health: row.health,
        last_seen_at: row.last_seen_at,
        created_at: row.created_at,
    }
}

pub async fn list(state: &AppState) -> AppResult<Vec<ShardView>> {
    forwarder(state)?;
    let counts: std::collections::HashMap<Uuid, i64> = shards_repo::counts(&state.db).await?.into_iter().collect();
    let rows = shards_repo::shards(&state.db).await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let n = counts.get(&r.id).copied().unwrap_or(0);
            view(r, n)
        })
        .collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub region: String,
    pub capacity_bytes: i64,
    pub capacity_events_s: i32,
}

#[derive(Serialize)]
pub struct Registered {
    pub shard: ShardView,
    /// Shown once: the shard's `OXA_ANALYTICS_TOKEN_FILE` holds it.
    pub token: Option<String>,
}

fn check_name(name: &str) -> AppResult<()> {
    let ok = (1..=63).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-');
    if ok { Ok(()) } else { Err(AppError::field("name", "invalid")) }
}

pub async fn register(state: &AppState, caller: &Caller, body: Register) -> AppResult<Registered> {
    let forward = forwarder(state)?;
    check_name(&body.name)?;
    let Some(addr) = parse_url(&body.url) else { return Err(AppError::field("url", "invalid")) };
    if body.region.len() > 40 {
        return Err(AppError::field("region", "too_long"));
    }
    if body.capacity_bytes <= 0 {
        return Err(AppError::field("capacity_bytes", "out_of_range"));
    }
    if body.capacity_events_s <= 0 {
        return Err(AppError::field("capacity_events_s", "out_of_range"));
    }
    let id = Uuid::now_v7();
    // A Unix socket is guarded by file permissions; TCP needs the token.
    let token = match addr {
        forward::ShardAddr::Unix(_) => None,
        forward::ShardAddr::Http(_) => Some(data_encoding::HEXLOWER.encode(&crate::crypto::random_array::<32>()?)),
    };
    let sealed = match &token {
        Some(t) => Some(state.keyring.seal(t.as_bytes(), Aad::AnalyticsShardToken { shard_id: id })?),
        None => None,
    };
    let row = shards_repo::NewShard {
        id,
        name: &body.name,
        url: &body.url,
        region: &body.region,
        capacity_bytes: body.capacity_bytes,
        capacity_events_s: body.capacity_events_s,
        token: sealed.as_ref().map(|s| (s.key_id.as_str(), s.blob.as_slice())),
    };
    let mut tx = state.db.begin().await?;
    if !shards_repo::insert(&mut *tx, &row).await? {
        return Err(AppError::conflict(ErrorCode::NameTaken, "A shard with this name or URL exists."));
    }
    audit(
        &mut tx,
        caller,
        "analytics.shard_registered",
        id,
        &body.name,
        json!({ "url": body.url, "region": body.region }),
    )
    .await?;
    tx.commit().await?;
    forward.map.refresh(&state.db, &state.keyring, true).await?;
    let shard = shards_repo::shard(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    Ok(Registered { shard: view(shard, 0), token })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub state: Option<String>,
    pub capacity_bytes: Option<i64>,
    pub capacity_events_s: Option<i32>,
}

pub async fn update(state: &AppState, caller: &Caller, id: Uuid, body: Change) -> AppResult<ShardView> {
    let forward = forwarder(state)?;
    if let Some(s) = &body.state
        && !matches!(s.as_str(), "active" | "draining" | "retired")
    {
        return Err(AppError::field("state", "invalid"));
    }
    if body.capacity_bytes.is_some_and(|c| c <= 0) {
        return Err(AppError::field("capacity_bytes", "out_of_range"));
    }
    if body.capacity_events_s.is_some_and(|c| c <= 0) {
        return Err(AppError::field("capacity_events_s", "out_of_range"));
    }
    let before = shards_repo::shard(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    if body.state.as_deref() == Some("retired") && !shards_repo::environments_on(&state.db, id).await?.is_empty() {
        return Err(AppError::conflict(ErrorCode::Conflict, "The shard still owns environments: drain it first."));
    }
    let mut tx = state.db.begin().await?;
    shards_repo::update(&mut *tx, id, body.state.as_deref(), body.capacity_bytes, body.capacity_events_s).await?;
    audit(
        &mut tx,
        caller,
        "analytics.shard_updated",
        id,
        &before.name,
        json!({ "state": body.state, "capacity_bytes": body.capacity_bytes, "capacity_events_s": body.capacity_events_s }),
    )
    .await?;
    tx.commit().await?;
    forward.map.refresh(&state.db, &state.keyring, true).await?;
    if body.state.as_deref() == Some("draining") && before.state != "draining" {
        let (state, caller) = (state.clone(), caller.clone());
        tokio::spawn(async move { drain(&state, &caller, id).await });
    }
    let row = shards_repo::shard(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let n = shards_repo::environments_on(&state.db, id).await?.len();
    Ok(view(row, i64::try_from(n).unwrap_or(i64::MAX)))
}

pub async fn delete(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<()> {
    let forward = forwarder(state)?;
    let row = shards_repo::shard(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let mut tx = state.db.begin().await?;
    if !shards_repo::delete(&mut *tx, id).await? {
        return Err(AppError::conflict(ErrorCode::Conflict, "The shard still owns environments: drain it first."));
    }
    audit(&mut tx, caller, "analytics.shard_removed", id, &row.name, json!({})).await?;
    tx.commit().await?;
    forward.map.refresh(&state.db, &state.keyring, true).await?;
    Ok(())
}

async fn audit(
    tx: &mut sqlx::PgConnection,
    caller: &Caller,
    action: &'static str,
    shard_id: Uuid,
    name: &str,
    meta: Value,
) -> AppResult<()> {
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit.event(None, action).resource(Resource::new("analytics_shard", shard_id, name)).meta(meta),
    )
    .await?;
    Ok(())
}

// ------------------------------------------------------------------- moves

/// Where an environment's events are, and a move in progress.
#[derive(Serialize)]
pub struct PlacementView {
    pub environment_id: Uuid,
    pub shard_id: Uuid,
    pub state: String,
    pub target_shard_id: Option<Uuid>,
    pub phase: Option<String>,
    pub version: i64,
}

pub async fn placement(state: &AppState, environment_id: Uuid) -> AppResult<PlacementView> {
    forwarder(state)?;
    let p = shards_repo::placement(&state.db, environment_id).await?.ok_or_else(AppError::not_found)?;
    Ok(PlacementView {
        environment_id: p.environment_id,
        shard_id: p.shard_id,
        state: p.state,
        target_shard_id: p.target_shard_id,
        phase: p.phase,
        version: p.version,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveTo {
    pub shard_id: Uuid,
}

/// Starts moving an environment; the move runs in the background (its
/// placement shows the phase). `409` when it is moving already.
pub async fn start_move(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    to: MoveTo,
) -> AppResult<PlacementView> {
    let forward = forwarder(state)?;
    let target =
        shards_repo::shard(&state.db, to.shard_id).await?.ok_or_else(|| AppError::field("shard_id", "not_found"))?;
    if target.state != "active" {
        return Err(AppError::field("shard_id", "not_active"));
    }
    let Some(current) = shards_repo::placement(&state.db, environment_id).await? else {
        // Never placed: no events anywhere yet; place it on the target.
        repo::environments::get_ref(&state.db, environment_id).await?.ok_or_else(AppError::not_found)?;
        sqlx::query(
            "INSERT INTO analytics_placements (environment_id, shard_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(environment_id)
        .bind(target.id)
        .execute(&state.db)
        .await?;
        forward.map.forget(&[environment_id]);
        return placement(state, environment_id).await;
    };
    if current.shard_id == target.id {
        return Err(AppError::conflict(ErrorCode::Conflict, "The environment is on this shard."));
    }
    if !shards_repo::begin_move(&state.db, environment_id, target.id).await? {
        return Err(AppError::conflict(ErrorCode::Conflict, "The environment is moving already."));
    }
    let (state2, caller) = (state.clone(), caller.clone());
    tokio::spawn(async move {
        if let Err(err) = run_move(&state2, &caller, environment_id, current.shard_id, to.shard_id).await {
            tracing::error!(environment = %environment_id, error = %err, "analytics environment move failed");
        }
    });
    placement(state, environment_id).await
}

/// `POST path` to a shard; an answer other than `200` is an error.
async fn step(shard: &Shard, path: &str) -> Result<Value, String> {
    let answer = forward::call(shard, path, "application/json", None, Some(Bytes::from_static(b"{}")), STEP_TIMEOUT)
        .await
        .map_err(|e| format!("{} {path}: {e}", shard.name))?;
    if answer.status != hyper::StatusCode::OK {
        return Err(format!("{} {path}: HTTP {} {}", shard.name, answer.status, String::from_utf8_lossy(&answer.body)));
    }
    serde_json::from_slice(&answer.body).map_err(|e| format!("{} {path}: {e}", shard.name))
}

fn shard_of(forward: &Forward, id: Uuid) -> Result<Arc<Shard>, String> {
    forward.map.shard(id).ok_or_else(|| format!("shard {id} is not in the map"))
}

/// The move (insights.md "Moving an environment"): copy while the source
/// still takes ingest, seal and copy the last part, flip, release.
async fn run_move(state: &AppState, caller: &Caller, env: Uuid, from: Uuid, to: Uuid) -> AppResult<()> {
    let forward = forwarder(state)?;
    forward.map.refresh(&state.db, &state.keyring, true).await?;
    let result = async {
        let (source, target) = (shard_of(&forward, from)?, shard_of(&forward, to)?);
        // 1. Copying: everything flushed so far.
        step(&source, "/internal/v1/upload").await?;
        let first = step(&target, &format!("/internal/v1/environments/{env}/import")).await?;
        // 2. Sealing: the source refuses the environment's ingest (the
        //    backend holds it), flushes and uploads the rest.
        shards_repo::set_phase(&state.db, env, "sealing").await.map_err(|e| e.to_string())?;
        step(&source, &format!("/internal/v1/environments/{env}/seal")).await?;
        let last = step(&target, &format!("/internal/v1/environments/{env}/import")).await?;
        Ok::<_, String>((source, first, last))
    }
    .await;
    let (source, first, last) = match result {
        Ok(done) => done,
        Err(err) => {
            // Nothing changed: the source takes the environment again.
            shards_repo::abort_move(&state.db, env).await?;
            if let Ok(source) = shard_of(&forward, from)
                && let Err(e) = step(&source, &format!("/internal/v1/environments/{env}/unseal")).await
            {
                tracing::warn!(environment = %env, error = %e, "unsealing after a failed move");
            }
            return Err(AppError::internal(format!("moving analytics environment {env}: {err}")));
        }
    };
    // 3. The flip: the target owns it; held batches go there.
    shards_repo::flip(&state.db, env).await?;
    forward.map.forget(&[env]);
    // The source answers `wrong_shard` from now on (until then: `sealed`).
    for attempt in 1..=5u64 {
        match step(&source, &format!("/internal/v1/environments/{env}/release")).await {
            Ok(_) => break,
            Err(e) => {
                tracing::warn!(environment = %env, attempt, error = %e, "releasing a moved environment");
                tokio::time::sleep(Duration::from_secs(attempt)).await;
            }
        }
    }
    let audit_ctx = AuditCtx::from_caller(caller);
    let project = repo::environments::get_ref(&state.db, env).await?;
    let mut event = audit_ctx
        .event(None, "analytics.environment_moved")
        .resource(Resource::new("environment", env, project.as_ref().map_or("", |e| e.name.as_str())))
        .meta(json!({ "from": from, "to": to, "files": last["files"], "first_download": first["downloaded_files"],
                      "last_download": last["downloaded_files"] }));
    if let Some(p) = &project {
        event = event.project(p.project_id);
    }
    repo::audit::insert(&state.db, &event).await?;
    tracing::info!(environment = %env, %from, %to, "moved an analytics environment");
    Ok(())
}

/// The active shard with the lowest load, other than `not`.
async fn least_loaded(state: &AppState, not: Uuid) -> AppResult<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT s.id FROM analytics_shards s WHERE s.state = 'active' AND s.id <> $1 \
         ORDER BY greatest(coalesce((s.health->>'disk_bytes')::float8, 0) / s.capacity_bytes, \
                           coalesce((s.health->>'events_per_s')::float8, 0) / s.capacity_events_s), \
                  (SELECT count(*) FROM analytics_placements p WHERE p.shard_id = s.id), s.created_at LIMIT 1",
    )
    .bind(not)
    .fetch_optional(&state.db)
    .await?)
}

/// Moves every environment off a draining shard, one at a time.
async fn drain(state: &AppState, caller: &Caller, shard: Uuid) {
    let Ok(envs) = shards_repo::environments_on(&state.db, shard).await else { return };
    for env in envs {
        let still = shards_repo::shard(&state.db, shard).await.ok().flatten().is_some_and(|s| s.state == "draining");
        if !still {
            return;
        }
        let Ok(Some(target)) = least_loaded(state, shard).await else {
            tracing::warn!(%shard, "draining: no other active shard");
            return;
        };
        match shards_repo::begin_move(&state.db, env, target).await {
            Ok(true) => {
                if let Err(err) = run_move(state, caller, env, shard, target).await {
                    tracing::error!(environment = %env, error = %err, "draining: a move failed; stopping");
                    return;
                }
            }
            Ok(false) => {}
            Err(err) => {
                tracing::error!(error = %err, "draining");
                return;
            }
        }
    }
}

#[derive(Serialize)]
pub struct Rebuilt {
    pub environments: usize,
}

/// A dead shard's environments, placed on other shards from the bucket
/// (what it had staged and not uploaded is lost). Runs in the background.
pub async fn rebuild(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Rebuilt> {
    let forward = forwarder(state)?;
    let row = shards_repo::shard(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    if row.state != "down" {
        return Err(AppError::conflict(ErrorCode::Conflict, "Only a down shard is rebuilt; move or drain a live one."));
    }
    let envs = shards_repo::environments_on(&state.db, id).await?;
    let mut tx = state.db.begin().await?;
    audit(&mut tx, caller, "analytics.shard_rebuilt", id, &row.name, json!({ "environments": envs.len() })).await?;
    tx.commit().await?;
    let n = envs.len();
    let state = state.clone();
    tokio::spawn(async move {
        for env in envs {
            let target = match least_loaded(&state, id).await {
                Ok(Some(t)) => t,
                _ => {
                    tracing::error!(shard = %id, "rebuilding: no other active shard");
                    return;
                }
            };
            let Some(shard) = forward.map.shard(target) else { continue };
            match step(&shard, &format!("/internal/v1/environments/{env}/import")).await {
                Ok(_) => {
                    if let Err(err) = shards_repo::replace(&state.db, env, target).await {
                        tracing::error!(environment = %env, error = %err, "rebuilding: placing");
                    }
                    forward.map.forget(&[env]);
                }
                Err(err) => tracing::error!(environment = %env, error = %err, "rebuilding: importing"),
            }
        }
    });
    Ok(Rebuilt { environments: n })
}

// ------------------------------------------------------------------- health

/// Asks every shard for its health; marks shards unseen for 3 minutes
/// `down`, with one operator notice each. Every replica polls (maintenance).
pub async fn poll_health(state: &AppState) {
    let Some(forward) = state.analytics.forwarder(state.config.analytics_v2.as_ref()) else { return };
    if let Err(err) = forward.map.refresh(&state.db, &state.keyring, false).await {
        tracing::warn!(error = %err, "analytics shard map");
        return;
    }
    for shard in forward.map.shards() {
        if shard.state == "retired" {
            continue;
        }
        let health = match forward::call(&shard, "/internal/v1/health", "", None, None, HEALTH_TIMEOUT).await {
            Ok(a) if a.status == hyper::StatusCode::OK => serde_json::from_slice::<Value>(&a.body).ok(),
            _ => None,
        };
        if let Err(err) = shards_repo::record_health(&state.db, shard.id, health.as_ref()).await {
            tracing::warn!(error = %err, "recording analytics shard health");
        }
    }
    match shards_repo::mark_down(&state.db, DOWN_AFTER_S).await {
        Ok(down) => {
            for (id, name) in down {
                tracing::error!(shard = %name, "analytics shard down");
                crate::platform::notify::enqueue_logged(
                    state,
                    crate::platform::notify::Notice {
                        kind: "analytics_shard_down",
                        dedupe_key: Some(format!(
                            "analytics_shard_down:{id}:{}",
                            OffsetDateTime::now_utc().unix_timestamp() / 600
                        )),
                        text: format!(
                            "Analytics shard {name} down.\nIts environments answer 503 on v2; v1 counts as usual."
                        ),
                        link: Some("/admin/infrastructure/analytics".into()),
                        review: false,
                    },
                )
                .await;
            }
        }
        Err(err) => tracing::warn!(error = %err, "marking analytics shards down"),
    }
}
