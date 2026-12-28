//! Pool autoscaler (iteration 8, contract fleet-protocol.md "Pool
//! autoscaler"): acts on the fleet summary's `add_node` signal through a
//! provider [`Driver`], and releases idle `compute` / `builder` machines it
//! created. Database pools are never scaled down here.
//!
//! Settings: `AUTOSCALE_DRIVER` (`none`, the default: the signal only; `fake`
//! for tests) and per pool `AUTOSCALE_<POOL>` = `min=0,max=3,size=cx22[,spot]`
//! (`AUTOSCALE_DB_PAID` for `db-paid`; `max=0` or unset: never scaled).

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use serde_json::json;
use uuid::Uuid;

use crate::compute::exec;
use crate::crypto::new_join_token;
use crate::domain::{Actor, NodeStatus, Pool};
use crate::effects::Effects;
use crate::error::AppResult;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

/// The signal must hold this long before a node is requested.
const SIGNAL_MINUTES: i32 = 5;
/// A requested machine must join within this time, or it is destroyed.
const JOIN_MINUTES: i32 = 20;
/// Join tokens the autoscaler hands to a driver.
const TOKEN_MINUTES: i32 = 15;
/// No new request for a pool this long after one failed or expired.
const BACKOFF_MINUTES: i32 = 10;
/// A machine with nothing placed this long may be released.
const IDLE_MINUTES: i32 = 30;
/// Released only if the pool's placed memory stays under this share without it.
const RELEASE_BELOW: f64 = 0.6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverKind {
    None,
    Fake,
}

/// One pool's limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolScale {
    pub pool: Pool,
    pub min: u32,
    pub max: u32,
    pub size: String,
    pub spot: bool,
}

#[derive(Clone, Debug)]
pub struct AutoscaleConfig {
    pub driver: DriverKind,
    pub pools: Vec<PoolScale>,
}

const POOLS: [Pool; 5] = [Pool::Edge, Pool::DbFree, Pool::DbPaid, Pool::Compute, Pool::Builder];

/// Parses `AUTOSCALE_*` (called from the fleet settings).
pub fn parse_config(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> AutoscaleConfig {
    let driver = match get("AUTOSCALE_DRIVER").as_deref().map(str::trim) {
        None | Some("" | "none") => DriverKind::None,
        Some("fake") => DriverKind::Fake,
        Some(other) => {
            errors.push(format!("AUTOSCALE_DRIVER must be none or fake (no cloud driver is built yet), not `{other}`"));
            DriverKind::None
        }
    };
    let mut pools = Vec::new();
    for pool in POOLS {
        let name = format!("AUTOSCALE_{}", pool.as_str().to_uppercase().replace('-', "_"));
        let Some(raw) = get(&name).filter(|v| !v.trim().is_empty()) else { continue };
        match parse_pool(pool, &raw) {
            Ok(scale) if scale.max > 0 => pools.push(scale),
            Ok(_) => {}
            Err(msg) => errors.push(format!("{name}: {msg}")),
        }
    }
    AutoscaleConfig { driver, pools }
}

fn parse_pool(pool: Pool, raw: &str) -> Result<PoolScale, String> {
    let mut scale = PoolScale { pool, min: 0, max: 0, size: String::new(), spot: false };
    for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part.split_once('=') {
            Some(("min", v)) => scale.min = v.parse().map_err(|_| format!("min `{v}` is not a number"))?,
            Some(("max", v)) => scale.max = v.parse().map_err(|_| format!("max `{v}` is not a number"))?,
            Some(("size", v)) if !v.is_empty() && v.len() <= 64 => scale.size = v.to_owned(),
            None if part == "spot" => scale.spot = true,
            _ => return Err(format!("unknown setting `{part}` (min=N,max=N,size=NAME[,spot])")),
        }
    }
    if scale.max > 1000 {
        return Err("max is at most 1000".into());
    }
    if scale.min > scale.max {
        return Err("min must not exceed max".into());
    }
    if scale.max > 0 && scale.size.is_empty() {
        return Err("size is required".into());
    }
    if scale.spot && pool != Pool::Builder {
        return Err("only builder nodes may be spot instances".into());
    }
    Ok(scale)
}

// ------------------------------------------------------------------ drivers

/// What a driver is asked to create: one machine that runs `join_command`
/// on its first boot (cloud-init or the provider's equivalent).
pub struct CreateRequest<'a> {
    pub request_id: Uuid,
    pub pool: Pool,
    pub size: &'a str,
    pub spot: bool,
    /// Contains the join token: never logged or stored.
    pub join_command: &'a str,
}

pub type DriverResult<'a, T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>;

/// A provider driver (AWS first, then Hetzner, GCP; PRD). Errors are short,
/// operator-readable messages.
pub trait Driver: Send + Sync {
    fn name(&self) -> &'static str;
    /// Creates the machine; returns the provider's id for it.
    fn create<'a>(&'a self, req: &'a CreateRequest<'a>) -> DriverResult<'a, String>;
    /// Destroys a machine (an unknown id is not an error).
    fn destroy<'a>(&'a self, provider_id: &'a str) -> DriverResult<'a, ()>;
}

/// A call the fake driver received.
#[derive(Clone, Debug)]
pub struct FakeCall {
    pub op: &'static str,
    pub provider_id: String,
    pub pool: Option<Pool>,
    pub size: String,
    pub spot: bool,
    pub join_command: String,
}

static FAKE_CALLS: Mutex<Vec<FakeCall>> = Mutex::new(Vec::new());

/// Tests: creates nothing, records every call ([`fake_calls`]); size `fail`
/// is refused.
pub struct FakeDriver;

/// The calls the fake driver received in this process.
pub fn fake_calls() -> Vec<FakeCall> {
    FAKE_CALLS.lock().map(|c| c.clone()).unwrap_or_default()
}

fn record(call: FakeCall) {
    if let Ok(mut calls) = FAKE_CALLS.lock() {
        calls.push(call);
    }
}

impl Driver for FakeDriver {
    fn name(&self) -> &'static str {
        "fake"
    }

    fn create<'a>(&'a self, req: &'a CreateRequest<'a>) -> DriverResult<'a, String> {
        Box::pin(async move {
            if req.size == "fail" {
                return Err("size fail is not offered (fake driver)".to_owned());
            }
            let provider_id = format!("fake-{}", req.request_id.simple());
            record(FakeCall {
                op: "create",
                provider_id: provider_id.clone(),
                pool: Some(req.pool),
                size: req.size.to_owned(),
                spot: req.spot,
                join_command: req.join_command.to_owned(),
            });
            Ok(provider_id)
        })
    }

    fn destroy<'a>(&'a self, provider_id: &'a str) -> DriverResult<'a, ()> {
        Box::pin(async move {
            record(FakeCall {
                op: "destroy",
                provider_id: provider_id.to_owned(),
                pool: None,
                size: String::new(),
                spot: false,
                join_command: String::new(),
            });
            Ok(())
        })
    }
}

fn driver(kind: DriverKind) -> Option<Box<dyn Driver>> {
    match kind {
        DriverKind::None => None,
        DriverKind::Fake => Some(Box::new(FakeDriver)),
    }
}

// ------------------------------------------------------------------ the pass

/// Every minute (maintenance job).
pub async fn maintenance(state: &AppState) {
    if let Err(err) = run_pass(state).await {
        tracing::warn!(error = ?err, "autoscaler pass failed");
    }
}

struct Create {
    id: Uuid,
    pool: Pool,
    size: String,
    spot: bool,
    command: String,
}

/// One autoscaler pass; does nothing without a driver or pool settings.
pub async fn run_pass(state: &AppState) -> AppResult<()> {
    let config = &state.config.fleet.autoscale;
    let Some(driver) = driver(config.driver) else { return Ok(()) };
    if config.pools.is_empty() {
        return Ok(());
    }
    let audit = AuditCtx::system();
    let mut tx = state.db.begin().await?;
    if !repo::autoscale::try_lock(&mut tx).await? {
        return Ok(());
    }
    repo::autoscale::link_joined(&mut tx).await?;
    let expired = repo::autoscale::expire(&mut tx, JOIN_MINUTES).await?;
    for e in &expired {
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(None, "node.request_failed")
                .resource(Resource::new("provider_node", e.id, &e.pool))
                .meta(json!({ "pool": e.pool, "provider_id": e.provider_id, "reason": "expired" })),
        )
        .await?;
    }
    repo::autoscale::track_idle(&mut tx).await?;
    repo::autoscale::cancel_releases(&mut tx).await?;
    let summaries = repo::fleet::pool_summaries(&mut *tx).await?;
    let signalling: Vec<String> = summaries.iter().filter(|s| s.add_node).map(|s| s.pool.as_str().to_owned()).collect();
    let held = repo::autoscale::track_signals(&mut tx, &signalling, SIGNAL_MINUTES).await?;

    let mut creates = Vec::new();
    let mut bumped = Vec::new();
    for scale in &config.pools {
        let pool = scale.pool.as_str();
        let summary = summaries.iter().find(|s| s.pool == scale.pool);
        let nodes = summary.map_or(0, |s| s.nodes);
        let signal = summary.is_some_and(|s| s.add_node);
        let (requested, backoff) = repo::autoscale::pool_state(&mut tx, pool, BACKOFF_MINUTES).await?;
        let below_min = nodes < i64::from(scale.min);
        let held_signal = held.iter().any(|p| p == pool) && nodes < i64::from(scale.max);
        if requested == 0 && !backoff && (below_min || held_signal) {
            let id = Uuid::now_v7();
            let token_id = Uuid::now_v7();
            let (secret, hash) = new_join_token(token_id)?;
            repo::fleet::insert_join_token(&mut *tx, token_id, &hash, scale.pool, TOKEN_MINUTES, &Actor::system())
                .await?;
            repo::autoscale::insert_request(
                &mut tx,
                &repo::autoscale::NewRequest {
                    id,
                    pool,
                    size: &scale.size,
                    spot: scale.spot,
                    driver: driver.name(),
                    join_token_id: token_id,
                },
            )
            .await?;
            let reason = if below_min { "min" } else { "add_node" };
            repo::audit::insert(
                &mut *tx,
                &audit.event(None, "node.requested").resource(Resource::new("provider_node", id, pool)).meta(json!({
                    "pool": pool, "size": scale.size, "spot": scale.spot, "driver": driver.name(), "reason": reason,
                    "add_node_reason": summary.and_then(|s| s.add_node_reason),
                })),
            )
            .await?;
            let command = state.fleet.join_command(&state.config.fleet.public_url, &secret);
            creates.push(Create { id, pool: scale.pool, size: scale.size.clone(), spot: scale.spot, command });
            continue;
        }
        // Down: only machines this autoscaler created, only compute and builder.
        if !matches!(scale.pool, Pool::Compute | Pool::Builder) || signal || requested > 0 {
            continue;
        }
        let Some(summary) = summary else { continue };
        if nodes <= i64::from(scale.min) {
            continue;
        }
        let Some(idle) = repo::autoscale::idle_candidate(&mut tx, pool, IDLE_MINUTES).await? else { continue };
        let without_it = summary.placeable_memory_bytes - idle.placeable_memory_bytes;
        let (_, left) = scale.pool.placeable(summary.capacity.cpu_millis, without_it);
        #[allow(clippy::cast_precision_loss)]
        let fits = (summary.allocated.memory_bytes as f64) < left as f64 * RELEASE_BELOW;
        if !fits {
            continue;
        }
        repo::fleet::set_status(&mut tx, idle.node_id, NodeStatus::Draining).await?;
        bumped.extend(repo::fleet::bump_generations(&mut tx, &[idle.node_id], false).await?);
        repo::fleet::notify_scheduler(&mut tx).await?;
        repo::autoscale::set_status(&mut tx, idle.id, "releasing").await?;
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(None, "node.draining")
                .resource(Resource::new("node", idle.node_id, &idle.hostname))
                .meta(json!({ "from": "ready", "to": "draining", "reason": "autoscaler_idle" })),
        )
        .await?;
    }
    let releasable = repo::autoscale::releasable(&mut tx).await?;
    let kick = !bumped.is_empty();
    Effects { bumped, kick, ..Effects::default() }.commit(state, tx).await?;

    // Provider calls, outside the transaction.
    for e in expired {
        if let Some(pid) = e.provider_id.as_deref()
            && let Err(err) = driver.destroy(pid).await
        {
            tracing::warn!(provider_id = pid, error = %err, "destroying an expired machine failed");
        }
    }
    for c in creates {
        let req =
            CreateRequest { request_id: c.id, pool: c.pool, size: &c.size, spot: c.spot, join_command: &c.command };
        match driver.create(&req).await {
            Ok(pid) => {
                let mut conn = state.db.acquire().await?;
                repo::autoscale::set_provider_id(&mut conn, c.id, &pid).await?;
                conn.done();
            }
            Err(err) => failed(state, &audit, &c, &err).await?,
        }
    }
    for r in releasable {
        if let Some(pid) = r.provider_id.as_deref()
            && let Err(err) = driver.destroy(pid).await
        {
            tracing::warn!(provider_id = pid, error = %err, "destroying a released machine failed; retried");
            continue;
        }
        release(state, &audit, &r).await?;
    }
    Ok(())
}

async fn failed(state: &AppState, audit: &AuditCtx, c: &Create, err: &str) -> AppResult<()> {
    let err: String = err.chars().take(300).collect();
    let mut tx = state.db.begin().await?;
    if let Some(token) = repo::autoscale::fail_request(&mut tx, c.id, &err).await? {
        repo::fleet::revoke_join_token(&mut *tx, token).await?;
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(None, "node.request_failed")
                .resource(Resource::new("provider_node", c.id, c.pool.as_str()))
                .meta(json!({ "pool": c.pool, "size": c.size, "reason": "driver", "error": err })),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The machine is destroyed: its drained node is removed (as an operator's
/// `DELETE`), the row `released`.
async fn release(state: &AppState, audit: &AuditCtx, r: &repo::autoscale::Releasable) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let Some(node) = repo::fleet::lock_node(&mut tx, r.node_id).await? else { return Ok(()) };
    let mut effects = Effects::default();
    if node.status != NodeStatus::Removed {
        if node.status != NodeStatus::Draining
            || node.instances > 0
            || repo::databases::instances_on_node(&mut *tx, r.node_id).await? > 0
        {
            return Ok(());
        }
        repo::fleet::set_status(&mut tx, r.node_id, NodeStatus::Removed).await?;
        repo::fleet::evict_node(&mut tx, r.node_id).await?;
        exec::forget_node(&mut tx, r.node_id).await?;
        effects.http_routes_changed = crate::sandboxes::forget_node(&mut tx, r.node_id).await?;
        effects.bumped = repo::fleet::bump_generations(&mut tx, &[r.node_id], true).await?;
        effects.kick = true;
        effects.peers_changed = true;
    }
    repo::autoscale::set_status(&mut tx, r.id, "released").await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "node.released")
            .resource(Resource::new("node", r.node_id, &node.hostname))
            .meta(json!({ "provider_id": r.provider_id, "reason": "autoscaler_idle" })),
    )
    .await?;
    effects.commit(state, tx).await?;
    state.fleet.forget_node(r.node_id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_settings() {
        let env = |k: &str| match k {
            "AUTOSCALE_DRIVER" => Some("fake".to_owned()),
            "AUTOSCALE_COMPUTE" => Some("min=1, max=4, size=cx22".to_owned()),
            "AUTOSCALE_BUILDER" => Some("max=2,size=cx32,spot".to_owned()),
            "AUTOSCALE_DB_PAID" => Some("max=0".to_owned()),
            _ => None,
        };
        let mut errors = Vec::new();
        let c = parse_config(&env, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(c.driver, DriverKind::Fake);
        assert_eq!(c.pools.len(), 2, "max=0 is off");
        assert_eq!(c.pools[0], PoolScale { pool: Pool::Compute, min: 1, max: 4, size: "cx22".into(), spot: false });
        assert!(c.pools[1].spot);
        for bad in ["max=2,size=x,spot", "min=3,max=2,size=x", "max=2", "max=two,size=x", "max=2,size=x,zone=a"] {
            assert!(parse_pool(Pool::Compute, bad).is_err(), "{bad}");
        }
        let mut errors = Vec::new();
        parse_config(&|k: &str| (k == "AUTOSCALE_DRIVER").then(|| "aws".to_owned()), &mut errors);
        assert_eq!(errors.len(), 1);
    }
}
