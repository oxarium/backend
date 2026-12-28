//! The system workload `data` (fleet-protocol.md "Data API service"): `oxa-data` from `DATA_IMAGE`,
//! on edge nodes, on the bridge, behind `egress_to` (the control plane's `data` listener and the DB
//! routers' `data` listeners, nothing else). It exists only while a project has the API on, and goes
//! 10 minutes after the last one. Kept in step by [`ensure`]: at start, after a switch, and every
//! minute from the jobs (a DB router that moved is in the list within a minute; the snapshot names
//! it at once, so the new router's databases wait that long at most), and with `DATA_ADDR=:port`
//! as soon as the `data` listener has its address.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use uuid::Uuid;

use crate::config::DataAddr;
use crate::domain::Pool;
use crate::error::AppResult;
use crate::fleet::model::{ContainerSpec, EgressTo, HealthSpec, PortSpec, Resources};
use crate::repo;
use crate::service::data_snapshot::ROUTER_DATA_PORT;
use crate::state::AppState;

/// The workload's name and its instances' service identity.
pub const WORKLOAD: &str = crate::db::DATA_WORKLOAD;
/// Where `oxa-data` serves HTTP (the HTTP routers' upstream) and its health check.
pub const PORT: u16 = 8080;
/// Memory limit of an instance (fleet-protocol.md), and what it has beside that where a project has realtime on: its
/// sockets, and a budget of its own for what goes over them.
const MEMORY_BYTES: i64 = 64 << 20;
const REALTIME_BYTES: i64 = 32 << 20;
const CPU_MILLIS: i64 = 500;
/// The workload goes this long after the last project switched the API off.
const UNUSED_FOR_S: i64 = 600;
/// What the agent accepts in `egress_to`.
const EGRESS_MAX: usize = 16;

/// Where the instances find this control plane: `DATA_ADDR` as given, or for `:port` the address its
/// listener got on this machine. `None` until it has one; then [`ensure`] runs again.
fn control(state: &AppState) -> Option<SocketAddrV4> {
    let addr = match state.config.fleet.data_addr? {
        DataAddr::At(addr) => addr,
        DataAddr::OwnNode(_) => *state.fleet.data_listener.get()?,
    };
    // Checked at start (config.rs): DATA_IMAGE needs DATA_ADDR on IPv4.
    match addr {
        SocketAddr::V4(addr) => Some(addr),
        SocketAddr::V6(_) => None,
    }
}

/// The spec: `control` is where the `data` listener is, `routers` the overlay addresses of the DB
/// routers, `realtime` whether a project has that on.
pub fn spec(image: &str, control: SocketAddrV4, routers: &[Ipv4Addr], realtime: bool) -> ContainerSpec {
    let memory_bytes = MEMORY_BYTES + if realtime { REALTIME_BYTES } else { 0 };
    let mut egress_to = vec![EgressTo { address: control.ip().to_string(), port: control.port() }];
    for router in routers {
        let target = EgressTo { address: router.to_string(), port: ROUTER_DATA_PORT };
        if egress_to.len() < EGRESS_MAX && !egress_to.contains(&target) {
            egress_to.push(target);
        }
    }
    if routers.len() + 1 > EGRESS_MAX {
        tracing::warn!(routers = routers.len(), "more DB routers than egress_to holds: the rest are out of reach");
    }
    egress_to.sort();
    let env = BTreeMap::from([
        ("OXARIUM_DATA_CONTROL_PLANE".to_owned(), control.to_string()),
        ("OXARIUM_DATA_LISTEN".to_owned(), format!("0.0.0.0:{PORT}")),
        ("OXARIUM_DATA_MEMORY_BYTES".to_owned(), memory_bytes.to_string()),
        // Its allocator gives memory back at once: after a flood it has room for the next one.
        ("MIMALLOC_PURGE_DELAY".to_owned(), "0".to_owned()),
    ]);
    ContainerSpec {
        image: image.to_owned(),
        command: None,
        args: None,
        env,
        resources: Resources { cpu_millis: CPU_MILLIS, memory_bytes },
        ports: vec![PortSpec { name: "http".to_owned(), container_port: PORT, protocol: "tcp".to_owned() }],
        sandbox: "runc".to_owned(),
        health: Some(HealthSpec {
            http_path: "/healthz".to_owned(),
            port: PORT,
            interval_s: 10,
            timeout_s: 2,
            failure_threshold: 3,
        }),
        identity: Some(WORKLOAD.to_owned()),
        network: "bridge".to_owned(),
        host_ports: Vec::new(),
        egress_to: Some(egress_to),
    }
}

/// Creates, updates or removes the workload (idempotent; every replica may run it).
pub async fn ensure(state: &AppState) -> AppResult<()> {
    let Some(image) = state.config.databases.data_image.as_deref() else { return Ok(()) };
    let Some(control) = control(state) else { return Ok(()) };
    let (wanted, realtime): (bool, bool) =
        sqlx::query_as("SELECT count(*) > 0, coalesce(bool_or(realtime), false) FROM project_data_api WHERE enabled")
            .fetch_one(&state.db)
            .await?;
    let routers: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT DISTINCT n.overlay_address FROM instances i \
           JOIN system_workloads w ON w.id = i.workload_id JOIN nodes n ON n.id = i.node_id \
          WHERE w.spec->>'identity' = 'db-router' AND n.status <> 'removed'",
    )
    .fetch_all(&state.db)
    .await?;
    let routers: Vec<Ipv4Addr> = routers
        .into_iter()
        .flatten()
        .filter_map(|a| a.split('/').next().and_then(|ip| ip.parse().ok()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let desired = spec(image, control, &routers, realtime);
    let replicas = i32::try_from(state.config.compute.http_router_replicas).unwrap_or(1).max(1);

    let mut tx = state.db.begin().await?;
    let audit = crate::service::AuditCtx::system();
    let current = repo::workloads::lock_by_name(&mut tx, WORKLOAD).await?;
    // Read without a lock, and written as the last statement: `fleet_state` is one row, which every other
    // transaction takes when it commits (0109). Held here while the workload's nodes and instances are
    // waited for, it would close a circle with a node's report. The workload's row keeps two of these apart.
    let (marked, unused_long): (bool, bool) = sqlx::query_as(
        "SELECT data_unused_since IS NOT NULL, \
                COALESCE(data_unused_since < now() - make_interval(secs => $1), false) FROM fleet_state",
    )
    .bind(UNUSED_FOR_S as f64)
    .fetch_one(&mut *tx)
    .await?;
    let mut told = Vec::new();
    let changed = match current {
        None if !wanted => return Ok(()),
        None => {
            let id = Uuid::now_v7();
            match repo::workloads::insert(&mut *tx, id, WORKLOAD, Pool::Edge, replicas, &desired).await {
                Ok(()) => {}
                Err(err) if crate::error::unique_violation(&err).is_some() => return Ok(()),
                Err(err) => return Err(err.into()),
            }
            repo::audit::insert(
                &mut *tx,
                &audit
                    .event(None, "workload.created")
                    .resource(repo::audit::Resource::new("workload", id, WORKLOAD))
                    .meta(serde_json::json!({ "builtin": true, "replicas": replicas, "image": image })),
            )
            .await?;
            true
        }
        // The first pass without a project marks the time; one 10 minutes later removes it.
        Some((id, _, _)) if !wanted && unused_long => {
            // Its instances go with it, and nothing else tells their nodes: without a new generation an
            // agent would leave them running until something else changes.
            let nodes = repo::workloads::delete(&mut tx, id).await?;
            told = repo::fleet::bump_generations(&mut tx, &nodes, false).await?;
            repo::audit::insert(
                &mut *tx,
                &audit
                    .event(None, "workload.deleted")
                    .resource(repo::audit::Resource::new("workload", id, WORKLOAD))
                    .meta(serde_json::json!({ "builtin": true, "reason": "data_api_unused" })),
            )
            .await?;
            true
        }
        Some(_) if !wanted => false,
        Some((id, current_replicas, stored)) => {
            let stored: Option<ContainerSpec> = serde_json::from_value(stored).ok();
            let follows = stored.as_ref() != Some(&desired);
            if follows {
                // Replicas stay as an operator set them; only the spec follows.
                repo::workloads::update(&mut tx, id, current_replicas, Some(&desired)).await?;
                repo::audit::insert(
                    &mut *tx,
                    &audit
                        .event(None, "workload.updated")
                        .resource(repo::audit::Resource::new("workload", id, WORKLOAD))
                        .meta(serde_json::json!({ "builtin": true, "spec_changed": true })),
                )
                .await?;
            }
            follows
        }
    };
    if changed {
        repo::fleet::notify_scheduler(&mut tx).await?;
    }
    let unused = !wanted && !changed;
    if unused != marked {
        sqlx::query(
            "UPDATE fleet_state SET data_unused_since = CASE WHEN $1 THEN COALESCE(data_unused_since, now()) END",
        )
        .bind(unused)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    state.fleet.hub.publish_all(&told);
    if changed {
        state.fleet.kick_scheduler();
    }
    Ok(())
}

/// From the jobs: logged, never fatal.
pub async fn maintenance(state: &AppState) {
    if let Err(err) = ensure(state).await {
        tracing::warn!(error = ?err, "data workload not kept in step");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_instance_reaches_the_control_plane_and_the_routers_only() {
        let control = SocketAddrV4::new(Ipv4Addr::new(10, 90, 0, 1), 8444);
        let routers = [Ipv4Addr::new(10, 90, 0, 3), Ipv4Addr::new(10, 90, 0, 1)];
        let s = spec("ghcr.io/x/oxa-data:0.1.0", control, &routers, false);
        let egress = s.egress_to.clone().unwrap_or_default();
        let pairs: Vec<(String, u16)> = egress.into_iter().map(|e| (e.address, e.port)).collect();
        assert_eq!(
            pairs,
            [("10.90.0.1".to_owned(), 7433), ("10.90.0.1".to_owned(), 8444), ("10.90.0.3".to_owned(), 7433)]
        );
        assert_eq!(s.identity.as_deref(), Some("data"));
        assert_eq!(s.network, "bridge");
        assert!(s.host_ports.is_empty());
        assert_eq!(s.resources.memory_bytes, 64 << 20);
        assert_eq!(s.env.get("OXARIUM_DATA_CONTROL_PLANE").map(String::as_str), Some("10.90.0.1:8444"));
        let json = serde_json::to_value(&s).unwrap_or_default();
        assert_eq!(json["egress_to"][0], serde_json::json!({ "address": "10.90.0.1", "port": 7433 }));

        // No more than the agent accepts.
        let many: Vec<Ipv4Addr> = (2..40).map(|i| Ipv4Addr::new(10, 90, 0, i)).collect();
        assert_eq!(spec("i", control, &many, false).egress_to.map(|e| e.len()), Some(16));
    }
}
