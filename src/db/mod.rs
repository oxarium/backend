//! Managed databases (iteration 3, `contract/database.md`): credentials,
//! instance specs, the controller that drives create / restore / move /
//! delete through the fleet, the routes snapshot for DB routers, and the SQL
//! console and tunnel through a router's `control` listener.

pub mod console;
pub mod control;
pub mod controller;
pub mod data_api;
pub mod downloads;
pub mod migrations;
pub mod model;
pub mod pgwire;
pub mod reap;
pub mod routes;
pub mod s3;
pub mod scram;
pub mod spec;
pub mod sqlscan;
pub mod storage;
pub mod traffic;
pub mod tunnel;
pub mod user_migrations;
pub mod verify;
pub mod window;
pub mod windows;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use tokio::task::JoinHandle;

use crate::config::DatabaseConfig;
use crate::crypto::{Aad, Keyring, random_array};
use crate::domain::Pool;
use crate::error::{AppError, AppResult};
use crate::fleet::ipam::Ipam;
use crate::fleet::model::{ContainerSpec, HealthSpec, HostPort, Resources};
use crate::fleet::pki::FleetCa;
use crate::repo;
use crate::state::AppState;

pub struct Databases {
    pub routes: routes::RoutesHub,
    pub control: control::ControlClient,
    pub tunnels: tunnel::TunnelSlots,
    /// The routers' shared SCRAM mock secret (unknown users fail alike on
    /// every router).
    pub scram_mock: [u8; 32],
    /// Where the controller's next scan of databases needing attention starts.
    pub cursor: std::sync::Mutex<Option<uuid::Uuid>>,
    /// The controller owes the routers a routes-generation bump.
    pub routes_dirty: controller::RoutesDirty,
    /// Post-commit routes-generation bumps, shared by concurrent changes.
    pub bumper: crate::coalesce::Coalescer,
    /// Every database's spec named the configured backup storage.
    pub storage_agreed: storage::Agreed,
    pub left_look: storage::NextLook,
}

impl Databases {
    pub async fn init(
        db: &crate::pool::Db,
        keyring: &Keyring,
        ca: &FleetCa,
        provider: Arc<CryptoProvider>,
    ) -> AppResult<Self> {
        Ok(Self {
            routes: routes::RoutesHub::default(),
            control: control::ControlClient::new(ca, provider)?,
            tunnels: tunnel::TunnelSlots::default(),
            scram_mock: load_or_create_scram_mock(db, keyring).await?,
            cursor: std::sync::Mutex::new(None),
            routes_dirty: controller::RoutesDirty::default(),
            bumper: crate::coalesce::Coalescer::default(),
            storage_agreed: storage::Agreed::default(),
            left_look: storage::NextLook::default(),
        })
    }
}

async fn load_or_create_scram_mock(db: &crate::pool::Db, keyring: &Keyring) -> AppResult<[u8; 32]> {
    if repo::databases::scram_mock(db).await?.is_none() {
        let sealed = keyring.seal(&random_array::<32>()?, Aad::ScramMock)?;
        repo::databases::init_scram_mock(db, &sealed).await?;
    }
    let (key_id, blob) = repo::databases::scram_mock(db)
        .await?
        .ok_or_else(|| crate::error::AppError::internal("scram mock secret vanished"))?;
    let secret = keyring.open(&key_id, &blob, Aad::ScramMock)?;
    secret.try_into().map_err(|_| crate::error::AppError::internal("scram mock secret has the wrong length"))
}

/// The built-in DB router workload's name.
pub const ROUTER_WORKLOAD: &str = "db-router";
/// The Data API's workload (`oxa-data`), also its service identity.
pub const DATA_WORKLOAD: &str = "data";
/// Where the router listens for `control`; the control plane dials `ROUTER_CONTROL_PORT`, the same
/// unless a port mapping sits between them.
const ROUTER_CONTROL_PORT: u16 = 7432;
const ROUTER_HEALTH_PORT: u16 = 9432;

/// Where the routers' `control` listener is (mTLS, the control plane only): the one answer for the
/// router's spec and for the control plane's connections, so the two cannot disagree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlListener {
    /// `None`: each router's advertise address. An address (`ROUTER_CONTROL_ADDR`, 127.0.0.1 on a
    /// one-server install, written by its installer): that address on every router's host. The Data
    /// API's `data` listener (7433) will follow the same setting when it comes.
    pub ip: Option<IpAddr>,
    /// The port the control plane dials (`ROUTER_CONTROL_PORT`).
    pub port: u16,
}

impl ControlListener {
    pub fn of(config: &DatabaseConfig) -> Self {
        Self { ip: config.router_control_addr, port: config.router_control_port }
    }

    /// The address to connect to for a router that advertises `advertise`.
    pub fn addr(&self, advertise: IpAddr) -> SocketAddr {
        SocketAddr::new(self.ip.unwrap_or(advertise), self.port)
    }

    /// The agent's interface for the host port: loopback stays on the machine.
    fn interface(&self) -> &'static str {
        if self.ip.is_some_and(|ip| ip.is_loopback()) { "loopback" } else { "advertise" }
    }
}

/// The `db-router` system workload as configured (`ROUTER_IMAGE`): host
/// network, `db-router` identity; `pg` on the overlay (fleet ranges only),
/// `control` on the advertise address or `ROUTER_CONTROL_ADDR` (mTLS), health on loopback.
pub fn router_spec(state: &AppState, image: &str) -> ContainerSpec {
    let databases = &state.config.databases;
    router_spec_with(state.fleet.ipam, ControlListener::of(databases), databases.router_memory_mb, image)
}

fn router_spec_with(ipam: Ipam, control: ControlListener, memory_mb: u32, image: &str) -> ContainerSpec {
    let fleet_ranges = vec![ipam.instances.to_string(), ipam.overlay.to_string()];
    let mut env = BTreeMap::new();
    env.insert("OXARIUM_ROUTER_PG_ALLOW".to_owned(), fleet_ranges.join(","));
    // Without it the router listens on its advertise address, port 7432.
    if let Some(ip) = control.ip {
        env.insert("OXARIUM_ROUTER_CONTROL_LISTEN".to_owned(), SocketAddr::new(ip, ROUTER_CONTROL_PORT).to_string());
    }
    // The limit it must stay under: its caps follow from it (fleet-protocol.md "The routers
    // bound themselves").
    let memory_bytes = i64::from(memory_mb) << 20;
    env.insert("OXARIUM_ROUTER_MEMORY_BYTES".to_owned(), memory_bytes.to_string());
    ContainerSpec {
        image: image.to_owned(),
        command: None,
        args: None,
        env,
        resources: Resources { cpu_millis: 500, memory_bytes },
        ports: Vec::new(),
        sandbox: "runc".to_owned(),
        health: Some(HealthSpec {
            http_path: "/healthz".to_owned(),
            port: ROUTER_HEALTH_PORT,
            interval_s: 10,
            timeout_s: 2,
            failure_threshold: 3,
        }),
        identity: Some(ROUTER_WORKLOAD.to_owned()),
        network: "host".to_owned(),
        host_ports: vec![
            HostPort { port: spec::PORT, interface: "overlay".to_owned(), allow_from: fleet_ranges.clone() },
            HostPort { port: spec::TLS_PORT, interface: "overlay".to_owned(), allow_from: fleet_ranges },
            HostPort { port: ROUTER_CONTROL_PORT, interface: control.interface().to_owned(), allow_from: Vec::new() },
            HostPort { port: ROUTER_HEALTH_PORT, interface: "loopback".to_owned(), allow_from: Vec::new() },
        ],
        egress_to: None,
    }
}

/// Whether an app can have its database with TLS: every router has a port for that, and every server lets its apps go
/// there.
pub async fn tls_is_there(conn: &mut sqlx::PgConnection) -> Result<bool, sqlx::Error> {
    if !repo::databases::routers_have_tls(&mut *conn).await? {
        return Ok(false);
    }
    let agents = repo::app_databases::agents(&mut *conn).await?;
    Ok(agents.iter().all(|(_, version)| crate::fleet::agent_knows(version.as_deref(), crate::fleet::DB_TLS_SINCE)))
}

/// Creates or updates the built-in `db-router` workload (idempotent; every
/// replica may run it at boot).
pub async fn ensure_router_workload(state: &AppState) -> AppResult<()> {
    let Some(image) = state.config.databases.router_image.as_deref() else { return Ok(()) };
    let desired = router_spec(state, image);
    let replicas = i32::try_from(state.config.databases.router_replicas).unwrap_or(1);
    let mut tx = state.db.begin().await?;
    let audit = crate::service::AuditCtx::system();
    match repo::workloads::lock_by_name(&mut tx, ROUTER_WORKLOAD).await? {
        None => {
            let id = uuid::Uuid::now_v7();
            match repo::workloads::insert(&mut *tx, id, ROUTER_WORKLOAD, Pool::Edge, replicas, &desired).await {
                Ok(()) => {}
                // Another replica created it first.
                Err(err) if crate::error::unique_violation(&err).is_some() => return Ok(()),
                Err(err) => return Err(err.into()),
            }
            repo::audit::insert(
                &mut *tx,
                &audit
                    .event(None, "workload.created")
                    .resource(repo::audit::Resource::new("workload", id, ROUTER_WORKLOAD))
                    .meta(serde_json::json!({ "builtin": true, "replicas": replicas, "image": image })),
            )
            .await?;
        }
        Some((id, current_replicas, spec)) => {
            let stored: Option<ContainerSpec> = serde_json::from_value(spec).ok();
            let spec_changed = stored.as_ref() != Some(&desired);
            if !spec_changed && current_replicas == replicas {
                return Ok(());
            }
            repo::workloads::update(&mut tx, id, replicas, spec_changed.then_some(&desired)).await?;
            repo::audit::insert(
                &mut *tx,
                &audit
                    .event(None, "workload.updated")
                    .resource(repo::audit::Resource::new("workload", id, ROUTER_WORKLOAD))
                    .meta(serde_json::json!({
                        "builtin": true,
                        "replicas": { "from": current_replicas, "to": replicas },
                        "spec_changed": spec_changed,
                    })),
            )
            .await?;
        }
    }
    repo::fleet::notify_scheduler(&mut tx).await?;
    tx.commit().await?;
    state.fleet.kick_scheduler();
    Ok(())
}

/// Periodic database maintenance (from [`crate::jobs`]): expired temporary
/// logins leave the routes; deleted databases past their retention lose
/// their backups and rows.
pub async fn maintenance(state: &AppState) {
    if !state.config.databases.enabled() {
        return;
    }
    if let Err(err) = expire_sessions(state).await {
        tracing::warn!(error = ?err, "database session expiry failed");
    }
    if let Err(err) = purge_deleted(state).await {
        tracing::warn!(error = ?err, "database purge failed");
    }
    if let Err(err) = count_backup_storage(state).await {
        tracing::warn!(error = ?err, "counting backup storage failed");
    }
    if let Err(err) = reap::run(state).await {
        tracing::warn!(error = ?err, "archiving unused databases failed");
    }
    if let Err(err) = window::run(state).await {
        tracing::warn!(error = ?err, "planned database maintenance failed");
    }
    if let Err(err) = repo::databases::purge_database_events(&state.db).await {
        tracing::warn!(error = ?err, "purging database events failed");
    }
    // Every 10 minutes (the job runs every minute): hours and retention (OB-01).
    if time::OffsetDateTime::now_utc().minute().is_multiple_of(10) {
        let rolled = async {
            let mut conn = state.db.acquire().await?;
            repo::databases::roll_up_metrics(&mut conn).await?;
            repo::data_api_metrics::roll_up(&mut conn).await?;
            conn.done();
            Ok::<(), sqlx::Error>(())
        };
        if let Err(err) = rolled.await {
            tracing::warn!(error = ?err, "rolling up database metrics failed");
        }
    }
}

/// Databases whose backup storage is counted per maintenance pass.
const STORAGE_BATCH: i64 = 10;
/// Listing pages (1 000 objects each) one count may read.
const STORAGE_PAGES: usize = 200;
/// The expected backup storage: this many times the database's size...
const STORAGE_FACTOR: i64 = 3;
/// ...plus a week of WAL at this rate (a first estimate, to tune; #33).
const WAL_PER_DAY_BYTES: i64 = 64 << 20;

/// Whether `bytes` of backups is more than a database of `size` should need.
pub fn backup_storage_high(bytes: i64, size: i64) -> bool {
    bytes > STORAGE_FACTOR.saturating_mul(size.max(0)).saturating_add(7 * WAL_PER_DAY_BYTES)
}

/// Counts the bytes under each ready database's backup prefix once a day
/// and audits `database.backup_storage_high` when they first exceed what
/// the database should need (#33): a retention that stopped working shows
/// here before the bucket bill does.
async fn count_backup_storage(state: &AppState) -> AppResult<()> {
    let Some(storage) = state.config.databases.backup.as_ref() else { return Ok(()) };
    let due = repo::databases::backup_storage_due(&state.db, STORAGE_BATCH).await?;
    if due.is_empty() {
        return Ok(());
    }
    let client = s3::S3Client::new(storage, state.fleet.provider.clone()).map_err(AppError::internal)?;
    for db in due {
        let bytes = match client.prefix_bytes(&spec::backup_prefix(db.id), STORAGE_PAGES).await {
            Ok(bytes) => bytes.map(|b| i64::try_from(b).unwrap_or(i64::MAX)),
            Err(err) => {
                tracing::warn!(database_id = %db.id, error = %err, "counting backup storage failed; retrying tomorrow");
                repo::databases::set_backup_storage(&state.db, db.id, None, db.alerted).await?;
                continue;
            }
        };
        // Too many objects to count is itself too much.
        let high = bytes.is_none_or(|b| backup_storage_high(b, db.size_bytes.unwrap_or(0)));
        let mut tx = state.db.begin().await?;
        repo::databases::set_backup_storage(&mut *tx, db.id, bytes, high).await?;
        if high && !db.alerted {
            let audit = crate::service::AuditCtx::system();
            let mut event = audit
                .event(db.workspace_id, "database.backup_storage_high")
                .resource(repo::audit::Resource::new("database", db.id, &db.db_ref))
                .meta(serde_json::json!({
                    "bytes": bytes,
                    "size_bytes": db.size_bytes,
                    "threshold_bytes": STORAGE_FACTOR.saturating_mul(db.size_bytes.unwrap_or(0)) + 7 * WAL_PER_DAY_BYTES,
                }));
            if let Some(project_id) = db.project_id {
                event = event.project(project_id);
            }
            repo::audit::insert(&mut *tx, &event).await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

async fn expire_sessions(state: &AppState) -> AppResult<()> {
    let expired = repo::databases::delete_expired_sessions(&state.db).await?;
    if expired == 0 {
        return Ok(());
    }
    routes::changed(state).await;
    tracing::info!(count = expired, "expired temporary database logins");
    Ok(())
}

async fn purge_deleted(state: &AppState) -> AppResult<()> {
    let storage = state.config.databases.backup.as_ref();
    let due = repo::databases::due_for_purge(&state.db, storage.is_some(), 20).await?;
    if due.is_empty() {
        return Ok(());
    }
    let client =
        storage.map(|s| s3::S3Client::new(s, state.fleet.provider.clone())).transpose().map_err(AppError::internal)?;
    for id in due {
        let prefix = spec::backup_prefix(id);
        let pruned = match &client {
            Some(client) => client.delete_prefix(&prefix).await,
            // It never had a backup.
            None => Ok(0),
        };
        match pruned {
            Ok(objects) => {
                let mut tx = state.db.begin().await?;
                repo::databases::purge(&mut tx, id).await?;
                repo::audit::insert(
                    &mut *tx,
                    &crate::service::AuditCtx::system()
                        .event(None, "database.purged")
                        .resource(repo::audit::Resource::new("database", id, &prefix))
                        .meta(serde_json::json!({ "objects_deleted": objects })),
                )
                .await?;
                tx.commit().await?;
                tracing::info!(database_id = %id, objects, "deleted database purged");
            }
            Err(err) => tracing::warn!(database_id = %id, error = %err, "backup pruning failed; retrying later"),
        }
    }
    Ok(())
}

/// Background tasks of the database layer (the controller runs inside the
/// scheduler loop).
pub fn spawn_background(state: &AppState) -> Vec<JoinHandle<()>> {
    vec![tokio::spawn(control::run_rotation(state.clone()))]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_storage_is_high_above_three_sizes_and_a_week_of_wal() {
        let mib = 1 << 20;
        // 100 MiB database: 300 MiB + 7 × 64 MiB = 748 MiB.
        assert!(!backup_storage_high(748 * mib, 100 * mib));
        assert!(backup_storage_high(748 * mib + 1, 100 * mib));
        // An unknown or empty size still allows a week of WAL.
        assert!(!backup_storage_high(448 * mib, 0));
        assert!(backup_storage_high(449 * mib, -1));
        assert!(!backup_storage_high(i64::MAX, i64::MAX), "no overflow");
    }

    #[test]
    fn the_routers_control_listener_on_the_advertise_address_or_loopback() {
        let Some(overlay) = crate::fleet::ipam::Ipv4Cidr::parse("10.90.0.0/16") else { panic!("cidr") };
        let Some(instances) = crate::fleet::ipam::Ipv4Cidr::parse("10.96.0.0/12") else { panic!("cidr") };
        let ipam = Ipam { overlay, instances };
        let advertise: IpAddr = [203, 0, 113, 7].into();
        let control = |spec: &ContainerSpec| {
            spec.host_ports.iter().find(|p| p.port == 7432).map(|p| p.interface.clone()).unwrap_or_default()
        };

        // As today: the advertise address, where the router listens by itself.
        let wide = ControlListener { ip: None, port: 7432 };
        let spec = router_spec_with(ipam, wide, 256, "r");
        assert_eq!(control(&spec), "advertise");
        let of_apps: Vec<u16> = spec.host_ports.iter().filter(|p| p.interface == "overlay").map(|p| p.port).collect();
        assert_eq!(of_apps, [5432, 5433]);
        assert!(!spec.env.contains_key("OXARIUM_ROUTER_CONTROL_LISTEN"));
        assert_eq!(wide.addr(advertise), SocketAddr::new(advertise, 7432));

        // One server: the router listens on loopback and the control plane connects there.
        let local = ControlListener { ip: Some([127, 0, 0, 1].into()), port: 7432 };
        let spec = router_spec_with(ipam, local, 256, "r");
        assert_eq!(control(&spec), "loopback");
        assert_eq!(spec.env.get("OXARIUM_ROUTER_CONTROL_LISTEN").map(String::as_str), Some("127.0.0.1:7432"));
        assert_eq!(local.addr(advertise), SocketAddr::from(([127, 0, 0, 1], 7432)));
    }
}
