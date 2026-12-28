//! Fleet: the agent listener and its PKI, node lifecycle, desired-state
//! fan-out, health and the scheduler (iteration 2, see
//! `contract/fleet-protocol.md`).

pub mod agent;
pub mod autoscale;
pub mod health;
pub mod hub;
pub mod ipam;
pub mod listener;
pub mod model;
pub mod pki;
pub mod prefetch;
pub mod scheduler;
pub mod tls;

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use time::OffsetDateTime;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::cache::TtlCache;
use crate::compute::builders::CannotBuild;
use crate::config::Config;
use crate::crypto::{Aad, Keyring};
use crate::domain::NodeStatus;
use crate::error::{AppError, AppResult};
use crate::ratelimit::Limiter;
use crate::repo;
use crate::sandboxes::servers::CannotSandbox;
use crate::state::AppState;
use agent::PeerCache;

/// The first agent version that knows `workspace.projects[].preview_verifier`. An older agent
/// refuses the whole spec (unknown fields are refused), so the field goes only to a node whose
/// agent knows it (fleet-protocol.md).
pub const PREVIEW_VERIFIER_SINCE: (u64, u64, u64) = (0, 3, 0);
/// The first agent version that knows `data_api` and `roles[].bypass_rls` in a project database's
/// spec (fleet-protocol.md "Data API in a project's database").
pub const DATA_API_SINCE: (u64, u64, u64) = (0, 4, 0);
/// The first agent version that knows `resources.cpu_max_millis` (fleet-protocol.md "CPU is a
/// share"): the same release as the data API.
pub const CPU_SHARE_SINCE: (u64, u64, u64) = DATA_API_SINCE;
/// The first agent version that knows `egress_to` and the identity `data` (fleet-protocol.md
/// "Data API service"): the scheduler places a workload with `egress_to` on no older one.
pub const EGRESS_TO_SINCE: (u64, u64, u64) = (0, 5, 0);
/// The first agent version that runs the containers of a compose file and the databases of apps
/// (fleet-protocol.md "Containers of a compose file"). An older one refuses each of these fields.
pub const APPS_SINCE: (u64, u64, u64) = (0, 6, 0);
/// The first agent version that runs a command in a container (exec.md, "The server agent").
pub const EXEC_SINCE: (u64, u64, u64) = (0, 7, 0);
/// The first agent version that saves the disks of apps and brings them back (app-backups.md "Server
/// agent").
pub const DISKS_SINCE: (u64, u64, u64) = (0, 7, 0);
/// The first agent version that has the databases of apps in the same backups. It is the same release, so a server
/// that can be asked for a backup knows them.
pub const DUMPS_SINCE: (u64, u64, u64) = DISKS_SINCE;
/// The first agent version that builds from any Git, and brings what a build leaves behind itself (fleet-protocol.md
/// "Build instances").
pub const GIT_SINCE: (u64, u64, u64) = (0, 8, 0);
/// The first agent version that lets a service of a project into the network of its add-ons (`stack.joins`, apps.md
/// "Server agent").
pub const JOINS_SINCE: (u64, u64, u64) = (0, 8, 0);
/// The first agent version that knows `roles[].as_owner` in a project database's spec (database.md "The app's own
/// login").
pub const AS_OWNER_SINCE: (u64, u64, u64) = (0, 8, 0);
/// The first agent version that builds the services of a repository's compose file (fleet-protocol.md "A compose file in
/// a repository").
pub const COMPOSE_SINCE: (u64, u64, u64) = (0, 9, 0);
/// The first agent version that lets apps go to the port of the database routers that has TLS (fleet-protocol.md
/// "Network").
pub const DB_TLS_SINCE: (u64, u64, u64) = (0, 9, 0);

/// The first agent version that has sandboxes (fleet-protocol.md "Sandboxes").
pub const SANDBOX_SINCE: (u64, u64, u64) = (0, 10, 0);

/// The first agent version that knows `data_api.realtime`, and notes what changes in a project's tables
/// (fleet-protocol.md "Data API in a project's database").
pub const REALTIME_SINCE: (u64, u64, u64) = (0, 11, 0);

/// Whether an agent reporting `version` (`major.minor.patch`, with an optional `-…` or `+…`
/// suffix) is at least `since`. An unknown or unreadable version knows nothing new.
pub fn agent_knows(version: Option<&str>, since: (u64, u64, u64)) -> bool {
    let Some(version) = version else { return false };
    let core = version.split(['-', '+']).next().unwrap_or_default();
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    match (parts.next().flatten(), parts.next().flatten(), parts.next().flatten(), parts.next()) {
        (Some(major), Some(minor), Some(patch), None) => (major, minor, patch) >= since,
        _ => false,
    }
}
use ipam::Ipam;
use pki::FleetCa;
use tls::ServerCertResolver;

/// Node records are re-read at most this often per node and replica.
pub const NODE_GATE_TTL: Duration = Duration::from_secs(5);
/// How often the server certificate's remaining lifetime is checked.
const CERT_CHECK_INTERVAL: Duration = Duration::from_secs(3600);

/// What the servers can do besides running apps.
#[derive(Clone, Copy, Debug)]
pub struct Offers {
    /// Build from an upload.
    pub uploads: bool,
    /// Build from a repository, or why not.
    pub git: Result<(), CannotBuild>,
    pub sandboxes: Result<(), CannotSandbox>,
}

pub struct Fleet {
    pub ca: FleetCa,
    pub ipam: Ipam,
    pub provider: Arc<CryptoProvider>,
    pub resolver: Arc<ServerCertResolver>,
    pub tls: Arc<ServerConfig>,
    pub hub: hub::Hub,
    /// Node status per id (mTLS gate), cached ≤ 5 s.
    pub gate: TtlCache<Uuid, NodeStatus>,
    /// What the servers can do: every page of the console asks (`GET /v1/meta`). Cached as long.
    pub offers: TtlCache<(), Offers>,
    pub join_limiter: Limiter<IpAddr>,
    pub renew_limiter: Limiter<Uuid>,
    pub report_limiter: Limiter<Uuid>,
    peers: Mutex<Option<Arc<PeerCache>>>,
    pub shutdown: watch::Sender<bool>,
    pub scheduler_kick: Notify,
    /// Desired-state snapshots built at once (a node with hundreds of
    /// database instances is ~0.5 MB of JSON; bursts of changes would
    /// otherwise build one per node concurrently).
    pub snapshots: tokio::sync::Semaphore,
    /// Post-commit `peers_version` bumps, shared by concurrent joins and
    /// removals ([`peers_changed`]).
    pub peers_bumper: crate::coalesce::Coalescer,
    /// A peer-set change may not have been propagated: a failed bump, or
    /// this replica just started (a crash between a commit and its bump).
    /// The scheduler then propagates without a version change.
    pub peers_owed: std::sync::atomic::AtomicBool,
    /// Where the data listener answers, once it does (`DATA_ADDR`).
    pub data_listener: std::sync::OnceLock<std::net::SocketAddr>,
}

/// See [`Fleet::snapshots`].
const CONCURRENT_SNAPSHOTS: usize = 4;

impl Fleet {
    /// Loads the fleet CA (creating it on first boot, race-safe across
    /// replicas) and issues this replica's server certificate.
    pub async fn init(config: &Config, db: &crate::pool::Db, keyring: &Keyring) -> AppResult<Self> {
        let ca = load_or_create_ca(db, keyring).await?;
        let provider = tls::provider();
        let server_cert = ca
            .issue_server_cert(&config.fleet.public_hosts, OffsetDateTime::now_utc())
            .map_err(|e| AppError::internal(format_args!("{e}")))?;
        let resolver = Arc::new(ServerCertResolver::new(server_cert, &provider).map_err(AppError::internal)?);
        let tls = tls::server_config(&ca, resolver.clone(), provider.clone()).map_err(AppError::internal)?;
        let join_rate = config.fleet.join_rate_per_minute.max(1);
        Ok(Self {
            ipam: Ipam { overlay: config.fleet.overlay_cidr, instances: config.fleet.instance_cidr },
            ca,
            provider,
            resolver,
            tls,
            hub: hub::Hub::default(),
            gate: TtlCache::new(NODE_GATE_TTL, 100_000),
            offers: TtlCache::new(NODE_GATE_TTL, 1),
            join_limiter: Limiter::new(join_rate, Duration::from_secs(60) / join_rate),
            renew_limiter: Limiter::new(5, Duration::from_secs(60)),
            // A command that has ended is told at once, and whoever works in a container runs many (exec.md).
            report_limiter: Limiter::new(20, Duration::from_millis(100)),
            peers: Mutex::new(None),
            shutdown: watch::channel(false).0,
            scheduler_kick: Notify::new(),
            snapshots: tokio::sync::Semaphore::new(CONCURRENT_SNAPSHOTS),
            peers_bumper: crate::coalesce::Coalescer::default(),
            peers_owed: std::sync::atomic::AtomicBool::new(false),
            data_listener: std::sync::OnceLock::new(),
        })
    }

    pub fn kick_scheduler(&self) {
        self.scheduler_kick.notify_one();
    }

    pub fn owe_peers(&self) {
        self.peers_owed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Drops what is cached of a node that is another one now (its status or its size changed here).
    pub fn forget_node(&self, node_id: Uuid) {
        self.gate.remove(&node_id);
        self.offers.remove(&());
    }

    pub fn peer_cache(&self) -> Option<Arc<PeerCache>> {
        match self.peers.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn set_peer_cache(&self, cache: Arc<PeerCache>) {
        let mut guard = match self.peers.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.as_ref().is_none_or(|current| current.version <= cache.version) {
            *guard = Some(cache);
        }
    }

    /// Ends held long-polls (`204`) so connections can drain.
    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    pub fn prune(&self) {
        self.gate.purge_expired();
        self.join_limiter.prune();
        self.renew_limiter.prune();
        self.report_limiter.prune();
    }

    /// `oxarium-node join …` as shown once to the operator.
    pub fn join_command(&self, public_url: &str, token: &str) -> String {
        format!("oxarium-node join --server {public_url} --token {token} --ca-pin {}", self.ca.pin)
    }
}

async fn load_or_create_ca(db: &crate::pool::Db, keyring: &Keyring) -> AppResult<FleetCa> {
    if repo::fleet::load_ca(db).await?.is_none() {
        let fresh = FleetCa::generate().map_err(|e| AppError::internal(format_args!("{e}")))?;
        let sealed = keyring.seal(&fresh.key_pkcs8, Aad::FleetCaKey { ca_id: fresh.ca.id })?;
        let created = repo::fleet::insert_ca(
            db,
            fresh.ca.id,
            &fresh.ca.cert_pem,
            &sealed.key_id,
            &sealed.blob,
            &fresh.ca.pin,
            fresh.ca.not_after,
        )
        .await?;
        if created {
            tracing::info!(pin = %fresh.ca.pin, "created the fleet CA");
        }
    }
    let row = repo::fleet::load_ca(db).await?.ok_or_else(|| AppError::internal("fleet CA vanished"))?;
    let key = keyring.open(&row.key_key_id, &row.key_sealed, Aad::FleetCaKey { ca_id: row.id })?;
    let ca = FleetCa::from_parts(row.id, &row.cert_pem, &key).map_err(|e| AppError::internal(format_args!("{e}")))?;
    if ca.not_after < OffsetDateTime::now_utc() + time::Duration::days(365) {
        tracing::warn!(not_after = %ca.not_after, "the fleet CA expires within a year");
    }
    Ok(ca)
}

/// Re-issues the server certificate once 2/3 of its lifetime has passed.
pub fn rotate_server_cert_if_due(state: &AppState) -> AppResult<bool> {
    let fleet = &state.fleet;
    let now = OffsetDateTime::now_utc();
    let remaining = fleet.resolver.not_after() - now;
    if remaining > pki::SERVER_CERT_LIFETIME / 3 {
        return Ok(false);
    }
    let cert = fleet
        .ca
        .issue_server_cert(&state.config.fleet.public_hosts, now)
        .map_err(|e| AppError::internal(format_args!("{e}")))?;
    fleet.resolver.replace(cert, &fleet.provider).map_err(AppError::internal)?;
    tracing::info!("rotated the agent listener's server certificate");
    Ok(true)
}

async fn rotate_server_cert(state: AppState) {
    let mut ticker = tokio::time::interval(CERT_CHECK_INTERVAL);
    loop {
        ticker.tick().await;
        if let Err(err) = rotate_server_cert_if_due(&state) {
            tracing::error!(error = %err, "server certificate rotation failed");
        }
    }
}

/// Starts the fleet's background tasks (LISTEN fan-out, scheduler, health,
/// certificate rotation). The caller aborts them on shutdown.
pub fn spawn_background(state: &AppState) -> Vec<JoinHandle<()>> {
    vec![
        tokio::spawn(hub::run_listener(state.clone())),
        tokio::spawn(scheduler::run(state.clone())),
        tokio::spawn(health::run(state.clone())),
        tokio::spawn(rotate_server_cert(state.clone())),
    ]
}

/// Call after a join or a node removal committed: bumps
/// `fleet_state.peers_version` (and NOTIFYs the scheduler) in a short
/// transaction of its own; concurrent changes share one bump
/// ([`crate::coalesce`]). A failed bump is owed to the next scheduler pass.
pub async fn peers_changed(state: &AppState) {
    let bumped = state
        .fleet
        .peers_bumper
        .bump(|| async {
            let mut tx = state.db.begin().await?;
            repo::fleet::bump_peers_version(&mut tx).await?;
            tx.commit().await
        })
        .await;
    if let Err(err) = bumped {
        tracing::warn!(error = %err, "peer-set version bump failed; the scheduler propagates anyway");
        state.fleet.owe_peers();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_agent_knows_a_field_from_its_version_on() {
        let since = PREVIEW_VERIFIER_SINCE;
        for known in ["0.3.0", "0.3.0-sim", "0.3.1", "0.10.0", "1.0.0+build.7"] {
            assert!(agent_knows(Some(known), since), "{known}");
        }
        for unknown in ["0.2.0", "0.2.9-sim", "0.3", "0.3.0.1", "v0.3.0", "", "x.y.z"] {
            assert!(!agent_knows(Some(unknown), since), "{unknown}");
        }
        assert!(!agent_knows(None, since));
    }
}
