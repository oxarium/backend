//! The control plane side of `/agent/v1` (fleet-protocol.md): node
//! authentication, join, certificate renewal, the desired-state long-poll
//! and reports.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::Connection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::{Aad, ct_eq_secret, parse_join_token, sha256};
use crate::db::spec;
use crate::domain::{Actor, NodeHealth, NodeStatus};
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::fleet::model::{
    Capacity, CapacityInput, DesiredInstance, DesiredNode, DesiredState, JoinRequest, JoinResponse, Network, Peer,
    PostgresReport, RenewRequest, RenewResponse, Report, ReportResponse, SandboxesOfNode, ServiceCertResponse,
    VolumeReport,
};
use crate::fleet::pki;
use crate::fleet::pki::{NodeCsr, NodeIdentity, PeerIdentity};
use crate::fleet::prefetch;
use crate::http::inflight::Slot;
use crate::repo::{self, audit::Resource, fleet::Has};
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::Validator;

/// Report interval the agent is told to use.
pub const REPORT_INTERVAL_SECONDS: u32 = 10;
/// Default and maximum long-poll wait.
pub const DEFAULT_WAIT: u64 = 55;
pub const MAX_WAIT: u64 = 60;
/// Concurrent long-polls per node (more answer `429`).
const MAX_POLLS_PER_NODE: usize = 4;
/// An expired (but genuine) certificate may still renew for this long, so a
/// node that was cut off for a while recovers without re-joining.
pub const RENEWAL_GRACE: time::Duration = time::Duration::days(7);
const MAX_REPORTED_INSTANCES: usize = 1000;
const MAX_REPORTED_OPERATIONS: usize = 1000;
const MESSAGE_MAX: usize = 1024;
/// So often a node has tried to fetch an image before a release that waits for it gives up.
const PULL_TRIES: u32 = 3;
const RESULT_MAX_BYTES: usize = 16 * 1024;
/// That of a backup of an app's disks names the others of its set.
const DISKS_RESULT_MAX_BYTES: usize = 256 * 1024;
/// A desired state longer than this is worth a line in the log.
const DESIRED_LONG: usize = 1024 * 1024;
const MAX_REPORTED_VOLUMES: usize = 1000;
/// `retain_full` + 2 per the protocol; generous for older agents.
const MAX_REPORTED_BACKUPS: usize = 64;
const BACKUP_NAME_MAX: usize = 128;
const LABELS_MAX: usize = 16;

/// Per-connection facts from the TLS layer, attached to every request.
#[derive(Clone, Copy, Debug)]
pub struct AgentConn {
    pub peer: SocketAddr,
    /// Present when the client sent a certificate that chains to the fleet CA.
    pub identity: Option<PeerIdentity>,
}

/// mTLS → node id: a node certificate (service certificates: `403`),
/// present and unexpired (`401`), node known and not removed (`403
/// node_revoked`, cached ≤ 5 s).
pub async fn authenticate(state: &AppState, conn: &AgentConn, grace: time::Duration) -> AppResult<Uuid> {
    let identity: NodeIdentity = match conn.identity {
        None => return Err(AppError::client_certificate_required()),
        Some(PeerIdentity::Service(_)) => return Err(AppError::forbidden()),
        Some(PeerIdentity::Node(node)) => node,
    };
    let now = OffsetDateTime::now_utc();
    if identity.not_after < now && now - identity.not_after > grace {
        return Err(AppError::certificate_expired());
    }
    let node_id = identity.node_id;
    let status = match state.fleet.gate.get(&node_id) {
        Some(status) => status,
        None => {
            let epoch = state.fleet.gate.epoch();
            let status = repo::fleet::node_status(&state.db, node_id).await?.unwrap_or(NodeStatus::Removed);
            state.fleet.gate.insert_if_epoch(epoch, node_id, status);
            status
        }
    };
    if status == NodeStatus::Removed {
        return Err(AppError::node_revoked());
    }
    Ok(node_id)
}

// ------------------------------------------------------------------ join

fn is_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

fn is_label_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_lowercase() || b.is_ascii_digit())
        && key.len() <= 63
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'/'))
}

fn is_reserved_label(key: &str) -> bool {
    key == "pool" || key == "node_id" || key.starts_with("oxarium.")
}

fn short_token(v: &mut Validator, field: &str, value: Option<&str>, max: usize) -> String {
    match value {
        None | Some("") => {
            v.error(field, "required");
            String::new()
        }
        Some(s) if s.len() > max => {
            v.error(field, "too_long");
            String::new()
        }
        Some(s) if !s.bytes().all(|b| b.is_ascii_graphic()) => {
            v.error(field, "invalid_format");
            String::new()
        }
        Some(s) => s.to_owned(),
    }
}

/// What a server has, as its agent says it.
fn what_it_has(v: &mut Validator, said: CapacityInput) -> Has {
    let capacity = Capacity {
        cpu_millis: bounded(v, "capacity.cpu_millis", said.cpu_millis, 1, 10_000_000),
        memory_bytes: bounded(v, "capacity.memory_bytes", said.memory_bytes, 1 << 20, 1 << 52),
        disk_bytes: bounded(v, "capacity.disk_bytes", said.disk_bytes, 0, 1 << 60),
    };
    let together = |bytes| bounded(v, "capacity.workload_memory_bytes", Some(bytes), 1 << 20, capacity.memory_bytes);
    Has { workload_memory_bytes: said.workload_memory_bytes.map(together), capacity }
}

fn bounded(v: &mut Validator, field: &str, value: Option<i64>, min: i64, max: i64) -> i64 {
    match value {
        None => {
            v.error(field, "required");
            min
        }
        Some(n) if n < min => {
            v.error(field, "too_small");
            min
        }
        Some(n) if n > max => {
            v.error(field, "too_large");
            max
        }
        Some(n) => n,
    }
}

pub async fn join(state: &AppState, ip: IpAddr, req: JoinRequest) -> AppResult<JoinResponse> {
    state.fleet.join_limiter.check(&ip)?;

    let mut v = Validator::new();
    let token = req.token.unwrap_or_default();
    if token.is_empty() {
        v.error("token", "required");
    }
    let csr = match req.csr_pem.as_deref() {
        None | Some("") => {
            v.error("csr_pem", "required");
            None
        }
        Some(pem) => match NodeCsr::parse(pem) {
            Ok(csr) => Some(csr),
            Err(code) => {
                v.error("csr_pem", code);
                None
            }
        },
    };
    let hostname = req.hostname.unwrap_or_default();
    if hostname.is_empty() {
        v.error("hostname", "required");
    } else if !is_hostname(&hostname) {
        v.error("hostname", "invalid_format");
    }
    let agent_version = short_token(&mut v, "agent_version", req.agent_version.as_deref(), 64);
    let os = short_token(&mut v, "os", req.os.as_deref(), 32);
    let arch = short_token(&mut v, "arch", req.arch.as_deref(), 32);
    let has = match req.capacity {
        None => {
            v.error("capacity", "required");
            Has::default()
        }
        Some(said) => what_it_has(&mut v, said),
    };
    let labels = req.labels.unwrap_or_default();
    if labels.len() > LABELS_MAX {
        v.error("labels", "too_many");
    }
    for (key, value) in &labels {
        let field = format!("labels.{key}");
        if !is_label_key(key) {
            v.error(&field, "invalid_format");
        } else if is_reserved_label(key) {
            v.error(&field, "reserved");
        } else if value.chars().count() > 63 {
            v.error(&field, "too_long");
        } else if value.chars().any(char::is_control) {
            v.error(&field, "invalid_format");
        }
    }
    let advertise = match req.advertise_address.as_deref() {
        None | Some("") => {
            v.error("advertise_address", "required");
            None
        }
        Some(text) => match text.parse::<IpAddr>() {
            Ok(ip) if !ip.is_unspecified() && !ip.is_multicast() => Some(ip),
            _ => {
                v.error("advertise_address", "invalid_format");
                None
            }
        },
    };
    let (wg_key, wg_port) = match req.wireguard {
        None => {
            v.error("wireguard", "required");
            (String::new(), 0)
        }
        Some(wg) => {
            let key = wg.public_key.unwrap_or_default();
            let decoded = data_encoding::BASE64.decode(key.as_bytes()).ok();
            if key.is_empty() {
                v.error("wireguard.public_key", "required");
            } else if decoded.is_none_or(|bytes| bytes.len() != 32) {
                v.error("wireguard.public_key", "invalid_format");
            }
            let port = bounded(&mut v, "wireguard.listen_port", wg.listen_port, 1, 65535);
            (key, i32::try_from(port).unwrap_or(0))
        }
    };
    v.finish()?;
    let (Some(csr), Some(advertise)) = (csr, advertise) else {
        return Err(AppError::internal("validated join request lacks fields"));
    };
    let (token_id, secret) = parse_join_token(&token).ok_or_else(AppError::join_token_invalid)?;

    let ipam = state.fleet.ipam;
    let mut tx = state.db.begin().await?;
    let locked = repo::fleet::lock_join_token(&mut tx, token_id).await?.ok_or_else(AppError::join_token_invalid)?;
    if !locked.usable || !ct_eq_secret(&locked.secret_hash, &sha256(secret.as_bytes())) {
        return Err(AppError::join_token_invalid());
    }
    let index = repo::fleet::allocate_ipam_index(&mut tx, ipam.capacity())
        .await?
        .ok_or_else(|| AppError::conflict(ErrorCode::Conflict, "The fleet address plan is full."))?;
    let slot = u32::try_from(index).map_err(AppError::internal)?;
    let (Some(overlay), Some(subnet)) = (ipam.overlay_address(slot), ipam.instance_subnet(slot)) else {
        return Err(AppError::conflict(ErrorCode::Conflict, "The fleet address plan is full."));
    };
    let overlay = overlay.to_string();
    let subnet = subnet.to_string();
    let node_id = Uuid::now_v7();
    let labels_json = serde_json::to_value(&labels).map_err(AppError::internal)?;
    repo::fleet::insert_node(
        &mut tx,
        &repo::fleet::NewNode {
            id: node_id,
            hostname: &hostname,
            pool: locked.pool,
            labels: &labels_json,
            has,
            advertise_address: &advertise.to_string(),
            wg_public_key: &wg_key,
            wg_listen_port: wg_port,
            ipam_index: index,
            overlay_address: &overlay,
            instance_subnet: &subnet,
            agent_version: &agent_version,
            os: &os,
            arch: &arch,
            join_token_id: token_id,
        },
    )
    .await?;
    repo::fleet::mark_join_token_used(&mut tx, token_id, node_id).await?;
    let now = OffsetDateTime::now_utc();
    let issued =
        state.fleet.ca.issue_node_cert(&csr, node_id, now).map_err(|e| AppError::internal(format_args!("{e}")))?;
    let audit = AuditCtx::new(Actor::system(), Some(ip));
    repo::audit::insert(
        &mut *tx,
        &audit.event(None, "node.joined").resource(Resource::new("node", node_id, &hostname)).meta(json!({
            "pool": locked.pool,
            "join_token_id": token_id,
            "overlay_address": overlay,
            "instance_subnet": subnet,
            "agent_version": agent_version,
        })),
    )
    .await?;
    // The peer set changed: bumped after the commit (a single hot row).
    Effects { kick: true, peers_changed: true, ..Effects::default() }.commit(state, tx).await?;
    tracing::info!(node_id = %node_id, hostname = %hostname, pool = %locked.pool, "node joined");

    Ok(JoinResponse {
        node_id,
        pool: locked.pool,
        certificate_pem: issued.certificate_pem,
        ca_pem: state.fleet.ca.cert_pem.clone(),
        renew_after: issued.renew_after,
        overlay_address: overlay,
        instance_subnet: subnet,
    })
}

// ------------------------------------------------------------------ renewal

pub async fn renew(state: &AppState, node_id: Uuid, req: RenewRequest) -> AppResult<RenewResponse> {
    state.fleet.renew_limiter.check(&node_id)?;
    let csr = match req.csr_pem.as_deref() {
        None | Some("") => return Err(AppError::field("csr_pem", "required")),
        Some(pem) => NodeCsr::parse(pem).map_err(|code| AppError::field("csr_pem", code))?,
    };
    let issued = state
        .fleet
        .ca
        .issue_node_cert(&csr, node_id, OffsetDateTime::now_utc())
        .map_err(|e| AppError::internal(format_args!("{e}")))?;
    tracing::info!(node_id = %node_id, "node certificate renewed");
    Ok(RenewResponse { certificate_pem: issued.certificate_pem, renew_after: issued.renew_after })
}

/// `POST /agent/v1/instances/{id}/certificate`: a service certificate for
/// an instance on the calling node whose spec has an identity (else `403`).
pub async fn instance_certificate(
    state: &AppState,
    node_id: Uuid,
    instance_id: Uuid,
    req: RenewRequest,
) -> AppResult<ServiceCertResponse> {
    state.fleet.renew_limiter.check(&node_id)?;
    let csr = match req.csr_pem.as_deref() {
        None | Some("") => return Err(AppError::field("csr_pem", "required")),
        Some(pem) => NodeCsr::parse(pem).map_err(|code| AppError::field("csr_pem", code))?,
    };
    let Some((owner, identity, _)) = repo::databases::instance_identity(&state.db, instance_id).await? else {
        return Err(AppError::forbidden());
    };
    let identity = identity.as_deref().and_then(|i| pki::SERVICE_IDENTITIES.iter().copied().find(|k| *k == i));
    let (true, Some(identity)) = (owner == node_id, identity) else {
        return Err(AppError::forbidden());
    };
    let issued = state
        .fleet
        .ca
        .issue_service_cert(&csr, identity, instance_id, OffsetDateTime::now_utc())
        .map_err(|e| AppError::internal(format_args!("{e}")))?;
    tracing::info!(node_id = %node_id, instance_id = %instance_id, identity, "service certificate issued");
    Ok(ServiceCertResponse {
        certificate_pem: issued.certificate_pem,
        ca_pem: state.fleet.ca.cert_pem.clone(),
        renew_after: issued.renew_after,
    })
}

/// A service certificate with `identity` (`db-router` or `http-router`) →
/// its instance id: unexpired (`401`), the instance exists, belongs to a
/// system workload with that identity and its node is not removed (`403`).
/// Node certificates and other identities get `403`: each identity is
/// accepted on its own endpoints only.
pub async fn authenticate_router(
    state: &AppState,
    conn: &AgentConn,
    expected: &'static str,
) -> AppResult<(Uuid, Uuid)> {
    let service = match conn.identity {
        None => return Err(AppError::client_certificate_required()),
        Some(PeerIdentity::Node(_)) => return Err(AppError::forbidden()),
        Some(PeerIdentity::Service(service)) => service,
    };
    if service.not_after < OffsetDateTime::now_utc() {
        return Err(AppError::certificate_expired());
    }
    if service.identity != expected {
        return Err(AppError::forbidden());
    }
    match repo::databases::instance_identity(&state.db, service.instance_id).await? {
        Some((node_id, Some(identity), status)) if identity == expected && status != NodeStatus::Removed.as_str() => {
            Ok((service.instance_id, node_id))
        }
        _ => Err(AppError::forbidden()),
    }
}

// ------------------------------------------------------------------ desired state

/// The WireGuard peer list for one version of the peer set, serialized once
/// and shared by every snapshot until the set changes: each node's list is
/// this array minus its own entry, copied in two slices instead of
/// serializing every peer for every node (O(n) per change, not O(n²)).
pub struct PeerCache {
    pub version: i64,
    /// JSON array of every peer.
    json: Vec<u8>,
    /// Byte range of each node's element in `json`.
    spans: HashMap<Uuid, Range<usize>>,
}

impl PeerCache {
    pub fn new(version: i64, peers: &[Peer]) -> Result<Self, serde_json::Error> {
        let mut json = Vec::with_capacity(2 + peers.len() * 160);
        let mut spans = HashMap::with_capacity(peers.len());
        json.push(b'[');
        for (i, peer) in peers.iter().enumerate() {
            if i > 0 {
                json.push(b',');
            }
            let start = json.len();
            serde_json::to_writer(&mut json, peer)?;
            spans.insert(peer.node_id, start..json.len());
        }
        json.push(b']');
        Ok(Self { version, json, spans })
    }

    /// Serialized length of the list (upper bound for any node's list).
    pub fn len(&self) -> usize {
        self.json.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Appends the JSON array of every peer except `node_id`.
    pub fn write_without(&self, node_id: Uuid, out: &mut Vec<u8>) {
        let Some(span) = self.spans.get(&node_id) else {
            out.extend_from_slice(&self.json);
            return;
        };
        // Cut the element together with one adjacent comma.
        let (cut_start, cut_end) = if span.start > 1 {
            (span.start - 1, span.end)
        } else if self.json.get(span.end) == Some(&b',') {
            (span.start, span.end + 1)
        } else {
            (span.start, span.end)
        };
        out.extend_from_slice(self.json.get(..cut_start).unwrap_or_default());
        out.extend_from_slice(self.json.get(cut_end..).unwrap_or_default());
    }
}

async fn peers(state: &AppState, conn: &mut sqlx::PgConnection, version: i64) -> AppResult<Arc<PeerCache>> {
    if let Some(cached) = state.fleet.peer_cache().filter(|c| c.version == version) {
        return Ok(cached);
    }
    let (version, rows) = repo::fleet::peers(conn).await?;
    let peers: Vec<Peer> = rows
        .into_iter()
        .filter_map(|r| {
            let ip: IpAddr = r.advertise_address.parse().ok()?;
            let port = u16::try_from(r.wg_listen_port).ok()?;
            Some(Peer {
                node_id: r.id,
                public_key: r.wg_public_key,
                endpoint: SocketAddr::new(ip, port).to_string(),
                allowed_ips: [format!("{}/32", r.overlay_address), r.instance_subnet],
            })
        })
        .collect();
    let cache = Arc::new(PeerCache::new(version, &peers).map_err(AppError::internal)?);
    state.fleet.set_peer_cache(cache.clone());
    Ok(cache)
}

/// Serializes a node's desired state: `head` with the shared peer list
/// inserted as `network.peers` (`head` ends in `}}`: `network` is its last
/// field and `peers` goes last in `network`).
fn serialize_desired(head: &DesiredState, peers: &PeerCache, node_id: Uuid) -> AppResult<Vec<u8>> {
    let head = serde_json::to_vec(head).map_err(AppError::internal)?;
    let Some(open) = head.strip_suffix(b"}}") else {
        return Err(AppError::internal("desired state does not end with the network object"));
    };
    let mut body = Vec::with_capacity(head.len() + peers.len() + 12);
    body.extend_from_slice(open);
    body.extend_from_slice(br#","peers":"#);
    peers.write_without(node_id, &mut body);
    body.extend_from_slice(b"}}");
    Ok(body)
}

/// The full desired state of a node, serialized (`None`: node removed).
pub async fn snapshot(state: &AppState, node_id: Uuid) -> AppResult<Option<Vec<u8>>> {
    let peer_set;
    let desired;
    let hostname;
    {
        let mut conn = state.db.acquire().await?;
        let mut tx = conn.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY").await?;
        let Some(node) = repo::fleet::snapshot_node(&mut tx, node_id).await? else {
            return Ok(None);
        };
        if node.status == NodeStatus::Removed {
            return Ok(None);
        }
        hostname = node.hostname;
        let mut instances = repo::fleet::snapshot_instances(&mut tx, node_id).await?;
        let mut operations = repo::fleet::snapshot_operations(&mut tx, node_id).await?;
        let mut commands = repo::commands::open_on(&mut *tx, node_id).await?;
        if !crate::fleet::agent_knows(node.agent_version.as_deref(), crate::fleet::SANDBOX_SINCE) {
            // They are not given out then, and end as ones that have not run.
            commands.retain(|of| !of.in_sandbox);
        }
        let starting = if instances.iter().any(|i| i.kind == crate::sandboxes::spec::KIND) {
            repo::sandboxes::starting_on(&mut *tx, node_id).await?
        } else {
            Vec::new()
        };
        let sets: Vec<Uuid> = operations.iter().filter_map(crate::apps::backups::set_of).collect();
        let sets = if sets.is_empty() { Vec::new() } else { repo::app_backups::sets(&mut *tx, &sets).await? };
        let db_ids: Vec<Uuid> =
            instances.iter().filter(|i| i.kind == "postgres").filter_map(|i| spec::database_id(&i.spec)).collect();
        let keys = if db_ids.is_empty() { Vec::new() } else { repo::databases::backup_keys(&mut *tx, &db_ids).await? };
        // App instances: the variables their deployment's release took.
        let mut deployments: Vec<Uuid> = instances
            .iter()
            .filter(|i| i.kind == "container")
            .filter_map(|i| crate::compute::spec::env_source(&i.spec))
            .collect();
        deployments.sort_unstable();
        deployments.dedup();
        let envs = repo::compute::deployment_envs(&mut *tx, &deployments).await?;
        // Those from compose files have a whole container each instead.
        let containers = repo::apps::containers(&mut *tx, &deployments).await?;
        let pull_credentials = repo::registry::credentials_of_deployments(&mut *tx, &deployments).await?;
        peer_set = peers(state, &mut tx, node.peers_version).await?;
        tx.commit().await?;
        // Back before the injections below, which take connections of their own.
        conn.done();
        operations.extend(crate::compute::exec::operations(state, node_id, commands).await?);
        inject_backup_secrets(state, &mut instances, &keys)?;
        crate::apps::backups::inject(state, &mut operations, &sets);
        inject_cpu_share(state, &mut instances, node.agent_version.as_deref());
        inject_database_memory(state, &mut instances, node.agent_version.as_deref(), node.memory_bytes);
        inject_app_memory(&mut instances, node.placeable_memory_bytes);
        if !crate::fleet::agent_knows(node.agent_version.as_deref(), crate::fleet::JOINS_SINCE) {
            instances.iter_mut().for_each(|inst| crate::compute::spec::alone(&mut inst.spec));
        }
        if !crate::fleet::agent_knows(node.agent_version.as_deref(), crate::fleet::COMPOSE_SINCE) {
            instances.iter_mut().for_each(|inst| crate::compute::spec::port_is_enough(&mut inst.spec));
        }
        // Leaves out a build whose source is not to be had.
        crate::compute::builds::inject(state, &mut instances).await?;
        if !crate::fleet::agent_knows(node.agent_version.as_deref(), crate::fleet::SANDBOX_SINCE) {
            instances.retain(|inst| inst.kind != crate::sandboxes::spec::KIND);
        }
        crate::sandboxes::spec::inject(state, &mut instances, starting).await?;
        let mut apps: Vec<(&mut Value, Uuid)> = instances
            .iter_mut()
            .filter(|i| i.kind == "container")
            .filter_map(|i| crate::compute::spec::env_source(&i.spec).map(|d| (&mut i.spec, d)))
            .collect();
        crate::compute::spec::inject(state, &mut apps, &envs, &containers, &pull_credentials).await?;
        drop(apps);
        // The only ones that run once are the commands before a release.
        instances.iter_mut().filter(|i| i.one_off).for_each(|i| crate::compute::spec::as_migration(&mut i.spec));

        let log_tails = crate::compute::logs::desired_tails(state, node_id).await?;
        let prefetch = crate::fleet::prefetch::for_node(state, node_id, node.pool).await?;
        let ipam = state.fleet.ipam;
        desired = DesiredState {
            generation: node.generation,
            node: DesiredNode { id: node_id, pool: node.pool, status: node.status, labels: node.labels },
            instances,
            operations,
            log_tails,
            prefetch,
            sandboxes: crate::sandboxes::servers::for_all(
                &state.config,
                node.agent_version.as_deref(),
                node.cannot_sandbox.as_deref(),
                node.placeable_memory_bytes,
            )
            .ok()
            .map(|memory_bytes| SandboxesOfNode { memory_bytes }),
            network: Network {
                overlay_cidr: ipam.overlay.to_string(),
                overlay_address: node.overlay_address,
                instance_cidr: ipam.instances.to_string(),
                instance_subnet: node.instance_subnet,
                listen_port: node.wg_listen_port,
            },
        };
    }
    // Serialized after the connection went back to the pool.
    let body = serialize_desired(&desired, &peer_set, node_id)?;
    if body.len() > DESIRED_LONG {
        tracing::warn!(
            %hostname, %node_id, bytes = body.len(), instances = desired.instances.len(),
            "the state of this server is long: an agent takes 8 MiB, one from before v0.1.0-rc.4.2 takes 1 MiB and \
             changes nothing on its server until the state is shorter or the agent newer"
        );
    }
    Ok(Some(body))
}

/// `resources.cpu_max_millis` (fleet-protocol.md "CPU is a share"): `0`, no cap, for the two
/// built-in routers, and on a self-hosted server for every app, job and database; builds and
/// sandboxes keep their cap, and a size sold in the cloud stays one. Added when the node's
/// desired state is sent, from the agent's version: an older agent refuses the field, and one
/// that updates gets it with its next snapshot.
fn inject_cpu_share(state: &AppState, instances: &mut [DesiredInstance], agent_version: Option<&str>) {
    let knows = crate::fleet::agent_knows(agent_version, crate::fleet::CPU_SHARE_SINCE);
    let capped = crate::limits::cpu_capped(&state.config);
    for inst in instances.iter_mut().filter(|i| !matches!(i.kind.as_str(), "build" | "sandbox")) {
        // The platform's own instances (the two routers and the Data API's `data`): nobody bought
        // them and they serve every project of the node, so no cap.
        let platform = inst.kind == "container"
            && matches!(
                inst.spec.get("identity").and_then(Value::as_str),
                Some(crate::compute::ROUTER_WORKLOAD | crate::db::ROUTER_WORKLOAD | crate::db::DATA_WORKLOAD)
            );
        // A compose file may limit its containers itself.
        let own = crate::compute::spec::of_a_stack(&inst.spec);
        if let Some(max) = crate::limits::cpu_max_millis(capped && !platform, knows)
            && let Some(resources) = inst.spec.get_mut("resources").and_then(Value::as_object_mut)
            && !(own && resources.contains_key("cpu_max_millis"))
        {
            resources.insert("cpu_max_millis".to_owned(), json!(max));
        }
    }
}

/// `resources.memory_max_bytes` and the settings of a self-hosted server's databases: their size
/// stays the guarantee, the limit is up to half of the node (`crate::limits::database_memory_max`),
/// the settings are the server's (`crate::limits::database_settings`). Added when the state is
/// sent, like the CPU share, so a stored spec never changes with the node or the edition.
fn inject_database_memory(
    state: &AppState,
    instances: &mut [DesiredInstance],
    agent_version: Option<&str>,
    node_memory_bytes: i64,
) {
    let knows = crate::fleet::agent_knows(agent_version, crate::fleet::CPU_SHARE_SINCE);
    let edition = state.config.console.edition;
    for inst in instances.iter_mut().filter(|i| i.kind == "postgres") {
        let apps = inst.spec["kind"] == "apps";
        let Some(resources) = inst.spec.get_mut("resources").and_then(Value::as_object_mut) else { continue };
        let Some(memory_bytes) = resources.get("memory_bytes").and_then(Value::as_i64) else { continue };
        if let Some(max) = crate::limits::database_memory_max(edition, memory_bytes, node_memory_bytes, knows) {
            resources.insert("memory_max_bytes".to_owned(), json!(max));
        }
        // The server's settings, whatever the tier (database.md "Self-hosted servers"): they
        // arrive with the restart that lifts the CPU cap, so a database restarts once for all.
        // Restores, moves, unarchives and verification copies get them from their first start.
        let settings = if knows { crate::limits::database_settings(edition, memory_bytes) } else { None };
        if let Some(Value::Object(server)) = settings
            && let Some(own) = inst.spec.get_mut("settings").and_then(Value::as_object_mut)
        {
            // Not the tier's: the agent writes the cache size from the limit, and no naptime.
            own.remove("effective_cache_size");
            own.remove("autovacuum_naptime");
            own.extend(server);
            if apps {
                own.insert(
                    "max_connections".to_owned(),
                    json!(crate::limits::app_max_connections(edition, memory_bytes)),
                );
            }
        }
    }
}

/// `resources.memory_max_bytes` of the containers from compose files ([`crate::limits::app_memory_max`]):
/// added when the state is sent, so that a larger server needs no new release.
fn inject_app_memory(instances: &mut [DesiredInstance], placeable_memory_bytes: i64) {
    let apps = instances.iter_mut().filter(|i| i.kind == "container" && crate::compute::spec::of_a_stack(&i.spec));
    for inst in apps {
        let Some(resources) = inst.spec.get_mut("resources").and_then(Value::as_object_mut) else { continue };
        let number = |key: &str| resources.get(key).and_then(Value::as_i64);
        let Some(memory_bytes) = number("memory_bytes") else { continue };
        let max = crate::limits::app_memory_max(memory_bytes, number("memory_max_bytes"), placeable_memory_bytes);
        resources.insert("memory_max_bytes".to_owned(), json!(max));
    }
}

/// Postgres specs are stored without the backup secrets: the storage
/// secret comes from the configuration, the encryption key from the
/// database row (sealed).
fn inject_backup_secrets(
    state: &AppState,
    instances: &mut [DesiredInstance],
    keys: &[repo::databases::BackupKey],
) -> AppResult<()> {
    let Some(in_use) = state.config.databases.backup.as_ref() else { return Ok(()) };
    for inst in instances.iter_mut().filter(|i| i.kind == "postgres") {
        let Some(database_id) = spec::database_id(&inst.spec) else { continue };
        let Some(row) = keys.iter().find(|k| k.id == database_id) else { continue };
        let key = state.keyring.open(&row.backup_key_id, &row.backup_key_sealed, Aad::DbBackupKey { database_id })?;
        // Its spec may still name the storage that a bucket replaced on this server.
        let named = inst.spec.pointer("/backup/storage/endpoint").and_then(Value::as_str);
        let left = if named == Some(in_use.endpoint.as_str()) {
            None
        } else {
            state.config.server_storage().filter(|(left, _)| named == Some(left.endpoint.as_str()))
        };
        let (storage, root) = match &left {
            Some((left, root)) => (left, root.as_ref()),
            None => (in_use, state.config.databases.storage_root.as_ref()),
        };
        // The server's own storage: a key of this database's, never the installation's.
        let own = root.map(|root| {
            let key_id = spec::storage_principal(&inst.spec, database_id, row.backed_up).key_id();
            let secret = root.secret_for(&key_id);
            (key_id, secret)
        });
        if let Some((key_id, _)) = &own {
            spec::set_access_key(&mut inst.spec, key_id);
        }
        let secret = own.as_ref().map_or(storage.secret_access_key.as_str(), |(_, secret)| secret.as_str());
        spec::inject_secrets(&mut inst.spec, secret, &key);
    }
    Ok(())
}

pub enum Desired {
    State(Vec<u8>),
    /// Nothing newer than `since` within the wait.
    Unchanged,
}

/// `GET /agent/v1/desired`: answers at once when the node's generation is
/// newer than `since`, otherwise holds the request until it is (woken by
/// [`crate::fleet::hub`]) or `wait` ends.
pub async fn desired(
    state: &AppState,
    node_id: Uuid,
    since: i64,
    wait: Duration,
    slot: Option<&Slot>,
) -> AppResult<Desired> {
    // Subscribe before reading so a change in between is not missed.
    let (mut rx, waiting) = state.fleet.hub.subscribe(node_id);
    if waiting >= MAX_POLLS_PER_NODE {
        return Err(AppError::rate_limited(1));
    }
    let (generation, status) = repo::fleet::generation(&state.db, node_id).await?.ok_or_else(AppError::node_revoked)?;
    if status == NodeStatus::Removed {
        state.fleet.forget_node(node_id);
        return Err(AppError::node_revoked());
    }
    state.fleet.hub.publish(node_id, generation);
    // A change committed after our read may already have been published:
    // the hub's value counts too, or that wake-up would be lost.
    let current = generation.max(*rx.borrow_and_update());
    if current <= since {
        // Waiting costs no database work: the slot serves others meanwhile.
        if let Some(slot) = slot {
            slot.release();
        }
        let mut shutdown = state.fleet.shutdown.subscribe();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if *shutdown.borrow() {
                return Ok(Desired::Unchanged);
            }
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow_and_update() > since {
                        break;
                    }
                }
                () = tokio::time::sleep_until(deadline) => return Ok(Desired::Unchanged),
                _ = shutdown.changed() => return Ok(Desired::Unchanged),
            }
        }
    }
    drop(rx);
    if let Some(slot) = slot {
        slot.reacquire().await?;
    }
    // Waiting here also coalesces bursts: the snapshot reads the latest state.
    let _permit = state.fleet.snapshots.acquire().await.map_err(AppError::internal)?;
    match snapshot(state, node_id).await? {
        Some(bytes) => Ok(Desired::State(bytes)),
        None => {
            state.fleet.forget_node(node_id);
            Err(AppError::node_revoked())
        }
    }
}

// ------------------------------------------------------------------ reports

fn clip(text: Option<String>) -> Option<String> {
    text.map(|t| if t.chars().count() > MESSAGE_MAX { t.chars().take(MESSAGE_MAX).collect() } else { t })
}

pub async fn report(state: &AppState, node_id: Uuid, mut report: Report) -> AppResult<ReportResponse> {
    state.fleet.report_limiter.check(&node_id)?;
    let mut v = Validator::new();
    if report.instances.len() > MAX_REPORTED_INSTANCES {
        v.error("instances", "too_many");
    }
    if report.operations.len() > MAX_REPORTED_OPERATIONS {
        v.error("operations", "too_many");
    }
    if report.agent_version.is_empty() || report.agent_version.len() > 64 {
        v.error("agent_version", "invalid_format");
    }
    if !report.usage.load1.is_finite() {
        v.error("usage.load1", "invalid_format");
    }
    if report.volumes.len() > MAX_REPORTED_VOLUMES {
        v.error("volumes", "too_many");
    }
    // An agent that could not measure it says numbers that cannot be. That is no reason to lose its report.
    let has = report.capacity.and_then(|said| {
        let mut v = Validator::new();
        let has = what_it_has(&mut v, said);
        v.finish().is_ok().then_some(has)
    });
    // Postgres blocks: parsed for what the control plane reads, kept as JSON.
    let mut postgres: Vec<(Uuid, Value, PostgresReport)> = Vec::new();
    for (i, inst) in report.instances.iter_mut().enumerate() {
        let Some(mut block) = inst.postgres.take() else { continue };
        let apps = block.as_object_mut().and_then(|b| b.remove("apps"));
        match serde_json::from_value::<PostgresReport>(block.clone()) {
            Ok(parsed)
                if parsed.backups.len() <= MAX_REPORTED_BACKUPS
                    && parsed.backups.iter().all(|b| !b.name.is_empty() && b.name.len() <= BACKUP_NAME_MAX)
                    && unique_names(&parsed.backups)
                    && parsed.oom_is_valid()
                    && parsed.retention_is_valid()
                    && parsed.exits_are_valid()
                    && serde_json::to_vec(&block).map(|b| b.len()).unwrap_or(usize::MAX) <= RESULT_MAX_BYTES =>
            {
                // Limited on its own: one entry for each database there, and none may cost the report.
                if let Some(apps) = apps {
                    block["apps"] = repo::app_databases::reported(&apps);
                }
                postgres.push((inst.id, block, parsed));
            }
            _ => v.error(&format!("instances[{i}].postgres"), "invalid_format"),
        }
    }
    // App blocks: cron runs go to their own table.
    let mut runs: Vec<repo::compute::ReportedRun<'_>> = Vec::new();
    for (i, inst) in report.instances.iter().enumerate() {
        let Some(app) = inst.app.as_ref() else { continue };
        if !app.is_valid() {
            v.error(&format!("instances[{i}].app"), "invalid_format");
            continue;
        }
        for run in &app.runs {
            // One row per instance and minute: the last entry wins.
            runs.retain(|r| !(r.instance_id == inst.id && r.scheduled_for == run.scheduled_for));
            runs.push(repo::compute::ReportedRun {
                instance_id: inst.id,
                scheduled_for: run.scheduled_for,
                started_at: run.started_at,
                finished_at: run.finished_at,
                state: &run.state,
                exit_code: run.exit_code,
            });
        }
    }
    v.finish()?;

    let usage = serde_json::to_value(&report.usage).map_err(AppError::internal)?;
    let wireguard = report.wireguard.as_ref().map(serde_json::to_value).transpose().map_err(AppError::internal)?;
    let instances: Vec<repo::fleet::InstanceReportRow> = report
        .instances
        .iter()
        .map(|i| repo::fleet::InstanceReportRow {
            id: i.id,
            generation: i64::try_from(i.generation).unwrap_or(i64::MAX),
            state: i.state.as_str(),
            message: clip(i.message.clone()),
            restarts: i32::try_from(i.restarts).unwrap_or(i32::MAX),
            started_at: i.started_at,
            healthy: i.healthy,
            address: i.address.clone().filter(|a| a.parse::<IpAddr>().is_ok()),
            app: i.app.as_ref().map(crate::fleet::model::AppReport::stored),
        })
        .collect();
    let disks: Vec<(Uuid, Value)> = report
        .disks
        .iter()
        .take(MAX_REPORTED_OPERATIONS)
        .map(|of| {
            let phase: String = of.phase.chars().take(32).collect();
            (of.operation_id, json!({ "phase": phase, "done_bytes": of.done_bytes, "bytes": of.bytes }))
        })
        .collect();

    let cannot_sandbox: Option<String> = report.cannot_sandbox.as_ref().map(|word| word.chars().take(64).collect());

    let mut tx = state.db.begin().await?;
    let outcome = repo::fleet::record_report(
        &mut tx,
        node_id,
        &repo::fleet::ReportUpdate {
            observed_generation: i64::try_from(report.observed_generation).unwrap_or(i64::MAX),
            agent_version: &report.agent_version,
            has,
            usage: &usage,
            wireguard: wireguard.as_ref(),
            cannot_sandbox: cannot_sandbox.as_deref(),
        },
    )
    .await?
    .ok_or_else(AppError::node_revoked)?;
    // Commands in containers are operations as well, with a table and a limit of their own.
    let commands = crate::compute::exec::heard(&mut tx, node_id, &mut report.operations).await?;
    let mut operations: Vec<OperationResult> =
        report.operations.into_iter().map(|o| (o.id, o.state.as_state().as_str(), clip(o.message), o.result)).collect();
    // App instances as stored before this report: restarts and state changes
    // of the service series (OB-01) are the differences.
    let app_ids: Vec<Uuid> = report.instances.iter().filter(|i| i.app.is_some()).map(|i| i.id).collect();
    let apps_before = repo::service_metrics::app_instances(&mut tx, node_id, &app_ids).await?;
    let changed = repo::fleet::record_instance_reports(&mut tx, node_id, &instances).await?;
    // After the commands: the end of one that ran on in a sandbox may come with the word that it has started.
    let sandboxes = crate::sandboxes::reports::heard(&mut tx, node_id, &report.instances).await?;
    let apps_after: Vec<repo::service_metrics::AppAfter<'_>> = report
        .instances
        .iter()
        .filter_map(|i| {
            let app = i.app.as_ref()?;
            Some(repo::service_metrics::AppAfter {
                instance_id: i.id,
                state: i.state.as_str(),
                restarts: i32::try_from(i.restarts).unwrap_or(i32::MAX),
                cpu_millis: app.cpu_millis,
                memory_bytes: app.memory_bytes,
            })
        })
        .collect();
    repo::service_metrics::record_app_reports(&mut tx, &apps_before, &apps_after).await?;
    leave_out_long(&mut tx, node_id, &mut operations).await?;
    let finished = repo::fleet::record_operation_reports(&mut tx, node_id, &operations).await?;
    repo::app_backups::record_progress(&mut *tx, node_id, &disks).await?;
    let mut turn = crate::apps::backups::Turn::default();
    if finished > 0 && crate::apps::on(&state.config) {
        // What it does next is in its state at once: the generation goes up below.
        turn = crate::apps::backups::turn(&mut tx, state, node_id).await?;
    }
    let DatabaseChanges { pools: pools_changed, on_its_own, apps: app_databases_changed } =
        record_database_reports(&mut tx, node_id, &postgres, &report.volumes, &usage).await?;
    // Releases that wait for a database of theirs in one of these.
    let mut attention = if app_databases_changed || changed.postgres_changed {
        let with_apps: Vec<Uuid> =
            postgres.iter().filter(|(_, block, _)| block.get("apps").is_some()).map(|(id, _, _)| *id).collect();
        repo::app_databases::waiting(&mut *tx, &with_apps).await?
    } else {
        Vec::new()
    };
    attention.append(&mut turn.environments);
    repo::compute::record_cron_runs(&mut tx, node_id, &runs).await?;
    let mut builds_changed = false;
    for i in report.instances.iter().filter(|i| i.build.is_some()) {
        // Kept small: a few services, a short failure detail.
        let block =
            i.build.as_ref().filter(|b| serde_json::to_vec(b).map(|v| v.len()).unwrap_or(usize::MAX) <= 16 << 10);
        builds_changed |= repo::builds::record_report(&mut *tx, node_id, i.id, i.state.as_str(), block).await?;
    }
    if !report.log_chunks.is_empty() {
        let ids: Vec<Uuid> = report.log_chunks.iter().take(1000).filter_map(|id| Uuid::try_parse(id).ok()).collect();
        repo::logs::confirm(&mut *tx, node_id, &ids).await?;
    }

    // Backed up on its own, a restored database is given a key that reads nobody else's backups.
    let mut bump = finished > 0
        || commands.ended
        || sandboxes.gone
        || (on_its_own && state.config.databases.storage_root.is_some());
    // Database operations and postgres state changes are the controller's.
    let mut schedule =
        changed.moved || changed.postgres_changed || changed.apps_changed || (finished > 0 && !postgres.is_empty());
    let audit = AuditCtx::system();
    if outcome.old_status == NodeStatus::Joining {
        bump = true;
        schedule = true;
        repo::audit::insert(
            &mut *tx,
            &audit.event(None, "node.ready").resource(Resource::new("node", node_id, &outcome.hostname)),
        )
        .await?;
    }
    // Another size: the most memory that its databases and apps may have follows it, and so does the number of
    // connections in a database's pool. What has found no room there is looked at again.
    let (cpus, memory, placeable) = (outcome.cpu_millis, outcome.memory_bytes, outcome.placeable_memory_bytes);
    let more_or_less_cpus = cpus.0 != cpus.1;
    let another_size = more_or_less_cpus || memory.0 != memory.1 || placeable.0 != placeable.1;
    if another_size {
        tracing::info!(
            hostname = %outcome.hostname, %node_id, cpu_millis = cpus.1, cpu_millis_before = cpus.0,
            memory_bytes = memory.1, memory_bytes_before = memory.0,
            placeable_memory_bytes = placeable.1, placeable_memory_bytes_before = placeable.0,
            "this server has another size than before"
        );
        bump = true;
        schedule = true;
    }
    // Disk headroom (blog #10): once per crossing.
    if outcome.disk_high.0 != outcome.disk_high.1 {
        let action = if outcome.disk_high.1 { "node.disk_high" } else { "node.disk_ok" };
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(None, action)
                .resource(Resource::new("node", node_id, &outcome.hostname))
                .meta(json!({ "disk_ratio": repo::fleet::disk_ratio(&usage) })),
        )
        .await?;
    }
    if outcome.old_health == NodeHealth::Down {
        schedule = true;
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(None, "node.health_changed")
                .resource(Resource::new("node", node_id, &outcome.hostname))
                .meta(json!({ "from": NodeHealth::Down, "to": NodeHealth::Healthy })),
        )
        .await?;
    }
    // The images on the node's list: a release may wait for one of them.
    let mut images: Vec<(&str, Option<String>)> = Vec::new();
    for p in report.prefetch.iter().take(prefetch::MAX_ENTRIES) {
        match p.state.as_str() {
            "held" => images.push((&p.image, None)),
            "failed" if p.tries >= PULL_TRIES => {
                let why = p.message.clone().filter(|m| !m.is_empty());
                images.push((&p.image, clip(why.or_else(|| Some("the image could not be fetched".to_owned())))));
            }
            _ => {}
        }
    }
    if !images.is_empty() {
        let (names, failed): (Vec<&str>, Vec<Option<&str>>) = images.iter().map(|(n, f)| (*n, f.as_deref())).unzip();
        let waited = repo::prefetch::record_awaited(&mut *tx, node_id, &names, &failed).await?;
        if !waited.is_empty() {
            // On a list that is full the next ones take the place of those that are there.
            bump |= repo::prefetch::awaited_on(&mut *tx, node_id, prefetch::MAX_ENTRIES + 1).await?.len()
                > prefetch::MAX_ENTRIES;
            attention.extend(waited);
        }
    }
    let bumped = if bump { repo::fleet::bump_generations(&mut tx, &[node_id], false).await? } else { Vec::new() };
    if schedule {
        repo::fleet::notify_scheduler(&mut tx).await?;
    }
    if changed.router_runs {
        repo::fleet::notify_routers(&mut tx).await?;
    }
    let effects = Effects {
        bumped,
        kick: schedule,
        routes_changed: changed.routes_changed || pools_changed || more_or_less_cpus,
        http_routes_changed: changed.apps_changed || sandboxes.ports,
        attention,
        commands: [commands.of, sandboxes.of].concat(),
        ..Effects::default()
    };
    effects.commit(state, tx).await?;
    if builds_changed {
        crate::compute::builds::kick(state);
    }
    if another_size || outcome.old_status == NodeStatus::Joining {
        state.fleet.forget_node(node_id);
    }
    Ok(ReportResponse { server_time: OffsetDateTime::now_utc(), report_interval_seconds: REPORT_INTERVAL_SECONDS })
}

/// `(id, state, message, result)`
type OperationResult = (Uuid, &'static str, Option<String>, Option<Value>);

/// A result that is longer than one of its kind may be is not kept.
async fn leave_out_long(
    conn: &mut sqlx::PgConnection,
    node_id: Uuid,
    operations: &mut [OperationResult],
) -> AppResult<()> {
    let bytes = |result: &Value| serde_json::to_vec(result).map_or(usize::MAX, |b| b.len());
    let results = operations.iter_mut().filter_map(|(id, _, _, result)| Some((*id, result.as_mut()?)));
    let long: Vec<(Uuid, usize, &mut Value)> = results
        .map(|(id, result)| (id, bytes(result), result))
        .filter(|(_, bytes, _)| *bytes > RESULT_MAX_BYTES)
        .collect();
    if long.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = long.iter().map(|(id, ..)| *id).collect();
    let kinds = repo::fleet::operation_kinds(conn, node_id, &ids).await?;
    for (id, bytes, result) in long {
        let of_disks = kinds.iter().any(|(of, kind)| *of == id && kind.starts_with("disks."));
        let most = if of_disks { DISKS_RESULT_MAX_BYTES } else { RESULT_MAX_BYTES };
        if bytes > most {
            *result = json!({ "truncated": true });
        }
    }
    Ok(())
}

fn unique_names(backups: &[crate::fleet::model::BackupReport]) -> bool {
    let mut names: Vec<&str> = backups.iter().map(|b| b.name.as_str()).collect();
    names.sort_unstable();
    names.windows(2).all(|w| w[0] != w[1])
}

/// What a report changed about databases.
struct DatabaseChanges {
    /// A running server's `max_connections`: its route's pool follows it.
    pools: bool,
    /// A database made from another's backups now has one of its own.
    on_its_own: bool,
    /// A database of an app came, went, or is now ready or not.
    apps: bool,
}

/// Postgres report blocks, the serving instances' backup catalogues, and
/// volume usage.
async fn record_database_reports(
    conn: &mut sqlx::PgConnection,
    node_id: Uuid,
    postgres: &[(Uuid, Value, PostgresReport)],
    volumes: &[VolumeReport],
    usage: &Value,
) -> AppResult<DatabaseChanges> {
    let blocks: Vec<repo::databases::PostgresReport<'_>> = postgres
        .iter()
        .map(|(id, block, _)| repo::databases::PostgresReport { instance_id: *id, postgres: block })
        .collect();
    let changes = repo::databases::record_postgres_reports(conn, node_id, &blocks).await?;
    // The latest client connection, kept on the database (#44).
    let now = OffsetDateTime::now_utc();
    let activity: Vec<(Uuid, OffsetDateTime)> = postgres
        .iter()
        .filter_map(|(id, _, p)| {
            let at = if p.connections.is_some_and(|c| c > 0) { Some(now) } else { p.last_active_at };
            at.map(|at| (*id, at))
        })
        .collect();
    repo::databases::record_client_activity(conn, node_id, &activity).await?;
    // Metrics of the serving instances (OB-01): negative numbers are not.
    let positive = |v: Option<i64>| v.filter(|v| *v >= 0);
    let samples: Vec<_> = postgres
        .iter()
        .map(|(id, _, p)| {
            (*id, positive(p.cpu_millis), positive(p.memory_bytes), positive(p.connections), positive(p.size_bytes))
        })
        .collect();
    repo::databases::record_agent_metrics(conn, node_id, &samples).await?;
    // Deleting old backups failed twice in a row (#33): one audit event
    // per run of failures, when the count reaches 2.
    for change in changes.iter().filter(|c| c.retention_before < 2 && c.retention_after >= 2) {
        let Some((database_id, workspace_id, project_id, db_ref)) =
            repo::databases::served_by(&mut *conn, change.instance_id).await?
        else {
            continue;
        };
        let parsed = postgres.iter().find(|(id, _, _)| *id == change.instance_id).map(|(_, _, p)| p);
        let audit = AuditCtx::system();
        let mut event = audit
            .event(workspace_id, "database.backup_retention_failing")
            .resource(repo::audit::Resource::new("database", database_id, &db_ref))
            .meta(json!({
                "failures": change.retention_after,
                "instance_id": change.instance_id,
                "node_id": node_id,
                "error": parsed.and_then(|p| p.retention_error.as_deref()),
            }));
        if let Some(project_id) = project_id {
            event = event.project(project_id);
        }
        repo::audit::insert(&mut *conn, &event).await?;
    }
    // The volume holds 75 % of its quota (#45): one audit event per crossing,
    // so the tenant can act before writes stop.
    for change in changes.iter().filter(|c| !c.disk_high_before && c.disk_high_after) {
        let Some((database_id, workspace_id, project_id, db_ref)) =
            repo::databases::served_by(&mut *conn, change.instance_id).await?
        else {
            continue;
        };
        let size = postgres.iter().find(|(id, _, _)| *id == change.instance_id).and_then(|(_, _, p)| p.size_bytes);
        let audit = AuditCtx::system();
        let mut event = audit
            .event(workspace_id, "database.disk_high")
            .resource(repo::audit::Resource::new("database", database_id, &db_ref))
            .meta(json!({ "instance_id": change.instance_id, "node_id": node_id, "size_bytes": size }));
        if let Some(project_id) = project_id {
            event = event.project(project_id);
        }
        repo::audit::insert(&mut *conn, &event).await?;
    }
    // The server's disk is almost full (fleet-protocol.md "A disk that is almost full stops
    // writes before Postgres does"): the database is read-only, one audit event per crossing.
    for change in changes.iter().filter(|c| !c.disk_full_before && c.disk_full_after) {
        let Some((database_id, workspace_id, project_id, db_ref)) =
            repo::databases::served_by(&mut *conn, change.instance_id).await?
        else {
            continue;
        };
        let audit = AuditCtx::system();
        let mut event = audit
            .event(workspace_id, "database.disk_full")
            .resource(repo::audit::Resource::new("database", database_id, &db_ref))
            // The server's disk, which its owner has to free: not the database's quota.
            .meta(json!({
                "disk": "server",
                "disk_bytes_used": usage.get("disk_bytes_used"),
                "disk_bytes_available": usage.get("disk_bytes_available"),
                "instance_id": change.instance_id,
                "node_id": node_id,
            }));
        if let Some(project_id) = project_id {
            event = event.project(project_id);
        }
        repo::audit::insert(&mut *conn, &event).await?;
    }
    // The server keeps crashing (#39): one audit event when a loop starts.
    // It is not moved: whatever makes it crash would move with it.
    for change in changes.iter().filter(|c| !c.crash_before && c.crash_after) {
        let Some((database_id, workspace_id, project_id, db_ref)) =
            repo::databases::served_by(&mut *conn, change.instance_id).await?
        else {
            continue;
        };
        let Some(parsed) = postgres.iter().find(|(id, _, _)| *id == change.instance_id).map(|(_, _, p)| p) else {
            continue;
        };
        let killed = parsed.recent_exits.iter().any(|e| e.reason == "oom_killed");
        let activity = parsed.last_oom.as_ref().filter(|_| killed).map(|o| &o.activity);
        let audit = AuditCtx::system();
        let mut event = audit
            .event(workspace_id, "database.crash_loop")
            .resource(repo::audit::Resource::new("database", database_id, &db_ref))
            .meta(json!({
                "exits": parsed.recent_exits,
                "restart_at": parsed.restart_at.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()),
                "instance_id": change.instance_id,
                "node_id": node_id,
                "activity": activity,
            }));
        if let Some(project_id) = project_id {
            event = event.project(project_id);
        }
        repo::audit::insert(&mut *conn, &event).await?;
    }
    // Postgres killed for memory (rare): one audit event per rise of the
    // instance's counter, with what ran then.
    let oom_killed =
        changes.iter().filter(|c| c.oom_after > c.oom_before).map(|c| (c.instance_id, c.oom_before, c.oom_after));
    for (instance_id, before, after) in oom_killed {
        let Some((database_id, workspace_id, project_id, db_ref)) =
            repo::databases::served_by(&mut *conn, instance_id).await?
        else {
            continue;
        };
        let last = postgres.iter().find(|(id, _, _)| *id == instance_id).and_then(|(_, _, p)| p.last_oom.as_ref());
        let audit = AuditCtx::system();
        let mut event = audit
            .event(workspace_id, "database.oom_killed")
            .resource(repo::audit::Resource::new("database", database_id, &db_ref))
            .meta(json!({
                "kills": after - before,
                "total": after,
                "instance_id": instance_id,
                "node_id": node_id,
                "at": last.and_then(|o| o.at).and_then(|at| at.format(&time::format_description::well_known::Rfc3339).ok()),
                "activity": last.map(|o| &o.activity),
            }));
        if let Some(project_id) = project_id {
            event = event.project(project_id);
        }
        repo::audit::insert(&mut *conn, &event).await?;
    }
    let ids: Vec<Uuid> = postgres.iter().map(|(id, _, _)| *id).collect();
    let entries: Vec<repo::databases::BackupEntry<'_>> = postgres
        .iter()
        .flat_map(|(id, _, parsed)| {
            parsed.backups.iter().map(|b| repo::databases::BackupEntry {
                instance_id: *id,
                name: &b.name,
                started_at: b.started_at,
                finished_at: b.finished_at,
                size_bytes: b.size_bytes.max(0),
            })
        })
        .collect();
    let on_its_own = repo::databases::replace_backups(conn, node_id, &ids, &entries).await?;
    let volumes: Vec<repo::databases::VolumeReport<'_>> = volumes
        .iter()
        .map(|v| repo::databases::VolumeReport {
            id: v.id,
            driver: v.driver.as_deref().filter(|d| matches!(*d, "zfs" | "dir")).unwrap_or("dir"),
            bytes_used: v.bytes_used.max(0),
        })
        .collect();
    repo::databases::record_volume_reports(conn, node_id, &volumes).await?;
    repo::apps::record_volume_reports(conn, node_id, &volumes).await?;
    Ok(DatabaseChanges {
        pools: changes.iter().any(|c| c.max_connections_before != c.max_connections_after),
        on_its_own,
        apps: changes.iter().any(|c| c.apps_changed),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Pool;
    use crate::fleet::model::DesiredNode;

    fn peer(n: u8) -> Peer {
        Peer {
            node_id: Uuid::from_bytes([n; 16]),
            public_key: format!("key{n}"),
            endpoint: format!("192.0.2.{n}:51820"),
            allowed_ips: [format!("10.90.0.{n}/32"), format!("10.91.{n}.0/24")],
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn shared_peer_list_drops_exactly_the_caller() {
        for count in 0..=4_u8 {
            let peers: Vec<Peer> = (1..=count).map(peer).collect();
            let cache = PeerCache::new(7, &peers).unwrap();
            // Every member, plus a node that is not in the list.
            for me in 1..=count + 1 {
                let me = Uuid::from_bytes([me; 16]);
                let mut out = Vec::new();
                cache.write_without(me, &mut out);
                let expected: Vec<&Peer> = peers.iter().filter(|p| p.node_id != me).collect();
                assert_eq!(
                    serde_json::from_slice::<Value>(&out).unwrap(),
                    serde_json::to_value(&expected).unwrap(),
                    "{count} peers, caller {me}"
                );
            }
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn desired_state_gets_peers_inside_network() {
        let peers: Vec<Peer> = (1..=3).map(peer).collect();
        let cache = PeerCache::new(1, &peers).unwrap();
        let me = Uuid::from_bytes([2; 16]);
        let head = DesiredState {
            generation: 5,
            node: DesiredNode { id: me, pool: Pool::Compute, status: NodeStatus::Ready, labels: json!({"a": "b"}) },
            instances: Vec::new(),
            operations: Vec::new(),
            log_tails: Vec::new(),
            prefetch: Vec::new(),
            sandboxes: None,
            network: Network {
                overlay_cidr: "10.90.0.0/16".into(),
                overlay_address: "10.90.0.2".into(),
                instance_cidr: "10.91.0.0/16".into(),
                instance_subnet: "10.91.2.0/24".into(),
                listen_port: 51820,
            },
        };
        let body: Value = serde_json::from_slice(&serialize_desired(&head, &cache, me).unwrap()).unwrap();
        let mut expected = serde_json::to_value(&head).unwrap();
        expected["network"]["peers"] = serde_json::to_value([&peers[0], &peers[2]]).unwrap();
        assert_eq!(body, expected);
    }

    #[test]
    fn label_rules() {
        assert!(is_label_key("region"));
        assert!(is_label_key("topology.kubernetes.io/zone"));
        assert!(!is_label_key("Region"));
        assert!(!is_label_key(".x"));
        assert!(is_reserved_label("pool"));
        assert!(is_reserved_label("oxarium.io/x"));
        assert!(!is_reserved_label("oxariumx"));
        assert!(is_hostname("ip-10-0-1-23"));
        assert!(!is_hostname("bad host"));
    }
}
