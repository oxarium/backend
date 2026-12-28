//! The routes snapshot for HTTP routers
//! (`GET /agent/v1/http-router/routes`, fleet-protocol.md "HTTP router
//! endpoints") and their reports.
//!
//! Every change routers must see (a release switched, an instance started,
//! slept, moved or began draining, a service became public or private, a
//! certificate changed) bumps `fleet_state.http_routes_generation` after it
//! committed ([`changed`]). The snapshot is built once per generation and
//! shared by every router's long-poll; rows are streamed and serialized as
//! they arrive, so memory is about one copy of the body.

use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use sqlx::Connection;
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

use crate::analytics::Chunk;
use crate::analytics::event::WireEvent;
use crate::compute::config::DEFAULT_PORT;
use crate::compute::hostnames;
use crate::config::Config;
use crate::crypto::{Aad, sha256};
use crate::db::routes::Snapshot;
use crate::domain::ServiceTier;
use crate::error::{AppError, AppResult};
use crate::names::Names;
use crate::repo;
use crate::repo::compute::{CertificateRow, RouteRow};
use crate::state::AppState;

/// Waiting long-polls per replica (routers are few; this bounds abuse).
const MAX_WAITERS: usize = 256;
/// A router asks again within a minute. One that has not is no more.
const ROUTER_SILENT: Duration = Duration::from_secs(90);
/// So long somebody waits at most until the routers have a change: usually some hundredths of a second.
const TAKEN_WITHIN: Duration = Duration::from_secs(2);
/// compute.md "The HTTP router", limits.
const MAX_BODY_BYTES: u64 = 100 * 1024 * 1024;
/// The same of an app from the store or a compose file: it is made for people's films, photos and archives, and sets
/// its own limit where it wants one. A body is passed on as it comes, never kept.
const APP_MAX_BODY_BYTES: u64 = 10 << 30;
const RESPONSE_HEAD_TIMEOUT_S: u32 = 60;
/// Concurrent requests to a port of a sandbox. The rest it has as an app that somebody has written.
const SANDBOX_PORT_MAX_REQUESTS: u32 = 64;
/// Concurrent requests of a free service; paid services have no limit and
/// the field is left out.
pub const FREE_MAX_REQUESTS: u32 = 200;
const WAKE_PORT: u16 = 8491;

/// Call after a change HTTP routers must see has committed (see
/// [`crate::db::routes::changed`]: same coalescing, same guarantees).
pub async fn changed(state: &AppState) {
    let bumped = state
        .compute
        .bumper
        .bump(|| async {
            let mut tx = state.db.begin().await?;
            let generation = repo::compute::bump_http_routes(&mut tx).await?;
            tx.commit().await?;
            state.compute.routes.publish(generation);
            Ok::<_, sqlx::Error>(())
        })
        .await;
    if let Err(err) = bumped {
        tracing::warn!(error = %err, "HTTP routes generation bump failed; the controller retries");
        state.compute.routes_dirty.mark();
    }
}

#[derive(Serialize)]
struct Certificate<'a> {
    id: Uuid,
    names: &'a [String],
    chain_pem: &'a str,
    key_pem: String,
    #[serde(with = "time::serde::rfc3339")]
    not_after: OffsetDateTime,
}

#[derive(Serialize)]
struct Host<'a> {
    hostname: &'a str,
    service_id: Uuid,
    certificate_id: Option<Uuid>,
    redirect_to: Option<&'a str>,
    /// A name the server had before: the address of its new one, where the router sends whoever
    /// opens a page. Left out otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    moved_to: Option<&'a str>,
    /// Path routes (iteration 5); left out when the host has none, so
    /// older routers see the snapshot they know.
    #[serde(skip_serializing_if = "<[PathRoute]>::is_empty")]
    paths: &'a [PathRoute],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct PathRoute {
    prefix: String,
    service_id: Uuid,
}

/// A host collected while services stream (written at the end, when every
/// mount is known).
struct HostEntry {
    hostname: String,
    service_id: Uuid,
    certificate_id: Option<Uuid>,
    redirect_to: Option<String>,
    moved_to: Option<String>,
    /// Path routes of this host alone (the Data API's on a project's API host); else those of
    /// its service.
    paths: Vec<PathRoute>,
}

impl HostEntry {
    /// One of the platform's own names.
    fn own(hostname: String, service_id: Uuid, certificates: &[(Uuid, Vec<String>)]) -> Self {
        let certificate_id = certificate_for(certificates, &hostname);
        Self { hostname, service_id, certificate_id, redirect_to: None, moved_to: None, paths: Vec::new() }
    }
}

/// The same hosts under the names this server had before ([`crate::names`]): served as before, so
/// that webhooks and programs go on, but a page opened there leads to its new address. A
/// project's API host has no pages.
fn former_hosts(config: &Config, hosts: &[HostEntry], certificates: &[(Uuid, Vec<String>)]) -> Vec<HostEntry> {
    let Some(now) = Names::of(config) else { return Vec::new() };
    let mut taken: std::collections::HashSet<String> = hosts.iter().map(|h| h.hostname.clone()).collect();
    let mut former = Vec::new();
    for was in config.former() {
        for host in hosts {
            let Some(hostname) = now.host_among(was, &host.hostname) else { continue };
            if !taken.insert(hostname.clone()) {
                continue;
            }
            let mut entry = HostEntry::own(hostname, host.service_id, certificates);
            entry.paths.clone_from(&host.paths);
            if crate::enduser::api_label_of_host(config, &host.hostname).is_none() {
                entry.moved_to = Some(config.edge_url(&host.hostname));
            }
            former.push(entry);
        }
    }
    former
}

/// The id of the auth runtime's platform service (fixed: routers key their
/// state by it).
pub const AUTH_SERVICE_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_8000_8000_6175_7468_0001);
/// Requests to the auth runtime: its forms and what apps call are small.
const AUTH_MAX_BODY_BYTES: u64 = 1024 * 1024;
const AUTH_RESPONSE_HEAD_TIMEOUT_S: u32 = 30;
/// The same runtime for the projects whose own code has sandboxes: a file goes through it whole, and it waits for a
/// sandbox to run as the console does.
pub const SANDBOXES_SERVICE_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_8000_8000_7362_6f78_0001);
const SANDBOXES_MAX_BODY_BYTES: u64 = crate::sandboxes::talk::FILE_MAX + (1 << 20);
const SANDBOXES_RESPONSE_HEAD_TIMEOUT_S: u32 = 80;
/// The id of the console's platform service (self-host.md: the dashboard and
/// API published through the HTTP router on a single server).
pub const CONSOLE_SERVICE_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_8000_8000_636f_6e73_0001);
/// The largest API request is a source upload (100 MiB).
const CONSOLE_MAX_BODY_BYTES: u64 = super::builds::SOURCE_MAX_BYTES + (1 << 20);
const CONSOLE_RESPONSE_HEAD_TIMEOUT_S: u32 = 60;
/// The id of the registry on a self-hosted server (self-host.md "The registry
/// on the server"), mounted at `/v2` of the console's host.
pub const REGISTRY_SERVICE_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_8000_8000_7265_6769_0001);
/// A layer is often larger than 100 MiB: 1 TiB (self-host.md "The registry on
/// the server"); the body is passed on as it comes.
const REGISTRY_MAX_BODY_BYTES: u64 = 1 << 40;
const REGISTRY_RESPONSE_HEAD_TIMEOUT_S: u32 = 60;
/// The registry's proxy takes 256 connections: 64 are for the server itself, its pulls and the
/// retention.
const REGISTRY_MAX_REQUESTS: u32 = 192;
/// Where the console's host sends the registry's requests.
const REGISTRY_PREFIX: &str = "/v2";

#[derive(Serialize)]
struct PlatformUpstream {
    address: String,
    port: u16,
    state: &'static str,
    wake_url: Option<String>,
}

/// The auth runtime as a platform service (auth.md "The auth runtime"): no
/// `environment_id`, `internal_name` or wake URL; never a path target.
#[derive(Serialize)]
struct PlatformService {
    id: Uuid,
    platform: &'static str,
    name: &'static str,
    status: &'static str,
    port: u16,
    limits: Limits,
    upstreams: Vec<PlatformUpstream>,
}

fn auth_service(upstreams: &[std::net::SocketAddr]) -> PlatformService {
    platform_service(AUTH_SERVICE_ID, "auth", upstreams, AUTH_MAX_BODY_BYTES, AUTH_RESPONSE_HEAD_TIMEOUT_S)
}

fn sandboxes_service(upstreams: &[std::net::SocketAddr]) -> PlatformService {
    platform_service(
        SANDBOXES_SERVICE_ID,
        "auth",
        upstreams,
        SANDBOXES_MAX_BODY_BYTES,
        SANDBOXES_RESPONSE_HEAD_TIMEOUT_S,
    )
}

fn console_service(upstreams: &[std::net::SocketAddr]) -> PlatformService {
    platform_service(CONSOLE_SERVICE_ID, "console", upstreams, CONSOLE_MAX_BODY_BYTES, CONSOLE_RESPONSE_HEAD_TIMEOUT_S)
}

fn registry_service(upstream: std::net::SocketAddr) -> PlatformService {
    let mut service = platform_service(
        REGISTRY_SERVICE_ID,
        "registry",
        &[upstream],
        REGISTRY_MAX_BODY_BYTES,
        REGISTRY_RESPONSE_HEAD_TIMEOUT_S,
    );
    service.limits.max_requests = Some(REGISTRY_MAX_REQUESTS);
    service
}

fn platform_service(
    id: Uuid,
    platform: &'static str,
    upstreams: &[std::net::SocketAddr],
    max_body_bytes: u64,
    response_head_timeout_s: u32,
) -> PlatformService {
    PlatformService {
        id,
        platform,
        name: platform,
        status: "active",
        port: upstreams.first().map_or(80, std::net::SocketAddr::port),
        limits: Limits { max_requests: None, max_body_bytes, response_head_timeout_s },
        upstreams: upstreams
            .iter()
            .map(|a| PlatformUpstream { address: a.ip().to_string(), port: a.port(), state: "running", wake_url: None })
            .collect(),
    }
}

/// The id of the Data API's platform service (`oxa-data`).
pub const DATA_SERVICE_ID: Uuid = Uuid::from_u128(0x0000_0000_0000_8000_8000_6461_7461_0001);
/// fleet-protocol.md "Data API service": 1 MiB, and 90 s from the end of the request: 60 s for the longest
/// statement, the rest for the queue, the schema cache and a database that has to wake.
const DATA_MAX_BODY_BYTES: u64 = 1024 * 1024;
const DATA_RESPONSE_HEAD_TIMEOUT_S: u32 = 90;

fn data_service(upstreams: &[std::net::SocketAddr]) -> PlatformService {
    platform_service(DATA_SERVICE_ID, "data", upstreams, DATA_MAX_BODY_BYTES, DATA_RESPONSE_HEAD_TIMEOUT_S)
}

/// The running instances of the workload `data`, at their HTTP port.
async fn data_upstreams(conn: &mut sqlx::PgConnection) -> Result<Vec<std::net::SocketAddr>, sqlx::Error> {
    let addresses: Vec<String> = sqlx::query_scalar(
        "SELECT i.address FROM instances i JOIN system_workloads w ON w.id = i.workload_id \
          WHERE w.name = $1 AND i.state = 'running' AND i.address IS NOT NULL ORDER BY i.id",
    )
    .bind(crate::service::data_workload::WORKLOAD)
    .fetch_all(conn)
    .await?;
    Ok(addresses
        .iter()
        .filter_map(|a| a.split('/').next()?.parse::<std::net::IpAddr>().ok())
        .map(|ip| std::net::SocketAddr::new(ip, crate::service::data_workload::PORT))
        .collect())
}

/// `<label>.<apps_domain>` → its Data API paths, for every project that has the API on and whose
/// host is served (sign-in on, not suspended): `/rest/v1`, and `/preview/<name>/rest/v1` of each
/// preview (not suspended) with a database.
async fn data_api_paths(
    conn: &mut sqlx::PgConnection,
    apps_domain: &str,
) -> Result<std::collections::HashMap<String, Vec<PathRoute>>, sqlx::Error> {
    let rows: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT l.label, coalesce((SELECT array_agg(e.name ORDER BY e.name) FROM environments e \
                  WHERE e.project_id = p.id AND e.kind = 'preview' AND e.suspended_at IS NULL \
                    AND EXISTS (SELECT 1 FROM databases d WHERE d.environment_id = e.id \
                                   AND d.kind = 'project' AND d.deleted_at IS NULL)), '{}') \
           FROM projects p \
           JOIN workspace_auth a ON a.workspace_id = p.workspace_id AND a.enabled \
           JOIN project_data_api s ON s.project_id = p.id AND s.enabled \
          CROSS JOIN LATERAL (VALUES (p.ref), (p.api_label)) AS l(label) \
          WHERE p.suspended_at IS NULL AND l.label IS NOT NULL",
    )
    .fetch_all(conn)
    .await?;
    let mut out = std::collections::HashMap::new();
    for (label, previews) in rows {
        if !crate::enduser::is_api_label(&label) {
            continue;
        }
        let mut paths = vec![PathRoute { prefix: "/rest/v1".to_owned(), service_id: DATA_SERVICE_ID }];
        // A name the API host would not resolve gets no path (enduser::api_preview).
        paths.extend(
            previews
                .into_iter()
                .filter(|n| n.len() <= 63 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
                .map(|name| PathRoute { prefix: format!("/preview/{name}/rest/v1"), service_id: DATA_SERVICE_ID }),
        );
        out.insert(format!("{label}.{apps_domain}"), paths);
    }
    Ok(out)
}

/// A service as the mount rules see it.
struct Routed {
    runtime_id: Uuid,
    public: bool,
    mounted: bool,
}

/// compute.md "Path routes": the path routes of each target runtime. A
/// mount whose target is not a public service of the same environment, is
/// mounted itself, is the service itself, or repeats a path is left out
/// (the deployment refuses such files; services changed through the API
/// can still hold one).
fn path_routes(
    routed: &std::collections::HashMap<(Uuid, String), Routed>,
    mounts: &[(Uuid, String, String, Uuid)],
) -> std::collections::HashMap<Uuid, Vec<PathRoute>> {
    let mut out: std::collections::HashMap<Uuid, Vec<PathRoute>> = std::collections::HashMap::new();
    for (environment_id, target, path, runtime_id) in mounts {
        let Some(t) = routed.get(&(*environment_id, target.clone())) else { continue };
        if !t.public || t.mounted || t.runtime_id == *runtime_id || !crate::compute::config::is_mount_path(path) {
            continue;
        }
        let list = out.entry(t.runtime_id).or_default();
        if list.iter().any(|p| p.prefix == *path) {
            continue;
        }
        list.push(PathRoute { prefix: path.clone(), service_id: *runtime_id });
    }
    for list in out.values_mut() {
        // Longest prefix first (routers sort too).
        list.sort_by(|a, b| b.prefix.len().cmp(&a.prefix.len()).then_with(|| a.prefix.cmp(&b.prefix)));
    }
    out
}

#[derive(Serialize)]
struct Limits {
    #[serde(skip_serializing_if = "Option::is_none")]
    max_requests: Option<u32>,
    max_body_bytes: u64,
    response_head_timeout_s: u32,
}

#[derive(Serialize)]
struct Upstream {
    instance_id: Uuid,
    node_id: Uuid,
    address: String,
    port: u16,
    state: &'static str,
    wake_url: String,
}

#[derive(Serialize)]
struct Service {
    /// The service runtime's id: unique per service and environment.
    id: Uuid,
    environment_id: Uuid,
    name: String,
    status: String,
    internal_name: String,
    port: u16,
    limits: Limits,
    /// Present when the project collects analytics: the router then serves
    /// `/_oxarium/a.js` and takes `/_oxarium/e` on the service's hostnames.
    #[serde(skip_serializing_if = "Option::is_none")]
    analytics: Option<ServiceAnalytics>,
    upstreams: Vec<Upstream>,
}

#[derive(Serialize)]
struct ServiceAnalytics {
    /// Goes into the visitor hash with the snapshot's salt.
    project_id: Uuid,
    /// Page views the router drops before batching: an exact path, or a
    /// prefix when the rule ends in `*` (fleet-protocol.md).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    excluded_paths: Vec<String>,
    /// Analytics v2 (`ANALYTICS_V2=on`): the router adds the request's host,
    /// `User-Agent` and truncated address, and the script's v2 fields.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    v2: bool,
}

/// How an instance appears among a service's upstreams (`None`: not at all).
/// `active`: it belongs to the deployment the runtime serves.
pub fn upstream_state(
    active: bool,
    draining: bool,
    desired_state: &str,
    state: &str,
    current: bool,
    healthy: Option<bool>,
    node_down: bool,
) -> Option<&'static str> {
    if node_down || desired_state != "running" || !current {
        return None;
    }
    match (state, active, draining) {
        ("running", _, true) => Some("draining"),
        ("running", true, false) if healthy != Some(false) => Some("running"),
        ("sleeping", true, false) => Some("sleeping"),
        _ => None,
    }
}

fn upstream_of(row: &RouteRow, port: u16) -> Option<Upstream> {
    let (instance_id, node_id) = (row.instance_id?, row.node_id?);
    let (address, overlay) = (row.address.as_ref()?, row.overlay_address.as_ref()?);
    let active = row.deployment_id.is_some() && row.instance_deployment_id == row.deployment_id;
    let state = upstream_state(
        active,
        row.draining.unwrap_or(false),
        row.desired_state.as_deref().unwrap_or_default(),
        row.state.as_deref().unwrap_or_default(),
        row.state_current.unwrap_or(false),
        row.healthy,
        row.node_health.as_deref() == Some("down"),
    )?;
    Some(Upstream {
        instance_id,
        node_id,
        address: address.clone(),
        port,
        state,
        wake_url: format!("https://{overlay}:{WAKE_PORT}/node/v1/instances/{instance_id}/wake"),
    })
}

/// An address for a port of a sandbox, which opens for whoever has its key (contract sandboxes.md "An address for a
/// port"). It is no service: nothing is counted there, and nothing waits or wakes.
#[derive(Serialize)]
struct SandboxPort<'a> {
    hostname: &'a str,
    certificate_id: Option<Uuid>,
    address: &'a str,
    port: u16,
    key_sha256: String,
    as_localhost: bool,
    limits: Limits,
}

/// The response body, written one entry at a time.
struct Writer {
    body: Vec<u8>,
    hosts: Vec<HostEntry>,
    services: usize,
    apps_domain: String,
    certificates: Vec<(Uuid, Vec<String>)>,
    /// Runtime ids of the public services written so far.
    public: std::collections::HashSet<Uuid>,
}

impl Writer {
    fn section(&mut self, name: &str) {
        self.body.extend_from_slice(b",\"");
        self.body.extend_from_slice(name.as_bytes());
        self.body.extend_from_slice(b"\":[");
    }

    fn push_service(&mut self, service: &Service, row_public: bool, label: &str) -> AppResult<()> {
        if self.services > 0 {
            self.body.push(b',');
        }
        serde_json::to_writer(&mut self.body, service).map_err(AppError::internal)?;
        self.services += 1;
        if row_public {
            self.public.insert(service.id);
            self.push_host(hostnames::hostname(label, &self.apps_domain), service.id);
        }
        Ok(())
    }

    fn push_host(&mut self, hostname: String, service_id: Uuid) {
        self.hosts.push(HostEntry::own(hostname, service_id, &self.certificates));
    }

    /// Left out without any, so older routers see the snapshot they know.
    fn sandbox_ports(&mut self, state: &AppState, ports: &[repo::sandbox_ports::Route]) -> AppResult<()> {
        self.section("sandboxes");
        for (i, of) in ports.iter().enumerate() {
            if i > 0 {
                self.body.push(b',');
            }
            let port = u16::try_from(of.port).map_err(AppError::internal)?;
            let key = state.keyring.sandbox_port_key(of.sandbox_id, port);
            let entry = SandboxPort {
                hostname: &of.hostname,
                certificate_id: certificate_for(&self.certificates, &of.hostname),
                address: &of.address,
                port,
                key_sha256: data_encoding::BASE64.encode(&sha256(key.as_bytes())),
                as_localhost: of.as_localhost,
                limits: Limits {
                    max_requests: Some(SANDBOX_PORT_MAX_REQUESTS),
                    max_body_bytes: MAX_BODY_BYTES,
                    response_head_timeout_s: RESPONSE_HEAD_TIMEOUT_S,
                },
            };
            serde_json::to_writer(&mut self.body, &entry).map_err(AppError::internal)?;
        }
        self.body.push(b']');
        Ok(())
    }
}

/// The certificate a host's route names: one issued for that name alone, then one that names it
/// among others, then a wildcard that covers it. A self-hosted fallback (which names the console
/// exactly and covers the rest) serves only until the name has its own.
fn certificate_for(certificates: &[(Uuid, Vec<String>)], hostname: &str) -> Option<Uuid> {
    let only = certificates.iter().find(|(_, names)| names.len() == 1 && names[0] == hostname);
    let named = || certificates.iter().find(|(_, names)| names.iter().any(|n| n == hostname));
    let covering = || certificates.iter().find(|(_, names)| hostnames::covered_by(names, hostname));
    only.or_else(named).or_else(covering).map(|(id, _)| *id)
}

fn certificate_json(state: &AppState, row: &CertificateRow, out: &mut Vec<u8>) -> AppResult<()> {
    let key = state.keyring.open(&row.key_key_id, &row.key_sealed, Aad::CertificateKey { certificate_id: row.id })?;
    let key_pem = String::from_utf8(key).map_err(|_| AppError::internal("certificate key is not PEM text"))?;
    serde_json::to_writer(
        out,
        &Certificate { id: row.id, names: &row.names, chain_pem: &row.chain_pem, key_pem, not_after: row.not_after },
    )
    .map_err(AppError::internal)
}

struct Current {
    service: Service,
    /// Upstreams that take new requests (running or sleeping), and whether
    /// one of them is on a node that is not `suspect`.
    serving: usize,
    on_healthy_node: bool,
    public: bool,
    label: String,
    mount: Option<(String, String)>,
}

fn start(row: &RouteRow, config: &Config) -> Current {
    let v2 = config.analytics_v2.is_some();
    let tier = ServiceTier::parse(&row.tier).unwrap_or(ServiceTier::Free);
    let port = row.port.and_then(|p| u16::try_from(p).ok()).unwrap_or(DEFAULT_PORT);
    Current {
        service: Service {
            id: row.runtime_id,
            environment_id: row.environment_id,
            internal_name: format!("{}.internal", row.name),
            name: row.name.clone(),
            // A suspended project or environment answers `503` whatever a
            // release is doing.
            status: if row.suspended { "suspended".to_owned() } else { row.route_status.clone() },
            port,
            limits: Limits {
                max_requests: crate::limits::app(config, tier).max_requests,
                max_body_bytes: if row.installed { APP_MAX_BODY_BYTES } else { MAX_BODY_BYTES },
                response_head_timeout_s: RESPONSE_HEAD_TIMEOUT_S,
            },
            analytics: row.analytics.then(|| ServiceAnalytics {
                project_id: row.project_id,
                excluded_paths: row.excluded_paths.clone(),
                v2,
            }),
            upstreams: Vec::new(),
        },
        serving: 0,
        on_healthy_node: false,
        public: row.public,
        label: row.label.clone(),
        mount: row.mount_service.clone().zip(row.mount_path.clone()),
    }
}

async fn build(state: &AppState) -> AppResult<Snapshot> {
    let started = Instant::now();
    let hint = state.compute.routes.cached_len() + 16 * 1024;
    let apps_domain = state.config.compute.apps_domain.clone().unwrap_or_default();
    let salt = crate::analytics::salt::current(state).await?;
    let mut conn = state.db.acquire().await?;
    let mut tx = conn.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY").await?;
    let generation = repo::compute::http_routes_generation(&mut *tx).await?;
    let certificates = repo::compute::certificates(&mut *tx).await?;

    let mut body = Vec::with_capacity(hint);
    write!(body, "{{\"generation\":{generation},\"apps_domain\":").map_err(AppError::internal)?;
    serde_json::to_writer(&mut body, &apps_domain).map_err(AppError::internal)?;
    // The apps under a former domain are as separate from each other as under the present one.
    let former_domains: Vec<&str> =
        state.config.former().map(|was| was.apps.as_str()).filter(|was| *was != apps_domain).collect();
    if !former_domains.is_empty() {
        body.extend_from_slice(b",\"former_apps_domains\":");
        serde_json::to_writer(&mut body, &former_domains).map_err(AppError::internal)?;
    }
    body.extend_from_slice(b",\"trusted_proxies\":");
    let proxies: Vec<String> = state.config.trusted_proxies.iter().map(ToString::to_string).collect();
    serde_json::to_writer(&mut body, &proxies).map_err(AppError::internal)?;
    // The day's salt of visitor hashes (insights.md "Event").
    body.extend_from_slice(b",\"analytics\":");
    serde_json::to_writer(&mut body, &salt).map_err(AppError::internal)?;
    // Verifies the control plane's `X-Oxarium-Source` (webhooks to `*.internal`).
    let key = data_encoding::BASE64.encode(state.keyring.internal_source_key());
    write!(body, ",\"control_plane\":{{\"key\":\"{key}\"}}").map_err(AppError::internal)?;
    body.extend_from_slice(b",\"certificates\":[");
    for (i, row) in certificates.iter().enumerate() {
        if i > 0 {
            body.push(b',');
        }
        certificate_json(state, row, &mut body)?;
    }
    // HTTP-01 challenges of certificates that are being issued.
    body.extend_from_slice(b"],\"acme_challenges\":[");
    for (i, (hostname, token, key_authorization)) in repo::domains::challenges(&mut *tx).await?.iter().enumerate() {
        if i > 0 {
            body.push(b',');
        }
        let challenge =
            serde_json::json!({ "hostname": hostname, "token": token, "key_authorization": key_authorization });
        serde_json::to_writer(&mut body, &challenge).map_err(AppError::internal)?;
    }
    body.push(b']');
    let custom_hosts = repo::domains::route_hosts(&mut *tx).await?;

    let mut out = Writer {
        body,
        hosts: Vec::new(),
        services: 0,
        apps_domain,
        certificates: certificates.into_iter().map(|c| (c.id, c.names)).collect(),
        public: std::collections::HashSet::new(),
    };
    let mut routed: std::collections::HashMap<(Uuid, String), Routed> = std::collections::HashMap::new();
    let mut mounts: Vec<(Uuid, String, String, Uuid)> = Vec::new();
    out.section("services");
    {
        let mut rows = repo::compute::route_rows(&mut tx);
        let mut current: Option<Current> = None;
        let mut flush = |out: &mut Writer, mut done: Current| {
            // The node of the only instances is `suspect`: the router holds
            // requests for new routes instead of failing them (compute.md
            // "The HTTP router"; it sees no node health itself).
            if done.service.status == "active" && done.serving > 0 && !done.on_healthy_node {
                done.service.status = "releasing".to_owned();
            }
            routed.insert(
                (done.service.environment_id, done.service.name.clone()),
                Routed { runtime_id: done.service.id, public: done.public, mounted: done.mount.is_some() },
            );
            if let Some((target, path)) = done.mount.take() {
                mounts.push((done.service.environment_id, target, path, done.service.id));
            }
            out.push_service(&done.service, done.public, &done.label)
        };
        while let Some(row) = rows.try_next().await? {
            if current.as_ref().is_none_or(|c| c.service.id != row.runtime_id) {
                if let Some(done) = current.take() {
                    flush(&mut out, done)?;
                }
                current = Some(start(&row, &state.config));
            }
            if let Some(c) = current.as_mut()
                && let Some(upstream) = upstream_of(&row, c.service.port)
            {
                if upstream.state != "draining" {
                    c.serving += 1;
                    c.on_healthy_node |= row.node_health.as_deref() != Some("suspect");
                }
                c.service.upstreams.push(upstream);
            }
        }
        if let Some(done) = current.take() {
            flush(&mut out, done)?;
        }
    }
    // The auth runtime behind the sign-in hosts, when sign-in is usable.
    let mut comma = out.services > 0;
    let mut data_paths: std::collections::HashMap<String, Vec<PathRoute>> = std::collections::HashMap::new();
    let sign_in = match (state.config.auth_enabled(), state.config.auth.domain.as_deref()) {
        (true, Some(domain)) if !state.config.auth.upstreams.is_empty() => {
            if std::mem::replace(&mut comma, true) {
                out.body.push(b',');
            }
            serde_json::to_writer(&mut out.body, &auth_service(&state.config.auth.upstreams))
                .map_err(AppError::internal)?;
            let slugs = repo::enduser::sign_in_slugs(&mut *tx).await?;
            let mut hosts: Vec<(String, Uuid)> =
                slugs.into_iter().map(|slug| (format!("{slug}.{domain}"), AUTH_SERVICE_ID)).collect();
            // The projects' API hosts (`<label>.<APPS_DOMAIN>`): the same runtime.
            if let Some(apps_domain) = state.config.compute.apps_domain.as_deref() {
                let mut labels = repo::enduser::api_labels(&mut *tx).await?;
                labels.retain(|(label, _)| crate::enduser::is_api_label(label));
                if labels.iter().any(|(_, sandboxes)| *sandboxes) {
                    out.body.push(b',');
                    serde_json::to_writer(&mut out.body, &sandboxes_service(&state.config.auth.upstreams))
                        .map_err(AppError::internal)?;
                }
                hosts.extend(labels.into_iter().map(|(label, sandboxes)| {
                    (format!("{label}.{apps_domain}"), if sandboxes { SANDBOXES_SERVICE_ID } else { AUTH_SERVICE_ID })
                }));
                // The Data API under the API hosts of projects that have it on, served by the
                // `data` instances (fleet-protocol.md "Data API service").
                data_paths = data_api_paths(&mut tx, apps_domain).await?;
                if !data_paths.is_empty() {
                    out.body.push(b',');
                    let upstreams = data_upstreams(&mut tx).await?;
                    serde_json::to_writer(&mut out.body, &data_service(&upstreams)).map_err(AppError::internal)?;
                }
            }
            hosts
        }
        _ => Vec::new(),
    };
    // The dashboard and API on a single server (CONSOLE_UPSTREAMS).
    let console = state.config.console_host();
    if console.is_some() {
        if comma {
            out.body.push(b',');
        }
        serde_json::to_writer(&mut out.body, &console_service(&state.config.console_upstreams))
            .map_err(AppError::internal)?;
    }
    // The registry on this server, under the console's host (only when the installer set it up).
    let registry = state.config.compute.registry_internal.filter(|_| console.is_some());
    if let Some(upstream) = registry {
        out.body.push(b',');
        serde_json::to_writer(&mut out.body, &registry_service(upstream)).map_err(AppError::internal)?;
    }
    out.body.extend_from_slice(b"]");
    for (hostname, service_id) in sign_in {
        let paths = data_paths.remove(&hostname).unwrap_or_default();
        out.push_host(hostname, service_id);
        if let Some(host) = out.hosts.last_mut() {
            host.paths = paths;
        }
    }
    if let Some(hostname) = console {
        out.push_host(hostname, CONSOLE_SERVICE_ID);
    }
    let former = former_hosts(&state.config, &out.hosts, &out.certificates);
    out.hosts.extend(former);
    // Custom domains of services that are in the snapshot.
    for (hostname, runtime_id, certificate_id, redirect_to) in custom_hosts {
        if !out.public.contains(&runtime_id) {
            continue;
        }
        out.hosts.push(HostEntry {
            hostname,
            service_id: runtime_id,
            certificate_id,
            redirect_to,
            moved_to: None,
            paths: Vec::new(),
        });
    }
    let mut paths = path_routes(&routed, &mounts);
    if registry.is_some() {
        paths
            .entry(CONSOLE_SERVICE_ID)
            .or_default()
            .push(PathRoute { prefix: REGISTRY_PREFIX.to_owned(), service_id: REGISTRY_SERVICE_ID });
    }
    out.section("hosts");
    for (i, host) in std::mem::take(&mut out.hosts).iter().enumerate() {
        if i > 0 {
            out.body.push(b',');
        }
        // A redirecting host never serves, so it carries no path routes.
        let routes = match host.redirect_to {
            None if !host.paths.is_empty() => host.paths.as_slice(),
            None => paths.get(&host.service_id).map_or(&[][..], Vec::as_slice),
            Some(_) => &[][..],
        };
        let entry = Host {
            hostname: &host.hostname,
            service_id: host.service_id,
            certificate_id: host.certificate_id,
            redirect_to: host.redirect_to.as_deref(),
            moved_to: host.moved_to.as_deref(),
            paths: routes,
        };
        serde_json::to_writer(&mut out.body, &entry).map_err(AppError::internal)?;
    }
    out.body.extend_from_slice(b"]");

    out.section("environments");
    {
        let mut rows = repo::compute::source_rows(&mut tx);
        let mut current: Option<Uuid> = None;
        let mut first = true;
        while let Some((environment_id, address)) = rows.try_next().await? {
            if current != Some(environment_id) {
                if current.is_some() {
                    out.body.extend_from_slice(b"]},");
                }
                write!(out.body, "{{\"id\":\"{environment_id}\",\"sources\":[").map_err(AppError::internal)?;
                current = Some(environment_id);
                first = true;
            }
            if !first {
                out.body.push(b',');
            }
            first = false;
            serde_json::to_writer(&mut out.body, &address).map_err(AppError::internal)?;
        }
        if current.is_some() {
            out.body.extend_from_slice(b"]}");
        }
    }
    out.body.extend_from_slice(b"]");
    let ports = repo::sandbox_ports::routes(&mut *tx).await?;
    if !ports.is_empty() {
        out.sandbox_ports(state, &ports)?;
    }
    out.body.push(b'}');
    tx.commit().await?;
    conn.done();
    let mut body = out.body;
    if body.capacity() - body.len() > body.len() / 8 {
        body.shrink_to_fit();
    }
    Ok(Snapshot {
        generation,
        body: Arc::new(body),
        databases: out.services,
        build_time: started.elapsed(),
        platform: false,
        data: false,
    })
}

/// The snapshot for the current generation (built at most once per
/// generation and replica).
pub async fn snapshot(state: &AppState) -> AppResult<Arc<Snapshot>> {
    let hub = &state.compute.routes;
    let generation = repo::compute::http_routes_generation(&state.db).await?;
    if let Some(cached) = hub.cached(generation) {
        return Ok(cached);
    }
    let _guard = hub.building.lock().await;
    if let Some(cached) = hub.cached(generation) {
        return Ok(cached);
    }
    let built = Arc::new(build(state).await?);
    tracing::debug!(
        generation = built.generation,
        services = built.databases,
        bytes = built.body.len(),
        build_ms = built.build_time.as_millis() as u64,
        "HTTP routes snapshot built"
    );
    hub.store(built.clone());
    hub.publish(built.generation);
    Ok(built)
}

pub use crate::db::routes::Routes;

/// Long-poll: answers at once when the generation is newer than `since`,
/// otherwise waits for a bump (or `wait`).
pub async fn routes(
    state: &AppState,
    since: i64,
    wait: Duration,
    slot: Option<&crate::http::inflight::Slot>,
) -> AppResult<Routes> {
    let hub = &state.compute.routes;
    let (mut rx, waiting) = hub.subscribe();
    if waiting >= MAX_WAITERS {
        return Err(AppError::rate_limited(1));
    }
    let generation = repo::compute::http_routes_generation(&state.db).await?;
    hub.publish(generation);
    let current = generation.max(*rx.borrow_and_update());
    if current <= since {
        if let Some(slot) = slot {
            slot.release();
        }
        let mut shutdown = state.fleet.shutdown.subscribe();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if *shutdown.borrow() {
                return Ok(Routes::Unchanged);
            }
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow_and_update() > since {
                        break;
                    }
                }
                () = tokio::time::sleep_until(deadline) => return Ok(Routes::Unchanged),
                _ = shutdown.changed() => return Ok(Routes::Unchanged),
            }
        }
    }
    drop(rx);
    if let Some(slot) = slot {
        slot.reacquire().await?;
    }
    Ok(Routes::State(snapshot(state).await?))
}

/// Which snapshot each router has, by its instance, and when it has said so: it asks for what comes after that one. Of
/// those that ask this replica.
#[derive(Default)]
pub struct Taken(watch::Sender<HashMap<Uuid, (i64, Instant)>>);

impl Taken {
    /// A router asks for what comes after `since`. One that has nothing yet leads nobody anywhere.
    pub fn note(&self, router: Uuid, since: i64) {
        self.0.send_modify(|taken| {
            taken.retain(|_, (_, at)| at.elapsed() < ROUTER_SILENT);
            if since > 0 {
                taken.insert(router, (since, Instant::now()));
            } else {
                taken.remove(&router);
            }
        });
    }

    /// Waits until all of them have this one or a later one, but not long.
    async fn by_all(&self, generation: i64) {
        let mut taken = self.0.subscribe();
        let by_all =
            taken.wait_for(|taken| taken.values().all(|(has, at)| *has >= generation || at.elapsed() >= ROUTER_SILENT));
        // One of them may have just gone.
        let _ = tokio::time::timeout(TAKEN_WITHIN, by_all).await;
    }
}

/// Waits until the routers have what was committed before this call.
pub async fn taken(state: &AppState) {
    state.compute.routes_taken.by_all(state.compute.routes.latest()).await;
}

/// Re-reads the generation when routers wait (lost notifications).
pub async fn resync(state: &AppState) {
    if !state.compute.routes.has_waiters() {
        return;
    }
    match repo::compute::http_routes_generation(&state.db).await {
        Ok(generation) => state.compute.routes.publish(generation),
        Err(err) => tracing::warn!(error = %err, "HTTP routes generation resync failed"),
    }
}

// ------------------------------------------------------------------ reports

#[derive(Debug, Default, Deserialize)]
pub struct WakeStats {
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub p50_ms: u64,
    #[serde(default)]
    pub p95_ms: u64,
    #[serde(default)]
    pub max_ms: u64,
}

#[derive(Debug, Deserialize)]
pub struct ServiceStats<'a> {
    pub id: Uuid,
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub status_2xx: u64,
    #[serde(default)]
    pub status_3xx: u64,
    #[serde(default)]
    pub status_4xx: u64,
    #[serde(default)]
    pub status_5xx: u64,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub bytes_out: u64,
    pub latency_p50_ms: Option<u64>,
    pub latency_p95_ms: Option<u64>,
    /// The tail (routers from 0.5; older ones leave these out).
    pub latency_p999_ms: Option<u64>,
    pub latency_max_ms: Option<u64>,
    /// Response bytes written to clients, headers included.
    #[serde(default)]
    pub bytes_to_client: u64,
    pub wakes: Option<WakeStats>,
    #[serde(default)]
    pub held: u64,
    #[serde(default)]
    pub shed: u64,
    /// Analytics events since the last report (insights.md "Collection").
    #[serde(borrow, default)]
    pub analytics: Vec<WireEvent<'a>>,
}

/// `POST /agent/v1/http-router/report`. Borrows from the request body:
/// event strings are not copied until they are queued.
#[derive(Debug, Deserialize)]
pub struct HttpRouterReport<'a> {
    #[serde(default)]
    pub router_version: String,
    #[serde(borrow, default)]
    pub services: Vec<ServiceStats<'a>>,
}

/// Most services one router report may carry.
const REPORT_MAX_SERVICES: usize = 20_000;
/// Most analytics events of one service in one report; a router with more
/// sends every n-th with a `weight`.
pub const REPORT_MAX_EVENTS: usize = 2_000;

fn big(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn small(n: u64) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// The report's analytics events, validated and packed for the queue.
/// Events of services whose project has analytics off are left out.
async fn analytics_chunk(state: &AppState, services: &[&ServiceStats<'_>], events: usize) -> AppResult<Chunk> {
    let mut chunk = Chunk::with_capacity(events);
    if events == 0 {
        return Ok(chunk);
    }
    let sending: Vec<&&ServiceStats<'_>> = services.iter().filter(|s| !s.analytics.is_empty()).collect();
    let ids: Vec<Uuid> = sending.iter().map(|s| s.id).collect();
    let targets = crate::analytics::targets_of_runtimes(state, &ids).await?;
    let now = OffsetDateTime::now_utc();
    let mut checked = crate::analytics::identity::Checked::default();
    let v2 = state.config.analytics_v2.is_some();
    for (service, target) in sending.iter().zip(targets) {
        let Some(target) = target else { continue };
        let added = chunk.add_target(target.clone());
        for event in &service.analytics {
            // Only v2 keeps users: v1 does not check the token at all.
            let user = if v2 && !event.identity.is_empty() {
                crate::analytics::identity::user_of(state, &mut checked, &target, &event.identity).await
            } else {
                None
            };
            let trusted = crate::analytics::event::Trusted { user_id: user.as_deref(), ..Default::default() };
            chunk.push_with(added, event, &trusted, now);
        }
    }
    Ok(chunk)
}

/// Adds a router's counters since its last report to the per-service totals
/// and queues its analytics events. Without room in the analytics queue the
/// whole report is refused (`503` with `Retry-After`) before anything is
/// recorded, so the router can send it again unchanged.
pub async fn record_report(state: &AppState, report: HttpRouterReport<'_>) -> AppResult<()> {
    let mut v = crate::validation::Validator::new();
    if report.router_version.is_empty() || report.router_version.len() > 64 {
        v.error("router_version", "invalid_format");
    }
    if report.services.len() > REPORT_MAX_SERVICES {
        v.error("services", "too_many");
    }
    if report.services.iter().any(|s| s.analytics.len() > REPORT_MAX_EVENTS) {
        v.error("services.analytics", "too_many");
    }
    v.finish()?;
    let mut seen = std::collections::HashSet::with_capacity(report.services.len());
    let services: Vec<&ServiceStats<'_>> = report.services.iter().filter(|s| seen.insert(s.id)).collect();
    let events: usize = services.iter().map(|s| s.analytics.len()).sum();
    if events > 0 && !state.analytics.has_room(events) {
        return Err(AppError::overloaded());
    }
    let chunk = analytics_chunk(state, &services, events).await?;
    let stats: Vec<repo::compute::HttpStat> = services
        .iter()
        .map(|s| {
            let wakes = s.wakes.as_ref().filter(|w| w.count > 0);
            repo::compute::HttpStat {
                runtime_id: s.id,
                requests: big(s.requests),
                status: [big(s.status_2xx), big(s.status_3xx), big(s.status_4xx), big(s.status_5xx)],
                bytes_in: big(s.bytes_in),
                bytes_out: big(s.bytes_out),
                latency_p50_ms: s.latency_p50_ms.filter(|_| s.requests > 0).map(small),
                latency_p95_ms: s.latency_p95_ms.filter(|_| s.requests > 0).map(small),
                latency_p999_ms: s.latency_p999_ms.filter(|_| s.requests > 0).map(small),
                latency_max_ms: s.latency_max_ms.filter(|_| s.requests > 0).map(small),
                bytes_to_client: big(s.bytes_to_client),
                wakes: wakes.map_or(0, |w| big(w.count)),
                wake_p50_ms: wakes.map(|w| small(w.p50_ms)),
                wake_p95_ms: wakes.map(|w| small(w.p95_ms)),
                wake_max_ms: wakes.map(|w| small(w.max_ms)),
                held: big(s.held),
                shed: big(s.shed),
            }
        })
        .collect();
    // The totals and this minute's series (OB-01) together: a report that
    // failed is sent again whole, so neither is counted twice.
    let mut tx = state.db.begin().await?;
    repo::compute::record_http_report(&mut *tx, &stats).await?;
    repo::service_metrics::record_router(&mut tx, &stats).await?;
    tx.commit().await?;
    // After the counters: a report that failed above is sent again whole.
    state.analytics.push(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hosts_own_certificate_comes_before_a_covering_wildcard() {
        let (wildcard, own, other) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let console = Uuid::now_v7();
        let fallback = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let certs = vec![
            (wildcard, fallback(&["oxa.example", "console.oxa.example", "*.apps.oxa.example"])),
            (other, vec!["shop.example.org".to_owned()]),
            (own, vec!["web-abc.apps.oxa.example".to_owned()]),
            (console, vec!["console.oxa.example".to_owned()]),
        ];
        assert_eq!(certificate_for(&certs, "web-abc.apps.oxa.example"), Some(own));
        // The fallback names the console exactly too: the console's own certificate still wins.
        assert_eq!(certificate_for(&certs, "console.oxa.example"), Some(console));
        assert_eq!(certificate_for(&certs[..3], "console.oxa.example"), Some(wildcard));
        assert_eq!(certificate_for(&certs, "api-abc.apps.oxa.example"), Some(wildcard));
        assert_eq!(certificate_for(&certs, "shop.example.org"), Some(other));
        assert_eq!(certificate_for(&certs, "a.b.apps.oxa.example"), None);
    }

    #[test]
    fn path_routes_follow_the_mount_rules() {
        use std::collections::HashMap;
        let env = Uuid::now_v7();
        let other = Uuid::now_v7();
        let (web, api, admin, docs, hidden) =
            (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let mut routed = HashMap::new();
        routed.insert((env, "web".to_owned()), Routed { runtime_id: web, public: true, mounted: false });
        routed.insert((env, "api".to_owned()), Routed { runtime_id: api, public: false, mounted: true });
        routed.insert((env, "admin".to_owned()), Routed { runtime_id: admin, public: true, mounted: true });
        routed.insert((env, "hidden".to_owned()), Routed { runtime_id: hidden, public: false, mounted: false });
        routed.insert((env, "docs".to_owned()), Routed { runtime_id: docs, public: true, mounted: true });
        let m = |target: &str, path: &str, id: Uuid| (env, target.to_owned(), path.to_owned(), id);
        let mounts = vec![
            m("web", "/api", api),
            m("web", "/api/admin", admin),
            m("web", "/api", docs),                             // duplicate path: left out
            m("admin", "/x", docs),                             // target mounted itself
            m("hidden", "/x", docs),                            // target not public
            m("nope", "/x", docs),                              // unknown target
            m("web", "/bad/", docs),                            // invalid path
            (other, "web".to_owned(), "/api".to_owned(), docs), // other environment
        ];
        let paths = path_routes(&routed, &mounts);
        assert_eq!(paths.len(), 1);
        assert_eq!(
            paths[&web],
            [
                PathRoute { prefix: "/api/admin".into(), service_id: admin },
                PathRoute { prefix: "/api".into(), service_id: api }
            ]
        );
    }

    #[test]
    fn the_console_platform_service() {
        let upstreams: Vec<std::net::SocketAddr> = vec!["127.0.0.1:8080".parse().unwrap_or_else(|_| panic!("addr"))];
        let value = serde_json::to_value(console_service(&upstreams)).unwrap_or_default();
        assert_eq!(value["id"], "00000000-0000-8000-8000-636f6e730001");
        assert_eq!(
            (&value["platform"], &value["name"], &value["port"]),
            (&"console".into(), &"console".into(), &8080.into())
        );
        assert_eq!(value["limits"]["max_body_bytes"], (101u64 << 20));
        assert!(value.get("environment_id").is_none());
    }

    #[test]
    fn the_auth_platform_service() {
        let upstreams: Vec<std::net::SocketAddr> = vec!["10.90.0.1:8081".parse().unwrap_or_else(|_| panic!("addr"))];
        let value = serde_json::to_value(auth_service(&upstreams)).unwrap_or_default();
        assert_eq!(value["platform"], "auth");
        assert_eq!(value["status"], "active");
        assert!(value.get("environment_id").is_none() && value.get("internal_name").is_none());
        assert_eq!(
            value["upstreams"],
            serde_json::json!([{ "address": "10.90.0.1", "port": 8081, "state": "running", "wake_url": null }])
        );
    }

    #[test]
    fn upstream_states() {
        // (active, draining, desired, state, current, healthy, node_down)
        assert_eq!(upstream_state(true, false, "running", "running", true, Some(true), false), Some("running"));
        assert_eq!(upstream_state(true, false, "running", "running", true, None, false), Some("running"));
        assert_eq!(upstream_state(true, false, "running", "running", true, Some(false), false), None);
        assert_eq!(upstream_state(true, false, "running", "sleeping", true, None, false), Some("sleeping"));
        // Old instances after the switch take no new requests.
        assert_eq!(upstream_state(false, true, "running", "running", true, Some(true), false), Some("draining"));
        // Asked to stop: gone from the routes.
        assert_eq!(upstream_state(false, true, "stopped", "running", true, Some(true), false), None);
        // New instances are not routed before the switch.
        assert_eq!(upstream_state(false, false, "running", "running", true, Some(true), false), None);
        assert_eq!(upstream_state(true, false, "running", "starting", true, None, false), None);
        assert_eq!(upstream_state(true, false, "running", "running", false, Some(true), false), None);
        assert_eq!(upstream_state(true, false, "running", "running", true, Some(true), true), None);
    }
}
