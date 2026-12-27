//! Fleet types: the admin API's resources (`openapi.yaml`, fleet section),
//! the agent protocol's documents (`fleet-protocol.md`) and the container
//! spec with its validation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{Actor, InstanceState, NodeHealth, NodeStatus, OperationState, Pool};
use crate::validation::Validator;

// ------------------------------------------------------------------ admin API

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capacity {
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub disk_bytes: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Node {
    pub id: Uuid,
    pub hostname: String,
    pub pool: Pool,
    pub status: NodeStatus,
    pub health: NodeHealth,
    pub drained: bool,
    pub labels: Value,
    pub capacity: Capacity,
    pub allocated: Capacity,
    pub usage: Option<Value>,
    /// Disk at 85 % (until under 80 %), blog #10.
    pub disk_high: bool,
    pub advertise_address: Option<String>,
    pub overlay_address: String,
    pub instance_subnet: String,
    pub agent_version: Option<String>,
    pub arch: Option<String>,
    pub instances_count: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_report_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub joined_at: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize)]
pub struct NodeDetail {
    #[serde(flatten)]
    pub node: Node,
    pub instances: Vec<Instance>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Instance {
    pub id: Uuid,
    /// `container` or `postgres`.
    pub kind: String,
    /// `null` for postgres instances.
    pub workload_id: Option<Uuid>,
    /// The workload name, the database ref of a postgres instance, or
    /// `<project ref>/<service>` of an app instance.
    pub workload_name: String,
    /// `null` for containers.
    pub database_id: Option<Uuid>,
    pub node_id: Uuid,
    pub node_hostname: String,
    pub generation: i64,
    pub state: InstanceState,
    pub healthy: Option<bool>,
    pub address: Option<String>,
    pub restarts: i32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    pub message: Option<String>,
    /// App instances only.
    pub service_id: Option<Uuid>,
    /// App instances only.
    pub deployment_id: Option<Uuid>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NodeCounts {
    pub total: i64,
    pub healthy: i64,
    pub suspect: i64,
    pub down: i64,
    /// Joined but never reported.
    pub unknown: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PoolSummary {
    pub pool: Pool,
    pub nodes: i64,
    pub capacity: Capacity,
    /// Of `capacity`, the memory for instances (`nodes.placeable_memory_bytes`).
    #[serde(skip)]
    pub placeable_memory_bytes: i64,
    pub allocated: Capacity,
    pub instances: i64,
    /// Nodes at 80 % disk or more: no new database (blog #10).
    pub disk_full_nodes: i64,
    pub add_node: bool,
    pub add_node_reason: Option<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkloadCounts {
    pub total: i64,
    pub unschedulable: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct FleetOverview {
    pub nodes: NodeCounts,
    pub pools: Vec<PoolSummary>,
    pub workloads: WorkloadCounts,
}

#[derive(Clone, Debug, Serialize)]
pub struct JoinToken {
    pub id: Uuid,
    pub pool: Pool,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub created_by: Actor,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize)]
pub struct JoinTokenCreated {
    #[serde(flatten)]
    pub token: JoinToken,
    #[serde(rename = "token")]
    pub secret: String,
    pub command: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkloadStatus {
    pub placed: i64,
    pub running: i64,
    pub unschedulable_reason: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SystemWorkload {
    pub id: Uuid,
    pub name: String,
    pub pool: Pool,
    pub replicas: i32,
    pub generation: i64,
    pub spec: ContainerSpec,
    pub status: WorkloadStatus,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize)]
pub struct SystemWorkloadDetail {
    #[serde(flatten)]
    pub workload: SystemWorkload,
    pub instances: Vec<Instance>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Operation {
    pub id: Uuid,
    pub kind: String,
    pub node_id: Uuid,
    pub state: OperationState,
    pub message: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

// ------------------------------------------------------------------ container spec

pub const IMAGE_MAX: usize = 512;
const ARGV_MAX_ITEMS: usize = 64;
const ARG_MAX: usize = 4096;
const ENV_MAX_ITEMS: usize = 128;
const ENV_VALUE_MAX: usize = 32 * 1024;
const PORTS_MAX: usize = 16;
pub const CPU_MIN: i64 = 10;
pub const CPU_MAX: i64 = 64_000;
pub const MEMORY_MIN: i64 = 8 * 1024 * 1024;
pub const MEMORY_MAX: i64 = 1 << 40;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resources {
    pub cpu_millis: i64,
    pub memory_bytes: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortSpec {
    pub name: String,
    pub container_port: u16,
    pub protocol: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthSpec {
    pub http_path: String,
    pub port: u16,
    pub interval_s: u32,
    pub timeout_s: u32,
    pub failure_threshold: u32,
}

/// A port a host-network instance listens on (fleet-protocol.md, iteration 3).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostPort {
    pub port: u16,
    pub interface: String,
    #[serde(default)]
    pub allow_from: Vec<String>,
}

/// A destination an instance with `egress_to` may open TCP connections to (fleet-protocol.md
/// "Data API service"). Set by the control plane only, for its own workloads.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct EgressTo {
    pub address: String,
    pub port: u16,
}

fn is_bridge(network: &str) -> bool {
    network == "bridge"
}

fn bridge() -> String {
    "bridge".to_owned()
}

/// Normalized container spec (defaults filled in); stored as JSON and sent
/// to agents as is. The iteration-3 fields are left out while at their
/// defaults, so iteration-2 specs and agents see the same documents.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerSpec {
    pub image: String,
    pub command: Option<Vec<String>>,
    pub args: Option<Vec<String>>,
    pub env: BTreeMap<String, String>,
    pub resources: Resources,
    pub ports: Vec<PortSpec>,
    pub sandbox: String,
    pub health: Option<HealthSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(default = "bridge", skip_serializing_if = "is_bridge")]
    pub network: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_ports: Vec<HostPort>,
    /// When present, the agent drops every other new connection of the instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_to: Option<Vec<EgressTo>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ResourcesInput {
    pub cpu_millis: Option<i64>,
    pub memory_bytes: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PortInput {
    pub name: Option<String>,
    pub container_port: Option<i64>,
    pub protocol: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct HealthInput {
    pub http_path: Option<String>,
    pub port: Option<i64>,
    pub interval_s: Option<i64>,
    pub timeout_s: Option<i64>,
    pub failure_threshold: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct HostPortInput {
    pub port: Option<i64>,
    pub interface: Option<String>,
    pub allow_from: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ContainerSpecInput {
    pub image: Option<String>,
    pub command: Option<Vec<String>>,
    pub args: Option<Vec<String>>,
    pub env: Option<BTreeMap<String, String>>,
    pub resources: Option<ResourcesInput>,
    pub ports: Option<Vec<PortInput>>,
    pub sandbox: Option<String>,
    pub health: Option<HealthInput>,
    pub identity: Option<String>,
    pub network: Option<String>,
    pub host_ports: Option<Vec<HostPortInput>>,
}

const HOST_PORTS_MAX: usize = 8;
const ALLOW_FROM_MAX: usize = 16;

fn is_ipv4_cidr(text: &str) -> bool {
    crate::fleet::ipam::Ipv4Cidr::parse(text).is_some()
}

fn is_env_name(key: &str) -> bool {
    let mut bytes = key.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && key.len() <= 256
}

fn is_port_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_lowercase())
        && name.len() <= 15
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn int_in(v: &mut Validator, field: &str, value: Option<i64>, default: Option<i64>, min: i64, max: i64) -> i64 {
    match value.or(default) {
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

fn argv(v: &mut Validator, field: &str, items: Option<Vec<String>>) -> Option<Vec<String>> {
    let items = items?;
    if items.len() > ARGV_MAX_ITEMS {
        v.error(field, "too_many");
    }
    for (i, item) in items.iter().enumerate() {
        if item.len() > ARG_MAX {
            v.error(&format!("{field}[{i}]"), "too_long");
        } else if item.contains('\0') {
            v.error(&format!("{field}[{i}]"), "invalid_format");
        }
    }
    Some(items)
}

impl ContainerSpecInput {
    /// Validates (errors under `prefix`, e.g. `spec.image`) and normalizes.
    pub fn validate(self, v: &mut Validator, prefix: &str) -> ContainerSpec {
        let f = |name: &str| format!("{prefix}.{name}");
        let image = match self.image.as_deref().map(str::trim) {
            None | Some("") => {
                v.error(&f("image"), "required");
                String::new()
            }
            Some(image) if image.len() > IMAGE_MAX => {
                v.error(&f("image"), "too_long");
                String::new()
            }
            Some(image) if image.chars().any(|c| c.is_whitespace() || c.is_control()) => {
                v.error(&f("image"), "invalid_format");
                String::new()
            }
            Some(image) => image.to_owned(),
        };
        let command = argv(v, &f("command"), self.command);
        let args = argv(v, &f("args"), self.args);

        let env = self.env.unwrap_or_default();
        if env.len() > ENV_MAX_ITEMS {
            v.error(&f("env"), "too_many");
        }
        for (key, value) in &env {
            if !is_env_name(key) {
                v.error(&format!("{prefix}.env.{key}"), "invalid_format");
            } else if value.len() > ENV_VALUE_MAX {
                v.error(&format!("{prefix}.env.{key}"), "too_long");
            } else if value.contains('\0') {
                v.error(&format!("{prefix}.env.{key}"), "invalid_format");
            }
        }

        let resources = match self.resources {
            None => {
                v.error(&f("resources"), "required");
                Resources { cpu_millis: CPU_MIN, memory_bytes: MEMORY_MIN }
            }
            Some(r) => Resources {
                cpu_millis: int_in(v, &f("resources.cpu_millis"), r.cpu_millis, None, CPU_MIN, CPU_MAX),
                memory_bytes: int_in(v, &f("resources.memory_bytes"), r.memory_bytes, None, MEMORY_MIN, MEMORY_MAX),
            },
        };

        let mut ports = Vec::new();
        let raw_ports = self.ports.unwrap_or_default();
        if raw_ports.len() > PORTS_MAX {
            v.error(&f("ports"), "too_many");
        }
        for (i, port) in raw_ports.into_iter().enumerate() {
            let pf = |name: &str| format!("{prefix}.ports[{i}].{name}");
            let name = port.name.unwrap_or_default();
            if name.is_empty() {
                v.error(&pf("name"), "required");
            } else if !is_port_name(&name) {
                v.error(&pf("name"), "invalid_format");
            } else if ports.iter().any(|p: &PortSpec| p.name == name) {
                v.error(&pf("name"), "duplicate");
            }
            let container_port = int_in(v, &pf("container_port"), port.container_port, None, 1, 65535);
            let container_port = u16::try_from(container_port).unwrap_or(1);
            if ports.iter().any(|p: &PortSpec| p.container_port == container_port) {
                v.error(&pf("container_port"), "duplicate");
            }
            let protocol = port.protocol.unwrap_or_else(|| "tcp".into());
            if protocol != "tcp" {
                v.error(&pf("protocol"), "invalid_value");
            }
            ports.push(PortSpec { name, container_port, protocol });
        }

        let sandbox = self.sandbox.unwrap_or_else(|| "runc".into());
        if sandbox != "runc" && sandbox != "gvisor" {
            v.error(&f("sandbox"), "invalid_value");
        }

        let health = self.health.map(|h| {
            let hf = |name: &str| format!("{prefix}.health.{name}");
            let http_path = h.http_path.unwrap_or_default();
            if http_path.is_empty() {
                v.error(&hf("http_path"), "required");
            } else if http_path.len() > 256 {
                v.error(&hf("http_path"), "too_long");
            } else if !http_path.starts_with('/') || http_path.chars().any(|c| c.is_whitespace() || c.is_control()) {
                v.error(&hf("http_path"), "invalid_format");
            }
            let port = int_in(v, &hf("port"), h.port, None, 1, 65535);
            let interval = int_in(v, &hf("interval_s"), h.interval_s, Some(10), 2, 300);
            let timeout = int_in(v, &hf("timeout_s"), h.timeout_s, Some(2), 1, 60);
            let threshold = int_in(v, &hf("failure_threshold"), h.failure_threshold, Some(3), 1, 20);
            HealthSpec {
                http_path,
                port: u16::try_from(port).unwrap_or(1),
                interval_s: u32::try_from(interval).unwrap_or(10),
                timeout_s: u32::try_from(timeout).unwrap_or(2),
                failure_threshold: u32::try_from(threshold).unwrap_or(3),
            }
        });

        let identity = match self.identity.as_deref() {
            None => None,
            Some(id) if crate::fleet::pki::SERVICE_IDENTITIES.contains(&id) => Some(id.to_owned()),
            Some(_) => {
                v.error(&f("identity"), "invalid_value");
                None
            }
        };
        let network = self.network.unwrap_or_else(bridge);
        if network != "bridge" && network != "host" {
            v.error(&f("network"), "invalid_value");
        }
        let raw_host_ports = self.host_ports.unwrap_or_default();
        if !raw_host_ports.is_empty() && network != "host" {
            v.error(&f("host_ports"), "requires_host_network");
        }
        if raw_host_ports.len() > HOST_PORTS_MAX {
            v.error(&f("host_ports"), "too_many");
        }
        let mut host_ports: Vec<HostPort> = Vec::new();
        for (i, hp) in raw_host_ports.into_iter().enumerate() {
            let pf = |name: &str| format!("{prefix}.host_ports[{i}].{name}");
            let port = u16::try_from(int_in(v, &pf("port"), hp.port, None, 1, 65535)).unwrap_or(1);
            let interface = hp.interface.unwrap_or_default();
            if interface.is_empty() {
                v.error(&pf("interface"), "required");
            } else if !matches!(interface.as_str(), "overlay" | "advertise" | "loopback") {
                v.error(&pf("interface"), "invalid_value");
            }
            if host_ports.iter().any(|p| p.port == port && p.interface == interface) {
                v.error(&pf("port"), "duplicate");
            }
            let allow_from = hp.allow_from.unwrap_or_default();
            if allow_from.len() > ALLOW_FROM_MAX {
                v.error(&pf("allow_from"), "too_many");
            }
            for (j, cidr) in allow_from.iter().enumerate() {
                if !is_ipv4_cidr(cidr) {
                    v.error(&format!("{prefix}.host_ports[{i}].allow_from[{j}]"), "invalid_format");
                }
            }
            host_ports.push(HostPort { port, interface, allow_from });
        }

        ContainerSpec {
            image,
            command,
            args,
            env,
            resources,
            ports,
            sandbox,
            health,
            identity,
            network,
            host_ports,
            egress_to: None,
        }
    }
}

pub fn is_workload_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_lowercase() || b.is_ascii_digit())
        && name.len() <= 40
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

// ------------------------------------------------------------------ agent protocol

#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct CapacityInput {
    pub cpu_millis: Option<i64>,
    pub memory_bytes: Option<i64>,
    pub disk_bytes: Option<i64>,
    /// What all containers together may hold. None: the agent holds them to nothing together.
    pub workload_memory_bytes: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct WireguardInput {
    pub public_key: Option<String>,
    pub listen_port: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct JoinRequest {
    pub token: Option<String>,
    pub csr_pem: Option<String>,
    pub hostname: Option<String>,
    pub agent_version: Option<String>,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub capacity: Option<CapacityInput>,
    pub labels: Option<BTreeMap<String, String>>,
    pub advertise_address: Option<String>,
    pub wireguard: Option<WireguardInput>,
}

#[derive(Debug, Serialize)]
pub struct JoinResponse {
    pub node_id: Uuid,
    pub pool: Pool,
    pub certificate_pem: String,
    pub ca_pem: String,
    #[serde(with = "time::serde::rfc3339")]
    pub renew_after: OffsetDateTime,
    pub overlay_address: String,
    pub instance_subnet: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct RenewRequest {
    pub csr_pem: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RenewResponse {
    pub certificate_pem: String,
    #[serde(with = "time::serde::rfc3339")]
    pub renew_after: OffsetDateTime,
}

#[derive(Debug, Serialize)]
pub struct DesiredNode {
    pub id: Uuid,
    pub pool: Pool,
    pub status: NodeStatus,
    pub labels: Value,
}

#[derive(Debug, Serialize)]
pub struct DesiredInstance {
    pub id: Uuid,
    /// `null` for postgres instances (they belong to a database).
    pub workload_id: Option<Uuid>,
    pub generation: i64,
    pub kind: String,
    pub desired_state: String,
    pub spec: Value,
    /// The command before a release: it runs once. Not for the agent, which reads `restart`.
    #[serde(skip)]
    pub one_off: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Peer {
    pub node_id: Uuid,
    pub public_key: String,
    pub endpoint: String,
    pub allowed_ips: [String; 2],
}

/// `network` without `peers`: the peer list is shared by every node and
/// spliced in pre-serialized (see `fleet::agent::PeerCache`).
#[derive(Debug, Serialize)]
pub struct Network {
    pub overlay_cidr: String,
    pub overlay_address: String,
    pub instance_cidr: String,
    pub instance_subnet: String,
    pub listen_port: i32,
}

#[derive(Debug, Serialize)]
pub struct DesiredOperation {
    pub id: Uuid,
    pub kind: String,
    pub params: Value,
    #[serde(with = "time::serde::rfc3339")]
    pub deadline: OffsetDateTime,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct SandboxesOfNode {
    pub memory_bytes: i64,
}

/// The desired state minus `network.peers`. `network` must stay the last
/// field: the serialized form ends in `}}`, where the peers are inserted.
#[derive(Debug, Serialize)]
pub struct DesiredState {
    pub generation: i64,
    pub node: DesiredNode,
    pub instances: Vec<DesiredInstance>,
    pub operations: Vec<DesiredOperation>,
    /// Instances whose new lines a subscriber is following.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub log_tails: Vec<crate::compute::logs::LogTail>,
    /// Images to hold before they are needed (iteration 8).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub prefetch: Vec<crate::fleet::prefetch::Prefetch>,
    /// What all sandboxes of the node may have together. Only for an agent that knows them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandboxes: Option<SandboxesOfNode>,
    /// Last: the peer set is appended to it when serializing.
    pub network: Network,
}

/// Instance states an agent may report.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReportedState {
    Pending,
    Pulling,
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
    /// Postgres instances only: stopped by the agent after `sleep_after_s`.
    Sleeping,
}

impl ReportedState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Pulling => "pulling",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
            Self::Sleeping => "sleeping",
        }
    }
}

/// Operation states an agent may report.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReportedOperationState {
    Running,
    Succeeded,
    Failed,
}

impl ReportedOperationState {
    pub fn as_state(self) -> OperationState {
        match self {
            Self::Running => OperationState::Running,
            Self::Succeeded => OperationState::Succeeded,
            Self::Failed => OperationState::Failed,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Usage {
    pub cpu_millis_used: u64,
    pub memory_bytes_used: u64,
    #[serde(default)]
    pub memory_bytes_available: u64,
    pub disk_bytes_used: u64,
    #[serde(default)]
    pub disk_bytes_available: u64,
    pub load1: f64,
}

#[derive(Debug, Deserialize)]
pub struct InstanceReport {
    pub id: Uuid,
    pub generation: u64,
    pub state: ReportedState,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub restarts: u32,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub healthy: Option<bool>,
    #[serde(default)]
    pub address: Option<String>,
    /// Postgres instances: the `postgres` block (kept as JSON; see
    /// [`PostgresReport`] for the fields the control plane reads).
    #[serde(default)]
    pub postgres: Option<Value>,
    /// App instances: the `app` block (fleet-protocol.md "App instances").
    #[serde(default)]
    pub app: Option<AppReport>,
    /// A `build` instance's progress and result (fleet-protocol.md "Build instances").
    #[serde(default)]
    pub build: Option<Value>,
    /// A `sandbox` instance's (fleet-protocol.md "Sandboxes").
    #[serde(default)]
    pub sandbox: Option<Value>,
}

/// An app instance's report block.
#[derive(Debug, Default, Deserialize)]
pub struct AppReport {
    #[serde(default)]
    pub connections: Option<i64>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_active_at: Option<OffsetDateTime>,
    /// `oom`, `error` or `signal`.
    #[serde(default)]
    pub last_exit: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub memory_bytes: Option<i64>,
    #[serde(default)]
    pub cpu_millis: Option<i64>,
    /// Cron only: the runs since the last accepted report (at most 20).
    #[serde(default)]
    pub runs: Vec<AppRun>,
}

pub const APP_RUN_STATES: &[&str] = &["succeeded", "failed", "timeout", "skipped_overlap", "running"];
pub const APP_MAX_RUNS: usize = 20;

#[derive(Debug, Deserialize)]
pub struct AppRun {
    #[serde(with = "time::serde::rfc3339")]
    pub scheduled_for: OffsetDateTime,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    pub state: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
}

impl AppReport {
    pub fn is_valid(&self) -> bool {
        self.runs.len() <= APP_MAX_RUNS
            && self.runs.iter().all(|r| APP_RUN_STATES.contains(&r.state.as_str()))
            && self.last_exit.as_deref().is_none_or(|e| matches!(e, "oom" | "error" | "signal"))
            && self.connections.is_none_or(|c| c >= 0)
            && self.memory_bytes.is_none_or(|m| m >= 0)
            && self.cpu_millis.is_none_or(|c| c >= 0)
    }

    /// What `instances.app` keeps: the block without its runs (they have
    /// their own table) and whether the newest reported run still runs.
    pub fn stored(&self) -> Value {
        let mut out = serde_json::json!({
            "connections": self.connections,
            "last_active_at": self.last_active_at.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()),
            "last_exit": self.last_exit,
            "exit_code": self.exit_code,
            "memory_bytes": self.memory_bytes,
            "cpu_millis": self.cpu_millis,
        });
        if let Some(newest) = self.runs.iter().max_by_key(|r| r.scheduled_for) {
            out["run_in_progress"] = Value::Bool(newest.state == "running");
        }
        out
    }
}

/// Characters of a retention error an agent may report.
pub const RETENTION_ERROR_MAX: usize = 200;

/// Fields of an instance report's `postgres` block the control plane reads.
#[derive(Debug, Default, Deserialize)]
pub struct PostgresReport {
    /// CPU (millicores) and memory of a running server (OB-01).
    #[serde(default)]
    pub cpu_millis: Option<i64>,
    #[serde(default)]
    pub memory_bytes: Option<i64>,
    #[serde(default)]
    pub size_bytes: Option<i64>,
    #[serde(default)]
    pub connections: Option<i64>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_active_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub last_archived_wal: Option<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_archived_wal_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub archive_failing: bool,
    /// Up to when the last base backup holds everything: a sleeping database left the next one
    /// out then. An older agent omits it.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub backup_unchanged_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub over_quota: bool,
    #[serde(default)]
    pub backups: Vec<BackupReport>,
    /// How often the kernel's OOM killer hit the instance's cgroup since the
    /// instance was created (`memory.events`, `oom_kill`). A rise becomes a
    /// `database.oom_killed` event.
    #[serde(default)]
    pub oom_kills: Option<i64>,
    /// What ran at the last kill.
    #[serde(default)]
    pub last_oom: Option<OomReport>,
    /// Consecutive failures of deleting backups past the retention (0 after
    /// a success; #33). An older agent omits it.
    #[serde(default)]
    pub retention_failures: i64,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub retention_failed_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub retention_error: Option<String>,
    /// More than 3 unexpected exits in 10 minutes (#39).
    #[serde(default)]
    pub crash_loop: bool,
    #[serde(default)]
    pub recent_exits: Vec<ExitReport>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub restart_at: Option<OffsetDateTime>,
}

/// One unexpected exit of the server.
#[derive(Debug, Deserialize, serde::Serialize)]
pub struct ExitReport {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub reason: String,
}

/// Entries of `recent_exits` the control plane takes.
pub const RECENT_EXITS_MAX: usize = 10;

/// The agent's last `pg_stat_activity` snapshot before an OOM kill: ids and
/// durations only, never query text.
#[derive(Debug, Default, Deserialize)]
pub struct OomReport {
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub at: Option<OffsetDateTime>,
    #[serde(default)]
    pub activity: Vec<OomActivity>,
}

#[derive(Debug, Deserialize, serde::Serialize)]
pub struct OomActivity {
    pub queryid: Option<i64>,
    #[serde(default)]
    pub duration_ms: i64,
    #[serde(default)]
    pub usename: String,
}

/// Entries of `last_oom.activity` the control plane takes.
pub const OOM_ACTIVITY_MAX: usize = 10;

impl PostgresReport {
    /// The retention fields are in range.
    /// The crash-loop fields are in range.
    pub fn exits_are_valid(&self) -> bool {
        self.recent_exits.len() <= RECENT_EXITS_MAX
            && self.recent_exits.iter().all(|e| matches!(e.reason.as_str(), "oom_killed" | "signal" | "error"))
    }

    pub fn retention_is_valid(&self) -> bool {
        self.retention_failures >= 0
            && self.retention_error.as_ref().is_none_or(|e| e.chars().count() <= RETENTION_ERROR_MAX)
    }

    pub fn oom_is_valid(&self) -> bool {
        self.oom_kills.is_none_or(|n| n >= 0)
            && self.last_oom.as_ref().is_none_or(|o| {
                o.activity.len() <= OOM_ACTIVITY_MAX
                    && o.activity.iter().all(|a| a.usename.len() <= 63 && a.duration_ms >= 0)
            })
    }
}

#[derive(Debug, Deserialize)]
pub struct BackupReport {
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: OffsetDateTime,
    #[serde(default)]
    pub size_bytes: i64,
}

/// `POST /agent/v1/instances/{id}/certificate`.
#[derive(Debug, Serialize)]
pub struct ServiceCertResponse {
    pub certificate_pem: String,
    pub ca_pem: String,
    #[serde(with = "time::serde::rfc3339")]
    pub renew_after: OffsetDateTime,
}

/// `POST /agent/v1/router/report`.
#[derive(Debug, Deserialize)]
pub struct RouterReport {
    pub router_version: String,
    /// Its port for connections with TLS is open. Older ones have none.
    #[serde(default)]
    pub pg_tls: bool,
    #[serde(default)]
    pub databases: Vec<RouterDatabaseReport>,
}

#[derive(Debug, Deserialize)]
pub struct RouterDatabaseReport {
    #[serde(rename = "ref")]
    pub db_ref: String,
    #[serde(default)]
    pub clients: u64,
    #[serde(default)]
    pub server_connections: u64,
    #[serde(default)]
    pub waiting: u64,
    #[serde(default)]
    pub wakes: Option<WakeReport>,
    #[serde(default)]
    pub errors: u64,
    /// Iteration 7 (#42): absent from older routers.
    #[serde(default)]
    pub transactions: Option<LatencyReport>,
    #[serde(default)]
    pub queue_wait: Option<LatencyReport>,
    #[serde(default)]
    pub bytes_to_client: u64,
    /// #37: absent from older routers and when all are 0.
    #[serde(default)]
    pub traffic: Option<TrafficReport>,
}

#[derive(Debug, Default, Deserialize)]
pub struct TrafficReport {
    #[serde(default)]
    pub rejected: u64,
    #[serde(default)]
    pub warned: u64,
    #[serde(default)]
    pub denied: u64,
}

/// `{count, p50_ms, p99_ms, p999_ms, max_ms}` (#42).
#[derive(Debug, Default, Deserialize)]
pub struct LatencyReport {
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub p50_ms: f64,
    #[serde(default)]
    pub p99_ms: f64,
    #[serde(default)]
    pub p999_ms: f64,
    #[serde(default)]
    pub max_ms: f64,
}

impl LatencyReport {
    /// What is stored: finite, from 0 to a day, three decimals; `None`
    /// without samples.
    pub fn stored(&self) -> Option<serde_json::Value> {
        let ms = |v: f64| if v.is_finite() { (v.clamp(0.0, 86_400_000.0) * 1000.0).round() / 1000.0 } else { 0.0 };
        (self.count > 0).then(|| {
            serde_json::json!({
                "count": self.count.min(i64::MAX as u64), "p50_ms": ms(self.p50_ms), "p99_ms": ms(self.p99_ms),
                "p999_ms": ms(self.p999_ms), "max_ms": ms(self.max_ms),
            })
        })
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct WakeReport {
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
pub struct VolumeReport {
    pub id: Uuid,
    #[serde(default)]
    pub driver: Option<String>,
    #[serde(default)]
    pub bytes_used: i64,
}

#[derive(Debug, Deserialize)]
pub struct OperationReport {
    pub id: Uuid,
    pub state: ReportedOperationState,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub result: Option<Value>,
}

/// What a node says of an image on its `prefetch` list. One without an entry is on its way.
#[derive(Debug, Deserialize)]
pub struct PrefetchReport {
    pub image: String,
    /// `held`, `failed` or `not_now`.
    pub state: String,
    #[serde(default)]
    pub tries: u32,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WireguardReport {
    pub public_key: String,
    pub peers_up: u32,
}

/// How far a server is with something that it does for the disks of an app (app-backups.md "Server agent").
#[derive(Debug, Deserialize)]
pub struct DisksReport {
    pub operation_id: Uuid,
    pub phase: String,
    pub done_bytes: u64,
    /// Of so many. `0`: nobody knows yet.
    pub bytes: u64,
}

#[derive(Debug, Deserialize)]
pub struct Report {
    pub observed_generation: u64,
    pub agent_version: String,
    /// What the server has, as measured when its agent started. An older agent says it only when it joins.
    pub capacity: Option<CapacityInput>,
    pub usage: Usage,
    #[serde(default)]
    pub instances: Vec<InstanceReport>,
    #[serde(default)]
    pub operations: Vec<OperationReport>,
    pub wireguard: Option<WireguardReport>,
    #[serde(default)]
    pub volumes: Vec<VolumeReport>,
    /// Chunks whose upload is complete.
    #[serde(default)]
    pub log_chunks: Vec<String>,
    #[serde(default)]
    pub disks: Vec<DisksReport>,
    #[serde(default)]
    pub prefetch: Vec<PrefetchReport>,
    /// One word for why it can have no sandbox though the agent knows them.
    pub cannot_sandbox: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ReportResponse {
    #[serde(with = "time::serde::rfc3339")]
    pub server_time: OffsetDateTime,
    pub report_interval_seconds: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_defaults_and_errors() {
        let input: ContainerSpecInput = match serde_json::from_value(serde_json::json!({
            "image": "docker.io/traefik/whoami:v1.10",
            "args": ["--port", "8080"],
            "env": { "WHOAMI_NAME": "probe" },
            "resources": { "cpu_millis": 100, "memory_bytes": 33554432 },
            "ports": [{ "name": "http", "container_port": 8080 }],
            "health": { "http_path": "/health", "port": 8080 }
        })) {
            Ok(i) => i,
            Err(e) => panic!("{e}"),
        };
        let mut v = Validator::new();
        let spec = input.validate(&mut v, "spec");
        assert!(v.finish().is_ok());
        assert_eq!(spec.sandbox, "runc");
        assert_eq!(spec.ports[0].protocol, "tcp");
        assert_eq!(spec.health.as_ref().map(|h| (h.interval_s, h.timeout_s, h.failure_threshold)), Some((10, 2, 3)));

        let bad = ContainerSpecInput {
            image: Some("bad image".into()),
            env: Some(BTreeMap::from([("1BAD".into(), "x".into())])),
            resources: Some(ResourcesInput { cpu_millis: Some(5), memory_bytes: Some(1) }),
            sandbox: Some("kata".into()),
            ..Default::default()
        };
        let mut v = Validator::new();
        bad.validate(&mut v, "spec");
        let err = v.finish().err().map(|e| e.status().as_u16());
        assert_eq!(err, Some(422));
    }

    #[test]
    fn names() {
        assert!(is_workload_name("whoami-probe"));
        assert!(!is_workload_name("-x"));
        assert!(!is_workload_name("UPPER"));
        assert!(is_port_name("http"));
        assert!(!is_port_name("Http"));
        assert!(is_env_name("_X1"));
    }
}
