//! Configuration from environment variables, validated once at startup.
//!
//! Every problem is collected and reported together so an operator can fix a
//! broken deployment in one pass. Secrets are never echoed back.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use data_encoding::BASE64;

use crate::fleet::ipam::Ipv4Cidr;
use crate::netutil::IpNet;
use crate::objects::keys::{BUCKET, CONTROL_ID, Root};
use crate::sandboxes::numbers::CEILING_MB;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    Json,
    Pretty,
}

/// A 256-bit key and its identifier (stored next to every ciphertext so keys
/// can be rotated without re-encrypting everything at once).
#[derive(Clone)]
pub struct KeyMaterial {
    pub id: String,
    pub key: [u8; 32],
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyMaterial").field("id", &self.id).finish_non_exhaustive()
    }
}

/// Agent listener and fleet settings (`AGENT_*`, `FLEET_*`).
#[derive(Clone, Debug)]
pub struct FleetConfig {
    /// Listen address of the agent listener (mTLS, separate from the API).
    pub bind_addr: SocketAddr,
    /// DNS names / IPs the listener's server certificate is issued for.
    pub public_hosts: Vec<AgentHost>,
    /// `https://host[:port]` printed in join commands.
    pub public_url: String,
    pub overlay_cidr: Ipv4Cidr,
    pub instance_cidr: Ipv4Cidr,
    /// `DATA_ADDR`: the data listener (`/agent/v1/data/*` for `oxa-data`, mTLS), on the overlay.
    /// Unset: no listener, and the Data API cannot be switched on.
    pub data_addr: Option<DataAddr>,
    /// Join attempts per source IP and minute (also the burst).
    pub join_rate_per_minute: u32,
    /// Concurrent agent connections (TLS sessions) accepted.
    pub max_connections: usize,
    /// Agent requests in flight (`AGENT_MAX_IN_FLIGHT`); more are answered
    /// `503 overloaded`. Waiting long-polls do not count.
    pub max_in_flight: usize,
    /// Pool autoscaler (`AUTOSCALE_*`, iteration 8).
    pub autoscale: crate::fleet::autoscale::AutoscaleConfig,
}

/// S3-compatible backup storage (`BACKUP_S3_*`): one bucket per installation,
/// one prefix per database (database.md "Backups and PITR").
#[derive(Clone)]
pub struct BackupStorage {
    /// `http(s)://host[:port]`, also handed to agents (WAL-G).
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub force_path_style: bool,
    /// Prepended to every key the installation writes (`BACKUP_S3_PREFIX`,
    /// e.g. `dev/alice/`; empty by default): several installations or
    /// test sessions can share one bucket. Ends with `/` when set.
    pub prefix: String,
}

impl fmt::Debug for BackupStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupStorage")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field("force_path_style", &self.force_path_style)
            .finish()
    }
}

/// Sizing of one tier (database.md "Tiers, placement and sizing").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierDefaults {
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub quota_bytes: i64,
    /// `None`: never sleeps.
    pub sleep_after_s: Option<i32>,
}

/// Managed databases (`POSTGRES_IMAGE`, `ROUTER_IMAGE`, `DB_*`) and their backups (`BACKUP_S3_*`).
#[derive(Clone, Debug)]
pub struct DatabaseConfig {
    pub postgres_image: Option<String>,
    /// Creates the built-in `db-router` system workload when set.
    pub router_image: Option<String>,
    /// `DATA_IMAGE`: the Data API service (`oxa-data`), a system workload `data` while a project
    /// has the API on (fleet-protocol.md "Data API service"). Needs `DATA_ADDR` on IPv4.
    pub data_image: Option<String>,
    /// Replicas of `db-router` when it is first created (operators may change it).
    pub router_replicas: u32,
    /// `db-router`'s memory limit (`ROUTER_MEMORY_MB`): its caps follow from it
    /// (fleet-protocol.md "The routers bound themselves").
    pub router_memory_mb: u32,
    /// Port of the routers' `control` listener on their advertise address.
    pub router_control_port: u16,
    /// `ROUTER_CONTROL_ADDR`: the address of the routers' `control` listener instead of their
    /// advertise address (127.0.0.1 on a one-server install; an IP address, nothing else).
    pub router_control_addr: Option<IpAddr>,
    pub backup: Option<BackupStorage>,
    /// Set when `backup` is this server's own storage (`oxarium-backend storage`): every
    /// database's key is derived from it, so none reaches another's backups.
    pub storage_root: Option<Root>,
    pub free: TierDefaults,
    pub paid: TierDefaults,
    pub migration_lock: MigrationLock,
    pub reap: Reap,
}

/// When unused free databases are archived (#44, `DB_REAP_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reap {
    /// Days without any client connection since creation; 0 turns the
    /// rule off.
    pub unused_days: u32,
    /// Days since the last client connection.
    pub idle_days: u32,
    /// Days between the warning and the archive.
    pub grace_days: u32,
}

/// How the migration applier waits for locks (#29, `DB_MIGRATION_LOCK_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationLock {
    /// `lock_timeout` of each statement.
    pub timeout_ms: u64,
    /// Further tries of a file (or statement) that lost a lock wait.
    pub retries: u32,
    /// Pause before the first retry; doubled for each next one.
    pub backoff_ms: u64,
}

impl DatabaseConfig {
    /// Databases need both images (`Meta.features`). Without backup storage they run as well, and
    /// have no backups until it comes (database.md "Backup storage").
    pub fn enabled(&self) -> bool {
        self.postgres_image.is_some() && self.router_image.is_some()
    }
}

/// One `AGENT_PUBLIC_HOSTS` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentHost {
    Dns(String),
    Ip(IpAddr),
}

impl AgentHost {
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if let Ok(ip) = raw.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            return Some(Self::Ip(ip));
        }
        let name = raw.trim_end_matches('.').to_ascii_lowercase();
        let label_ok = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        // A name made only of digits and dots would be a (bad) IP address.
        let numeric = name.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        (!name.is_empty() && name.len() <= 253 && !numeric && name.split('.').all(label_ok)).then_some(Self::Dns(name))
    }

    pub fn matches(&self, host: &str) -> bool {
        AgentHost::parse(host).is_some_and(|other| other == *self)
    }
}

impl fmt::Display for AgentHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(name) => f.write_str(name),
            Self::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// How app instances are sandboxed by default (`COMPUTE_SANDBOX`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sandbox {
    Gvisor,
    Runc,
}

impl Sandbox {
    pub fn as_str(self) -> &'static str {
        match self {
            Sandbox::Gvisor => "gvisor",
            Sandbox::Runc => "runc",
        }
    }
}

/// Default and largest size of a service on one tier (compute.md "Tiers and sizing").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppTier {
    pub cpu_millis: i32,
    pub memory_bytes: i64,
    pub max_cpu_millis: i32,
    pub max_memory_bytes: i64,
    /// `None` = never sleeps.
    pub sleep_after_s: Option<i32>,
    pub max_replicas: i32,
}

/// Compute (iteration 4). Enabled once `APPS_DOMAIN` and `HTTP_ROUTER_IMAGE`
/// are set; otherwise its endpoints answer `409 compute_not_ready`.
#[derive(Clone, Debug)]
pub struct ComputeConfig {
    /// Default hostnames are `<service>-<project ref>.<apps_domain>`.
    pub apps_domain: Option<String>,
    /// The instance's registry (`host[:port]`); repositories are
    /// `<REGISTRY_HOST>/<project ref>/<service>`.
    pub registry_host: Option<String>,
    /// The registry on this server (`REGISTRY_INTERNAL_URL`, self-host.md
    /// "The registry on the server"): its loopback address. The routes send
    /// the console host's `/v2` there and retention deletes over it. Set by
    /// the installer only, and only with `REGISTRY_HOST`.
    pub registry_internal: Option<std::net::SocketAddr>,
    /// DNS-over-HTTPS endpoint (JSON answers) that checks custom domains.
    pub dns_resolver_url: String,
    /// The ACME directory certificates come from (`ACME_DIRECTORY_URL`); none = no issuer.
    pub acme_directory_url: Option<String>,
    pub acme_contact_email: Option<String>,
    /// A CA (PEM) the directory's TLS may chain to (Pebble in tests).
    pub acme_ca_file: Option<String>,
    /// The platform's own hosts get ACME certificates too (`ACME_HOSTS`, compute.md "Platform hosts").
    pub acme_hosts: bool,
    /// Successful deployments per environment whose images are kept.
    pub image_retention: u32,
    /// Days runtime logs are kept (`LOG_RETENTION_DAYS`).
    pub log_retention_days: u32,
    /// Preview environments a project may have.
    pub preview_limit: u32,
    pub http_router_image: Option<String>,
    pub http_router_replicas: u32,
    /// `http-router`'s memory limit (`HTTP_ROUTER_MEMORY_MB`), as `router_memory_mb`.
    pub http_router_memory_mb: u32,
    /// Operator-supplied certificate for `*.<apps_domain>` (PEM files, read at start).
    pub tls_cert_file: Option<String>,
    pub tls_key_file: Option<String>,
    pub sandbox: Sandbox,
    pub free: AppTier,
    pub paid: AppTier,
    /// Size of a static service on any tier.
    pub static_cpu_millis: i32,
    pub static_memory_bytes: i64,
    /// Whether builds run on a `system` node (`BUILD_ON_SYSTEM_NODE`). `None`: where it is large enough for them
    /// ([`crate::compute::builders`]).
    pub build_on_system_node: Option<bool>,
    /// GitHub (`GITHUB_URL`, `GITHUB_API_URL`: GitHub Enterprise or tests).
    pub github_url: String,
    pub github_api_url: String,
    /// Where GitHub reaches this API (`PUBLIC_API_URL`; default: the dashboard's URL).
    pub public_api_url: Option<String>,
    /// The builder image (`BUILDER_IMAGE`): without it no build runs.
    pub builder_image: Option<String>,
    /// The image static services are built on (`STATIC_BASE_IMAGE`).
    pub static_base_image: Option<String>,
    /// Overrides of a build's memory and CPU limits (else by where it runs).
    pub build_memory_mb: Option<u32>,
    pub build_cpu_millis: Option<u32>,
    pub build_timeout: Duration,
    /// What all sandboxes of a server may have together (`SANDBOXES_MEMORY_MB`). `None`: a part of what its containers
    /// have ([`crate::sandboxes::servers::for_all`]). `0`: there are none.
    pub sandboxes_memory_mb: Option<u32>,
    /// The image of a sandbox that names none (`SANDBOX_IMAGE`).
    pub sandbox_image: Option<String>,
    /// Builds tokens may start per workspace and hour.
    pub build_rate_per_hour: u32,
    /// Old instances keep their in-flight requests this long after a route
    /// switch (`COMPUTE_DRAIN_S`; the contract's 30 s).
    pub drain: Duration,
    /// Time limit of a release command (`RELEASE_COMMAND_TIMEOUT_S`; the
    /// contract's 15 min).
    pub release_command_timeout: Duration,
}

impl ComputeConfig {
    pub fn enabled(&self) -> bool {
        self.apps_domain.is_some() && self.http_router_image.is_some()
    }

    pub fn tier(&self, tier: crate::domain::ServiceTier) -> &AppTier {
        match tier {
            crate::domain::ServiceTier::Free => &self.free,
            crate::domain::ServiceTier::Paid => &self.paid,
        }
    }
}

#[derive(Clone)]
pub struct Config {
    /// Runtime connection (DML only in production, see `MIGRATION_DATABASE_URL`).
    pub database_url: String,
    /// Owner connection used for migrations; `None` = use `database_url`.
    pub migration_database_url: Option<String>,
    pub db_max_connections: u32,
    /// `DB_CONNECTION_LIFETIME_SECS`: a pool connection is replaced after this long, so the
    /// server process's caches start over (a small server sets it low).
    pub db_connection_lifetime: Duration,
    pub encryption_key: KeyMaterial,
    pub previous_encryption_keys: Vec<KeyMaterial>,
    pub bind_addr: SocketAddr,
    /// CORS allowlist (exact origins).
    pub allowed_origins: Vec<String>,
    pub public_dashboard_url: String,
    /// The API listener as the edge reaches it (`CONSOLE_UPSTREAMS`,
    /// self-host.md): the HTTP router then publishes the dashboard host.
    pub console_upstreams: Vec<SocketAddr>,
    /// The port browsers use for the hosts the HTTP router serves
    /// (`PUBLIC_EDGE_PORT`, self-host.md; 443 unless a port forward
    /// reaches the edge): see [`Config::edge_url`].
    pub public_edge_port: u16,
    pub cookie_secure: bool,
    pub setup_token: Option<String>,
    pub log_format: LogFormat,
    pub log_level: String,
    pub access_log: bool,
    pub dashboard_dir: Option<PathBuf>,
    pub trusted_proxies: Vec<IpNet>,
    /// `host[:port]` entries exempt from the outbound address check
    /// (`OUTBOUND_ALLOW_HOSTS`; see [`crate::outbound`]). Tests and local
    /// stand-ins only, never in production: every tenant's webhooks may
    /// then reach these hosts, over plain http too.
    pub outbound_allow: Vec<String>,
    /// Vercel's REST API for imports (`VERCEL_API_URL`, migration.md).
    pub vercel_api_url: String,
    /// Where the newest catalogue of apps is (`APPS_CATALOG_URL`, apps.md); `None`: nobody asks for one.
    pub apps_catalog_url: Option<String>,
    /// The release that runs: the installer's word (`OXARIUM_RELEASE`), or this program's version.
    pub release: String,
    /// Where the releases are (`RELEASES_URL`, self-host.md "A new version"); `None`: nobody asks for a newer one.
    pub releases_url: Option<String>,
    pub upgrades: crate::releases::Upgrades,
    pub request_timeout: Duration,
    /// API requests in flight (`API_MAX_IN_FLIGHT`, default 1 024); more are answered
    /// `503 overloaded`. Without CPU caps a refused client comes back faster than the server
    /// answers the others, so the default leaves room for a full server's load.
    pub max_in_flight: usize,
    pub password_hash_concurrency: usize,
    pub totp_issuer: String,
    /// WS-04: owners, admins and operators must turn on TOTP before changing anything.
    pub require_mfa: bool,
    pub fleet: FleetConfig,
    pub databases: DatabaseConfig,
    pub compute: ComputeConfig,
    pub auth: AuthConfig,
    pub billing: crate::billing::config::BillingConfig,
    /// `PLATFORM_BILLING` (platform-billing.md).
    pub platform: crate::platform::PlatformConfig,
    /// The installation's Telegram bot for alerts (`TELEGRAM_*`, OB-02).
    pub telegram: Option<crate::alerts::telegram::TelegramConfig>,
    /// Operator notices on Telegram (`TELEGRAM_CHAT_ID`; platform-billing.md "Operator
    /// notifications").
    pub operator_telegram: Option<crate::platform::notify::OperatorTelegram>,
    /// Auth mail per workspace and hour through the instance's sender, by plan.
    pub instance_mail: crate::platform::mail_quota::MailQuota,
    /// Where the status page is published (`STATUS_S3_*`, OB-03).
    pub status: crate::status::StatusConfig,
    /// `OXARIUM_EDITION` and the console's OAuth clients (auth.md "Console
    /// accounts in the cloud edition").
    pub console: ConsoleSignIn,
    /// `ANALYTICS_V2` and its shard (insights.md "Web analytics v2"); `None`: off.
    pub analytics_v2: Option<crate::analytics::forward::ForwardConfig>,
    /// `ANALYTICS_V2=embedded`, the default without a shard outside the cloud
    /// edition: overview and realtime answered by the backend itself.
    pub analytics_embedded: bool,
    /// The variables the configuration was read from, before stored instance settings
    /// (main.rs lays those under and keeps this). Holds secrets: never logged.
    pub settings_env: BTreeMap<String, String>,
    /// The stored instance settings groups applied at start, with their `updated_at`.
    pub settings_applied: Vec<(String, time::OffsetDateTime)>,
    /// The names this server had before (main.rs puts them here, [`crate::names::settle`]).
    pub former: Vec<crate::names::Former>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("database_url", &"<redacted>")
            .field("migration_database_url", &self.migration_database_url.as_ref().map(|_| "<redacted>"))
            .field("db_max_connections", &self.db_max_connections)
            .field("db_connection_lifetime", &self.db_connection_lifetime)
            .field("encryption_key", &self.encryption_key)
            .field("previous_encryption_keys", &self.previous_encryption_keys)
            .field("bind_addr", &self.bind_addr)
            .field("allowed_origins", &self.allowed_origins)
            .field("public_dashboard_url", &self.public_dashboard_url)
            .field("console_upstreams", &self.console_upstreams)
            .field("cookie_secure", &self.cookie_secure)
            .field("setup_token", &self.setup_token.as_ref().map(|_| "<redacted>"))
            .field("log_format", &self.log_format)
            .field("log_level", &self.log_level)
            .field("access_log", &self.access_log)
            .field("dashboard_dir", &self.dashboard_dir)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("vercel_api_url", &self.vercel_api_url)
            .field("apps_catalog_url", &self.apps_catalog_url)
            .field("release", &self.release)
            .field("releases_url", &self.releases_url)
            .field("upgrades", &self.upgrades)
            .field("request_timeout", &self.request_timeout)
            .field("max_in_flight", &self.max_in_flight)
            .field("password_hash_concurrency", &self.password_hash_concurrency)
            .field("totp_issuer", &self.totp_issuer)
            .field("require_mfa", &self.require_mfa)
            .field("fleet", &self.fleet)
            .field("databases", &self.databases)
            .field("compute", &self.compute)
            .field("auth", &self.auth)
            .field("billing", &self.billing)
            .field("platform", &self.platform)
            .field("telegram", &self.telegram)
            .field("operator_telegram", &self.operator_telegram)
            .field("instance_mail", &self.instance_mail)
            .field("status", &self.status)
            .field("console", &self.console)
            .field("analytics_v2", &self.analytics_v2)
            .field("analytics_embedded", &self.analytics_embedded)
            .field("settings_env", &"<redacted>")
            .field("settings_applied", &self.settings_applied)
            .field("former", &self.former)
            .finish()
    }
}

/// All configuration problems found, one per line.
#[derive(Debug)]
pub struct ConfigError(pub Vec<String>);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "invalid configuration:")?;
        for problem in &self.0 {
            writeln!(f, "  - {problem}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Cloud mode (`OXARIUM_EDITION=cloud`; off by default): the admin console, plans and
    /// billing of workspaces, multi-server management and shard administration exist only
    /// then. A self-hosted install has none of them.
    pub fn cloud(&self) -> bool {
        self.console.cloud()
    }

    /// The names this server had before, as long as they lead here.
    pub fn former(&self) -> impl Iterator<Item = &crate::names::Names> {
        let now = time::OffsetDateTime::now_utc();
        self.former.iter().filter(move |f| f.until > now).map(|f| &f.names)
    }

    /// End-user sign-in is usable: `AUTH_DOMAIN` is set and databases and
    /// compute are available (auth.md "Hosts").
    pub fn auth_enabled(&self) -> bool {
        self.auth.configured() && self.databases.enabled() && self.compute.enabled()
    }

    /// Billing is offered wherever end-user sign-in is (billing.md: it needs
    /// users and the workspace host).
    pub fn billing_enabled(&self) -> bool {
        self.auth_enabled()
    }

    /// Balances: billing plus the operator's switch (`LEDGER=on`).
    pub fn ledger_enabled(&self) -> bool {
        self.billing_enabled() && self.billing.ledger
    }

    pub fn from_env() -> Result<Self, ConfigError> {
        // The whole environment, not only what this pass read: a stored settings group may
        // turn on a part that reads more (service::instance_settings).
        // Empty is unset (compose passes the optional settings through empty).
        let all: BTreeMap<String, String> =
            std::env::vars().map(|(k, v)| (k, v.trim().to_owned())).filter(|(_, v)| !v.is_empty()).collect();
        let mut config = Self::from_lookup(|name| all.get(name).cloned())?;
        config.settings_env = all;
        Ok(config)
    }

    /// Builds the configuration from an arbitrary variable source (tests use a map).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        // Every variable read, kept (`settings_env`): instance settings rebuild the configuration
        // from them with a stored group laid under (service::instance_settings).
        let read = std::cell::RefCell::new(BTreeMap::new());
        let get = |name: &str| {
            let value = lookup(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
            if let Some(v) = &value {
                read.borrow_mut().insert(name.to_owned(), v.clone());
            }
            value
        };
        let mut errors = Vec::new();

        let database_url = get("DATABASE_URL").unwrap_or_else(|| {
            errors.push("DATABASE_URL is required (postgres://user:pass@host:5432/db)".into());
            String::new()
        });
        if !database_url.is_empty() && !is_postgres_url(&database_url) {
            errors.push("DATABASE_URL must start with postgres:// or postgresql://".into());
        }
        let migration_database_url = get("MIGRATION_DATABASE_URL");
        if migration_database_url.as_deref().is_some_and(|url| !is_postgres_url(url)) {
            errors.push("MIGRATION_DATABASE_URL must start with postgres:// or postgresql://".into());
        }

        let key_id = get("ENCRYPTION_KEY_ID").unwrap_or_else(|| "k1".into());
        if !valid_key_id(&key_id) {
            errors.push("ENCRYPTION_KEY_ID must be 1-16 characters of [a-z0-9_-]".into());
        }
        let encryption_key = match get("ENCRYPTION_KEY") {
            None => {
                errors.push("ENCRYPTION_KEY is required: base64 of 32 random bytes (openssl rand -base64 32)".into());
                KeyMaterial { id: key_id.clone(), key: [0; 32] }
            }
            Some(raw) => match decode_key(&raw) {
                Some(key) => KeyMaterial { id: key_id.clone(), key },
                None => {
                    errors.push("ENCRYPTION_KEY must be base64 of exactly 32 bytes".into());
                    KeyMaterial { id: key_id.clone(), key: [0; 32] }
                }
            },
        };

        let mut previous_encryption_keys = Vec::new();
        if let Some(raw) = get("ENCRYPTION_PREVIOUS_KEYS") {
            for (index, entry) in raw.split(',').map(str::trim).filter(|e| !e.is_empty()).enumerate() {
                let parsed = entry
                    .split_once(':')
                    .filter(|(id, _)| valid_key_id(id) && *id != key_id)
                    .and_then(|(id, key)| decode_key(key).map(|key| KeyMaterial { id: id.to_owned(), key }));
                match parsed {
                    Some(material) => previous_encryption_keys.push(material),
                    None => errors.push(format!(
                        "ENCRYPTION_PREVIOUS_KEYS entry #{} must be `<key_id>:<base64 32 bytes>` with an id different from ENCRYPTION_KEY_ID",
                        index + 1
                    )),
                }
            }
        }

        let bind_addr = match get("BIND_ADDR").unwrap_or_else(|| "0.0.0.0:8080".into()).parse() {
            Ok(addr) => addr,
            Err(_) => {
                errors.push("BIND_ADDR must be host:port, e.g. 0.0.0.0:8080".into());
                SocketAddr::from(([0, 0, 0, 0], 8080))
            }
        };

        let mut allowed_origins = Vec::new();
        if let Some(raw) = get("ALLOWED_ORIGINS") {
            for origin in raw.split(',').map(str::trim).filter(|o| !o.is_empty()) {
                match normalize_origin(origin) {
                    Some(o) => allowed_origins.push(o),
                    None => errors.push(format!(
                        "ALLOWED_ORIGINS entry `{origin}` must be an origin like https://app.example.com (scheme://host[:port], no path)"
                    )),
                }
            }
        }

        let public_dashboard_url = match get("PUBLIC_DASHBOARD_URL") {
            Some(url) => {
                let trimmed = url.trim_end_matches('/').to_owned();
                if origin_of(&trimmed).is_none() {
                    errors.push("PUBLIC_DASHBOARD_URL must be an absolute http(s) URL".into());
                }
                trimmed
            }
            None => match allowed_origins.first() {
                Some(first) => first.clone(),
                None => {
                    errors.push(
                        "PUBLIC_DASHBOARD_URL is required when ALLOWED_ORIGINS is empty (used for invitation links)"
                            .into(),
                    );
                    String::new()
                }
            },
        };

        let console_upstreams = match get("CONSOLE_UPSTREAMS") {
            Some(raw) => parse_upstreams(&raw, "CONSOLE_UPSTREAMS", "10.90.0.1:8080", &mut errors),
            None => Vec::new(),
        };
        if !console_upstreams.is_empty() && !public_dashboard_url.starts_with("https://") {
            errors.push("CONSOLE_UPSTREAMS needs an https:// PUBLIC_DASHBOARD_URL (its host is published)".into());
        }

        let public_edge_port = parse_num(get("PUBLIC_EDGE_PORT"), 443, 1..=65535, "PUBLIC_EDGE_PORT", &mut errors);

        let cookie_secure = parse_bool(get("COOKIE_SECURE"), true, "COOKIE_SECURE", &mut errors);
        let access_log = parse_bool(get("ACCESS_LOG"), true, "ACCESS_LOG", &mut errors);

        let setup_token = get("SETUP_TOKEN");
        if let Some(token) = &setup_token
            && !(16..=128).contains(&token.len())
        {
            errors.push("SETUP_TOKEN must be 16-128 characters".into());
        }

        let log_format = match get("LOG_FORMAT").as_deref() {
            None | Some("json") => LogFormat::Json,
            Some("pretty") => LogFormat::Pretty,
            Some(_) => {
                errors.push("LOG_FORMAT must be `json` or `pretty`".into());
                LogFormat::Json
            }
        };
        let log_level = get("LOG_LEVEL").or_else(|| get("RUST_LOG")).unwrap_or_else(|| "info".into());

        let db_max_connections = parse_num(get("DB_MAX_CONNECTIONS"), 5, 1..=500, "DB_MAX_CONNECTIONS", &mut errors);
        let db_connection_lifetime = Duration::from_secs(parse_num(
            get("DB_CONNECTION_LIFETIME_SECS"),
            1800,
            60..=86_400,
            "DB_CONNECTION_LIFETIME_SECS",
            &mut errors,
        ));
        let request_timeout_secs =
            parse_num(get("REQUEST_TIMEOUT_SECS"), 30, 1..=300, "REQUEST_TIMEOUT_SECS", &mut errors);
        let password_hash_concurrency = parse_num(
            get("PASSWORD_HASH_CONCURRENCY"),
            default_hash_concurrency(),
            1..=64,
            "PASSWORD_HASH_CONCURRENCY",
            &mut errors,
        );
        let max_in_flight = parse_num(get("API_MAX_IN_FLIGHT"), 1024, 1..=100_000, "API_MAX_IN_FLIGHT", &mut errors);

        let dashboard_dir = get("DASHBOARD_DIR").map(PathBuf::from);
        if let Some(dir) = &dashboard_dir {
            if !dir.join("index.html").is_file() {
                errors.push(format!("DASHBOARD_DIR {} must contain index.html", dir.display()));
            } else if let Err(error) = crate::http::spa::HeaderRules::load(dir) {
                errors.push(format!("DASHBOARD_DIR {error}"));
            }
        }

        let mut trusted_proxies = Vec::new();
        if let Some(raw) = get("TRUSTED_PROXIES") {
            for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                match IpNet::parse(entry) {
                    Some(net) => trusted_proxies.push(net),
                    None => errors.push(format!("TRUSTED_PROXIES entry `{entry}` must be an IP or CIDR")),
                }
            }
        }

        let outbound_allow: Vec<String> = get("OUTBOUND_ALLOW_HOSTS")
            .map(|raw| raw.split(',').map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()).collect())
            .unwrap_or_default();
        for entry in &outbound_allow {
            let ok = entry.len() <= 260
                && entry.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
            if !ok {
                errors.push(format!("OUTBOUND_ALLOW_HOSTS entry `{entry}` must be host or host:port"));
            }
        }

        let vercel_api_url = get("VERCEL_API_URL").unwrap_or_else(|| "https://api.vercel.com".into());
        if !(vercel_api_url.starts_with("https://") || vercel_api_url.starts_with("http://"))
            || vercel_api_url.parse::<url::Url>().is_err()
        {
            errors.push("VERCEL_API_URL must be an http(s) URL".into());
        }

        let apps_catalog_url = get("APPS_CATALOG_URL").unwrap_or_else(|| crate::apps::catalogue::NEWEST.into());
        let apps_catalog_url = (apps_catalog_url != "off").then_some(apps_catalog_url);
        if apps_catalog_url.as_ref().is_some_and(|url| !crate::outbound::accepts(&outbound_allow, url)) {
            errors.push("APPS_CATALOG_URL must be an https URL, or off".into());
        }

        let release = get("OXARIUM_RELEASE").unwrap_or_else(|| env!("CARGO_PKG_VERSION").into());
        let releases_url = get("RELEASES_URL").unwrap_or_else(|| crate::releases::RELEASES.into());
        let releases_url = (releases_url != "off").then(|| releases_url.trim_end_matches('/').to_owned());
        if releases_url.as_ref().is_some_and(|url| !crate::outbound::accepts(&outbound_allow, url)) {
            errors.push("RELEASES_URL must be an https URL, or off".into());
        }
        let upgrades = crate::releases::Upgrades::read(&get);

        let totp_issuer = get("TOTP_ISSUER").unwrap_or_else(|| "Oxarium".into());
        if totp_issuer.len() > 64 || totp_issuer.contains(':') {
            errors.push("TOTP_ISSUER must be at most 64 characters and must not contain ':'".into());
        }
        let require_mfa = parse_bool(get("REQUIRE_MFA"), true, "REQUIRE_MFA", &mut errors);

        let fleet = parse_fleet(&get, bind_addr, &mut errors);
        let databases = parse_databases(&get, &mut errors);
        let compute = parse_compute(&get, &mut errors);
        let auth = parse_auth(&get, &mut errors);
        // A Data API instance runs on the bridge and reaches only the addresses of its egress
        // list: the control plane's `data` listener must be an IPv4 address it can reach.
        if databases.data_image.is_some() && !fleet.data_addr.is_some_and(DataAddr::instances_reach) {
            errors.push(
                "DATA_IMAGE needs DATA_ADDR on an IPv4 address instances reach (not loopback), e.g. :8444".into(),
            );
        }
        // `<slug>.<AUTH_DOMAIN>` and `<ref>.<APPS_DOMAIN>` must never be the
        // same name: a workspace named like a project's ref would get that
        // project's API host, or an app's default hostname.
        if auth.domain.is_some() && auth.domain == compute.apps_domain {
            errors.push("AUTH_DOMAIN and APPS_DOMAIN must be different domains".into());
        }
        let billing = crate::billing::config::parse(&get, &mut errors);
        let platform = crate::platform::parse_config(&get, &mut errors);
        let telegram = crate::alerts::telegram::parse(&get, &mut errors);
        let operator_telegram = crate::platform::notify::parse(&get, &mut errors);
        let instance_mail = crate::platform::mail_quota::parse(&get, &mut errors);
        let status = crate::status::parse(&get, &mut errors);
        let console = parse_console(&get, &mut errors);
        // One switch: everything of the hosted cloud follows OXARIUM_EDITION=cloud (off by default).
        if platform.enabled && !console.cloud() {
            errors.push("PLATFORM_BILLING=on needs OXARIUM_EDITION=cloud".into());
        }
        let analytics_v2 = crate::analytics::forward::parse(&get, &mut errors);
        let analytics_embedded = analytics_v2.is_none() && crate::analytics::embedded::enabled(&get);
        if auth.configured() && [bind_addr.port(), fleet.bind_addr.port()].contains(&auth.bind_addr.port()) {
            errors.push("AUTH_BIND_ADDR must use a port of its own (not BIND_ADDR's or AGENT_BIND_ADDR's)".into());
        }

        if !errors.is_empty() {
            return Err(ConfigError(errors));
        }

        Ok(Self {
            database_url,
            migration_database_url,
            db_max_connections,
            db_connection_lifetime,
            encryption_key,
            previous_encryption_keys,
            bind_addr,
            allowed_origins,
            public_dashboard_url,
            console_upstreams,
            public_edge_port,
            cookie_secure,
            setup_token,
            log_format,
            log_level,
            access_log,
            dashboard_dir,
            trusted_proxies,
            outbound_allow,
            vercel_api_url,
            apps_catalog_url,
            release,
            // The hosted cloud is upgraded by whoever runs it, not by a click.
            releases_url: releases_url.filter(|_| console.edition == Edition::SelfHost),
            upgrades,
            request_timeout: Duration::from_secs(request_timeout_secs),
            max_in_flight,
            password_hash_concurrency,
            totp_issuer,
            require_mfa,
            fleet,
            databases,
            compute,
            auth,
            billing,
            platform,
            telegram,
            operator_telegram,
            instance_mail,
            status,
            console,
            analytics_v2,
            analytics_embedded,
            settings_env: read.into_inner(),
            settings_applied: Vec::new(),
            former: Vec::new(),
        })
    }

    /// The instance settings groups the environment sets (read-only to the settings API). A storage
    /// on this server is none of them: a bucket set later takes over from it.
    pub fn settings_env_groups(&self) -> Vec<&'static str> {
        let garage = self.garage_here();
        crate::service::instance_settings::groups_set_in(|var| {
            self.settings_env.contains_key(var) && !(garage && var.starts_with("BACKUP_S3_"))
        })
    }

    /// The storage that was set up on this server, in use or not: its own, with its root secret,
    /// or the Garage of an older installer.
    pub fn server_storage(&self) -> Option<(BackupStorage, Option<Root>)> {
        let get = |name: &str| self.settings_env.get(name).cloned();
        match own_storage(&get, &mut Vec::new()) {
            Some((own, root)) => Some((own, Some(root))),
            None if self.garage_here() => Some((backup_storage(&get, &mut Vec::new())?, None)),
            None => None,
        }
    }

    /// The same, once a stored bucket has taken over from it.
    pub fn storage_left(&self) -> Option<BackupStorage> {
        let now = self.databases.backup.as_ref()?;
        self.server_storage().map(|(here, _)| here).filter(|here| here.endpoint != now.endpoint)
    }

    /// Whether the storage in use is the one on this server: only its own machines reach it.
    pub fn storage_is_here(&self) -> bool {
        self.databases.backup.is_some() && self.server_storage().is_some() && self.storage_left().is_none()
    }

    /// Whether `BACKUP_S3_*` name the Garage that `oxarium-install --local-s3` set up on this
    /// server: its region and its bucket, on the instances' gateway.
    fn garage_here(&self) -> bool {
        let var = |name: &str| self.settings_env.get(name).map(|v| v.trim());
        let host = var("BACKUP_S3_ENDPOINT")
            .and_then(|url| url.strip_prefix("http://"))
            .and_then(|at| at.split(':').next()?.parse::<Ipv4Addr>().ok());
        var("BACKUP_S3_REGION") == Some("garage")
            && var("BACKUP_S3_BUCKET") == Some(BUCKET)
            && host.is_some_and(|host| self.fleet.instance_cidr.contains(host))
    }

    /// Origins accepted by the CSRF check: the CORS allowlist plus the
    /// dashboard's own origin (same-origin deployments).
    pub fn csrf_origins(&self) -> Vec<String> {
        let mut origins = self.allowed_origins.clone();
        if let Some(own) = origin_of(&self.public_dashboard_url)
            && !origins.contains(&own)
        {
            origins.push(own);
        }
        origins
    }

    pub fn cookie_name(&self) -> &'static str {
        if self.cookie_secure { "__Host-sid" } else { "sid" }
    }

    /// `https://<host>` for a host the HTTP router serves (an app, a custom
    /// domain, a sign-in host), with `:<PUBLIC_EDGE_PORT>` when that is not
    /// 443 (self-host.md "The edge's public port").
    pub fn edge_url(&self, host: &str) -> String {
        edge_url(self.public_edge_port, host)
    }

    /// The dashboard host the HTTP router publishes (self-host.md): the host
    /// of `PUBLIC_DASHBOARD_URL`, when `CONSOLE_UPSTREAMS` is set.
    pub fn console_host(&self) -> Option<String> {
        if self.console_upstreams.is_empty() {
            return None;
        }
        let rest = self.public_dashboard_url.strip_prefix("https://")?;
        let authority = rest.split(['/', '?', '#']).next()?;
        let host = authority.rsplit_once(':').map_or(authority, |(host, _)| host);
        (!host.is_empty()).then(|| host.to_ascii_lowercase())
    }
}

/// [`Config::edge_url`] for code that holds only the port.
pub fn edge_url(port: u16, host: &str) -> String {
    if port == 443 { format!("https://{host}") } else { format!("https://{host}:{port}") }
}

fn is_postgres_url(url: &str) -> bool {
    url.starts_with("postgres://") || url.starts_with("postgresql://")
}

/// `DATA_ADDR`: where the data listener answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataAddr {
    /// `host:port`, as given.
    At(SocketAddr),
    /// `:port`: the overlay address of the node on this machine (a self-hosted server). It is not a
    /// constant: a server that was restored elsewhere is a new node with an address of its own. For
    /// a control plane of one process; several replicas name the address they share.
    OwnNode(u16),
}

impl DataAddr {
    fn port(self) -> u16 {
        match self {
            Self::At(addr) => addr.port(),
            Self::OwnNode(port) => port,
        }
    }

    /// Whether an instance on the bridge may reach it: IPv4, and not this machine's loopback.
    fn instances_reach(self) -> bool {
        match self {
            Self::At(SocketAddr::V4(addr)) => !addr.ip().is_loopback(),
            Self::At(SocketAddr::V6(_)) => false,
            Self::OwnNode(_) => true,
        }
    }
}

/// Never a wildcard: the listener belongs on the overlay, not on every address of the machine.
fn parse_data_addr(raw: Option<String>, taken: &[u16], errors: &mut Vec<String>) -> Option<DataAddr> {
    let raw = raw.map(|r| r.trim().to_owned()).filter(|r| !r.is_empty())?;
    let addr = match raw.strip_prefix(':') {
        Some(port) => port.parse::<u16>().ok().map(DataAddr::OwnNode),
        None => raw.parse::<SocketAddr>().ok().map(DataAddr::At),
    };
    let Some(addr) = addr.filter(|a| a.port() != 0) else {
        errors.push("DATA_ADDR must be host:port or :port (this server's overlay address), e.g. :8444".into());
        return None;
    };
    if matches!(addr, DataAddr::At(addr) if addr.ip().is_unspecified()) {
        errors.push("DATA_ADDR must name one address (on the overlay), not 0.0.0.0 or ::".into());
    }
    if taken.contains(&addr.port()) {
        errors.push("DATA_ADDR must use a port of its own (not BIND_ADDR's or AGENT_BIND_ADDR's)".into());
    }
    Some(addr)
}

fn parse_fleet(get: &impl Fn(&str) -> Option<String>, api_bind: SocketAddr, errors: &mut Vec<String>) -> FleetConfig {
    let bind_addr = match get("AGENT_BIND_ADDR").unwrap_or_else(|| "0.0.0.0:8443".into()).parse::<SocketAddr>() {
        Ok(addr) => addr,
        Err(_) => {
            errors.push("AGENT_BIND_ADDR must be host:port, e.g. 0.0.0.0:8443".into());
            SocketAddr::from(([0, 0, 0, 0], 8443))
        }
    };
    if bind_addr.port() != 0 && bind_addr.port() == api_bind.port() {
        errors.push("AGENT_BIND_ADDR must use a different port than BIND_ADDR".into());
    }

    let mut public_hosts = Vec::new();
    let raw_hosts = get("AGENT_PUBLIC_HOSTS").unwrap_or_else(|| "localhost,127.0.0.1".into());
    for entry in raw_hosts.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        match AgentHost::parse(entry) {
            Some(host) if !public_hosts.contains(&host) => public_hosts.push(host),
            Some(_) => {}
            None => errors.push(format!("AGENT_PUBLIC_HOSTS entry `{entry}` must be a DNS name or an IP address")),
        }
    }
    if public_hosts.is_empty() {
        errors.push("AGENT_PUBLIC_HOSTS must list at least one DNS name or IP address".into());
    } else if public_hosts.len() > 32 {
        errors.push("AGENT_PUBLIC_HOSTS may list at most 32 names".into());
    }

    let public_url = match get("AGENT_PUBLIC_URL") {
        Some(url) => {
            let url = url.trim_end_matches('/').to_owned();
            match agent_url_host(&url) {
                Some(host) if public_hosts.iter().any(|h| h.matches(&host)) => {}
                Some(host) => errors.push(format!(
                    "AGENT_PUBLIC_URL host `{host}` must be listed in AGENT_PUBLIC_HOSTS (the agent verifies it against the server certificate)"
                )),
                None => errors.push("AGENT_PUBLIC_URL must look like https://host[:port] (no path)".into()),
            }
            url
        }
        None => match public_hosts.first() {
            Some(host) if bind_addr.port() == 443 => format!("https://{host}"),
            Some(host) => format!("https://{host}:{}", bind_addr.port()),
            None => String::new(),
        },
    };

    let mut cidr = |name: &str, default: &str| -> Ipv4Cidr {
        let raw = get(name).unwrap_or_else(|| default.into());
        Ipv4Cidr::parse(&raw).unwrap_or_else(|| {
            errors.push(format!("{name} must be an IPv4 network in CIDR notation, e.g. {default}"));
            Ipv4Cidr::parse(default).unwrap_or(Ipv4Cidr::ZERO)
        })
    };
    let overlay_cidr = cidr("FLEET_OVERLAY_CIDR", "10.90.0.0/16");
    let instance_cidr = cidr("FLEET_INSTANCE_CIDR", "10.96.0.0/12");
    if overlay_cidr.prefix() > 30 {
        errors.push("FLEET_OVERLAY_CIDR must be /30 or larger".into());
    }
    if instance_cidr.prefix() > 23 {
        errors.push("FLEET_INSTANCE_CIDR must be /23 or larger (one /24 per node)".into());
    }
    if overlay_cidr.overlaps(&instance_cidr) {
        errors.push("FLEET_OVERLAY_CIDR and FLEET_INSTANCE_CIDR must not overlap".into());
    }

    let data_addr = parse_data_addr(get("DATA_ADDR"), &[api_bind.port(), bind_addr.port()], errors);

    let join_rate_per_minute =
        parse_num(get("AGENT_JOIN_RATE_PER_MINUTE"), 30, 1..=100_000, "AGENT_JOIN_RATE_PER_MINUTE", errors);
    let max_connections =
        parse_num(get("AGENT_MAX_CONNECTIONS"), 10_000, 16..=1_000_000, "AGENT_MAX_CONNECTIONS", errors);
    let max_in_flight = parse_num(get("AGENT_MAX_IN_FLIGHT"), 128, 1..=100_000, "AGENT_MAX_IN_FLIGHT", errors);
    let autoscale = crate::fleet::autoscale::parse_config(get, errors);

    FleetConfig {
        bind_addr,
        public_hosts,
        public_url,
        overlay_cidr,
        instance_cidr,
        data_addr,
        join_rate_per_minute,
        max_connections,
        max_in_flight,
        autoscale,
    }
}

fn is_image_ref(image: &str) -> bool {
    !image.is_empty() && image.len() <= 512 && !image.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// `BACKUP_S3_PREFIX` without its outer slashes: empty, or at most 200
/// characters of segments of `[A-Za-z0-9._-]` (no empty, `.` or `..` one).
fn is_key_prefix(p: &str) -> bool {
    p.is_empty()
        || (p.len() <= 200
            && p.split('/').all(|seg| {
                !seg.is_empty()
                    && seg != "."
                    && seg != ".."
                    && seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            }))
}

fn is_bucket_name(name: &str) -> bool {
    (3..=63).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && name.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
}

/// `http(s)://host[:port]` without path, query or credentials.
fn is_endpoint_url(url: &str) -> bool {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"));
    rest.is_some_and(|r| !r.is_empty() && !r.contains(['/', '?', '#', '@', ' ']))
}

/// The backup storage (`BACKUP_S3_*`), also on its own: `platform-open` reads a platform backup
/// before there is a configuration to restore.
pub fn backup_storage(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> Option<BackupStorage> {
    let s3 = |name: &str| get(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    let endpoint = s3("BACKUP_S3_ENDPOINT");
    let bucket = s3("BACKUP_S3_BUCKET");
    let access_key_id = s3("BACKUP_S3_ACCESS_KEY_ID");
    let secret_access_key = s3("BACKUP_S3_SECRET_ACCESS_KEY");
    let any = endpoint.is_some() || bucket.is_some() || access_key_id.is_some() || secret_access_key.is_some();
    let force_path_style = parse_bool(get("BACKUP_S3_FORCE_PATH_STYLE"), true, "BACKUP_S3_FORCE_PATH_STYLE", errors);
    let region = s3("BACKUP_S3_REGION").unwrap_or_else(|| "us-east-1".to_owned());
    let key_prefix = s3("BACKUP_S3_PREFIX").map(|p| p.trim_matches('/').to_owned()).unwrap_or_default();
    if any {
        let mut ok = true;
        match endpoint.as_deref() {
            Some(url) if is_endpoint_url(url) => {}
            Some(_) => {
                errors.push("BACKUP_S3_ENDPOINT must look like http(s)://host[:port] (no path)".into());
                ok = false;
            }
            None => {
                errors.push("BACKUP_S3_ENDPOINT is required when backup storage is configured".into());
                ok = false;
            }
        }
        match bucket.as_deref() {
            Some(b) if is_bucket_name(b) => {}
            _ => {
                errors.push("BACKUP_S3_BUCKET must be a bucket name (3-63 characters of [a-z0-9.-])".into());
                ok = false;
            }
        }
        if access_key_id.is_none() || secret_access_key.is_none() {
            errors.push("BACKUP_S3_ACCESS_KEY_ID and BACKUP_S3_SECRET_ACCESS_KEY are required with BACKUP_S3_*".into());
            ok = false;
        }
        if region.len() > 64 || !region.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            errors.push("BACKUP_S3_REGION must be a region name such as us-east-1".into());
            ok = false;
        }
        if !is_key_prefix(&key_prefix) {
            errors.push("BACKUP_S3_PREFIX must be path segments of [A-Za-z0-9._-] such as dev/alice/".into());
            ok = false;
        }
        ok.then(|| BackupStorage {
            endpoint: endpoint.unwrap_or_default().trim_end_matches('/').to_owned(),
            region,
            bucket: bucket.unwrap_or_default(),
            access_key_id: access_key_id.unwrap_or_default(),
            secret_access_key: secret_access_key.unwrap_or_default(),
            force_path_style,
            prefix: if key_prefix.is_empty() { String::new() } else { format!("{key_prefix}/") },
        })
    } else {
        None
    }
}

/// The server's own storage (`oxarium-backend storage`): where it listens
/// (`STORAGE_LOCAL_ENDPOINT`) and the secret its keys are derived from (`STORAGE_ROOT_SECRET`). Not
/// `BACKUP_S3_*`: those in the environment would make `oxa settings storage` read-only.
fn own_storage(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> Option<(BackupStorage, Root)> {
    let text = |name: &str| get(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    let endpoint = text("STORAGE_LOCAL_ENDPOINT")?;
    if !is_endpoint_url(&endpoint) {
        errors.push("STORAGE_LOCAL_ENDPOINT must look like http://host:port (no path)".into());
        return None;
    }
    let Some(root) = text("STORAGE_ROOT_SECRET").and_then(|v| Root::from_hex(&v)) else {
        errors.push("STORAGE_ROOT_SECRET must be 64 hex digits (with STORAGE_LOCAL_ENDPOINT)".into());
        return None;
    };
    let storage = BackupStorage {
        endpoint,
        region: "local".to_owned(),
        bucket: BUCKET.to_owned(),
        access_key_id: CONTROL_ID.to_owned(),
        secret_access_key: root.secret_for(CONTROL_ID),
        force_path_style: true,
        prefix: String::new(),
    };
    Some((storage, root))
}

fn parse_databases(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> DatabaseConfig {
    let image = |name: &str, errors: &mut Vec<String>| match get(name).map(|v| v.trim().to_owned()) {
        None => None,
        Some(v) if v.is_empty() => None,
        Some(v) if is_image_ref(&v) => Some(v),
        Some(_) => {
            errors.push(format!("{name} must be an image reference (registry/name:tag[@sha256:...])"));
            None
        }
    };
    let postgres_image = image("POSTGRES_IMAGE", errors);
    let router_image = image("ROUTER_IMAGE", errors);
    let data_image = image("DATA_IMAGE", errors);
    let router_replicas = parse_num(get("ROUTER_REPLICAS"), 1, 0..=100, "ROUTER_REPLICAS", errors);
    let router_memory_mb = parse_num(get("ROUTER_MEMORY_MB"), 256, 64..=16384, "ROUTER_MEMORY_MB", errors);
    let router_control_port = parse_num(get("ROUTER_CONTROL_PORT"), 7432, 1..=65535, "ROUTER_CONTROL_PORT", errors);
    let router_control_addr = match get("ROUTER_CONTROL_ADDR").map(|v| v.trim().to_owned()) {
        None => None,
        Some(v) if v.is_empty() => None,
        Some(v) => match v.parse::<IpAddr>() {
            Ok(ip) if !ip.is_unspecified() => Some(ip),
            _ => {
                errors.push("ROUTER_CONTROL_ADDR must be an IP address (e.g. 127.0.0.1)".into());
                None
            }
        },
    };

    let bucket = backup_storage(get, errors);
    // A bucket wins, whichever was set first: `oxa settings storage` moves a server off its own.
    let (backup, storage_root) = match bucket {
        Some(bucket) => (Some(bucket), None),
        None => own_storage(get, errors).unzip(),
    };

    const MIB: i64 = 1024 * 1024;
    let tier = |prefix: &str,
                cpu: i64,
                memory_mib: i64,
                quota_mib: i64,
                sleep: Option<i32>,
                errors: &mut Vec<String>| {
        let cpu_millis =
            parse_num(get(&format!("{prefix}_CPU_MILLIS")), cpu, 10..=64_000, &format!("{prefix}_CPU_MILLIS"), errors);
        let memory = parse_num(
            get(&format!("{prefix}_MEMORY_MB")),
            memory_mib,
            128..=32_768,
            &format!("{prefix}_MEMORY_MB"),
            errors,
        );
        let quota = parse_num(
            get(&format!("{prefix}_QUOTA_MB")),
            quota_mib,
            64..=16_777_216,
            &format!("{prefix}_QUOTA_MB"),
            errors,
        );
        let sleep_after_s = match get(&format!("{prefix}_SLEEP_AFTER_S")).as_deref().map(str::trim) {
            None => sleep,
            Some("" | "never") => None,
            Some(raw) => match raw.parse::<i32>() {
                Ok(v) if (60..=86_400).contains(&v) => Some(v),
                _ => {
                    errors.push(format!("{prefix}_SLEEP_AFTER_S must be `never` or a number between 60 and 86400"));
                    sleep
                }
            },
        };
        TierDefaults { cpu_millis, memory_bytes: memory * MIB, quota_bytes: quota * MIB, sleep_after_s }
    };
    let free = tier("DB_FREE", 250, 256, 1024, Some(3600), errors);
    let paid = tier("DB_PAID", 1000, 1024, 10 * 1024, None, errors);

    let migration_lock = MigrationLock {
        timeout_ms: parse_num(
            get("DB_MIGRATION_LOCK_TIMEOUT_MS"),
            2000,
            50..=60_000,
            "DB_MIGRATION_LOCK_TIMEOUT_MS",
            errors,
        ),
        retries: parse_num(get("DB_MIGRATION_LOCK_RETRIES"), 5, 0..=10, "DB_MIGRATION_LOCK_RETRIES", errors),
        backoff_ms: parse_num(
            get("DB_MIGRATION_LOCK_BACKOFF_MS"),
            1000,
            0..=60_000,
            "DB_MIGRATION_LOCK_BACKOFF_MS",
            errors,
        ),
    };

    let reap = Reap {
        unused_days: parse_num(get("DB_REAP_UNUSED_DAYS"), 14, 0..=365, "DB_REAP_UNUSED_DAYS", errors),
        idle_days: parse_num(get("DB_REAP_IDLE_DAYS"), 60, 1..=3650, "DB_REAP_IDLE_DAYS", errors),
        grace_days: parse_num(get("DB_REAP_GRACE_DAYS"), 7, 1..=90, "DB_REAP_GRACE_DAYS", errors),
    };

    DatabaseConfig {
        postgres_image,
        router_image,
        data_image,
        router_replicas,
        router_memory_mb,
        router_control_port,
        router_control_addr,
        backup,
        storage_root,
        free,
        paid,
        migration_lock,
        reap,
    }
}

/// Host of `https://host[:port]` (no path, query, credentials).
/// A DNS name of at least two labels (`apps.example.com`), lower case.
pub fn is_domain_name(name: &str) -> bool {
    name.len() <= 190
        && name.split('.').count() >= 2
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn parse_compute(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> ComputeConfig {
    let text = |name: &str| get(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    let apps_domain = match text("APPS_DOMAIN").map(|d| d.to_ascii_lowercase()) {
        Some(domain) if is_domain_name(&domain) => Some(domain),
        Some(_) => {
            errors.push("APPS_DOMAIN must be a DNS name such as apps.example.com".into());
            None
        }
        None => None,
    };
    let registry_host = match text("REGISTRY_HOST").map(|h| h.to_ascii_lowercase()) {
        Some(host) if crate::compute::registry::is_registry_host(&host) => Some(host),
        Some(_) => {
            errors.push("REGISTRY_HOST must be host or host:port, such as registry.example.com".into());
            None
        }
        None => None,
    };
    let registry_internal = match text("REGISTRY_INTERNAL_URL") {
        None => None,
        Some(url) => match url.strip_prefix("http://").and_then(|a| a.trim_end_matches('/').parse::<SocketAddr>().ok())
        {
            Some(address) if address.ip().is_loopback() && registry_host.is_some() => Some(address),
            _ => {
                errors
                    .push("REGISTRY_INTERNAL_URL must be http://<loopback address>:<port>, with REGISTRY_HOST".into());
                None
            }
        },
    };
    let dns_resolver_url =
        text("DNS_RESOLVER_URL").unwrap_or_else(|| "https://cloudflare-dns.com/dns-query".to_owned());
    if !url::Url::parse(&dns_resolver_url).is_ok_and(|u| matches!(u.scheme(), "https" | "http") && u.host().is_some()) {
        errors.push("DNS_RESOLVER_URL must be an http(s) URL of a DNS-over-HTTPS JSON endpoint".into());
    }
    let acme_directory_url = text("ACME_DIRECTORY_URL");
    if let Some(url) = &acme_directory_url {
        // Plain http only to a listed stand-in: the outbound client refuses it elsewhere.
        let allow: Vec<String> = text("OUTBOUND_ALLOW_HOSTS")
            .map(|raw| raw.split(',').map(|e| e.trim().to_ascii_lowercase()).collect())
            .unwrap_or_default();
        if !crate::outbound::accepts(&allow, url) {
            errors.push(
                "ACME_DIRECTORY_URL must be the https URL of an ACME directory (http only for a host in \
                 OUTBOUND_ALLOW_HOSTS)"
                    .into(),
            );
        }
    }
    let acme_contact_email = text("ACME_CONTACT_EMAIL");
    if acme_contact_email.as_deref().is_some_and(|e| {
        e.split_once('@').is_none_or(|(local, domain)| {
            local.is_empty()
                || !domain.contains('.')
                || e.chars().any(|c| c.is_whitespace() || c.is_control() || c == ',')
        })
    }) {
        errors.push("ACME_CONTACT_EMAIL must be an email address".into());
    }
    let acme_ca_file = text("ACME_CA_FILE");
    let acme_hosts = parse_bool(get("ACME_HOSTS"), false, "ACME_HOSTS", errors);
    if acme_hosts && acme_directory_url.is_none() {
        errors.push("ACME_HOSTS needs ACME_DIRECTORY_URL".into());
    }
    let http_router_image = match text("HTTP_ROUTER_IMAGE") {
        Some(image) if is_image_ref(&image) => Some(image),
        Some(_) => {
            errors.push("HTTP_ROUTER_IMAGE must be an image reference (registry/name:tag[@sha256:...])".into());
            None
        }
        None => None,
    };
    let mut optional_image = |name: &str| match text(name) {
        Some(image) if is_image_ref(&image) => Some(image),
        Some(_) => {
            errors.push(format!("{name} must be an image reference (registry/name:tag[@sha256:...])"));
            None
        }
        None => None,
    };
    let base_url = |name: &str, default: &str, errors: &mut Vec<String>| {
        let value = text(name).unwrap_or_else(|| default.to_owned()).trim_end_matches('/').to_owned();
        if !url::Url::parse(&value).is_ok_and(|u| matches!(u.scheme(), "https" | "http") && u.host().is_some()) {
            errors.push(format!("{name} must be an http(s) URL"));
        }
        value
    };
    let builder_image = optional_image("BUILDER_IMAGE");
    let static_base_image = optional_image("STATIC_BASE_IMAGE");
    let sandbox_image = optional_image("SANDBOX_IMAGE");
    let http_router_replicas = parse_num(get("HTTP_ROUTER_REPLICAS"), 1, 0..=100, "HTTP_ROUTER_REPLICAS", errors);
    let http_router_memory_mb =
        parse_num(get("HTTP_ROUTER_MEMORY_MB"), 256, 64..=16384, "HTTP_ROUTER_MEMORY_MB", errors);
    let tls_cert_file = text("APPS_TLS_CERT_FILE");
    let tls_key_file = text("APPS_TLS_KEY_FILE");
    if tls_cert_file.is_some() != tls_key_file.is_some() {
        errors.push("APPS_TLS_CERT_FILE and APPS_TLS_KEY_FILE must be set together".into());
    }
    if tls_cert_file.is_some() && apps_domain.is_none() {
        errors.push("APPS_TLS_CERT_FILE needs APPS_DOMAIN".into());
    }
    let sandbox = match text("COMPUTE_SANDBOX").as_deref() {
        None | Some("gvisor") => Sandbox::Gvisor,
        Some("runc") => Sandbox::Runc,
        Some(_) => {
            errors.push("COMPUTE_SANDBOX must be gvisor or runc".into());
            Sandbox::Gvisor
        }
    };

    const MIB: i64 = 1024 * 1024;
    let mut num = |name: &str, default: i64, range: std::ops::RangeInclusive<i64>| {
        parse_num(get(name), default, range, name, errors)
    };
    let free_cpu = num("APP_FREE_CPU_MILLIS", 250, 50..=4000);
    let free_memory = num("APP_FREE_MEMORY_MB", 256, 32..=8192);
    let paid_cpu = num("APP_PAID_CPU_MILLIS", 500, 50..=4000);
    let paid_memory = num("APP_PAID_MEMORY_MB", 512, 32..=8192);
    let paid_max_cpu = num("APP_PAID_MAX_CPU_MILLIS", 4000, 50..=4000);
    let paid_max_memory = num("APP_PAID_MAX_MEMORY_MB", 8192, 32..=8192);
    let paid_max_replicas = num("APP_PAID_MAX_REPLICAS", 10, 1..=10);
    let static_cpu = num("APP_STATIC_CPU_MILLIS", 50, 50..=4000);
    let static_memory = num("APP_STATIC_MEMORY_MB", 32, 32..=8192);
    let mut sleep = |name: &str, default: Option<i32>| match get(name).as_deref().map(str::trim) {
        None => default,
        Some("" | "never") => None,
        Some(raw) => match raw.parse::<i32>() {
            Ok(v) if (60..=86_400).contains(&v) => Some(v),
            _ => {
                errors.push(format!("{name} must be `never` or a number between 60 and 86400"));
                default
            }
        },
    };
    let free_sleep = sleep("APP_FREE_SLEEP_AFTER_S", Some(1800));
    let paid_sleep = sleep("APP_PAID_SLEEP_AFTER_S", None);
    if paid_max_cpu < paid_cpu || paid_max_memory < paid_memory {
        errors.push("APP_PAID_MAX_CPU_MILLIS / APP_PAID_MAX_MEMORY_MB must not be below the paid defaults".into());
    }
    let build_on_system_node =
        text("BUILD_ON_SYSTEM_NODE").map(|v| parse_bool(Some(v), false, "BUILD_ON_SYSTEM_NODE", errors));
    let small = |v: i64| i32::try_from(v).unwrap_or(i32::MAX);
    let drain_s: u64 = parse_num(get("COMPUTE_DRAIN_S"), 30, 0..=300, "COMPUTE_DRAIN_S", errors);
    let release_timeout_s: u64 =
        parse_num(get("RELEASE_COMMAND_TIMEOUT_S"), 900, 1..=3600, "RELEASE_COMMAND_TIMEOUT_S", errors);

    ComputeConfig {
        apps_domain,
        registry_host,
        registry_internal,
        dns_resolver_url,
        acme_directory_url,
        acme_contact_email,
        acme_ca_file,
        acme_hosts,
        log_retention_days: parse_num(get("LOG_RETENTION_DAYS"), 7, 1..=365, "LOG_RETENTION_DAYS", errors),
        image_retention: parse_num(get("IMAGE_RETENTION"), 10, 1..=100, "IMAGE_RETENTION", errors),
        preview_limit: parse_num(get("PREVIEW_LIMIT"), 10, 0..=100, "PREVIEW_LIMIT", errors),
        http_router_image,
        http_router_replicas,
        http_router_memory_mb,
        tls_cert_file,
        tls_key_file,
        sandbox,
        free: AppTier {
            cpu_millis: small(free_cpu),
            memory_bytes: free_memory * MIB,
            max_cpu_millis: small(free_cpu),
            max_memory_bytes: free_memory * MIB,
            sleep_after_s: free_sleep,
            max_replicas: 1,
        },
        paid: AppTier {
            cpu_millis: small(paid_cpu),
            memory_bytes: paid_memory * MIB,
            max_cpu_millis: small(paid_max_cpu),
            max_memory_bytes: paid_max_memory * MIB,
            sleep_after_s: paid_sleep,
            max_replicas: small(paid_max_replicas),
        },
        static_cpu_millis: small(static_cpu),
        static_memory_bytes: static_memory * MIB,
        build_on_system_node,
        github_url: base_url("GITHUB_URL", "https://github.com", errors),
        github_api_url: base_url("GITHUB_API_URL", "https://api.github.com", errors),
        public_api_url: text("PUBLIC_API_URL").map(|u| u.trim_end_matches('/').to_owned()),
        builder_image,
        static_base_image,
        build_memory_mb: get("BUILD_MEMORY_MB")
            .filter(|v| !v.trim().is_empty())
            .map(|v| parse_num(Some(v), 384, 128..=65536, "BUILD_MEMORY_MB", errors)),
        build_cpu_millis: get("BUILD_CPU_MILLIS")
            .filter(|v| !v.trim().is_empty())
            .map(|v| parse_num(Some(v), 1000, 100..=64000, "BUILD_CPU_MILLIS", errors)),
        build_timeout: Duration::from_secs(parse_num(
            get("BUILD_TIMEOUT_S"),
            900,
            30..=86400,
            "BUILD_TIMEOUT_S",
            errors,
        )),
        build_rate_per_hour: parse_num(get("BUILD_RATE_PER_HOUR"), 10, 1..=10000, "BUILD_RATE_PER_HOUR", errors),
        sandbox_image,
        sandboxes_memory_mb: get("SANDBOXES_MEMORY_MB").filter(|v| !v.trim().is_empty()).map(|v| {
            let mb = parse_num(Some(v), 0, 0..=*CEILING_MB.end(), "SANDBOXES_MEMORY_MB", errors);
            if (1..*CEILING_MB.start()).contains(&mb) {
                let least = CEILING_MB.start();
                errors.push(format!("SANDBOXES_MEMORY_MB must be 0, for no sandboxes, or at least {least}"));
            }
            mb
        }),
        drain: Duration::from_secs(drain_s),
        release_command_timeout: Duration::from_secs(release_timeout_s),
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SmtpSettings {
    pub host: String,
    pub port: u16,
    pub tls: SmtpTls,
    pub username: Option<String>,
    pub password: Option<String>,
    /// A workspace's own server, named by a user: every address the host
    /// resolves to must be public (outbound.rs rule). The instance's relay,
    /// set by the operator, may be private (a local relay or catcher).
    pub public_only: bool,
}

impl SmtpSettings {
    /// The instance's sender under `MAIL_DIR`: messages are written to files,
    /// so no server is ever contacted with these.
    pub fn unused() -> Self {
        Self {
            host: "mail-dir.invalid".into(),
            port: 25,
            tls: SmtpTls::None,
            username: None,
            password: None,
            public_only: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmtpTls {
    /// TLS from the first byte (port 465).
    Implicit,
    /// STARTTLS is required before anything else is sent.
    StartTls,
    /// No TLS: a local catcher such as Mailpit.
    None,
}

impl fmt::Debug for SmtpSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpSettings")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("public_only", &self.public_only)
            .finish()
    }
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The instance's default sender (auth.md "Email"):
/// `smtp://[user:pass@]host[:587]` (STARTTLS), `smtps://[user:pass@]host[:465]`
/// (implicit TLS), `smtp://host:1025?tls=none` (no TLS: a local catcher).
pub fn parse_mail_url(raw: &str) -> Option<SmtpSettings> {
    let parsed = url::Url::parse(raw).ok()?;
    let host = parsed.host_str()?.trim_matches(['[', ']']).to_ascii_lowercase();
    let query = parsed.query().unwrap_or("");
    let tls = match (parsed.scheme(), query) {
        ("smtps", "") => SmtpTls::Implicit,
        ("smtp", "") => SmtpTls::StartTls,
        ("smtp", "tls=none") => SmtpTls::None,
        _ => return None,
    };
    if host.is_empty() || !matches!(parsed.path(), "" | "/") || parsed.fragment().is_some() {
        return None;
    }
    let username = if parsed.username().is_empty() { None } else { Some(percent_decode(parsed.username())?) };
    let password = match parsed.password() {
        Some(p) => Some(percent_decode(p)?),
        None => None,
    };
    let port = parsed.port().unwrap_or(if tls == SmtpTls::Implicit { 465 } else { 587 });
    Some(SmtpSettings { host, port, tls, username, password, public_only: false })
}

/// End-user sign-in (auth.md). On when `AUTH_DOMAIN` is set and databases
/// and compute are available.
#[derive(Clone, Debug)]
pub struct AuthConfig {
    /// Sign-in hosts are `<workspace slug>.<AUTH_DOMAIN>`.
    pub domain: Option<String>,
    /// The auth runtime's listener (plain HTTP behind the HTTP router).
    pub bind_addr: SocketAddr,
    /// The instance's sender; `None`: only workspaces with their own sender send mail.
    pub mail: Option<SmtpSettings>,
    pub mail_from: Option<String>,
    /// `MAIL_CAPTURE=on` (development, tests): messages are recorded in
    /// memory instead of sent.
    pub mail_capture: bool,
    /// `MAIL_DIR` (development, tests, a demo): every message is written as an
    /// `.eml` file into this directory instead of sent; the instance then has
    /// a sender without SMTP (`mail` holds [`SmtpSettings::unused`]).
    pub mail_dir: Option<std::path::PathBuf>,
    /// Where the HTTP routers reach the auth runtime (the platform service's
    /// upstreams): `AUTH_UPSTREAMS`, else the listener's address, with
    /// `127.0.0.1` for an unspecified one (routers on the same host).
    pub upstreams: Vec<SocketAddr>,
    /// The operator's wildcard certificate for `*.<AUTH_DOMAIN>`.
    pub tls_cert_file: Option<String>,
    pub tls_key_file: Option<String>,
    /// `AUTH_GOOGLE_ISSUER`: where Google sign-in finds its provider
    /// (discovery under it); `None` is Google. Dev and tests only.
    pub google_issuer: Option<String>,
    /// `AUTH_PROVIDER_ORIGIN`: the sign-in presets' URLs move under it
    /// (`https://host/path` → `<origin>/host/path`), for a stub of all of
    /// them. Dev and tests only; custom records are not moved.
    pub provider_origin: Option<String>,
    /// `AUTH_REQUESTS_PER_SECOND`, `AUTH_MAILS_PER_MINUTE`,
    /// `AUTH_MAILS_PER_DAY` as set; `None`: the edition's default
    /// ([`AuthConfig::requests_per_second`] and the others). `0`: no number.
    pub requests_per_second_set: Option<u32>,
    pub mails_per_minute_set: Option<u32>,
    pub mails_per_day_set: Option<u32>,
}

impl AuthConfig {
    pub fn configured(&self) -> bool {
        self.domain.is_some()
    }

    /// Sign-in and server API requests of a workspace per second (auth.md
    /// "Limits"): 200 in the cloud, no rate (`0`) on a self-hosted server.
    pub fn requests_per_second(&self, cloud: bool) -> u32 {
        self.requests_per_second_set.unwrap_or(if cloud { 200 } else { 0 })
    }

    /// Mails of a workspace through the instance's sender per minute: 100,
    /// 300 on a self-hosted server.
    pub fn mails_per_minute(&self, cloud: bool) -> u32 {
        self.mails_per_minute_set.unwrap_or(if cloud { 100 } else { 300 })
    }

    /// The same per day: 2 000, no number (`0`) on a self-hosted server,
    /// whose sender is the operator's own.
    pub fn mails_per_day(&self, cloud: bool) -> u32 {
        self.mails_per_day_set.unwrap_or(if cloud { 2_000 } else { 0 })
    }
}

/// `Name <address>` or a bare address, one line.
pub fn is_mail_from(value: &str) -> bool {
    let address = match value.rsplit_once('<') {
        Some((name, rest)) => {
            let Some(address) = rest.strip_suffix('>') else { return false };
            if name.contains(['<', '>', '"', '\\']) {
                return false;
            }
            address
        }
        None => value,
    };
    value.len() <= 200
        && !value.chars().any(char::is_control)
        && address.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && local.len() <= 64
                && local.bytes().all(|b| b.is_ascii_alphanumeric() || b"._%+-".contains(&b))
                && is_domain_name(&domain.to_ascii_lowercase())
        })
}

fn parse_auth(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> AuthConfig {
    let domain = match get("AUTH_DOMAIN").map(|d| d.to_ascii_lowercase()) {
        Some(domain) if is_domain_name(&domain) => Some(domain),
        Some(_) => {
            errors.push("AUTH_DOMAIN must be a DNS name such as auth.example.com".into());
            None
        }
        None => None,
    };
    let bind_addr = match get("AUTH_BIND_ADDR").unwrap_or_else(|| "0.0.0.0:8081".into()).parse() {
        Ok(addr) => addr,
        Err(_) => {
            errors.push("AUTH_BIND_ADDR must be an address such as 0.0.0.0:8081".into());
            SocketAddr::from(([0, 0, 0, 0], 8081))
        }
    };
    let mail_dir = get("MAIL_DIR").map(std::path::PathBuf::from);
    if mail_dir.as_ref().is_some_and(|dir| !dir.is_absolute()) {
        errors.push("MAIL_DIR must be an absolute path such as /var/lib/oxarium/mail".into());
    }
    let mail = match get("MAIL_SMTP_URL") {
        Some(raw) => match parse_mail_url(&raw) {
            Some(transport) => Some(transport),
            None => {
                errors.push(
                    "MAIL_SMTP_URL must be smtp://[user:pass@]host[:port] (STARTTLS), smtps://… (implicit TLS) \
                     or smtp://host:port?tls=none"
                        .into(),
                );
                None
            }
        },
        None => None,
    };
    let mail_from = match get("MAIL_FROM") {
        Some(from) if is_mail_from(&from) => Some(from),
        Some(_) => {
            errors.push("MAIL_FROM must be an address such as `Oxarium <login@example.com>`".into());
            None
        }
        None => None,
    };
    // With MAIL_DIR the directory is the instance's sender, SMTP or not.
    let mail = mail.or_else(|| mail_dir.as_ref().map(|_| SmtpSettings::unused()));
    if mail.is_some() && mail_from.is_none() {
        errors.push("MAIL_FROM is required with MAIL_SMTP_URL or MAIL_DIR".into());
    }
    let upstreams = match get("AUTH_UPSTREAMS") {
        Some(raw) => parse_upstreams(&raw, "AUTH_UPSTREAMS", "10.90.0.1:8081", errors),
        None if bind_addr.ip().is_unspecified() => vec![SocketAddr::from(([127, 0, 0, 1], bind_addr.port()))],
        None => vec![bind_addr],
    };
    let tls_cert_file = get("AUTH_TLS_CERT_FILE");
    let tls_key_file = get("AUTH_TLS_KEY_FILE");
    if tls_cert_file.is_some() != tls_key_file.is_some() {
        errors.push("AUTH_TLS_CERT_FILE and AUTH_TLS_KEY_FILE must be set together".into());
    }
    if tls_cert_file.is_some() && domain.is_none() {
        errors.push("AUTH_TLS_CERT_FILE needs AUTH_DOMAIN".into());
    }
    let mail_capture = match get("MAIL_CAPTURE").as_deref() {
        None | Some("off") => false,
        Some("on") => true,
        Some(_) => {
            errors.push("MAIL_CAPTURE must be on or off".into());
            false
        }
    };
    let google_issuer = match get("AUTH_GOOGLE_ISSUER") {
        Some(raw) => match url::Url::parse(&raw) {
            Ok(u) if matches!(u.scheme(), "https" | "http") && u.host_str().is_some() && u.query().is_none() => {
                Some(raw.trim_end_matches('/').to_owned())
            }
            _ => {
                errors.push("AUTH_GOOGLE_ISSUER must be an http(s) URL such as https://accounts.google.com".into());
                None
            }
        },
        None => None,
    };
    let provider_origin = match get("AUTH_PROVIDER_ORIGIN") {
        Some(raw) => match url::Url::parse(&raw) {
            Ok(u) if matches!(u.scheme(), "https" | "http") && u.host_str().is_some() && u.path() == "/" => {
                Some(raw.trim_end_matches('/').to_owned())
            }
            _ => {
                errors.push("AUTH_PROVIDER_ORIGIN must be an origin such as http://127.0.0.1:8090".into());
                None
            }
        },
        None => None,
    };
    let mut set = |name: &str| get(name).map(|raw| parse_num(Some(raw), 0u32, 0..=1_000_000, name, errors));
    let requests_per_second_set = set("AUTH_REQUESTS_PER_SECOND");
    let mails_per_minute_set = set("AUTH_MAILS_PER_MINUTE");
    let mails_per_day_set = set("AUTH_MAILS_PER_DAY");
    AuthConfig {
        requests_per_second_set,
        mails_per_minute_set,
        mails_per_day_set,
        domain,
        bind_addr,
        mail,
        mail_from,
        mail_capture,
        mail_dir,
        upstreams,
        tls_cert_file,
        tls_key_file,
        google_issuer,
        provider_origin,
    }
}

/// `OXARIUM_EDITION`: the hosted Oxarium (`cloud`) or a self-hosted
/// instance (`self_host`, the default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edition {
    SelfHost,
    Cloud,
}

impl Edition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SelfHost => "self_host",
            Self::Cloud => "cloud",
        }
    }
}

/// An OAuth client of the console (`GITHUB_OAUTH_*`, `GOOGLE_OAUTH_*`).
#[derive(Clone)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_secret: String,
}

impl fmt::Debug for OAuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthClient").field("client_id", &self.client_id).field("client_secret", &"<redacted>").finish()
    }
}

/// How console accounts sign in (auth.md "Console accounts in the cloud
/// edition"). GitHub's endpoints are `GITHUB_URL` / `GITHUB_API_URL`;
/// Google's come from `AUTH_GOOGLE_ISSUER`'s discovery.
#[derive(Clone, Debug)]
pub struct ConsoleSignIn {
    pub edition: Edition,
    pub github: Option<OAuthClient>,
    pub google: Option<OAuthClient>,
    /// `CONSOLE_SIGNUPS=open`: a first sign-in may create an account without an invitation
    /// (default `invite_only`, auth.md "Who may sign up").
    pub open_signups: bool,
}

impl ConsoleSignIn {
    pub fn cloud(&self) -> bool {
        self.edition == Edition::Cloud
    }
}

fn parse_console(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> ConsoleSignIn {
    let edition = match get("OXARIUM_EDITION").as_deref() {
        None | Some("self_host") => Edition::SelfHost,
        Some("cloud") => Edition::Cloud,
        Some(_) => {
            errors.push("OXARIUM_EDITION must be `cloud` or `self_host`".into());
            Edition::SelfHost
        }
    };
    let mut client = |prefix: &str| match (get(&format!("{prefix}_CLIENT_ID")), get(&format!("{prefix}_CLIENT_SECRET")))
    {
        (Some(client_id), Some(client_secret)) => {
            let ok = |v: &str| v.len() <= 512 && !v.chars().any(|c| c.is_control() || c.is_whitespace());
            if !ok(&client_id) || !ok(&client_secret) {
                errors.push(format!("{prefix}_CLIENT_ID and {prefix}_CLIENT_SECRET must be single tokens"));
                return None;
            }
            Some(OAuthClient { client_id, client_secret })
        }
        (None, None) => None,
        _ => {
            errors.push(format!("{prefix}_CLIENT_ID and {prefix}_CLIENT_SECRET must be set together"));
            None
        }
    };
    let github = client("GITHUB_OAUTH");
    let google = client("GOOGLE_OAUTH");
    let open_signups = match get("CONSOLE_SIGNUPS").as_deref() {
        None | Some("invite_only") => false,
        Some("open") => true,
        Some(_) => {
            errors.push("CONSOLE_SIGNUPS must be `invite_only` or `open`".into());
            false
        }
    };
    ConsoleSignIn { edition, github, google, open_signups }
}

fn agent_url_host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
        return None;
    }
    let host = if let Some(stripped) = rest.strip_prefix('[') {
        let (ip, after) = stripped.split_once(']')?;
        if !(after.is_empty() || after.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok())) {
            return None;
        }
        ip.to_owned()
    } else {
        match rest.split_once(':') {
            Some((host, port)) if port.parse::<u16>().is_ok() => host.to_owned(),
            Some(_) => return None,
            None => rest.to_owned(),
        }
    };
    Some(host)
}

fn valid_key_id(id: &str) -> bool {
    (1..=16).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn decode_key(raw: &str) -> Option<[u8; 32]> {
    BASE64.decode(raw.as_bytes()).ok().and_then(|bytes| bytes.try_into().ok())
}

/// A comma-separated list of 1-16 `ip:port` addresses (not `0.0.0.0`).
fn parse_upstreams(raw: &str, var: &str, example: &str, errors: &mut Vec<String>) -> Vec<SocketAddr> {
    let parsed: Option<Vec<SocketAddr>> =
        raw.split(',').map(str::trim).filter(|a| !a.is_empty()).map(|a| a.parse().ok()).collect();
    match parsed {
        Some(list) if !list.is_empty() && list.len() <= 16 && list.iter().all(|a| !a.ip().is_unspecified()) => list,
        _ => {
            errors.push(format!("{var} must be a list of up to 16 addresses such as {example}"));
            Vec::new()
        }
    }
}

fn parse_bool(value: Option<String>, default: bool, name: &str, errors: &mut Vec<String>) -> bool {
    match value.as_deref().map(str::to_ascii_lowercase).as_deref() {
        None => default,
        Some("true" | "1" | "yes") => true,
        Some("false" | "0" | "no") => false,
        Some(_) => {
            errors.push(format!("{name} must be true or false"));
            default
        }
    }
}

/// One hash at a time per CPU core the process may use (cgroup quota
/// included), at most 4 by default: each hash holds ~7 MiB while it runs.
fn default_hash_concurrency() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get).clamp(1, 4)
}

fn parse_num<T>(
    value: Option<String>,
    default: T,
    range: std::ops::RangeInclusive<T>,
    name: &str,
    errors: &mut Vec<String>,
) -> T
where
    T: std::str::FromStr + PartialOrd + Copy + fmt::Display,
{
    match value {
        None => default,
        Some(raw) => match raw.parse::<T>() {
            Ok(v) if range.contains(&v) => v,
            _ => {
                errors.push(format!("{name} must be a number between {} and {}", range.start(), range.end()));
                default
            }
        },
    }
}

/// Normalises `scheme://host[:port]` (lowercase, no trailing slash, no path).
pub fn normalize_origin(raw: &str) -> Option<String> {
    let raw = raw.strip_suffix('/').unwrap_or(raw);
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
        return None;
    }
    Some(format!("{scheme}://{}", rest.to_ascii_lowercase()))
}

/// Origin (`scheme://authority`) of an absolute http(s) URL.
pub fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    normalize_origin(&format!("{scheme}://{authority}"))
}

/// Parses the port of `BIND_ADDR` for the `healthcheck` subcommand.
pub fn healthcheck_target() -> SocketAddr {
    let bind = std::env::var("BIND_ADDR").ok();
    let addr: SocketAddr =
        bind.as_deref().and_then(|b| b.trim().parse().ok()).unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 8080)));
    let ip = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::from([127, 0, 0, 1]),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]),
        other => other,
    };
    SocketAddr::new(ip, addr.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_prefixes() {
        for ok in ["", "dev", "dev/alice", "a.b_c-1/x"] {
            assert!(is_key_prefix(ok), "{ok}");
        }
        for bad in ["dev//x", "../x", "dev/./x", "dev x", "dév", &"a".repeat(201)] {
            assert!(!is_key_prefix(bad), "{bad}");
        }
    }
    use std::collections::HashMap;

    fn config(vars: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let map: HashMap<String, String> = vars.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Config::from_lookup(|k| map.get(k).cloned())
    }

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn the_acme_directory_is_https_unless_its_host_is_allowed() {
        let acme_error = |vars: &[(&str, &str)]| {
            let mut all = vec![("DATABASE_URL", "postgres://u:p@localhost/db"), ("ENCRYPTION_KEY", KEY)];
            all.extend_from_slice(vars);
            config(&all).err().is_some_and(|e| e.0.iter().any(|m| m.contains("ACME_DIRECTORY_URL")))
        };
        assert!(!acme_error(&[("ACME_DIRECTORY_URL", "https://acme-v02.api.letsencrypt.org/directory")]));
        assert!(acme_error(&[("ACME_DIRECTORY_URL", "http://ca.example/dir")]));
        assert!(!acme_error(&[
            ("ACME_DIRECTORY_URL", "http://pebble:14000/dir"),
            ("OUTBOUND_ALLOW_HOSTS", "pebble:14000")
        ]));
        assert!(acme_error(&[("ACME_DIRECTORY_URL", "ftp://ca.example/dir")]));
    }

    #[test]
    fn the_catalogue_of_apps_has_an_address_or_is_off() {
        let read = |vars: &[(&str, &str)]| {
            let mut all = vec![
                ("DATABASE_URL", "postgres://u:p@localhost/db"),
                ("ENCRYPTION_KEY", KEY),
                ("ALLOWED_ORIGINS", "https://c.example"),
            ];
            all.extend_from_slice(vars);
            config(&all).map(|config| config.apps_catalog_url).map_err(|e| e.0)
        };
        assert_eq!(read(&[]).unwrap().as_deref(), Some(crate::apps::catalogue::NEWEST));
        assert_eq!(read(&[("APPS_CATALOG_URL", "off")]).unwrap(), None);
        let own = [("APPS_CATALOG_URL", "http://apps.test:8000/catalog.tar.gz")];
        assert!(read(&own).unwrap_err().iter().any(|e| e.contains("APPS_CATALOG_URL")));
        assert!(read(&[own[0], ("OUTBOUND_ALLOW_HOSTS", "apps.test:8000")]).unwrap().is_some());
    }

    #[test]
    fn the_releases_have_an_address_or_are_off() {
        let read = |vars: &[(&str, &str)]| {
            let mut all = vec![
                ("DATABASE_URL", "postgres://u:p@localhost/db"),
                ("ENCRYPTION_KEY", KEY),
                ("ALLOWED_ORIGINS", "https://c.example"),
            ];
            all.extend_from_slice(vars);
            config(&all).map(|config| config.releases_url).map_err(|e| e.0)
        };
        assert_eq!(read(&[]).unwrap().as_deref(), Some(crate::releases::RELEASES));
        assert_eq!(read(&[("RELEASES_URL", "off")]).unwrap(), None);
        let own = ("RELEASES_URL", "http://fake.test:8000/releases/");
        assert!(read(&[own]).unwrap_err().iter().any(|e| e.contains("RELEASES_URL")));
        let allowed = read(&[own, ("OUTBOUND_ALLOW_HOSTS", "fake.test:8000")]).unwrap();
        assert_eq!(allowed.as_deref(), Some("http://fake.test:8000/releases"));
    }

    #[test]
    fn console_edition_and_oauth_clients() {
        let base = [
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", KEY),
            ("ALLOWED_ORIGINS", "https://c.example"),
        ];
        let Ok(plain) = config(&base) else { panic!("minimal config") };
        assert_eq!(plain.console.edition, Edition::SelfHost);
        assert!(plain.console.github.is_none() && plain.console.google.is_none());
        let mut vars = base.to_vec();
        vars.extend([
            ("OXARIUM_EDITION", "cloud"),
            ("GITHUB_OAUTH_CLIENT_ID", "gh-id"),
            ("GITHUB_OAUTH_CLIENT_SECRET", "gh-secret-value"),
        ]);
        let Ok(cloud) = config(&vars) else { panic!("cloud config") };
        assert!(cloud.console.cloud());
        assert_eq!(cloud.console.github.as_ref().map(|c| c.client_id.as_str()), Some("gh-id"));
        let shown = format!("{cloud:?}");
        assert!(shown.contains("gh-id") && !shown.contains("gh-secret-value"), "{shown}");
        let mut bad = base.to_vec();
        bad.extend([("OXARIUM_EDITION", "saas"), ("GOOGLE_OAUTH_CLIENT_ID", "only-id")]);
        let errors = config(&bad).err().map(|e| e.0).unwrap_or_default();
        assert!(errors.iter().any(|e| e.contains("OXARIUM_EDITION")));
        assert!(errors.iter().any(|e| e.contains("GOOGLE_OAUTH_CLIENT_SECRET")));
    }

    #[test]
    fn requires_database_url_and_key() {
        let err = config(&[]).err().map(|e| e.0).unwrap_or_default();
        assert!(err.iter().any(|e| e.contains("DATABASE_URL")));
        assert!(err.iter().any(|e| e.contains("ENCRYPTION_KEY")));
    }

    #[test]
    fn valid_minimal_config() {
        let cfg = config(&[
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", KEY),
            ("ALLOWED_ORIGINS", "http://localhost:5180/, HTTP://127.0.0.1:5180"),
            ("COOKIE_SECURE", "false"),
        ]);
        let cfg = match cfg {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(cfg.allowed_origins, vec!["http://localhost:5180", "http://127.0.0.1:5180"]);
        assert_eq!(cfg.public_dashboard_url, "http://localhost:5180");
        assert_eq!(cfg.cookie_name(), "sid");
        assert_eq!(cfg.encryption_key.id, "k1");
    }

    #[test]
    fn console_upstreams_publish_the_dashboard_host() {
        let base = [("DATABASE_URL", "postgres://u:p@localhost/db"), ("ENCRYPTION_KEY", KEY)];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut vars = base.to_vec();
            vars.extend_from_slice(extra);
            config(&vars)
        };
        let cfg = match with(&[
            ("PUBLIC_DASHBOARD_URL", "https://Console.example.com:443/"),
            ("CONSOLE_UPSTREAMS", "127.0.0.1:8080"),
        ]) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(cfg.console_host().as_deref(), Some("console.example.com"));
        assert_eq!(cfg.console_upstreams, vec![SocketAddr::from(([127, 0, 0, 1], 8080))]);
        assert_eq!(cfg.edge_url("web-x.apps.example.com"), "https://web-x.apps.example.com");
        let plain = match with(&[("PUBLIC_DASHBOARD_URL", "https://console.example.com")]) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(plain.console_host(), None);
        for bad in [
            [("PUBLIC_DASHBOARD_URL", "http://console.example.com"), ("CONSOLE_UPSTREAMS", "127.0.0.1:8080")],
            [("PUBLIC_DASHBOARD_URL", "https://console.example.com"), ("CONSOLE_UPSTREAMS", "0.0.0.0:8080")],
        ] {
            let err = with(&bad).err().map(|e| e.to_string()).unwrap_or_default();
            assert!(err.contains("CONSOLE_UPSTREAMS"), "{err}");
        }
    }

    #[test]
    fn edge_urls_carry_a_forwarded_port() {
        let base = [
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", KEY),
            ("PUBLIC_DASHBOARD_URL", "https://console.example.com:5190"),
        ];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut vars = base.to_vec();
            vars.extend_from_slice(extra);
            config(&vars)
        };
        let cfg = match with(&[("PUBLIC_EDGE_PORT", "5191")]) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(cfg.edge_url("acme.auth.example.com"), "https://acme.auth.example.com:5191");
        assert!(with(&[("PUBLIC_EDGE_PORT", "0")]).is_err());
        assert!(with(&[("PUBLIC_EDGE_PORT", "https")]).is_err());
    }

    /// compose.yaml passes these through as `${VAR:-}`: empty must mean unset.
    #[test]
    fn empty_pass_through_variables_are_unset() {
        let mut vars = vec![
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", KEY),
            ("PUBLIC_DASHBOARD_URL", "https://console.example.com"),
        ];
        for name in [
            "PUBLIC_EDGE_PORT",
            "AUTH_DOMAIN",
            "AUTH_UPSTREAMS",
            "AUTH_TLS_CERT_FILE",
            "AUTH_TLS_KEY_FILE",
            "MAIL_SMTP_URL",
            "MAIL_FROM",
            "MAIL_DIR",
            "MAIL_CAPTURE",
            "LEDGER",
            "TELEGRAM_BOT_TOKEN",
            "TELEGRAM_BOT_TOKEN_FILE",
            "TELEGRAM_CHAT_ID",
            "INSTANCE_MAIL_PER_HOUR",
            "TELEGRAM_BOT_USERNAME",
            "TELEGRAM_WEBHOOK_SECRET",
            "TELEGRAM_API_URL",
            "STATUS_S3_BUCKET",
            "STATUS_S3_PREFIX",
        ] {
            vars.push((name, ""));
        }
        let cfg = match config(&vars) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(cfg.public_edge_port, 443);
        assert!(cfg.auth.domain.is_none() && cfg.auth.mail.is_none() && cfg.auth.mail_dir.is_none());
        assert!(!cfg.auth.mail_capture && !cfg.billing.ledger);
        assert!(cfg.telegram.is_none() && cfg.status.bucket.is_none());
    }

    #[test]
    fn rejects_bad_values() {
        let err = config(&[
            ("DATABASE_URL", "mysql://x"),
            ("ENCRYPTION_KEY", "c2hvcnQ="),
            ("ALLOWED_ORIGINS", "https://ok.example, https://bad.example/path"),
            ("COOKIE_SECURE", "maybe"),
            ("SETUP_TOKEN", "short"),
            ("DB_MAX_CONNECTIONS", "0"),
            ("DB_CONNECTION_LIFETIME_SECS", "5"),
        ])
        .err()
        .map(|e| e.0)
        .unwrap_or_default();
        assert_eq!(err.len(), 7, "{err:?}");
    }

    #[test]
    fn the_data_listener_is_on_an_address_or_on_this_servers_node() {
        let parse = |raw: Option<&str>| {
            let mut errors = Vec::new();
            (parse_data_addr(raw.map(str::to_owned), &[8080, 8443], &mut errors), errors.len())
        };
        assert_eq!(parse(None), (None, 0));
        assert_eq!(parse(Some(" ")), (None, 0));
        assert_eq!(parse(Some(":8444")), (Some(DataAddr::OwnNode(8444)), 0));
        let given = SocketAddr::from(([10, 1, 2, 3], 9000));
        assert_eq!(parse(Some("10.1.2.3:9000")), (Some(DataAddr::At(given)), 0));
        for bad in [":0", ":x", "8444", "10.1.2.3", "10.1.2.3:0", "0.0.0.0:8444", "[::]:8444", ":8443", "10.1.2.3:8080"]
        {
            assert_eq!(parse(Some(bad)).1, 1, "{bad}");
        }
    }

    #[test]
    fn the_data_image_needs_a_data_listener_instances_reach() {
        let base = [
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", KEY),
            ("COOKIE_SECURE", "false"),
            ("PUBLIC_DASHBOARD_URL", "http://localhost:5180"),
            ("DATA_IMAGE", "ghcr.io/example/oxa-data:0.1.0"),
        ];
        for (addr, ok) in [
            (None, false),
            (Some("127.0.0.1:8444"), false),
            (Some("[fd00::1]:8444"), false),
            (Some("10.90.0.1:8444"), true),
            (Some(":8444"), true),
        ] {
            let mut vars = base.to_vec();
            if let Some(addr) = addr {
                vars.push(("DATA_ADDR", addr));
            }
            let got = config(&vars);
            assert_eq!(got.is_ok(), ok, "{addr:?}: {:?}", got.as_ref().err().map(ToString::to_string));
            if let Ok(cfg) = got {
                assert_eq!(cfg.databases.data_image.as_deref(), Some("ghcr.io/example/oxa-data:0.1.0"));
            }
        }
    }

    #[test]
    fn fleet_settings() {
        let base =
            [("DATABASE_URL", "postgres://u:p@localhost/db"), ("ENCRYPTION_KEY", KEY), ("COOKIE_SECURE", "false")];
        let mut vars = base.to_vec();
        vars.push(("PUBLIC_DASHBOARD_URL", "http://localhost:5180"));
        let cfg = match config(&vars) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert!(cfg.require_mfa);
        assert_eq!(cfg.db_connection_lifetime, Duration::from_secs(1800));
        assert_eq!(cfg.fleet.public_url, "https://localhost:8443");
        assert_eq!(cfg.fleet.overlay_cidr.to_string(), "10.90.0.0/16");
        assert_eq!(cfg.fleet.instance_cidr.to_string(), "10.96.0.0/12");
        assert!(cfg.migration_database_url.is_none());

        vars.extend([
            ("AGENT_PUBLIC_HOSTS", "cp.example.com, 10.0.0.5, [::1]"),
            ("AGENT_PUBLIC_URL", "https://CP.example.com:8443/"),
            ("REQUIRE_MFA", "false"),
            ("MIGRATION_DATABASE_URL", "postgres://owner:p@localhost/db"),
        ]);
        let cfg = match config(&vars) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert!(!cfg.require_mfa);
        assert_eq!(cfg.fleet.public_url, "https://CP.example.com:8443");
        assert_eq!(cfg.fleet.public_hosts.len(), 3);

        let mut bad = base.to_vec();
        bad.extend([
            ("PUBLIC_DASHBOARD_URL", "http://localhost:5180"),
            ("AGENT_PUBLIC_HOSTS", "cp.example.com,bad_host!"),
            ("AGENT_PUBLIC_URL", "https://other.example.com"),
            ("FLEET_OVERLAY_CIDR", "10.96.0.0/16"),
            ("FLEET_INSTANCE_CIDR", "10.96.0.0/12"),
            ("AGENT_BIND_ADDR", "0.0.0.0:8080"),
            ("MIGRATION_DATABASE_URL", "mysql://x"),
        ]);
        let err = config(&bad).err().map(|e| e.0).unwrap_or_default();
        assert_eq!(err.len(), 5, "{err:?}");
        assert!(config(&[("FLEET_INSTANCE_CIDR", "10.96.0.0/24")]).is_err());
    }

    #[test]
    fn origin_helpers() {
        assert_eq!(origin_of("https://Dash.Example.com/app/").as_deref(), Some("https://dash.example.com"));
        assert_eq!(normalize_origin("null"), None);
        assert_eq!(normalize_origin("ftp://x"), None);
    }

    #[test]
    fn database_settings() {
        let base = [
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", KEY),
            ("COOKIE_SECURE", "false"),
            ("PUBLIC_DASHBOARD_URL", "http://localhost:5180"),
        ];
        let cfg = config(&base).unwrap_or_else(|e| panic!("{e}"));
        assert!(!cfg.databases.enabled());
        assert_eq!(cfg.databases.free.memory_bytes, 256 << 20);
        assert_eq!(cfg.databases.free.sleep_after_s, Some(3600));
        assert_eq!(cfg.databases.paid.sleep_after_s, None);
        assert_eq!(cfg.databases.router_control_port, 7432);
        assert_eq!(cfg.databases.router_control_addr, None, "the advertise address unless the installer says");
        assert_eq!(
            cfg.databases.migration_lock,
            MigrationLock { timeout_ms: 2000, retries: 5, backoff_ms: 1000 },
            "short lock waits, retried (#29)"
        );
        assert_eq!(
            cfg.databases.reap,
            Reap { unused_days: 14, idle_days: 60, grace_days: 7 },
            "unused free databases (#44)"
        );

        let mut full = base.to_vec();
        full.extend([
            ("POSTGRES_IMAGE", "registry.example/oxarium-postgres:18.1-1"),
            ("ROUTER_IMAGE", "registry.example/oxarium-router:0.3.0"),
        ]);
        let cfg = config(&full).unwrap_or_else(|e| panic!("{e}"));
        assert!(cfg.databases.enabled() && cfg.databases.backup.is_none(), "without a bucket: no backups, that is all");
        full.extend([
            ("BACKUP_S3_ENDPOINT", "http://oxarium-s3:8333"),
            ("BACKUP_S3_BUCKET", "oxarium-backups"),
            ("BACKUP_S3_ACCESS_KEY_ID", "AKIA"),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "secret"),
            ("DB_FREE_SLEEP_AFTER_S", "never"),
        ]);
        let cfg = config(&full).unwrap_or_else(|e| panic!("{e}"));
        assert!(cfg.databases.enabled() && cfg.databases.backup.is_some());
        assert_eq!(cfg.databases.free.sleep_after_s, None);
        assert!(!format!("{cfg:?}").contains("secret\""), "the S3 secret must not be printed");

        assert!(cfg.databases.storage_root.is_none(), "a bucket's keys are its own");

        // The server's own storage; a bucket, set later, wins over it.
        let secret = "07".repeat(32);
        let mut own = base.to_vec();
        own.extend([("STORAGE_LOCAL_ENDPOINT", "http://10.96.0.1:3900"), ("STORAGE_ROOT_SECRET", secret.as_str())]);
        let cfg = config(&own).unwrap_or_else(|e| panic!("{e}"));
        let backup = cfg.databases.backup.as_ref().unwrap_or_else(|| panic!("the server's own storage"));
        assert_eq!((backup.access_key_id.as_str(), backup.bucket.as_str()), ("oxarium-control", "oxarium-backups"));
        assert!(cfg.databases.storage_root.is_some() && !format!("{cfg:?}").contains(&backup.secret_access_key));
        assert!(!cfg.settings_env_groups().contains(&"storage"), "`oxa settings storage` stays open");
        own.extend(full.iter().filter(|(name, _)| name.starts_with("BACKUP_S3_")).copied());
        let cfg = config(&own).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cfg.databases.backup.map(|b| b.access_key_id).as_deref(), Some("AKIA"));
        assert!(cfg.databases.storage_root.is_none());
        for (endpoint, secret) in [("http://10.96.0.1:3900/x", secret.as_str()), ("http://10.96.0.1:3900", "07")] {
            let mut bad = base.to_vec();
            bad.extend([("STORAGE_LOCAL_ENDPOINT", endpoint), ("STORAGE_ROOT_SECRET", secret)]);
            let err = config(&bad).err().map(|e| e.0).unwrap_or_default();
            assert!(err.len() == 1 && err[0].contains("STORAGE_"), "{err:?}");
        }

        let mut bad = base.to_vec();
        bad.extend([
            ("POSTGRES_IMAGE", "has space"),
            ("BACKUP_S3_ENDPOINT", "ftp://x"),
            ("BACKUP_S3_BUCKET", "Bad_Bucket"),
            ("DB_PAID_MEMORY_MB", "1"),
            ("ROUTER_CONTROL_PORT", "0"),
        ]);
        let err = config(&bad).err().map(|e| e.0).unwrap_or_default();
        // image, endpoint, bucket, keys missing, memory, port
        assert_eq!(err.len(), 6, "{err:?}");

        let mut local = base.to_vec();
        local.push(("ROUTER_CONTROL_ADDR", "127.0.0.1"));
        let cfg = config(&local).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cfg.databases.router_control_addr, Some(IpAddr::from([127, 0, 0, 1])));
        for wrong in ["localhost", "127.0.0.1:7432", "0.0.0.0", "10.0.0.0/8"] {
            let mut bad = base.to_vec();
            bad.push(("ROUTER_CONTROL_ADDR", wrong));
            let err = config(&bad).err().map(|e| e.0).unwrap_or_default();
            assert!(err.len() == 1 && err[0].contains("ROUTER_CONTROL_ADDR"), "{wrong}: {err:?}");
        }
    }

    #[test]
    fn the_storage_on_the_server_gives_way_to_a_bucket() {
        const GATEWAY: &str = "http://10.96.0.1:3900";
        let with = |vars: &[(&str, &str)]| {
            let mut all = vec![
                ("DATABASE_URL", "postgres://u:p@localhost/db"),
                ("ENCRYPTION_KEY", KEY),
                ("PUBLIC_DASHBOARD_URL", "https://console.example.com"),
            ];
            all.extend_from_slice(vars);
            config(&all).unwrap_or_else(|e| panic!("{e}"))
        };
        // `Some(true)`: it is the server's own, with a root; `Some(false)`: Garage; `None`: a bucket.
        let check = |mut cfg: Config, server: Option<bool>, what: &str| {
            assert_eq!(cfg.server_storage().map(|(_, root)| root.is_some()), server, "{what}");
            assert_eq!(cfg.settings_env_groups().contains(&"storage"), server.is_none(), "{what}");
            assert!(cfg.storage_left().is_none(), "{what}: in use");
            assert_eq!(cfg.storage_is_here(), server.is_some(), "{what}");
            let Some(now) = cfg.databases.backup.as_mut() else { panic!("{what}: no storage") };
            now.endpoint = "https://s3.example.net".to_owned();
            let left = cfg.storage_left().map(|here| here.endpoint);
            assert_eq!(left.as_deref(), server.map(|_| GATEWAY), "{what}: a stored bucket took over");
            assert!(!cfg.storage_is_here(), "{what}: a stored bucket took over");
        };
        let root = "07".repeat(32);
        check(with(&[("STORAGE_LOCAL_ENDPOINT", GATEWAY), ("STORAGE_ROOT_SECRET", &root)]), Some(true), "own");
        // The installer's Garage is all three; somebody's own in their network differs in one.
        for (endpoint, region, bucket, server) in [
            (GATEWAY, "garage", "oxarium-backups", Some(false)),
            ("http://192.168.1.7:3900", "garage", "oxarium-backups", None),
            ("http://nas.lan:3900", "garage", "oxarium-backups", None),
            ("https://10.96.0.1:3900", "garage", "oxarium-backups", None),
            (GATEWAY, "home", "oxarium-backups", None),
            (GATEWAY, "garage", "backups", None),
        ] {
            let garage = with(&[
                ("BACKUP_S3_ENDPOINT", endpoint),
                ("BACKUP_S3_REGION", region),
                ("BACKUP_S3_BUCKET", bucket),
                ("BACKUP_S3_ACCESS_KEY_ID", "GK1"),
                ("BACKUP_S3_SECRET_ACCESS_KEY", "secret"),
            ]);
            check(garage, server, &format!("{endpoint} {region} {bucket}"));
        }
    }

    #[test]
    fn compute_settings() {
        let base = [
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", KEY),
            ("COOKIE_SECURE", "false"),
            ("PUBLIC_DASHBOARD_URL", "http://localhost:5180"),
        ];
        let cfg = config(&base).unwrap_or_else(|e| panic!("{e}"));
        assert!(!cfg.compute.enabled(), "off until APPS_DOMAIN and HTTP_ROUTER_IMAGE are set");
        assert_eq!(cfg.compute.sandbox, Sandbox::Gvisor);
        assert_eq!(cfg.compute.http_router_replicas, 1);
        assert_eq!((cfg.compute.http_router_memory_mb, cfg.databases.router_memory_mb), (256, 256));
        assert_eq!(cfg.compute.drain, Duration::from_secs(30));
        assert_eq!(cfg.compute.build_on_system_node, None);
        let free = &cfg.compute.free;
        assert_eq!((free.cpu_millis, free.memory_bytes, free.sleep_after_s), (250, 256 << 20, Some(1800)));
        assert_eq!((free.max_cpu_millis, free.max_memory_bytes, free.max_replicas), (250, 256 << 20, 1));
        let paid = &cfg.compute.paid;
        assert_eq!((paid.cpu_millis, paid.memory_bytes, paid.sleep_after_s), (500, 512 << 20, None));
        assert_eq!((paid.max_cpu_millis, paid.max_memory_bytes, paid.max_replicas), (4000, 8192 << 20, 10));
        assert_eq!((cfg.compute.static_cpu_millis, cfg.compute.static_memory_bytes), (50, 32 << 20));

        // What compose passes for settings the operator left out: empty
        // values are the defaults.
        let mut empty = base.to_vec();
        empty.extend(
            [
                "REGISTRY_HOST",
                "BUILDER_IMAGE",
                "STATIC_BASE_IMAGE",
                "BUILD_ON_SYSTEM_NODE",
                "BUILD_MEMORY_MB",
                "BUILD_CPU_MILLIS",
                "BUILD_TIMEOUT_S",
                "BUILD_RATE_PER_HOUR",
                "SANDBOXES_MEMORY_MB",
            ]
            .map(|name| (name, "")),
        );
        let cfg = config(&empty).unwrap_or_else(|e| panic!("{e}"));
        let c = &cfg.compute;
        assert!(c.registry_host.is_none() && c.builder_image.is_none() && c.static_base_image.is_none());
        assert!(c.build_memory_mb.is_none() && c.build_cpu_millis.is_none() && c.build_on_system_node.is_none());
        assert_eq!((c.build_timeout, c.build_rate_per_hour), (Duration::from_secs(900), 10));
        assert!(c.sandboxes_memory_mb.is_none());
        let sandboxes = |mb| {
            let mut told = base.to_vec();
            told.push(("SANDBOXES_MEMORY_MB", mb));
            config(&told).ok().map(|c| c.compute.sandboxes_memory_mb)
        };
        assert_eq!((sandboxes("0"), sandboxes("128")), (Some(Some(0)), Some(Some(128))));
        assert_eq!((sandboxes("127"), sandboxes("-1"), sandboxes("2000000")), (None, None, None));

        // One of the two is not enough.
        let mut half = base.to_vec();
        half.push(("APPS_DOMAIN", "Apps.Example.com"));
        let cfg = config(&half).unwrap_or_else(|e| panic!("{e}"));
        assert!(!cfg.compute.enabled());
        assert_eq!(cfg.compute.apps_domain.as_deref(), Some("apps.example.com"));

        let mut full = half.clone();
        full.extend([
            ("HTTP_ROUTER_IMAGE", "registry.example/oxarium-http-router:0.4.0"),
            ("HTTP_ROUTER_REPLICAS", "2"),
            ("COMPUTE_SANDBOX", "runc"),
            ("APP_FREE_SLEEP_AFTER_S", "never"),
            ("APP_PAID_MAX_REPLICAS", "4"),
            ("COMPUTE_DRAIN_S", "0"),
            ("BUILD_ON_SYSTEM_NODE", "true"),
            ("TRUSTED_PROXIES", "203.0.113.0/24, 198.51.100.7"),
        ]);
        let cfg = config(&full).unwrap_or_else(|e| panic!("{e}"));
        assert!(cfg.compute.enabled());
        assert_eq!(cfg.compute.sandbox, Sandbox::Runc);
        assert_eq!(cfg.compute.http_router_replicas, 2);
        assert_eq!(cfg.compute.free.sleep_after_s, None);
        assert_eq!(cfg.compute.paid.max_replicas, 4);
        assert_eq!(cfg.compute.drain, Duration::ZERO);
        assert_eq!(cfg.compute.build_on_system_node, Some(true));
        assert_eq!(cfg.trusted_proxies.len(), 2);

        let mut bad = base.to_vec();
        bad.extend([
            ("APPS_DOMAIN", "not a domain"),
            ("HTTP_ROUTER_IMAGE", "has space"),
            ("COMPUTE_SANDBOX", "kata"),
            ("APPS_TLS_CERT_FILE", "/etc/oxarium/apps.crt"),
            ("APP_PAID_MAX_CPU_MILLIS", "100"),
            ("APP_FREE_MEMORY_MB", "1"),
        ]);
        let err = config(&bad).err().map(|e| e.0).unwrap_or_default();
        // domain, image, sandbox, certificate without key, certificate without
        // domain, paid maximum below the paid default, free memory
        assert_eq!(err.len(), 7, "{err:?}");
    }

    /// `REGISTRY_INTERNAL_URL` (self-host.md "The registry on the server"):
    /// a loopback address over plain HTTP, and only beside `REGISTRY_HOST`.
    #[test]
    fn the_registry_on_the_server_is_reached_over_loopback() {
        let base = [
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", KEY),
            ("PUBLIC_DASHBOARD_URL", "https://console.example.com"),
        ];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut vars = base.to_vec();
            vars.extend_from_slice(extra);
            config(&vars)
        };
        let cfg = with(&[("REGISTRY_HOST", "console.example.com"), ("REGISTRY_INTERNAL_URL", "http://127.0.0.1:5050")])
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cfg.compute.registry_internal, Some("127.0.0.1:5050".parse().unwrap()));
        let cfg = with(&[("REGISTRY_HOST", "console.example.com"), ("REGISTRY_INTERNAL_URL", "http://[::1]:5050/")])
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cfg.compute.registry_internal, Some("[::1]:5050".parse().unwrap()));
        assert!(with(&[]).unwrap_or_else(|e| panic!("{e}")).compute.registry_internal.is_none());
        for bad in [
            "https://127.0.0.1:5050",
            "http://10.0.0.5:5050",
            "http://203.0.113.9:5050",
            "http://localhost:5050",
            "http://127.0.0.1",
            "http://127.0.0.1:5050/v2",
            "127.0.0.1:5050",
        ] {
            let err = with(&[("REGISTRY_HOST", "console.example.com"), ("REGISTRY_INTERNAL_URL", bad)]);
            let err = err.err().map(|e| e.0).unwrap_or_default();
            assert!(err.len() == 1 && err[0].contains("REGISTRY_INTERNAL_URL"), "{bad}: {err:?}");
        }
        let err = with(&[("REGISTRY_INTERNAL_URL", "http://127.0.0.1:5050")]).err().map(|e| e.0).unwrap_or_default();
        assert!(err.len() == 1 && err[0].contains("REGISTRY_INTERNAL_URL"), "without REGISTRY_HOST: {err:?}");
    }

    #[test]
    fn auth_settings() {
        let base = [
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", KEY),
            ("COOKIE_SECURE", "false"),
            ("ALLOWED_ORIGINS", "http://localhost:5180"),
        ];
        let cfg = config(&base).unwrap_or_else(|e| panic!("{e}"));
        assert!(!cfg.auth.configured() && !cfg.auth_enabled());
        assert_eq!(cfg.auth.bind_addr.port(), 8081);

        let mut ok = base.to_vec();
        ok.extend([
            ("AUTH_DOMAIN", "Auth.Example.Test"),
            ("AUTH_BIND_ADDR", "127.0.0.1:9081"),
            ("MAIL_SMTP_URL", "smtps://login%40x:p%3Ass@smtp.example.test"),
            ("MAIL_FROM", "Oxarium <login@example.test>"),
        ]);
        let cfg = config(&ok).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cfg.auth.domain.as_deref(), Some("auth.example.test"));
        // Databases and compute are not configured: auth is not usable.
        assert!(cfg.auth.configured() && !cfg.auth_enabled());
        let smtp = cfg.auth.mail.clone().unwrap_or_else(|| panic!("smtp"));
        assert_eq!((smtp.host.as_str(), smtp.port, smtp.tls), ("smtp.example.test", 465, SmtpTls::Implicit));
        assert_eq!((smtp.username.as_deref(), smtp.password.as_deref()), (Some("login@x"), Some("p:ss")));
        assert!(!format!("{:?}", cfg.auth).contains("p:ss"), "the SMTP password is not logged");
        assert_eq!(cfg.auth.mail_dir, None);

        // MAIL_DIR: the directory is the instance's sender, no SMTP needed; MAIL_FROM still is.
        let mut dir = base.to_vec();
        dir.extend([("AUTH_DOMAIN", "auth.example.test"), ("MAIL_DIR", "/var/lib/oxarium-mail")]);
        let err = config(&dir).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(err.contains("MAIL_FROM is required with MAIL_SMTP_URL or MAIL_DIR"), "{err}");
        dir.push(("MAIL_FROM", "Oxarium <login@example.test>"));
        let cfg = config(&dir).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cfg.auth.mail_dir.as_deref(), Some(std::path::Path::new("/var/lib/oxarium-mail")));
        assert!(cfg.auth.mail.is_some(), "the instance has a sender");
        dir.retain(|(k, _)| *k != "MAIL_DIR");
        dir.push(("MAIL_DIR", "mail"));
        let err = config(&dir).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(err.contains("MAIL_DIR must be an absolute path"), "{err}");

        // Sign-in hosts and the hosts of apps and projects never share a domain.
        let mut same = ok.clone();
        same.push(("APPS_DOMAIN", "auth.example.test"));
        let err = config(&same).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(err.contains("AUTH_DOMAIN and APPS_DOMAIN must be different domains"), "{err}");
        let mut apart = ok.clone();
        apart.push(("APPS_DOMAIN", "apps.example.test"));
        assert!(config(&apart).is_ok());

        assert_eq!(parse_mail_url("smtp://mail.test").map(|s| (s.port, s.tls)), Some((587, SmtpTls::StartTls)));
        assert_eq!(parse_mail_url("smtp://mail:1025?tls=none").map(|s| s.tls), Some(SmtpTls::None));
        for bad in ["http://mail.test", "smtp://mail.test/x", "smtps://mail.test?tls=none", "smtp://"] {
            assert!(parse_mail_url(bad).is_none(), "{bad}");
        }
        assert!(is_mail_from("login@example.test") && is_mail_from("Kopi <login@kopi.example>"));
        for bad in ["login", "a <b@c.d", "x\r\n<a@b.cd>", "<>@b.cd", "\"q\" <a@b.cd>"] {
            assert!(!is_mail_from(bad), "{bad}");
        }

        let mut bad = base.to_vec();
        bad.extend([
            ("AUTH_DOMAIN", "auth"),
            ("AUTH_BIND_ADDR", "nowhere"),
            ("MAIL_SMTP_URL", "smtp://mail.test"),
            ("MAIL_FROM", "not an address"),
        ]);
        let err = config(&bad).err().map(|e| e.0).unwrap_or_default();
        // domain, bind address, MAIL_FROM malformed (and therefore missing)
        assert_eq!(err.len(), 4, "{err:?}");
    }
}
