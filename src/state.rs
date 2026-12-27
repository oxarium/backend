//! Shared application state.

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use time::OffsetDateTime;

use crate::cache::TtlCache;
use crate::config::Config;
use crate::crypto::{Keyring, new_opaque_token};
use crate::error::AppResult;
use crate::fleet::Fleet;
use crate::password::PasswordService;
use crate::principal::{AccountPrincipal, TokenPrincipal};
use crate::ratelimit::RateLimits;
use crate::repo;

/// How long authentication lookups are cached on this instance.
pub const AUTH_CACHE_TTL: Duration = Duration::from_secs(5);
const AUTH_CACHE_CAPACITY: usize = 10_000;

#[derive(Clone, Debug)]
pub struct CachedSession {
    pub principal: AccountPrincipal,
    pub last_seen_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// First-run setup gate.
pub struct SetupGate {
    done: AtomicBool,
    token: Option<String>,
}

impl SetupGate {
    /// Reads the setup state; while no account exists, uses `SETUP_TOKEN` or
    /// generates a one-time token and logs it once.
    pub async fn initialize(db: &crate::pool::Db, configured: Option<&str>) -> AppResult<Self> {
        let done = repo::setup::is_done(db).await?;
        let token = match (done, configured) {
            (true, _) => None,
            (false, Some(token)) => {
                tracing::warn!("first-run setup required: use the SETUP_TOKEN from the environment");
                Some(token.to_owned())
            }
            (false, None) => {
                let token = new_opaque_token()?;
                tracing::warn!(
                    setup_token = %token,
                    "first-run setup required: enter this one-time setup token in the dashboard"
                );
                Some(token)
            }
        };
        Ok(Self { done: AtomicBool::new(done), token })
    }

    pub fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    pub fn mark_done(&self) {
        self.done.store(true, Ordering::Release);
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }
}

pub struct AppInner {
    pub db: crate::pool::Db,
    pub config: Config,
    pub csrf_origins: Vec<String>,
    pub keyring: Keyring,
    pub passwords: PasswordService,
    pub limits: RateLimits,
    pub sessions: TtlCache<[u8; 32], CachedSession>,
    pub tokens: TtlCache<[u8; 32], TokenPrincipal>,
    pub setup: SetupGate,
    pub fleet: Fleet,
    pub databases: crate::db::Databases,
    pub compute: crate::compute::Compute,
    /// Whether there is a GitHub App, cached: every page of the console asks (`GET /v1/meta`).
    pub github_app: TtlCache<(), bool>,
    /// End-user sign-in: caches of sign-in hosts, signing keys and clients.
    pub enduser: crate::enduser::EndUser,
    /// The webhook delivery worker's wake-up and attempt slots.
    pub webhooks: crate::webhooks::Webhooks,
    /// The wake-up of the worker that sends the workspaces' alerts.
    pub alerts: crate::alerts::queue::Queue,
    /// The import worker's wake-up (migration.md).
    pub imports: Arc<crate::imports::Imports>,
    /// The catalogue of apps while people look at it (apps.md).
    pub apps: crate::apps::Apps,
    /// Which projects have the Data API on, for its revocations (read again on a NOTIFY).
    pub data_on: crate::service::data_revocations::OnProjects,
    /// `GET /agent/v1/data/projects`: the newest generation heard of and the last snapshot built.
    pub data_snapshots: crate::service::data_snapshot::Snapshots,
    /// Ledger and Billing: what this replica caches.
    pub billing: crate::billing::Billing,
    /// `platform` connections to Workspace DBs (billing, ledger).
    pub wsdb: crate::wsdb::WsDb,
    /// The analytics ingest queue and its caches.
    pub analytics: crate::analytics::Analytics,
    /// Outgoing mail (sign-in codes, notices).
    pub mailer: crate::mailer::Mailer,
    /// Background work takes turns on `db` (`turns.rs`).
    pub turns: crate::turns::Turns,
    /// Approvals that are done on connections of their own take turns as well (`service/approvals.rs`).
    pub approving: tokio::sync::Semaphore,
    /// Requests in flight on the public API and on the agent listener.
    pub api_in_flight: crate::http::inflight::InFlight,
    /// Large answers of the public API that their clients have not taken yet.
    pub answers: crate::http::answers::Answers,
    /// Bodies over 64 KiB that anybody may send to the public API (GitHub's webhook).
    pub bodies: crate::http::bodies::Bodies,
    /// A planned control-database restart (self-host.md "upgrade").
    pub hold: crate::http::hold::Hold,
    pub agent_in_flight: crate::http::inflight::InFlight,
    /// One for each file being passed on (`files.rs`).
    pub files: Arc<tokio::sync::Semaphore>,
    /// Audit events written after the request's work (batched).
    pub audit_queue: crate::audit_queue::AuditQueue,
    /// Set when stored instance settings changed: main.rs drains and exits, and the
    /// supervisor (systemd, compose) starts the backend again with them.
    pub restart: tokio::sync::watch::Sender<bool>,
}

#[derive(Clone)]
pub struct AppState(Arc<AppInner>);

impl Deref for AppState {
    type Target = AppInner;
    fn deref(&self) -> &AppInner {
        &self.0
    }
}

impl AppInner {
    /// Drops this instance's cached sessions of an account (its name, role
    /// set or TOTP state changed; other replicas catch up within 5 s).
    pub fn forget_account_sessions(&self, account_id: uuid::Uuid) {
        self.sessions.remove_where(|s| s.principal.account_id == account_id);
    }

    /// Asks for a restart (instance settings changed; service::instance_settings).
    pub fn request_restart(&self) {
        self.restart.send_replace(true);
    }

    /// Whether a restart was asked for.
    pub fn restart_requested(&self) -> bool {
        *self.restart.borrow()
    }
}

impl AppState {
    pub async fn new(config: Config, db: crate::pool::Db, passwords: PasswordService) -> AppResult<Self> {
        let setup = SetupGate::initialize(&db, config.setup_token.as_deref()).await?;
        let keyring = Keyring::new(&config.encryption_key, &config.previous_encryption_keys);
        let fleet = Fleet::init(&config, &db, &keyring).await?;
        let databases = crate::db::Databases::init(&db, &keyring, &fleet.ca, fleet.provider.clone()).await?;
        let config_limits = (config.max_in_flight, config.fleet.max_in_flight);
        let answers = crate::http::answers::Answers::default();
        let config_mail = (config.auth.mail_capture, config.auth.mail_dir.clone());
        let wsdb = crate::wsdb::WsDb::new(config.billing.workspace_db_pool, config.billing.workspace_db_connections);
        let turns = crate::turns::Turns::new(config.db_max_connections);
        let cloud = config.cloud();
        let enduser = crate::enduser::EndUser {
            limits: crate::enduser::limits::Limits::of(&config),
            ..crate::enduser::EndUser::default()
        };
        Ok(Self(Arc::new(AppInner {
            db,
            approving: tokio::sync::Semaphore::new(turns.size()),
            turns,
            csrf_origins: config.csrf_origins(),
            config,
            keyring,
            passwords,
            limits: RateLimits::new(cloud),
            sessions: TtlCache::new(AUTH_CACHE_TTL, AUTH_CACHE_CAPACITY),
            tokens: TtlCache::new(AUTH_CACHE_TTL, AUTH_CACHE_CAPACITY),
            setup,
            api_in_flight: crate::http::inflight::InFlight::new("api", "/v1/", config_limits.0)
                .with_answers(answers.clone()),
            answers,
            bodies: Default::default(),
            hold: crate::http::hold::Hold::default(),
            agent_in_flight: crate::http::inflight::InFlight::new("agent", "/agent/v1/", config_limits.1)
                .with_retryable_writes(),
            fleet,
            databases,
            compute: crate::compute::Compute::default(),
            github_app: TtlCache::new(AUTH_CACHE_TTL, 1),
            enduser,
            webhooks: crate::webhooks::Webhooks::default(),
            alerts: Default::default(),
            imports: Arc::default(),
            apps: Default::default(),
            data_on: Default::default(),
            data_snapshots: Default::default(),
            billing: crate::billing::Billing::new(cloud),
            wsdb,
            analytics: crate::analytics::Analytics::default(),
            mailer: crate::mailer::Mailer::new(config_mail.0, config_mail.1),
            files: Arc::new(tokio::sync::Semaphore::new(crate::files::AT_ONCE)),
            audit_queue: crate::audit_queue::AuditQueue::default(),
            restart: tokio::sync::watch::Sender::new(false),
        })))
    }
}
