//! Unified Auth (iteration 5, `contract/auth.md`): sign-in for the end users
//! of the apps a workspace hosts.
//!
//! - [`keys`]: per-workspace ES256 signing keys, JWKS, JWT.
//! - [`schema`]: the `auth` / `auth_private` schemas of a Workspace DB.
//! - [`clients`]: projects as OIDC clients (redirect and logout URIs).
//! - [`runtime`]: the auth runtime, a second HTTP listener of this binary
//!   (`[D 1]`): discovery, JWKS, the OIDC endpoints and the hosted pages.
//! - [`authorize`], [`signin`], [`token`]: the sign-in flows; [`pages`]
//!   renders them, [`flow`] keeps their state in the browser, [`store`] is
//!   their SQL in the Workspace DB, [`limits`] their brute-force limits.
//! - [`api`]: the runtime API (`/v1/me`, the server API of project
//!   backends); [`users`] is its SQL, shared with the control plane, and
//!   [`attributes`] checks attribute writes.
//! - [`account`]: the user's own page (`/account`); [`device`] names
//!   browsers and addresses on it.
//! - [`notices`]: the mails about changes; [`not_me`] is the button in them.
//! - [`relay`]: moves `auth_private.outbox` rows to the webhook queue.
//! - Sign-in methods are listed in [`Method`]; `google` (`[D 4]`: each
//!   workspace brings its own client) is [`google`], its pages in
//!   [`signin::provider`].

pub mod account;
pub mod accounts;
pub mod api;
pub mod attributes;
pub mod authorize;
pub mod browser_key;
pub mod clients;
pub mod device;
pub mod ended;
pub mod factors;
pub mod flow;
pub mod google;
pub mod gotrue;
pub mod keys;
pub mod limits;
pub mod mail;
pub mod member;
pub mod moved;
pub mod not_me;
pub mod notices;
pub mod pages;
pub mod passkeys;
pub mod profile;
pub mod project_end;
pub mod provider;
pub mod providers;
pub mod relay;
pub mod runtime;
pub mod schema;
pub mod schema_wait;
pub mod session;
pub mod signin;
pub mod store;
pub mod token;
pub mod users;
pub mod web;
pub mod webauthn;

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use crate::cache::TtlCache;
use crate::config::Config;
use crate::error::AppResult;
use crate::state::AppState;

/// Sign-in methods (auth.md "Sign-in methods").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Google,
    EmailCode,
    Password,
    Passkey,
}

impl Method {
    pub const ALL: [Method; 4] = [Method::Google, Method::EmailCode, Method::Password, Method::Passkey];

    pub fn as_str(self) -> &'static str {
        match self {
            Method::Google => "google",
            Method::EmailCode => "email_code",
            Method::Password => "password",
            Method::Passkey => "passkey",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == value)
    }
}

/// Words a sign-in host may not use as its label.
const RESERVED_LABELS: &[&str] = &[
    "www",
    "api",
    "admin",
    "auth",
    "login",
    "signin",
    "account",
    "accounts",
    "mail",
    "smtp",
    "static",
    "assets",
    "app",
    "apps",
    "dashboard",
    "console",
    "status",
    "support",
    "help",
    "docs",
    "oxarium",
    "internal",
    "localhost",
    "root",
    "system",
    "platform",
    "registry",
    "db",
    "id",
    "sso",
    "oauth",
    "oidc",
];

/// Whether a project gives an account to a person of the workspace who
/// enters it the first time: not when the project is `closed` (auth.md
/// `signup`, docs/auth-parity.md rule 5). The workspace's `invite_only`
/// keeps strangers out of the workspace, not its people out of its apps.
/// Read at the moment an account would be made, never from a mail's flow.
pub fn takes_new_accounts(client: &clients::Client) -> bool {
    client.row.signup.as_deref() != Some("closed")
}

/// `^[a-z][a-z0-9-]{0,29}[a-z0-9]$` and not reserved: the label of a
/// workspace's sign-in host (auth.md "Hosts").
pub fn is_sign_in_label(slug: &str) -> bool {
    let bytes = slug.as_bytes();
    (2..=31).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && !slug.ends_with('-')
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && !RESERVED_LABELS.contains(&slug)
}

/// `<slug>.<AUTH_DOMAIN>` (`[D 5]`).
pub fn sign_in_host(config: &Config, slug: &str) -> Option<String> {
    config.auth.domain.as_deref().map(|domain| format!("{slug}.{domain}"))
}

/// The issuer of a workspace: `https://<sign-in host>` (with the edge's
/// public port when it is not 443).
pub fn issuer(config: &Config, slug: &str) -> Option<String> {
    sign_in_host(config, slug).map(|host| config.edge_url(&host))
}

/// The name of `host` without a trailing dot or port, lower case.
fn bare_host(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // A port is the router's or a test's business, not part of the name.
    match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name.to_owned(),
        _ => host,
    }
}

/// The shape of a project's API host label (auth.md "The project's API
/// host"): a ref of ours (a letter, then nine letters or digits) or one of
/// Supabase's (20 letters). Neither has the hyphen of an app's default
/// hostname (`<service>-<ref>`), so the two never meet.
pub fn is_api_label(label: &str) -> bool {
    let b = label.as_bytes();
    let ours =
        b.len() == 10 && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let theirs = b.len() == 20 && b.iter().all(u8::is_ascii_lowercase);
    ours || theirs
}

/// The label a request's `Host` names, if it has the shape of a project's
/// API host `<label>.<APPS_DOMAIN>`, also of a domain this server had before
/// ([`crate::names`]); checked before anything is looked up.
pub fn api_label_of_host(config: &Config, host: &str) -> Option<String> {
    let name = bare_host(host);
    let label = |domain: &str| {
        let label = name.strip_suffix(domain)?.strip_suffix('.')?;
        is_api_label(label).then(|| label.to_owned())
    };
    label(config.compute.apps_domain.as_deref()?).or_else(|| config.former().find_map(|was| label(&was.apps)))
}

/// `https://<label>.<APPS_DOMAIN>` (with the edge's public port when it is
/// not 443): a project's API host.
pub fn api_url(config: &Config, label: &str) -> Option<String> {
    config.compute.apps_domain.as_deref().map(|domain| config.edge_url(&format!("{label}.{domain}")))
}

/// The path below which a preview's address starts on its project's API
/// host; production's starts at the root.
fn preview_path(preview: Option<&str>) -> String {
    preview.map_or_else(String::new, |name| format!("/preview/{name}"))
}

/// Where the calls of an environment go: `https://<label>.<APPS_DOMAIN>`, a
/// preview's with `/preview/<name>`.
pub fn environment_url(config: &Config, label: &str, preview: Option<&str>) -> Option<String> {
    Some(format!("{}{}", api_url(config, label)?, preview_path(preview)))
}

/// `iss` of the tokens of an environment: `<its address>/auth/v1`.
pub fn environment_issuer(config: &Config, label: &str, preview: Option<&str>) -> Option<String> {
    environment_url(config, label, preview).map(|url| format!("{url}/auth/v1"))
}

/// A project as its API host knows it.
#[derive(Debug)]
pub struct ApiProject {
    pub project_id: Uuid,
    pub project_ref: String,
    /// The first label of its API host: the ref, or a label moved from
    /// Supabase. Tokens name this one's host.
    pub label: String,
    pub tenant: Arc<Tenant>,
}

/// A request to a project's API host, after its path told the environment
/// (`/preview/<name>`, else production).
#[derive(Clone, Debug)]
pub struct ApiHost {
    pub project: Arc<ApiProject>,
    /// The preview below whose path the request came: (environment, name).
    pub preview: Option<(Uuid, String)>,
    /// `https://<API host>[/preview/<name>]`: where this environment's paths start.
    pub base: String,
    /// The path part of it: `/preview/<name>`, or empty.
    pub prefix: String,
    /// `iss` of the tokens here: `<base>/auth/v1`.
    pub issuer: String,
}

impl ApiHost {
    /// The address of `project`'s production, or of one of its previews;
    /// `None` on a server without `APPS_DOMAIN`.
    pub fn new(config: &Config, project: Arc<ApiProject>, preview: Option<(Uuid, String)>) -> Option<Self> {
        let name = preview.as_ref().map(|(_, name)| name.as_str());
        let base = environment_url(config, &project.label, name)?;
        let issuer = environment_issuer(config, &project.label, name)?;
        let prefix = preview_path(name);
        Some(Self { project, preview, base, prefix, issuer })
    }

    pub fn kind(&self) -> keys::KeyKind {
        if self.preview.is_some() { keys::KeyKind::Preview } else { keys::KeyKind::Production }
    }

    /// Whether a secret key is this address's own: of its project, and of
    /// the environment its path named.
    pub fn owns(&self, key: &crate::repo::enduser::SecretKeyOwner) -> bool {
        key.project_id == self.project.project_id
            && match &self.preview {
                Some((environment, _)) => key.environment_id == *environment,
                None => key.environment_kind == "production",
            }
    }
}

/// The project of an API host label, cached like a sign-in host (unknown
/// labels too): while its workspace has sign-in on and it is not suspended.
pub async fn api_project(state: &AppState, label: &str) -> AppResult<Option<Arc<ApiProject>>> {
    state
        .enduser
        .api_hosts
        .get_or_load(label.to_owned(), || async {
            let Some(row) = crate::repo::enduser::api_project(&state.db, label).await? else { return Ok(None) };
            let Some(tenant) = tenant(state, &row.workspace_slug).await? else { return Ok(None) };
            Ok(Some(Arc::new(ApiProject {
                project_id: row.project_id,
                project_ref: row.project_ref,
                label: row.label,
                tenant,
            })))
        })
        .await
}

/// The preview environment `name` of a project: `None` for an unknown name,
/// production, or a suspended environment.
pub async fn api_preview(state: &AppState, project_id: Uuid, name: &str) -> AppResult<Option<Uuid>> {
    if name.is_empty() || name.len() > 63 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) {
        return Ok(None);
    }
    state
        .enduser
        .api_previews
        .get_or_load((project_id, name.to_owned()), || async {
            Ok(crate::repo::enduser::preview_environment(&state.db, project_id, name).await?)
        })
        .await
}

/// The slug a request's `Host` names, if it is a sign-in host, also of a
/// domain this server had before ([`crate::names`]).
pub fn slug_of_host(config: &Config, host: &str) -> Option<String> {
    let name = bare_host(host);
    let label = |domain: &str| {
        let label = name.strip_suffix(domain)?.strip_suffix('.')?;
        is_sign_in_label(label).then(|| label.to_owned())
    };
    label(config.auth.domain.as_deref()?)
        .or_else(|| config.former().find_map(|was| was.auth.as_deref().and_then(label)))
}

/// What `WorkspaceAuth.login_url` names: the workspace's sign-in host
/// (contract question: the document does not say which page).
pub fn workspace_login_url(issuer: &str) -> String {
    format!("{issuer}/signin")
}

/// What `ProjectAuth.login_url` names: the sign-in page branded for the
/// project. A sign-in itself always starts at the app (`/authorize`).
pub fn project_login_url(issuer: &str, client_id: &str) -> String {
    format!("{issuer}/signin?client_id={client_id}")
}

/// Where Google sends the browser back (to register in the Google console).
pub fn google_redirect_uri(issuer: &str) -> String {
    format!("{issuer}/signin/google/callback")
}

/// A workspace as its sign-in host serves it.
#[derive(Clone, Debug)]
pub struct Tenant {
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub slug: String,
    pub issuer: String,
    pub settings: crate::repo::enduser::WorkspaceAuthRow,
    /// The sign-in providers besides Google (`auth_providers`), by key.
    pub providers: Vec<crate::repo::enduser::ProviderRow>,
    /// What an app may ask of each provider (`auth_provider_app`), by key.
    pub provider_apps: Vec<crate::repo::enduser::ProviderAppRow>,
}

/// Whose signing keys a cached key set holds.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum KeyOwner {
    /// The workspace's, for the hosted sign-in (until the project's issuer
    /// takes over there too).
    Workspace(Uuid),
    /// A project's, of production or of its previews.
    Project(Uuid, keys::KeyKind),
}

/// What this replica caches about sign-in hosts, keys and clients.
pub struct EndUser {
    /// Sign-in host label → workspace (`None`: no such host), 5 s.
    pub tenants: TtlCache<String, Option<Arc<Tenant>>>,
    /// API host label → project (`None`: no such host), 5 s.
    pub api_hosts: TtlCache<String, Option<Arc<ApiProject>>>,
    /// (project, preview name) → environment, 5 s.
    pub api_previews: TtlCache<(Uuid, String), Option<Uuid>>,
    pub keys: TtlCache<KeyOwner, Arc<keys::KeySet>>,
    pub clients: TtlCache<(Uuid, String), Option<Arc<clients::Client>>>,
    /// Workspace → ref of its Workspace DB with the sign-in schema, 30 s.
    pub refs: TtlCache<Uuid, String>,
    /// Workspaces whose Workspace DB this replica is waking for the sign-in
    /// schema ([`connect`]): one wake per workspace per 30 s.
    pub waking: TtlCache<Uuid, ()>,
    /// The instance secret the runtime's MACs use ([`flow::runtime_key`]).
    pub runtime_key: tokio::sync::OnceCell<[u8; 32]>,
    /// Brute-force limits of this replica.
    pub limits: limits::Limits,
    /// Request bodies still arriving on the listener.
    pub bodies: crate::http::bodies::Bodies,
    /// Workspaces with an outbox relay about to run on this replica.
    pub relaying: std::sync::Mutex<std::collections::HashSet<Uuid>>,
    /// Requests waiting for a pending sign-in schema ([`connect`]).
    pub schema_waits: schema_wait::SchemaWaits,
}

const LOOKUP_TTL: Duration = Duration::from_secs(5);
const KEYS_TTL: Duration = Duration::from_secs(60);

impl Default for EndUser {
    fn default() -> Self {
        Self {
            tenants: TtlCache::new(LOOKUP_TTL, 10_000),
            api_hosts: TtlCache::new(LOOKUP_TTL, 10_000),
            api_previews: TtlCache::new(LOOKUP_TTL, 10_000),
            keys: TtlCache::new(KEYS_TTL, 10_000),
            clients: TtlCache::new(LOOKUP_TTL, 10_000),
            refs: TtlCache::new(Duration::from_secs(30), 10_000),
            waking: TtlCache::new(Duration::from_secs(30), 10_000),
            runtime_key: tokio::sync::OnceCell::new(),
            limits: limits::Limits::default(),
            bodies: crate::http::bodies::Bodies::default(),
            relaying: std::sync::Mutex::new(std::collections::HashSet::new()),
            schema_waits: schema_wait::SchemaWaits::default(),
        }
    }
}

impl EndUser {
    /// Drops what this replica cached about a workspace (settings, keys or
    /// clients changed); other replicas follow within the TTLs.
    pub fn forget_workspace(&self, workspace_id: Uuid) {
        self.keys.remove(&KeyOwner::Workspace(workspace_id));
        self.refs.remove(&workspace_id);
        self.tenants.remove_where(|t| t.as_ref().is_some_and(|t| t.workspace_id == workspace_id));
        self.api_hosts.remove_where(|p| p.as_ref().is_some_and(|p| p.tenant.workspace_id == workspace_id));
        self.clients.remove_where(|c| c.as_ref().is_some_and(|c| c.row.workspace_id == workspace_id));
    }

    pub fn forget_host(&self, slug: &str) {
        self.tenants.remove(&slug.to_owned());
    }

    /// Bounded memory: called by the maintenance job.
    pub fn prune(&self) {
        self.tenants.purge_expired();
        self.api_hosts.purge_expired();
        self.api_previews.purge_expired();
        self.keys.purge_expired();
        self.clients.purge_expired();
        self.refs.purge_expired();
        self.limits.prune();
    }
}

/// A `platform` connection to the workspace's Workspace DB once the sign-in
/// schema is in it: `503 database_unavailable` while the database or its
/// migrations are not there yet (pages say "try again in a moment"). While
/// an update's migrations are being applied, the request waits for them
/// first ([`schema_wait`]), holding no connection.
pub async fn connect(state: &AppState, workspace_id: Uuid) -> AppResult<crate::wsdb::Conn> {
    let mut waited = false;
    let db_ref = loop {
        if let Some(cached) = state.enduser.refs.get(&workspace_id) {
            break cached;
        }
        let epoch = state.enduser.refs.epoch();
        match crate::repo::enduser::workspace_database(&state.db, workspace_id, schema::LATEST).await? {
            Some((db_ref, status, true)) if status == "ready" => {
                state.enduser.refs.insert_if_epoch(epoch, workspace_id, db_ref.clone());
                break db_ref;
            }
            Some((db_ref, status, false)) if status == "ready" => {
                wake_for_schema(state, workspace_id, db_ref, "sign-in page");
                if !waited && state.enduser.schema_waits.wait(state, workspace_id).await {
                    waited = true;
                    continue;
                }
                log_unavailable(state, workspace_id, "the sign-in schema is not in it yet").await;
                return Err(crate::error::AppError::database_unavailable());
            }
            Some(_) => {
                log_unavailable(state, workspace_id, "the Workspace DB is not ready").await;
                return Err(crate::error::AppError::database_unavailable());
            }
            None => {
                log_unavailable(state, workspace_id, "the workspace has no Workspace DB").await;
                return Err(crate::error::AppError::database_unavailable());
            }
        }
    };
    match state.wsdb.acquire(state, &db_ref).await {
        Ok(conn) => Ok(conn),
        Err(err) => {
            tracing::warn!(%workspace_id, db_ref = %db_ref, error = %err, code = "database_unavailable",
                "sign-in unavailable: no connection to the Workspace DB");
            Err(err.into())
        }
    }
}

/// [`connect`] for the management API (auth.md "One answer for the wait"):
/// until the Workspace DB is ready with the sign-in schema it answers
/// `409 database_not_ready`, not the sign-in host's `503`.
pub async fn connect_api(state: &AppState, workspace_id: Uuid) -> AppResult<crate::wsdb::Conn> {
    if state.enduser.refs.get(&workspace_id).is_none() {
        let not_ready = crate::error::AppError::workspace_db_not_ready;
        match crate::repo::enduser::workspace_database(&state.db, workspace_id, schema::LATEST).await? {
            Some((_, status, true)) if status == "ready" => {}
            Some((db_ref, status, false)) if status == "ready" => {
                let row = crate::repo::enduser::sign_in_readiness(&state.db, workspace_id, schema::LATEST).await?;
                let failed = row.is_some_and(|(.., last_failed)| last_failed);
                if !failed {
                    wake_for_schema(state, workspace_id, db_ref, "dashboard");
                }
                return Err(not_ready(failed));
            }
            Some((_, status, _)) => return Err(not_ready(status == "failed")),
            None => return Err(not_ready(false)),
        }
    }
    connect(state, workspace_id).await
}

/// One line per `503 database_unavailable` of the sign-in pages and API: the
/// reason and the Workspace DB's state (status, instance, migrations applied of
/// those sign-in needs).
async fn log_unavailable(state: &AppState, workspace_id: Uuid, reason: &'static str) {
    let needed = crate::db::migrations::count(crate::domain::DatabaseKind::Workspace, true);
    match crate::repo::databases::workspace_database_state(&state.db, workspace_id).await {
        Ok(Some((db_ref, status, instance, applied))) => tracing::warn!(
            %workspace_id, db_ref = %db_ref, status = %status, instance = instance.as_deref().unwrap_or("none"),
            migrations = %format!("{applied}/{needed}"), code = "database_unavailable", "sign-in unavailable: {reason}"
        ),
        Ok(None) => tracing::warn!(%workspace_id, code = "database_unavailable", "sign-in unavailable: {reason}"),
        Err(err) => {
            tracing::warn!(%workspace_id, error = %err, code = "database_unavailable", "sign-in unavailable: {reason}")
        }
    }
}

/// The controller adds the sign-in schema only to a running database, so a
/// Workspace DB asleep before it was in would not get it until woken (by the
/// controller's pass, or by a sign-in page here):
/// a connection through the DB router wakes it (whether or not the `platform`
/// role exists yet), and the page's "try again in a moment" then holds.
pub(crate) fn wake_for_schema(state: &AppState, workspace_id: Uuid, db_ref: String, by: &'static str) {
    if state.enduser.waking.get(&workspace_id).is_some() {
        return;
    }
    state.enduser.waking.insert_if_epoch(state.enduser.waking.epoch(), workspace_id, ());
    tracing::info!(%workspace_id, db_ref = %db_ref, by, "waking the Workspace DB for its sign-in schema");
    let state = state.clone();
    tokio::spawn(async move {
        if let Err(err) = state.wsdb.acquire(&state, &db_ref).await {
            tracing::debug!(error = %err, "Workspace DB woken for the sign-in schema");
        }
    });
}

/// The workspace a sign-in host label names, with sign-in enabled.
pub async fn tenant(state: &AppState, slug: &str) -> AppResult<Option<Arc<Tenant>>> {
    state.enduser.tenants.get_or_load(slug.to_owned(), || load_tenant(state, slug)).await
}

async fn load_tenant(state: &AppState, slug: &str) -> AppResult<Option<Arc<Tenant>>> {
    let found = match crate::repo::enduser::host(&state.db, slug).await? {
        Some(host) => {
            let settings = crate::repo::enduser::settings(&state.db, host.workspace_id).await?;
            match (settings, issuer(&state.config, &host.slug)) {
                (Some(settings), Some(issuer)) if settings.enabled => Some(Arc::new(Tenant {
                    workspace_id: host.workspace_id,
                    workspace_name: host.workspace_name,
                    slug: host.slug,
                    issuer,
                    providers: crate::repo::enduser::providers(&state.db, host.workspace_id).await?,
                    provider_apps: crate::repo::enduser::provider_apps(&state.db, host.workspace_id).await?,
                    settings,
                })),
                _ => None,
            }
        }
        None => None,
    };
    Ok(found)
}

/// The workspace's keys, cached for a minute.
pub async fn key_set(state: &AppState, workspace_id: Uuid) -> AppResult<Arc<keys::KeySet>> {
    let owner = KeyOwner::Workspace(workspace_id);
    if let Some(cached) = state.enduser.keys.get(&owner) {
        return Ok(cached);
    }
    let epoch = state.enduser.keys.epoch();
    let loaded = Arc::new(keys::load(state, workspace_id).await?);
    state.enduser.keys.insert_if_epoch(epoch, owner, loaded.clone());
    Ok(loaded)
}

/// A project's keys of `kind`, cached for a minute; made on first use.
pub async fn project_key_set(state: &AppState, project_id: Uuid, kind: keys::KeyKind) -> AppResult<Arc<keys::KeySet>> {
    let owner = KeyOwner::Project(project_id, kind);
    if let Some(cached) = state.enduser.keys.get(&owner) {
        return Ok(cached);
    }
    let epoch = state.enduser.keys.epoch();
    let loaded = Arc::new(keys::load_project(state, project_id, kind).await?);
    state.enduser.keys.insert_if_epoch(epoch, owner, loaded.clone());
    Ok(loaded)
}

/// Periodic work (from [`crate::jobs`], once a minute): key rotation,
/// expired secret keys, cache trimming.
pub async fn maintenance(state: &AppState) {
    state.enduser.prune();
    // Before the auth switch: a restore revives sessions whether sign-in is
    // on or not, and while they are there sign-in waits.
    if let Err(err) = revoke_restored_sessions(state).await {
        tracing::warn!(error = %err, "revoking the sessions of a restored Workspace DB failed");
    }
    if !state.config.auth_enabled() {
        return;
    }
    match keys::rotate_due(state).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(count = n, "rotated end-user signing keys"),
        Err(err) => tracing::warn!(error = %err, "signing key rotation failed"),
    }
    if let Err(err) = crate::repo::enduser::delete_expired_secret_keys(&state.db).await {
        tracing::warn!(error = %err, "secret key expiry failed");
    }
    project_end::tick(state).await;
}

/// Counts a tripped limit of the workspace and, on the 50th of the hour,
/// writes `auth.limit_tripped` (auth.md "Limits"), off the request.
pub fn limit_tripped(state: &AppState, workspace_id: Uuid, limit: &'static str) {
    limit_tripped_at(state, workspace_id, None, limit);
}

/// [`limit_tripped`] of a limit of one project (its API host): counted per
/// project, and the event names it, so the admins know which app it is.
pub fn limit_tripped_at(state: &AppState, workspace_id: Uuid, project_id: Option<Uuid>, limit: &'static str) {
    let hour = time::OffsetDateTime::now_utc().unix_timestamp() / 3600;
    if !state.enduser.limits.tripped(project_id.unwrap_or(workspace_id), limit, hour) {
        return;
    }
    tracing::warn!(%workspace_id, ?project_id, limit, "auth limit tripped 50 times this hour");
    let state = state.clone();
    tokio::spawn(async move {
        let at = time::OffsetDateTime::from_unix_timestamp(hour * 3600)
            .ok()
            .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok());
        let ctx = crate::service::AuditCtx::system();
        let event = ctx.event(Some(workspace_id), "auth.limit_tripped").meta(serde_json::json!({
            "limit": limit,
            "project_id": project_id,
            "count": limits::TRIP_THRESHOLD,
            "hour": at,
        }));
        if let Err(err) = crate::repo::audit::insert(&state.db, &event).await {
            tracing::warn!(%workspace_id, error = %err, "auth.limit_tripped not recorded");
        }
    });
}

/// auth.md "Restore": deletes the SSO sessions and refresh tokens a PITR
/// restore brought back, then lets sign-in serve again. Returns how many
/// Workspace DBs were done; one that cannot be reached yet waits for the
/// next pass.
pub async fn revoke_restored_sessions(state: &AppState) -> AppResult<usize> {
    let mut done = 0;
    for (workspace_id, database_id, db_ref) in crate::repo::enduser::restored_with_sessions(&state.db).await? {
        let work = revoke_restored(state, workspace_id, database_id, &db_ref);
        match crate::jobs::at_workspace("restored sessions", workspace_id, work).await {
            Some(Ok(revoked)) => done += usize::from(revoked),
            // The others' sign-in does not wait for this one.
            Some(Err(err)) => tracing::warn!(
                workspace = %workspace_id, error = %err, "revoking the sessions of a restored Workspace DB failed"
            ),
            None => {}
        }
    }
    Ok(done)
}

/// `false`: the database cannot be reached yet.
async fn revoke_restored(state: &AppState, workspace_id: Uuid, database_id: Uuid, db_ref: &str) -> AppResult<bool> {
    let mut conn = match state.wsdb.acquire(state, db_ref).await {
        Ok(conn) => conn,
        Err(err) => {
            tracing::debug!(%workspace_id, error = %err, "restored Workspace DB not reachable yet");
            return Ok(false);
        }
    };
    let counts: Vec<serde_json::Value> = conn
        .query(
            "SELECT CASE WHEN to_regclass('auth_private.sessions') IS NULL THEN to_jsonb(0) ELSE \
               (SELECT to_jsonb(count(*)) FROM auth_private.sessions) END",
            Vec::new(),
        )
        .await?;
    let with_sign_in = conn
        .query::<serde_json::Value>(
            "SELECT to_jsonb(to_regclass('auth_private.refresh_tokens') IS NOT NULL)",
            Vec::new(),
        )
        .await?
        .first()
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let mut ended = ended::Ended::default();
    if with_sign_in {
        conn.begin().await?;
        conn.execute("DELETE FROM auth_private.refresh_tokens", Vec::new()).await?;
        let results = conn.run(&[crate::wsdb::statement(&ended::sessions_sql("true"), Vec::new())]).await?;
        ended = ended::Ended::of(results.first())?;
        conn.commit().await?;
    }
    drop(conn);
    // Tokens of the revived sessions issued before the restore.
    ended.tell(state, workspace_id).await;
    crate::repo::enduser::sessions_revoked(&state.db, database_id).await?;
    state.enduser.forget_workspace(workspace_id);
    let sessions = counts.first().and_then(serde_json::Value::as_i64).unwrap_or(0);
    tracing::info!(%workspace_id, sessions, "sessions revived by a restore were revoked");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_in_labels() {
        for ok in ["kopi", "a1", "my-team", "x234567890123456789012345678901"] {
            assert!(is_sign_in_label(ok), "{ok}");
        }
        for bad in [
            "",
            "a",
            "1team",
            "-team",
            "team-",
            "Team",
            "te_am",
            "te.am",
            "www",
            "api",
            "admin",
            "x2345678901234567890123456789012",
        ] {
            assert!(!is_sign_in_label(bad), "{bad}");
        }
    }

    fn config(domain: &str) -> Config {
        let key = data_encoding::BASE64.encode(&[7u8; 32]);
        let vars = [
            ("DATABASE_URL", "postgres://u:p@h/d"),
            ("ENCRYPTION_KEY", key.as_str()),
            ("ALLOWED_ORIGINS", "http://localhost:5180"),
            ("AUTH_DOMAIN", domain),
        ];
        match Config::from_lookup(|k| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())) {
            Ok(config) => config,
            Err(err) => panic!("{err}"),
        }
    }

    #[test]
    fn hosts_select_a_workspace_by_exactly_one_label() {
        let config = config("auth.example.test");
        assert_eq!(slug_of_host(&config, "kopi.auth.example.test").as_deref(), Some("kopi"));
        assert_eq!(slug_of_host(&config, "Kopi.Auth.Example.Test:8443").as_deref(), Some("kopi"));
        assert_eq!(slug_of_host(&config, "kopi.auth.example.test.").as_deref(), Some("kopi"));
        for bad in [
            "auth.example.test",
            "a.kopi.auth.example.test",
            "kopi.auth.example.test.evil.test",
            "kopiauth.example.test",
            "kopi.xauth.example.test",
            "www.auth.example.test",
            "kopi.auth.example.test:x",
            "",
        ] {
            assert_eq!(slug_of_host(&config, bad), None, "{bad}");
        }
        assert_eq!(issuer(&config, "kopi").as_deref(), Some("https://kopi.auth.example.test"));
    }

    /// self-host.md "The edge's public port": behind a port forward the issuer
    /// carries the port, and the host still selects the workspace without it.
    #[test]
    fn the_issuer_carries_a_forwarded_edge_port() {
        let mut config = config("auth.example.test");
        config.public_edge_port = 5191;
        assert_eq!(issuer(&config, "kopi").as_deref(), Some("https://kopi.auth.example.test:5191"));
        assert_eq!(slug_of_host(&config, "kopi.auth.example.test:5191").as_deref(), Some("kopi"));
    }

    /// The names a server had before lead to the same workspaces and projects, for a while.
    #[test]
    fn former_names_still_select() {
        let mut config = config("auth.example.test");
        config.compute.apps_domain = Some("apps.example.test".to_owned());
        let names = crate::names::Names {
            console: "203.0.113.5".to_owned(),
            apps: "apps.203-0-113-5.nip.io".to_owned(),
            auth: Some("auth.203-0-113-5.nip.io".to_owned()),
            registry: None,
            port: 443,
        };
        let (sign_in, api) = ("kopi.auth.203-0-113-5.nip.io", "k3m9x2p7q4.apps.203-0-113-5.nip.io");
        assert_eq!((slug_of_host(&config, sign_in), api_label_of_host(&config, api)), (None, None));
        let in_s = |s| time::OffsetDateTime::now_utc() + time::Duration::seconds(s);
        config.former = vec![crate::names::Former { names: names.clone(), until: in_s(60) }];
        assert_eq!(slug_of_host(&config, sign_in).as_deref(), Some("kopi"));
        assert_eq!(api_label_of_host(&config, api).as_deref(), Some("k3m9x2p7q4"));
        assert_eq!(slug_of_host(&config, "kopi.auth.example.test").as_deref(), Some("kopi"));
        assert_eq!(slug_of_host(&config, "www.auth.203-0-113-5.nip.io"), None);
        config.former = vec![crate::names::Former { names, until: in_s(-1) }];
        assert_eq!((slug_of_host(&config, sign_in), api_label_of_host(&config, api)), (None, None));
    }
}
