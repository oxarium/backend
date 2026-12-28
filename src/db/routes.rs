//! The routes snapshot for DB routers (`GET /agent/v1/router/routes`,
//! database.md "Routes").
//!
//! Every change routers must see (database created, deleted, status or
//! upstream changed, credentials rotated, session logins created, revoked
//! or expired) bumps `fleet_state.routes_generation` and NOTIFYs
//! `oxarium_routes` after it committed ([`changed`]: concurrent changes share
//! one bump, so the single hot row is never held across a caller's own
//! transaction). The snapshot is built once per generation and shared by
//! every router's long-poll.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use data_encoding::BASE64;
use futures_util::TryStreamExt;
use serde::Serialize;
use sqlx::Connection;
use time::OffsetDateTime;
use tokio::sync::watch;
use uuid::Uuid;

use crate::crypto::Aad;
use crate::db::spec;
use crate::domain::{DatabaseKind, DatabaseTier};
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::app_databases::{RouteInstance as AppRouteInstance, RouteRow as AppRouteRow};
use crate::state::AppState;

/// Waiting long-polls per replica (routers are few; this bounds abuse).
const MAX_WAITERS: usize = 256;

/// Call after a change routers must see has committed: returns once a bump of
/// the routes generation that started after this call has committed and was
/// published, so the next snapshot includes the change (concurrent callers
/// share it, [`crate::coalesce`]). Request paths reach it through
/// [`crate::effects::Effects::commit`], which cannot be cancelled half-way. A
/// failed bump is left to the controller's next pass.
pub async fn changed(state: &AppState) {
    let bumped = state
        .databases
        .bumper
        .bump(|| async {
            let mut tx = state.db.begin().await?;
            let generation = repo::databases::bump_routes(&mut tx).await?;
            tx.commit().await?;
            state.databases.routes.publish(generation);
            Ok::<_, sqlx::Error>(())
        })
        .await;
    if let Err(err) = bumped {
        tracing::warn!(error = %err, "routes generation bump failed; the controller retries");
        state.databases.routes_dirty.mark();
    }
}

/// One serialized snapshot.
pub struct Snapshot {
    pub generation: i64,
    pub body: Arc<Vec<u8>>,
    pub databases: usize,
    pub build_time: Duration,
    /// Carries `roles.platform` entries.
    pub platform: bool,
    /// Carries the Data API's two roles and `pool.data`.
    pub data: bool,
}

pub struct RoutesHub {
    generation: watch::Sender<i64>,
    cache: Mutex<Option<Arc<Snapshot>>>,
    /// The same generation without `roles.platform`, for a router that has
    /// not reported a version that understands it (a new or rolled-back
    /// instance); built only when one asks.
    fallback: Mutex<Option<Arc<Snapshot>>>,
    /// The same generation without the Data API's roles and `pool.data` (`roles.platform` as in
    /// the shared one), for a router that understands `platform` but not these.
    before_data: Mutex<Option<Arc<Snapshot>>>,
    /// Serializes rebuilds so a generation is built once.
    pub(crate) building: tokio::sync::Mutex<()>,
}

impl Default for RoutesHub {
    fn default() -> Self {
        Self {
            generation: watch::channel(0).0,
            cache: Mutex::new(None),
            fallback: Mutex::new(None),
            before_data: Mutex::new(None),
            building: tokio::sync::Mutex::new(()),
        }
    }
}

impl RoutesHub {
    /// Records a generation; wakes waiting routers if it is newer.
    pub fn publish(&self, generation: i64) {
        self.generation.send_if_modified(|current| {
            if generation > *current {
                *current = generation;
                true
            } else {
                false
            }
        });
    }

    /// The newest generation that is known here.
    pub fn newest(&self) -> i64 {
        *self.generation.borrow()
    }

    /// The newest one that this replica knows of.
    pub fn latest(&self) -> i64 {
        *self.generation.borrow()
    }

    pub fn subscribe(&self) -> (watch::Receiver<i64>, usize) {
        let waiting = self.generation.receiver_count();
        (self.generation.subscribe(), waiting)
    }

    pub fn has_waiters(&self) -> bool {
        self.generation.receiver_count() > 0
    }

    pub(crate) fn cached(&self, generation: i64) -> Option<Arc<Snapshot>> {
        cached_in(&self.cache, generation)
    }

    /// Size of the cached snapshot (capacity hint for the next build).
    pub(crate) fn cached_len(&self) -> usize {
        let guard = match self.cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.as_ref().map_or(0, |s| s.body.len())
    }

    pub(crate) fn store(&self, snapshot: Arc<Snapshot>) {
        store_in(&self.cache, snapshot);
    }
}

fn cached_in(slot: &Mutex<Option<Arc<Snapshot>>>, generation: i64) -> Option<Arc<Snapshot>> {
    let guard = match slot.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.as_ref().filter(|s| s.generation == generation).cloned()
}

fn store_in(slot: &Mutex<Option<Arc<Snapshot>>>, snapshot: Arc<Snapshot>) {
    let mut guard = match slot.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.as_ref().is_none_or(|s| s.generation <= snapshot.generation) {
        *guard = Some(snapshot);
    }
}

/// The first DB router version that understands `roles.platform` in the
/// routes snapshot (router `iteration-5`). A router older than this refuses
/// the whole database entry when it meets the unknown role.
pub const PLATFORM_ROUTER_VERSION: (u64, u64, u64) = (0, 4, 0);

/// The first DB router version with the `data` listener: it understands `roles.authenticator`,
/// `roles.oxa_service` and `pool.data` (fleet-protocol.md "Data API service").
pub const DATA_ROUTER_VERSION: (u64, u64, u64) = (0, 5, 0);

/// The first DB router version that knows the apps of a workspace: the snapshot's `apps`, and a
/// login's `database` (fleet-protocol.md "One Postgres for the apps of a workspace").
pub const APPS_ROUTER_VERSION: (u64, u64, u64) = (0, 6, 0);

/// Whether a reported `router_version` is at or above
/// [`PLATFORM_ROUTER_VERSION`].
pub fn understands_platform(version: &str) -> bool {
    at_least(version, PLATFORM_ROUTER_VERSION)
}

/// Whether a reported `router_version` is at or above [`DATA_ROUTER_VERSION`].
pub fn understands_data(version: &str) -> bool {
    at_least(version, DATA_ROUTER_VERSION)
}

/// Whether a reported `router_version` is at or above [`APPS_ROUTER_VERSION`].
pub fn understands_apps(version: &str) -> bool {
    at_least(version, APPS_ROUTER_VERSION)
}

/// Anything that does not parse as `MAJOR.MINOR.PATCH` is not; a pre-release (`0.4.0-rc.1`) ranks
/// below its release, as in SemVer, so it is not either.
fn at_least(version: &str, minimum: (u64, u64, u64)) -> bool {
    let (core, pre) = match version.split_once(['-', '+']) {
        Some((core, rest)) => (core, version.as_bytes().get(core.len()) == Some(&b'-') && !rest.is_empty()),
        None => (version, false),
    };
    let mut parts = core.split('.');
    let mut next = || -> Option<u64> {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let (Some(major), Some(minor), Some(patch)) = (next(), next(), next()) else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    let parsed = (major, minor, patch);
    parsed > minimum || (parsed == minimum && !pre)
}

/// `roles.platform` may be sent only when there is at least one DB router
/// and every one of them reported a version that understands it (a router
/// that has not reported yet counts as too old).
pub fn platform_ready(versions: &[Option<String>]) -> bool {
    !versions.is_empty() && versions.iter().all(|v| v.as_deref().is_some_and(understands_platform))
}

/// The same for the Data API's roles and `pool.data`.
pub fn data_ready(versions: &[Option<String>]) -> bool {
    !versions.is_empty() && versions.iter().all(|v| v.as_deref().is_some_and(understands_data))
}

/// Re-evaluates the `platform` gate from the routers' latest reports and,
/// when it changed, bumps the generation (one statement) and wakes the
/// waiting routers. Runs after each router report has committed, so the last
/// router to upgrade sees every other report.
/// The Data API's gate the same way.
pub async fn refresh_platform_gate(state: &AppState) -> AppResult<()> {
    let versions = repo::databases::db_router_versions(&state.db, crate::db::ROUTER_WORKLOAD).await?;
    let ready = platform_ready(&versions);
    let data = data_ready(&versions);
    let mut conn = state.db.acquire().await?;
    let changed = repo::databases::set_routes_platform(&mut conn, ready).await?;
    let data_changed = repo::databases::set_routes_data(&mut conn, data).await?;
    conn.done();
    if let Some(generation) = changed {
        tracing::info!(platform = ready, generation, "DB routes: platform role gate changed");
        state.databases.routes.publish(generation);
    }
    if let Some(generation) = data_changed {
        tracing::info!(data, generation, "DB routes: Data API gate changed");
        state.databases.routes.publish(generation);
    }
    Ok(())
}

#[derive(Serialize)]
struct Upstream {
    instance_id: Uuid,
    node_id: Uuid,
    address: String,
    port: u16,
    wake_url: String,
}

#[derive(Serialize)]
struct Pool {
    size: u32,
    max_clients: u32,
    platform: u32,
    /// With the Data API on (and its gate open).
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<u32>,
}

#[derive(Serialize)]
struct RoleKey {
    client_key: String,
    /// Lets routers verify the upstream's server signature (extension).
    server_key: String,
    /// During a rotation: the old key, for a Postgres that has not got the new verifier yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<PreviousRoleKey>,
}

#[derive(Serialize)]
struct PreviousRoleKey {
    client_key: String,
    server_key: String,
    #[serde(with = "time::serde::rfc3339")]
    until: OffsetDateTime,
}

#[derive(Serialize)]
struct Scram {
    iterations: i32,
    salt: String,
    stored_key: String,
    server_key: String,
    /// During a rotation: the old password's keys (same salt and iterations), accepted until `until`.
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<PreviousScram>,
}

#[derive(Serialize)]
struct PreviousScram {
    stored_key: String,
    server_key: String,
    #[serde(with = "time::serde::rfc3339")]
    until: OffsetDateTime,
}

#[derive(Serialize)]
struct Login {
    user: String,
    role: String,
    /// Where it goes when that is not `main`: an app's is named like its login.
    #[serde(skip_serializing_if = "Option::is_none")]
    database: Option<String>,
    mode: &'static str,
    scram: Scram,
    #[serde(with = "time::serde::rfc3339::option")]
    expires_at: Option<OffsetDateTime>,
}

#[derive(Serialize)]
struct Route {
    #[serde(rename = "ref")]
    db_ref: String,
    database_id: Uuid,
    status: String,
    upstream: Option<Upstream>,
    pool: Pool,
    roles: BTreeMap<String, RoleKey>,
    logins: Vec<Login>,
    /// Traffic-control rules (#37); absent without.
    #[serde(skip_serializing_if = "Option::is_none")]
    traffic: Option<serde_json::Value>,
    /// What the pool follows (tier, the node's CPUs, the running `max_connections`), for
    /// `pool.data` once the credentials are in.
    #[serde(skip)]
    sizing: (DatabaseTier, Option<i64>, Option<i64>),
}

impl Route {
    /// Both Data API roles in: `pool.data`, and the pool that leaves room for it. Only one (the
    /// other being minted or removed): neither, so a router never serves half of it.
    fn settle_data(&mut self, edition: crate::config::Edition) {
        let present = spec::DATA_API_LOGINS.iter().filter(|r| self.roles.contains_key(**r)).count();
        if present == spec::DATA_API_LOGINS.len() {
            let (tier, cpu, running) = self.sizing;
            let (size, platform, data) = crate::limits::database_pool_with_data(edition, tier, cpu, running);
            self.pool.size = size;
            self.pool.platform = platform;
            self.pool.data = Some(data);
        } else if present > 0 {
            for role in spec::DATA_API_LOGINS {
                self.roles.remove(role);
            }
        }
    }
}

/// The apps of one environment (fleet-protocol.md "One Postgres for the apps of a workspace"): what
/// each says in its startup message leads to a login above, from these containers alone.
#[derive(Serialize)]
struct AppRoutes {
    instances: Vec<AppInstance>,
    databases: Vec<AppLogin>,
}

#[derive(Serialize)]
struct AppInstance {
    address: String,
    node_id: Uuid,
    /// Where the routers ask whether it still has the address.
    url: String,
}

#[derive(Serialize)]
struct AppLogin {
    user: String,
    database: String,
    #[serde(rename = "ref")]
    db_ref: String,
    login: String,
}

/// The response body, written one database at a time.
struct Writer {
    body: Vec<u8>,
    databases: usize,
}

impl Writer {
    fn new(generation: i64, scram_mock_secret: &str, capacity: usize) -> AppResult<Self> {
        let mut body = Vec::with_capacity(capacity);
        // `scram_mock_secret`: shared fake-verifier secret for unknown users
        // (extension; the router derives per-user mock salts from it).
        write!(body, "{{\"generation\":{generation},\"scram_mock_secret\":").map_err(AppError::internal)?;
        serde_json::to_writer(&mut body, scram_mock_secret).map_err(AppError::internal)?;
        body.extend_from_slice(b",\"databases\":[");
        Ok(Self { body, databases: 0 })
    }

    fn push(&mut self, route: &Route) -> AppResult<()> {
        if self.databases > 0 {
            self.body.push(b',');
        }
        serde_json::to_writer(&mut self.body, route).map_err(AppError::internal)?;
        self.databases += 1;
        Ok(())
    }

    /// `apps` is there only when there is one.
    fn finish(mut self, apps: &[AppRoutes]) -> AppResult<(Vec<u8>, usize)> {
        self.body.push(b']');
        if !apps.is_empty() {
            self.body.extend_from_slice(b",\"apps\":");
            serde_json::to_writer(&mut self.body, apps).map_err(AppError::internal)?;
        }
        self.body.push(b'}');
        if self.body.capacity() - self.body.len() > self.body.len() / 8 {
            self.body.shrink_to_fit();
        }
        Ok((self.body, self.databases))
    }
}

fn mode_of(role: &str) -> &'static str {
    if role == "app" || role.starts_with("project_") { "transaction" } else { "session" }
}

fn scram(iterations: i32, salt: &[u8], stored_key: &[u8], server_key: &[u8]) -> Scram {
    Scram {
        iterations,
        salt: BASE64.encode(salt),
        stored_key: BASE64.encode(stored_key),
        server_key: BASE64.encode(server_key),
        previous: None,
    }
}

fn route_of(row: &repo::databases::RouteRow, edition: crate::config::Edition) -> Route {
    let tier = DatabaseTier::parse(&row.tier).unwrap_or(DatabaseTier::Free);
    let upstream = match (row.instance_id, row.node_id, &row.address, &row.overlay_address) {
        (Some(instance_id), Some(node_id), Some(address), Some(overlay)) => Some(Upstream {
            instance_id,
            node_id,
            address: address.clone(),
            port: spec::PORT,
            wake_url: format!("https://{overlay}:8491/node/v1/instances/{instance_id}/wake"),
        }),
        _ => None,
    };
    Route {
        db_ref: row.db_ref.clone(),
        database_id: row.id,
        status: row.status.clone(),
        upstream,
        pool: {
            // Never more than the running Postgres has room for (database.md "Self-hosted servers").
            let (size, platform) = if row.kind == DatabaseKind::Apps.as_str() {
                // The control plane's own login does not go there.
                (crate::limits::app_pool(row.running_max_connections), 1)
            } else {
                crate::limits::database_pool(edition, tier, row.node_cpu_millis, row.running_max_connections)
            };
            Pool { size, max_clients: spec::max_clients(edition, tier), platform, data: None }
        },
        roles: BTreeMap::new(),
        logins: Vec::with_capacity(4),
        traffic: row.traffic.clone(),
        sizing: (tier, row.node_cpu_millis, row.running_max_connections),
    }
}

/// Adds a role's upstream key and its own login (nothing for a database
/// without credentials: a LEFT JOIN row).
fn add_credential(
    state: &AppState,
    route: &mut Route,
    row: repo::databases::RouteRow,
    with_platform: bool,
    with_data: bool,
) -> AppResult<()> {
    let (Some(role), Some(key_id), Some(sealed), Some(iterations), Some(salt), Some(stored_key), Some(server_key)) = (
        row.role,
        row.client_key_key_id,
        row.client_key_sealed,
        row.iterations,
        row.salt,
        row.stored_key,
        row.server_key,
    ) else {
        return Ok(());
    };
    if role == spec::PLATFORM_ROLE && !with_platform {
        return Ok(());
    }
    // In the Postgres of the apps only they have a login ([`add_app`]).
    if row.kind == DatabaseKind::Apps.as_str() {
        return Ok(());
    }
    // The Data API's two roles: upstream keys for the routers' `data` listener only, once every
    // router knows them.
    let data_role = spec::DATA_API_LOGINS.contains(&role.as_str());
    if data_role && !with_data {
        return Ok(());
    }
    let client_key = state.keyring.open(&key_id, &sealed, Aad::DbClientKey { database_id: row.id, role: &role })?;
    // The old keys were sealed as current ones and moved as they are.
    let previous = match (
        row.previous_client_key_key_id,
        row.previous_client_key_sealed,
        row.previous_stored_key,
        row.previous_server_key,
        row.previous_until,
    ) {
        (Some(key_id), Some(sealed), Some(stored_key), Some(server_key), Some(until)) => {
            let client_key =
                state.keyring.open(&key_id, &sealed, Aad::DbClientKey { database_id: row.id, role: &role })?;
            Some((client_key, stored_key, server_key, until))
        }
        _ => None,
    };
    route.roles.insert(
        role.clone(),
        RoleKey {
            client_key: BASE64.encode(&client_key),
            server_key: BASE64.encode(&server_key),
            previous: previous.as_ref().map(|(client_key, _, server_key, until)| PreviousRoleKey {
                client_key: BASE64.encode(client_key),
                server_key: BASE64.encode(server_key),
                until: *until,
            }),
        },
    );
    // `platform` has an upstream key (trusted mode on the `control`
    // listener) and no login: nothing on the `pg` listener may use it. The
    // Data API's roles neither: only the `data` listener logs in with them.
    if role == spec::PLATFORM_ROLE || data_role {
        return Ok(());
    }
    let mut login_scram = scram(iterations, &salt, &stored_key, &server_key);
    login_scram.previous = previous.map(|(_, stored_key, server_key, until)| PreviousScram {
        stored_key: BASE64.encode(&stored_key),
        server_key: BASE64.encode(&server_key),
        until,
    });
    route.logins.push(Login {
        user: role.clone(),
        database: None,
        mode: mode_of(&role),
        scram: login_scram,
        role,
        expires_at: None,
    });
    Ok(())
}

/// 2999-01-01: a route has to say how long an earlier password counts, and here a release ends it.
fn until_released() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(32_472_144_000).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// An app's login: checked with the password of its compose file, and with the one of the release
/// before until that is gone; upstream with the role's own secret, which nobody was told.
fn add_app(state: &AppState, route: &mut Route, row: &AppRouteRow) -> AppResult<()> {
    let aad = Aad::DbClientKey { database_id: row.database_id, role: &row.name };
    let client_key = state.keyring.open(&row.client_key_key_id, &row.client_key_sealed, aad)?;
    let key = RoleKey {
        client_key: BASE64.encode(&client_key),
        server_key: BASE64.encode(&row.role_server_key),
        previous: None,
    };
    route.roles.insert(row.name.clone(), key);
    let mut scram = scram(row.iterations, &row.salt, &row.stored_key, &row.server_key);
    if let (Some(stored_key), Some(server_key)) = (&row.previous_stored_key, &row.previous_server_key) {
        scram.previous = Some(PreviousScram {
            stored_key: BASE64.encode(stored_key),
            server_key: BASE64.encode(server_key),
            until: until_released(),
        });
    }
    route.logins.push(Login {
        user: row.name.clone(),
        role: row.name.clone(),
        database: Some(row.name.clone()),
        mode: "session",
        scram,
        expires_at: None,
    });
    Ok(())
}

/// The environments with such a database, each with what its containers say and where they are. An
/// environment whose containers are still to come is there without one.
fn app_routes(rows: &[AppRouteRow], instances: Vec<AppRouteInstance>) -> Vec<AppRoutes> {
    let mut routes: BTreeMap<Uuid, AppRoutes> = BTreeMap::new();
    for row in rows {
        let route = routes
            .entry(row.environment_id)
            .or_insert_with(|| AppRoutes { instances: Vec::new(), databases: Vec::new() });
        let mut login = |user: &str, database: &str| {
            route.databases.push(AppLogin {
                user: user.to_owned(),
                database: database.to_owned(),
                db_ref: row.db_ref.clone(),
                login: row.name.clone(),
            });
        };
        login(&row.app_user, &row.app_database);
        if let (Some(user), Some(database)) = (&row.previous_user, &row.previous_database)
            && (user, database) != (&row.app_user, &row.app_database)
        {
            login(user, database);
        }
    }
    for i in instances {
        if let Some(route) = routes.get_mut(&i.environment_id) {
            let url = format!("https://{}:8491/node/v1/instances/{}", i.overlay_address, i.id);
            route.instances.push(AppInstance { address: i.address, node_id: i.node_id, url });
        }
    }
    routes.into_values().collect()
}

/// Builds the snapshot of `generation` (or newer) from the database. Rows
/// are streamed and each database is serialized as soon as it is complete,
/// so memory is about one copy of the body (not rows + structs + body).
/// `roles.platform` is included when the gate of this generation is open and
/// `allow_platform`; the Data API's roles and `pool.data` likewise with `allow_data`.
async fn build(state: &AppState, allow_platform: bool, allow_data: bool) -> AppResult<Snapshot> {
    let started = Instant::now();
    let hint = state.databases.routes.cached_len() + 64 * 1024;
    let mut conn = state.db.acquire().await?;
    let mut tx = conn.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY").await?;
    let generation = repo::databases::routes_generation(&mut *tx).await?;
    let platform = allow_platform && repo::databases::routes_platform(&mut *tx).await?;
    let data = allow_data && repo::databases::routes_data(&mut *tx).await?;
    let edition = state.config.console.edition;
    let mut sessions: HashMap<Uuid, Vec<repo::databases::RouteSessionRow>> = HashMap::new();
    for session in repo::databases::route_sessions(&mut tx).await? {
        sessions.entry(session.database_id).or_default().push(session);
    }
    let app_rows = repo::app_databases::route_rows(&mut tx).await?;
    let app_instances =
        if app_rows.is_empty() { Vec::new() } else { repo::app_databases::route_instances(&mut tx).await? };
    let mock = BASE64.encode(&state.databases.scram_mock);
    let mut out = Writer::new(generation, &mock, hint)?;
    let mut flush = |out: &mut Writer, mut route: Route| -> AppResult<()> {
        route.settle_data(edition);
        for session in sessions.remove(&route.database_id).unwrap_or_default() {
            route.logins.push(Login {
                user: session.login,
                database: None,
                mode: "session",
                scram: scram(session.iterations, &session.salt, &session.stored_key, &session.server_key),
                role: session.role,
                expires_at: Some(session.expires_at),
            });
        }
        let id = route.database_id;
        for app in app_rows.iter().filter(|a| a.database_id == id) {
            add_app(state, &mut route, app)?;
        }
        out.push(&route)
    };
    {
        let mut rows = repo::databases::route_rows(&mut tx);
        let mut current: Option<Route> = None;
        while let Some(row) = rows.try_next().await? {
            if current.as_ref().is_none_or(|r| r.database_id != row.id) {
                if let Some(done) = current.take() {
                    flush(&mut out, done)?;
                }
                current = Some(route_of(&row, edition));
            }
            if let Some(route) = current.as_mut() {
                add_credential(state, route, row, platform, data)?;
            }
        }
        if let Some(done) = current.take() {
            flush(&mut out, done)?;
        }
    }
    tx.commit().await?;
    conn.done();
    let (body, databases) = out.finish(&app_routes(&app_rows, app_instances))?;
    Ok(Snapshot { generation, body: Arc::new(body), databases, build_time: started.elapsed(), platform, data })
}

/// The snapshot for the current generation (built at most once per
/// generation and replica).
pub async fn snapshot(state: &AppState) -> AppResult<Arc<Snapshot>> {
    let hub = &state.databases.routes;
    let generation = repo::databases::routes_generation(&state.db).await?;
    if let Some(cached) = hub.cached(generation) {
        return Ok(cached);
    }
    let _guard = hub.building.lock().await;
    if let Some(cached) = hub.cached(generation) {
        return Ok(cached);
    }
    let built = Arc::new(build(state, true, true).await?);
    tracing::debug!(
        generation = built.generation,
        databases = built.databases,
        bytes = built.body.len(),
        build_ms = built.build_time.as_millis() as u64,
        "routes snapshot built"
    );
    hub.store(built.clone());
    hub.publish(built.generation);
    Ok(built)
}

/// The snapshot for one router: without `roles.platform` when the shared one
/// carries it and this router has not reported a version that understands
/// it (it fetches routes before its first report, which bumps the
/// generation: [`record_report`]), and without the Data API's roles and
/// `pool.data` in the same way.
async fn snapshot_for(state: &AppState, router: Uuid) -> AppResult<Arc<Snapshot>> {
    let shared = snapshot(state).await?;
    if !shared.platform && !shared.data {
        return Ok(shared);
    }
    let version = repo::databases::router_version(&state.db, router).await?;
    let platform_ok = !shared.platform || version.as_deref().is_some_and(understands_platform);
    let data_ok = !shared.data || version.as_deref().is_some_and(understands_data);
    if platform_ok && data_ok {
        return Ok(shared);
    }
    let hub = &state.databases.routes;
    let slot = if platform_ok { &hub.before_data } else { &hub.fallback };
    if let Some(cached) = cached_in(slot, shared.generation) {
        return Ok(cached);
    }
    let _guard = hub.building.lock().await;
    if let Some(cached) = cached_in(slot, shared.generation) {
        return Ok(cached);
    }
    let built = Arc::new(build(state, platform_ok, false).await?);
    store_in(slot, built.clone());
    Ok(built)
}

pub enum Routes {
    State(Arc<Snapshot>),
    Unchanged,
}

/// Long-poll: answers at once when the generation is newer than `since`,
/// otherwise waits for a bump (or `wait`).
pub async fn routes(
    state: &AppState,
    router: Uuid,
    since: i64,
    wait: Duration,
    slot: Option<&crate::http::inflight::Slot>,
) -> AppResult<Routes> {
    let hub = &state.databases.routes;
    let (mut rx, waiting) = hub.subscribe();
    if waiting >= MAX_WAITERS {
        return Err(AppError::rate_limited(1));
    }
    let generation = repo::databases::routes_generation(&state.db).await?;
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
    Ok(Routes::State(snapshot_for(state, router).await?))
}

/// Most databases one router report may carry.
const REPORT_MAX_DATABASES: usize = 20_000;

fn small(n: u64) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// `POST /agent/v1/router/report`: per-database router statistics.
pub async fn record_report(
    state: &AppState,
    instance_id: uuid::Uuid,
    node_id: uuid::Uuid,
    report: crate::fleet::model::RouterReport,
) -> AppResult<()> {
    let mut v = crate::validation::Validator::new();
    if report.router_version.is_empty() || report.router_version.len() > 64 {
        v.error("router_version", "invalid_format");
    }
    if report.databases.len() > REPORT_MAX_DATABASES {
        v.error("databases", "too_many");
    }
    v.finish()?;
    let stats: Vec<repo::databases::RouterStat<'_>> = report
        .databases
        .iter()
        .filter(|d| d.db_ref.len() == 14)
        .map(|d| {
            let wakes = d.wakes.as_ref();
            let measured = wakes.is_some_and(|w| w.count > 0);
            let pick = |f: fn(&crate::fleet::model::WakeReport) -> u64| wakes.filter(|_| measured).map(|w| small(f(w)));
            repo::databases::RouterStat {
                db_ref: &d.db_ref,
                clients: small(d.clients),
                server_connections: small(d.server_connections),
                waiting: small(d.waiting),
                wakes: wakes.map_or(0, |w| small(w.count)),
                p50: pick(|w| w.p50_ms),
                p95: pick(|w| w.p95_ms),
                max: pick(|w| w.max_ms),
                errors: small(d.errors),
                transactions: d.transactions.as_ref().and_then(|t| t.stored()),
                queue_wait: d.queue_wait.as_ref().and_then(|t| t.stored()),
                bytes_to_client: i64::try_from(d.bytes_to_client).unwrap_or(i64::MAX),
                traffic: d.traffic.as_ref().filter(|t| t.rejected + t.warned + t.denied > 0).map(|t| {
                    serde_json::json!({ "rejected": small(t.rejected), "warned": small(t.warned), "denied": small(t.denied) })
                }),
            }
        })
        .collect();
    // Counted since the router's last report: into the minute (OB-01).
    let counts: Vec<(&str, i64, i64, Option<i64>)> = report
        .databases
        .iter()
        .filter(|d| d.db_ref.len() == 14)
        .map(|d| {
            let transactions = d.transactions.as_ref().map_or(0, |t| i64::try_from(t.count).unwrap_or(i64::MAX));
            let wakes = d.wakes.as_ref().map_or(0, |w| i64::from(small(w.count)));
            let p95 = d.wakes.as_ref().filter(|w| w.count > 0).map(|w| i64::from(small(w.p95_ms)));
            (d.db_ref.as_str(), transactions, wakes, p95)
        })
        .collect();
    let mut tx = state.db.begin().await?;
    let new_version = repo::databases::record_router_report(
        &mut tx,
        instance_id,
        node_id,
        &report.router_version,
        report.pg_tls,
        &stats,
    )
    .await?;
    repo::databases::record_router_metrics(&mut tx, &counts).await?;
    // Until its version is known a router gets routes without the newer roles ([`snapshot_for`]). The
    // gates below may be open already (a restored server brings them back so): then only this gives it the rest.
    Effects { routes_changed: new_version, ..Effects::default() }.commit(state, tx).await?;
    refresh_platform_gate(state).await
}

/// Re-reads the generation when routers wait (lost notifications).
pub async fn resync(state: &AppState) {
    if !state.databases.routes.has_waiters() {
        return;
    }
    match repo::databases::routes_generation(&state.db).await {
        Ok(generation) => state.databases.routes.publish(generation),
        Err(err) => tracing::warn!(error = %err, "routes generation resync failed"),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn pooling_modes() {
        assert_eq!(mode_of("app"), "transaction");
        assert_eq!(mode_of("project_ab12cd34ef56gh"), "transaction");
        assert_eq!(mode_of("migration"), "session");
        assert_eq!(mode_of("readonly"), "session");
    }

    #[test]
    fn platform_router_versions() {
        for ok in ["0.4.0", "0.4.1", "0.10.0", "1.0.0", "0.4.0+build.7", "0.5.0-rc.1"] {
            assert!(understands_platform(ok), "{ok}");
        }
        for old in ["0.3.0", "0.3.99", "0.4.0-rc.1", "0.4", "0.4.0.1", "v0.4.0", "", "x", "0.4.x", "-1.4.0"] {
            assert!(!understands_platform(old), "{old}");
        }
    }

    #[test]
    fn data_router_versions_and_gate() {
        for ok in ["0.5.0", "0.5.1", "1.0.0", "0.5.0+build"] {
            assert!(understands_data(ok), "{ok}");
        }
        for old in ["0.4.0", "0.4.9", "0.5.0-rc.1", "", "x", "0.5"] {
            assert!(!understands_data(old), "{old}");
        }
        let v = |s: &str| Some(s.to_owned());
        assert!(!data_ready(&[]));
        assert!(data_ready(&[v("0.5.0"), v("0.6.0")]));
        assert!(!data_ready(&[v("0.5.0"), v("0.4.0")]), "one router without the data listener");
        assert!(!data_ready(&[v("0.5.0"), None]));
        assert!(platform_ready(&[v("0.4.0")]) && !data_ready(&[v("0.4.0")]));
    }

    #[test]
    fn an_app_comes_in_from_the_containers_of_its_environment() {
        let (shop, blog) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let row = |environment_id: Uuid, name: &str, previous: Option<(&str, &str)>| AppRouteRow {
            database_id: Uuid::from_u128(9),
            environment_id,
            db_ref: "abcdefghij0123".to_owned(),
            name: name.to_owned(),
            app_user: "app".to_owned(),
            app_database: "orders".to_owned(),
            iterations: 4096,
            salt: Vec::new(),
            stored_key: Vec::new(),
            server_key: Vec::new(),
            previous_user: previous.map(|p| p.0.to_owned()),
            previous_database: previous.map(|p| p.1.to_owned()),
            previous_stored_key: previous.map(|_| Vec::new()),
            previous_server_key: previous.map(|_| Vec::new()),
            role_server_key: Vec::new(),
            client_key_key_id: String::new(),
            client_key_sealed: Vec::new(),
        };
        let at = |environment_id: Uuid, id: u128| AppRouteInstance {
            environment_id,
            id: Uuid::from_u128(id),
            node_id: Uuid::from_u128(5),
            address: "10.96.1.7".to_owned(),
            overlay_address: "10.90.0.3".to_owned(),
        };
        let rows = [
            row(shop, "a_00000001", Some(("app", "shop"))),
            // Only its password is another one.
            row(blog, "a_00000002", Some(("app", "orders"))),
        ];
        let routes = app_routes(&rows, vec![at(shop, 7), at(Uuid::from_u128(3), 8)]);
        let way = |database: &str, login: &str| {
            let db_ref = "abcdefghij0123";
            json!({ "user": "app", "database": database, "ref": db_ref, "login": login })
        };
        assert_eq!(
            serde_json::to_value(routes).unwrap(),
            json!([
                { "instances": [{ "address": "10.96.1.7", "node_id": Uuid::from_u128(5),
                                  "url": format!("https://10.90.0.3:8491/node/v1/instances/{}", Uuid::from_u128(7)) }],
                  "databases": [way("orders", "a_00000001"), way("shop", "a_00000001")] },
                { "instances": [], "databases": [way("orders", "a_00000002")] },
            ])
        );
    }

    #[test]
    fn platform_gate_needs_every_router() {
        let v = |s: &str| Some(s.to_owned());
        assert!(!platform_ready(&[]), "no router reported anything");
        assert!(platform_ready(&[v("0.4.0")]));
        assert!(platform_ready(&[v("0.4.0"), v("0.5.2")]));
        assert!(!platform_ready(&[v("0.4.0"), v("0.3.0")]), "one old router");
        assert!(!platform_ready(&[v("0.4.0"), None]), "one router has not reported");
    }

    #[tokio::test]
    async fn publish_wakes_only_newer() {
        let hub = RoutesHub::default();
        let (mut rx, waiting) = hub.subscribe();
        assert_eq!(waiting, 0);
        hub.publish(3);
        assert!(rx.has_changed().unwrap_or(false));
        assert_eq!(*rx.borrow_and_update(), 3);
        hub.publish(2);
        assert!(!rx.has_changed().unwrap_or(true));
    }
}
