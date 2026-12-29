//! The deployment controller: moves deployments through their statuses,
//! releases them (compute.md "Release (DP-08)") and keeps every service
//! runtime at its replica count.
//!
//! It runs inside the scheduler loop, under the scheduler's advisory lock,
//! and only looks at environments in the attention queue
//! (`compute_attention`): there is no task per service or deployment.
//! Changes queue the environment after they commit; timers (health
//! deadlines, drains) queue it again with a delay; a periodic resync queues
//! everything in case a notification was lost.
//!
//! One environment is reconciled in one transaction, its row locked first.
//! Each call takes one step and asks to be called again when more can be
//! done at once, so the rows it reads are never stale.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::apps::backups::{self, Before};
use crate::apps::containers::{self, Beginning, Databases, Prepared};
use crate::apps::restores::{self, Gate};
use crate::compute::config::{ServiceConfig, of_a_compose_file};
use crate::compute::release::{self, Drain, Observed, Phase, Report, ServiceState, Step, Strategy};
use crate::compute::spec::{self, Routers, SpecInput};
use crate::compute::{ROUTER_WORKLOAD, choice, hostnames, jobs, needs};
use crate::config::{Config, Edition};
use crate::db::user_migrations::MigrationPlan;
use crate::domain::{ApprovalAction, DeploymentStatus, EnvironmentKind, NodeHealth, NodeStatus, Pool, ServiceKind};
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::fleet::scheduler::{
    Placed, SchedNode, Share, most_room, place_app, place_apps, place_as, pool_of, servers_for,
};
use crate::fleet::{DISKS_SINCE, agent_knows};
use crate::models::AddonRef;
use crate::repo;
use crate::repo::app_backups::DiskRow;
use crate::repo::audit::Resource;
use crate::repo::compute::{AppInstanceRow, DeploymentRow, DeploymentServiceRow, EnvRow, RuntimeRow};
use crate::service::{AuditCtx, app_builds, compute, deployments, disk_restores};
use crate::state::AppState;

/// Environments per round, rounds per pass.
const BATCH: i64 = 50;
const ROUNDS: usize = 8;
/// A runtime that cannot be placed is looked at again this often.
const CAPACITY_RETRY_S: f64 = 15.0;
/// A cron instance with a run in progress is looked at again this often.
const CRON_RECHECK_S: f64 = 10.0;
const FAILED_RETRY_S: f64 = 5.0;
/// A deployment whose job runs is looked at again this often (the job also
/// queues the environment when it ends).
const JOB_RECHECK_S: f64 = 5.0;
/// How long a deployment waits for a database that is being created.
const DATABASE_WAIT: time::Duration = time::Duration::minutes(15);
/// Somebody waits for the first page of a project: its new database is looked at again this often.
const NEW_DATABASE_RECHECK_S: f64 = 1.0;
/// How long a server may fetch an image of an app: some are larger than a GiB, and it is somebody
/// else's registry. The time that the service has to become healthy begins after it.
const PULL_WAIT: time::Duration = time::Duration::hours(1);
/// A deployment whose images are fetched is looked at again this often.
const PULL_RECHECK_S: f64 = 30.0;
/// An update whose backup is made is looked at again this often. Whoever ends the backup queues it as well.
const BACKUP_RECHECK_S: f64 = 60.0;
/// How far the memory of a service grows by itself ([`grows`]).
const GROWS_TO: i64 = 2 << 30;
/// How long a container that serves counts as new: what it runs out of until then, nobody could know before.
const SETTLES: time::Duration = time::Duration::minutes(10);
/// How long the first deployment of a preview waits until what was added to the preview runs.
const ADDON_WAIT: time::Duration = time::Duration::minutes(5);

/// What one pass left behind.
#[derive(Debug, Default)]
pub struct Pass {
    /// Another pass should follow at once.
    pub more: bool,
    /// The next timer of the attention queue.
    pub next: Option<Duration>,
}

/// Nodes and what is placed on them, kept current through one pass.
struct Capacity {
    nodes: Vec<SchedNode>,
    used: HashMap<Uuid, (i64, i64)>,
}

impl Capacity {
    async fn load(conn: &mut PgConnection) -> AppResult<Self> {
        let nodes = repo::workloads::load_sched_nodes(conn).await?;
        let used = repo::databases::node_usage(&mut *conn).await?.into_iter().map(|(n, c, m)| (n, (c, m))).collect();
        Ok(Self { nodes, used })
    }

    fn node(&self, id: Uuid) -> Option<&SchedNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Down, removed (gone from the list) or unknown.
    fn is_down(&self, id: Uuid) -> bool {
        self.node(id).is_none_or(|n| n.health == NodeHealth::Down || n.status == NodeStatus::Removed)
    }

    /// The node is being emptied: its instances move once replacements run.
    fn is_draining(&self, id: Uuid) -> bool {
        self.node(id).is_some_and(|n| n.status == NodeStatus::Draining)
    }

    /// Nothing has been heard of it for some seconds, as of a busy server now and then. It is down
    /// soon, or there again.
    fn is_silent(&self, id: Uuid) -> bool {
        self.node(id).is_some_and(|n| n.status == NodeStatus::Ready && n.health == NodeHealth::Suspect)
    }

    /// Places `count` instances of `spec` (what they count: [`Placed::of_instance`]) or none, on `home` only when they
    /// have one ([`World::home`]). Those of a compose file have to, and those with a disk. `had_one`: they had their
    /// place already ([`servers_for`]).
    fn place(
        &mut self,
        count: usize,
        cpu: i64,
        memory: i64,
        spec: &Value,
        home: Option<Uuid>,
        had_one: bool,
    ) -> Option<Vec<Uuid>> {
        let what = Placed::of_instance("container", None, spec);
        let servers = servers_for(&self.nodes, had_one);
        let home = if goes_home(spec) { Some(home?) } else { home };
        let mut used = self.used.clone();
        let mut placed = Vec::with_capacity(count);
        for _ in 0..count {
            let node = match home {
                Some(_) => place_app(&servers, &used, cpu, memory, what, home),
                None => place_as(&servers, &used, Pool::Compute, cpu, memory, what, &[]),
            };
            let node = node.ok()?;
            let (cpu, memory) = self.counted(node, cpu, memory, what);
            let entry = used.entry(node).or_insert((0, 0));
            entry.0 += cpu;
            entry.1 += memory;
            placed.push(node);
        }
        self.used = used;
        Some(placed)
    }

    /// What an instance counts on `node`.
    fn counted(&self, node: Uuid, cpu: i64, memory: i64, what: Placed) -> (i64, i64) {
        Share::on(pool_of(&self.nodes, node).unwrap_or(Pool::Compute), what).count(cpu, memory)
    }

    fn release(&mut self, node: Uuid, cpu: i64, memory: i64, spec: &Value) {
        let (cpu, memory) = self.counted(node, cpu, memory, Placed::of_instance("container", None, spec));
        if let Some(entry) = self.used.get_mut(&node) {
            entry.0 = (entry.0 - cpu).max(0);
            entry.1 = (entry.1 - memory).max(0);
        }
    }
}

/// Whether a container runs only where the disks of its environment are ([`home`]).
fn goes_home(spec: &Value) -> bool {
    spec::of_a_stack(spec) || spec::keeps(spec)
}

/// The servers that apps can go to whose own is lost, one app after the other.
pub struct Homes {
    capacity: Capacity,
    /// What each has left on its disk for them. Not here: it has not said it.
    free: HashMap<Uuid, i64>,
}

impl Homes {
    /// As they are now. An app whose disks are still on their way counts there already.
    pub async fn now(conn: &mut PgConnection) -> AppResult<Self> {
        let mut homes = Self { capacity: Capacity::load(conn).await?, free: HashMap::new() };
        let nodes: Vec<Uuid> = homes.capacity.nodes.iter().map(|node| node.id).collect();
        let versions = repo::fleet::agent_versions(&mut *conn, &nodes).await?;
        for node in &mut homes.capacity.nodes {
            node.knows_apps = agent_knows(versions.get(&node.id).map(String::as_str), DISKS_SINCE);
            if let Some((used, free)) = repo::app_restores::room(&mut *conn, node.id).await? {
                homes.free.insert(node.id, free - restores::reserve(used + free));
            }
        }
        for of in repo::app_restores::awaited(&mut *conn).await? {
            let each = all_at_home(&repo::compute::runtimes_of_environment(&mut *conn, of.environment_id).await?);
            // What has come is in what the server says.
            let bytes = match of.set_id {
                Some(set_id) if of.state != "filled" => {
                    repo::app_restores::disk_bytes(&mut *conn, set_id, of.backup_id).await?
                }
                _ => 0,
            };
            homes.take(of.node_id, &each, bytes);
        }
        Ok(homes)
    }

    fn take(&mut self, node: Uuid, each: &[(i64, i64)], disk_bytes: i64) {
        for &(cpu, memory) in each {
            let (cpu, memory) = self.capacity.counted(node, cpu, memory, Placed::App);
            let entry = self.capacity.used.entry(node).or_insert((0, 0));
            *entry = (entry.0 + cpu, entry.1 + memory);
        }
        if let Some(free) = self.free.get_mut(&node) {
            *free -= disk_bytes;
        }
    }

    /// The one with room for all containers of this app and for its disks. They count there from then on. Err: what
    /// is missing, in words for a person.
    pub async fn find(
        &mut self,
        conn: &mut PgConnection,
        environment_id: Uuid,
        disk_bytes: i64,
    ) -> AppResult<Result<Uuid, &'static str>> {
        let each = all_at_home(&repo::compute::runtimes_of_environment(&mut *conn, environment_id).await?);
        Ok(self.find_for(&each, disk_bytes))
    }

    /// The same for containers of `each`, `(cpu, memory)`.
    pub fn find_for(&mut self, each: &[(i64, i64)], disk_bytes: i64) -> Result<Uuid, &'static str> {
        let fits = |node: &&SchedNode| self.free.get(&node.id).is_none_or(|free| disk_bytes <= (*free).max(0));
        let nodes: Vec<SchedNode> = self.capacity.nodes.iter().filter(fits).cloned().collect();
        if nodes.is_empty() && !self.capacity.nodes.is_empty() {
            return Err("no server has enough room on its disk");
        }
        // They had their places on the one that is lost: another of its size has to be large enough, also when its agent
        // keeps more for the server than that one did.
        let node = place_apps(&servers_for(&nodes, true), &self.capacity.used, each).map_err(no_home)?;
        self.take(node, each, disk_bytes);
        Ok(node)
    }
}

/// The routers app instances talk to, as placed right now.
pub async fn routers(conn: &mut PgConnection, config: &Config) -> AppResult<Routers> {
    let edge = if config.cloud() { None } else { repo::compute::router_address(&mut *conn, ROUTER_WORKLOAD).await? };
    Ok(Routers {
        http: repo::compute::router_overlays(&mut *conn, ROUTER_WORKLOAD).await?,
        db: repo::compute::router_overlays(&mut *conn, crate::db::ROUTER_WORKLOAD).await?,
        // The agent's hosts file takes IPv4 only.
        edge: edge.filter(|a| a.parse::<std::net::Ipv4Addr>().is_ok()),
    })
}

/// One controller pass (a few rounds over the due environments).
pub async fn run_pass(state: &AppState) -> AppResult<Pass> {
    let mut conn = state.db.acquire().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(repo::fleet::SCHEDULER_LOCK)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        return Ok(Pass { more: false, next: Some(Duration::from_millis(250)) });
    }
    // A session lock: until it is given up, this connection never goes back to the pool.
    conn.close_on_drop();
    let mut effects = Effects::default();
    let result = pass(&mut conn, state, &mut effects).await;
    let unlocked =
        sqlx::query("SELECT pg_advisory_unlock($1)").bind(repo::fleet::SCHEDULER_LOCK).execute(&mut *conn).await;
    if unlocked.is_ok() {
        conn.reuse();
    }
    // What the committed changes lead to (route bumps, restarts after a rotation) opens
    // connections of its own: this one goes back first, so the pass holds one at a time.
    conn.done();
    effects.kick = false;
    effects.apply(state).await;
    result
}

async fn pass(conn: &mut PgConnection, state: &AppState, effects: &mut Effects) -> AppResult<Pass> {
    // Instances carry router addresses (hosts, isolation): when the router
    // set changes, every environment converges.
    let routers = routers(conn, &state.config).await?;
    let stored = routers.stored();
    if repo::compute::stored_routers(&mut *conn).await? != stored {
        repo::compute::set_stored_routers(&mut *conn, &stored).await?;
        repo::compute::enqueue_all(&mut *conn).await?;
    }

    // Environments with instances on a node that went down, came back or
    // is being drained.
    let seen: HashMap<Uuid, (NodeStatus, NodeHealth)> =
        repo::workloads::load_sched_nodes(conn).await?.into_iter().map(|n| (n.id, (n.status, n.health))).collect();
    let changed: Vec<Uuid> = {
        let mut known = match state.compute.nodes.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let changed = seen.iter().filter(|(id, now)| known.get(*id) != Some(*now)).map(|(id, _)| *id).collect();
        *known = seen;
        changed
    };
    if !changed.is_empty() {
        repo::compute::enqueue_for_nodes(&mut *conn, &changed).await?;
        // Upstreams on a node that went down or came back (a node that
        // reports again after `down` does so without any instance change).
        effects.http_routes_changed = true;
    }

    let mut more = false;
    // What an app's release asks of the database controller, which runs before this one in each turn.
    let mut asked = false;
    for round in 0..ROUNDS {
        let ids = repo::compute::take_due(&mut *conn, BATCH).await?;
        if ids.is_empty() {
            break;
        }
        let mut capacity = Capacity::load(conn).await?;
        for id in &ids {
            let mut tx = conn.begin().await?;
            let mut cx = Cx::new(state, &routers);
            match reconcile(&mut tx, &mut cx, &mut capacity, *id).await {
                Ok(()) => {
                    let nodes: Vec<Uuid> = cx.nodes.iter().copied().collect();
                    effects.bumped.extend(repo::fleet::bump_generations(&mut tx, &nodes, false).await?);
                    tx.commit().await?;
                    effects.http_routes_changed |= cx.routes;
                    // Jobs read their row: they start after the commit.
                    for (deployment_id, kind) in std::mem::take(&mut cx.jobs) {
                        jobs::spawn(state, deployment_id, kind);
                    }
                    effects.restart.extend(std::mem::take(&mut cx.restarts));
                    asked |= cx.effects.kick;
                    effects.merge(std::mem::take(&mut cx.effects));
                    if let Some(delay) = cx.requeue {
                        repo::compute::enqueue(&mut *conn, &[*id], delay).await?;
                    }
                }
                Err(err) => {
                    drop(tx);
                    tracing::warn!(environment_id = %id, error = ?err, "environment reconcile failed");
                    repo::compute::enqueue(&mut *conn, &[*id], FAILED_RETRY_S).await?;
                    capacity = Capacity::load(conn).await?;
                }
            }
        }
        more = round + 1 == ROUNDS;
    }
    if state.compute.routes_dirty.take() {
        effects.http_routes_changed = true;
    }
    // What has been done above is committed: it does not wait for a disk that cannot be deleted.
    if crate::apps::on(&state.config) {
        if let Err(err) = crate::service::addons::purge(conn, effects).await {
            tracing::warn!(error = ?err, "the add-ons that were removed could not be looked at");
        }
        if let Err(err) = crate::apps::disks::pass(conn, state, effects).await {
            tracing::warn!(error = ?err, "the disks of apps could not be looked at");
        }
    }
    let next = repo::compute::next_due_in(&mut *conn).await?.map(|s| Duration::from_secs_f64(s.clamp(0.0, 3600.0)));
    Ok(Pass { more: more || asked, next })
}

/// Deployments whose approval expired fail (from the maintenance job).
pub async fn fail_expired(state: &AppState) -> AppResult<()> {
    let failed = repo::compute::fail_expired_approvals(&state.db).await?;
    let ctx = AuditCtx::system();
    let mut environments = Vec::new();
    for (id, number, workspace_id, project_id, environment_id) in failed {
        let name = format!("#{number}");
        let event = ctx
            .event(Some(workspace_id), "deployment.failed")
            .resource(Resource::new("deployment", id, &name))
            .project(project_id)
            .meta(json!({ "environment_id": environment_id, "status_message": "approval_expired" }));
        repo::audit::insert(&state.db, &event).await?;
        environments.push(environment_id);
    }
    crate::compute::attention(state, &environments).await;
    Ok(())
}

/// One environment's reconcile: what it read and what it leaves behind.
struct Cx<'a> {
    state: &'a AppState,
    routers: &'a Routers,
    now: OffsetDateTime,
    /// Nodes whose desired state changed.
    nodes: BTreeSet<Uuid>,
    /// HTTP routers must see a change.
    routes: bool,
    /// Look again after this many seconds.
    requeue: Option<f64>,
    /// Deployment jobs to start once this reconcile committed.
    jobs: Vec<(Uuid, &'static str)>,
    /// Environments to restart once this reconcile committed ([`managed_changed`]).
    restarts: Vec<Uuid>,
    /// What else has to follow its commit (the databases of an app).
    effects: Effects,
    /// The server of the environment's app, once it is known ([`home`]).
    home: Option<Uuid>,
}

impl<'a> Cx<'a> {
    fn new(state: &'a AppState, routers: &'a Routers) -> Self {
        Self {
            state,
            routers,
            now: OffsetDateTime::now_utc(),
            nodes: BTreeSet::new(),
            routes: false,
            requeue: None,
            jobs: Vec::new(),
            restarts: Vec::new(),
            effects: Effects::default(),
            home: None,
        }
    }

    fn again(&mut self, delay_s: f64) {
        let delay = delay_s.max(0.0);
        self.requeue = Some(self.requeue.map_or(delay, |d| d.min(delay)));
    }

    fn at(&mut self, when: OffsetDateTime) {
        // A little late rather than a little early: the timer must have passed.
        self.again((when - self.now).as_seconds_f64() + 0.05);
    }
}

/// What the environment looks like under its lock.
struct World {
    env: EnvRow,
    runtimes: Vec<RuntimeRow>,
    instances: Vec<AppInstanceRow>,
    /// One-off instances (release commands).
    one_offs: Vec<AppInstanceRow>,
    /// Names of the routed services (`<name>.internal`).
    internal: Vec<String>,
    /// Public names that lead to a self-hosted server itself (empty in the cloud).
    own_names: Vec<String>,
    /// Primary custom domain per service id.
    primary: Vec<(Uuid, String)>,
    /// `PUBLIC_EDGE_PORT`: service URLs carry it when it is not 443.
    edge_port: u16,
    /// The add-ons of the environment. For one of them: those that were added to the same one, itself too.
    added: Option<repo::addons::Beside>,
}

/// Where a service is found from outside, once it is routed and public. `primary`: the custom
/// domains that go before the default hostnames, by service.
pub fn address(primary: &[(Uuid, String)], edge_port: u16, rt: &RuntimeRow, apps_domain: &str) -> String {
    match primary.iter().find(|(id, _)| *id == rt.service_id) {
        Some((_, hostname)) => crate::config::edge_url(edge_port, hostname),
        None => crate::config::edge_url(edge_port, &hostnames::hostname(&rt.label, apps_domain)),
    }
}

impl World {
    fn runtime(&self, service_id: Uuid) -> Option<&RuntimeRow> {
        self.runtimes.iter().find(|r| r.service_id == service_id)
    }

    /// The preview that this was added to: a deployment there may wait for it ([`wait_for_addons`]).
    fn waiting(&self) -> Option<Uuid> {
        self.env.parent_id.filter(|_| self.env.kind == EnvironmentKind::Preview)
    }

    /// The server of the add-ons, once one of them has begun.
    fn beside(&self, cap: &Capacity) -> Option<Uuid> {
        self.added?.node_id.filter(|node| !cap.is_down(*node) && !cap.is_draining(*node))
    }

    /// Where what `spec` says has to go to be found by its names, or to find others by theirs: with its app or to its
    /// disks ([`home`]), or to the add-ons of the project.
    fn home(&self, cx: &Cx<'_>, cap: &Capacity, spec: &Value) -> Option<Uuid> {
        if goes_home(spec) {
            cx.home
        } else if spec::joins(spec) {
            self.beside(cap)
        } else {
            None
        }
    }

    /// compute.md "Variables at run time": a public routed service's URL,
    /// its primary custom domain else its default hostname.
    fn service_url(&self, rt: &RuntimeRow, apps_domain: &str) -> Option<String> {
        (rt.kind.routed() && rt.public).then(|| self.address(rt, apps_domain))
    }

    fn address(&self, rt: &RuntimeRow, apps_domain: &str) -> String {
        address(&self.primary, self.edge_port, rt, apps_domain)
    }

    /// `OXARIUM_URL`: the `web` service's URL, else the first public
    /// service's (by name); `None` without a public service.
    fn environment_url(&self, apps_domain: &str) -> Option<String> {
        let public = |rt: &&RuntimeRow| rt.kind.routed() && rt.public;
        let web = self.runtimes.iter().filter(public).find(|rt| rt.service_name == "web");
        let first = || self.runtimes.iter().filter(public).min_by(|a, b| a.service_name.cmp(&b.service_name));
        web.or_else(first).and_then(|rt| self.service_url(rt, apps_domain))
    }
}

async fn audit(
    conn: &mut PgConnection,
    d: &DeploymentRow,
    env: &EnvRow,
    action: &'static str,
    meta: Value,
) -> AppResult<()> {
    let ctx = AuditCtx::system();
    let name = format!("#{}", d.number);
    let mut meta = meta;
    if let Value::Object(map) = &mut meta {
        map.insert("environment_id".into(), json!(env.id));
        map.insert("environment_name".into(), json!(env.name));
        map.insert("number".into(), json!(d.number));
    }
    let event = ctx
        .event(Some(d.workspace_id), action)
        .resource(Resource::new("deployment", d.id, &name))
        .project(d.project_id)
        .meta(meta);
    repo::audit::insert(&mut *conn, &event).await?;
    Ok(())
}

/// The public names that an environment's apps call on a self-hosted server and that lead to the
/// server itself: the project's API, the workspace's sign-in host, the console (unless it is an
/// address), and the environment's public services with their primary domains.
fn own_names(config: &Config, env: &EnvRow, runtimes: &[RuntimeRow], primary: &[(Uuid, String)]) -> Vec<String> {
    if config.cloud() {
        return Vec::new();
    }
    let mut names: Vec<String> = config.console_host().into_iter().collect();
    names.extend(crate::enduser::sign_in_host(config, &env.workspace_slug));
    if let Some(apps_domain) = config.compute.apps_domain.as_deref() {
        names.push(format!("{}.{apps_domain}", env.project_ref));
        names.extend(
            runtimes.iter().filter(|r| r.kind.routed() && r.public).map(|r| hostnames::hostname(&r.label, apps_domain)),
        );
    }
    // What the same were called before: an app may have it written down.
    if let Some(now) = &crate::names::Names::of(config) {
        let former: Vec<String> =
            config.former().flat_map(|was| names.iter().filter_map(move |n| now.host_among(was, n))).collect();
        names.extend(former);
    }
    names.retain(|name| !hostnames::is_address(name));
    names.extend(primary.iter().map(|(_, hostname)| hostname.clone()));
    names
}

async fn reconcile(conn: &mut PgConnection, cx: &mut Cx<'_>, cap: &mut Capacity, id: Uuid) -> AppResult<()> {
    let Some(env) = repo::compute::lock_environment(conn, id).await? else { return Ok(()) };
    let runtimes = repo::compute::runtimes_of_environment(&mut *conn, id).await?;
    let instances = repo::compute::instances_of_environment(&mut *conn, id).await?;
    let one_offs = repo::compute::one_offs_of_environment(&mut *conn, id).await?;
    let internal = runtimes.iter().filter(|r| r.kind.routed()).map(|r| r.service_name.clone()).collect();
    let primary = repo::domains::primary_domains(&mut *conn, id).await?;
    let own_names = own_names(&cx.state.config, &env, &runtimes, &primary);
    let edge_port = cx.state.config.public_edge_port;
    let added = repo::addons::beside(&mut *conn, env.shown_id()).await?;
    let world = World { env, runtimes, instances, one_offs, internal, own_names, primary, edge_port, added };

    let open = repo::compute::open_deployments(&mut *conn, id).await?;
    let active = open.iter().find(|d| matches!(d.status, DeploymentStatus::Migrating | DeploymentStatus::Releasing));
    // The serving deployment's contract files run first: newer deployments
    // wait for them (#27).
    let contract = match world.env.active_deployment_id {
        Some(id) if active.is_none() && repo::migrations::after_switch_pending(&mut *conn, id).await? => Some(id),
        _ => None,
    };
    let acted = match (contract, active) {
        (Some(id), _) => contract_step(conn, cx, &world, id).await?,
        (None, Some(d)) => advance(conn, cx, cap, &world, d).await?,
        (None, None) => {
            // Latest wins: anything older that still waits is superseded.
            let waiting: Vec<&DeploymentRow> = open
                .iter()
                .filter(|d| {
                    matches!(
                        d.status,
                        DeploymentStatus::Queued | DeploymentStatus::Planned | DeploymentStatus::AwaitingApproval
                    )
                })
                .collect();
            // A rotation restart goes first and supersedes nothing: a deployment that waits, maybe
            // for days for its approval, keeps its place (compute.md).
            let restart = waiting.iter().find(|d| d.is_rotation_restart());
            match (restart, waiting.split_last()) {
                (Some(restart), _) => advance(conn, cx, cap, &world, restart).await?,
                (None, Some((newest, older))) => {
                    for d in older {
                        repo::compute::set_deployment_status(
                            &mut *conn,
                            d.id,
                            &[d.status],
                            DeploymentStatus::Superseded,
                            None,
                            None,
                        )
                        .await?;
                    }
                    advance(conn, cx, cap, &world, newest).await? || !older.is_empty()
                }
                (None, None) => false,
            }
        }
    };
    if acted {
        // The rows read above are stale now: the next step reads them again.
        cx.again(0.0);
        return Ok(());
    }
    let releasing = active.filter(|d| d.status == DeploymentStatus::Releasing).map(|d| d.id);
    // A release command belongs to the deployment that is migrating.
    let migrating = active.filter(|d| d.status == DeploymentStatus::Migrating).map(|d| d.id);
    let orphans: Vec<&AppInstanceRow> = world.one_offs.iter().filter(|i| Some(i.deployment_id) != migrating).collect();
    remove_instances(conn, cx, cap, &orphans).await?;
    steady(conn, cx, cap, &world, releasing).await?;
    if active.is_none() && world.runtimes.iter().any(|rt| of_a_compose_file(&rt.config)) {
        containers::settle(conn, cx.state, &mut cx.effects, id).await?;
    }
    Ok(())
}

async fn transition(conn: &mut PgConnection, d: &DeploymentRow, status: DeploymentStatus) -> AppResult<bool> {
    Ok(repo::compute::set_deployment_status(&mut *conn, d.id, &[d.status], status, None, None).await?)
}

/// One step of one deployment; `true` when something changed.
async fn advance(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    d: &DeploymentRow,
) -> AppResult<bool> {
    use DeploymentStatus as S;
    match d.status {
        // The images exist (builds come before this); the migration plan
        // is computed against the environment's database.
        S::Queued => {
            // A build in progress: the images do not exist yet ([`super::builds`]).
            if matches!(d.source_type.as_str(), "git" | "upload") && repo::builds::pending(&mut *conn, d.id).await? {
                return Ok(false);
            }
            if d.migration_plan.is_none() {
                // A preview's database is created with its first deployment:
                // the plan waits until it is there.
                // Only files need the database: a deployment without any
                // does not wait for it.
                let files = repo::compute::deployment_file_count(&mut *conn, d.id).await?;
                let database = repo::migrations::environment_database(&mut *conn, world.env.id).await?;
                if files > 0 && database.as_ref().is_some_and(|(_, _, status)| status == "provisioning") {
                    if cx.now - d.created_at > DATABASE_WAIT {
                        let detail = "the environment's database did not become ready";
                        return fail(conn, cx, cap, world, d, "migration_failed", detail).await;
                    }
                    cx.again(JOB_RECHECK_S);
                    return Ok(false);
                }
                if files == 0 {
                    // No files: nothing to compare with the database.
                    let database =
                        repo::migrations::environment_database(&mut *conn, world.env.id).await?.map(|(id, ..)| id);
                    let plan = serde_json::to_value(MigrationPlan::empty(database))
                        .map_err(crate::error::AppError::internal)?;
                    repo::migrations::set_plan(&mut *conn, d.id, &plan).await?;
                } else {
                    match job(conn, cx, d, jobs::PLAN).await? {
                        JobStatus::Running => return Ok(false),
                        JobStatus::Failed(message, detail) => {
                            return fail(conn, cx, cap, world, d, message, &detail).await;
                        }
                        JobStatus::Done => repo::migrations::clear_job(&mut *conn, d.id).await?,
                    }
                }
            }
            transition(conn, d, S::Planned).await
        }
        S::Planned => {
            // Its disks come back from a backup before it begins. What serves goes on meanwhile.
            match restores::gate(conn, d.id).await? {
                Gate::Open => {}
                Gate::Closed => return Ok(false),
                Gate::Failed(why) => return fail(conn, cx, cap, world, d, "restore_failed", &why).await,
            }
            // Destructive migrations on production wait for an admin,
            // whoever deploys (compute.md "Permissions and approvals").
            let destructive =
                d.migration_plan.as_ref().and_then(|p| p.get("destructive")).and_then(Value::as_bool).unwrap_or(false);
            let held = d.needs_approval || (destructive && world.env.kind == EnvironmentKind::Production);
            if held && d.approval_id.is_none() {
                if !d.needs_approval {
                    repo::migrations::set_needs_approval(&mut *conn, d.id).await?;
                }
                request_approval(conn, cx.state, world, d).await?;
                return transition(conn, d, S::AwaitingApproval).await;
            }
            let first = match d.app_source_id {
                Some(_) => back_up_first(conn, cx, cap, world, d).await?,
                // After a person's yes: what serves may come back by itself until then.
                None => bring_back(conn, cx, cap, world, d).await?,
            };
            if let Some(acted) = first {
                return Ok(acted);
            }
            if wait_for_addons(conn, cx, world, d).await? {
                return Ok(false);
            }
            transition(conn, d, S::Migrating).await
        }
        S::AwaitingApproval => {
            let Some(approval_id) = d.approval_id else {
                return fail(conn, cx, cap, world, d, "internal", "the approval of this deployment is missing").await;
            };
            match repo::compute::approval_state(&mut *conn, approval_id).await? {
                Some((status, _)) if status == "approved" => {
                    let next = approved(conn, d).await?;
                    transition(conn, d, next).await
                }
                Some((status, _)) if status == "rejected" => {
                    if d.app_source_id.is_some() && containers::of_its_own(d) {
                        app_builds::refused(&mut *conn, cx.state, d).await?;
                    }
                    fail(conn, cx, cap, world, d, "approval_rejected", "").await
                }
                Some((status, expired)) if status == "expired" || expired => {
                    fail(conn, cx, cap, world, d, "approval_expired", "").await
                }
                Some(_) => Ok(false),
                None => fail(conn, cx, cap, world, d, "approval_rejected", "the approval was removed").await,
            }
        }
        // Schema migrations, then the release command, then the release.
        // Whatever fails here leaves the previous deployment serving.
        S::Migrating => {
            if d.variables_version.is_none() {
                if d.app_source_id.is_some() {
                    let apps_domain = cx.state.config.compute.apps_domain.as_deref().unwrap_or_default();
                    let addresses: Vec<(Uuid, String)> =
                        world.runtimes.iter().map(|rt| (rt.service_id, world.address(rt, apps_domain))).collect();
                    let alone_bytes = most_room(&cap.nodes, &cap.used, Pool::Compute).alone_memory;
                    let app = Beginning { env: &world.env, deployment: d, addresses: &addresses, alone_bytes };
                    match containers::prepare(conn, cx.state, &app).await? {
                        Prepared::Done => {}
                        Prepared::Again => return Ok(true),
                        Prepared::Failed(why) => return fail(conn, cx, cap, world, d, "config_invalid", &why).await,
                    }
                } else if let Some(acted) = what_it_needs(conn, cx, cap, world, d).await? {
                    return Ok(acted);
                }
                // The release (and the release command) take the
                // environment's variables as they are now.
                let sealed = repo::compute::sealed_variables(&mut *conn, world.env.id).await?;
                let mut variables = spec::open_variables(cx.state, world.env.id, sealed)?;
                if takes_tls_only(conn, d).await? {
                    let ports = repo::databases::names_of_the_port(&mut *conn, world.env.id).await?;
                    spec::with_tls(&mut variables, &ports);
                }
                let snapshot = spec::seal_env(&cx.state.keyring, d.id, &variables)?;
                drop(variables);
                repo::compute::put_deployment_env(&mut *conn, d.id, &snapshot).await?;
                repo::compute::set_deployment_variables_version(&mut *conn, d.id, world.env.variables_version).await?;
                return Ok(true);
            }
            if d.app_source_id.is_some() {
                match containers::databases(conn, cx.state, &mut cx.effects, world.env.id, d.id).await? {
                    Databases::Ready => {}
                    Databases::Pending => {
                        cx.again(JOB_RECHECK_S);
                        return Ok(false);
                    }
                    Databases::Failed(why) => return fail(conn, cx, cap, world, d, "config_invalid", &why).await,
                }
            }
            let has_database =
                d.migration_plan.as_ref().and_then(|p| p.get("database_id")).is_some_and(|id| !id.is_null());
            let to_migrate =
                d.migrated_at.is_none() && repo::compute::deployment_file_count(&mut *conn, d.id).await? > 0;
            if to_migrate
                && !has_database
                && d.needs_at.is_some()
                && repo::migrations::environment_database(&mut *conn, world.env.id).await?.is_some()
            {
                // Its database came with it: the files are planned now that there is something to compare them with.
                return match job(conn, cx, d, jobs::PLAN).await? {
                    JobStatus::Running => Ok(false),
                    JobStatus::Failed(message, detail) => fail(conn, cx, cap, world, d, message, &detail).await,
                    JobStatus::Done => {
                        repo::migrations::clear_job(&mut *conn, d.id).await?;
                        Ok(true)
                    }
                };
            }
            if has_database && to_migrate {
                return match job(conn, cx, d, jobs::MIGRATE).await? {
                    JobStatus::Running => Ok(false),
                    JobStatus::Failed(message, detail) => fail(conn, cx, cap, world, d, message, &detail).await,
                    JobStatus::Done => {
                        repo::migrations::clear_job(&mut *conn, d.id).await?;
                        repo::migrations::set_migrated(&mut *conn, d.id).await?;
                        Ok(true)
                    }
                };
            }
            if let Some(command) = d.release_command.as_ref()
                && let Some(acted) = release_command(conn, cx, cap, world, d, command).await?
            {
                return Ok(acted);
            }
            transition(conn, d, S::Releasing).await
        }
        S::Releasing => release_step(conn, cx, cap, world, d).await,
        _ => Ok(false),
    }
}

/// Where a deployment goes on when somebody has said yes. The disks of an app are backed up first, and a server with
/// those of a service may have been lost since it was asked.
pub async fn approved(conn: &mut PgConnection, d: &DeploymentRow) -> AppResult<DeploymentStatus> {
    let disks = d.app_source_id.is_some() || repo::compute::has_disks(&mut *conn, d.id).await?;
    Ok(if disks { DeploymentStatus::Planned } else { DeploymentStatus::Migrating })
}

/// What went with a lost server and the services of a deployment write to comes back from the newest backup first,
/// unless somebody has said that they begin with empty disks. None: nothing has to. An app does not begin without its
/// own ([`restores::may_begin`]), and a preview has no backups.
async fn bring_back(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    d: &DeploymentRow,
) -> AppResult<Option<bool>> {
    if world.env.kind != EnvironmentKind::Production {
        return Ok(None);
    }
    let mut lost = repo::app_backups::disks(&mut *conn, world.env.id).await?;
    lost.retain(|disk| disk.lost_at.is_some());
    if lost.is_empty() {
        return Ok(None);
    }
    let services = repo::compute::deployment_services(&mut *conn, &[d.id]).await?;
    let configs: Vec<ServiceConfig> = services.iter().map(|s| ServiceConfig::from_stored(&s.config)).collect();
    let used = used_disks(world, &services, &configs);
    let lost: Vec<DiskRow> = lost.into_iter().filter(|disk| used.contains(&disk.key)).collect();
    if lost.is_empty()
        || backups::begins_empty(conn, d).await?
        || repo::app_restores::of_deployment(&mut *conn, d.id).await?.is_some()
    {
        return Ok(None);
    }
    match disk_restores::bring_back(conn, cx.state, &world.env, d, &lost).await? {
        Ok(effects) => {
            cx.effects.merge(effects);
            Ok(Some(true))
        }
        Err(why) => fail(conn, cx, cap, world, d, "restore_failed", &why).await.map(Some),
    }
}

/// The disks that the services of a deployment start with, as their environment knows them.
fn used_disks(world: &World, services: &[DeploymentServiceRow], configs: &[ServiceConfig]) -> Vec<String> {
    let of = |(s, config): (&DeploymentServiceRow, &ServiceConfig)| {
        let rt = world.runtime(s.service_id).filter(|rt| wanted(rt, config, true) > 0)?;
        Some(config.disks_of(&rt.service_name))
    };
    services.iter().zip(configs).filter_map(of).flatten().map(|(key, _)| key).collect()
}

/// Makes what the project's code needs beside it ([`needs`]), once, and waits for its database. `None`: it is there.
async fn what_it_needs(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    d: &DeploymentRow,
) -> AppResult<Option<bool>> {
    let Some(wants) = d.wants.as_ref() else { return Ok(None) };
    let Some(since) = d.needs_at else {
        return match needs::settle(conn, cx.state, &mut cx.effects, &world.env, d, &wants.0).await {
            Ok(()) => Ok(Some(true)),
            // A limit of the plan, for one: it would be the same the next time.
            Err(err) if err.status().is_client_error() => {
                let detail = format!("what the project needs cannot be made: {}", err.detail().unwrap_or("no reason"));
                fail(conn, cx, cap, world, d, "config_invalid", &detail).await.map(Some)
            }
            Err(err) => Err(err),
        };
    };
    let database = repo::migrations::environment_database(&mut *conn, world.env.id).await?;
    if database.is_none_or(|(_, _, status)| status != "provisioning") {
        return Ok(None);
    }
    if cx.now - since > DATABASE_WAIT {
        let detail = "the environment's database did not become ready";
        return fail(conn, cx, cap, world, d, "migration_failed", detail).await.map(Some);
    }
    cx.again(NEW_DATABASE_RECHECK_S);
    Ok(Some(false))
}

/// Whether a service of this deployment takes a database only with TLS, and there is a port for that.
async fn takes_tls_only(conn: &mut PgConnection, d: &DeploymentRow) -> AppResult<bool> {
    let services = repo::compute::deployment_services(&mut *conn, &[d.id]).await?;
    let does = services.iter().any(|s| ServiceConfig::from_stored(&s.config).database_tls);
    Ok(does && crate::db::tls_is_there(conn).await?)
}

enum JobStatus {
    Running,
    Done,
    /// `status_message` and `status_detail` of the failed deployment.
    Failed(&'static str, String),
}

/// The contract files of the serving deployment `id` (#27): they run once
/// no old instance serves any more, because those may still use what the
/// files remove. A failure leaves the release serving (the job recorded it).
async fn contract_step(conn: &mut PgConnection, cx: &mut Cx<'_>, world: &World, id: Uuid) -> AppResult<bool> {
    if world.instances.iter().any(|i| i.deployment_id != id && i.draining_since.is_some()) {
        cx.again(JOB_RECHECK_S);
        return Ok(false);
    }
    match job_of(conn, cx, id, jobs::CONTRACT).await? {
        JobStatus::Running => Ok(false),
        JobStatus::Done | JobStatus::Failed(..) => {
            repo::migrations::clear_job(&mut *conn, id).await?;
            Ok(true)
        }
    }
}

/// The state of the deployment's job `kind`; starts it when it does not run
/// (never started, or its process is gone).
async fn job(conn: &mut PgConnection, cx: &mut Cx<'_>, d: &DeploymentRow, kind: &'static str) -> AppResult<JobStatus> {
    job_of(conn, cx, d.id, kind).await
}

async fn job_of(conn: &mut PgConnection, cx: &mut Cx<'_>, id: Uuid, kind: &'static str) -> AppResult<JobStatus> {
    if let Some(row) = repo::migrations::job(&mut *conn, id).await?
        && row.job.as_deref() == Some(kind)
    {
        match row.job_state.as_deref() {
            Some("done") => return Ok(JobStatus::Done),
            Some("failed") => {
                let text = |key: &str| row.job_error.as_ref().and_then(|e| e.get(key)).and_then(Value::as_str);
                let message = match text("message") {
                    Some("migration_changed") => "migration_changed",
                    Some("migration_failed") => "migration_failed",
                    _ => "internal",
                };
                return Ok(JobStatus::Failed(message, text("detail").unwrap_or_default().to_owned()));
            }
            Some("running") if row.beat_age_s.is_some_and(|age| age < jobs::STALE_AFTER_S) => {
                cx.again(JOB_RECHECK_S);
                return Ok(JobStatus::Running);
            }
            _ => {}
        }
    }
    repo::migrations::start_job(&mut *conn, id, kind).await?;
    cx.jobs.push((id, kind));
    cx.again(JOB_RECHECK_S);
    Ok(JobStatus::Running)
}

/// One step of the release command (`[release] command`): a one-off
/// instance of the named service's new image with the deployment's
/// variables. `None`: nothing (more) to do.
async fn release_command(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    d: &DeploymentRow,
    command: &Value,
) -> AppResult<Option<bool>> {
    let text = |key: &str| command.get(key).and_then(Value::as_str).unwrap_or_default();
    let with_state = |state: &str| {
        let mut next = command.clone();
        next["state"] = json!(state);
        next
    };
    match text("state") {
        "pending" => {
            let services = repo::compute::deployment_services(&mut *conn, &[d.id]).await?;
            let target = services
                .iter()
                .find(|s| s.service_name == text("service_name"))
                .and_then(|s| world.runtime(s.service_id).map(|rt| (s, rt)));
            let Some((s, rt)) = target else {
                repo::migrations::set_release_command(&mut *conn, d.id, &with_state("failed"), false).await?;
                let detail = format!("service `{}` is not part of this deployment", text("service_name"));
                return fail(conn, cx, cap, world, d, "release_command_failed", &detail).await.map(Some);
            };
            let config = ServiceConfig::from_stored(&s.config);
            let rt = &as_released(rt, s, &config);
            let image = s.image.as_deref().unwrap_or_default();
            let runtime = s.runtime.as_deref().unwrap_or(spec::CONTAINER_RUNTIME);
            let id = Uuid::now_v7();
            let (mut value, cpu, memory) = build_spec(cx, world, rt, id, d.id, image, runtime, &config, d.git_sha());
            // Runs to completion once: no port, no health check, no sleep.
            value["restart"] = json!("never");
            value["command"] = json!(["/bin/sh", "-c", text("command")]);
            value["ports"] = json!([]);
            value["health"] = Value::Null;
            value["sleep_after_s"] = Value::Null;
            value["schedule"] = Value::Null;
            // Beside a version that serves it has a place where that one has its own: nobody could change it otherwise.
            let home = world.home(cx, cap, &value);
            let Some(placed) = cap.place(1, cpu, memory, &value, home, rt.deployment_id.is_some()) else {
                repo::migrations::set_release_command(&mut *conn, d.id, &with_state("failed"), false).await?;
                let detail = "no node has room for the release command";
                return fail(conn, cx, cap, world, d, "insufficient_capacity", detail).await.map(Some);
            };
            repo::fleet::lock_nodes(conn, &placed).await?;
            for node_id in placed {
                repo::migrations::insert_one_off(
                    conn,
                    &repo::migrations::NewOneOff {
                        id,
                        node_id,
                        service_id: rt.service_id,
                        environment_id: world.env.id,
                        deployment_id: d.id,
                        spec: &value,
                        cpu_millis: cpu,
                        memory_bytes: memory,
                    },
                )
                .await?;
                cx.nodes.insert(node_id);
            }
            repo::migrations::set_release_command(&mut *conn, d.id, &with_state("running"), true).await?;
            Ok(Some(true))
        }
        "running" => {
            let limit = time::Duration::try_from(cx.state.config.compute.release_command_timeout)
                .unwrap_or(time::Duration::minutes(15));
            let deadline = repo::migrations::release_started_at(&mut *conn, d.id).await?.unwrap_or(cx.now) + limit;
            let inst = world.one_offs.iter().find(|i| i.deployment_id == d.id);
            if let Some(inst) = inst
                && grows(conn, cx, cap, world, d, inst).await?
            {
                repo::migrations::set_release_command(&mut *conn, d.id, &with_state("pending"), false).await?;
                return Ok(Some(true));
            }
            let verdict: Result<(), String> = match inst {
                None => Err("the release command's instance is gone".to_owned()),
                Some(i) if cap.is_down(i.node_id) => Err("the node running the release command went down".to_owned()),
                Some(i) if i.current() && matches!(i.state.as_str(), "stopped" | "failed") => {
                    let code = i.app.as_ref().and_then(|a| a.get("exit_code")).and_then(Value::as_i64);
                    match (i.state.as_str(), code) {
                        ("stopped", Some(0)) => Ok(()),
                        _ if ran_out(i) => Err(format!(
                            "the release command ran out of memory: it has {} MiB, as much as the service",
                            i.memory_bytes >> 20
                        )),
                        (_, Some(code)) => Err(format!("the release command exited with code {code}")),
                        (_, None) => Err(match i.message.as_deref() {
                            Some(message) => format!("the release command failed: {message}"),
                            None => "the release command ended without an exit code".to_owned(),
                        }),
                    }
                }
                Some(_) if cx.now >= deadline => {
                    Err(format!("the release command did not finish within {} s", limit.whole_seconds()))
                }
                Some(_) => {
                    cx.at(deadline);
                    return Ok(Some(false));
                }
            };
            match verdict {
                Ok(()) => {
                    let done: Vec<&AppInstanceRow> = inst.into_iter().collect();
                    remove_instances(conn, cx, cap, &done).await?;
                    repo::migrations::set_release_command(&mut *conn, d.id, &with_state("succeeded"), false).await?;
                    Ok(Some(true))
                }
                Err(detail) => {
                    repo::migrations::set_release_command(&mut *conn, d.id, &with_state("failed"), false).await?;
                    fail(conn, cx, cap, world, d, "release_command_failed", &detail).await.map(Some)
                }
            }
        }
        _ => Ok(None),
    }
}

async fn request_approval(
    conn: &mut PgConnection,
    state: &AppState,
    world: &World,
    d: &DeploymentRow,
) -> AppResult<()> {
    let services = repo::compute::deployment_services(&mut *conn, &[d.id]).await?;
    let files = repo::compute::deployment_file_count(&mut *conn, d.id).await?;
    // What runs once before a service has the image of that one.
    let of_a_service = |s: &&DeploymentServiceRow| {
        ServiceConfig::from_stored(&s.config).compose.is_none_or(|compose| compose.before.is_none())
    };
    let images: Vec<String> = services
        .iter()
        .filter(of_a_service)
        .map(|s| {
            let digest = s.image.as_deref().and_then(|i| i.rsplit_once("@sha256:")).map(|(_, d)| d).unwrap_or_default();
            format!("{} sha256:{}", s.service_name, digest.chars().take(12).collect::<String>())
        })
        .collect();
    // Of a long text only the beginning is shown: the images are the last thing in it.
    let mut said: Vec<String> = Vec::new();
    if d.app_source_id.is_some()
        && let Some(what) = backups::none_before(conn, d).await?
    {
        let them = if what == "database" { "it" } else { "them" };
        said.push(format!("without a backup of its {what} first: there is no way back to what is in {them} now"));
    }
    if backups::begins_empty(conn, d).await? {
        let owner = if d.app_source_id.is_some() { ": whoever opens it first owns it" } else { "" };
        said.push(format!("with empty disks, because its own went with a lost server{owner}"));
    }
    if d.app_source_id.is_some() {
        said.extend(app_builds::in_words(conn, state, d).await?);
    }
    if deployments::defines(d) {
        said.extend(choice::in_words(&repo::compute::picked_for(&mut *conn, d.id).await?));
    }
    let pending: Vec<String> = repo::migrations::planned_files(&mut *conn, d.id)
        .await?
        .into_iter()
        .map(|(name, destructive)| if destructive { format!("{name} (destructive)") } else { name })
        .collect();
    if !pending.is_empty() {
        said.push(format!("migrations: {}", pending.join(", ")));
    } else if files > 0 {
        said.push("no pending migrations".to_owned());
    }
    if let Some(wants) = d.wants.as_ref() {
        let made = needs::will_make(conn, state, &world.env, d, &wants.0).await?;
        if !made.is_empty() {
            said.push(format!("makes what the project needs: {}", made.join(", ")));
        }
    }
    if let Some(sha) = d.git_sha() {
        said.push(format!("commit {}", sha.chars().take(12).collect::<String>()));
    }
    said.push(images.join(", "));
    let detail = format!("Deployment #{} to {}: {}", d.number, world.env.name, said.join("; "));
    let requested_by = d.created_by();
    let approval = repo::approvals::insert(
        conn,
        &repo::approvals::NewApproval {
            id: Uuid::now_v7(),
            workspace_id: d.workspace_id,
            project_id: Some(d.project_id),
            environment_id: Some(d.environment_id),
            action: ApprovalAction::DeploymentRelease,
            key: None,
            replaces_existing: false,
            value: None,
            requested_by: &requested_by,
            reason: None,
            database: None,
            compute: Some(repo::approvals::ComputeTarget {
                deployment_id: Some(d.id),
                service_id: None,
                params: json!({ "deployment_id": d.id, "detail": detail }),
                detail,
                fingerprint: None,
            }),
            billing: None,
            end_user: None,
        },
    )
    .await?;
    repo::compute::set_deployment_approval(&mut *conn, d.id, approval.id).await?;
    let ctx = AuditCtx::new(requested_by, None);
    let event = ctx
        .event(Some(d.workspace_id), "approval.requested")
        .resource(Resource::new("approval", approval.id, ApprovalAction::DeploymentRelease.as_str()))
        .project(d.project_id)
        .meta(json!({
            "approval_action": ApprovalAction::DeploymentRelease,
            "environment_id": world.env.id,
            "environment_name": world.env.name,
            "deployment_id": d.id,
        }));
    repo::audit::insert(&mut *conn, &event).await?;
    Ok(())
}

/// What an instance of `rt` may use, `(cpu, memory)`.
fn size_of(cx: &Cx<'_>, rt: &RuntimeRow, runtime: &str) -> (i64, i64) {
    let compute = &cx.state.config.compute;
    if runtime == spec::STATIC_RUNTIME {
        (i64::from(compute.static_cpu_millis), compute.static_memory_bytes)
    } else {
        (i64::from(rt.cpu_millis), rt.memory_bytes)
    }
}

/// The spec of an instance of `rt` as the deployment `deployment_id`
/// defines it.
#[allow(clippy::too_many_arguments)]
fn build_spec(
    cx: &Cx<'_>,
    world: &World,
    rt: &RuntimeRow,
    instance_id: Uuid,
    deployment_id: Uuid,
    image: &str,
    runtime: &str,
    config: &ServiceConfig,
    git_sha: Option<&str>,
) -> (Value, i64, i64) {
    let compute = &cx.state.config.compute;
    let (cpu, memory) = size_of(cx, rt, runtime);
    let apps_domain = compute.apps_domain.as_deref().unwrap_or_default();
    let url = world.environment_url(apps_domain);
    let service_url = world.service_url(rt, apps_domain);
    let value = spec::build(&SpecInput {
        instance_id,
        image,
        runtime,
        service_id: rt.service_id,
        service_name: &rt.service_name,
        kind: rt.kind,
        environment_id: world.env.id,
        network: world.env.shown_id(),
        joins: world.added.is_some(),
        environment_name: &world.env.name,
        environment_kind: world.env.kind,
        project_id: world.env.project_id,
        deployment_id,
        git_sha,
        url: url.as_deref(),
        service_url: service_url.as_deref(),
        config,
        cpu_millis: cpu,
        memory_bytes: memory,
        sleep_after_s: rt.sleep_after_s,
        sandbox: rt.sandbox.as_deref().unwrap_or(compute.sandbox.as_str()),
        internal_services: &world.internal,
        own_names: &world.own_names,
        routers: cx.routers,
    });
    (value, cpu, memory)
}

/// Places `count` instances of `rt` for `deployment_id`; `false` when they
/// do not all fit (nothing is placed then). `had_one`: as for [`Capacity::place`].
#[allow(clippy::too_many_arguments)]
async fn place_instances(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    rt: &RuntimeRow,
    count: usize,
    deployment_id: Uuid,
    image: &str,
    runtime: &str,
    config: &ServiceConfig,
    git_sha: Option<&str>,
    had_one: bool,
) -> AppResult<bool> {
    if count == 0 {
        return Ok(true);
    }
    let (mut probe, cpu, memory) =
        build_spec(cx, world, rt, Uuid::nil(), deployment_id, image, runtime, config, git_sha);
    let mounts = config.disks_of(&rt.service_name);
    spec::mount(&mut probe, &mounts.iter().map(|(_, folder)| (Uuid::nil(), &**folder)).collect::<Vec<_>>());
    let home = world.home(cx, cap, &probe);
    let Some(placed) = cap.place(count, cpu, memory, &probe, home, had_one) else { return Ok(false) };
    let mut sorted = placed.clone();
    sorted.sort();
    sorted.dedup();
    repo::fleet::lock_nodes(conn, &sorted).await?;
    // After the server: a report of it holds it, and then writes how much its disks take.
    let disks = disks_of(conn, world, deployment_id, &mounts).await?;
    for node_id in placed {
        let id = Uuid::now_v7();
        let (mut value, cpu, memory) = build_spec(cx, world, rt, id, deployment_id, image, runtime, config, git_sha);
        spec::mount(&mut value, &disks);
        repo::compute::insert_instance(
            conn,
            &repo::compute::NewAppInstance {
                id,
                node_id,
                service_id: rt.service_id,
                environment_id: world.env.id,
                deployment_id,
                spec: &value,
                cpu_millis: cpu,
                memory_bytes: memory,
            },
        )
        .await?;
        cx.nodes.insert(node_id);
    }
    if let (Some(_), Some(home)) = (&config.compose, cx.home) {
        repo::apps::place_volumes(&mut *conn, world.env.id, home, deployment_id).await?;
    } else if let (false, Some(home)) = (disks.is_empty(), cx.home) {
        let ids: Vec<Uuid> = disks.iter().map(|(id, _)| *id).collect();
        repo::apps::place(&mut *conn, &ids, home).await?;
    }
    Ok(true)
}

/// The disks that a deployment starts a service with, `(id, folder)`: those that came back for it, else the ones that
/// the environment has, made where they are missing. `mounts`: `(key, folder)`.
async fn disks_of<'a>(
    conn: &mut PgConnection,
    world: &World,
    deployment_id: Uuid,
    mounts: &'a [(String, String)],
) -> AppResult<Vec<(Uuid, &'a str)>> {
    if mounts.is_empty() {
        return Ok(Vec::new());
    }
    let named: Vec<(&str, &str)> = mounts.iter().map(|(key, _)| (&**key, &**key)).collect();
    let env = &world.env;
    let disks = restores::disks_for(conn, env.project_id, env.id, deployment_id, &named).await?;
    // A release has looked at them before it stopped anything ([`restores::missing`]).
    let disks = disks.map_err(AppError::internal)?;
    let of = |(key, folder): &'a (String, String)| Some((disks.iter().find(|disk| disk.key == *key)?.id, &**folder));
    Ok(mounts.iter().filter_map(of).collect())
}

/// The server of an app or of a project's disks: that of the disks, else the one where the containers are, for an
/// add-on or beside one else that of the others in its project, else one with room for all of them, `(cpu, memory)` of
/// `each`. The containers of an app find each other by their names only there. Else the scheduler's word for what is
/// missing.
///
/// `asked_at`: when somebody asked for the deployment that starts them. What runs already begins on no
/// other server after the one with its disks is gone: with empty disks it would be a new app, and
/// whoever opened it first could set it up as its owner. `used`: the disks that they write to, by their keys. None: all
/// that there are.
async fn home(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &Capacity,
    world: &World,
    each: &[(i64, i64)],
    asked_at: Option<OffsetDateTime>,
    used: Option<&[String]>,
) -> AppResult<Result<Uuid, &'static str>> {
    // What a release starts with is known by then. Of what serves, each service has disks of its own.
    if cx.home.is_none() || asked_at.is_none() {
        let disks = repo::apps::volumes(&mut *conn, world.env.id).await?;
        let lost = disks.iter().filter(|disk| used.is_none_or(|used| used.contains(&disk.key)));
        if lost.filter_map(|disk| disk.lost_at).any(|lost_at| asked_at.is_none_or(|at| at < lost_at)) {
            return Ok(Err(DISK_LOST));
        }
        if cx.home.is_some() {
            return Ok(cx.home.ok_or("no_ready_nodes"));
        }
        let there = |i: &&AppInstanceRow| goes_home(&i.spec) && !cap.is_down(i.node_id) && !cap.is_draining(i.node_id);
        let known = disks.iter().find_map(|disk| disk.node_id);
        let known = known.or_else(|| world.instances.iter().find(there).map(|i| i.node_id));
        let known = known.or_else(|| world.beside(cap));
        let servers = servers_for(&cap.nodes, world.env.active_deployment_id.is_some());
        match known.map_or_else(|| place_apps(&servers, &cap.used, each), Ok) {
            Ok(node) => cx.home = Some(node),
            Err(code) => return Ok(Err(code)),
        }
    }
    Ok(cx.home.ok_or("no_ready_nodes"))
}

/// The status message of the services of an app whose disks went with their server.
pub const DISK_LOST: &str = "disk_lost";

/// The scheduler's word for what an app has not found, in words for a person.
fn no_home(code: &str) -> &'static str {
    match code {
        DISK_LOST => "the server with the disks is gone, and this deployment began before that",
        "insufficient_memory" => "the server with the disks has not enough free memory for all of its containers",
        "insufficient_cpu" => "the server with the disks has not enough free CPU for all of its containers",
        "agent_too_old" => "the server's agent is too old for disks: upgrade the server first",
        _ => "no server is ready",
    }
}

async fn remove_instances(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    instances: &[&AppInstanceRow],
) -> AppResult<()> {
    if instances.is_empty() {
        return Ok(());
    }
    let nodes: BTreeSet<Uuid> = instances.iter().map(|i| i.node_id).collect();
    let nodes: Vec<Uuid> = nodes.into_iter().collect();
    repo::fleet::lock_nodes(conn, &nodes).await?;
    let ids: Vec<Uuid> = instances.iter().map(|i| i.id).collect();
    repo::compute::delete_instances(conn, &ids).await?;
    for inst in instances {
        cap.release(inst.node_id, inst.cpu_millis, inst.memory_bytes, &inst.spec);
    }
    cx.nodes.extend(nodes);
    cx.routes = true;
    Ok(())
}

/// A service has done its work: it has no container until a deployment starts one again (the release clears the
/// message).
const ENDED: &str = "ended";

/// Whether a service that need not last has come to its end. `own`: the containers of what serves.
pub fn has_ended(rt: &RuntimeRow, config: &ServiceConfig, own: &[&AppInstanceRow]) -> bool {
    let well = |i: &&AppInstanceRow| {
        let said = report(i);
        said.current && said.state == "stopped" && said.exit_code == Some(0) && i.desired_state == "running"
    };
    let all = || !own.is_empty() && own.iter().all(well);
    config.may_end() && (rt.status_message.as_deref() == Some(ENDED) || all())
}

/// How many instances a runtime has with this configuration, `in_release`: of the deployment that is
/// being released.
fn wanted(rt: &RuntimeRow, config: &ServiceConfig, in_release: bool) -> usize {
    // Paused (an idle Free service, compute.md "Plan limits"): its instances leave.
    if rt.paused_at.is_some() {
        return 0;
    }
    let replicas = usize::try_from(rt.replicas).unwrap_or(1);
    match rt.kind {
        // The agent starts one container per due minute from one instance.
        ServiceKind::Cron => 1,
        // It runs once, before the release is over.
        _ if config.job() => usize::from(in_release),
        _ if !in_release && has_ended(rt, config, &[]) => 0,
        // Two at once would write to one disk.
        _ if config.keeps() => replicas.min(1),
        _ => replicas,
    }
}

/// A runtime as a deployment is about to make it: a compose file says what the service is and what an instance counts,
/// and other code may have run out of memory ([`grows`]). Until the switch the row says it of what serves.
fn as_released(rt: &RuntimeRow, s: &DeploymentServiceRow, config: &ServiceConfig) -> RuntimeRow {
    let mut rt = rt.clone();
    if let Some(compose) = &config.compose {
        rt.kind = s.kind;
        rt.cpu_millis = compose.cpu_millis;
        rt.memory_bytes = compose.memory_bytes;
    } else if let Some(memory) = grown(&rt, s) {
        rt.memory_bytes = memory;
    }
    rt
}

/// What the new version of a service needs, unless somebody has set its size or it has as much by now.
fn grown(rt: &RuntimeRow, s: &DeploymentServiceRow) -> Option<i64> {
    s.memory_bytes.filter(|memory| !rt.memory_chosen && *memory > rt.memory_bytes)
}

fn report(i: &AppInstanceRow) -> Report<'_> {
    Report {
        current: i.current(),
        state: &i.state,
        healthy: i.healthy,
        message: i.message.as_deref(),
        exit_code: i.app.as_ref().and_then(|app| app.get("exit_code")).and_then(Value::as_i64),
    }
}

/// How far one service of a deployment is. `named`: the services of its compose file.
fn service_state(
    cx: &mut Cx<'_>,
    cap: &Capacity,
    world: &World,
    s: &DeploymentServiceRow,
    config: &ServiceConfig,
    named: &HashMap<&str, Uuid>,
) -> ServiceState {
    let rt = world.runtime(s.service_id);
    let mut state = ServiceState {
        service_id: s.service_id,
        name: s.service_name.clone(),
        kind: s.kind,
        // A runtime removed meanwhile has nothing to release.
        phase: if rt.is_none() { Phase::Healthy } else { Phase::parse(&s.phase) },
        wanted: rt.map_or(0, |rt| wanted(rt, config, true)),
        new: Vec::new(),
        deadline: None,
        late: String::new(),
        after: None,
        started: false,
        before: None,
    };
    let mine = |i: &&AppInstanceRow| i.deployment_id == s.deployment_id && i.service_id == s.service_id;
    let mine: Vec<&AppInstanceRow> = world.instances.iter().filter(mine).collect();
    let since = s.phase_since.unwrap_or(cx.now);
    let mut timeout_s = config.start_timeout_s();
    let mut has_not = "did not pass its health check";
    let patience = since + time::Duration::seconds(i64::from(release::PATIENCE_S));
    if let Some(compose) = config.compose.as_deref() {
        let after = compose.waits_for.iter().filter_map(|wait| Some((*named.get(&*wait.service)?, wait.until)));
        state.after = Some(after.collect());
        state.before = compose.before.as_ref().map(|name| {
            let rt = named.get(&**name).and_then(|id| world.runtime(*id));
            rt.map_or_else(|| name.clone(), |rt| rt.service_name.clone())
        });
        if compose.job {
            timeout_s = u32::try_from(cx.state.config.compute.release_command_timeout.as_secs()).unwrap_or(timeout_s);
            has_not = "did not come to its end";
        } else if compose.retries.is_none() {
            timeout_s = timeout_s.max(release::PATIENCE_S);
            has_not = if s.kind.routed() { "did not open its port" } else { "did not start" };
        }
    }
    if config.keeps() {
        // The one before has to end first.
        timeout_s = timeout_s.saturating_add(config.stop_grace_s());
    }
    let mut last = None;
    for i in mine {
        let report = report(i);
        state.started |= report.started();
        last = last.or(report.message);
        state.new.push(if cap.is_down(i.node_id) {
            Observed::Failed { message: Some("the node of the new instance went down".into()) }
        } else if let Some(compose) = config.compose.as_deref() {
            if state.phase == Phase::Starting && cx.now < patience && i.state == "failed" {
                cx.at(patience);
            }
            release::observe_app(s.kind, compose, &report, cx.now < patience)
        } else {
            release::observe(s.kind, i.current(), &i.state, i.healthy, i.message.as_deref())
        });
    }
    state.deadline =
        s.phase_since.map(|t| t + time::Duration::seconds(i64::from(timeout_s)) + release::PLACEMENT_GRACE);
    state.late = release::late(has_not, timeout_s, last);
    state
}

async fn release_step(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    d: &DeploymentRow,
) -> AppResult<bool> {
    let services = repo::compute::deployment_services(&mut *conn, &[d.id]).await?;
    let configs: Vec<ServiceConfig> = services.iter().map(|s| ServiceConfig::from_stored(&s.config)).collect();
    let in_the_file = services.iter().zip(&configs).filter_map(|(s, c)| Some((&*c.compose.as_ref()?.name, s)));
    let named: HashMap<&str, Uuid> = in_the_file.map(|(name, s)| (name, s.service_id)).collect();
    let mut states: Vec<ServiceState> = Vec::with_capacity(services.len());
    for (s, config) in services.iter().zip(&configs) {
        states.push(service_state(cx, cap, world, s, config, &named));
    }
    // An image on its way is no failure of the service that waits for it.
    let pulled = |i: &&AppInstanceRow| {
        i.deployment_id == d.id && i.current() && i.state == "pulling" && cx.now < i.created_at + PULL_WAIT
    };
    let pulling: BTreeSet<Uuid> = world.instances.iter().filter(pulled).map(|i| i.service_id).collect();
    let pulling: Vec<Uuid> = pulling.into_iter().filter(|id| named.values().any(|named| named == id)).collect();
    if !pulling.is_empty() {
        repo::compute::restart_service_phase(&mut *conn, d.id, &pulling).await?;
        states.iter_mut().filter(|s| pulling.contains(&s.service_id)).for_each(|s| s.deadline = None);
        cx.again(PULL_RECHECK_S);
    }

    let compose_of = |id: Uuid| {
        let at = services.iter().position(|s| s.service_id == id)?;
        configs[at].compose.as_deref()
    };
    let before = |id: Uuid| compose_of(id).and_then(|compose| compose.before.as_deref());
    // What a compose file gives its services stays.
    let may_grow =
        |s: &&DeploymentServiceRow| Phase::parse(&s.phase) == Phase::Starting && compose_of(s.service_id).is_none();
    for s in services.iter().filter(may_grow) {
        let its = |i: &&AppInstanceRow| i.deployment_id == d.id && i.service_id == s.service_id && ran_out(i);
        if let Some(inst) = world.instances.iter().find(its)
            && grows(conn, cx, cap, world, d, inst).await?
        {
            repo::compute::set_service_phase(&mut *conn, d.id, s.service_id, Phase::Pending.as_str(), None).await?;
            return Ok(true);
        }
    }
    match release::next(&states, cx.now) {
        Step::Start(ids) => {
            if ids.iter().any(|id| before(*id).is_some()) && has_run_before(conn, d).await? {
                for id in ids.into_iter().filter(|id| before(*id).is_some()) {
                    repo::compute::set_service_phase(&mut *conn, d.id, id, Phase::Healthy.as_str(), None).await?;
                }
                return Ok(true);
            }
            let of = services.iter().zip(&configs);
            if of.clone().any(|(s, config)| config.at_home() && ids.contains(&s.service_id)) {
                let each: Vec<(i64, i64)> = of
                    // What runs before a service starts has the place of that one.
                    .filter(|(s, config)| config.at_home() && before(s.service_id).is_none())
                    .filter_map(|(s, config)| {
                        let rt = as_released(world.runtime(s.service_id)?, s, config);
                        (wanted(&rt, config, true) > 0).then_some((i64::from(rt.cpu_millis), rt.memory_bytes))
                    })
                    .collect();
                if cx.home.is_none() {
                    cx.home = restores::home(conn, d.id).await?;
                }
                let used = d.app_source_id.is_none().then(|| used_disks(world, &services, &configs));
                match home(conn, cx, cap, world, &each, Some(d.created_at), used.as_deref()).await? {
                    Ok(node) if cap.is_silent(node) => {
                        cx.again(CAPACITY_RETRY_S);
                        return Ok(false);
                    }
                    Ok(node) => match images(conn, cx, world, d, &services, &configs, node).await? {
                        Images::Here => {}
                        Images::OnTheWay => return Ok(false),
                        Images::Missing(why) => {
                            return fail(conn, cx, cap, world, d, "image_pull_failed", &why).await;
                        }
                    },
                    Err(code) => {
                        let message = if code == DISK_LOST { "config_invalid" } else { "insufficient_capacity" };
                        return fail(conn, cx, cap, world, d, message, no_home(code)).await;
                    }
                }
                match databases_back(conn, cx, world, d).await? {
                    Back::Here => {}
                    Back::Acted => return Ok(true),
                    Back::OnTheWay => return Ok(false),
                    Back::Failed(why) => return fail(conn, cx, cap, world, d, "config_invalid", &why).await,
                }
                if let Some(used) = &used
                    && let Some(why) = restores::missing(conn, d.id, used).await?
                {
                    return fail(conn, cx, cap, world, d, "restore_failed", &why).await;
                }
            }
            // Whoever waits for the end of another one holds up nobody else.
            let ends = |id: &Uuid| compose_of(*id).is_some_and(|compose| !compose.ends.is_empty());
            let (last, first): (Vec<Uuid>, Vec<Uuid>) = ids.into_iter().partition(ends);
            let now = if first.is_empty() { last } else { first };
            for service_id in now {
                let Some(s) = services.iter().find(|s| s.service_id == service_id) else { continue };
                let Some(rt) = world.runtime(service_id) else { continue };
                let ends = compose_of(service_id).map(|compose| &compose.ends[..]).unwrap_or_default();
                let ends = ends.iter().filter_map(|name| named.get(&**name).copied()).collect::<Vec<_>>();
                match those_before(conn, cx, world, d, &ends).await? {
                    Back::Here => {}
                    other => return Ok(matches!(other, Back::Acted)),
                }
                if !start_service(conn, cx, cap, world, d, s, rt).await? {
                    // It has the place of the service that it runs before, once that one has ended.
                    let whose = before(service_id).and_then(|name| named.get(name).copied());
                    match those_before(conn, cx, world, d, whose.as_slice()).await? {
                        Back::Here => {}
                        other => return Ok(matches!(other, Back::Acted)),
                    }
                    let detail = format!("service `{}`: no node has room for its instances", s.service_name);
                    return fail(conn, cx, cap, world, d, "insufficient_capacity", &detail).await;
                }
            }
            Ok(true)
        }
        Step::Healthy(ids) => {
            // The service that waited for it gets its place.
            let is_over = |i: &&AppInstanceRow| {
                i.deployment_id == d.id && ids.contains(&i.service_id) && before(i.service_id).is_some()
            };
            let over: Vec<&AppInstanceRow> = world.instances.iter().filter(is_over).collect();
            remove_instances(conn, cx, cap, &over).await?;
            for service_id in ids {
                repo::compute::set_service_phase(&mut *conn, d.id, service_id, Phase::Healthy.as_str(), None).await?;
            }
            Ok(true)
        }
        Step::Wait(deadline) => {
            if let Some(deadline) = deadline {
                cx.at(deadline);
            }
            Ok(false)
        }
        Step::Switch => {
            switch(conn, cx, cap, world, d, &services).await?;
            Ok(true)
        }
        Step::Fail { message, mut detail } => {
            let full = world.instances.iter().filter(|i| i.deployment_id == d.id && ran_out(i));
            if let Some(had) = full.map(|i| i.memory_bytes >> 20).max() {
                detail = format!("{detail}. It had {had} MiB.");
            }
            fail(conn, cx, cap, world, d, message, &detail).await
        }
    }
}

/// The last container of an instance has ended for want of memory.
fn ran_out(i: &AppInstanceRow) -> bool {
    i.current() && i.app.as_ref().and_then(|app| app.get("last_exit")).and_then(Value::as_str) == Some("oom")
}

/// A container of a version that does not serve yet ran out of memory, or the command before its release did: nobody
/// knew how much the new code needs. On a server of one's own it gets twice as much, as far as there is room, and `inst`
/// goes, for one of the new size. `false`: it stays as it is. The service has that size once the version serves
/// ([`switch`]). A size that somebody has set stays, and so does the one in the file of an app.
async fn grows(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    d: &DeploymentRow,
    inst: &AppInstanceRow,
) -> AppResult<bool> {
    let Some(rt) = world.runtime(inst.service_id).filter(|_| d.app_source_id.is_none()) else { return Ok(false) };
    let Some(memory) = twice_as_much(conn, cx.state, rt, inst).await? else { return Ok(false) };
    let its = |i: &&AppInstanceRow| i.deployment_id == d.id && i.service_id == rt.service_id;
    let its: Vec<&AppInstanceRow> = world.instances.iter().chain(&world.one_offs).filter(its).collect();
    remove_instances(conn, cx, cap, &its).await?;
    repo::compute::set_memory_of_version(&mut *conn, d.id, rt.service_id, memory).await?;
    cx.effects.said.push((world.env.id, d.id, gets_more(rt, inst, memory)));
    Ok(true)
}

/// What the service of a container that ran out of memory gets instead, if it may have more.
async fn twice_as_much(
    conn: &mut PgConnection,
    state: &AppState,
    rt: &RuntimeRow,
    inst: &AppInstanceRow,
) -> AppResult<Option<i64>> {
    let memory = inst.memory_bytes * 2;
    let its_own = state.config.console.edition == Edition::SelfHost;
    // Files are served with less than the service has, and always with as much.
    let in_bounds = rt.memory_bytes <= inst.memory_bytes && memory <= GROWS_TO;
    if !(its_own && in_bounds && ran_out(inst)) || rt.memory_chosen {
        return Ok(None);
    }
    match compute::fits_on_the_server(conn, rt, rt.replicas, rt.cpu_millis, memory, rt.sleep_after_s).await {
        Ok(()) => Ok(Some(memory)),
        Err(full) if full.status().is_client_error() => Ok(None),
        Err(error) => Err(error),
    }
}

fn gets_more(rt: &RuntimeRow, inst: &AppInstanceRow, memory: i64) -> String {
    let (name, had, has) = (&rt.service_name, inst.memory_bytes >> 20, memory >> 20);
    format!("`{name}` ran out of memory with {had} MiB. It gets {has} MiB and starts again.")
}

/// The version that needed more memory serves: the service has as much from now on.
async fn has_grown(
    conn: &mut PgConnection,
    world: &World,
    deployment: Uuid,
    rt: &RuntimeRow,
    memory: i64,
) -> AppResult<()> {
    repo::compute::set_memory(&mut *conn, rt.id, memory).await?;
    let ctx = AuditCtx::system();
    let event = ctx
        .event(Some(world.env.workspace_id), "service.updated")
        .resource(Resource::new("service", rt.service_id, &rt.service_name))
        .project(world.env.project_id)
        .meta(json!({
            "environment_id": world.env.id,
            "environment_name": world.env.name,
            "deployment_id": deployment,
            "change": { "memory_bytes": memory },
        }));
    repo::audit::insert(&mut *conn, &event).await?;
    Ok(())
}

/// Whether this version has run here before, with the data that it finds now. Then there is nothing to do before its
/// services start. What people do by hand they do for a new version: the tools of an old one often refuse tables that a
/// later one has changed.
pub async fn has_run_before(conn: &mut PgConnection, d: &DeploymentRow) -> AppResult<bool> {
    if !matches!(d.source_kind.as_deref(), Some("rollback" | repo::compute::RESTART_KIND)) {
        return Ok(false);
    }
    let has_others = repo::app_restores::of_deployment(&mut *conn, d.id).await?.is_some();
    let update = repo::app_backups::update(&mut *conn, d.id).await?;
    Ok(!has_others && !update.is_some_and(|update| update.empty_disks))
}

/// The containers from before of these services end, and only then does the release go on.
async fn those_before(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    world: &World,
    d: &DeploymentRow,
    services: &[Uuid],
) -> AppResult<Back> {
    let is_one = |i: &&AppInstanceRow| i.deployment_id != d.id && services.contains(&i.service_id);
    let before: Vec<&AppInstanceRow> = world.instances.iter().filter(is_one).collect();
    if before.is_empty() {
        return Ok(Back::Here);
    }
    let runtimes: Vec<&RuntimeRow> = world.runtimes.iter().filter(|rt| services.contains(&rt.service_id)).collect();
    end(conn, cx, &runtimes, &before).await
}

/// What was added to a preview was made with it, and the first code that is deployed there expects to find it
/// (addons.md "Previews"). `true`: it waits. One that needs too long, or cannot start, holds nobody up: the deployment
/// says what it went on without.
async fn wait_for_addons(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    world: &World,
    d: &DeploymentRow,
) -> AppResult<bool> {
    let env = &world.env;
    let first = env.kind == EnvironmentKind::Preview && env.active_deployment_id.is_none();
    if !first || env.parent_id.is_some() || world.added.is_none() {
        return Ok(false);
    }
    let mut missing = repo::addons::not_yet(&mut *conn, env.id).await?;
    let waits = cx.now < d.created_at + ADDON_WAIT && missing.iter().any(|addon| addon.starting);
    if waits {
        missing.retain(|addon| addon.starting);
        cx.again(JOB_RECHECK_S);
    }
    let missing: Vec<_> = missing.into_iter().map(|addon| AddonRef { id: addon.id, name: addon.name }).collect();
    let said = d.awaited_addons.as_ref().map(|said| said.0.as_slice()).unwrap_or_default();
    if said != missing {
        repo::compute::set_awaited_addons(&mut *conn, d.id, &missing).await?;
    }
    Ok(waits)
}

/// An update of an app has its disks backed up before it begins, as late as possible: after a person's yes, which
/// may take days, and when all of its images are there. What the app writes until then is in the backup. None: the
/// update goes on.
async fn back_up_first(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    d: &DeploymentRow,
) -> AppResult<Option<bool>> {
    let node = match backups::before_update(conn, cx.state, d).await? {
        Before::Nothing => return Ok(None),
        Before::Failed(why) => return fail(conn, cx, cap, world, d, "backup_failed", &why).await.map(Some),
        Before::Wait => {
            cx.again(BACKUP_RECHECK_S);
            return Ok(Some(false));
        }
        Before::BackUp(node) => node,
    };
    let services = repo::compute::deployment_services(&mut *conn, &[d.id]).await?;
    let configs: Vec<ServiceConfig> = services.iter().map(|s| ServiceConfig::from_stored(&s.config)).collect();
    match images(conn, cx, world, d, &services, &configs, node).await? {
        Images::Here => {}
        Images::OnTheWay => return Ok(Some(false)),
        Images::Missing(why) => return fail(conn, cx, cap, world, d, "image_pull_failed", &why).await.map(Some),
    }
    if backups::back_up_first(conn, cx.state, d, node).await? {
        cx.nodes.insert(node);
    }
    cx.again(BACKUP_RECHECK_S);
    Ok(Some(false))
}

/// Whether a release may end the containers whose disks its own need.
enum Images {
    Here,
    OnTheWay,
    /// What the registry says, or that nothing has come of it.
    Missing(String),
}

/// An update stops nothing before its server `node` holds every image that it has still to start there: what serves
/// would be away for as long as a registry needs (fleet-protocol.md "An image that a release waits for"). The
/// server is asked for all of them when a release begins. The first one of an app waits for none, and its later
/// waves find theirs there. What has no disk of its own goes on beside its successor, and nobody waits for that.
async fn images(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    world: &World,
    d: &DeploymentRow,
    services: &[DeploymentServiceRow],
    configs: &[ServiceConfig],
    node: Uuid,
) -> AppResult<Images> {
    if world.instances.iter().any(|i| i.deployment_id == d.id) {
        return Ok(Images::Here);
    }
    // Those first that wait for the fewest others.
    let mut needed: Vec<(usize, &str, &str)> = services
        .iter()
        .zip(configs)
        .filter_map(|(s, config)| {
            let image = s.image.as_deref().filter(|_| config.at_home())?;
            let waits_for = config.compose.as_ref().map_or(0, |compose| compose.waits_for.len());
            let starts = wanted(world.runtime(s.service_id)?, config, true) > 0;
            starts.then_some((waits_for, image, &*s.service_name))
        })
        .collect();
    needed.sort_unstable();
    if needed.is_empty() {
        return Ok(Images::Here);
    }
    let ends = |service_id: Uuid| {
        services.iter().zip(configs).any(|(s, config)| s.service_id == service_id && config.at_home())
    };
    let replaced =
        |i: &&AppInstanceRow| i.draining_since.is_none() && (spec::of_a_stack(&i.spec) || ends(i.service_id));
    let before: Vec<&AppInstanceRow> = world.instances.iter().filter(replaced).collect();
    let mut asked = repo::prefetch::awaited_by(&mut *conn, d.id, node).await?;
    if asked.is_empty() {
        let mut images: Vec<&str> = Vec::with_capacity(needed.len());
        for (_, image, _) in &needed {
            if !images.contains(image) {
                images.push(image);
            }
        }
        // What runs there is there. Of all others the server says it.
        let runs = |image: &str| {
            let has_it = |i: &&AppInstanceRow| {
                i.node_id == node && i.spec["image"] == image && !matches!(&*i.state, "pending" | "pulling" | "failed")
            };
            before.iter().any(has_it)
        };
        let held: Vec<bool> = images.iter().map(|image| runs(image)).collect();
        // Another server was asked before when the app has found a new one meanwhile.
        let mut nodes = repo::prefetch::asked_by(&mut *conn, d.id).await?;
        nodes.push(node);
        repo::fleet::lock_nodes(conn, &nodes).await?;
        repo::prefetch::await_images(&mut *conn, d.id, node, &images, &held).await?;
        cx.nodes.extend(nodes);
        asked = repo::prefetch::awaited_by(&mut *conn, d.id, node).await?;
    }
    if before.is_empty() {
        return Ok(Images::Here);
    }
    let here = |image: &str| asked.iter().any(|a| a.image == image && a.held_at.is_some());
    let missing: Vec<(&str, &str)> =
        needed.iter().filter(|(_, image, _)| !here(image)).map(|(_, image, service)| (*image, *service)).collect();
    let Some((_, first)) = missing.first() else { return Ok(Images::Here) };
    for (image, service) in &missing {
        if let Some(why) = asked.iter().find(|a| a.image == *image).and_then(|a| a.failed.as_deref()) {
            return Ok(Images::Missing(format!("service `{service}`: {why}")));
        }
    }
    let until = asked.iter().map(|a| a.asked_at).min().unwrap_or(cx.now) + PULL_WAIT;
    if cx.now >= until {
        return Ok(Images::Missing(format!("service `{first}`: its server did not get the image within an hour")));
    }
    cx.at(until);
    Ok(Images::OnTheWay)
}

/// How far a release is with what comes before its containers: the databases that it gets back from a backup, or the
/// end of the containers from before.
enum Back {
    Here,
    /// Something has changed: the next step sees it.
    Acted,
    OnTheWay,
    /// In words for a person.
    Failed(String),
}

/// The databases that an app gets back take the places of those that it has, before the first of its new containers
/// starts. All of those from before end first: what they wrote after that would be in a database that the app does
/// not have any more.
async fn databases_back(conn: &mut PgConnection, cx: &mut Cx<'_>, world: &World, d: &DeploymentRow) -> AppResult<Back> {
    if d.app_source_id.is_none() || world.instances.iter().any(|i| i.deployment_id == d.id) {
        return Ok(Back::Here);
    }
    let Some(of) = restores::with_databases(conn, d.id).await? else { return Ok(Back::Here) };
    if of.databases_at.is_some() {
        return Ok(match containers::databases(conn, cx.state, &mut cx.effects, world.env.id, d.id).await? {
            Databases::Ready => Back::Here,
            Databases::Pending => {
                cx.again(JOB_RECHECK_S);
                Back::OnTheWay
            }
            Databases::Failed(why) => Back::Failed(why),
        });
    }
    let before: Vec<&AppInstanceRow> = world.instances.iter().filter(|i| spec::of_a_stack(&i.spec)).collect();
    let runtimes: Vec<&RuntimeRow> = world.runtimes.iter().filter(|rt| of_a_compose_file(&rt.config)).collect();
    match end(conn, cx, &runtimes, &before).await? {
        Back::Here => {}
        other => return Ok(other),
    }
    Ok(match containers::change_over(conn, cx.state, &mut cx.effects, &of).await? {
        Ok(()) => Back::Acted,
        Err(why) => Back::Failed(why),
    })
}

/// Ends containers from before. Nobody starts them again meanwhile ([`steady`]), and the routers hold what comes for
/// them: `runtimes`, those of their services.
async fn end(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    runtimes: &[&RuntimeRow],
    before: &[&AppInstanceRow],
) -> AppResult<Back> {
    let asked = |i: &AppInstanceRow| i.draining_since.is_some() && i.desired_state == "stopped";
    let runs: Vec<&AppInstanceRow> = before.iter().copied().filter(|i| !asked(i)).collect();
    let held: Vec<&RuntimeRow> = runtimes.iter().copied().filter(|rt| rt.route_status != "releasing").collect();
    if runs.is_empty() && held.is_empty() {
        // Each leaves when it has ended ([`steady`]).
        return Ok(if before.is_empty() { Back::Here } else { Back::OnTheWay });
    }
    let nodes: BTreeSet<Uuid> = runs.iter().map(|i| i.node_id).collect();
    repo::fleet::lock_nodes(conn, &nodes.iter().copied().collect::<Vec<_>>()).await?;
    for rt in held {
        repo::compute::set_route_status(&mut *conn, rt.id, "releasing").await?;
    }
    let ids: Vec<Uuid> = runs.iter().map(|i| i.id).collect();
    repo::compute::set_draining(conn, &ids).await?;
    for id in ids {
        repo::compute::stop_instance(conn, id).await?;
    }
    cx.nodes.extend(nodes);
    cx.routes = true;
    Ok(Back::Acted)
}

/// The release is over, and with it what its server was asked for: answers with the servers that hear of it. Locks
/// them: before any instance.
async fn forget_images(conn: &mut PgConnection, d: &DeploymentRow) -> AppResult<Vec<Uuid>> {
    let nodes = repo::prefetch::asked_by(&mut *conn, d.id).await?;
    if !nodes.is_empty() {
        repo::fleet::lock_nodes(conn, &nodes).await?;
        repo::prefetch::forget_awaited(&mut *conn, d.id).await?;
    }
    Ok(nodes)
}

/// Somebody cancels a release that waits for its images ([`repo::compute::awaited_images`]), or whose first container
/// has not started yet: what served before goes on, and of the release is nothing left. The caller holds the
/// environment's lock and ends the deployment.
pub async fn take_back(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvRow,
    d: &DeploymentRow,
) -> AppResult<Effects> {
    let nodes = forget_images(conn, d).await?;
    let mut effects = Effects::default();
    restores::go_back(conn, &mut effects, d.id).await?;
    repo::apps::delete_containers(&mut *conn, d.id).await?;
    effects.bumped = repo::fleet::bump_generations(conn, &nodes, false).await?;
    if missed_a_rotation(conn, state, env, d).await? {
        effects.restart.push(env.id);
    }
    Ok(effects)
}

/// Step 1 for one service; `false`: nothing fits and nothing can make room.
async fn start_service(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    d: &DeploymentRow,
    s: &DeploymentServiceRow,
    rt: &RuntimeRow,
) -> AppResult<bool> {
    let config = ServiceConfig::from_stored(&s.config);
    let image = s.image.as_deref().unwrap_or_default();
    let runtime = s.runtime.as_deref().unwrap_or(spec::CONTAINER_RUNTIME);
    let old: Vec<&AppInstanceRow> = world
        .instances
        .iter()
        .filter(|i| i.service_id == s.service_id && i.deployment_id != d.id && i.draining_since.is_none())
        .collect();
    let ran_with = rt.deployment_id.map(|_| size_of(cx, rt, rt.runtime.as_deref().unwrap_or(spec::CONTAINER_RUNTIME)));
    let rt = &as_released(rt, s, &config);
    let (count, size) = (wanted(rt, &config, true), size_of(cx, rt, runtime));
    let asks_recreate = config.recreate() && !old.is_empty();
    let mut strategy = Strategy::Rolling;
    let mut placed = false;
    if !asks_recreate {
        // Beside what serves, only where there is room for both now. A service that has run before and has nothing there
        // any more has its place all the same: it runs once and has ended, or went with a server that was lost.
        let had_one = old.is_empty() && ran_with.is_some_and(|had| size.0 <= had.0 && size.1 <= had.1);
        placed = place_instances(conn, cx, cap, world, rt, count, d.id, image, runtime, &config, d.git_sha(), had_one)
            .await?;
    }
    if !placed {
        let Some(chosen) = release::strategy(asks_recreate, !old.is_empty(), false) else { return Ok(false) };
        strategy = chosen;
        // Recreate: the router holds requests while the old set stops and
        // the new one starts.
        remove_instances(conn, cx, cap, &old).await?;
        // Of a service without a route it only says that nobody starts the old set again ([`steady`]).
        repo::compute::set_route_status(&mut *conn, rt.id, "releasing").await?;
        cx.routes |= rt.kind.routed();
        let had_one = no_more_than(&old, count, size);
        if !place_instances(conn, cx, cap, world, rt, count, d.id, image, runtime, &config, d.git_sha(), had_one)
            .await?
        {
            return Ok(false);
        }
    }
    repo::compute::set_service_phase(&mut *conn, d.id, s.service_id, Phase::Starting.as_str(), Some(strategy.as_str()))
        .await?;
    Ok(true)
}

/// Whether `count` instances of this size, `(cpu, memory)`, take no more than these did.
fn no_more_than(old: &[&AppInstanceRow], count: usize, (cpu, memory): (i64, i64)) -> bool {
    let had = old.iter().fold((0, 0), |sum, i| (sum.0 + i.cpu_millis, sum.1 + i.memory_bytes));
    let count = i64::try_from(count).unwrap_or(i64::MAX);
    count.saturating_mul(cpu) <= had.0 && count.saturating_mul(memory) <= had.1
}

/// Steps 3 and 4: every runtime of the deployment serves the new set from
/// one routes generation on; the old instances drain.
async fn switch(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    d: &DeploymentRow,
    services: &[DeploymentServiceRow],
) -> AppResult<()> {
    if d.app_source_id.is_some() {
        containers::give(conn, cx.state, &world.env, d.id).await?;
    }
    cx.nodes.extend(forget_images(conn, d).await?);
    // What it has waited for is the environment's now. This locks the server of it: before any instance.
    let restored = restores::take_place(conn, d.id).await?;
    let version = d.variables_version.unwrap_or(world.env.variables_version);
    let mut draining = Vec::new();
    let mut gone = Vec::new();
    for s in services {
        let Some(rt) = world.runtime(s.service_id) else { continue };
        let config = ServiceConfig::from_stored(&s.config);
        if let Some(compose) = &config.compose {
            let (cpu, memory) = (compose.cpu_millis, compose.memory_bytes);
            repo::compute::set_runtime_of_file(&mut *conn, rt, s.kind, cpu, memory).await?;
        } else if let Some(memory) = grown(rt, s) {
            has_grown(conn, world, d.id, rt, memory).await?;
        }
        if config.disks.is_some() && rt.replicas > 1 {
            repo::compute::run_once(&mut *conn, rt.id).await?;
        }
        repo::compute::set_runtime_release(
            &mut *conn,
            rt.id,
            d.id,
            s.image.as_deref().unwrap_or_default(),
            s.runtime.as_deref().unwrap_or(spec::CONTAINER_RUNTIME),
            &s.config,
            version,
        )
        .await?;
        for inst in world.instances.iter().filter(|i| i.service_id == s.service_id && i.deployment_id != d.id) {
            if inst.draining_since.is_some() {
                continue;
            }
            // A cron instance without a run in progress has nothing to finish.
            if rt.kind == ServiceKind::Cron && !run_in_progress(inst) {
                gone.push(inst);
            } else {
                draining.push(inst.id);
            }
        }
    }
    repo::compute::set_draining(conn, &draining).await?;
    remove_instances(conn, cx, cap, &gone).await?;
    // Services that this version of a compose file has no more: their instances leave in the next step.
    if d.app_source_id.is_some() && d.source_kind.as_deref() != Some(repo::compute::RESTART_KIND) {
        let released: Vec<Uuid> = services.iter().map(|s| s.service_id).collect();
        repo::compute::delete_runtimes_left_out(&mut *conn, world.env.id, &released).await?;
    }
    repo::compute::set_deployment_status(
        &mut *conn,
        d.id,
        &[DeploymentStatus::Releasing],
        DeploymentStatus::Ready,
        None,
        None,
    )
    .await?;
    cx.state.compute.reached.switches(d.id);
    cx.effects.switched.push(d.id);
    repo::compute::set_active_deployment(&mut *conn, world.env.id, d.id).await?;
    deployments::define(&mut *conn, &world.env, d).await?;
    cx.effects.attention.extend(world.waiting());
    audit(conn, d, &world.env, "deployment.ready", json!({ "source": d.source_type })).await?;
    if let Some(of) = restored {
        let action = if of.undoes.is_some() { "app.restore_undone" } else { "app.restored" };
        audit(conn, d, &world.env, action, json!({ "backup_id": of.backup_id })).await?;
    }
    cx.routes = true;
    if managed_changed(conn, cx.state, world.env.id, d).await? {
        cx.restarts.push(world.env.id);
    }
    Ok(())
}

/// Whether a managed variable (a rotated password) changed after the release took its
/// variables. A rotation restarts nothing while a deployment is in progress, so a release that
/// read its variables before would come up with a password that no longer works; it restarts once
/// it is ready, as after a rotation. A variable that is new since then is no reason: like any
/// other it waits for the next deployment.
///
/// Read as committed now, not from the pass's start: a rotation that commits later still finds
/// this deployment in progress, but its restart waits for the environment's lock, which this
/// reconcile holds, and then finds it ready.
async fn managed_changed(
    conn: &mut PgConnection,
    state: &AppState,
    environment_id: Uuid,
    d: &DeploymentRow,
) -> AppResult<bool> {
    let Some(taken) = d.variables_version else { return Ok(false) };
    if repo::compute::variables_version(&mut *conn, environment_id).await? == taken {
        return Ok(false);
    }
    let managed = repo::compute::sealed_managed_variables(&mut *conn, environment_id).await?;
    if managed.is_empty() {
        return Ok(false);
    }
    let current = spec::open_variables(state, environment_id, managed)?;
    let Some(sealed) = repo::compute::deployment_envs(&mut *conn, &[d.id]).await?.into_iter().next() else {
        return Ok(true);
    };
    let taken = spec::open_env(&state.keyring, &sealed)?;
    Ok(current.iter().any(|(key, value)| taken.get(key).is_some_and(|taken| taken != value)))
}

/// The deployment fails: its instances go, what served before keeps serving.
async fn fail(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    d: &DeploymentRow,
    message: &'static str,
    detail: &str,
) -> AppResult<bool> {
    cx.nodes.extend(forget_images(conn, d).await?);
    if d.app_source_id.is_some() {
        restores::go_back(conn, &mut cx.effects, d.id).await?;
    }
    let new: Vec<&AppInstanceRow> =
        world.instances.iter().chain(world.one_offs.iter()).filter(|i| i.deployment_id == d.id).collect();
    remove_instances(conn, cx, cap, &new).await?;
    if d.app_source_id.is_some() {
        repo::apps::delete_containers(&mut *conn, d.id).await?;
    }
    for rt in world.runtimes.iter().filter(|r| r.route_status == "releasing") {
        repo::compute::set_route_status(&mut *conn, rt.id, "active").await?;
        cx.routes = true;
    }
    // A restart after a rotation failed: the app goes on with the old password, for so long
    // (database.md "A rotation does not interrupt the app").
    let mut detail = detail.to_owned();
    if d.is_rotation_restart()
        && message != "restore_failed"
        && let Some(until) = repo::databases::previous_until_of_environment(&mut *conn, world.env.id).await?
    {
        let until = until.format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
        let note = format!("The app goes on with the old database password until {until} at the latest.");
        detail = if detail.is_empty() { note } else { format!("{detail}\n{note}") };
    }
    let detail = (!detail.is_empty()).then_some(detail.as_str());
    let changed = repo::compute::set_deployment_status(
        &mut *conn,
        d.id,
        &[d.status],
        DeploymentStatus::Failed,
        Some(message),
        detail,
    )
    .await?;
    if changed {
        cx.effects.attention.extend(world.waiting());
        audit(conn, d, &world.env, "deployment.failed", json!({ "status_message": message })).await?;
        if missed_a_rotation(conn, cx.state, &world.env, d).await? {
            cx.restarts.push(world.env.id);
        }
    }
    Ok(true)
}

/// `d` ends without serving, and the release that serves goes on: whether that one has to restart, because a managed
/// value changed after it took its variables (compute.md: a rotation while `d` migrated or released). Not when `d` is
/// such a restart itself: that would retry for as long as it fails.
async fn missed_a_rotation(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvRow,
    d: &DeploymentRow,
) -> AppResult<bool> {
    let Some(serving) = env.active_deployment_id.filter(|id| *id != d.id && !d.is_rotation_restart()) else {
        return Ok(false);
    };
    match repo::compute::deployment(&mut *conn, serving).await? {
        Some(serving) => managed_changed(conn, state, env.id, &serving).await,
        None => Ok(false),
    }
}

/// The last report of a cron instance shows a run that has not finished.
fn run_in_progress(inst: &AppInstanceRow) -> bool {
    inst.app.as_ref().and_then(|a| a.get("run_in_progress")).and_then(Value::as_bool).unwrap_or(false)
}

fn ready(rt: &RuntimeRow, inst: &AppInstanceRow) -> bool {
    release::observe(rt.kind, inst.current(), &inst.state, inst.healthy, None) == Observed::Ready
}

/// The fields the agent converges in place (fleet-protocol.md "App instances").
const IN_PLACE: [&str; 5] = ["hosts", "isolation", "sleep_after_s", "health", "schedule"];

/// Everything outside a release: drains, leftovers, replica counts, nodes
/// that went away, specs that follow the routers and the runtime's settings.
async fn steady(
    conn: &mut PgConnection,
    cx: &mut Cx<'_>,
    cap: &mut Capacity,
    world: &World,
    releasing: Option<Uuid>,
) -> AppResult<()> {
    let drain = time::Duration::try_from(cx.state.config.compute.drain).unwrap_or(release::DRAIN);
    let mut remove: Vec<&AppInstanceRow> = Vec::new();

    for inst in &world.instances {
        let rt = world.runtime(inst.service_id);
        let Some(since) = inst.draining_since else {
            let current = rt.is_some_and(|r| r.deployment_id == Some(inst.deployment_id));
            if !current && releasing != Some(inst.deployment_id) {
                // Left by a deployment that failed or was replaced.
                remove.push(inst);
            }
            continue;
        };
        let Some(rt) = rt else {
            remove.push(inst);
            continue;
        };
        if cap.is_down(inst.node_id) {
            remove.push(inst);
            continue;
        }
        let config = ServiceConfig::from_stored(&inst_config(inst, rt));
        let stop_asked = inst.desired_state == "stopped";
        let stopped = inst.current() && matches!(inst.state.as_str(), "stopped" | "failed");
        // It served, and now its container is on its way again or fails: the one that people were connected to has ended.
        // Another would answer nobody, and only take memory from the version that serves now.
        let has_ended =
            inst.current() && matches!(inst.state.as_str(), "starting" | "failed") && inst.started_at.is_none();
        let step = match rt.kind {
            ServiceKind::Cron => {
                let limit = since + time::Duration::seconds(i64::from(config.timeout_s.unwrap_or(900)));
                if run_in_progress(inst) && cx.now < limit {
                    Drain::Keep(cx.now + time::Duration::seconds_f64(CRON_RECHECK_S))
                } else {
                    Drain::Remove
                }
            }
            _ if has_ended => Drain::Remove,
            // No route, nothing in flight: stop at once.
            ServiceKind::Worker => {
                release::drain(since, time::Duration::ZERO, config.stop_grace_s(), stop_asked, stopped, cx.now)
            }
            _ => release::drain(since, drain, config.stop_grace_s(), stop_asked, stopped, cx.now),
        };
        match step {
            Drain::Keep(when) => cx.at(when),
            Drain::Stop(when) => {
                repo::fleet::lock_nodes(conn, &[inst.node_id]).await?;
                repo::compute::stop_instance(conn, inst.id).await?;
                cx.nodes.insert(inst.node_id);
                cx.routes = true;
                cx.at(when);
            }
            Drain::Remove => remove.push(inst),
        }
    }

    for rt in &world.runtimes {
        if rt.route_status == "releasing" {
            if releasing.is_none() {
                // The release that held the requests is gone.
                repo::compute::set_route_status(&mut *conn, rt.id, "active").await?;
                cx.routes = true;
            } else {
                continue;
            }
        }
        let (Some(deployment_id), Some(image)) = (rt.deployment_id, rt.image.as_deref()) else { continue };
        let runtime = rt.runtime.as_deref().unwrap_or(spec::CONTAINER_RUNTIME);
        let config = ServiceConfig::from_stored(&rt.config);
        let current: Vec<&AppInstanceRow> = world
            .instances
            .iter()
            .filter(|i| i.service_id == rt.service_id && i.deployment_id == deployment_id && i.draining_since.is_none())
            .collect();
        if has_ended(rt, &config, &current) {
            repo::compute::set_runtime_message(&mut *conn, rt.id, Some(ENDED)).await?;
            remove.extend(current);
            continue;
        }
        // It was ready before it had all that it needs, as an app is that starts its workers once it listens.
        let is_new = |i: &&AppInstanceRow| ran_out(i) && cx.now < i.created_at + SETTLES;
        if let Some(inst) = current.iter().copied().find(is_new).filter(|_| config.compose.is_none())
            && let Some(memory) = twice_as_much(conn, cx.state, rt, inst).await?
        {
            has_grown(conn, world, deployment_id, rt, memory).await?;
            cx.effects.said.push((world.env.id, deployment_id, gets_more(rt, inst, memory)));
            // The next pass starts one of the new size, and the other ones make place for theirs.
            remove.push(inst);
            cx.again(0.0);
            continue;
        }
        let (lost, alive): (Vec<&AppInstanceRow>, Vec<&AppInstanceRow>) =
            current.into_iter().partition(|i| cap.is_down(i.node_id));
        remove.extend(lost);
        // Its image went with a lost server's own registry (`recover`): nothing starts until a
        // deployment brings an image again (the release clears the message).
        if rt.status_message.as_deref() == Some(crate::platform_backup::recover::IMAGE_LOST) {
            continue;
        }
        // The app went with its disks, and a deployment starts it anew: not the containers of before beside it.
        if rt.status_message.as_deref() == Some(DISK_LOST) && releasing.is_some() {
            continue;
        }
        // Instances on a draining node, and instances built with resources
        // or a sandbox the runtime no longer has, are replaced
        // make-before-break: they leave once their replacements serve.
        let (fresh, cpu, memory) = build_spec(cx, world, rt, Uuid::nil(), deployment_id, image, runtime, &config, None);
        let stale = |i: &AppInstanceRow| {
            i.cpu_millis != cpu || i.memory_bytes != memory || i.spec.get("sandbox") != fresh.get("sandbox")
        };
        let (mut leaving, mut staying): (Vec<&AppInstanceRow>, Vec<&AppInstanceRow>) =
            alive.into_iter().partition(|i| cap.is_draining(i.node_id) || stale(i));
        let want = wanted(rt, &config, false);
        let mut disk_lost = false;
        if config.at_home() {
            if config.keeps() {
                // A second one beside it would wait for its end, because of the disk.
                let (gone, rest): (Vec<_>, Vec<_>) = leaving.into_iter().partition(|i| !cap.is_draining(i.node_id));
                remove_instances(conn, cx, cap, &gone).await?;
                leaving = rest;
            }
            if staying.len() < want {
                // Without one nothing is placed, and the runtime says so below.
                let mounts = config.disks_of(&rt.service_name);
                let used: Vec<String> = mounts.into_iter().map(|(key, _)| key).collect();
                let used = config.compose.is_none().then_some(&*used);
                let home = home(conn, cx, cap, world, &all_at_home(&world.runtimes), None, used).await?;
                disk_lost = home == Err(DISK_LOST);
            }
        }

        if staying.len() < want {
            let git_sha = staying.first().or(leaving.first()).and_then(|i| git_sha_of(&i.spec));
            let missing = want - staying.len();
            let placed = !disk_lost
                && place_instances(
                    conn,
                    cx,
                    cap,
                    world,
                    rt,
                    missing,
                    deployment_id,
                    image,
                    runtime,
                    &config,
                    git_sha.as_deref(),
                    true,
                )
                .await?;
            let message = (!placed).then_some(if disk_lost { DISK_LOST } else { "unschedulable" });
            repo::compute::set_runtime_message(&mut *conn, rt.id, message).await?;
            // For a disk that is gone it waits until another one is there.
            if !placed && !disk_lost {
                cx.again(CAPACITY_RETRY_S);
            }
        } else {
            if rt.status_message.is_some() {
                repo::compute::set_runtime_message(&mut *conn, rt.id, None).await?;
            }
            if staying.len() > want {
                // Scale down: instances that do not serve go first, then the newest.
                staying.sort_by_key(|i| (ready(rt, i), std::cmp::Reverse(i.id)));
                let extra: Vec<Uuid> = staying.drain(..staying.len() - want).map(|i| i.id).collect();
                repo::compute::set_draining(conn, &extra).await?;
                cx.routes = true;
                cx.again(0.0);
            }
        }
        // A draining node gives its instances up once the others serve.
        if !leaving.is_empty() && staying.iter().filter(|i| ready(rt, i)).count() >= want {
            let ids: Vec<Uuid> = leaving.iter().map(|i| i.id).collect();
            repo::compute::set_draining(conn, &ids).await?;
            cx.routes = true;
            cx.again(0.0);
        }

        for inst in staying.iter().chain(leaving.iter()) {
            let (fresh, _, _) = build_spec(cx, world, rt, inst.id, deployment_id, image, runtime, &config, None);
            let mut next = inst.spec.clone();
            for key in IN_PLACE {
                if let (Some(slot), Some(value)) = (next.get_mut(key), fresh.get(key)) {
                    *slot = value.clone();
                }
            }
            // The way back to an older release takes it out (self-host.md "rollback"). Whatever has begun beside an add-on
            // finds it again.
            let beside = |added: repo::addons::Beside| added.since < inst.created_at;
            if next["stack"].is_null() && spec::joins(&fresh) && world.added.is_some_and(beside) {
                next["stack"] = fresh["stack"].clone();
            }
            if next != inst.spec {
                repo::fleet::lock_nodes(conn, &[inst.node_id]).await?;
                if repo::compute::set_instance_spec(conn, inst.id, &next).await? {
                    cx.nodes.insert(inst.node_id);
                }
            }
        }
    }

    remove.sort_by_key(|i| i.id);
    remove.dedup_by_key(|i| i.id);
    if releasing.is_some() && !remove.is_empty() {
        // The release may have waited for their end ([`databases_back`]).
        cx.again(0.0);
    }
    remove_instances(conn, cx, cap, &remove).await
}

/// What the containers count that serve now and run where the disks are, `(cpu, memory)` each: all of an app.
fn all_at_home(runtimes: &[RuntimeRow]) -> Vec<(i64, i64)> {
    let of = |rt: &RuntimeRow| {
        let config = ServiceConfig::from_stored(&rt.config);
        let runs = config.at_home() && rt.deployment_id.is_some() && wanted(rt, &config, false) > 0;
        runs.then_some((i64::from(rt.cpu_millis), rt.memory_bytes))
    };
    runtimes.iter().filter_map(of).collect()
}

/// The service configuration an instance was built from: only what a drain
/// needs, read back from its spec.
fn inst_config(inst: &AppInstanceRow, rt: &RuntimeRow) -> Value {
    let mut config = rt.config.clone();
    if let (Value::Object(map), Some(grace)) = (&mut config, inst.spec.get("stop_grace_s")) {
        map.insert("stop_grace_s".into(), grace.clone());
    }
    config
}

fn git_sha_of(spec: &Value) -> Option<String> {
    spec.pointer("/env/OXARIUM_GIT_SHA").and_then(Value::as_str).map(str::to_owned)
}
