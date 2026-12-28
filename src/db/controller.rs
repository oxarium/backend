//! The database controller (database.md "Lifecycle"): places instances,
//! drives provisioning, restore and move (make-before-break), reacts to
//! node failure and drains, acts on operation results, keeps `ingress_from`
//! in step with the routers, deletes released volumes after 24 h, tells the
//! Postgres of a workspace's apps which databases it has, and queues system
//! migrations.
//!
//! It runs inside the scheduler loop under the scheduler's advisory lock
//! (one controller in the cluster at a time, and placements never race the
//! container scheduler). Each database is handled in its own transaction:
//! database row first, then node rows, then instances, volumes and
//! operations, then `fleet_state` (routes generation).

use std::collections::{BTreeSet, HashMap};

use serde_json::{Value, json};
use sqlx::{Acquire, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::config::TierDefaults;
use crate::db::{migrations, spec, window};
use crate::domain::{Actor, DatabaseKind, DatabaseTier, NodeHealth, NodeStatus, Pool};
use crate::error::{AppError, AppResult};
use crate::fleet::scheduler::{Placed, Room, SchedNode, Share, place_as, pool_of, servers_for};
use crate::repo::app_databases::SpecRow;
use crate::repo::data_api::DataApiRow;
use crate::repo::databases::{CredentialRow, DatabaseRow, DbInstanceRow};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

/// Released volumes are deleted after this many hours.
pub const KEEP_VOLUME_H: i32 = 24;
/// A restore or move that has not finished by then fails.
const OP_TIMEOUT: time::Duration = time::Duration::minutes(30);
const BATCH: i64 = 200;

pub use crate::effects::Effects;

/// Per-database steps that changed what routers see do not bump the routes
/// generation in their own transactions (one hot row, held until each
/// commit): the pass bumps it once after they committed. Set until that bump
/// succeeds, and at startup (a crash between a commit and the bump).
#[derive(Debug)]
pub struct RoutesDirty(std::sync::atomic::AtomicBool);

impl Default for RoutesDirty {
    fn default() -> Self {
        Self(std::sync::atomic::AtomicBool::new(true))
    }
}

impl RoutesDirty {
    pub fn mark(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn take(&self) -> bool {
        self.0.swap(false, std::sync::atomic::Ordering::SeqCst)
    }
}

/// CPU and memory a database instance reserves on its node: its limits.
/// The `db-free` memory overcommit (4.0) applies to node capacity in the
/// scheduler's fit, as for containers (fleet-protocol.md "Fit").
pub fn accounted(_tier: DatabaseTier, cpu_millis: i64, memory_bytes: i64) -> (i64, i64) {
    (cpu_millis, memory_bytes)
}

/// What a database is for its fit (fleet-protocol.md "Fit on a `system` node"): one that may
/// sleep counts a quarter on a single server, one that never sleeps whole (its size is a guarantee).
pub fn placed(row: &DatabaseRow) -> Placed {
    if row.sleep_after_s.is_some() { Placed::Sleeps } else { Placed::Other }
}

/// The backup windows of a database: its workspace's plan with platform
/// billing on (database.md "Retention by plan"); on a self-hosted server
/// [`self_host_windows`]; else none (the tier rules).
pub async fn plan_windows(
    db: impl sqlx::PgExecutor<'_>,
    state: &AppState,
    row: &DatabaseRow,
) -> AppResult<Option<super::windows::Windows>> {
    if !state.config.cloud() {
        return Ok(Some(self_host_windows(state)));
    }
    let Some(workspace_id) = row.workspace_id.filter(|_| state.config.platform.enabled) else { return Ok(None) };
    let periods = crate::platform::usage::periods(db, workspace_id).await?;
    Ok(Some(super::windows::at(&periods, time::OffsetDateTime::now_utc())))
}

/// A self-hosted server's windows: shorter with the backups on its own disk.
fn self_host_windows(state: &AppState) -> super::windows::Windows {
    super::windows::self_hosted(state.config.databases.storage_root.is_some())
}

/// A self-hosted server gives its databases made before the window existed
/// (an upgrade) [`self_host_windows`] at startup; new and respecced
/// databases get it from [`plan_windows`]. With a bucket their specs keep
/// [`spec::RETAIN_FULL`], which is that window; a move to or from the server's
/// own storage builds them again ([`super::storage::follow`]). So no respec is needed.
pub async fn apply_self_host_windows(state: &AppState) -> AppResult<u64> {
    if state.config.cloud() {
        return Ok(0);
    }
    Ok(repo::databases::set_all_windows(&state.db, self_host_windows(state)).await?)
}

fn retain_full_of(windows: Option<super::windows::Windows>) -> u32 {
    windows.and_then(|w| u32::try_from(w.download_days).ok()).unwrap_or(spec::RETAIN_FULL)
}

/// A workspace's plan changed: its databases' specs follow the new backup
/// windows at once (a wider one keeps more from now on). Superseded by
/// [`crate::platform::limits::apply_plan_limits`], which does this and more;
/// kept until platform billing calls that.
pub async fn plan_changed(state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    if state.config.platform.enabled {
        crate::platform::limits::apply_plan_limits(state, workspace_id).await?;
        return Ok(());
    }
    let ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM databases WHERE workspace_id = $1 AND deleted_at IS NULL ORDER BY id")
            .bind(workspace_id)
            .fetch_all(&state.db)
            .await?;
    for id in ids {
        let mut tx = state.db.begin().await?;
        if repo::databases::lock_one(&mut tx, id).await?.is_none() {
            continue;
        }
        let bumped = respec(&mut tx, state, id).await?;
        crate::effects::Effects { bumped, ..crate::effects::Effects::default() }.commit(state, tx).await?;
    }
    Ok(())
}

/// Maintenance: the database specs of nodes whose agent reports another version than they were
/// built for. A field that older agents refuse goes only to an agent that knows it
/// ([`crate::fleet::agent_knows`]: `preview_verifier`, later `data_api` and `as_owner`), and nothing else would
/// build the spec again after the agent's update, so this does, for every such field at once.
pub async fn respec_learned(state: &AppState) {
    let nodes = match repo::fleet::specs_out_of_date(&state.db, 20).await {
        Ok(nodes) => nodes,
        Err(err) => {
            tracing::warn!(error = %err, "respec after agent updates: listing failed");
            return;
        }
    };
    for (node_id, version) in nodes {
        let done: AppResult<()> = async {
            for database_id in repo::databases::on_node(&state.db, node_id).await? {
                let mut tx = state.db.begin().await?;
                match repo::databases::lock_one(&mut tx, database_id).await? {
                    Some(row) if row.status != "deleting" => {}
                    _ => continue,
                }
                let bumped = respec(&mut tx, state, database_id).await?;
                Effects { bumped, ..Effects::default() }.commit(state, tx).await?;
            }
            repo::fleet::set_specs_built_for(&state.db, node_id, &version).await?;
            Ok(())
        }
        .await;
        if let Err(err) = done {
            tracing::warn!(%node_id, error = ?err, "respec after an agent update failed");
        }
    }
}

/// Rebuilds the specs of a database's instances (its row locked by the
/// caller); returns the bumped node generations.
pub async fn respec(conn: &mut PgConnection, state: &AppState, database_id: Uuid) -> AppResult<Vec<(Uuid, i64)>> {
    let row = repo::databases::get(&mut *conn, database_id).await?.ok_or_else(AppError::not_found)?;
    let windows = plan_windows(&mut *conn, state, &row).await?;
    repo::databases::set_windows(&mut *conn, row.id, windows).await?;
    let instances = repo::databases::instances_of(conn, database_id).await?;
    if instances.is_empty() {
        return Ok(Vec::new());
    }
    let credentials = repo::databases::credentials(&mut *conn, database_id).await?;
    let (data_api, credentials) = data_api_of(conn, state, &row, credentials).await?;
    let nodes: BTreeSet<Uuid> = instances.iter().map(|i| i.node_id).collect();
    repo::fleet::lock_nodes(conn, &nodes.into_iter().collect::<Vec<_>>()).await?;
    // Read after the node locks: an ingress refresh holds them until it commits.
    let ingress = repo::databases::stored_ingress(&mut *conn).await?;
    let versions =
        repo::fleet::agent_versions(&mut *conn, &instances.iter().map(|i| i.node_id).collect::<Vec<_>>()).await?;
    let (cpu, memory) = accounted(row.tier, row.cpu_millis, row.memory_bytes);
    let retain_full = retain_full_of(windows);
    let storage = crate::db::storage::of(&mut *conn, state).await?;
    let apps = apps_of(conn, &row).await?;
    let mut changed = BTreeSet::new();
    for inst in &instances {
        let spec = spec::build(&spec::SpecInput {
            db: &row,
            credentials: &credentials,
            volume_id: inst.volume_id,
            ingress_from: &ingress,
            storage,
            init: spec::stored_init(&inst.spec),
            retain_full,
            preview_logins: crate::fleet::agent_knows(
                versions.get(&inst.node_id).map(String::as_str),
                crate::fleet::PREVIEW_VERIFIER_SINCE,
            ),
            data_api_known: crate::fleet::agent_knows(
                versions.get(&inst.node_id).map(String::as_str),
                crate::fleet::DATA_API_SINCE,
            ),
            as_owner_known: crate::fleet::agent_knows(
                versions.get(&inst.node_id).map(String::as_str),
                crate::fleet::AS_OWNER_SINCE,
            ),
            schemas_known: crate::fleet::agent_knows(
                versions.get(&inst.node_id).map(String::as_str),
                crate::fleet::COMPOSE_SINCE,
            ),
            realtime_known: crate::fleet::agent_knows(
                versions.get(&inst.node_id).map(String::as_str),
                crate::fleet::REALTIME_SINCE,
            ),
            data_api: data_api.as_ref(),
            apps: &apps,
            server_disk: crate::limits::database(&state.config, row.tier).quota_bytes.is_none(),
        });
        if repo::databases::set_instance_spec(conn, inst.id, &spec, cpu, memory).await? {
            changed.insert(inst.node_id);
        }
    }
    let bumped = repo::fleet::bump_generations(conn, &changed.into_iter().collect::<Vec<_>>(), false).await?;
    repo::app_databases::told(&mut *conn, &apps).await?;
    Ok(bumped)
}

/// The databases of the apps in a Postgres of the kind `apps`; no other has any.
async fn apps_of(conn: &mut PgConnection, row: &DatabaseRow) -> AppResult<Vec<SpecRow>> {
    if row.kind != DatabaseKind::Apps {
        return Ok(Vec::new());
    }
    Ok(repo::app_databases::for_spec(&mut *conn, row.id).await?)
}

/// The project's Data API setting for a project database, and its credentials as they are after
/// the two logins were minted (the API is on and they are missing: a switch-on or a restore took
/// them away) or taken away (the API is off). A Workspace DB has neither.
async fn data_api_of(
    conn: &mut PgConnection,
    state: &AppState,
    row: &DatabaseRow,
    credentials: Vec<CredentialRow>,
) -> AppResult<(Option<DataApiRow>, Vec<CredentialRow>)> {
    let Some(project_id) = row.project_id.filter(|_| row.kind == DatabaseKind::Project) else {
        return Ok((None, credentials));
    };
    let setting = repo::data_api::get(&mut *conn, project_id).await?;
    let on = setting.as_ref().is_some_and(|s| s.enabled);
    let missing: Vec<&str> =
        spec::DATA_API_LOGINS.into_iter().filter(|login| !credentials.iter().any(|c| c.role == *login)).collect();
    if on && !missing.is_empty() {
        for login in missing {
            let minted = crate::service::databases::mint(state, row.id, login)?;
            crate::service::databases::store_credential(&mut *conn, row.id, login, None, &minted).await?;
        }
    } else if on || missing.len() == spec::DATA_API_LOGINS.len() {
        return Ok((setting, credentials));
    } else {
        repo::data_api::delete_logins(&mut *conn, row.id).await?;
    }
    let credentials = repo::databases::credentials(&mut *conn, row.id).await?;
    Ok((setting, credentials))
}

/// Creates an instance (and its volume) on `node_id`, whose row the caller
/// has locked.
pub(super) async fn create_instance(
    conn: &mut PgConnection,
    state: &AppState,
    row: &DatabaseRow,
    node_id: Uuid,
    init: Value,
) -> AppResult<Uuid> {
    if spec::restoring(&init) {
        // A restore may bring back an old login: the Data API's are new after it.
        repo::data_api::delete_logins(&mut *conn, row.id).await?;
    }
    let credentials = repo::databases::credentials(&mut *conn, row.id).await?;
    let (data_api, credentials) = data_api_of(conn, state, row, credentials).await?;
    let ingress = repo::databases::stored_ingress(&mut *conn).await?;
    let id = Uuid::now_v7();
    let volume_id = Uuid::now_v7();
    let windows = plan_windows(&mut *conn, state, row).await?;
    repo::databases::set_windows(&mut *conn, row.id, windows).await?;
    let versions = repo::fleet::agent_versions(&mut *conn, &[node_id]).await?;
    let left = crate::db::storage::woken_from(state, row);
    let storage = match &left {
        Some(left) => Some(left),
        None => crate::db::storage::of(&mut *conn, state).await?,
    };
    let apps = apps_of(conn, row).await?;
    // The first instance has all that its specs have to say. Beside another, that one is told
    // first ([`tell_apps`]).
    let first = row.instance_id.is_none() && row.target_instance_id.is_none() && !spec::throwaway(&init);
    let spec = spec::build(&spec::SpecInput {
        db: row,
        credentials: &credentials,
        volume_id,
        ingress_from: &ingress,
        storage,
        init,
        retain_full: retain_full_of(windows),
        preview_logins: crate::fleet::agent_knows(
            versions.get(&node_id).map(String::as_str),
            crate::fleet::PREVIEW_VERIFIER_SINCE,
        ),
        data_api_known: crate::fleet::agent_knows(
            versions.get(&node_id).map(String::as_str),
            crate::fleet::DATA_API_SINCE,
        ),
        as_owner_known: crate::fleet::agent_knows(
            versions.get(&node_id).map(String::as_str),
            crate::fleet::AS_OWNER_SINCE,
        ),
        schemas_known: crate::fleet::agent_knows(
            versions.get(&node_id).map(String::as_str),
            crate::fleet::COMPOSE_SINCE,
        ),
        realtime_known: crate::fleet::agent_knows(
            versions.get(&node_id).map(String::as_str),
            crate::fleet::REALTIME_SINCE,
        ),
        data_api: data_api.as_ref(),
        apps: &apps,
        server_disk: crate::limits::database(&state.config, row.tier).quota_bytes.is_none(),
    });
    let (cpu, memory) = accounted(row.tier, row.cpu_millis, row.memory_bytes);
    repo::databases::insert_instance(
        conn,
        &repo::databases::NewDbInstance {
            id,
            database_id: row.id,
            node_id,
            volume_id,
            spec: &spec,
            cpu_millis: cpu,
            memory_bytes: memory,
            quota_bytes: row.quota_bytes,
        },
    )
    .await?;
    if first {
        repo::app_databases::told(&mut *conn, &apps).await?;
    }
    Ok(id)
}

/// Nodes and what is placed on them, kept current through one pass.
pub(super) struct Capacity {
    nodes: Vec<SchedNode>,
    used: HashMap<Uuid, (i64, i64)>,
    arch: HashMap<Uuid, String>,
    /// Disk at 80 % or more, and how full it is in percent: no new database (blog #10).
    disk_full: Vec<(Uuid, i32)>,
    /// Their agent does not know the databases of apps ([`crate::fleet::APPS_SINCE`]).
    without_apps: Vec<Uuid>,
}

impl Capacity {
    async fn load(conn: &mut PgConnection) -> AppResult<Self> {
        let nodes = repo::workloads::load_sched_nodes(conn).await?;
        let used = repo::databases::node_usage(&mut *conn).await?.into_iter().map(|(n, c, m)| (n, (c, m))).collect();
        let arch = repo::databases::node_arches(&mut *conn).await?.into_iter().collect();
        let disk_full = repo::databases::disk_full_nodes(&mut *conn).await?;
        let mut without_apps = Vec::new();
        for (node, version) in repo::app_databases::agents(&mut *conn).await? {
            if !crate::fleet::agent_knows(version.as_deref(), crate::fleet::APPS_SINCE) {
                without_apps.push(node);
            }
        }
        Ok(Self { nodes, used, arch, disk_full, without_apps })
    }

    /// Nodes that take no new instance of such a database, besides those the caller excludes.
    fn closed_to(&self, kind: DatabaseKind) -> impl Iterator<Item = Uuid> {
        let without_apps = if kind == DatabaseKind::Apps { &self.without_apps[..] } else { &[] };
        self.disk_full.iter().map(|(node, _)| node).chain(without_apps).copied()
    }

    /// Why no server takes the first Postgres of a workspace's apps, when that is their disks. On servers of one's own
    /// every new database is a free one.
    fn full_disks(&self) -> Option<String> {
        let able = self.nodes.iter().filter(|n| n.accepts(DatabaseTier::Free.pool()) && n.knows_apps);
        no_room_on(able.map(|n| self.disk_full.iter().find(|(id, _)| *id == n.id).map(|(_, percent)| *percent)))
    }

    /// Nodes a database whose data files were written on `source` must not
    /// be restored to: another CPU architecture can misread them (`char`
    /// signedness in pg_trgm indexes). Empty when `source`'s is unknown.
    pub(super) fn other_arch(&self, source: Option<Uuid>) -> Vec<Uuid> {
        other_arch(&self.arch, source)
    }

    fn node(&self, id: Uuid) -> Option<&SchedNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Down, removed (gone from the list) or unknown.
    fn is_down(&self, id: Uuid) -> bool {
        self.node(id).is_none_or(|n| n.health == NodeHealth::Down || n.status == NodeStatus::Removed)
    }

    pub(super) fn place(
        &mut self,
        row: &DatabaseRow,
        preferred: Option<Uuid>,
        exclude: &[Uuid],
    ) -> Result<Uuid, &'static str> {
        let (cpu, memory) = accounted(row.tier, row.cpu_millis, row.memory_bytes);
        let pool = row.tier.pool();
        let mut exclude = exclude.to_vec();
        exclude.extend(self.closed_to(row.kind));
        let servers = servers_for(&self.nodes, had_one(row));
        let node = match preferred {
            Some(id) => {
                let only: Vec<SchedNode> = servers.iter().filter(|n| n.id == id).cloned().collect();
                place_as(&only, &self.used, pool, cpu, memory, placed(row), &exclude)?
            }
            None => place_as(&servers, &self.used, pool, cpu, memory, placed(row), &exclude)?,
        };
        self.take(node, row);
        Ok(node)
    }

    /// `row`'s count on `node` (by the node's pool).
    fn counted(&self, node: Uuid, row: &DatabaseRow) -> (i64, i64) {
        let (cpu, memory) = accounted(row.tier, row.cpu_millis, row.memory_bytes);
        let pool = pool_of(&self.nodes, node).unwrap_or(row.tier.pool());
        Share::on(pool, placed(row)).count(cpu, memory)
    }

    fn take(&mut self, node: Uuid, row: &DatabaseRow) {
        let (cpu, memory) = self.counted(node, row);
        let entry = self.used.entry(node).or_insert((0, 0));
        entry.0 += cpu;
        entry.1 += memory;
    }

    /// Whether [`Capacity::place`] would find a node now, without taking the room. `had_one`: as for [`servers_for`].
    fn fits(&self, row: &DatabaseRow, preferred: Option<Uuid>, exclude: &[Uuid], had_one: bool) -> bool {
        let (cpu, memory) = accounted(row.tier, row.cpu_millis, row.memory_bytes);
        let mut exclude = exclude.to_vec();
        exclude.extend(self.closed_to(row.kind));
        let servers = servers_for(&self.nodes, had_one);
        let nodes: Vec<SchedNode> = servers.iter().filter(|n| preferred.is_none_or(|id| n.id == id)).cloned().collect();
        place_as(&nodes, &self.used, row.tier.pool(), cpu, memory, placed(row), &exclude).is_ok()
    }

    /// Whether `row`, sized as `new`, still fits on `node`, where it runs: its own
    /// share is given back first. Its disk does not grow, so a full disk is no reason
    /// to leave.
    fn fits_in_place(&self, row: &DatabaseRow, new: &DatabaseRow, node: Uuid) -> bool {
        let mut used = self.used.clone();
        let (cpu, memory) = self.counted(node, row);
        if let Some(entry) = used.get_mut(&node) {
            entry.0 -= cpu;
            entry.1 -= memory;
        }
        let (cpu, memory) = accounted(new.tier, new.cpu_millis, new.memory_bytes);
        let only: Vec<SchedNode> = self.nodes.iter().filter(|n| n.id == node).cloned().collect();
        place_as(&only, &used, new.tier.pool(), cpu, memory, placed(new), &[]).is_ok()
    }
}

/// Whether a database has had its place: it has a server now, or its data is where a new one gets it from.
fn had_one(row: &DatabaseRow) -> bool {
    row.instance_id.is_some() || row.archived_at.is_some()
}

/// How a database changes to another tier or size (G1, database.md "Tiers, placement
/// and sizing").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resize {
    /// The node serving it also serves the new tier's pool and has room: new limits
    /// and settings on the same node and volume (a restart the routers hold clients
    /// through), no move.
    InPlace,
    /// Another node fits: a move.
    Move,
    /// No node fits: refuse before anything stops.
    NoTarget,
}

/// What a tier move came from (`revert` in its params): a move that fails or has
/// nowhere to go puts it back, so the row says what the instance still runs and the
/// plan sweep sees the difference and comes back (otherwise a timed-out move left a Free
/// instance recorded as `paid`).
pub fn revert_params(row: &DatabaseRow) -> Value {
    json!({
        "tier": row.tier.as_str(),
        "cpu_millis": row.cpu_millis,
        "memory_bytes": row.memory_bytes,
        "quota_bytes": row.quota_bytes,
        "sleep_after_s": row.sleep_after_s,
        "size": row.size,
        "write_limit_bytes": row.write_limit_bytes,
    })
}

pub(crate) async fn revert_sizing(conn: &mut PgConnection, id: Uuid, params: &Value) -> AppResult<()> {
    let Some(r) = params.get("revert") else { return Ok(()) };
    let Some(tier) = r["tier"].as_str().and_then(DatabaseTier::parse) else { return Ok(()) };
    let num = |k: &str| r[k].as_i64().unwrap_or_default();
    let sizing = repo::databases::Sizing {
        tier,
        cpu_millis: num("cpu_millis"),
        memory_bytes: num("memory_bytes"),
        quota_bytes: num("quota_bytes"),
        sleep_after_s: r["sleep_after_s"].as_i64().and_then(|s| i32::try_from(s).ok()),
    };
    repo::databases::set_sizing(&mut *conn, id, &sizing).await?;
    repo::databases::set_plan_fields(&mut *conn, id, r["size"].as_str(), r["write_limit_bytes"].as_i64()).await?;
    Ok(())
}

/// Whether a move of `row` (to `preferred`, or anywhere) finds a node other than
/// the one serving it now.
pub async fn move_fits(conn: &mut PgConnection, row: &DatabaseRow, preferred: Option<Uuid>) -> AppResult<bool> {
    let cap = Capacity::load(conn).await?;
    let mut exclude: Vec<Uuid> = row.inst_node_id.into_iter().collect();
    exclude.extend(cap.other_arch(row.inst_node_id));
    Ok(cap.fits(row, preferred, &exclude, had_one(row)))
}

/// Whether `cpu_millis` and `memory_bytes` more find room on a node of `pool` now: the databases'
/// fit check (database.md "Fit first"), for an app that grows on a self-hosted server. `Err`
/// carries the scheduler's reason (`insufficient_cpu`, `insufficient_memory`, ...).
pub async fn room_for(
    conn: &mut PgConnection,
    pool: Pool,
    cpu_millis: i64,
    memory_bytes: i64,
    what: Placed,
) -> AppResult<Result<(), &'static str>> {
    let cap = Capacity::load(conn).await?;
    Ok(place_as(&cap.nodes, &cap.used, pool, cpu_millis, memory_bytes, what, &[]).map(|_| ()))
}

/// `disks`: how full those are that take no new database, in percent (None: that one takes it). In words for a person,
/// when all of them are; none at all is another matter.
fn no_room_on(disks: impl Iterator<Item = Option<i32>>) -> Option<String> {
    let full = disks.collect::<Option<Vec<i32>>>()?;
    let least = full.iter().min()?;
    let limit = repo::fleet::DISK_FULL * 100.0;
    let (are, it) = if full.len() == 1 {
        (format!("The server's disk is {least} % full"), "it")
    } else {
        (format!("The disks of all servers are at least {least} % full"), "a server")
    };
    Some(format!("{are}. From {limit:.0} % on {it} takes no new database: free some space, then try again."))
}

/// Why no server takes the first Postgres of a workspace's apps now, when that is their disks, in words for a person.
pub async fn full_disks(conn: &mut PgConnection) -> AppResult<Option<String>> {
    Ok(Capacity::load(conn).await?.full_disks())
}

/// What an app finds on the servers.
#[derive(Clone, Debug)]
pub struct ForAnApp {
    /// The most that one of them has left for its containers ([`free_room`]).
    pub room: Room,
    /// The memory that the Postgres counts which has to be made for it first. 0: none has to be.
    pub postgres: i64,
    /// What `room` is once that one is there. None: no server has a place for it.
    pub beside: Option<Room>,
    /// Why not, when that is their disks ([`full_disks`]).
    pub full: Option<String>,
}

/// `postgres`: the size of the one that the app needs, when it is the first of its workspace with a database. It gets
/// its place before the containers do.
pub async fn room_for_an_app(conn: &mut PgConnection, postgres: Option<&TierDefaults>) -> AppResult<ForAnApp> {
    let mut cap = Capacity::load(conn).await?;
    let most = |cap: &Capacity| crate::fleet::scheduler::most_room(&cap.nodes, &cap.used, Pool::Compute);
    let room = most(&cap);
    let Some(new) = postgres else { return Ok(ForAnApp { room, postgres: 0, beside: Some(room), full: None }) };
    let what = if new.sleep_after_s.is_some() { Placed::Sleeps } else { Placed::Other };
    let (cpu, memory) = accounted(DatabaseTier::Free, new.cpu_millis, new.memory_bytes);
    let (pool, closed) = (DatabaseTier::Free.pool(), cap.closed_to(DatabaseKind::Apps).collect::<Vec<_>>());
    let node = place_as(&cap.nodes, &cap.used, pool, cpu, memory, what, &closed).ok();
    let there = node.and_then(|node| pool_of(&cap.nodes, node)).unwrap_or(room.pool(pool));
    let (cpu, memory) = Share::on(there, what).count(cpu, memory);
    let beside = node.map(|node| {
        let used = cap.used.entry(node).or_default();
        *used = (used.0 + cpu, used.1 + memory);
        most(&cap)
    });
    Ok(ForAnApp { room, postgres: memory, beside, full: cap.full_disks() })
}

/// What a node of `pool` has free now, counted, and the most one instance may have by itself
/// (`does_not_fit`'s numbers).
pub async fn free_room(conn: &mut PgConnection, pool: Pool) -> AppResult<Room> {
    let cap = Capacity::load(conn).await?;
    Ok(crate::fleet::scheduler::most_room(&cap.nodes, &cap.used, pool))
}

/// Where `row` goes when it becomes `new` (its tier, CPU and memory).
pub async fn plan_resize(conn: &mut PgConnection, row: &DatabaseRow, new: &DatabaseRow) -> AppResult<Resize> {
    let cap = Capacity::load(conn).await?;
    if let Some(node) = row.inst_node_id.filter(|n| !cap.is_down(*n))
        && cap.fits_in_place(row, new, node)
    {
        return Ok(Resize::InPlace);
    }
    let mut exclude: Vec<Uuid> = row.inst_node_id.into_iter().collect();
    exclude.extend(cap.other_arch(row.inst_node_id));
    Ok(if cap.fits(new, None, &exclude, false) { Resize::Move } else { Resize::NoTarget })
}

fn other_arch(arch: &HashMap<Uuid, String>, source: Option<Uuid>) -> Vec<Uuid> {
    let Some(want) = source.and_then(|s| arch.get(&s)) else { return Vec::new() };
    let mut out: Vec<Uuid> = arch.iter().filter(|(_, a)| *a != want).map(|(id, _)| *id).collect();
    out.sort_unstable();
    out
}

fn current(inst: &DbInstanceRow) -> bool {
    inst.state_generation == Some(inst.generation)
}

fn running(inst: &DbInstanceRow) -> bool {
    current(inst) && matches!(inst.state.as_str(), "running" | "sleeping")
}

fn failed(inst: &DbInstanceRow) -> bool {
    current(inst) && inst.state == "failed"
}

fn stopped(inst: &DbInstanceRow) -> bool {
    current(inst) && matches!(inst.state.as_str(), "stopped" | "sleeping")
}

fn failure_message(inst: &DbInstanceRow) -> &'static str {
    let pulled = inst.message.as_deref().is_some_and(|m| m.to_ascii_lowercase().contains("pull"));
    if pulled { "image_pull_failed" } else { "provision_failed" }
}

/// One controller pass. Returns whether work is left (the caller runs
/// another pass soon).
pub async fn run_pass(state: &AppState) -> AppResult<bool> {
    let mut conn = state.db.acquire().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(repo::fleet::SCHEDULER_LOCK)
        .fetch_one(&mut *conn)
        .await?;
    if !locked {
        return Ok(false);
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
    // What the committed changes lead to asks for connections of its own: this one goes back first.
    conn.done();
    effects.apply(state).await;
    result
}

async fn pass(conn: &mut PgConnection, state: &AppState, effects: &mut Effects) -> AppResult<bool> {
    let mut more = handle_operations(conn, state, effects).await?;

    let mut capacity = Capacity::load(conn).await?;
    let after = *lock_cursor(state);
    let ids = repo::databases::attention(&mut *conn, after, BATCH).await?;
    for id in &ids {
        let mut tx = conn.begin().await?;
        match reconcile(&mut tx, state, &mut capacity, *id).await {
            Ok((done, routes)) => {
                if routes {
                    state.databases.routes_dirty.mark();
                }
                tx.commit().await?;
                effects.merge(done);
            }
            Err(err) => {
                drop(tx);
                tracing::warn!(database_id = %id, error = ?err, "database reconcile failed");
            }
        }
    }
    *lock_cursor(state) = if ids.len() as i64 == BATCH { ids.last().copied() } else { None };
    more |= ids.len() as i64 == BATCH;

    if state.databases.routes_dirty.take() {
        match repo::databases::bump_routes(conn).await {
            Ok(generation) => effects.routes = effects.routes.max(Some(generation)),
            Err(err) => {
                state.databases.routes_dirty.mark();
                return Err(err.into());
            }
        }
    }

    more |= super::verify::run_pass(conn, state, &mut capacity, effects).await?;
    more |= super::downloads::run_pass(conn, state, &mut capacity, effects).await?;
    effects.merge(sync_ingress(conn).await?);
    more |= tell_apps(conn, state, effects).await?;
    more |= drop_app_databases(conn, effects).await?;
    more |= collect_volumes(conn, effects).await?;
    more |= queue_migrations(conn, effects).await?;
    wake_unmigrated(conn, state).await?;
    Ok(more)
}

fn lock_cursor(state: &AppState) -> std::sync::MutexGuard<'_, Option<Uuid>> {
    match state.databases.cursor.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

async fn audit(conn: &mut PgConnection, row: &DatabaseRow, action: &'static str, meta: Value) -> AppResult<()> {
    let ctx = AuditCtx::system();
    let mut event = ctx.event(row.workspace_id, action).resource(Resource::new("database", row.id, &row.db_ref));
    if let Some(project) = row.project_id {
        event = event.project(project);
    }
    repo::audit::insert(&mut *conn, &event.meta(meta)).await?;
    Ok(())
}

/// One database: its row is locked first.
/// One database's step; `.1`: what routers see changed (see [`RoutesDirty`]).
async fn reconcile(
    conn: &mut PgConnection,
    state: &AppState,
    cap: &mut Capacity,
    id: Uuid,
) -> AppResult<(Effects, bool)> {
    let Some(row) = repo::databases::lock_one(conn, id).await? else { return Ok((Effects::default(), false)) };
    if row.status == "deleting" {
        return Ok((Effects::default(), false));
    }
    let instances = repo::databases::instances_of(conn, id).await?;
    let find = |iid: Option<Uuid>| iid.and_then(|iid| instances.iter().find(|i| i.id == iid));
    let serving = find(row.instance_id);
    let target = find(row.target_instance_id);
    let mut fx = Effects::default();
    let mut nodes: BTreeSet<Uuid> = BTreeSet::new();
    let mut routes = false;
    match row.op.as_deref() {
        Some("restore") => {
            restore_step(conn, state, cap, &row, serving, target, &mut nodes, &mut routes).await?;
        }
        Some("move") => {
            move_step(conn, state, cap, &row, serving, target, &mut nodes, &mut routes).await?;
        }
        Some("archive") => {
            archive_step(conn, cap, &row, serving, &mut nodes, &mut routes).await?;
        }
        Some("maintenance") => {
            maintenance_step(conn, state, cap, &row, serving, &mut nodes).await?;
        }
        _ => {
            if plain_step(conn, state, cap, &row, serving, &mut nodes, &mut routes).await? {
                // A drain started a move: take its first step now.
                if let Some(row) = repo::databases::lock_one(conn, id).await? {
                    move_step(conn, state, cap, &row, serving, None, &mut nodes, &mut routes).await?;
                }
            }
        }
    }
    let nodes: Vec<Uuid> = nodes.into_iter().collect();
    fx.bumped = repo::fleet::bump_generations(conn, &nodes, false).await?;
    if row.kind == DatabaseKind::Apps {
        // A release that waits for it goes on, or hears that it failed.
        fx.attention = repo::app_databases::waiting(&mut *conn, &[id]).await?;
    }
    Ok((fx, routes))
}

/// Places a new instance; `Ok(None)` while nothing fits.
#[allow(clippy::too_many_arguments)]
async fn place_new(
    conn: &mut PgConnection,
    state: &AppState,
    cap: &mut Capacity,
    row: &DatabaseRow,
    preferred: Option<Uuid>,
    exclude: &[Uuid],
    init: Value,
    nodes: &mut BTreeSet<Uuid>,
) -> AppResult<Option<Uuid>> {
    let node = match cap.place(row, preferred, exclude) {
        Ok(node) => node,
        Err(reason) => {
            tracing::debug!(database_id = %row.id, reason, "database instance does not fit");
            return Ok(None);
        }
    };
    repo::fleet::lock_nodes(conn, &[node]).await?;
    let id = create_instance(conn, state, row, node, init).await?;
    nodes.insert(node);
    Ok(Some(id))
}

async fn remove(conn: &mut PgConnection, inst: &DbInstanceRow, nodes: &mut BTreeSet<Uuid>) -> AppResult<()> {
    repo::fleet::lock_nodes(conn, &[inst.node_id]).await?;
    repo::databases::remove_instance(conn, inst.id, KEEP_VOLUME_H).await?;
    nodes.insert(inst.node_id);
    Ok(())
}

/// Clears the op and sets the status (and message).
async fn finish_op(conn: &mut PgConnection, id: Uuid, status: &str, message: Option<&str>) -> AppResult<()> {
    repo::databases::set_op(&mut *conn, id, status, None, None).await?;
    if message.is_some() {
        repo::databases::set_message(&mut *conn, id, message).await?;
    }
    Ok(())
}

/// Returns whether it started a move (a drain).
#[allow(clippy::too_many_arguments)]
async fn plain_step(
    conn: &mut PgConnection,
    state: &AppState,
    cap: &mut Capacity,
    row: &DatabaseRow,
    serving: Option<&DbInstanceRow>,
    nodes: &mut BTreeSet<Uuid>,
    routes: &mut bool,
) -> AppResult<bool> {
    match (row.status.as_str(), serving) {
        ("provisioning", None) => match place_new(conn, state, cap, row, None, &[], spec::init_new(), nodes).await? {
            Some(id) => {
                repo::databases::set_instances(&mut *conn, row.id, Some(id), None).await?;
                repo::databases::set_message(&mut *conn, row.id, None).await?;
            }
            None if row.status_message.as_deref() != Some("unschedulable") => {
                repo::databases::set_message(&mut *conn, row.id, Some("unschedulable")).await?;
            }
            None => {}
        },
        ("provisioning", Some(inst)) => {
            if cap.is_down(inst.node_id) {
                repo::databases::set_status(&mut *conn, row.id, "failed", Some("node_down")).await?;
                audit(conn, row, "database.failed", json!({ "status_message": "node_down" })).await?;
                *routes = true;
            } else if running(inst) {
                repo::databases::set_status(&mut *conn, row.id, "ready", None).await?;
                audit(conn, row, "database.ready", json!({ "node_id": inst.node_id })).await?;
                *routes = true;
            } else if failed(inst) {
                let message = failure_message(inst);
                repo::databases::set_status(&mut *conn, row.id, "failed", Some(message)).await?;
                audit(conn, row, "database.failed", json!({ "status_message": message, "detail": inst.message }))
                    .await?;
                *routes = true;
            }
        }
        ("ready", None) => {
            repo::databases::set_status(&mut *conn, row.id, "failed", Some("node_down")).await?;
            audit(conn, row, "database.failed", json!({ "status_message": "node_down" })).await?;
            *routes = true;
        }
        ("ready", Some(inst)) => {
            if cap.is_down(inst.node_id) {
                repo::databases::set_status(&mut *conn, row.id, "failed", Some("node_down")).await?;
                audit(conn, row, "database.failed", json!({ "status_message": "node_down", "node_id": inst.node_id }))
                    .await?;
                *routes = true;
            } else if failed(inst) {
                repo::databases::set_status(&mut *conn, row.id, "failed", None).await?;
                audit(conn, row, "database.failed", json!({ "detail": inst.message })).await?;
                *routes = true;
            } else if cap.node(inst.node_id).is_some_and(|n| n.status == NodeStatus::Draining) {
                // A drain's move is planned work (#35): scheduled first, in the
                // database's window. Drains move one database at a time per node.
                let mut p = match window::planned(row) {
                    Some(p) if p.kind == window::Kind::Move => p,
                    other => {
                        // Work not started gives way to the move.
                        if other.is_none_or(|p| !p.started) {
                            window::schedule(conn, row, window::Kind::Move, "drain", false, &AuditCtx::system())
                                .await?;
                        }
                        return Ok(false);
                    }
                };
                if p.started
                    || !window::may_start(&p, OffsetDateTime::now_utc())
                    || repo::databases::moving_from(&mut *conn, inst.node_id).await? != 0
                {
                    return Ok(false);
                }
                // Never stop a database that has nowhere to go: the drain waits for a node.
                let mut exclude = vec![inst.node_id];
                exclude.extend(cap.other_arch(Some(inst.node_id)));
                if !cap.fits(row, None, &exclude, had_one(row)) {
                    tracing::debug!(database_id = %row.id, "drain waits: no other node has room for this database");
                    return Ok(false);
                }
                window::move_started(conn, row, &mut p).await?;
                let params = json!({ "reason": "drain", "node_id": null, "force": false, "phase": "stopping" });
                repo::databases::set_op(&mut *conn, row.id, "moving", Some("move"), Some(&params)).await?;
                audit(conn, row, "database.move_started", json!({ "reason": "drain", "from": inst.node_id })).await?;
                *routes = true;
                return Ok(true);
            }
        }
        ("failed", Some(inst)) => {
            // Recovers by itself from a node outage or an instance failure,
            // not from a failed restore (someone has to look).
            let recoverable = match row.status_message.as_deref() {
                None | Some("node_down") => true,
                // The next app wants the same one: nobody deletes it and makes another.
                Some("provision_failed" | "image_pull_failed") => row.kind == DatabaseKind::Apps,
                _ => false,
            };
            let lost = window::planned(row).filter(|p| p.reason == NODE_LOST && !p.started);
            if recoverable && !cap.is_down(inst.node_id) && running(inst) {
                repo::databases::set_status(&mut *conn, row.id, "ready", None).await?;
                audit(conn, row, "database.ready", json!({ "recovered": true })).await?;
                if lost.is_some() {
                    // Back by itself: its queued restore is dropped.
                    repo::databases::set_maintenance(&mut *conn, row.id, None).await?;
                }
                *routes = true;
            } else if let Some(mut p) = lost
                && cap.is_down(inst.node_id)
                && node_lost_turn(conn, cap, row).await?
            {
                window::move_started(conn, row, &mut p).await?;
                let params = json!({ "reason": NODE_LOST, "node_id": null, "force": true, "phase": "restoring" });
                repo::databases::set_op(&mut *conn, row.id, "moving", Some("move"), Some(&params)).await?;
                audit(
                    conn,
                    row,
                    "database.move_started",
                    json!({ "reason": NODE_LOST, "from": inst.node_id, "force": true }),
                )
                .await?;
                *routes = true;
                return Ok(true);
            }
        }
        _ => {}
    }
    Ok(false)
}

fn timed_out(row: &DatabaseRow) -> bool {
    row.op_started_at.is_some_and(|t| t + OP_TIMEOUT < OffsetDateTime::now_utc())
}

#[allow(clippy::too_many_arguments)]
async fn restore_step(
    conn: &mut PgConnection,
    state: &AppState,
    cap: &mut Capacity,
    row: &DatabaseRow,
    serving: Option<&DbInstanceRow>,
    target: Option<&DbInstanceRow>,
    nodes: &mut BTreeSet<Uuid>,
    routes: &mut bool,
) -> AppResult<()> {
    let params = row.op_params.clone().unwrap_or(Value::Null);
    let restore_target = params.get("target").cloned().unwrap_or(Value::String("latest".into()));
    // A target after the newest stored commit replays to that commit
    // (database.md "A target after the last commit").
    // Recovery stops right after that commit by its xid when the agent
    // reported one (fleet-protocol.md `init.target.xid`).
    let init_target = match (params.get("effective_time").and_then(Value::as_str), params.get("effective_xid")) {
        (Some(t), Some(Value::String(x))) => json!({ "time": t, "xid": x }),
        (Some(t), _) => json!({ "time": t }),
        (None, _) => restore_target.clone(),
    };
    let failed_now = timed_out(row) || target.is_some_and(|t| failed(t) || cap.is_down(t.node_id));
    if failed_now {
        if let Some(t) = target {
            remove(conn, t, nodes).await?;
        }
        repo::databases::set_instances(&mut *conn, row.id, row.instance_id, None).await?;
        finish_op(conn, row.id, "failed", Some("restore_failed")).await?;
        audit(
            conn,
            row,
            "database.restore_failed",
            json!({ "target": restore_target, "detail": target.and_then(|t| t.message.clone()) }),
        )
        .await?;
        *routes = true;
        return Ok(());
    }
    match target {
        None => {
            // A restore into a new database reads the source's backups.
            let from = params.get("from").and_then(Value::as_str).and_then(|s| s.parse().ok()).unwrap_or(row.id);
            let init = spec::init_restore(spec::key_prefix(state.config.databases.backup.as_ref()), from, init_target);
            let exclude = cap.other_arch(serving.map(|s| s.node_id).or(row.inst_node_id));
            if let Some(id) = place_new(conn, state, cap, row, None, &exclude, init, nodes).await? {
                repo::databases::set_instances(&mut *conn, row.id, row.instance_id, Some(id)).await?;
            }
        }
        Some(t) if running(t) => {
            // Switch routes to the restored instance, then drop the old one.
            repo::databases::set_instances(&mut *conn, row.id, Some(t.id), None).await?;
            // What happened after the moment it went back to is not in it.
            came_back(conn, state, row).await?;
            if row.kind == crate::domain::DatabaseKind::Workspace {
                // Its sign-in sessions came back with it (auth.md "Restore").
                sqlx::query("UPDATE databases SET revoke_sessions = true WHERE id = $1")
                    .bind(row.id)
                    .execute(&mut *conn)
                    .await?;
            }
            if let Some(old) = serving {
                remove(conn, old, nodes).await?;
            }
            finish_op(conn, row.id, "ready", None).await?;
            audit(
                conn,
                row,
                "database.restored",
                json!({ "target": restore_target, "instance_id": t.id, "node_id": t.node_id }),
            )
            .await?;
            *routes = true;
        }
        Some(_) => {}
    }
    Ok(())
}

/// A database came back from its backups without its last minutes, or days: what the control plane
/// knew of its contents is newer than they are. For the switch to the restored instance.
async fn came_back(conn: &mut PgConnection, state: &AppState, row: &DatabaseRow) -> AppResult<()> {
    repo::databases::forget_system_migrations(&mut *conn, row.id).await?;
    if row.kind == DatabaseKind::Apps {
        repo::app_databases::came_back(&mut *conn, row.id).await?;
    }
    if let Some(workspace) = row.workspace_id.filter(|_| row.kind == crate::domain::DatabaseKind::Workspace) {
        repo::enduser::deleted_came_back(&mut *conn, workspace).await?;
        // Sign-in and billing look for their schema again, and wait for it. Nobody finds the
        // database anew before it is ready; other replicas forget it within 30 s.
        state.enduser.forget_workspace(workspace);
        state.billing.refs.remove(&workspace);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn move_step(
    conn: &mut PgConnection,
    state: &AppState,
    cap: &mut Capacity,
    row: &DatabaseRow,
    serving: Option<&DbInstanceRow>,
    target: Option<&DbInstanceRow>,
    nodes: &mut BTreeSet<Uuid>,
    routes: &mut bool,
) -> AppResult<()> {
    let mut params = row.op_params.clone().unwrap_or_else(|| json!({}));
    let force = params.get("force").and_then(Value::as_bool).unwrap_or(false);
    let reason = params.get("reason").and_then(Value::as_str).unwrap_or("operator").to_owned();
    let preferred = params.get("node_id").and_then(Value::as_str).and_then(|s| Uuid::parse_str(s).ok());
    let phase = params.get("phase").and_then(Value::as_str).unwrap_or("stopping").to_owned();
    let source_down = serving.is_none_or(|s| cap.is_down(s.node_id));

    let fail = timed_out(row)
        || target.is_some_and(|t| failed(t) || cap.is_down(t.node_id))
        || (phase == "stopping" && source_down && !force);
    if fail {
        if let Some(t) = target {
            remove(conn, t, nodes).await?;
        }
        repo::databases::set_instances(&mut *conn, row.id, row.instance_id, None).await?;
        if reason == UNARCHIVE {
            // Still archived: its backups are untouched.
            finish_op(conn, row.id, "archived", Some("restore_failed")).await?;
            audit(conn, row, "database.unarchive_failed", json!({ "detail": target.and_then(|t| t.message.clone()) }))
                .await?;
            *routes = true;
            return Ok(());
        }
        revert_sizing(conn, row.id, &params).await?;
        match serving {
            Some(s) if !cap.is_down(s.node_id) => {
                // Bring the old instance back.
                repo::fleet::lock_nodes(conn, &[s.node_id]).await?;
                if repo::databases::set_desired_state(conn, s.id, "running").await? {
                    nodes.insert(s.node_id);
                }
                finish_op(conn, row.id, "ready", None).await?;
            }
            _ => finish_op(conn, row.id, "failed", Some(if force { "restore_failed" } else { "node_down" })).await?,
        }
        audit(
            conn,
            row,
            "database.move_failed",
            json!({ "reason": reason, "detail": target.and_then(|t| t.message.clone()) }),
        )
        .await?;
        *routes = true;
        return Ok(());
    }

    // Never stop the source of a move that has nowhere to go (G1): with no node that
    // fits, or no backup storage to restore from there, the move ends at once and the
    // database keeps serving where it is.
    if phase == "stopping"
        && target.is_none()
        && !force
        && let Some(s) = serving.filter(|s| !source_down && s.desired_state != "stopped")
    {
        let mut exclude = vec![s.node_id];
        exclude.extend(cap.other_arch(Some(s.node_id)));
        let refused = if state.config.databases.backup.is_none() {
            Some("no_backup_storage")
        } else {
            (!cap.fits(row, preferred, &exclude, had_one(row))).then_some("no_target")
        };
        if let Some(detail) = refused {
            tracing::warn!(database_id = %row.id, %reason, tier = row.tier.as_str(), from = %s.node_id, detail,
                "move cancelled before the source stopped: this database has nowhere to go");
            revert_sizing(conn, row.id, &params).await?;
            finish_op(conn, row.id, "ready", None).await?;
            audit(conn, row, "database.move_failed", json!({ "reason": reason, "detail": detail })).await?;
            *routes = true;
            return Ok(());
        }
    }

    if phase == "stopping" {
        let ready = match serving {
            _ if force || source_down => true,
            Some(s) if stopped(s) && s.desired_state == "stopped" => true,
            Some(s) => {
                // A clean stop: WAL switch and archive flush first.
                repo::fleet::lock_nodes(conn, &[s.node_id]).await?;
                if repo::databases::set_desired_state(conn, s.id, "stopped").await? {
                    nodes.insert(s.node_id);
                }
                false
            }
            None => true,
        };
        if !ready {
            return Ok(());
        }
        params["phase"] = json!("restoring");
        repo::databases::set_op_params(&mut *conn, row.id, &params).await?;
    }

    match target {
        None => {
            let mut exclude: Vec<Uuid> = serving.map(|s| s.node_id).into_iter().collect();
            exclude.extend(cap.other_arch(serving.map(|s| s.node_id).or(row.inst_node_id)));
            // After a node loss: one restore at a time per target node (#43).
            if reason == NODE_LOST {
                exclude.extend(repo::databases::node_lost_targets(&mut *conn).await?);
            }
            // An archived database comes back on the architecture that wrote it.
            if let Some(arch) = row.archived_arch.as_deref() {
                exclude.extend(cap.arch.iter().filter(|(_, a)| a.as_str() != arch).map(|(id, _)| *id));
            }
            let left = crate::db::storage::woken_from(state, row);
            let from = left.as_ref().or(state.config.databases.backup.as_ref());
            let init = spec::init_restore(spec::key_prefix(from), row.id, json!("latest"));
            if let Some(id) = place_new(conn, state, cap, row, preferred, &exclude, init, nodes).await? {
                repo::databases::set_instances(&mut *conn, row.id, row.instance_id, Some(id)).await?;
            }
        }
        Some(t) if running(t) => {
            repo::databases::set_instances(&mut *conn, row.id, Some(t.id), None).await?;
            if let Some(old) = serving {
                remove(conn, old, nodes).await?;
            }
            finish_op(conn, row.id, "ready", None).await?;
            if reason == UNARCHIVE {
                repo::databases::set_unarchived(&mut *conn, row.id).await?;
                if crate::db::storage::woken_from(state, row).is_some() {
                    crate::db::storage::look_again(state);
                }
                audit(conn, row, "database.unarchived", json!({ "node_id": t.node_id })).await?;
                *routes = true;
                return Ok(());
            }
            if force {
                // Without a clean stop the source's last minutes are lost.
                came_back(conn, state, row).await?;
            }
            audit(
                conn,
                row,
                "database.moved",
                json!({ "reason": reason, "from": serving.map(|s| s.node_id), "to": t.node_id, "force": force }),
            )
            .await?;
            *routes = true;
        }
        Some(_) => {}
    }
    Ok(())
}

/// The `reason` of the moves a node loss queues (#43).
pub const NODE_LOST: &str = "node_lost";

/// Whether `row` is next in the node-loss restore order and a target node
/// is free (one restore at a time per target node, #43).
async fn node_lost_turn(conn: &mut PgConnection, cap: &Capacity, row: &DatabaseRow) -> AppResult<bool> {
    if repo::databases::node_lost_next(&mut *conn).await? != Some(row.id) {
        return Ok(false);
    }
    let busy = repo::databases::node_lost_targets(&mut *conn).await?;
    let unplaced = repo::databases::node_lost_unplaced(&mut *conn).await?;
    let free = cap
        .nodes
        .iter()
        .filter(|n| serves(n.pool, row.tier) && !cap.is_down(n.id) && n.status != NodeStatus::Draining)
        .filter(|n| !busy.contains(&n.id))
        .count();
    Ok(i64::try_from(free).unwrap_or(i64::MAX) > unplaced)
}

/// The `reason` of the move that brings an archived database back (#44).
pub const UNARCHIVE: &str = "unarchive";

/// Archives an unused free database (#44): a final base backup, a clean
/// stop as for a move, then the instance goes (its volume 24 h later) and
/// the database is `archived`. Any failure leaves it `ready` and tries
/// again a day later.
async fn archive_step(
    conn: &mut PgConnection,
    cap: &Capacity,
    row: &DatabaseRow,
    serving: Option<&DbInstanceRow>,
    nodes: &mut BTreeSet<Uuid>,
    routes: &mut bool,
) -> AppResult<()> {
    let mut params = row.op_params.clone().unwrap_or_else(|| json!({}));
    let phase = params.get("phase").and_then(Value::as_str).unwrap_or("backup").to_owned();
    let since = row.op_started_at.unwrap_or_else(OffsetDateTime::now_utc);
    let backup = repo::databases::backup_state_since(&mut *conn, row.id, since).await?;
    let failure = match serving {
        _ if timed_out(row) => Some("timed out"),
        None => Some("no instance"),
        Some(s) if cap.is_down(s.node_id) || failed(s) => Some("the instance is not running"),
        _ if backup.as_deref() == Some("failed") => Some("the final backup failed"),
        _ => None,
    };
    if let Some(why) = failure {
        if let Some(s) = serving.filter(|s| !cap.is_down(s.node_id) && s.desired_state == "stopped") {
            repo::fleet::lock_nodes(conn, &[s.node_id]).await?;
            if repo::databases::set_desired_state(conn, s.id, "running").await? {
                nodes.insert(s.node_id);
            }
        }
        finish_op(conn, row.id, "ready", None).await?;
        repo::databases::clear_reap(&mut *conn, row.id).await?;
        repo::databases::set_reap_at(&mut *conn, row.id, OffsetDateTime::now_utc() + time::Duration::DAY).await?;
        audit(conn, row, "database.archive_failed", json!({ "detail": why })).await?;
        *routes = true;
        return Ok(());
    }
    let Some(s) = serving else { return Ok(()) };
    if phase == "backup" {
        match backup.as_deref() {
            Some("succeeded") => {
                params["phase"] = json!("stopping");
                repo::databases::set_op_params(&mut *conn, row.id, &params).await?;
            }
            Some(_) => return Ok(()),
            None => {
                repo::fleet::lock_nodes(conn, &[s.node_id]).await?;
                let queued = repo::databases::insert_operation(
                    conn,
                    s.node_id,
                    Some(row.id),
                    None,
                    "postgres.backup",
                    &json!({ "instance_id": s.id }),
                    &Actor::system(),
                    3600,
                )
                .await?;
                if queued {
                    nodes.insert(s.node_id);
                }
                return Ok(());
            }
        }
    }
    if !(stopped(s) && s.desired_state == "stopped") {
        // A clean stop: WAL switch and archive flush first.
        repo::fleet::lock_nodes(conn, &[s.node_id]).await?;
        if repo::databases::set_desired_state(conn, s.id, "stopped").await? {
            nodes.insert(s.node_id);
        }
        return Ok(());
    }
    let arch = cap.arch.get(&s.node_id).cloned();
    remove(conn, s, nodes).await?;
    repo::databases::set_archived(&mut *conn, row.id, arch.as_deref()).await?;
    audit(conn, row, "database.archived", json!({ "node_id": s.node_id, "last_client_at": row.last_client_at }))
        .await?;
    *routes = true;
    Ok(())
}

/// Planned work in the window (#35): a restart (a clean stop, then a
/// start) or an image update (the agent recreates the container on the new
/// image). The status stays `ready`; the end is
/// `database.maintenance_done`.
async fn maintenance_step(
    conn: &mut PgConnection,
    state: &AppState,
    cap: &Capacity,
    row: &DatabaseRow,
    serving: Option<&DbInstanceRow>,
    nodes: &mut BTreeSet<Uuid>,
) -> AppResult<()> {
    let mut params = row.op_params.clone().unwrap_or_else(|| json!({}));
    let kind = if params.get("kind").and_then(Value::as_str) == Some("image_update") {
        window::Kind::ImageUpdate
    } else {
        window::Kind::Restart
    };
    let phase = params.get("phase").and_then(Value::as_str).unwrap_or("stopping").to_owned();
    let failure = match serving {
        _ if timed_out(row) => Some("timed out"),
        None => Some("no instance"),
        Some(s) if cap.is_down(s.node_id) => Some("the node is down"),
        Some(s) if failed(s) => Some("the instance failed"),
        _ => None,
    };
    if let Some(why) = failure {
        if kind == window::Kind::ImageUpdate
            && let Some(from) = params.get("from").and_then(Value::as_str)
        {
            // Back to the image it ran.
            repo::databases::set_image(&mut *conn, row.id, from).await?;
            nodes.extend(respec(conn, state, row.id).await?.into_iter().map(|(n, _)| n));
        }
        if let Some(s) = serving.filter(|s| !cap.is_down(s.node_id) && s.desired_state == "stopped") {
            repo::fleet::lock_nodes(conn, &[s.node_id]).await?;
            if repo::databases::set_desired_state(conn, s.id, "running").await? {
                nodes.insert(s.node_id);
            }
        }
        finish_op(conn, row.id, "ready", None).await?;
        return window::done(conn, row, kind, false, Some(why)).await;
    }
    let Some(s) = serving else { return Ok(()) };
    let finished = match (kind, phase.as_str()) {
        (window::Kind::Restart, "stopping") => {
            repo::fleet::lock_nodes(conn, &[s.node_id]).await?;
            if s.desired_state != "stopped" {
                if repo::databases::set_desired_state(conn, s.id, "stopped").await? {
                    nodes.insert(s.node_id);
                }
            } else if stopped(s) {
                if repo::databases::set_desired_state(conn, s.id, "running").await? {
                    nodes.insert(s.node_id);
                }
                params["phase"] = json!("starting");
                repo::databases::set_op_params(&mut *conn, row.id, &params).await?;
            }
            false
        }
        _ => running(s) && s.desired_state == "running",
    };
    if finished {
        finish_op(conn, row.id, "ready", None).await?;
        window::done(conn, row, kind, true, None).await?;
    }
    Ok(())
}

/// Acts on final operation results.
async fn handle_operations(conn: &mut PgConnection, state: &AppState, effects: &mut Effects) -> AppResult<bool> {
    let ops = repo::databases::unhandled_operations(&mut *conn, BATCH).await?;
    for op in &ops {
        let mut tx = conn.begin().await?;
        let succeeded = op.state == "succeeded";
        match op.kind.as_str() {
            "postgres.system_migration" if succeeded => {
                if let (Some(db), Some(name)) = (op.database_id, op.params.get("name").and_then(Value::as_str)) {
                    // Every migration of the batch applied, the last one too (a restored
                    // database's batch is named after it and the instance, [`migration_batch`]).
                    let sql = op.params.get("sql").and_then(Value::as_str).unwrap_or_default();
                    let last = name.split('.').next().unwrap_or(name);
                    for applied in batch_names(sql).into_iter().chain([last]) {
                        repo::databases::record_system_migration(&mut *tx, db, applied).await?;
                    }
                }
            }
            "postgres.system_migration" => {
                tracing::warn!(database_id = ?op.database_id, message = ?op.message, "system migration failed");
            }
            "postgres.extension_drop" if !succeeded => {
                // The extension stays: put it back into the spec.
                let name = op.params.get("name").and_then(Value::as_str).unwrap_or_default();
                if let Some(db) = op.database_id
                    && let Some(row) = repo::databases::lock_one(&mut tx, db).await?
                    && row.status != "deleting"
                    && !row.extensions.iter().any(|e| e == name)
                    && crate::domain::Extension::parse(name).is_some()
                {
                    let mut list = row.extensions.clone();
                    list.push(name.to_owned());
                    repo::databases::set_extensions(&mut *tx, db, &list).await?;
                    effects.bumped.extend(respec(&mut tx, state, db).await?);
                    audit(
                        &mut tx,
                        &row,
                        "database.extension_drop_failed",
                        json!({ "extension": name, "detail": op.message }),
                    )
                    .await?;
                }
            }
            "postgres.app_database.delete" => {
                if let (Some(db), Some(name)) = (op.database_id, op.params.get("name").and_then(Value::as_str)) {
                    if !succeeded {
                        tracing::warn!(database_id = %db, name, message = ?op.message,
                            "the database of a deleted app is still there; it is tried again in an hour");
                    }
                    repo::app_databases::drop_ended(&mut tx, db, name, succeeded).await?;
                }
            }
            "volume.delete" => {
                if let Some(volume) = op.volume_id {
                    if succeeded {
                        repo::databases::volume_deleted(&mut *tx, volume).await?;
                    } else {
                        repo::databases::volume_delete_failed(&mut *tx, volume).await?;
                    }
                    // Or it is a disk of an app.
                    repo::apps::volume_delete_ended(&mut *tx, volume, succeeded).await?;
                }
            }
            _ => {}
        }
        repo::databases::mark_handled(&mut *tx, &[op.id]).await?;
        tx.commit().await?;
    }
    Ok(ops.len() as i64 == BATCH)
}

/// Keeps every spec's `ingress_from` equal to the overlay addresses of the
/// nodes that run a DB router.
async fn sync_ingress(conn: &mut PgConnection) -> AppResult<Effects> {
    let desired = repo::databases::router_overlay_addresses(&mut *conn).await?;
    if desired == repo::databases::stored_ingress(&mut *conn).await? {
        return Ok(Effects::default());
    }
    let mut tx = conn.begin().await?;
    let nodes = repo::databases::postgres_nodes(&mut *tx).await?;
    repo::fleet::lock_nodes(&mut tx, &nodes).await?;
    let changed = repo::databases::set_all_ingress(&mut tx, &desired).await?;
    let bumped = repo::fleet::bump_generations(&mut tx, &changed, false).await?;
    repo::databases::set_stored_ingress(&mut *tx, &desired).await?;
    tx.commit().await?;
    tracing::info!(ingress = ?desired, instances_nodes = changed.len(), "database ingress updated");
    Ok(Effects { bumped, ..Effects::default() })
}

/// Tells each Postgres of the kind `apps` what releases changed about its databases since it was
/// told last. A release locks no database: it writes its row, and this comes after it.
async fn tell_apps(conn: &mut PgConnection, state: &AppState, effects: &mut Effects) -> AppResult<bool> {
    let due = repo::app_databases::due(&mut *conn, BATCH).await?;
    for id in &due {
        let mut tx = conn.begin().await?;
        if repo::databases::lock_one(&mut tx, *id).await?.is_none_or(|row| row.status == "deleting") {
            continue;
        }
        match respec(&mut tx, state, *id).await {
            Ok(bumped) => {
                tx.commit().await?;
                effects.bumped.extend(bumped);
            }
            Err(err) => {
                drop(tx);
                tracing::warn!(database_id = %id, error = ?err, "the apps of a Postgres could not be told to it");
            }
        }
    }
    Ok(due.len() as i64 == BATCH)
}

/// Drops the databases of apps whose project went more than 24 h ago, one at a time in each
/// Postgres.
async fn drop_app_databases(conn: &mut PgConnection, effects: &mut Effects) -> AppResult<bool> {
    let due = repo::app_databases::to_drop(&mut *conn, BATCH).await?;
    let system = Actor::system();
    for app in &due {
        let mut tx = conn.begin().await?;
        repo::fleet::lock_nodes(&mut tx, &[app.node_id]).await?;
        let queued = repo::databases::insert_operation(
            &mut tx,
            app.node_id,
            Some(app.database_id),
            None,
            "postgres.app_database.delete",
            &json!({ "instance_id": app.instance_id, "name": app.name }),
            &system,
            3600,
        )
        .await?;
        if queued {
            effects.bumped.extend(repo::fleet::bump_generations(&mut tx, &[app.node_id], false).await?);
        }
        tx.commit().await?;
    }
    Ok(due.len() as i64 == BATCH)
}

/// Queues `volume.delete` for volumes released more than 24 h ago.
async fn collect_volumes(conn: &mut PgConnection, effects: &mut Effects) -> AppResult<bool> {
    let due = repo::databases::volumes_due(&mut *conn, BATCH).await?;
    let system = Actor::system();
    for (volume, node) in &due {
        let mut tx = conn.begin().await?;
        repo::fleet::lock_nodes(&mut tx, &[*node]).await?;
        let queued = repo::databases::insert_operation(
            &mut tx,
            *node,
            None,
            Some(*volume),
            "volume.delete",
            &json!({ "volume_id": volume }),
            &system,
            3600,
        )
        .await?;
        if queued {
            repo::databases::set_volume_deleting(&mut *tx, *volume).await?;
            effects.bumped.extend(repo::fleet::bump_generations(&mut tx, &[*node], false).await?);
        }
        tx.commit().await?;
    }
    Ok(due.len() as i64 == BATCH)
}

/// A Workspace DB that fell asleep before its sign-in and billing schemas were
/// in would keep them out until an end user's page woke it (and that user got a
/// 503 first): wake it, so [`queue_migrations`] carries on.
async fn wake_unmigrated(conn: &mut PgConnection, state: &AppState) -> AppResult<()> {
    let auth_total = migrations::count(crate::domain::DatabaseKind::Workspace, true) as i64;
    for (workspace_id, db_ref) in
        repo::databases::asleep_unmigrated_workspace_dbs(&mut *conn, auth_total, BATCH).await?
    {
        crate::enduser::wake_for_schema(state, workspace_id, db_ref, "controller");
    }
    Ok(())
}

/// Queues the next missing system migration of ready databases.
async fn queue_migrations(conn: &mut PgConnection, effects: &mut Effects) -> AppResult<bool> {
    use crate::domain::DatabaseKind::{Project, Workspace};
    let project_total = migrations::count(Project, false) as i64;
    let workspace_total = migrations::count(Workspace, false) as i64;
    let auth_total = migrations::count(Workspace, true) as i64;
    let candidates =
        repo::databases::migration_candidates(&mut *conn, project_total, workspace_total, auth_total, BATCH).await?;
    let system = Actor::system();
    for c in &candidates {
        let pending: Vec<_> =
            migrations::for_kind(c.kind, c.auth).filter(|m| !c.applied.iter().any(|a| a == m.name)).collect();
        if pending.is_empty() {
            continue;
        }
        let verifier = if pending.iter().any(|m| m.auth_only) {
            repo::databases::credentials(&mut *conn, c.id)
                .await?
                .iter()
                .find(|cred| cred.role == spec::PLATFORM_ROLE)
                .map(repo::databases::CredentialRow::verifier)
        } else {
            None
        };
        // `views_0003_production` fills the production environment of every
        // project in the same script as the views that read it.
        let production = if pending.iter().any(|m| migrations::needs_production(m)) {
            Some(repo::enduser::production_environments(&mut *conn, c.id).await?)
        } else {
            None
        };
        // All pending migrations in one operation (e2e B10).
        let restored = c.restored.then_some(c.instance_id);
        let Some((name, sql)) = migration_batch(&pending, verifier.as_deref(), production.as_deref(), restored) else {
            continue;
        };
        let mut tx = conn.begin().await?;
        repo::fleet::lock_nodes(&mut tx, &[c.node_id]).await?;
        let queued = repo::databases::insert_operation(
            &mut tx,
            c.node_id,
            Some(c.id),
            None,
            "postgres.system_migration",
            &json!({ "instance_id": c.instance_id, "name": name, "sql": sql }),
            &system,
            600,
        )
        .await?;
        if queued {
            effects.bumped.extend(repo::fleet::bump_generations(&mut tx, &[c.node_id], false).await?);
        }
        tx.commit().await?;
    }
    Ok(candidates.len() as i64 == BATCH)
}

/// Starts every migration of a batch script (database.md "System migrations").
const BATCH_MARKER: &str = "-- oxarium:system_migration ";
/// The agent takes at most 512 KiB of SQL per operation.
const BATCH_SQL_MAX: usize = 448 * 1024;

/// The pending migrations, in order, as one script for one operation: its
/// `name` is the last; the earlier ones are recorded inside the script, so
/// the node's `_platform.system_migrations` lists all of them. Stops before
/// a migration that cannot be rendered yet (no `platform` verifier) or that
/// would make the script too large.
///
/// A database `restored` from its backups (the instance they were restored
/// into) has some of them, and only it knows which: a later one may be there
/// and an earlier one not. So each asks for itself ([`once`]), and the
/// operation has a name of its own: the agent skips one whose name the
/// database has.
fn migration_batch(
    pending: &[&migrations::SystemMigration],
    verifier: Option<&str>,
    production: Option<&[(Uuid, Uuid)]>,
    restored: Option<Uuid>,
) -> Option<(String, String)> {
    let mut parts: Vec<(&'static str, String)> = Vec::new();
    let mut bytes = 0;
    for m in pending {
        let Some(sql) = migrations::render(m, verifier, production) else { break };
        if !parts.is_empty() && bytes + sql.len() > BATCH_SQL_MAX {
            break;
        }
        bytes += sql.len() + 128;
        parts.push((m.name, sql));
    }
    let last = parts.last()?.0;
    let mut script = String::with_capacity(bytes);
    for (i, (name, sql)) in parts.iter().enumerate() {
        script.push_str(BATCH_MARKER);
        script.push_str(name);
        script.push('\n');
        if restored.is_some() {
            script.push_str(&once(name, sql));
            continue;
        }
        script.push_str(sql);
        script.push_str("\n;\n");
        if i + 1 < parts.len() {
            // Names are fixed identifiers (`[a-z0-9_]`).
            script.push_str(&format!(
                "INSERT INTO _platform.system_migrations (name) VALUES ('{name}') ON CONFLICT DO NOTHING;\n"
            ));
        }
    }
    Some((restored.map_or_else(|| last.to_owned(), |instance| format!("{last}.{instance}")), script))
}

/// A migration that applies and records itself unless the database has it.
fn once(name: &str, sql: &str) -> String {
    format!(
        "DO $oxarium_once$\nBEGIN\n\
         IF NOT EXISTS (SELECT 1 FROM _platform.system_migrations WHERE name = '{name}') THEN\n\
         EXECUTE $oxarium_sql${sql}$oxarium_sql$;\n\
         INSERT INTO _platform.system_migrations (name) VALUES ('{name}');\n\
         END IF;\nEND\n$oxarium_once$;\n"
    )
}

/// Names of the migrations a batch script holds (known names only).
fn batch_names(sql: &str) -> Vec<&'static str> {
    sql.lines()
        .filter_map(|l| l.strip_prefix(BATCH_MARKER))
        .filter_map(|n| migrations::MIGRATIONS.iter().find(|m| m.name == n.trim()).map(|m| m.name))
        .collect()
}

/// Whether data files written on `source` cannot go to `target` (both
/// architectures known and different).
pub fn arch_mismatch(source: Option<&str>, target: Option<&str>) -> bool {
    matches!((source, target), (Some(s), Some(t)) if s != t)
}

/// Pools whose nodes may run a database of `tier`.
pub fn serves(pool: Pool, tier: DatabaseTier) -> bool {
    pool == tier.pool() || pool == Pool::System
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_migrations_go_out_as_one_script() {
        use crate::domain::DatabaseKind;
        let all: Vec<_> = migrations::for_kind(DatabaseKind::Workspace, true).collect();
        // Without the `platform` verifier the batch stops before the auth migrations.
        let Some((last, sql)) = migration_batch(&all, None, None, None) else { panic!("no batch") };
        assert_eq!(last, "0003_workspace_users_view_read");
        assert_eq!(batch_names(&sql), ["0001_platform", "0002_workspace_schemas", "0003_workspace_users_view_read"]);
        assert_eq!(sql.matches("INSERT INTO _platform.system_migrations").count(), 2, "the last is the agent's");
        assert!(sql.contains("VALUES ('0001_platform') ON CONFLICT DO NOTHING"));
        let verifier = "SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:c2VydmVy";
        let production = [(Uuid::from_u128(1), Uuid::from_u128(2))];
        let Some((last, sql)) = migration_batch(&all[3..], Some(verifier), Some(&production), None) else {
            panic!("no auth batch")
        };
        assert_eq!(Some(last.as_str()), all.last().map(|m| m.name));
        assert_eq!(batch_names(&sql), all[3..].iter().map(|m| m.name).collect::<Vec<_>>());
        assert!(sql.len() < 512 * 1024);
        assert_eq!(migration_batch(&all[3..4], None, None, None), None, "nothing renderable");
        // Without the production environments the batch stops before the first that needs them (the
        // writers of the shared attributes are every project).
        let Some((last, _)) = migration_batch(&all[3..], Some(verifier), None, None) else { panic!("no batch") };
        assert_eq!(last, crate::enduser::schema::ADMIN);
        // An operation of an older control plane carries no markers.
        assert!(batch_names("CREATE SCHEMA x;\n-- oxarium:system_migration nope\n").is_empty());
    }

    #[test]
    fn a_restored_databases_migrations_each_ask_whether_they_are_there() {
        use crate::domain::DatabaseKind;
        let all: Vec<_> = migrations::for_kind(DatabaseKind::Workspace, true).collect();
        let verifier = "SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:c2VydmVy";
        let production = [(Uuid::from_u128(1), Uuid::from_u128(2))];
        let instance = Uuid::from_u128(3);
        let Some((name, sql)) = migration_batch(&all, Some(verifier), Some(&production), Some(instance)) else {
            panic!("no batch")
        };
        // The database may have the last one and lack another: under that name the agent would run nothing.
        assert_eq!(name, format!("{}.{instance}", migrations::ENDED_ACCOUNTS));
        assert_eq!(batch_names(&sql), all.iter().map(|m| m.name).collect::<Vec<_>>());
        assert_eq!(sql.matches("IF NOT EXISTS (SELECT 1 FROM _platform.system_migrations").count(), all.len());
        // No script ends the quotes around it.
        assert_eq!(sql.matches("$oxarium_sql$").count(), 2 * all.len());
        assert_eq!(sql.matches("$oxarium_once$").count(), 2 * all.len());
        assert!(sql.len() < 512 * 1024);
    }

    #[test]
    fn full_disks_are_named_when_all_of_them_are() {
        let of = |disks: &[Option<i32>]| no_room_on(disks.iter().copied());
        let rest = "no new database: free some space, then try again.";
        let one = format!("The server's disk is 92 % full. From 80 % on it takes {rest}");
        assert_eq!(of(&[Some(92)]), Some(one));
        let all = format!("The disks of all servers are at least 83 % full. From 80 % on a server takes {rest}");
        assert_eq!(of(&[Some(92), Some(83)]), Some(all));
        assert_eq!((of(&[Some(92), None]), of(&[None]), of(&[])), (None, None, None));
    }

    #[test]
    fn restores_stay_on_the_lineage_architecture() {
        let (x1, x2, a1, unknown) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3), Uuid::from_u128(4));
        let arch: HashMap<Uuid, String> =
            [(x1, "x86_64"), (x2, "x86_64"), (a1, "aarch64")].into_iter().map(|(id, a)| (id, a.to_owned())).collect();
        assert_eq!(other_arch(&arch, Some(x1)), vec![a1]);
        assert_eq!(other_arch(&arch, Some(a1)), vec![x1, x2]);
        assert!(other_arch(&arch, Some(unknown)).is_empty(), "unknown source architecture: no restriction");
        assert!(other_arch(&arch, None).is_empty());
        assert!(arch_mismatch(Some("x86_64"), Some("aarch64")));
        assert!(!arch_mismatch(Some("x86_64"), Some("x86_64")));
        assert!(!arch_mismatch(None, Some("aarch64")));
    }

    #[test]
    fn pools_and_accounting() {
        assert_eq!(accounted(DatabaseTier::Free, 250, 256 << 20), (250, 256 << 20));
        assert!(serves(Pool::System, DatabaseTier::Paid));
        assert!(serves(Pool::DbFree, DatabaseTier::Free));
        assert!(!serves(Pool::Edge, DatabaseTier::Free));
    }
}
