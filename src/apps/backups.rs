//! Backups of the apps, their disks and their databases (contract app-backups.md): one each night, and one when
//! somebody asks. The agent of their server does the work and writes to the bucket itself, one app after the
//! other. Here it is decided when, with which key and into which place, and what came of it is written down.
//!
//! Whoever changes something of this holds that server ([`repo::fleet::lock_nodes`]).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::config::{BackupStorage, Config};
use crate::crypto::{Aad, random_array};
use crate::db::s3::S3Client;
use crate::db::{spec, storage};
use crate::domain::Actor;
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::fleet::model::DesiredOperation;
use crate::fleet::{DISKS_SINCE, agent_knows};
use crate::objects::keys::{Principal, Root, app_prefix};
use crate::repo;
use crate::repo::app_backups::{
    AppRow, DiskRow, Ended, Known, Place, Running, Saved, SavedDatabase, SavedDisk, SetRow,
};
use crate::repo::app_databases::InUse;
use crate::repo::audit::Resource;
use crate::repo::compute::DeploymentRow;
use crate::service::AuditCtx;
use crate::state::AppState;

use super::{checks, restores};

pub const BACKUP: &str = "disks.backup";

/// How long backups are kept: all of the last days, and of the time before that the newest of each week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
struct Keep {
    days: u32,
    weeks: u32,
}

const KEEP: Keep = Keep { days: 7, weeks: 4 };
/// In the storage on the server itself.
const KEEP_HERE: Keep = Keep { days: 3, weeks: 0 };
/// A set that nobody writes to any more is there for so many days, to restore from.
const ENDED_DAYS: i32 = 28;
const ENDED_DAYS_HERE: i32 = 7;
/// How long a server may be at one thing. The first backup of some terabytes takes a day.
pub(super) const DEADLINE_S: i64 = 7 * 86_400;
/// So often in one night it is tried.
const TRIES: i64 = 5;
/// So many backups are passed over in one look because their app has nothing to save any more.
const PASSED_OVER: usize = 20;
/// So many old sets are deleted in one pass.
const SETS: i64 = 5;

// ------------------------------------------------------------------ what is saved

/// What an app has that a backup can hold.
pub struct Data {
    /// They are those of a project's own services ([`AppRow::own`]).
    pub own: bool,
    pub disks: Vec<DiskRow>,
    /// Those in the shared Postgres. One of its own is on a disk.
    pub databases: Vec<InUse>,
}

impl Data {
    pub async fn of(conn: &mut PgConnection, app: &AppRow) -> AppResult<Self> {
        let disks = repo::app_backups::disks(&mut *conn, app.environment_id).await?;
        let databases = repo::app_databases::in_use(&mut *conn, app.environment_id).await?;
        Ok(Self { own: app.own, disks, databases })
    }

    /// None: nothing in this environment is backed up.
    async fn in_environment(conn: &mut PgConnection, id: Uuid) -> AppResult<Option<Self>> {
        match repo::app_backups::app(&mut *conn, id).await? {
            Some(app) => Ok(Some(Self::of(conn, &app).await?)),
            None => Ok(None),
        }
    }

    /// Whether its disks went with a server, and none have taken their place.
    pub fn is_lost(&self) -> bool {
        self.disks.iter().any(|disk| disk.lost_at.is_some())
    }

    /// The server that backs it up: the one with its disks, which are all in one place, or the one with its
    /// databases when no disk is saved. None: there is nothing to save, or it is nowhere. Of an app whose disks
    /// are lost nothing is saved: the newest backup would be one without them. The services of a project go on one by
    /// one, each with its own.
    pub fn home(&self) -> Option<Uuid> {
        let disk = self.disks.iter().filter(|disk| disk.backed_up).find_map(|disk| disk.node_id);
        disk.or_else(|| self.databases.iter().find_map(InUse::server)).filter(|_| self.own || !self.is_lost())
    }

    /// What a backup on this server holds of it.
    pub fn on(self, node: Uuid) -> Self {
        let is_saved = |disk: &DiskRow| disk.backed_up && disk.node_id == Some(node);
        Self {
            own: self.own,
            disks: self.disks.into_iter().filter(is_saved).collect(),
            databases: self.databases.into_iter().filter(|of| of.server() == Some(node)).collect(),
        }
    }
}

/// How a sentence calls what an app has. None: nothing.
pub fn in_words(disks: bool, databases: usize) -> Option<&'static str> {
    match (disks, databases) {
        (false, 0) => None,
        (true, 0) => Some("disks"),
        (false, 1) => Some("database"),
        (false, _) => Some("databases"),
        (true, 1) => Some("disks and database"),
        (true, _) => Some("disks and databases"),
    }
}

// ------------------------------------------------------------------ the minute

/// Every minute: what servers have done, what they do next, and the sets whose time is over.
pub async fn tick(state: &AppState) {
    if !super::on(&state.config) {
        return;
    }
    if let Err(err) = look(state).await {
        tracing::warn!(error = ?err, "looking at the backups of the apps' disks failed; next minute again");
    }
    if let Err(err) = clear(state).await {
        tracing::warn!(error = ?err, "deleting old backups of the apps' disks failed; next minute again");
    }
}

async fn look(state: &AppState) -> AppResult<()> {
    repo::app_backups::give_up_waiting(&state.db).await?;
    repo::app_backups::forget_operations(&state.db).await?;
    repo::app_restores::forget(&state.db).await?;
    for node in repo::app_backups::nodes(&state.db).await? {
        let mut tx = state.db.begin().await?;
        repo::fleet::lock_nodes(&mut tx, &[node]).await?;
        let mut effects = Effects::default();
        match turn(&mut tx, state, node).await {
            Ok(turn) => {
                if turn.told {
                    effects.bumped = repo::fleet::bump_generations(&mut tx, &[node], false).await?;
                }
                effects.attention = turn.environments;
            }
            Err(err) => {
                tracing::warn!(error = ?err, node_id = %node, "the backups on a server do not go on; next minute again");
                continue;
            }
        }
        effects.commit(state, tx).await?;
    }
    crate::service::app_restores::come_back(state).await
}

/// What has changed on a server.
#[derive(Default)]
pub struct Turn {
    /// It has something new to do.
    pub told: bool,
    /// Their deployments have waited for what it has done.
    pub environments: Vec<Uuid>,
}

/// What a server has done for its apps is written down, and it gets the next thing to do. The caller holds it.
pub async fn turn(conn: &mut PgConnection, state: &AppState, node: Uuid) -> AppResult<Turn> {
    give_up_moved(conn, state, node).await?;
    let mut environments = restores::give_up_waiting(conn, node).await?;
    let ended = repo::app_backups::ended(&mut *conn, node).await?;
    for of in &ended {
        match of.kind.as_str() {
            BACKUP => environments.extend(settle(conn, of).await?),
            restores::RESTORE => environments.extend(restores::settle(conn, of).await?),
            checks::CHECK => checks::settle(conn, state, of).await?,
            _ => {}
        }
    }
    let ids: Vec<Uuid> = ended.iter().map(|of| of.id).collect();
    repo::app_backups::handled(&mut *conn, &ids).await?;
    let told = next(conn, state, node).await?;
    // Beside that, whatever it is.
    let told = checks::next(conn, state, node).await? || told;
    Ok(Turn { told, environments })
}

/// What a server was told about a place that the installation has no way into any more never reaches it
/// ([`inject`]).
async fn give_up_moved(conn: &mut PgConnection, state: &AppState, node: Uuid) -> AppResult<()> {
    for (operation, place) in repo::app_backups::open_operations(&mut *conn, node).await? {
        if place.is_none_or(|place| way_in(&state.config, &place).is_none()) {
            let error = "moved: nobody has the way into the storage of these backups any more";
            repo::app_backups::fail_operation(&mut *conn, operation, error).await?;
        }
    }
    Ok(())
}

/// Gives a server the next backup or restore, if it answers and is at none. The caller holds it. `true`: it has
/// something new to do.
pub async fn next(conn: &mut PgConnection, state: &AppState, node: Uuid) -> AppResult<bool> {
    // None as well on a server whose installation goes on elsewhere: it writes nothing there any more.
    let Some(storage) = storage::of(&mut *conn, state).await? else { return Ok(false) };
    let agent = repo::app_backups::idle(&mut *conn, node, &[BACKUP, restores::RESTORE]).await?;
    if !agent_knows(agent.as_deref(), DISKS_SINCE) {
        return Ok(false);
    }
    if let Some(restore) = repo::app_restores::waiting(&mut *conn, node).await? {
        return restores::begin(conn, &restore).await;
    }
    let place = Place::of(storage);
    for _ in 0..PASSED_OVER {
        let waiting = match repo::app_backups::waiting(&mut *conn, node).await? {
            Some(waiting) => waiting,
            None => {
                let Some(environment) = repo::app_backups::night(&mut *conn, node, &place, TRIES).await? else {
                    return Ok(false);
                };
                let Some(app) = repo::app_backups::app(&mut *conn, environment).await? else { return Ok(false) };
                let set = set_for(conn, state, &app, node, &place).await?;
                (want(conn, &set, "night").await?, set.id, "night".to_owned())
            }
        };
        if begin(conn, state, node, &place, &waiting).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

// ------------------------------------------------------------------ a backup

/// A backup of the app, as soon as its server has the time. The caller holds that server.
pub async fn want(conn: &mut PgConnection, set: &SetRow, why: &str) -> AppResult<Uuid> {
    Ok(repo::app_backups::want(&mut *conn, Uuid::now_v7(), set.id, why).await?)
}

/// The set that the backups of an app on this server go to, with a key of its own when it is a new one.
pub async fn set_for(
    conn: &mut PgConnection,
    state: &AppState,
    app: &AppRow,
    node: Uuid,
    place: &Place,
) -> AppResult<SetRow> {
    if let Some(set) = repo::app_backups::open_set(&mut *conn, app.environment_id).await? {
        if set.node_id == node && set.place.is(place) {
            return Ok(set);
        }
        end(conn, state, &set).await?;
    }
    let id = Uuid::now_v7();
    let sealed = state.keyring.seal(&random_array::<32>()?, Aad::AppBackupKey { set_id: id })?;
    let set = repo::app_backups::insert_set(&mut *conn, id, app, node, place, &sealed).await?;
    // The platform's own backup is due with it: the key is safe when that one has this row.
    let audit = AuditCtx::system();
    let event = audit
        .event(Some(app.workspace_id), "app.backup_set_created")
        .resource(Resource::new("app_backup_set", id, &app.project_name))
        .project(app.project_id)
        .meta(json!({ "environment_id": app.environment_id, "bucket": place.bucket }));
    repo::audit::insert(&mut *conn, &event).await?;
    Ok(set)
}

/// Nobody writes to a set any more. It stays for some weeks, to restore from.
pub async fn end(conn: &mut PgConnection, state: &AppState, set: &SetRow) -> AppResult<()> {
    let here = here(&state.config).is_some_and(|here| here == set.place.endpoint);
    let days = if here { ENDED_DAYS_HERE } else { ENDED_DAYS };
    Ok(repo::app_backups::end_set(&mut *conn, set.id, days).await?)
}

/// Where the storage on this server answers, if it has one.
fn here(config: &Config) -> Option<String> {
    config.server_storage().map(|(here, _)| here.endpoint)
}

/// Databases as an agent is told of them: `(service, the instance that it is in, its name there)`.
pub(super) fn told_of<'a>(databases: impl Iterator<Item = (&'a str, Uuid, &'a str)>) -> Value {
    let one = |(service, instance, name): (&str, Uuid, &str)| json!({ "name": service, "instance_id": instance, "database": name });
    databases.map(one).collect()
}

/// Tells a server to make a backup that waits. `false`: there is nothing to save, or not there.
async fn begin(
    conn: &mut PgConnection,
    state: &AppState,
    node: Uuid,
    place: &Place,
    (backup, set, why): &(Uuid, Uuid, String),
) -> AppResult<bool> {
    let Some(set) = repo::app_backups::sets(&mut *conn, &[*set]).await?.into_iter().next() else { return Ok(false) };
    if !set.place.is(place) {
        end(conn, state, &set).await?;
        return Ok(false);
    }
    let app = repo::app_backups::app(&mut *conn, set.environment_id).await?;
    let data = match &app {
        Some(app) => Some(Data::of(conn, app).await?),
        None => None,
    };
    let Some((app, data)) = app.zip(data).filter(|(_, data)| data.home() == Some(node)) else {
        let of = Running { id: *backup, set_id: set.id, environment_id: set.environment_id, why: why.clone() };
        let error = "no_disks: there is no disk and no database to back up here";
        repo::app_backups::failed(&mut *conn, &of, error).await?;
        return Ok(false);
    };
    let Data { disks, databases, .. } = data.on(node);
    let operation = Uuid::now_v7();
    // Without what is secret: that is added when the server asks for its state ([`inject`]).
    let mut params = json!({
        "set_id": set.id,
        "backup_id": backup,
        "why": why,
        "deployment_id": app.deployment_id,
        "disks": disks.iter().map(|disk| json!({ "name": disk.key, "volume_id": disk.id })).collect::<Vec<_>>(),
        "based_on": set.based_on,
        "stop_app": app.stop_for_backup,
        "keep": if state.config.storage_is_here() { KEEP_HERE } else { KEEP },
    });
    if !databases.is_empty() {
        params["databases"] =
            told_of(databases.iter().filter_map(|of| Some((of.service.as_str(), of.instance_id?, of.name.as_str()))));
    }
    let by = Actor::system();
    if !repo::app_backups::insert_operation(&mut *conn, operation, node, BACKUP, &params, &by, DEADLINE_S).await? {
        return Ok(false);
    }
    let disk = |of: &DiskRow| SavedDisk { key: of.key.clone(), name: of.name.clone(), ..SavedDisk::default() };
    let disks: Vec<_> = disks.iter().map(disk).collect();
    let databases: Vec<_> = databases.iter().map(|of| SavedDatabase::of(&of.service)).collect();
    repo::app_backups::begin(&mut *conn, *backup, operation, app.deployment_id, &disks, &databases).await?;
    Ok(true)
}

/// A backup as the agent describes it (contract app-backups.md "Server agent"). What is missing is not known.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Made {
    #[serde(with = "time::serde::rfc3339::option")]
    moment: Option<OffsetDateTime>,
    whole: Option<bool>,
    stood_still_ms: Option<i64>,
    trees: Vec<Tree>,
    bytes: Option<i64>,
    new_bytes: Option<i64>,
    /// What the set has now. None: old backups could not be deleted.
    backups: Option<Vec<Known>>,
    /// So many older ones are not in that list.
    not_told: u64,
    stored_bytes: Option<i64>,
    not_deleted: Option<String>,
}

#[derive(Deserialize)]
struct Tree {
    kind: String,
    name: String,
    files: i64,
    bytes: i64,
    disk_bytes: Option<i64>,
    #[serde(default)]
    left_out: i64,
}

/// What came of a backup. Answers with the environment, when an update waits for it.
async fn settle(conn: &mut PgConnection, ended: &Ended) -> AppResult<Option<Uuid>> {
    let Some(of) = repo::app_backups::running(&mut *conn, ended.id).await? else { return Ok(None) };
    let waits = (of.why == "update").then_some(of.environment_id);
    if !ended.succeeded {
        let error = ended.why();
        let went_well = repo::app_backups::failed(&mut *conn, &of, error).await?;
        // Said once, and not every hour of every night in which a bucket is away.
        if went_well || of.why != "night" {
            say_failed(conn, &of, error).await?;
        }
        return Ok(waits);
    }
    let made = ended.result.as_ref().map(Made::deserialize).transpose().unwrap_or_else(|err| {
        tracing::warn!(backup_id = %of.id, error = %err, "the agent's answer to a backup cannot be read");
        None
    });
    let made = made.unwrap_or_default();
    let names = repo::app_backups::disks(&mut *conn, of.environment_id).await?;
    // The set knows a disk by its key, a person by its name.
    let named = |key: &str| {
        let name = names.iter().find(|disk| disk.key == key).map_or(key, |disk| disk.name.as_str());
        SavedDisk { key: key.to_owned(), name: name.to_owned(), ..SavedDisk::default() }
    };
    let trees = |kind: &'static str| made.trees.iter().filter(move |tree| tree.kind == kind);
    let database = |tree: &Tree| SavedDatabase {
        bytes: Some(tree.bytes),
        disk_bytes: tree.disk_bytes,
        ..SavedDatabase::of(&tree.name)
    };
    let disk = |tree: &Tree| SavedDisk {
        files: Some(tree.files),
        bytes: Some(tree.bytes),
        disk_bytes: tree.disk_bytes,
        left_out: Some(tree.left_out).filter(|left_out| *left_out > 0),
        ..named(&tree.name)
    };
    let known = made.moment.is_some();
    let saved = Saved {
        moment: made.moment,
        whole: made.whole,
        stood_still_ms: made.stood_still_ms,
        disks: known.then(|| trees("disk").map(disk).collect()),
        databases: known.then(|| trees("postgres").map(database).collect()),
        files: known.then(|| trees("disk").map(|tree| tree.files).sum()),
        bytes: made.bytes,
        new_bytes: made.new_bytes,
    };
    repo::app_backups::done(&mut *conn, &of, &saved, made.stored_bytes).await?;
    if let Some(backups) = &made.backups {
        repo::app_backups::follow(conn, of.set_id, backups, named, made.not_told == 0).await?;
    }
    if let Some(error) = made.not_deleted {
        tracing::warn!(set_id = %of.set_id, %error, "old backups of an app's disks could not be deleted; next time again");
    }
    Ok(waits)
}

async fn say_failed(conn: &mut PgConnection, of: &Running, error: &str) -> AppResult<()> {
    let Some(app) = repo::app_backups::app(&mut *conn, of.environment_id).await? else { return Ok(()) };
    let audit = AuditCtx::system();
    let event = audit
        .event(Some(app.workspace_id), "app.backup_failed")
        .resource(Resource::new("app_backup", of.id, &app.project_name))
        .project(app.project_id)
        .meta(json!({ "environment_id": app.environment_id, "why": of.why, "error": error }));
    Ok(repo::audit::insert(&mut *conn, &event).await?)
}

// ------------------------------------------------------------------ before an update

/// What stands between an update of an app and its beginning.
pub enum Before {
    Nothing,
    /// This server is to back the app up.
    BackUp(Uuid),
    /// It is at it, or something else goes first.
    Wait,
    /// `<code>: <text>`
    Failed(String),
}

/// An update begins when its app is backed up. Where no backup can be made (without a storage, anything to save,
/// or an agent that knows how) none is waited for: the app's page says why it has none.
pub async fn before_update(conn: &mut PgConnection, state: &AppState, of: &DeploymentRow) -> AppResult<Before> {
    let Some(update) = repo::app_backups::update(&mut *conn, of.id).await? else { return Ok(Before::Nothing) };
    if update.without_backup || storage::of(&mut *conn, state).await?.is_none() {
        return Ok(Before::Nothing);
    }
    match (update.state.as_deref(), update.error) {
        (Some("waiting" | "running"), _) => return Ok(Before::Wait),
        (Some("done"), _) => return Ok(Before::Nothing),
        // Nobody has tried: there is another place for it now, or nothing in it any more.
        (Some("failed"), Some(error)) if !error.starts_with("moved:") && !error.starts_with("no_disks:") => {
            return Ok(Before::Failed(error));
        }
        _ => {}
    }
    let data = Data::in_environment(conn, of.environment_id).await?;
    let Some(node) = data.and_then(|data| data.home()) else { return Ok(Before::Nothing) };
    let versions = repo::fleet::agent_versions(&mut *conn, &[node]).await?;
    let knows = agent_knows(versions.get(&node).map(String::as_str), DISKS_SINCE);
    Ok(if knows { Before::BackUp(node) } else { Before::Nothing })
}

/// What an app has of which somebody wants no backup before an update ([`in_words`]).
pub async fn none_before(conn: &mut PgConnection, of: &DeploymentRow) -> AppResult<Option<&'static str>> {
    let update = repo::app_backups::update(&mut *conn, of.id).await?;
    if !update.is_some_and(|update| update.without_backup) {
        return Ok(None);
    }
    let Some(data) = Data::in_environment(conn, of.environment_id).await? else { return Ok(None) };
    Ok(in_words(data.disks.iter().any(|disk| disk.node_id.is_some()), data.databases.len()))
}

/// Whether somebody wants the app, or the services of a project, to begin anew: the disks went with a lost server.
pub async fn begins_empty(conn: &mut PgConnection, of: &DeploymentRow) -> AppResult<bool> {
    let update = repo::app_backups::update(&mut *conn, of.id).await?;
    if !update.is_some_and(|update| update.empty_disks) {
        return Ok(false);
    }
    let disks = repo::app_backups::disks(&mut *conn, of.environment_id).await?;
    Ok(disks.iter().any(|disk| disk.lost_at.is_some()))
}

/// Asks this server for the backup that an update waits for. The caller holds the environment. `true`: the
/// server has something new to do.
pub async fn back_up_first(
    conn: &mut PgConnection,
    state: &AppState,
    of: &DeploymentRow,
    node: Uuid,
) -> AppResult<bool> {
    repo::fleet::lock_nodes(&mut *conn, &[node]).await?;
    // Disks that were on their way back when the update took the place of that: nobody waits for them.
    restores::end_over(&mut *conn, node).await?;
    let place = storage::of(&mut *conn, state).await?.map(Place::of);
    let app = repo::app_backups::app(&mut *conn, of.environment_id).await?;
    let (Some(place), Some(app)) = (place, app) else { return Ok(false) };
    let set = set_for(&mut *conn, state, &app, node, &place).await?;
    let backup = want(&mut *conn, &set, "update").await?;
    repo::app_backups::update_waits_for(&mut *conn, of.id, backup).await?;
    next(conn, state, node).await
}

// ------------------------------------------------------------------ keys

/// The installation's way into a place that it has used: the storage in use, or the one on this server that
/// a bucket has replaced. None: it has none any more.
pub fn way_in(config: &Config, place: &Place) -> Option<(BackupStorage, Option<Root>)> {
    let is = |storage: &BackupStorage| storage.endpoint == place.endpoint && storage.bucket == place.bucket;
    let in_use = config.databases.backup.as_ref().filter(|storage| is(storage));
    let (storage, root) = match in_use {
        Some(storage) => (storage.clone(), config.databases.storage_root.clone()),
        None => config.server_storage().filter(|(storage, _)| is(storage))?,
    };
    Some((BackupStorage { prefix: place.prefix.clone(), ..storage }, root))
}

/// The set that an operation is about.
pub fn set_of(operation: &DesiredOperation) -> Option<Uuid> {
    operation.kind.strip_prefix("disks.")?;
    operation.params.get("set_id")?.as_str()?.parse().ok()
}

/// Adds the way to the storage and the set's key to what a server is told to do for the disks of its apps.
/// Neither is stored with it. What cannot have them is left out: the rest of the server's state goes on.
pub fn inject(state: &AppState, operations: &mut Vec<DesiredOperation>, sets: &[SetRow]) {
    operations.retain_mut(|operation| {
        if !operation.kind.starts_with("disks.") {
            return true;
        }
        let set = set_of(operation).and_then(|id| sets.iter().find(|set| set.id == id));
        let done = match set {
            Some(set) => give(state, &mut operation.params, set),
            None => Err(AppError::internal("its set is gone")),
        };
        done.inspect_err(|err| {
            tracing::error!(error = ?err, operation_id = %operation.id, "a server cannot be told about the disks of an app");
        })
        .is_ok()
    });
}

fn give(state: &AppState, params: &mut Value, set: &SetRow) -> AppResult<()> {
    let way_in = way_in(&state.config, &set.place);
    let (storage, root) = way_in.ok_or_else(|| AppError::internal("nobody has the way into its storage any more"))?;
    let key = state.keyring.open(&set.key_id, &set.sealed, Aad::AppBackupKey { set_id: set.id })?;
    let mut to = spec::place(&storage);
    to["prefix"] = format!("{}{}", storage.prefix, app_prefix(&set.id)).into();
    to["secret_access_key"] = storage.secret_access_key.into();
    // The server's own storage: a key of this set, never the installation's.
    if let Some(root) = root {
        let key_id = Principal::App(set.id).key_id();
        to["secret_access_key"] = root.secret_for(&key_id).into();
        to["access_key_id"] = key_id.into();
    }
    params["storage"] = to;
    params["encryption_key"] = data_encoding::BASE64.encode(&key).into();
    Ok(())
}

// ------------------------------------------------------------------ the end of a set

/// Deletes the sets whose time is over, everything in the bucket first and then the key.
async fn clear(state: &AppState) -> AppResult<()> {
    let mut conn = state.db.acquire().await?;
    // Another server has this installation now, and these sets with it.
    if storage::of(&mut conn, state).await?.is_none() {
        conn.done();
        return Ok(());
    }
    let here = here(&state.config);
    repo::app_backups::end_sets_of_gone(&mut conn, here.as_deref(), ENDED_DAYS_HERE, ENDED_DAYS).await?;
    let due = repo::app_backups::sets_due(&mut *conn, SETS).await?;
    conn.done();
    for set in due {
        if let Some((storage, _)) = way_in(&state.config, &set.place) {
            let client = S3Client::new(&storage, state.fleet.provider.clone()).map_err(AppError::internal)?;
            match client.delete_prefix(&app_prefix(&set.id)).await {
                Ok(0) => {}
                // Looked at once more before the key goes: a server may just have written something.
                Ok(objects) => {
                    tracing::info!(set_id = %set.id, objects, "deleted the backups of an app's disks");
                    continue;
                }
                Err(err) => {
                    tracing::warn!(set_id = %set.id, error = %err, "deleting the backups of an app failed; in an hour again");
                    repo::app_backups::delete_set_later(&state.db, set.id).await?;
                    continue;
                }
            }
        }
        repo::app_backups::delete_set(&state.db, set.id).await?;
    }
    Ok(())
}
