//! Disks and databases of an app that come back from a backup, because somebody asks for it (app-backups.md "A
//! restore"): which of them, with which version of the app, and whether its server has the room. The same backwards
//! within a day. And by itself, when the disks went with a lost server. What is different for the disks of a project's
//! own services is in [`super::disk_restores`].

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use sqlx::types::Json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::apps::backups::Data;
use crate::apps::restores::Lost;
use crate::apps::source::{self, Draft, Source};
use crate::apps::{backups, restores};
use crate::compute::config::of_a_compose_file;
use crate::compute::controller::Homes;
use crate::compute::{ensure_enabled, spec};
use crate::db::storage;
use crate::domain::{Actor, ApprovalAction, DeploymentStatus};
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::principal::Caller;
use crate::repo;
use crate::repo::app_backups::{AppRow, DiskRow, SavedDatabase};
use crate::repo::app_databases::{InUse, MAX_IN_ONE};
use crate::repo::app_restores::{Backup, Comes, ComesDatabase, RestoreRow, Tried};
use crate::repo::audit::Resource;
use crate::repo::compute::{AppInstanceRow, DeploymentRow, DeploymentServiceRow, EnvRow};
use crate::service::app_backups::{Whose, app_of, hold, knows};
use crate::service::apps::variables_of;
use crate::service::disk_restores::{self, Then, Writes};
use crate::service::variables::Outcome;
use crate::service::{AuditCtx, app_databases, deployments};
use crate::state::AppState;
use crate::validation::parse_uuid;

/// `POST /v1/projects/{id}/app/restore`, and the same of an add-on.
#[derive(Debug, Default, Deserialize)]
pub struct RestoreRequest {
    backup_id: Option<String>,
    version: Option<String>,
}

/// The version of the app that starts with what comes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Version {
    /// The one that ran when it was saved.
    Then,
    /// The one that runs now.
    Now,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Ask {
    backup_id: Uuid,
    version: Version,
}

impl RestoreRequest {
    fn read(self) -> AppResult<Ask> {
        let mut errors = Vec::new();
        let backup_id = match self.backup_id.as_deref().map(parse_uuid) {
            Some(Some(id)) => id,
            Some(None) => {
                errors.push(FieldError::new("backup_id", "invalid_format"));
                Uuid::nil()
            }
            None => {
                errors.push(FieldError::new("backup_id", "required"));
                Uuid::nil()
            }
        };
        let version = match self.version.as_deref() {
            None | Some("then") => Version::Then,
            Some("now") => Version::Now,
            Some(_) => {
                errors.push(FieldError::new("version", "invalid_value"));
                Version::Then
            }
        };
        if errors.is_empty() { Ok(Ask { backup_id, version }) } else { Err(AppError::validation(errors)) }
    }
}

/// What has begun.
#[derive(Debug, Serialize)]
pub struct Begun {
    /// It starts the app as soon as all of that is there.
    deployment_id: Uuid,
    /// The names of the disks that stay as they are, because the backup does not have them.
    kept_disks: Vec<String>,
    /// Those that this version has, and neither the backup nor the app does: they begin empty.
    empty_disks: Vec<String>,
    /// The services whose database in the shared Postgres stays as it is: the backup does not have it, or it is on
    /// another server than the disks.
    kept_databases: Vec<String>,
}

fn conflict(detail: impl Into<String>) -> AppError {
    AppError::conflict(ErrorCode::Conflict, detail)
}

fn no_version(detail: impl Into<String>) -> AppError {
    AppError::conflict(ErrorCode::NoRollbackTarget, detail)
}

// ------------------------------------------------------------------ the calls

pub async fn restore(
    state: &AppState,
    caller: &Caller,
    whose: Whose,
    request: RestoreRequest,
) -> AppResult<Outcome<Begun>> {
    let (environment, held) = whose.changed_by(state, caller).await?;
    ensure_enabled(state)?;
    let ask = request.read()?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    if held {
        let app = app_of(&mut tx, environment).await?;
        // What is refused now is not asked of a person.
        let plan = plan(&mut tx, state, &app, &ask).await?;
        let params = serde_json::to_value(ask).map_err(AppError::internal)?;
        let held = hold(&mut tx, &audit, &app, ApprovalAction::AppRestore, &plan.in_words(&app, &ask), params).await?;
        tx.commit().await?;
        return Ok(Outcome::HeldForApproval(Box::new(held)));
    }
    let (env, app) = lock(&mut tx, environment).await?;
    let (begun, effects) = begin(&mut tx, state, &audit, &env, &app, &ask, json!({})).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(begun))
}

/// `DELETE /v1/projects/{id}/app/restore`: the disks and databases from before the last restore, and the version of
/// then.
pub async fn undo(state: &AppState, caller: &Caller, whose: Whose) -> AppResult<Outcome<Begun>> {
    let (environment, held) = whose.changed_by(state, caller).await?;
    ensure_enabled(state)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    if held {
        let app = app_of(&mut tx, environment).await?;
        let last = last(&mut tx, &app).await?;
        let what = backups::in_words(!last.disks.is_empty(), last.databases.len()).unwrap_or("disks");
        let detail = format!("Take back the last restore of the {what} of {}", app.project_name);
        let held = hold(&mut tx, &audit, &app, ApprovalAction::AppRestore, &detail, json!({ "undo": true })).await?;
        tx.commit().await?;
        return Ok(Outcome::HeldForApproval(Box::new(held)));
    }
    let (env, app) = lock(&mut tx, environment).await?;
    let (begun, effects) = take_back(&mut tx, state, &audit, &env, &app, json!({})).await?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(begun))
}

/// Somebody said yes to what a token has asked for.
pub async fn apply_approved(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    locked: &repo::approvals::Locked,
    requester: &Actor,
) -> AppResult<(Value, Effects)> {
    let (env, app) = lock(conn, locked.environment()?).await?;
    let extra = json!({ "approval_id": locked.id, "requested_by": requester });
    let params = locked.params.clone().unwrap_or_default();
    let (begun, effects) = if params["undo"] == true {
        take_back(conn, state, audit, &env, &app, extra).await?
    } else {
        let ask: Ask = serde_json::from_value(params).map_err(AppError::internal)?;
        begin(conn, state, audit, &env, &app, &ask, extra).await?
    };
    Ok((serde_json::to_value(begun).map_err(AppError::internal)?, effects))
}

/// No deployment of the app begins or ends until the caller has committed.
async fn lock(conn: &mut PgConnection, environment_id: Uuid) -> AppResult<(EnvRow, AppRow)> {
    let env = repo::compute::lock_environment(&mut *conn, environment_id).await?.ok_or_else(AppError::not_found)?;
    let app = app_of(&mut *conn, environment_id).await?;
    Ok((env, app))
}

// ------------------------------------------------------------------ what it would do

struct Plan {
    from: Backup,
    /// The server that has the app's disks. When none comes back, the one with its databases.
    node: Uuid,
    /// None: the one that runs.
    version: Option<Earlier>,
    /// Of a project's own services that run now: those that start again with what comes.
    only: Vec<Uuid>,
    disks: Disks,
    databases: Databases,
    /// The Postgres that these come back to.
    postgres: Option<Uuid>,
}

/// A version that ran before the one of now.
struct Earlier {
    deployment: DeploymentRow,
    /// A project's own services, each as it was then. None: of an app, where the file of the deployment says it.
    services: Option<Vec<DeploymentServiceRow>>,
}

/// What a restore does with the disks.
#[derive(Default)]
struct Disks {
    come: Vec<Comes>,
    kept: Vec<String>,
    empty: Vec<String>,
    /// The keys of those that the app has in no backup.
    not_backed_up: Vec<String>,
    /// Those that the app has stay beside them for a day. They are not there when they went with a lost server.
    beside: bool,
}

/// And with the databases, by their services.
#[derive(Debug, Default, PartialEq, Eq)]
struct Databases {
    come: Vec<String>,
    kept: Vec<String>,
}

impl Plan {
    /// What comes back.
    fn what(&self) -> &'static str {
        backups::in_words(!self.disks.come.is_empty(), self.databases.come.len()).unwrap_or("disks")
    }

    /// For the person who has to say yes.
    fn in_words(&self, app: &AppRow, ask: &Ask) -> String {
        let moment = self.from.moment.and_then(|at| at.replace_nanosecond(0).ok()?.format(&Rfc3339).ok());
        let from = moment.map(|moment| format!(" of {moment}")).unwrap_or_default();
        let version = match ask.version {
            Version::Then => "the version that ran then",
            Version::Now => "the version that runs now",
        };
        let stays = match (&*self.databases.kept, &*self.databases.come) {
            ([], _) => String::new(),
            ([_], []) => ". Its database stays as it is now".to_owned(),
            (_, []) => ". Its databases stay as they are now".to_owned(),
            (kept, _) => format!(". Not brought back, and as it is now: {}", kept.join(", ")),
        };
        format!("Bring the {} of {} back from its backup{from}, with {version}{stays}", self.what(), app.project_name)
    }
}

/// What a restore would do now. An error: why it cannot be done.
async fn plan(conn: &mut PgConnection, state: &AppState, app: &AppRow, ask: &Ask) -> AppResult<Plan> {
    nothing_open(conn, app).await?;
    let from = repo::app_restores::backup(&mut *conn, app.environment_id, ask.backup_id).await?;
    let from = from.ok_or_else(|| AppError::field("backup_id", "not_found"))?;
    if from.state != "done" {
        return Err(conflict("This backup has not come to a good end. Choose another one."));
    }
    let set = repo::app_backups::sets(&mut *conn, &[from.set_id]).await?.into_iter().next();
    let reachable = set.is_some_and(|set| backups::way_in(&state.config, &set.place).is_some());
    if !reachable || storage::of(&mut *conn, state).await?.is_none() {
        return Err(conflict("The storage with this backup is not connected to this installation any more."));
    }
    let version = match ask.version {
        Version::Then => {
            let services =
                if app.own { disk_restores::of_a_backup(conn, app.project_id, &from).await? } else { Vec::new() };
            version(conn, app, from.deployment_id, &services).await?
        }
        Version::Now if app.deployment_id.is_none() => {
            return Err(no_version(format!("No version of this {} runs now.", app.word())));
        }
        Version::Now => None,
    };
    let needs = needs(conn, state, app, version.as_ref()).await?;
    let has = Data::of(conn, app).await?;
    let mut disks = disks_of(&from, &has.disks, needs.as_ref().map(|needs| &*needs.disks));
    let nothing_comes = || conflict(format!("The {} has nothing any more of what is in this backup.", app.word()));
    if app.own && disks.come.is_empty() {
        return Err(nothing_comes());
    }
    let only = if app.own { starts(conn, app, version.as_ref(), &has.disks, &mut disks).await? } else { Vec::new() };
    let postgres = repo::app_databases::server_of(&mut *conn, app.workspace_id).await?;
    let node = match postgres {
        Some((_, node)) if disks.come.is_empty() => node,
        None if disks.come.is_empty() => return Err(nothing_comes()),
        _ => home(conn, app, &has.disks, &from).await?,
    };
    let postgres = postgres.filter(|(_, there)| *there == node).map(|(id, _)| id);
    let used = needs.as_ref().map(|needs| &*needs.databases);
    let databases = databases_of(&from.databases, &has.databases, used, postgres.is_some())?;
    if disks.come.is_empty() && databases.come.is_empty() {
        return Err(nothing_comes());
    }
    if !knows(conn, node).await? {
        return Err(conflict(format!(
            "The server of this {} runs an agent that cannot bring anything back from a backup yet. Update it first.",
            app.word()
        )));
    }
    if let Some(id) = postgres.filter(|_| !databases.come.is_empty()) {
        let more = i64::try_from(databases.come.len()).unwrap_or(MAX_IN_ONE);
        if repo::app_databases::count(&mut *conn, id).await? + more > MAX_IN_ONE {
            return Err(conflict("The Postgres of the apps has as many databases as one can have."));
        }
    }
    let plan = Plan { from, node, version, only, disks, databases, postgres };
    has_room(conn, app, &plan).await?;
    Ok(plan)
}

/// Which of a project's own services that run now start again with the disks that come. None when it is an earlier
/// version, which has its own. An error: one of them cannot start with them.
async fn starts(
    conn: &mut PgConnection,
    app: &AppRow,
    version: Option<&Earlier>,
    has: &[DiskRow],
    disks: &mut Disks,
) -> AppResult<Vec<Uuid>> {
    let comes: Vec<String> = disks.come.iter().map(|disk| disk.key.clone()).collect();
    let runtimes = repo::compute::runtimes_of_environment(&mut *conn, app.environment_id).await?;
    let earlier = version.and_then(|version| version.services.as_ref());
    let services: Vec<Writes> = match earlier {
        Some(services) => match disk_restores::without_image(&runtimes, services.iter().map(|s| s.service_id)) {
            Some(why) => return Err(conflict(why)),
            None => services.iter().map(Writes::of).collect(),
        },
        None => disk_restores::to_start(&runtimes, &comes).map_err(conflict)?,
    };
    let written = |key: &String| services.iter().any(|of| of.keys.contains(key));
    // Nothing but `empty_disks` has a service begin with an empty one in the place of what was lost.
    let is_left =
        |disk: &&DiskRow| disk.lost_at.is_some() && disk.backed_up && written(&disk.key) && !comes.contains(&disk.key);
    if let Some(left) = has.iter().find(is_left) {
        return Err(conflict(format!(
            "The disk `{}` went with a lost server too, and this backup does not have it. Choose another backup, or \
             deploy with `empty_disks`.",
            left.name
        )));
    }
    // The others go on with what they have.
    disks.empty.retain(written);
    Ok(if earlier.is_some() { Vec::new() } else { services.iter().map(|of| of.id).collect() })
}

async fn nothing_open(conn: &mut PgConnection, app: &AppRow) -> AppResult<()> {
    if repo::compute::open_deployments(&mut *conn, app.environment_id).await?.is_empty() {
        return Ok(());
    }
    let detail = format!("A deployment of this {} is in progress.", app.word());
    Err(AppError::conflict(ErrorCode::DeploymentInProgress, detail))
}

/// The server that has the app's disks, or its containers when it has no disk. Another one when that one is lost. The
/// services of a project that have no disk run anywhere.
async fn home(conn: &mut PgConnection, app: &AppRow, disks: &[DiskRow], from: &Backup) -> AppResult<Uuid> {
    if let Some(node) = disks.iter().find_map(|disk| disk.node_id) {
        return Ok(node);
    }
    let instances = repo::compute::instances_of_environment(&mut *conn, app.environment_id).await?;
    let is_there = |instance: &&AppInstanceRow| !app.own || spec::keeps(&instance.spec);
    if let Some(instance) = instances.iter().find(is_there) {
        return Ok(instance.node_id);
    }
    if !app.own && disks.iter().all(|disk| disk.lost_at.is_none()) {
        return Err(conflict("This app is on no server now. Start it first."));
    }
    let needs: i64 = from.disks.iter().filter_map(|disk| disk.disk_bytes).sum();
    let mut homes = Homes::now(conn).await?;
    let mut found = homes.find(conn, app.environment_id, needs).await?;
    if found.is_err() {
        // One without the room on its disk is named with what it has ([`has_room`]).
        found = homes.find(conn, app.environment_id, 0).await?;
    }
    found.map_err(|why| conflict(format!("No server can take this {}: {why}.", app.word())))
}

/// An earlier version that the app is to start with. None: it is the one that runs. `services`: which ones, when they
/// are a project's own.
async fn version(
    conn: &mut PgConnection,
    app: &AppRow,
    wanted: Option<Uuid>,
    services: &[Uuid],
) -> AppResult<Option<Earlier>> {
    let gone = || {
        let word = app.word();
        no_version(format!("The version of the {word} that belongs to these disks cannot be started any more."))
    };
    let of = async |conn: &mut PgConnection, id: Option<Uuid>| match id {
        Some(id) => repo::compute::deployment(&mut *conn, id).await,
        None => Ok(None),
    };
    let wanted = of(conn, wanted).await?.filter(|d| d.environment_id == app.environment_id).ok_or_else(gone)?;
    if app.own {
        return match disk_restores::as_then(conn, &wanted, services).await? {
            Then::Now => Ok(None),
            Then::Other(services) => Ok(Some(Earlier { deployment: wanted, services: Some(services) })),
            Then::Gone => Err(gone()),
        };
    }
    // A restart and a rollback have the file and the images of the version that they start.
    let same = |runs: &DeploymentRow| {
        runs.id == wanted.id || (runs.app_source_id.is_some() && runs.app_source_id == wanted.app_source_id)
    };
    if of(conn, app.deployment_id).await?.as_ref().is_some_and(same) {
        return Ok(None);
    }
    if wanted.status != DeploymentStatus::Ready || repo::settings::is_pruned(&mut *conn, wanted.id).await? {
        return Err(gone());
    }
    Ok(Some(Earlier { deployment: wanted, services: None }))
}

/// What a version has.
struct Needs {
    /// `(key, name)`
    disks: Vec<(String, String)>,
    /// The services with a database in the shared Postgres.
    databases: Vec<String>,
}

/// `version`: another one than the one that runs. None: with the variables of now nobody can say it.
async fn needs(
    conn: &mut PgConnection,
    state: &AppState,
    app: &AppRow,
    version: Option<&Earlier>,
) -> AppResult<Option<Needs>> {
    if app.own {
        let services: Vec<Writes> = match version.and_then(|version| version.services.as_ref()) {
            Some(services) => services.iter().map(Writes::of).collect(),
            None => {
                let runtimes = repo::compute::runtimes_of_environment(&mut *conn, app.environment_id).await?;
                runtimes.iter().filter_map(Writes::now).collect()
            }
        };
        let disks = services.into_iter().flat_map(|of| of.keys).map(|key| (key.clone(), key)).collect();
        return Ok(Some(Needs { disks, databases: Vec::new() }));
    }
    let Some(deployment_id) = version.map(|of| of.deployment.id).or(app.deployment_id) else { return Ok(None) };
    let Some(row) = repo::apps::source_of(&mut *conn, deployment_id).await? else { return Ok(None) };
    let services = repo::compute::services_of_project(&mut *conn, app.project_id).await?;
    let sealed = repo::compute::sealed_variables(&mut *conn, app.environment_id).await?;
    let kept = variables_of(state, app.environment_id, sealed, false)?;
    let (draft, _) = Source::open(&state.keyring, &row)?.draft(row.slug.is_some());
    let databases = app_databases::available(state);
    let names = source::names_of(&services);
    let draft = Draft { addon: app.addon.clone(), kept, databases, names, ..draft };
    let of = |plan: oxa_compose::Plan| Needs {
        disks: plan.volumes.into_iter().map(|volume| (volume.key, volume.name)).collect(),
        databases: plan.databases.into_iter().filter(|db| db.reason.is_none()).map(|db| db.service).collect(),
    };
    Ok(draft.plan().ok().map(of))
}

/// Which databases come back and which stay as they are. `open`: those that the app uses now. `used`: those of the
/// version, and when nobody can say that, the open ones. `here`: their Postgres is on the server that fills the disks.
/// An error: the version would begin with an empty one, although the backup has it.
fn databases_of(saved: &[SavedDatabase], open: &[InUse], used: Option<&[String]>, here: bool) -> AppResult<Databases> {
    let is_open = |service: &String| open.iter().any(|of| of.service == *service);
    let is_used = |service: &String| used.map_or_else(|| is_open(service), |used| used.contains(service));
    let mut come: Vec<String> =
        saved.iter().map(|of| &of.service).filter(|service| is_used(service)).cloned().collect();
    if !here {
        if let Some(service) = come.iter().find(|service| !is_open(service)) {
            return Err(conflict(format!(
                "The database of `{service}` in this backup cannot come back: the Postgres of the apps is not on the \
                 server with the app's disks."
            )));
        }
        come.clear();
    }
    let stays = |service: &&String| is_used(service) && !come.contains(service);
    let kept = open.iter().map(|of| &of.service).filter(stays).cloned().collect();
    Ok(Databases { come, kept })
}

/// Which disks come, which stay and which begin empty. `disks`: what the app has, or had on a lost server. `named`:
/// what the version has. What neither knows is not brought back.
fn disks_of(from: &Backup, disks: &[DiskRow], named: Option<&[(String, String)]>) -> Disks {
    let has = |key: &str| disks.iter().find(|disk| disk.key == key);
    let name_of = |key: &str| named.unwrap_or_default().iter().find(|(named, _)| named == key).map(|(_, name)| name);
    let mounted = |key: &str| named.is_none() || name_of(key).is_some();
    let mut come = Vec::new();
    for disk in from.disks.iter().filter(|disk| has(&disk.key).is_some() || mounted(&disk.key)) {
        let name = has(&disk.key).map(|disk| &disk.name).or(name_of(&disk.key)).unwrap_or(&disk.name).clone();
        come.push(Comes { key: disk.key.clone(), name, new: Some(Uuid::now_v7()), old: None });
    }
    let stays = |key: &str| !come.iter().any(|disk| disk.key == key);
    let (lost, there): (Vec<&DiskRow>, Vec<&DiskRow>) = disks.iter().partition(|disk| disk.lost_at.is_some());
    let kept = there.iter().filter(|disk| mounted(&disk.key) && stays(&disk.key)).map(|disk| disk.name.clone());
    // The version has them, and nobody has what was in them.
    let new = |key: &str| stays(key) && !there.iter().any(|disk| disk.key == key);
    let empty: Vec<String> = match named {
        Some(named) => named.iter().filter(|(key, _)| new(key)).map(|(_, name)| name.clone()).collect(),
        None => lost.iter().filter(|disk| new(&disk.key)).map(|disk| disk.name.clone()).collect(),
    };
    let (kept, beside) = (kept.collect(), !there.is_empty());
    let not_backed_up = disks.iter().filter(|disk| !disk.backed_up).map(|disk| disk.key.clone()).collect();
    Disks { come, kept, empty, not_backed_up, beside }
}

/// The old disks stay for a day, so there has to be room for both. A database takes its room twice: Postgres writes
/// down what it does before it does it. The agent looks once more, and stops before the server's disk is full.
async fn has_room(conn: &mut PgConnection, app: &AppRow, plan: &Plan) -> AppResult<()> {
    let disk = |disk: &Comes| plan.from.disks.iter().find(|saved| saved.key == disk.key)?.disk_bytes;
    let database = |service: &String| {
        let bytes = plan.from.databases.iter().find(|saved| saved.service == *service)?.disk_bytes?;
        Some(bytes.saturating_mul(2))
    };
    let (disks, databases) = (plan.disks.come.iter().map(disk), plan.databases.come.iter().map(database));
    let needs: Option<i64> = disks.chain(databases).sum();
    let (Some(needs), Some((used, free))) = (needs, repo::app_restores::room(&mut *conn, plan.node).await?) else {
        return Ok(());
    };
    let free = (free - restores::reserve(used + free)).max(0);
    if needs <= free {
        return Ok(());
    }
    let word = app.word();
    let beside = format!(" What the {word} has now stays for a day beside it.");
    let detail = format!(
        "This needs {} MB for the {} of the backup, and the {word}'s server has {} MB.{}",
        needs.saturating_add(999_999) / 1_000_000,
        plan.what(),
        free / 1_000_000,
        if plan.disks.beside { &beside } else { "" }
    );
    Err(AppError::validation(vec![FieldError::does_not_fit("backup_id", "disk", free)]).with_detail(detail))
}

// ------------------------------------------------------------------ doing it

/// The caller holds the environment.
async fn begin(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    app: &AppRow,
    ask: &Ask,
    extra: Value,
) -> AppResult<(Begun, Effects)> {
    let Plan { from, node, version, only, disks, databases, postgres } = plan(conn, state, app, ask).await?;
    let deployment_id = deploy(conn, state, audit, env, version.as_ref(), &only).await?;
    let new = |service: &String| ComesDatabase { service: service.clone(), new: Some(Uuid::now_v7()), old: None };
    let restore = RestoreRow {
        id: Uuid::now_v7(),
        environment_id: env.id,
        node_id: node,
        deployment_id,
        deployment_before: app.deployment_id,
        set_id: Some(from.set_id),
        backup_id: Some(ask.backup_id),
        undoes: None,
        state: "waiting".to_owned(),
        disks: Json(disks.come),
        databases: Json(databases.come.iter().map(new).collect()),
        databases_at: None,
        error: None,
        finished_at: None,
    };
    let meta = json!({
        "backup_id": ask.backup_id, "version": ask.version, "kept_disks": disks.kept, "empty_disks": disks.empty,
        "databases": databases.come, "kept_databases": databases.kept,
    });
    let effects = fill(conn, state, app, &restore, &disks.not_backed_up, postgres).await?;
    say(conn, audit, app, &restore, meta, extra).await?;
    let begun =
        Begun { deployment_id, kept_disks: disks.kept, empty_disks: disks.empty, kept_databases: databases.kept };
    Ok((begun, effects))
}

/// The disks and databases of a restore are the next thing that its server does. `postgres`: where the databases go.
pub(super) async fn fill(
    conn: &mut PgConnection,
    state: &AppState,
    app: &AppRow,
    restore: &RestoreRow,
    not_backed_up: &[String],
    postgres: Option<Uuid>,
) -> AppResult<Effects> {
    hold_servers(conn, restore).await?;
    repo::app_restores::insert(&mut *conn, restore).await?;
    repo::app_restores::add_disks(&mut *conn, app.project_id, restore, not_backed_up).await?;
    let mut effects = Effects { attention: vec![restore.environment_id], ..Effects::default() };
    if let Some(database_id) = postgres.filter(|_| !restore.databases.is_empty()) {
        app_databases::add_for(conn, state, app, restore, database_id).await?;
        // The server waits for them before it fills them.
        effects.kick = true;
    }
    if backups::next(conn, state, restore.node_id).await? {
        effects.bumped = repo::fleet::bump_generations(conn, &[restore.node_id], false).await?;
    }
    Ok(effects)
}

/// The restore of the last day that can be taken back.
async fn last(conn: &mut PgConnection, app: &AppRow) -> AppResult<RestoreRow> {
    nothing_open(conn, app).await?;
    let last = repo::app_restores::last(&mut *conn, app.environment_id).await?;
    last.ok_or_else(|| no_version("There is no restore of the last 24 hours that could be taken back."))
}

/// The caller holds the environment.
async fn take_back(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    app: &AppRow,
    extra: Value,
) -> AppResult<(Begun, Effects)> {
    let last = last(conn, app).await?;
    let started = repo::compute::deployment_services(&mut *conn, &[last.deployment_id]).await?;
    let started: Vec<Uuid> = started.iter().map(|service| service.service_id).collect();
    let version = match last.deployment_before {
        Some(before) => version(conn, app, Some(before), &started).await?,
        None => None,
    };
    let only = if app.own { goes_back(conn, app, version.as_ref(), &last).await? } else { Vec::new() };
    let needs = needs(conn, state, app, version.as_ref()).await?;
    let databases = databases_from_before(conn, &last).await?;
    let mut kept_databases = Vec::new();
    for InUse { service, .. } in repo::app_databases::in_use(&mut *conn, app.environment_id).await? {
        let is_used = needs.as_ref().is_none_or(|needs| needs.databases.contains(&service));
        if is_used && !databases.iter().any(|of| of.service == service) {
            kept_databases.push(service);
        }
    }
    let deployment_id = deploy(conn, state, audit, env, version.as_ref(), &only).await?;
    let back = |disk: &Comes| Comes { key: disk.key.clone(), name: disk.name.clone(), new: disk.old, old: None };
    let restore = RestoreRow {
        id: Uuid::now_v7(),
        environment_id: env.id,
        node_id: last.node_id,
        deployment_id,
        deployment_before: app.deployment_id,
        set_id: None,
        backup_id: None,
        undoes: Some(last.id),
        // They are all there.
        state: "filled".to_owned(),
        disks: Json(last.disks.iter().map(back).collect()),
        databases: Json(databases),
        databases_at: None,
        error: None,
        finished_at: None,
    };
    hold_servers(conn, &restore).await?;
    if !repo::app_restores::keep_disks(&mut *conn, &restore).await? {
        return Err(no_version("The disks from before the restore are not there any more."));
    }
    if !repo::app_restores::keep_databases(&mut *conn, &restore).await? {
        return Err(no_version("The databases from before the restore are not there any more."));
    }
    repo::app_restores::insert(&mut *conn, &restore).await?;
    let services: Vec<&String> = restore.databases.iter().map(|of| &of.service).collect();
    say(conn, audit, app, &restore, json!({ "undo": true, "databases": services }), extra).await?;
    let effects = Effects { attention: vec![env.id], ..Effects::default() };
    Ok((Begun { deployment_id, kept_disks: Vec::new(), empty_disks: Vec::new(), kept_databases }, effects))
}

/// [`starts`], for the disks from before the last restore.
async fn goes_back(
    conn: &mut PgConnection,
    app: &AppRow,
    version: Option<&Earlier>,
    last: &RestoreRow,
) -> AppResult<Vec<Uuid>> {
    let mut disks = Disks { come: last.disks.0.clone(), ..Disks::default() };
    starts(conn, app, version, &[], &mut disks).await
}

/// The databases that a restore has taken the places of, each for the service that it had: that one may have been
/// renamed since the backup.
async fn databases_from_before(conn: &mut PgConnection, last: &RestoreRow) -> AppResult<Vec<ComesDatabase>> {
    let had = repo::app_databases::filled(&mut *conn, &last.old_databases()).await?;
    let back = |of: &ComesDatabase| {
        let had = had.iter().find(|(id, ..)| Some(*id) == of.old).map(|(_, service, ..)| service);
        ComesDatabase { service: had.unwrap_or(&of.service).clone(), new: of.old, old: None }
    };
    Ok(last.databases.iter().map(back).collect())
}

/// The deployment that waits for what comes back. `version`: another one than the one that runs. `only`: see
/// [`begins_anew`].
async fn deploy(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    env: &EnvRow,
    version: Option<&Earlier>,
    only: &[Uuid],
) -> AppResult<Uuid> {
    let (by, lost) = (&audit.actor, Lost::ComeBack);
    let made = match version {
        Some(Earlier { deployment, services: None }) => {
            deployments::roll_back_to(conn, state, env, deployment, by, lost).await?.map(|d| d.id)
        }
        Some(Earlier { deployment, services: Some(services) }) => {
            deployments::roll_back_services(conn, state, env, deployment, services, by, lost).await?.map(|d| d.id)
        }
        None => begins_anew(conn, state, env, only, by, true).await?,
    };
    made.ok_or_else(|| no_version("This version has no images that could be started."))
}

/// The containers of the app start with the disks that come, and no other service of the project does; of a project's
/// own services these do. `explicit`: somebody has asked for it. Otherwise it waits for what is in progress: None.
async fn begins_anew(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvRow,
    only: &[Uuid],
    by: &Actor,
    explicit: bool,
) -> AppResult<Option<Uuid>> {
    let mut services = only.to_vec();
    if services.is_empty() {
        let runtimes = repo::compute::runtimes_of_environment(&mut *conn, env.id).await?;
        services.extend(runtimes.iter().filter(|rt| of_a_compose_file(&rt.config)).map(|rt| rt.service_id));
    }
    deployments::restart_locked(conn, state, env, Some(&services), by, explicit, Lost::ComeBack).await
}

/// Holds the server of a restore, and that of one before it that nobody has ended yet.
async fn hold_servers(conn: &mut PgConnection, of: &RestoreRow) -> AppResult<()> {
    let mut nodes = repo::app_restores::open_on(&mut *conn, of.environment_id).await?;
    nodes.push(of.node_id);
    repo::fleet::lock_nodes(conn, &nodes).await?;
    for node in nodes {
        restores::end_over(conn, node).await?;
    }
    Ok(())
}

pub(super) async fn say(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    app: &AppRow,
    of: &RestoreRow,
    mut meta: Value,
    extra: Value,
) -> AppResult<()> {
    meta["environment_id"] = json!(app.environment_id);
    meta["deployment_id"] = json!(of.deployment_id);
    if let (Value::Object(meta), Value::Object(extra)) = (&mut meta, extra) {
        meta.extend(extra);
    }
    let event = audit
        .event(Some(app.workspace_id), "app.restore_started")
        .resource(Resource::new("app", app.project_id, &app.project_name))
        .project(app.project_id)
        .meta(meta);
    Ok(repo::audit::insert(&mut *conn, &event).await?)
}

// ------------------------------------------------------------------ after a lost server

/// So often it is tried again when the storage or a server does not answer, an hour later each time.
const TRIES: usize = 5;
const TRY_AGAIN: time::Duration = time::Duration::hours(1);

/// Every minute: what went with a lost server comes back from the newest backups, as soon as there is a server with
/// room for the app. The smallest first. An app starts when its own disks are there.
pub async fn come_back(state: &AppState) -> AppResult<()> {
    let mut conn = state.db.acquire().await?;
    let without = repo::app_restores::without_disks(&mut *conn).await?;
    if without.is_empty() || storage::of(&mut conn, state).await?.is_none() {
        conn.done();
        return Ok(());
    }
    let mut homes = Homes::now(&mut conn).await?;
    conn.done();
    for environment_id in without {
        let mut tx = state.db.begin().await?;
        match comes_back(&mut tx, state, &mut homes, environment_id).await {
            Ok(Some(effects)) => effects.commit(state, tx).await?,
            Ok(None) => {}
            // Of a project that may run nothing now.
            Err(err) if err.status().is_client_error() => {
                tracing::debug!(%environment_id, error = ?err, "the disks of an app do not come back now");
            }
            Err(err) => {
                tracing::warn!(%environment_id, error = ?err, "the disks of an app do not come back; next minute again");
            }
        }
    }
    Ok(())
}

/// New disks in the place of these.
pub(super) fn new_ones<'a>(disks: impl IntoIterator<Item = &'a DiskRow>) -> Vec<Comes> {
    let new =
        |disk: &DiskRow| Comes { key: disk.key.clone(), name: disk.name.clone(), new: Some(Uuid::now_v7()), old: None };
    disks.into_iter().map(new).collect()
}

/// None: nothing begins now.
async fn comes_back(
    conn: &mut PgConnection,
    state: &AppState,
    homes: &mut Homes,
    environment_id: Uuid,
) -> AppResult<Option<Effects>> {
    let (env, app) = lock(conn, environment_id).await?;
    let mut lost = repo::app_backups::disks(&mut *conn, env.id).await?;
    lost.retain(|disk| disk.backed_up && disk.lost_at.is_some());
    // The services of a project that would start with them. What only a deployment starts again gets them with that.
    let mut services = Vec::new();
    if app.own {
        services = disk_restores::able(&repo::compute::runtimes_of_environment(&mut *conn, env.id).await?);
        lost.retain(|disk| services.iter().any(|of| of.keys.contains(&disk.key)));
    }
    let Some(since) = lost.iter().filter_map(|disk| disk.lost_at).max() else { return Ok(None) };
    for d in repo::compute::open_deployments(&mut *conn, env.id).await? {
        // Somebody has the app begin anew. Not when that still waits for an approval: it may be an update then.
        let anew = if app.own { backups::begins_empty(conn, &d).await? } else { d.app_source_id.is_some() };
        if anew && d.created_at >= since && d.status != DeploymentStatus::AwaitingApproval {
            return Ok(None);
        }
    }
    let mut wanted: Vec<String> = lost.iter().map(|disk| disk.key.clone()).collect();
    let sets = repo::app_backups::sets_of(&mut *conn, env.id).await?;
    let open = sets.iter().filter(|set| backups::way_in(&state.config, &set.place).is_some()).map(|set| set.id);
    let tried = repo::app_restores::tried(&mut *conn, env.id, since).await?;
    let Some(set_id) = next_set(open, &tried, &wanted, OffsetDateTime::now_utc()) else { return Ok(None) };
    let mut only = Vec::new();
    if app.own {
        let saved = repo::app_restores::saved_in(&mut *conn, &[set_id]).await?.pop();
        (only, wanted) = disk_restores::by_themselves(&services, &wanted, &saved.unwrap_or_default().1);
        lost.retain(|disk| wanted.contains(&disk.key));
    }
    let needs = repo::app_restores::disk_bytes(&mut *conn, set_id, None).await?;
    let Ok(node_id) = homes.find(conn, env.id, needs).await? else { return Ok(None) };
    let audit = AuditCtx::system();
    let begun = begins_anew(conn, state, &env, &only, &audit.actor, false).await?;
    let Some(deployment_id) = begun else { return Ok(None) };
    let restore = RestoreRow {
        id: Uuid::now_v7(),
        environment_id: env.id,
        node_id,
        deployment_id,
        deployment_before: app.deployment_id,
        set_id: Some(set_id),
        // The newest one there is: this console may come from a backup that is older than it.
        backup_id: None,
        undoes: None,
        state: "waiting".to_owned(),
        disks: Json(new_ones(&lost)),
        // The Postgres of the apps comes back by itself, as it was last: newer than any backup of an app.
        databases: Json(Vec::new()),
        databases_at: None,
        error: None,
        finished_at: None,
    };
    let effects = fill(conn, state, &app, &restore, &[], None).await?;
    say(conn, &audit, &app, &restore, json!({ "cause": "server_lost" }), json!({})).await?;
    Ok(Some(effects))
}

/// The set that the disks in `wanted` come back from next, of `sets` with the newest first. None: not now, or a person
/// has to say how it goes on.
fn next_set(
    mut sets: impl Iterator<Item = Uuid>,
    tried: &[Tried],
    wanted: &[String],
    now: OffsetDateTime,
) -> Option<Uuid> {
    let (mut nothing_there, mut no_answer) = (Vec::new(), 0);
    // What came of others says nothing about these.
    for of in tried.iter().filter(|of| of.keys.iter().any(|key| wanted.contains(key))) {
        match of.why.as_deref() {
            _ if !of.by_itself && !of.by_deployment => return None,
            Some("superseded") => {}
            // It was the deployment that somebody did not want any more, or that did not start.
            Some("canceled" | "not_started") if of.by_deployment => {}
            Some("no_backup") if !of.in_vain_for(wanted) => {}
            Some("no_backup" | "moved") => nothing_there.extend(of.set_id),
            Some("storage_unreachable" | "interrupted" | "server_away" | "server_gone" | "too_late") => {
                no_answer += 1;
                if of.finished_at.is_none_or(|at| now < at + TRY_AGAIN) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    sets.find(|set| no_answer < TRIES && !nothing_there.contains(set))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::repo::app_backups::SavedDisk;

    fn backup(keys: &[&str]) -> Backup {
        let disk =
            |key: &&str| SavedDisk { key: (*key).to_owned(), name: format!("{key} of then"), ..SavedDisk::default() };
        let disks = Json(keys.iter().map(disk).collect());
        let (state, databases) = ("done".to_owned(), Json(Vec::new()));
        Backup { set_id: Uuid::nil(), state, deployment_id: None, moment: None, disks, databases }
    }

    fn there(key: &str, backed_up: bool) -> DiskRow {
        let (id, key) = (Uuid::now_v7(), key.to_owned());
        DiskRow { id, name: key.clone(), key, node_id: Some(Uuid::nil()), backed_up, lost_at: None }
    }

    fn lost(key: &str, backed_up: bool) -> DiskRow {
        DiskRow { node_id: None, lost_at: Some(OffsetDateTime::UNIX_EPOCH), ..there(key, backed_up) }
    }

    fn comes(disks: &Disks) -> Vec<(&str, &str)> {
        disks.come.iter().map(|disk| (&*disk.key, &*disk.name)).collect()
    }

    #[test]
    fn a_version_gets_its_disks_from_a_backup() {
        let named = ["data", "files", "cache", "new"].map(|key| (key.to_owned(), key.to_owned()));
        let disks = [there("data", true), there("cache", false), there("before", true), there("idle", true)];
        let of = |keys: &[&str], named| disks_of(&backup(keys), &disks, named);

        // What the app has or the version needs comes, by the name of now, and nothing else does.
        let plan = of(&["data", "files", "before", "gone"], Some(&named[..]));
        assert_eq!(comes(&plan), [("data", "data"), ("files", "files"), ("before", "before")]);
        assert_eq!((&*plan.kept, &*plan.empty), (&["cache".to_owned()][..], &["new".to_owned()][..]));
        assert_eq!(plan.not_backed_up, ["cache"]);

        // When nobody can say what it needs, all of the backup comes.
        let plan = of(&["data", "gone"], None);
        assert_eq!(comes(&plan), [("data", "data"), ("gone", "gone of then")]);
        assert_eq!(plan.kept, ["cache", "before", "idle"]);
        assert!(plan.empty.is_empty());

        assert!(of(&["gone"], Some(&named[..])).come.is_empty(), "a restore of nothing");
    }

    #[test]
    fn a_version_gets_its_databases_from_a_backup() {
        let services = |of: &[&str]| of.iter().map(|service| (*service).to_owned()).collect::<Vec<_>>();
        let saved = ["db", "stats", "old"].map(SavedDatabase::of);
        let open = ["db", "new"].map(|service| InUse {
            service: service.to_owned(),
            name: String::new(),
            told: true,
            instance_id: None,
            node_id: None,
        });
        let of = |used: Option<&[&str]>, here| {
            let used = used.map(services);
            databases_of(&saved, &open, used.as_deref(), here)
        };
        let is = |come: &[&str], kept: &[&str]| Databases { come: services(come), kept: services(kept) };
        // What the version uses comes, also when the app has it not now. What the backup does not have stays.
        assert_eq!(of(Some(&["db", "stats", "new"]), true).unwrap(), is(&["db", "stats"], &["new"]));
        assert_eq!(of(Some(&["new"]), true).unwrap(), is(&[], &["new"]));
        assert_eq!(of(None, true).unwrap(), is(&["db"], &["new"]), "nobody can say what it uses");
        // On another server it stays, and one that the app has not now would begin empty.
        assert_eq!(of(Some(&["db", "new"]), false).unwrap(), is(&[], &["db", "new"]));
        assert!(of(Some(&["db", "stats"]), false).is_err());
    }

    #[test]
    fn nothing_stays_that_went_with_a_server() {
        let disks = [lost("data", true), lost("cache", false), lost("files", true)];
        let of = |named| disks_of(&backup(&["data"]), &disks, named);
        let named = ["data", "cache"].map(|key| (key.to_owned(), key.to_owned()));
        for (named, empty) in [(Some(&named[..]), vec!["cache"]), (None, vec!["cache", "files"])] {
            let plan = of(named);
            assert_eq!(comes(&plan), [("data", "data")]);
            assert_eq!(
                (plan.kept.len(), plan.empty, plan.beside),
                (0, empty.into_iter().map(String::from).collect(), false)
            );
        }
    }

    #[test]
    fn what_was_lost_comes_back_until_a_person_has_to_choose() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000);
        let sets = [2, 1].map(Uuid::from_u128);
        let keys = |of: &[&str]| of.iter().map(|key| (*key).to_owned()).collect::<Vec<_>>();
        let tried = |set: u128, why: &str, minutes: i64| Tried {
            set_id: Some(Uuid::from_u128(set)),
            keys: keys(&["data"]),
            by_itself: true,
            by_deployment: false,
            why: (!why.is_empty()).then(|| why.to_owned()),
            finished_at: Some(now - time::Duration::minutes(minutes)),
        };
        let next_for = |wanted: &[&str], tried: &[Tried]| {
            next_set(sets.into_iter(), tried, &keys(wanted), now).map(|set| set.as_u128())
        };
        let next = |tried: &[Tried]| next_for(&["data"], tried);
        assert_eq!(next(&[]), Some(2), "the newest set");
        assert_eq!(next(&[tried(2, "no_backup", 1)]), Some(1), "the one before has some");
        assert_eq!(next(&[tried(2, "no_backup", 2), tried(1, "moved", 1)]), None);
        assert_eq!(next(&[tried(2, "superseded", 1)]), Some(2));

        let away = |minutes| tried(2, "storage_unreachable", minutes);
        assert_eq!((next(&[away(59)]), next(&[away(60)])), (None, Some(2)), "an hour later again");
        assert_eq!(next(&[away(300), away(240), away(180), away(120)]), Some(2));
        assert_eq!(next(&[away(300), away(240), away(180), away(120), away(60)]), None, "five times");

        for why in ["damaged", "no_room", "canceled", "not_started", "unknown", ""] {
            assert_eq!(next(&[tried(2, why, 600)]), None, "{why}");
        }
        let asked = Tried { by_itself: false, ..tried(2, "superseded", 600) };
        assert_eq!(next(&[asked]), None, "whoever chose a backup chooses again");

        // A deployment of a project's own services took the newest one: that it came to nothing says nothing of the
        // backup.
        let deployed = |why: &str| Tried { by_itself: false, by_deployment: true, ..tried(2, why, 600) };
        for why in ["superseded", "canceled", "not_started"] {
            assert_eq!(next(&[deployed(why)]), Some(2), "{why}");
        }
        assert_eq!(next(&[deployed("no_backup")]), Some(1));
        assert_eq!(next(&[deployed("damaged")]), None);
        // The disks of other services are no reason to stop.
        assert_eq!(next_for(&["other"], &[tried(2, "damaged", 600), tried(2, "", 600)]), Some(2));
        let both = Tried { keys: keys(&["data", "other"]), ..tried(2, "no_backup", 600) };
        assert_eq!((next(std::slice::from_ref(&both)), next_for(&["other", "data"], &[both])), (Some(2), Some(1)));
    }
}
