//! The backups of an app as people and tokens see them (app-backups.md "API"): the list, one more now, and what
//! the app does about them.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::apps::backups::{self, Data};
use crate::db::storage;
use crate::domain::{Actor, ApprovalAction, EnvironmentKind};
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::fleet::{DISKS_SINCE, DUMPS_SINCE, agent_knows};
use crate::models::Approval;
use crate::policy::{Access, Action};
use crate::principal::Caller;
use crate::repo;
use crate::repo::app_backups::{AppRow, BackupRow, DiskRow, Place};
use crate::repo::app_databases::InUse;
use crate::repo::app_restores::Shown;
use crate::repo::audit::Resource;
use crate::service::AuditCtx;
use crate::service::addons::{addon_access, ensure_there};
use crate::service::projects::project_access;
use crate::service::variables::Outcome;
use crate::state::AppState;

/// So many of an app are shown. A set has about a dozen.
const SHOWN: i64 = 200;

/// Whose backups a call is about: those of the app that a project is, or those of one of its add-ons, which is an app
/// inside (addons.md). Only what runs in production has any.
#[derive(Clone, Copy, Debug)]
pub enum Whose {
    Project(Uuid),
    Addon(Uuid),
}

impl Whose {
    /// The environment that the app runs in, the project that people know it by, and what the caller may do there.
    async fn find(self, state: &AppState, caller: &Caller) -> AppResult<(Uuid, Uuid, Access)> {
        match self {
            Self::Project(id) => {
                let (project, access) = project_access(state, caller, id).await?;
                let environment = repo::compute::production_environment(&state.db, project.id).await?;
                Ok((environment.ok_or_else(AppError::not_found)?.id, project.id, access))
            }
            Self::Addon(id) => {
                let (addon, access) = addon_access(state, caller, id).await?;
                if addon.environment_kind != EnvironmentKind::Production {
                    return Err(AppError::not_found());
                }
                Ok((addon.inside_id, addon.project_id, access))
            }
        }
    }

    /// The environment, for who may see what is there.
    async fn seen_by(self, state: &AppState, caller: &Caller) -> AppResult<Uuid> {
        let (environment, project, access) = self.find(state, caller).await?;
        let action = match self {
            Self::Project(_) => Action::ProjectRead,
            Self::Addon(_) => Action::ComputeRead,
        };
        access.require_in_project(action, project)?;
        Ok(environment)
    }

    /// The same for who may make one, go back to one or say how they are made. `true`: an API token wants it, and it
    /// waits until a person has said yes.
    pub(super) async fn changed_by(self, state: &AppState, caller: &Caller) -> AppResult<(Uuid, bool)> {
        let (environment, project, access) = self.find(state, caller).await?;
        let by_token = caller.principal.is_token();
        let action = match self {
            Self::Project(_) => Action::RuntimeWriteProduction,
            Self::Addon(_) if by_token => Action::AddonWrite,
            Self::Addon(_) => Action::AddonWriteProduction,
        };
        access.require_in_project(action, project)?;
        Ok((environment, by_token))
    }
}

/// `GET /v1/projects/{id}/app/backups`, and the same of an add-on.
#[derive(Serialize)]
pub struct AppBackups {
    data: Vec<BackupRow>,
    /// Why no more are made: `no_storage`, `no_disks`, `disks_lost`, `agent_too_old`.
    reason: Option<&'static str>,
    #[serde(with = "time::serde::rfc3339::option")]
    next_at: Option<OffsetDateTime>,
    /// Whether a backup of the platform has the key of the set, so that a lost server does not take it
    /// along. None: there is no set yet, or somebody else backs up the platform's database.
    key_saved: Option<bool>,
    /// All of the set in the bucket.
    bytes_stored: Option<i64>,
    /// They are on the app's server, and lost with it.
    on_this_server: bool,
    check: Check,
    stop_app: bool,
    disks: Vec<BackedUp>,
    databases: Vec<Database>,
    /// The newest time that disks came back from one, or were to.
    restore: Option<Shown>,
    /// Until then the last one that came to a good end can be taken back.
    #[serde(with = "time::serde::rfc3339::option")]
    undo_until: Option<OffsetDateTime>,
}

/// The monthly look at everything in the newest backup.
#[derive(Serialize)]
struct Check {
    on: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    last_at: Option<OffsetDateTime>,
    ok: Option<bool>,
    /// So much it read.
    bytes: Option<i64>,
}

#[derive(Serialize)]
struct BackedUp {
    id: Uuid,
    /// By which a backup knows it.
    key: String,
    name: String,
    backed_up: bool,
}

impl From<DiskRow> for BackedUp {
    fn from(DiskRow { id, key, name, backed_up, .. }: DiskRow) -> Self {
        Self { id, key, name, backed_up }
    }
}

/// One of the app's databases in the shared Postgres.
#[derive(Serialize)]
struct Database {
    /// Its name in the compose file.
    service: String,
    /// Whether the next backup has it. That Postgres has backups of its own.
    backed_up: bool,
    /// Why not: `agent_too_old`, `elsewhere`.
    reason: Option<&'static str>,
}

impl Database {
    /// `home`: the server that backs its app up, and whether its agent knows databases. None: there is none now,
    /// and the page says why.
    fn of(of: InUse, home: Option<(Uuid, bool)>) -> Self {
        let (backed_up, reason) = match (home, of.server()) {
            (Some((home, _)), Some(there)) if home != there => (false, Some("elsewhere")),
            (Some((_, false)), Some(_)) => (false, Some("agent_too_old")),
            (Some(_), Some(_)) => (true, None),
            _ => (false, None),
        };
        Self { service: of.service, backed_up, reason }
    }
}

/// `PATCH /v1/projects/{id}/app/backups`. What is not there stays as it is.
#[derive(Debug, Default, Deserialize, Serialize)]
pub struct Change {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stop_app: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    disks: Vec<DiskChange>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct DiskChange {
    id: Uuid,
    backed_up: bool,
}

async fn app_in(conn: &mut PgConnection, environment_id: Uuid) -> AppResult<AppRow> {
    repo::app_backups::app(&mut *conn, environment_id).await?.ok_or_else(AppError::not_found)
}

/// The app that an environment runs, for who wants something done with it: an add-on that was removed has to come back
/// first.
pub(super) async fn app_of(conn: &mut PgConnection, environment_id: Uuid) -> AppResult<AppRow> {
    let app = app_in(conn, environment_id).await?;
    ensure_there(app.removed_at)?;
    Ok(app)
}

/// The version of a server's agent.
async fn agent(conn: &mut PgConnection, node: Uuid) -> AppResult<Option<String>> {
    Ok(repo::fleet::agent_versions(&mut *conn, &[node]).await?.remove(&node))
}

pub(super) async fn knows(conn: &mut PgConnection, node: Uuid) -> AppResult<bool> {
    Ok(agent_knows(agent(conn, node).await?.as_deref(), DISKS_SINCE))
}

pub async fn list(state: &AppState, caller: &Caller, whose: Whose) -> AppResult<AppBackups> {
    let environment = whose.seen_by(state, caller).await?;
    let mut conn = state.db.acquire().await?;
    let app = app_in(&mut conn, environment).await?;
    let shown = page(&mut conn, state, &app).await;
    conn.done();
    shown
}

async fn page(conn: &mut PgConnection, state: &AppState, app: &AppRow) -> AppResult<AppBackups> {
    let has = Data::of(conn, app).await?;
    let set = repo::app_backups::open_set(&mut *conn, app.environment_id).await?;
    let data = repo::app_backups::backups(&mut *conn, app.environment_id, SHOWN).await?;
    let home = has.home();
    let agent = match home {
        Some(node) => agent(conn, node).await?,
        None => None,
    };
    let reason = if storage::of(&mut *conn, state).await?.is_none() {
        Some("no_storage")
    } else if home.is_some() {
        (!agent_knows(agent.as_deref(), DISKS_SINCE)).then_some("agent_too_old")
    } else if has.is_lost() {
        Some("disks_lost")
    } else {
        // The Postgres of an app that has only a database there runs nowhere for a moment.
        has.databases.is_empty().then_some("no_disks")
    };
    let next_at = match reason {
        None => repo::app_backups::next_night(&mut *conn, app.environment_id).await?,
        Some(_) => None,
    };
    let set = set.as_ref();
    let check = repo::app_backups::last_check(&mut *conn, app.environment_id).await?;
    let home = home.map(|node| (node, agent_knows(agent.as_deref(), DUMPS_SINCE)));
    Ok(AppBackups {
        data,
        reason,
        next_at,
        key_saved: set.filter(|_| !state.config.cloud()).map(|set| set.key_saved_at.is_some()),
        bytes_stored: set.and_then(|set| set.stored_bytes),
        on_this_server: state.config.storage_is_here(),
        check: Check {
            on: app.check_backups,
            last_at: check.map(|check| check.at),
            ok: check.map(|check| check.ok),
            bytes: check.and_then(|check| check.bytes),
        },
        stop_app: app.stop_for_backup,
        disks: has.disks.into_iter().map(BackedUp::from).collect(),
        databases: has.databases.into_iter().map(|of| Database::of(of, home)).collect(),
        restore: repo::app_restores::shown(&mut *conn, app.environment_id).await?,
        undo_until: repo::app_restores::last(&mut *conn, app.environment_id).await?.and_then(|last| last.undo_until()),
    })
}

// ------------------------------------------------------------------ one more, now

/// `POST /v1/projects/{id}/app/backups`.
pub async fn back_up(state: &AppState, caller: &Caller, whose: Whose) -> AppResult<Outcome<BackupRow>> {
    let (environment, held) = whose.changed_by(state, caller).await?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let app = app_of(&mut tx, environment).await?;
    if held {
        let (node, what) = can(&mut tx, state, &app).await?;
        not_running(&mut tx, &app, node).await?;
        let detail = format!("Back up the {what} of {}", app.project_name);
        let held = hold(&mut tx, &audit, &app, ApprovalAction::AppBackup, &detail, json!({})).await?;
        tx.commit().await?;
        return Ok(Outcome::HeldForApproval(Box::new(held)));
    }
    let (id, effects) = back_up_locked(&mut tx, state, &audit, &app, json!({})).await?;
    let made = repo::app_backups::backup(&mut *tx, id).await?.ok_or_else(AppError::not_found)?;
    effects.commit(state, tx).await?;
    Ok(Outcome::Applied(made))
}

/// The server that can back up an app, and what it has there ([`backups::in_words`]). An error: none can.
async fn can(conn: &mut PgConnection, state: &AppState, app: &AppRow) -> AppResult<(Uuid, &'static str)> {
    storage::require(state)?;
    let no = |detail: String| AppError::conflict(ErrorCode::Conflict, detail);
    let has = Data::of(conn, app).await?;
    let it = app.word();
    let Some(node) = has.home() else {
        return Err(no(if has.is_lost() {
            format!("The disks of this {it} went with a lost server.")
        } else if app.own {
            "No disk of this project is backed up now.".to_owned()
        } else if has.databases.is_empty() {
            "This app has no disk and no database to back up.".to_owned()
        } else {
            "The Postgres that this app uses does not run now. Try again in a minute.".to_owned()
        }));
    };
    if !knows(&mut *conn, node).await? {
        return Err(no(format!(
            "The server of this {it} runs an agent that cannot back up its disks yet. Update it first."
        )));
    }
    let has = has.on(node);
    Ok((node, backups::in_words(!has.disks.is_empty(), has.databases.len()).unwrap_or("disks")))
}

async fn not_running(conn: &mut PgConnection, app: &AppRow, node: Uuid) -> AppResult<()> {
    let set = repo::app_backups::open_set(&mut *conn, app.environment_id).await?;
    if let Some(set) = set.filter(|set| set.node_id == node)
        && repo::app_backups::is_running(&mut *conn, set.id).await?
    {
        let detail = format!("A backup of this {} is being made.", app.word());
        return Err(AppError::conflict(ErrorCode::BackupRunning, detail));
    }
    Ok(())
}

/// Holds the server, and adds a backup that it makes when its turn comes.
async fn back_up_locked(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    app: &AppRow,
    extra: Value,
) -> AppResult<(Uuid, Effects)> {
    let (node, _) = can(conn, state, app).await?;
    repo::fleet::lock_nodes(conn, &[node]).await?;
    not_running(conn, app, node).await?;
    let place = storage::of(&mut *conn, state).await?.map(Place::of);
    let place = place.ok_or_else(|| {
        AppError::conflict(ErrorCode::Conflict, "Another server has this installation now, and its backups with it.")
    })?;
    let set = backups::set_for(conn, state, app, node, &place).await?;
    let id = backups::want(conn, &set, "asked").await?;
    let mut meta = json!({ "environment_id": app.environment_id });
    if let (Value::Object(meta), Value::Object(extra)) = (&mut meta, extra) {
        meta.extend(extra);
    }
    let event = audit
        .event(Some(app.workspace_id), "app.backup_requested")
        .resource(Resource::new("app_backup", id, &app.project_name))
        .project(app.project_id)
        .meta(meta);
    repo::audit::insert(&mut *conn, &event).await?;
    let mut effects = Effects::default();
    if backups::next(conn, state, node).await? {
        effects.bumped = repo::fleet::bump_generations(conn, &[node], false).await?;
    }
    Ok((id, effects))
}

// ------------------------------------------------------------------ settings

/// `PATCH /v1/projects/{id}/app/backups`.
pub async fn change(state: &AppState, caller: &Caller, whose: Whose, change: Change) -> AppResult<Outcome<AppBackups>> {
    let (environment, held) = whose.changed_by(state, caller).await?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let app = app_of(&mut tx, environment).await?;
    let what = differs(&mut tx, &app, &change).await?;
    if what.is_empty() {
        let page = page(&mut tx, state, &app).await?;
        tx.commit().await?;
        return Ok(Outcome::Applied(page));
    }
    if held {
        let detail = format!("Backups of {}: {}", app.project_name, what.join(", "));
        let params = serde_json::to_value(&change).map_err(AppError::internal)?;
        let held = hold(&mut tx, &audit, &app, ApprovalAction::AppBackupSettings, &detail, params).await?;
        tx.commit().await?;
        return Ok(Outcome::HeldForApproval(Box::new(held)));
    }
    change_locked(&mut tx, &audit, &app, &change, json!({})).await?;
    let app = app_of(&mut tx, environment).await?;
    let page = page(&mut tx, state, &app).await?;
    tx.commit().await?;
    Ok(Outcome::Applied(page))
}

/// What a change would change, in words.
async fn differs(conn: &mut PgConnection, app: &AppRow, change: &Change) -> AppResult<Vec<String>> {
    let disks = repo::app_backups::disks(&mut *conn, app.environment_id).await?;
    let mut what = Vec::new();
    if let Some(stop) = change.stop_app.filter(|stop| *stop != app.stop_for_backup) {
        what.push(if stop { "the app ends for each" } else { "the app goes on meanwhile" }.to_owned());
    }
    if let Some(check) = change.check.filter(|check| *check != app.check_backups) {
        what.push(if check { "checked each month" } else { "never checked" }.to_owned());
    }
    for of in &change.disks {
        let disk = disks.iter().find(|disk| disk.id == of.id);
        let disk = disk.ok_or_else(|| AppError::field("disks", "not_found"))?;
        if disk.backed_up != of.backed_up {
            what.push(format!("{} {}", if of.backed_up { "with" } else { "without" }, disk.name));
        }
    }
    Ok(what)
}

async fn change_locked(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    app: &AppRow,
    change: &Change,
    extra: Value,
) -> AppResult<()> {
    repo::app_backups::configure(&mut *conn, app.project_id, change.stop_app, change.check).await?;
    let (ids, backed_up): (Vec<Uuid>, Vec<bool>) = change.disks.iter().map(|of| (of.id, of.backed_up)).unzip();
    if !ids.is_empty() {
        repo::app_backups::set_backed_up(&mut *conn, app.environment_id, &ids, &backed_up).await?;
    }
    let mut meta = json!({ "environment_id": app.environment_id, "changes": change });
    if let (Value::Object(meta), Value::Object(extra)) = (&mut meta, extra) {
        meta.extend(extra);
    }
    let event = audit
        .event(Some(app.workspace_id), "app.backup_settings_changed")
        .resource(Resource::new("app", app.project_id, &app.project_name))
        .project(app.project_id)
        .meta(meta);
    Ok(repo::audit::insert(&mut *conn, &event).await?)
}

// ------------------------------------------------------------------ approvals

/// A token asks. Somebody has to say yes: it is about production.
pub(super) async fn hold(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    app: &AppRow,
    action: ApprovalAction,
    detail: &str,
    params: Value,
) -> AppResult<Approval> {
    let new = repo::approvals::NewApproval {
        id: Uuid::now_v7(),
        workspace_id: app.workspace_id,
        project_id: Some(app.project_id),
        environment_id: Some(app.environment_id),
        action,
        key: None,
        replaces_existing: false,
        value: None,
        requested_by: &audit.actor,
        reason: audit.reason.as_deref(),
        database: None,
        compute: Some(repo::approvals::ComputeTarget {
            deployment_id: None,
            service_id: None,
            detail: detail.to_owned(),
            params,
            fingerprint: None,
        }),
        billing: None,
        end_user: None,
    };
    let held = repo::approvals::insert(&mut *conn, &new).await?;
    let event = audit
        .event(Some(app.workspace_id), "approval.requested")
        .resource(Resource::new("approval", held.id, action.as_str()))
        .project(app.project_id)
        .meta(json!({
            "approval_action": action,
            "environment_id": app.environment_id,
            "has_reason": audit.reason.is_some(),
        }));
    repo::audit::insert(&mut *conn, &event).await?;
    Ok(held)
}

/// Somebody said yes.
pub async fn apply_approved(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    locked: &repo::approvals::Locked,
    requester: &Actor,
) -> AppResult<(Value, Effects)> {
    let app = app_of(conn, locked.environment()?).await?;
    let extra = json!({ "approval_id": locked.id, "requested_by": requester });
    match locked.action {
        ApprovalAction::AppBackup => {
            let (id, effects) = back_up_locked(conn, state, audit, &app, extra).await?;
            Ok((json!({ "backup_id": id }), effects))
        }
        ApprovalAction::AppBackupSettings => {
            let params = locked.params.clone().unwrap_or_default();
            let change: Change = serde_json::from_value(params).map_err(AppError::internal)?;
            // A disk may have gone since.
            differs(conn, &app, &change).await?;
            change_locked(conn, audit, &app, &change, extra).await?;
            Ok((json!({ "applied": true }), Effects::default()))
        }
        _ => Err(AppError::internal("not about the backups of an app")),
    }
}
