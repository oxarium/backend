//! Disks and databases that come back from a backup (contract app-backups.md "A restore"). A server fills new ones
//! while the app goes on with its own. Then the deployment that has waited for them starts the app with them, and at
//! its end they take the place of the old ones, which stay for a day. When anything goes wrong before that, the app
//! has what it had.
//!
//! Lock order: the environment, its server, and then the rows of [`repo::app_restores`], the disks and the databases.
//! Who has only the server ([`super::backups::turn`]) touches no environment and no deployment.

use serde::Deserialize;
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use super::backups;
use crate::domain::{Actor, EnvironmentKind};
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::repo;
use crate::repo::app_backups::Ended;
use crate::repo::app_restores::RestoreRow;
use crate::repo::apps::VolumeRow;
use crate::repo::audit::Resource;
use crate::repo::compute::EnvRow;
use crate::service::AuditCtx;

pub const RESTORE: &str = "disks.restore";

/// How much an agent leaves free on a disk with so many bytes: with less, the databases on its server take no
/// more writes.
pub fn reserve(total: i64) -> i64 {
    (total / 20).clamp(1 << 30, 10 << 30)
}

// ------------------------------------------------------------------ after a lost server

/// What a deployment of an app does when its disks went with a lost server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    /// It does not begin: with empty disks this would be a new app, which belongs to whoever opens it first.
    Refused,
    /// It waits for them.
    ComeBack,
    /// Somebody wants the app to begin anew.
    BeginEmpty,
}

/// Whether a deployment of the app may begin now. The caller holds the environment. A preview has no backups, and
/// an app that has never run nothing to lose.
pub async fn may_begin(conn: &mut PgConnection, env: &EnvRow, lost: Lost) -> AppResult<()> {
    if lost == Lost::ComeBack || env.kind != EnvironmentKind::Production || env.active_deployment_id.is_none() {
        return Ok(());
    }
    if !repo::apps::volumes(&mut *conn, env.id).await?.iter().any(|disk| disk.lost_at.is_some()) {
        return Ok(());
    }
    let detail = if repo::app_restores::is_on_its_way(&mut *conn, env.id).await? {
        "The disks of this app went with a lost server and are on their way back from a backup. The app starts by \
         itself when they are there."
    } else if lost == Lost::BeginEmpty {
        return Ok(());
    } else {
        "The disks of this app went with a lost server. Bring them back from a backup, or start the app with empty \
         ones (`empty_disks`): it is a new app then."
    };
    Err(AppError::conflict(ErrorCode::DisksLost, detail))
}

// ------------------------------------------------------------------ its deployment

/// Whether a deployment may begin.
pub enum Gate {
    Open,
    /// A server is filling what comes back for it.
    Closed,
    /// `<code>: <text>`
    Failed(String),
}

pub async fn gate(conn: &mut PgConnection, deployment_id: Uuid) -> AppResult<Gate> {
    let Some(of) = repo::app_restores::of_deployment(&mut *conn, deployment_id).await? else { return Ok(Gate::Open) };
    Ok(match of.state.as_str() {
        "waiting" | "running" => Gate::Closed,
        "filled" | "done" | "undone" => Gate::Open,
        _ => Gate::Failed(of.error.unwrap_or_else(|| "unknown: nothing came back".to_owned())),
    })
}

/// The restore that a deployment has not ended yet.
async fn filled(conn: &mut PgConnection, deployment_id: Uuid) -> AppResult<Option<RestoreRow>> {
    let of = repo::app_restores::of_deployment(&mut *conn, deployment_id).await?;
    Ok(of.filter(|of| of.state == "filled"))
}

/// The server that has filled the disks of a deployment: its containers start there. When only a database came back,
/// the one that has got its images.
pub async fn home(conn: &mut PgConnection, deployment_id: Uuid) -> AppResult<Option<Uuid>> {
    match filled(conn, deployment_id).await? {
        None => Ok(None),
        Some(of) if of.disks.is_empty() => {
            Ok(repo::prefetch::asked_by(&mut *conn, deployment_id).await?.first().copied())
        }
        Some(of) => Ok(Some(of.node_id)),
    }
}

/// The disks that a deployment starts with, by `(key, name)`: those that came back, and for the others the ones
/// that the app has, made where they are missing. Err: why it cannot start, in words for a person.
pub async fn disks_for(
    conn: &mut PgConnection,
    project_id: Uuid,
    environment_id: Uuid,
    deployment_id: Uuid,
    named: &[(&str, &str)],
) -> AppResult<Result<Vec<VolumeRow>, String>> {
    let Some(of) = filled(conn, deployment_id).await? else {
        return Ok(Ok(repo::apps::ensure_volumes(conn, project_id, environment_id, named).await?));
    };
    let mut disks = repo::app_restores::disks(&mut *conn, &of.new_ids()).await?;
    if let Some(why) = lacks(&of, &disks, |key| named.iter().any(|(named, _)| *named == key)) {
        return Ok(Err(why));
    }
    let others: Vec<(&str, &str)> =
        named.iter().copied().filter(|(key, _)| !disks.iter().any(|disk| disk.key == *key)).collect();
    disks.extend(repo::apps::ensure_volumes(conn, project_id, environment_id, &others).await?);
    Ok(Ok(disks))
}

/// Why a deployment cannot start with what came back for it, in words for a person, when its services write to the
/// disks with these keys. None: it can, or nothing had to come back.
pub async fn missing(conn: &mut PgConnection, deployment_id: Uuid, used: &[String]) -> AppResult<Option<String>> {
    let Some(of) = filled(conn, deployment_id).await? else { return Ok(None) };
    let there = repo::app_restores::disks(&mut *conn, &of.new_ids()).await?;
    Ok(lacks(&of, &there, |key| used.iter().any(|used| used == key)))
}

/// `there`: those that came and are still there.
fn lacks(of: &RestoreRow, there: &[VolumeRow], used: impl Fn(&str) -> bool) -> Option<String> {
    // An empty one in the place of one that is gone would be a new app.
    if there.len() < of.new_ids().len() {
        return Some("the disks that came back are gone again, and their server with them".to_owned());
    }
    let none = of.disks.iter().find(|disk| disk.new.is_none() && used(&disk.key))?;
    Some(format!("there was no disk `{}` before", none.name))
}

/// What a deployment gets back that has not ended yet, if there are databases in it.
pub async fn with_databases(conn: &mut PgConnection, deployment_id: Uuid) -> AppResult<Option<RestoreRow>> {
    Ok(filled(conn, deployment_id).await?.filter(|of| !of.databases.is_empty()))
}

/// A deployment ends without having served. When its databases had taken the places of those from before, the app has
/// those again. The caller holds the environment, and no server yet that comes after this one.
pub async fn go_back(conn: &mut PgConnection, effects: &mut Effects, deployment_id: Uuid) -> AppResult<()> {
    let of = with_databases(conn, deployment_id).await?;
    let Some(of) = of.filter(|of| of.databases_at.is_some()) else { return Ok(()) };
    repo::fleet::lock_nodes(&mut *conn, &[of.node_id]).await?;
    repo::app_restores::go_back(&mut *conn, &of).await?;
    effects.kick = true;
    effects.routes_changed = true;
    Ok(())
}

/// A deployment serves with what it has waited for: that is the app's now. The caller holds the environment.
/// Answers with the restore, when there was one.
pub async fn take_place(conn: &mut PgConnection, deployment_id: Uuid) -> AppResult<Option<RestoreRow>> {
    let Some(of) = filled(conn, deployment_id).await? else { return Ok(None) };
    repo::fleet::lock_nodes(&mut *conn, &[of.node_id]).await?;
    repo::app_restores::take_place(conn, &of).await?;
    Ok(Some(of))
}

// ------------------------------------------------------------------ its server

/// Tells a server to fill the disks and the databases of a restore. The caller holds it. `false`: it is at something
/// else.
pub async fn begin(conn: &mut PgConnection, of: &RestoreRow) -> AppResult<bool> {
    let operation = Uuid::now_v7();
    let disks = of.disks.iter().filter_map(|disk| Some(json!({ "name": disk.key, "volume_id": disk.new? })));
    let mut params = json!({ "set_id": of.set_id, "disks": disks.collect::<Vec<_>>() });
    match of.backup_id {
        Some(id) => params["backup_id"] = json!(id),
        None => params["newest"] = json!(true),
    }
    if !of.databases.is_empty() {
        let databases = repo::app_restores::to_fill(&mut *conn, of.id).await?;
        params["databases"] =
            backups::told_of(databases.iter().map(|(service, instance, name)| (&**service, *instance, &**name)));
    }
    let (node, by) = (of.node_id, Actor::system());
    let deadline_s = backups::DEADLINE_S;
    if !repo::app_backups::insert_operation(&mut *conn, operation, node, RESTORE, &params, &by, deadline_s).await? {
        return Ok(false);
    }
    repo::app_restores::begin(&mut *conn, of.id, operation).await?;
    Ok(true)
}

/// What the agent says of what it has filled.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Came {
    backup_id: Option<Uuid>,
    /// Those that the backup had. None: the agent does not say it.
    disks: Option<Vec<String>>,
    databases: Option<Vec<String>>,
}

impl Came {
    /// Why a deployment cannot start with it. `own`: the disks are of the project's own services.
    fn lacks(&self, of: &RestoreRow, own: bool) -> Option<String> {
        let has = |came: &Option<Vec<String>>, name: &String| came.as_ref().is_none_or(|came| came.contains(name));
        // An app that finds its database empty would begin anew beside its old files.
        if let Some(none) = of.databases.iter().find(|one| !has(&self.databases, &one.service)) {
            return Some(format!("no_backup: the backup does not have the database of `{}`", none.service));
        }
        // Which ones the newest backup of a set has nobody knows before. Each service has disks of its own, and one that
        // finds them empty would begin anew.
        if own {
            let none = of.disks.iter().find(|disk| !has(&self.disks, &disk.key))?;
            return Some(format!(
                "no_backup: the newest backup does not have the disk `{}`. Bring an older backup back, or deploy with \
                 `empty_disks`",
                none.name
            ));
        }
        let any = !of.databases.is_empty() || of.disks.iter().any(|disk| has(&self.disks, &disk.key));
        (!any).then(|| "no_backup: the newest backup has none of the app's disks".to_owned())
    }
}

/// What came of it. Answers with the environment whose deployment goes on, or fails.
pub async fn settle(conn: &mut PgConnection, ended: &Ended) -> AppResult<Option<Uuid>> {
    // Nobody waits for it any more when its deployment was canceled meanwhile.
    let Some(of) = repo::app_restores::running(&mut *conn, ended.id).await? else { return Ok(None) };
    if ended.succeeded {
        let came = ended.result.as_ref().and_then(|result| Came::deserialize(result).ok()).unwrap_or_default();
        let own = repo::app_backups::app(&mut *conn, of.environment_id).await?.is_some_and(|app| app.own);
        match came.lacks(&of, own) {
            None => repo::app_restores::filled(&mut *conn, of.id, came.backup_id).await?,
            Some(why) => fail(conn, &of, &why).await?,
        }
    } else {
        fail(conn, &of, ended.why()).await?;
    }
    Ok(Some(of.environment_id))
}

/// Nothing comes of it, and nobody has wanted that.
async fn fail(conn: &mut PgConnection, of: &RestoreRow, error: &str) -> AppResult<()> {
    repo::app_restores::failed(&mut *conn, of, error).await?;
    let Some(app) = repo::app_backups::app(&mut *conn, of.environment_id).await? else { return Ok(()) };
    let audit = AuditCtx::system();
    let event = audit
        .event(Some(app.workspace_id), "app.restore_failed")
        .resource(Resource::new("app", app.project_id, &app.project_name))
        .project(app.project_id)
        .meta(json!({ "environment_id": of.environment_id, "deployment_id": of.deployment_id, "error": error }));
    Ok(repo::audit::insert(&mut *conn, &event).await?)
}

/// Ends what waits for a server in vain. The caller holds it. Answers with the environments whose deployments
/// do not wait any longer.
pub async fn give_up_waiting(conn: &mut PgConnection, node: Uuid) -> AppResult<Vec<Uuid>> {
    end_over(conn, node).await?;
    let stranded = repo::app_restores::stranded(&mut *conn, node).await?;
    for of in &stranded {
        let error = if of.moved {
            "database: the Postgres of the apps is on another server now"
        } else {
            "server_away: the server has not come to it within a day"
        };
        fail(conn, &of.restore, error).await?;
    }
    Ok(stranded.iter().map(|of| of.restore.environment_id).collect())
}

/// The restores on a server whose deployment is over end with it. The caller holds the server.
pub async fn end_over(conn: &mut PgConnection, node: Uuid) -> AppResult<()> {
    for over in repo::app_restores::over(&mut *conn, node).await? {
        let error = match over.became.as_deref() {
            Some("canceled") => "canceled: somebody canceled its deployment",
            Some("superseded") => "superseded: another deployment has begun meanwhile",
            Some(_) => {
                fail(conn, &over.restore, "not_started: the app did not start with what came back").await?;
                continue;
            }
            None => "gone: the app is not there any more",
        };
        repo::app_restores::failed(&mut *conn, &over.restore, error).await?;
    }
    Ok(())
}
