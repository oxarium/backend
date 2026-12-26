//! Disks that come back from a backup (contract app-backups.md "Restore"). A server fills new ones while the
//! app goes on with its own. Then the deployment that has waited for them starts the app with them, and at its
//! end they take the place of the old ones, which stay for a day. When anything goes wrong before that, the app
//! has what it had.
//!
//! Lock order: the environment, its server, and then the rows of [`repo::app_restores`] and the disks. Who has
//! only the server ([`super::backups::turn`]) touches no environment and no deployment.

use serde::Deserialize;
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use super::backups;
use crate::domain::{Actor, EnvironmentKind};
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
    /// A server is filling its disks.
    Closed,
    /// `<code>: <text>`
    Failed(String),
}

pub async fn gate(conn: &mut PgConnection, deployment_id: Uuid) -> AppResult<Gate> {
    let Some(of) = repo::app_restores::of_deployment(&mut *conn, deployment_id).await? else { return Ok(Gate::Open) };
    Ok(match of.state.as_str() {
        "waiting" | "running" => Gate::Closed,
        "filled" | "done" | "undone" => Gate::Open,
        _ => Gate::Failed(of.error.unwrap_or_else(|| "unknown: the disks did not come back".to_owned())),
    })
}

/// The restore that a deployment has not ended yet.
async fn filled(conn: &mut PgConnection, deployment_id: Uuid) -> AppResult<Option<RestoreRow>> {
    let of = repo::app_restores::of_deployment(&mut *conn, deployment_id).await?;
    Ok(of.filter(|of| of.state == "filled"))
}

/// The server that has filled the disks of a deployment: its containers start there.
pub async fn home(conn: &mut PgConnection, deployment_id: Uuid) -> AppResult<Option<Uuid>> {
    Ok(filled(conn, deployment_id).await?.map(|of| of.node_id))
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
    // An empty one in the place of one that is gone would be a new app.
    if disks.len() < of.new_ids().len() {
        return Ok(Err("the disks that came back are gone again, and their server with them".to_owned()));
    }
    if let Some(none) = of.disks.iter().find(|disk| disk.new.is_none() && named.iter().any(|(key, _)| *key == disk.key))
    {
        return Ok(Err(format!("the app had no disk `{}` before", none.name)));
    }
    let others: Vec<(&str, &str)> =
        named.iter().copied().filter(|(key, _)| !disks.iter().any(|disk| disk.key == *key)).collect();
    disks.extend(repo::apps::ensure_volumes(conn, project_id, environment_id, &others).await?);
    Ok(Ok(disks))
}

/// A deployment serves with the disks that it has waited for: they are the app's now. The caller holds the
/// environment. Answers with the restore, when there was one.
pub async fn take_place(conn: &mut PgConnection, deployment_id: Uuid) -> AppResult<Option<RestoreRow>> {
    let Some(of) = filled(conn, deployment_id).await? else { return Ok(None) };
    repo::fleet::lock_nodes(&mut *conn, &[of.node_id]).await?;
    repo::app_restores::take_place(conn, &of).await?;
    Ok(Some(of))
}

// ------------------------------------------------------------------ its server

/// Tells a server to fill the disks of a restore. The caller holds it. `false`: it is at something else.
pub async fn begin(conn: &mut PgConnection, of: &RestoreRow) -> AppResult<bool> {
    let operation = Uuid::now_v7();
    let disks = of.disks.iter().filter_map(|disk| Some(json!({ "name": disk.key, "volume_id": disk.new? })));
    let mut params = json!({ "set_id": of.set_id, "disks": disks.collect::<Vec<_>>() });
    match of.backup_id {
        Some(id) => params["backup_id"] = json!(id),
        None => params["newest"] = json!(true),
    }
    let (node, by) = (of.node_id, Actor::system());
    let deadline_s = backups::DEADLINE_S;
    if !repo::app_backups::insert_operation(&mut *conn, operation, node, RESTORE, &params, &by, deadline_s).await? {
        return Ok(false);
    }
    repo::app_restores::begin(&mut *conn, of.id, operation).await?;
    Ok(true)
}

/// What the agent says of disks that it has filled.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Came {
    backup_id: Option<Uuid>,
    /// Those that the backup had. None: the agent does not say it.
    disks: Option<Vec<String>>,
}

/// What came of it. Answers with the environment whose deployment goes on, or fails.
pub async fn settle(conn: &mut PgConnection, ended: &Ended) -> AppResult<Option<Uuid>> {
    // Nobody waits for it any more when its deployment was canceled meanwhile.
    let Some(of) = repo::app_restores::running(&mut *conn, ended.id).await? else { return Ok(None) };
    if ended.succeeded {
        let came = ended.result.as_ref().and_then(|result| Came::deserialize(result).ok()).unwrap_or_default();
        // Which ones the newest backup of a set has nobody knows before.
        let any = |came: &Vec<String>| of.disks.iter().any(|disk| came.contains(&disk.key));
        if came.disks.as_ref().is_none_or(any) {
            repo::app_restores::filled(&mut *conn, of.id, came.backup_id).await?;
        } else {
            fail(conn, &of, "no_backup: the newest backup has none of the app's disks").await?;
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
        fail(conn, of, "server_away: the server has not come to it within a day").await?;
    }
    Ok(stranded.iter().map(|of| of.environment_id).collect())
}

/// The restores on a server whose deployment is over end with it. The caller holds the server.
pub async fn end_over(conn: &mut PgConnection, node: Uuid) -> AppResult<()> {
    for over in repo::app_restores::over(&mut *conn, node).await? {
        let error = match over.became.as_deref() {
            Some("canceled") => "canceled: somebody canceled its deployment",
            Some("superseded") => "superseded: another deployment has begun meanwhile",
            Some(_) => {
                fail(conn, &over.restore, "not_started: the app did not start with these disks").await?;
                continue;
            }
            None => "gone: the app is not there any more",
        };
        repo::app_restores::failed(&mut *conn, &over.restore, error).await?;
    }
    Ok(())
}
