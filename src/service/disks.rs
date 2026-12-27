//! The disks of a project's own services in one environment (contract compute.md "Disks"): what there is, also what no
//! service uses any more. That a person may delete.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::compute::config::ServiceConfig;
use crate::compute::ensure_enabled;
use crate::compute::model::Disk;
use crate::domain::EnvironmentKind;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo;
use crate::repo::audit::Resource;
use crate::repo::compute::EnvRow;
use crate::service::AuditCtx;
use crate::service::compute::compute_access;
use crate::service::workspaces::ConfirmNameRequest;
use crate::state::AppState;

/// `GET /v1/environments/{id}/disks`.
pub async fn list(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<Vec<Disk>> {
    let (env, access) = compute_access(state, caller, environment_id, None).await?;
    access.require_in_project(Action::ComputeRead, env.project_id)?;
    ensure_enabled(state)?;
    let mut conn = state.db.acquire().await?;
    let disks = disks_of(&mut conn, &env).await?;
    conn.done();
    Ok(disks)
}

/// 404: the project is an app, which shows its disks itself.
async fn disks_of(conn: &mut PgConnection, env: &EnvRow) -> AppResult<Vec<Disk>> {
    if repo::apps::app(&mut *conn, env.project_id).await?.is_some() {
        return Err(AppError::not_found());
    }
    let rows = repo::apps::shown_volumes(&mut *conn, env.id).await?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let runtimes = repo::compute::runtimes_of_environment(&mut *conn, env.id).await?;
    let serving = runtimes.iter().filter(|rt| rt.deployment_id.is_some());
    let serving: BTreeMap<String, String> =
        serving.flat_map(|rt| ServiceConfig::from_stored(&rt.config).disks_of(&rt.service_name)).collect();
    // What the next deployment starts with, and one that is on its way.
    let settings = repo::compute::services_of_project(&mut *conn, env.project_id).await?;
    let on_their_way: Vec<Uuid> =
        repo::compute::open_deployments(&mut *conn, env.id).await?.iter().map(|d| d.id).collect();
    let starting = repo::compute::deployment_services(&mut *conn, &on_their_way).await?;
    let next: BTreeSet<String> = settings
        .iter()
        .map(|service| (&service.name, &service.config))
        .chain(starting.iter().map(|service| (&service.service_name, &service.config)))
        .flat_map(|(name, config)| ServiceConfig::from_stored(config).disks_of(name))
        .map(|(key, _)| key)
        .collect();
    let shown = |row: repo::apps::ShownVolumeRow| {
        let path = serving.get(&row.key).cloned();
        Disk {
            id: row.id,
            service_name: row.key.split_once('/').map_or(&*row.key, |(service, _)| service).to_owned(),
            in_use: path.is_some() || next.contains(&row.key),
            path,
            bytes_used: row.bytes_used,
            // A preview has no backups.
            backed_up: row.backed_up && env.kind == EnvironmentKind::Production,
            lost_at: row.lost_at,
            created_at: row.created_at,
            name: row.key,
        }
    };
    Ok(rows.into_iter().map(shown).collect())
}

/// `DELETE /v1/environments/{id}/disks/{disk_id}`: one that no service uses any more. Its data are there for one more
/// day.
pub async fn delete(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    disk_id: Uuid,
    req: ConfirmNameRequest,
) -> AppResult<()> {
    let (env, access) = compute_access(state, caller, environment_id, None).await?;
    access.require_in_project(Action::AppVolumeDelete, env.project_id)?;
    ensure_enabled(state)?;
    let mut tx = state.db.begin().await?;
    // No deployment that starts with it begins or ends meanwhile.
    let env = repo::compute::lock_environment(&mut tx, env.id).await?.ok_or_else(AppError::not_found)?;
    let disks = disks_of(&mut tx, &env).await?;
    let disk = disks.into_iter().find(|disk| disk.id == disk_id).ok_or_else(AppError::not_found)?;
    if req.confirm_name.as_deref() != Some(&*disk.name) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            "Type the name of the disk exactly to confirm deletion.",
        ));
    }
    if disk.in_use {
        return Err(AppError::conflict(
            ErrorCode::VolumeInUse,
            format!("`{}` uses this disk. Take it out of its settings and deploy that first.", disk.service_name),
        ));
    }
    repo::apps::delete_volume(&mut *tx, env.id, disk.id).await?;
    let audit = AuditCtx::from_caller(caller);
    let event = audit
        .event(Some(env.workspace_id), "disk.deleted")
        .resource(Resource::new("volume", disk.id, &disk.name))
        .project(env.project_id)
        .meta(json!({ "environment_id": env.id, "environment_name": env.name, "bytes_used": disk.bytes_used }));
    repo::audit::insert(&mut *tx, &event).await?;
    tx.commit().await?;
    Ok(())
}
