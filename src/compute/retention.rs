//! Image retention (compute.md "Images and the registry"): the images of
//! the most recent successful deployments of an environment are kept; older
//! deployments stop being rollback targets and their manifests are deleted
//! from the instance's registry. The compose files of an app's versions go
//! with that.

use std::time::{Duration, Instant};

use crate::compute::registry::{self, Access};
use crate::error::AppResult;
use crate::outbound;
use crate::repo;
use crate::state::AppState;

const BATCH: i64 = 50;
const EVERY: Duration = Duration::from_secs(3600);

/// At most once an hour per process (the minute job calls this).
pub async fn maintenance(state: &AppState) {
    {
        let Ok(mut last) = state.compute.retention_ran.lock() else { return };
        if last.is_some_and(|at| at.elapsed() < EVERY) {
            return;
        }
        *last = Some(Instant::now());
    }
    if let Err(err) = run(state).await {
        tracing::warn!(error = ?err, "image retention failed");
    }
    // The same hour: whether the platform's own backups are late (self-host.md "When").
    if !state.config.cloud() {
        crate::platform_backup::console::sweep(state).await;
    }
}

/// One retention pass; returns (deployments marked, manifests deleted).
pub async fn run(state: &AppState) -> AppResult<(usize, usize)> {
    let keep = i64::from(state.config.compute.image_retention);
    let mut marked = 0;
    for (deployment_id, environment_id) in repo::settings::past_retention(&state.db, keep, BATCH).await? {
        let mut tx = state.db.begin().await?;
        // Rollback and promote lock the environment before they pick a source.
        if repo::compute::lock_environment(&mut tx, environment_id).await?.is_some()
            && repo::settings::mark_pruned(&mut tx, deployment_id).await?
        {
            marked += 1;
        }
        tx.commit().await?;
    }
    repo::apps::forget_sources(&state.db, BATCH).await?;
    let mut deleted = 0;
    let Some(host) = state.config.compute.registry_host.as_deref() else { return Ok((marked, deleted)) };
    for deployment_id in repo::settings::to_delete(&state.db, BATCH).await? {
        let mut done = true;
        for image in repo::settings::unreferenced_images(&state.db, deployment_id).await? {
            // Images on other registries are not ours to delete.
            let Some((image_host, repository)) = registry::split_image(&image) else { continue };
            let Some((_, digest)) = image.rsplit_once('@') else { continue };
            if image_host != host {
                continue;
            }
            match delete_manifest(state, host, repository, digest).await {
                Ok(true) => deleted += 1,
                Ok(false) => {}
                Err(reason) => {
                    tracing::warn!(%deployment_id, %reason, "deleting a manifest failed; tried again later");
                    done = false;
                }
            }
        }
        if done {
            repo::settings::mark_deleted(&state.db, deployment_id).await?;
        }
    }
    Ok((marked, deleted))
}

/// `Ok(false)`: the registry no longer has it.
async fn delete_manifest(state: &AppState, host: &str, repository: &str, digest: &str) -> Result<bool, String> {
    let access = [Access { repository: repository.to_owned(), actions: vec!["delete"] }];
    let (token, _) = registry::signer(state)
        .await
        .and_then(|s| s.token(host, "retention", &access, registry::TOKEN_TTL_S))
        .map_err(|_| "no token".to_owned())?;
    // The registry on this server is called over loopback (REGISTRY_INTERNAL_URL): a server
    // behind NAT often cannot reach its own public name.
    let internal = state.config.compute.registry_internal;
    let scheme = if internal.is_some() || registry::outbound_plain(state, host) { "http" } else { "https" };
    let url = format!("{scheme}://{host}/v2/{repository}/manifests/{digest}");
    let mut request = outbound::Request::get(&url).header("authorization", format!("Bearer {token}"));
    request.method = hyper::Method::DELETE;
    let answer = match internal {
        Some(address) => outbound::fetch_at(address, request).await,
        None => outbound::fetch(state, request).await,
    }
    .map_err(|e| e.to_string())?;
    match answer.status.as_u16() {
        200..=299 => Ok(true),
        404 => Ok(false),
        status => Err(format!("the registry answered {status}")),
    }
}
