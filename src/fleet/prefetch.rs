//! Image prefetch (iteration 8, fleet-protocol.md "Image prefetch"): the
//! images a node should hold before it needs them, so a restore or a
//! rescheduled app does not wait for a pull (the order-05 recovery drill
//! spent 206 of 217 s of a database restore and 171 s of an app's move
//! pulling images). An app from a compose file starts in waves: while the
//! first one starts, the images of the others come already, and an update
//! stops nothing before all of its images are there.

use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::domain::Pool;
use crate::effects::Effects;
use crate::error::AppResult;
use crate::repo::{self, prefetch::PoolImage};
use crate::state::AppState;

/// At most this many entries per node (the contract's bound).
pub const MAX_ENTRIES: usize = 12;
/// App images per compute node.
pub const MAX_APPS: usize = 8;
/// Postgres images per database node.
const MAX_POSTGRES: usize = 3;

/// One `prefetch` entry of a desired state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Prefetch {
    pub image: String,
    /// `postgres` or `app`.
    pub kind: &'static str,
    /// A release has still to start it on this node (from agent 0.6.0 on): it is fetched at once.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub awaited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_pull: Option<Value>,
    /// The deployment whose registry credential pulls it (apps).
    #[serde(skip)]
    pub deployment_id: Option<Uuid>,
}

fn prefetch_pools(pool: Pool) -> bool {
    matches!(pool, Pool::DbFree | Pool::DbPaid | Pool::Compute)
}

/// Pools whose nodes run apps.
fn runs_apps(pool: Pool) -> bool {
    matches!(pool, Pool::System | Pool::Compute)
}

/// The list for `node` of `pool`, most important first: on database pools
/// the configured Postgres image then the others the pool runs; on
/// `compute` the newest image of each app or system workload placed on other
/// nodes, minus what the node runs itself.
pub fn entries(node: Uuid, pool: Pool, postgres_image: Option<&str>, images: &[PoolImage]) -> Vec<Prefetch> {
    let mut out: Vec<Prefetch> = Vec::new();
    let push = |out: &mut Vec<Prefetch>, image: &str, kind: &'static str, deployment_id: Option<Uuid>| {
        if !out.iter().any(|p| p.image == image) {
            out.push(Prefetch { image: image.to_owned(), kind, awaited: false, image_pull: None, deployment_id });
        }
    };
    match pool {
        Pool::DbFree | Pool::DbPaid => {
            if let Some(image) = postgres_image {
                push(&mut out, image, "postgres", None);
            }
            let mut others: Vec<&PoolImage> = images.iter().filter(|i| i.kind == "postgres").collect();
            others.sort_by(|a, b| b.since.cmp(&a.since).then_with(|| a.image.cmp(&b.image)));
            for i in others {
                if out.len() >= MAX_POSTGRES {
                    break;
                }
                push(&mut out, &i.image, "postgres", None);
            }
        }
        Pool::Compute => {
            let mine: Vec<&str> = images.iter().filter(|i| i.node_id == node).map(|i| i.image.as_str()).collect();
            let mut apps: Vec<&PoolImage> = images
                .iter()
                .filter(|i| i.kind == "app" && i.node_id != node && !mine.contains(&i.image.as_str()))
                .collect();
            apps.sort_by(|a, b| b.since.cmp(&a.since).then_with(|| a.image.cmp(&b.image)));
            for i in apps {
                if out.len() >= MAX_APPS {
                    break;
                }
                push(&mut out, &i.image, "app", i.deployment_id);
            }
        }
        _ => {}
    }
    out.truncate(MAX_ENTRIES);
    out
}

/// What changes a node's list: kinds and images in order (credentials are
/// short-lived and minted when the desired state is served). What a release
/// waits for is not among them: with each of its steps the node is sent
/// its desired state anyway.
fn digest(entries: &[Prefetch]) -> String {
    let mut h = Sha256::new();
    for e in entries {
        h.update(e.kind.as_bytes());
        h.update([0]);
        h.update(e.image.as_bytes());
        h.update([0]);
    }
    data_encoding::HEXLOWER.encode(&h.finalize())
}

/// The `prefetch` of a node's desired state, with pull credentials for apps.
pub async fn for_node(state: &AppState, node: Uuid, pool: Pool) -> AppResult<Vec<Prefetch>> {
    if !prefetch_pools(pool) && !runs_apps(pool) {
        return Ok(Vec::new());
    }
    let mut conn = state.db.acquire().await?;
    let mut list: Vec<Prefetch> = Vec::new();
    if runs_apps(pool) {
        // From public registries: a compose file knows no other ones.
        let awaited = repo::prefetch::awaited_on(&mut *conn, node, MAX_ENTRIES).await?.into_iter();
        let entry = |image| Prefetch { image, kind: "app", awaited: true, image_pull: None, deployment_id: None };
        list.extend(awaited.map(entry));
    }
    if prefetch_pools(pool) {
        let images = repo::prefetch::pool_images(&mut conn, pool.as_str()).await?;
        let held = entries(node, pool, state.config.databases.postgres_image.as_deref(), &images);
        let held: Vec<Prefetch> = held.into_iter().filter(|h| list.iter().all(|p| p.image != h.image)).collect();
        list.extend(held);
    }
    list.truncate(MAX_ENTRIES);
    let mut deployments: Vec<Uuid> = list.iter().filter_map(|p| p.deployment_id).collect();
    if deployments.is_empty() {
        conn.done();
        return Ok(list);
    }
    deployments.sort_unstable();
    deployments.dedup();
    let credentials = repo::registry::credentials_of_deployments(&mut *conn, &deployments).await?;
    conn.done();
    let mut specs: Vec<Value> = list.iter().map(|p| json!({ "image": p.image })).collect();
    let mut pairs: Vec<(&mut Value, Uuid)> =
        specs.iter_mut().zip(list.iter()).filter_map(|(spec, p)| p.deployment_id.map(|d| (spec, d))).collect();
    crate::compute::spec::inject(state, &mut pairs, &[], &[], &credentials).await?;
    drop(pairs);
    for (p, spec) in list.iter_mut().zip(specs) {
        p.image_pull = spec.get("image_pull").cloned();
    }
    Ok(list)
}

/// Every minute: re-sends the desired state of nodes whose list changed.
pub async fn maintenance(state: &AppState) {
    if let Err(err) = refresh(state).await {
        tracing::warn!(error = ?err, "image prefetch refresh failed");
    }
}

/// Returns the nodes whose desired state was re-sent.
pub async fn refresh(state: &AppState) -> AppResult<usize> {
    let postgres_image = state.config.databases.postgres_image.as_deref();
    let mut changed: Vec<(Uuid, String)> = Vec::new();
    {
        let mut conn = state.db.acquire().await?;
        for pool in [Pool::DbFree, Pool::DbPaid, Pool::Compute] {
            let nodes = repo::prefetch::pool_nodes(&mut conn, pool.as_str()).await?;
            if nodes.is_empty() {
                continue;
            }
            let images = repo::prefetch::pool_images(&mut conn, pool.as_str()).await?;
            for (node, sent) in nodes {
                let d = digest(&entries(node, pool, postgres_image, &images));
                if sent.as_deref() != Some(d.as_str()) {
                    changed.push((node, d));
                }
            }
        }
        conn.done();
    }
    if changed.is_empty() {
        return Ok(0);
    }
    let (ids, digests): (Vec<Uuid>, Vec<String>) = changed.into_iter().unzip();
    let mut tx = state.db.begin().await?;
    repo::fleet::lock_nodes(&mut tx, &ids).await?;
    repo::prefetch::set_digests(&mut tx, &ids, &digests).await?;
    let bumped = repo::fleet::bump_generations(&mut tx, &ids, false).await?;
    let n = bumped.len();
    Effects { bumped, ..Effects::default() }.commit(state, tx).await?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;

    use super::*;

    fn img(node: u128, image: &str, kind: &str, age_s: i64) -> PoolImage {
        PoolImage {
            node_id: Uuid::from_u128(node),
            image: image.to_owned(),
            kind: kind.to_owned(),
            deployment_id: (kind == "app").then(|| Uuid::from_u128(100 + node)),
            since: OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(10_000 - age_s),
        }
    }

    #[test]
    fn lists_by_pool() {
        let me = Uuid::from_u128(1);
        let pg = [img(2, "pg:18.6", "postgres", 50), img(1, "pg:18.7", "postgres", 10)];
        let list = entries(me, Pool::DbPaid, Some("pg:18.7"), &pg);
        let names: Vec<&str> = list.iter().map(|p| p.image.as_str()).collect();
        assert_eq!(names, ["pg:18.7", "pg:18.6"], "configured first, then the pool's");
        assert!(list.iter().all(|p| p.kind == "postgres"));

        let mut apps: Vec<PoolImage> = (0..12).map(|k| img(2, &format!("app{k}:1"), "app", k)).collect();
        apps.push(img(1, "mine:1", "app", 0));
        apps.push(img(3, "mine:1", "app", 0));
        let list = entries(me, Pool::Compute, Some("pg:18.7"), &apps);
        assert_eq!(list.len(), MAX_APPS);
        assert_eq!(list[0].image, "app0:1", "newest first");
        assert!(list.iter().all(|p| p.image != "mine:1" && p.kind == "app"), "not what the node runs");
        assert_eq!(list[0].deployment_id, Some(Uuid::from_u128(102)));
        assert!(entries(me, Pool::Edge, Some("pg:18.7"), &pg).is_empty());

        let a = digest(&entries(me, Pool::DbPaid, Some("pg:18.7"), &pg));
        let b = digest(&entries(me, Pool::DbPaid, Some("pg:18.8"), &pg));
        assert_ne!(a, b);
    }
}
