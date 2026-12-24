//! `oxarium-backend recover --backup-time <RFC 3339>` (self-host.md "Getting a server back", step
//! 3): after `pg_restore` of a platform backup and before the backend's first start, in one
//! transaction:
//!
//! - nothing of the old server's sign-ins stays: the rows of every left-out table go (they are
//!   not in a backup; this makes sure);
//! - every node that is not removed is removed (the old server's: its certificate is refused, it
//!   leaves the peer lists); its app instances are replaced by the controllers;
//! - every database on such a node waits for a restore with `reason: node_lost` (the controller
//!   restores Workspace DBs first, one at a time, once a node has joined);
//! - a service whose image was in the server's own registry says `image_lost` and starts
//!   nothing until a deployment;
//! - the epoch goes up (and a superseded mark of the backup goes), audit `platform.recovered`.
//!
//! Then `platform/owner.json` gets the new epoch: the old server, should it still run, stops its
//! backups and its databases' archiving within 10 minutes. If that write fails, the first timer
//! run writes it (this epoch is higher than the bucket's).

use bytes::Bytes;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::run::{OWNER, Owner};
use super::tables;
use crate::config::Config;
use crate::db::controller::NODE_LOST;
use crate::db::s3::S3Client;
use crate::db::window;
use crate::domain::NodeStatus;
use crate::pool::Db;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;

/// The status message of a service whose image is gone with the server's own registry.
pub const IMAGE_LOST: &str = "image_lost";

#[derive(Debug)]
pub struct Recovered {
    pub epoch: i64,
    /// Removed nodes' hostnames.
    pub nodes: Vec<String>,
    /// Databases that wait for a restore.
    pub databases: Vec<String>,
    /// Services (in environments) that wait for a deployment.
    pub image_lost: u64,
    /// This backup was recovered before: nothing changed.
    pub again: bool,
    /// `platform/owner.json` could not be written (the timer will).
    pub owner_error: Option<String>,
}

fn database(e: impl std::fmt::Display) -> String {
    format!("database: {e}")
}

pub async fn recover(config: &Config, db: &Db, backup_time: OffsetDateTime) -> Result<Recovered, String> {
    let mut tx = db.begin().await.map_err(database)?;
    let (installation, epoch, recovered_from): (Uuid, i64, Option<OffsetDateTime>) =
        sqlx::query_as("SELECT id, epoch, recovered_from FROM platform_installation FOR UPDATE")
            .fetch_one(&mut *tx)
            .await
            .map_err(database)?;
    if recovered_from == Some(backup_time) {
        tx.rollback().await.map_err(database)?;
        let owner_error = write_owner(config, &Owner { installation, epoch }).await.err();
        return Ok(Recovered {
            epoch,
            nodes: Vec::new(),
            databases: Vec::new(),
            image_lost: 0,
            again: true,
            owner_error,
        });
    }
    for (table, _) in tables::LEFT_OUT {
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM public.{table}")))
            .execute(&mut *tx)
            .await
            .map_err(database)?;
    }

    let ctx = AuditCtx::system();
    let nodes: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, hostname FROM nodes WHERE status <> 'removed' ORDER BY id FOR UPDATE")
            .fetch_all(&mut *tx)
            .await
            .map_err(database)?;
    let mut databases = Vec::new();
    for (node_id, hostname) in &nodes {
        for (id, db_ref, _) in repo::databases::on_node_for_restore(&mut *tx, *node_id).await.map_err(database)? {
            let Some(row) = repo::databases::lock_one(&mut tx, id).await.map_err(database)? else { continue };
            if row.op.is_some() || window::planned(&row).is_some_and(|p| p.started) {
                continue;
            }
            window::schedule(&mut tx, &row, window::Kind::Move, NODE_LOST, true, &ctx)
                .await
                .map_err(|e| format!("database {db_ref}: {e:?}"))?;
            databases.push(db_ref);
        }
        repo::fleet::set_status(&mut tx, *node_id, NodeStatus::Removed).await.map_err(database)?;
        sqlx::query(
            "UPDATE operations SET state = 'failed', message = 'node removed', updated_at = now(), \
                    completed_at = now() WHERE node_id = $1 AND state IN ('pending', 'running')",
        )
        .bind(node_id)
        .execute(&mut *tx)
        .await
        .map_err(database)?;
        repo::audit::insert(
            &mut *tx,
            &ctx.event(None, "node.removed")
                .resource(Resource::new("node", *node_id, hostname))
                .meta(json!({ "reason": "platform.recovered" })),
        )
        .await
        .map_err(database)?;
    }

    let image_lost = match &config.compute.registry_host {
        Some(host) => sqlx::query(
            "UPDATE service_runtimes SET status_message = $2, updated_at = now() WHERE starts_with(image, $1)",
        )
        .bind(format!("{host}/"))
        .bind(IMAGE_LOST)
        .execute(&mut *tx)
        .await
        .map_err(database)?
        .rows_affected(),
        None => 0,
    };

    let epoch: i64 = sqlx::query_scalar(
        "UPDATE platform_installation SET epoch = epoch + 1, recovered_at = now(), recovered_from = $1, \
                superseded_at = NULL, superseded_epoch = NULL RETURNING epoch",
    )
    .bind(backup_time)
    .fetch_one(&mut *tx)
    .await
    .map_err(database)?;
    repo::audit::insert(
        &mut *tx,
        &ctx.event(None, "platform.recovered").meta(json!({
            "backup_time": backup_time.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
            "epoch": epoch,
            "nodes_removed": nodes.iter().map(|(_, h)| h).collect::<Vec<_>>(),
            "databases": databases.len(),
            "image_lost": image_lost,
        })),
    )
    .await
    .map_err(database)?;
    repo::fleet::notify_scheduler(&mut tx).await.map_err(database)?;
    tx.commit().await.map_err(database)?;

    let owner_error = write_owner(config, &Owner { installation, epoch }).await.err();
    Ok(Recovered {
        epoch,
        nodes: nodes.into_iter().map(|(_, h)| h).collect(),
        databases,
        image_lost,
        again: false,
        owner_error,
    })
}

/// `platform/owner.json` with this epoch (nothing without a bucket).
async fn write_owner(config: &Config, owner: &Owner) -> Result<(), String> {
    let Some(storage) = &config.databases.backup else { return Ok(()) };
    let s3 = S3Client::new(storage, crate::fleet::tls::provider()).map_err(|e| format!("bucket: {e}"))?;
    s3.put(OWNER, Bytes::from(owner.record())).await.map_err(|e| format!("bucket: {e}"))
}
