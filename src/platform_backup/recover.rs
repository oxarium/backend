//! `oxarium-backend recover --backup-time <RFC 3339> [--registry-was <host>]` (self-host.md "Getting
//! a server back", step 3): after `pg_restore` of a platform backup and before the backend's first
//! start, in one transaction:
//!
//! - nothing of the old server's sign-ins stays: the rows of every left-out table go (they are
//!   not in a backup; this makes sure), and an import that still looked at its source says that it does no more;
//! - every node that is not removed is removed (the old server's: its certificate is refused, it
//!   leaves the peer lists); its app instances are replaced by the controllers;
//! - every database on such a node waits for a restore with `reason: node_lost` (the controller
//!   restores Workspace DBs first, one at a time, once a node has joined);
//! - a service whose image was in the server's own registry says `image_lost` and starts
//!   nothing until a deployment (`--registry-was`: that registry's host, when the names of the
//!   restored server are others because they are made of its address);
//! - an app from a compose file whose disks were on the old server says `disk_lost` and starts nothing
//!   until a deployment as well: they are not in the backup, and with empty ones it would be a new app
//!   that belongs to whoever opens it first;
//! - apps get the address of the sign-in pages under the names this server has now;
//! - an operation under way at backup time (a move, a resize, a restore) ends with an audit line
//!   and its database is queued like the others; a restore into a new database starts again;
//!   a database whose deletion was under way goes on being deleted;
//! - a database without a whole base backup in the bucket is `failed` with `no_backup` (and a
//!   sentence that says why) instead of being queued: the queue takes one at a time;
//! - the epoch becomes the higher of this one and the bucket's, plus one, with a new random restore id (a
//!   superseded mark of the backup goes), audit `platform.recovered`.
//!
//! The bucket is read before anything changes: its `platform/owner.json` and every database's
//! base backups. A bucket that is configured but cannot be read refuses the recover (its
//! databases could not come back either). Then `platform/owner.json` gets the new epoch and
//! restore id: the old server, or another restore of the same backup, stops its backups and its
//! databases' archiving within 10 minutes. If that write fails, the first timer run writes it.

use std::collections::HashSet;

use bytes::Bytes;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::run::{OWNER, Owner, owner_verdict};
use super::tables;
use crate::config::Config;
use crate::crypto::Keyring;
use crate::db::controller::{KEEP_VOLUME_H, NODE_LOST, UNARCHIVE};
use crate::db::s3::S3Client;
use crate::db::{spec, window};
use crate::domain::NodeStatus;
use crate::pool::Db;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;

/// The status message of a service whose image is gone with the server's own registry.
pub const IMAGE_LOST: &str = "image_lost";
/// The status message of a database that no backup in the bucket can bring back.
pub const NO_BACKUP: &str = "no_backup";
/// Pages of 1 000 keys listed per database for its base backups.
const LIST_PAGES: usize = 10;

#[derive(Debug)]
pub struct Recovered {
    pub epoch: i64,
    /// Removed nodes' hostnames.
    pub nodes: Vec<String>,
    /// Databases that wait for a restore (refs, in the restore order).
    pub databases: Vec<String>,
    /// Databases without a backup in the bucket (refs).
    pub no_backup: Vec<String>,
    /// Operations that were under way and ended (refs).
    pub ended: Vec<String>,
    /// Services (in environments) that wait for a deployment.
    pub image_lost: u64,
    /// Environments whose app waits for one because its disks were on the old server.
    pub disk_lost: usize,
    /// This backup was recovered before: nothing changed.
    pub again: bool,
    /// `platform/owner.json` could not be written (the timer will).
    pub owner_error: Option<String>,
}

fn database(e: impl std::fmt::Display) -> String {
    format!("database: {e}")
}

fn bucket(e: impl std::fmt::Display) -> String {
    format!("bucket: {e} (nothing changed)")
}

/// What the bucket says before anything changes.
struct Bucket {
    s3: S3Client,
    owner: Option<Owner>,
    /// Databases with at least one whole base backup.
    backed_up: HashSet<Uuid>,
}

async fn read_bucket(config: &Config, db: &Db) -> Result<Option<Bucket>, String> {
    let Some(storage) = &config.databases.backup else { return Ok(None) };
    let s3 = S3Client::new(storage, crate::fleet::tls::provider()).map_err(bucket)?;
    let owner = match s3.get(OWNER).await.map_err(bucket)? {
        Some(bytes) => Some(
            serde_json::from_slice::<Owner>(&bytes)
                .map_err(|_| "platform/owner.json in the bucket cannot be read (nothing changed)".to_owned())?,
        ),
        None => None,
    };
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT d.id FROM databases d WHERE d.status <> 'deleting' AND EXISTS ( \
           SELECT 1 FROM instances i JOIN nodes n ON n.id = i.node_id \
            WHERE n.status <> 'removed' AND i.id IN (d.instance_id, d.target_instance_id))",
    )
    .fetch_all(db)
    .await
    .map_err(database)?;
    let mut backed_up = HashSet::new();
    for id in ids {
        // WAL-G writes a base backup's sentinel last: without it the backup is not whole.
        let keys =
            s3.list_keys(&format!("{}basebackups_005/", spec::backup_prefix(id)), LIST_PAGES).await.map_err(bucket)?;
        if keys.iter().any(|k| k.ends_with("_backup_stop_sentinel.json")) {
            backed_up.insert(id);
        }
    }
    Ok(Some(Bucket { s3, owner, backed_up }))
}

pub async fn recover(
    config: &Config,
    db: &Db,
    backup_time: OffsetDateTime,
    registry_was: Option<&str>,
) -> Result<Recovered, String> {
    let bucket = read_bucket(config, db).await?;
    let mut tx = db.begin().await.map_err(database)?;
    let (installation, epoch, restore_id, recovered_from): (Uuid, i64, Option<Uuid>, Option<OffsetDateTime>) =
        sqlx::query_as("SELECT id, epoch, restore_id, recovered_from FROM platform_installation FOR UPDATE")
            .fetch_one(&mut *tx)
            .await
            .map_err(database)?;
    let theirs = bucket.as_ref().and_then(|b| b.owner.as_ref());
    if let Some(theirs) = theirs.filter(|t| t.installation != installation) {
        return Err(format!(
            "the bucket holds backups of another installation ({}), not of this backup's ({installation}): \
             nothing changed. Use the bucket (or BACKUP_S3_PREFIX) this backup came from",
            theirs.installation
        ));
    }
    if recovered_from == Some(backup_time) {
        tx.rollback().await.map_err(database)?;
        let ours = Owner { installation, epoch, restore_id };
        // Written again only while no later restore has written its own.
        let owner_error = match &bucket {
            Some(b) => {
                let found = theirs.map(|t| serde_json::to_vec(t).unwrap_or_default());
                match owner_verdict(&ours, found.as_deref()) {
                    Ok(true) => b.s3.put(OWNER, Bytes::from(ours.record())).await.err().map(|e| format!("bucket: {e}")),
                    Ok(false) => None,
                    Err(stopped) => Some(stopped.message),
                }
            }
            None => None,
        };
        return Ok(Recovered {
            epoch,
            nodes: Vec::new(),
            databases: Vec::new(),
            no_backup: Vec::new(),
            ended: Vec::new(),
            image_lost: 0,
            disk_lost: 0,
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
    repo::imports::follows_lost(&mut *tx).await.map_err(database)?;

    let ctx = AuditCtx::system();
    let nodes: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, hostname FROM nodes WHERE status <> 'removed' ORDER BY id FOR UPDATE")
            .fetch_all(&mut *tx)
            .await
            .map_err(database)?;
    let lost: Vec<Uuid> = nodes.iter().map(|(id, _)| *id).collect();
    // Every database with an instance there, serving or the target of an operation, in the
    // node-loss restore order (paid first, then free, in each the workspace databases, then the oldest).
    let on_lost: Vec<Uuid> = sqlx::query_scalar(
        "SELECT d.id FROM databases d WHERE d.status <> 'deleting' AND EXISTS ( \
           SELECT 1 FROM instances i WHERE i.node_id = ANY($1) AND i.id IN (d.instance_id, d.target_instance_id)) \
          ORDER BY (d.tier = 'paid') DESC, (d.kind = 'workspace') DESC, d.created_at, d.id",
    )
    .bind(&lost)
    .fetch_all(&mut *tx)
    .await
    .map_err(database)?;
    let (mut databases, mut no_backup, mut ended) = (Vec::new(), Vec::new(), Vec::new());
    for id in on_lost {
        let Some(row) = repo::databases::lock_one(&mut tx, id).await.map_err(database)? else { continue };
        if row.status == "deleting" {
            continue;
        }
        let planned = window::planned(&row);
        if row.op.is_some() || planned.as_ref().is_some_and(|p| p.started) {
            let params = row.op_params.clone().unwrap_or(Value::Null);
            let reason = params.get("reason").and_then(Value::as_str);
            audit_db(
                &mut tx,
                &ctx,
                &row,
                "database.operation_ended",
                json!({ "op": row.op, "reason": reason, "target": params.get("target"),
                        "maintenance": planned.as_ref().map(|p| p.kind.as_str()), "cause": "platform.recovered" }),
            )
            .await?;
            ended.push(row.db_ref.clone());
            if let Some(target) = row.target_instance_id {
                repo::databases::remove_instance(&mut tx, target, KEEP_VOLUME_H).await.map_err(database)?;
            }
            repo::databases::set_maintenance(&mut *tx, id, None).await.map_err(database)?;
            if row.instance_id.is_none() && row.op.as_deref() == Some("restore") {
                // A restore into a new database: it starts again from its source's backups.
                sqlx::query(
                    "UPDATE databases SET target_instance_id = NULL, op_started_at = now(), updated_at = now() \
                     WHERE id = $1",
                )
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(database)?;
                continue;
            }
            if reason == Some(UNARCHIVE) {
                // Still archived: its backups are untouched; it comes back on the next visit.
                repo::databases::set_instances(&mut *tx, id, None, None).await.map_err(database)?;
                repo::databases::set_op(&mut *tx, id, "archived", None, None).await.map_err(database)?;
                continue;
            }
            crate::db::controller::revert_sizing(&mut tx, id, &params).await.map_err(|e| format!("{e:?}"))?;
            repo::databases::set_instances(&mut *tx, id, row.instance_id, None).await.map_err(database)?;
            repo::databases::set_op(&mut *tx, id, "failed", None, None).await.map_err(database)?;
            repo::databases::set_message(&mut *tx, id, Some("node_down")).await.map_err(database)?;
        }
        if row.instance_id.is_none() {
            continue;
        }
        if bucket.as_ref().is_some_and(|b| b.backed_up.contains(&id)) {
            let Some(row) = repo::databases::lock_one(&mut tx, id).await.map_err(database)? else { continue };
            window::schedule(&mut tx, &row, window::Kind::Move, NODE_LOST, true, &ctx)
                .await
                .map_err(|e| format!("database {}: {e:?}", row.db_ref))?;
            databases.push(row.db_ref);
        } else {
            let created = row.created_at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
            let detail = match &bucket {
                Some(_) => format!(
                    "no backup of this database is in the bucket: it was created at {created} and never backed up"
                ),
                None => format!("no bucket was configured: this database (created at {created}) was never backed up"),
            };
            repo::databases::set_status(&mut *tx, id, "failed", Some(NO_BACKUP)).await.map_err(database)?;
            repo::databases::set_maintenance(&mut *tx, id, None).await.map_err(database)?;
            audit_db(&mut tx, &ctx, &row, "database.failed", json!({ "status_message": NO_BACKUP, "detail": detail }))
                .await?;
            no_backup.push(row.db_ref);
        }
    }
    let mut disk_lost: HashSet<Uuid> = HashSet::new();
    for (node_id, hostname) in &nodes {
        repo::fleet::set_status(&mut tx, *node_id, NodeStatus::Removed).await.map_err(database)?;
        disk_lost.extend(repo::apps::forget_node(&mut tx, *node_id).await.map_err(database)?);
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

    let registries: Vec<String> = config
        .compute
        .registry_host
        .as_deref()
        .into_iter()
        .chain(registry_was)
        .map(|host| format!("{host}/"))
        .collect();
    let image_lost = sqlx::query(
        "UPDATE service_runtimes SET status_message = $2, updated_at = now() \
         WHERE EXISTS (SELECT 1 FROM unnest($1::text[]) AS registry WHERE starts_with(image, registry))",
    )
    .bind(&registries)
    .bind(IMAGE_LOST)
    .execute(&mut *tx)
    .await
    .map_err(database)?
    .rows_affected();

    let keyring = Keyring::new(&config.encryption_key, &config.previous_encryption_keys);
    let sign_in_renamed = crate::names::recovered(&mut tx, config, &keyring)
        .await
        .map_err(|e| format!("the names of this server in the backup's data: {e:?} (nothing changed)"))?;

    // Above the bucket's too: another restore of this backup that already wrote its record loses.
    let next = epoch.max(theirs.map_or(0, |t| t.epoch)) + 1;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|e| format!("OS randomness unavailable: {e}"))?;
    let restore_id = uuid::Builder::from_random_bytes(random).into_uuid();
    sqlx::query(
        "UPDATE platform_installation SET epoch = $1, restore_id = $2, recovered_at = now(), recovered_from = $3, \
                superseded_at = NULL, superseded_epoch = NULL",
    )
    .bind(next)
    .bind(restore_id)
    .bind(backup_time)
    .execute(&mut *tx)
    .await
    .map_err(database)?;
    repo::audit::insert(
        &mut *tx,
        &ctx.event(None, "platform.recovered").meta(json!({
            "backup_time": backup_time.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
            "epoch": next,
            "nodes_removed": nodes.iter().map(|(_, h)| h).collect::<Vec<_>>(),
            "databases": databases.len(),
            "no_backup": no_backup,
            "operations_ended": ended,
            "image_lost": image_lost,
            "disk_lost": disk_lost.len(),
            "sign_in_renamed": sign_in_renamed,
        })),
    )
    .await
    .map_err(database)?;
    repo::fleet::notify_scheduler(&mut tx).await.map_err(database)?;
    tx.commit().await.map_err(database)?;

    let owner = Owner { installation, epoch: next, restore_id: Some(restore_id) };
    let owner_error = match &bucket {
        Some(b) => b.s3.put(OWNER, Bytes::from(owner.record())).await.err().map(|e| format!("bucket: {e}")),
        None => None,
    };
    Ok(Recovered {
        epoch: next,
        nodes: nodes.into_iter().map(|(_, h)| h).collect(),
        databases,
        no_backup,
        ended,
        image_lost,
        disk_lost: disk_lost.len(),
        again: false,
        owner_error,
    })
}

async fn audit_db(
    conn: &mut sqlx::PgConnection,
    ctx: &AuditCtx,
    row: &repo::databases::DatabaseRow,
    action: &'static str,
    meta: Value,
) -> Result<(), String> {
    let mut event = ctx.event(row.workspace_id, action).resource(Resource::new("database", row.id, &row.db_ref));
    if let Some(project) = row.project_id {
        event = event.project(project);
    }
    repo::audit::insert(&mut *conn, &event.meta(meta)).await.map_err(database)
}
