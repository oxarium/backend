//! Backup downloads (database.md "Retention by plan", fleet-protocol.md
//! "Backup download"): a `pg_dump -Fc` of one backup, made by a throwaway
//! restore that the agent dumps and uploads to a presigned URL. The dump is
//! kept [`KEEP`], then deleted. Placing and finishing the copies runs inside
//! the controller pass, like restore verification.

use serde::Serialize;
use serde_json::Value;
use sqlx::{Acquire, FromRow, PgConnection, PgExecutor};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::controller::{Capacity, Effects, create_instance};
use super::{s3, spec};
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::state::AppState;

/// How long a ready dump is kept (an export's: [`EXPORT_KEEP`]).
pub const KEEP: Duration = Duration::hours(24);
/// How long an export's dump is kept: as long as its links last (leaving.md "Data export").
pub const EXPORT_KEEP: Duration = Duration::days(7);
/// How long a download link is valid.
pub const LINK: Duration = Duration::hours(1);
/// A copy that has not reported by then failed (the upload URL's validity too).
const TIMEOUT: Duration = Duration::hours(6);
/// Downloads a database may ask for in a day.
pub const PER_DAY: i64 = 3;
/// What an agent without downloads answers (fleet-protocol).
const OLD_AGENT: &str = "init.mode must be new, restore or verify";
const ERROR_MAX: usize = 500;
/// Expired dumps deleted per pass.
const EXPIRE_PER_PASS: i64 = 20;

#[derive(Clone, Debug, FromRow)]
pub struct DownloadRow {
    pub id: Uuid,
    pub database_id: Uuid,
    pub backup: String,
    pub status: String,
    pub instance_id: Option<Uuid>,
    pub node_id: Option<Uuid>,
    pub object_key: String,
    pub size_bytes: Option<i64>,
    pub error: Option<String>,
    pub requested_at: OffsetDateTime,
    pub ready_at: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
}

/// `BackupDownload` (openapi).
#[derive(Debug, Serialize)]
pub struct Download {
    pub id: Uuid,
    pub database_id: Uuid,
    pub backup: String,
    pub status: String,
    pub size_bytes: Option<i64>,
    pub url: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub url_expires_at: Option<OffsetDateTime>,
    pub error: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub requested_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub ready_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

/// The view; `link` (the GET of one download) signs a URL for a ready one.
pub fn view(state: &AppState, row: &DownloadRow, link: bool) -> AppResult<Download> {
    let mut url = None;
    let mut url_expires_at = None;
    if link && row.status == "ready" {
        let storage = state.config.databases.backup.as_ref().ok_or_else(AppError::not_found)?;
        let client = s3::S3Client::new(storage, state.fleet.provider.clone()).map_err(AppError::internal)?;
        let valid = std::time::Duration::from_secs(LINK.whole_seconds().unsigned_abs());
        url = Some(client.presign_get(&row.object_key, valid).to_string());
        url_expires_at = Some(OffsetDateTime::now_utc() + LINK);
    }
    Ok(Download {
        id: row.id,
        database_id: row.database_id,
        backup: row.backup.clone(),
        status: row.status.clone(),
        size_bytes: row.size_bytes,
        url,
        url_expires_at,
        error: row.error.clone(),
        requested_at: row.requested_at,
        ready_at: row.ready_at,
        expires_at: row.expires_at,
    })
}

/// The object key of a download's dump (outside the database's WAL-G prefix,
/// so backup retention never touches it).
pub fn object_key(database_id: Uuid, id: Uuid) -> String {
    format!("dumps/{database_id}/{id}.dump")
}

macro_rules! columns {
    () => {
        "id, database_id, backup, status, instance_id, node_id, object_key, size_bytes, error, \
         requested_at, ready_at, expires_at"
    };
}

pub async fn insert(
    db: impl PgExecutor<'_>,
    id: Uuid,
    database_id: Uuid,
    backup: &str,
    requested_by: &str,
) -> Result<Option<DownloadRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO backup_downloads (id, database_id, backup, object_key, requested_by) \
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(database_id)
    .bind(backup)
    .bind(object_key(database_id, id))
    .bind(requested_by)
    .fetch_optional(db)
    .await
}

/// Downloads asked for in the last day, and whether one is preparing.
/// A dump for a workspace export: kept [`EXPORT_KEEP`], not one of the database's daily
/// downloads. `None` when one of the database is already being prepared.
pub async fn insert_for_export(
    db: impl PgExecutor<'_>,
    id: Uuid,
    database_id: Uuid,
    backup: &str,
    export_id: Uuid,
) -> Result<Option<DownloadRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO backup_downloads (id, database_id, backup, object_key, requested_by, keep, export_id) \
         VALUES ($1, $2, $3, $4, 'export', $5, $6) ON CONFLICT DO NOTHING RETURNING ",
        columns!()
    ))
    .bind(id)
    .bind(database_id)
    .bind(backup)
    .bind(object_key(database_id, id))
    .bind(EXPORT_KEEP)
    .bind(export_id)
    .fetch_optional(db)
    .await
}

pub async fn recent(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<(i64, bool), sqlx::Error> {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE requested_at > now() - interval '1 day' AND export_id IS NULL), \
                coalesce(bool_or(status = 'preparing'), false) \
           FROM backup_downloads WHERE database_id = $1",
    )
    .bind(database_id)
    .fetch_one(db)
    .await
}

pub async fn get(db: impl PgExecutor<'_>, database_id: Uuid, id: Uuid) -> Result<Option<DownloadRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", columns!(), " FROM backup_downloads WHERE id = $1 AND database_id = $2"))
        .bind(id)
        .bind(database_id)
        .fetch_optional(db)
        .await
}

pub async fn list(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<Vec<DownloadRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM backup_downloads WHERE database_id = $1 ORDER BY requested_at DESC, id DESC LIMIT 20"
    ))
    .bind(database_id)
    .fetch_all(db)
    .await
}

/// A preparing download and its copy.
#[derive(Debug, FromRow)]
struct Open {
    id: Uuid,
    database_id: Uuid,
    backup: String,
    object_key: String,
    instance_id: Option<Uuid>,
    node_id: Option<Uuid>,
    requested_at: OffsetDateTime,
    instance_gone: bool,
    instance_failed: bool,
    instance_message: Option<String>,
    /// The agent's `dump` block.
    block: Option<Value>,
}

async fn open(conn: &mut PgConnection) -> Result<Vec<Open>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.database_id, d.backup, d.object_key, d.instance_id, d.node_id, d.requested_at, \
                (d.instance_id IS NOT NULL AND i.id IS NULL) AS instance_gone, \
                coalesce(i.state = 'failed' AND i.state_generation = i.generation, false) AS instance_failed, \
                i.message AS instance_message, i.postgres->'dump' AS block \
           FROM backup_downloads d LEFT JOIN instances i ON i.id = d.instance_id \
          WHERE d.status = 'preparing' ORDER BY d.requested_at, d.id",
    )
    .fetch_all(conn)
    .await
}

/// Places waiting copies (one per node at a time, besides verifications),
/// ends the finished ones and deletes expired dumps.
pub(super) async fn run_pass(
    conn: &mut PgConnection,
    state: &AppState,
    cap: &mut Capacity,
    effects: &mut Effects,
) -> AppResult<bool> {
    let Some(storage) = state.config.databases.backup.as_ref() else { return Ok(false) };
    let open = open(&mut *conn).await?;
    let mut busy: Vec<Uuid> =
        open.iter().filter(|d| d.instance_id.is_some() && !d.instance_gone).filter_map(|d| d.node_id).collect();
    for d in &open {
        let mut tx = conn.begin().await?;
        match step(&mut tx, state, storage, cap, d, &mut busy).await {
            Ok(fx) => {
                tx.commit().await?;
                effects.merge(fx);
            }
            Err(err) => {
                drop(tx);
                tracing::warn!(database_id = %d.database_id, error = ?err, "backup download step failed");
            }
        }
    }
    expire(conn, state, storage).await;
    Ok(false)
}

async fn step(
    conn: &mut PgConnection,
    state: &AppState,
    storage: &crate::config::BackupStorage,
    cap: &mut Capacity,
    d: &Open,
    busy: &mut Vec<Uuid>,
) -> AppResult<Effects> {
    let mut fx = Effects::default();
    let Some(row) = repo::databases::lock_one(conn, d.database_id).await? else { return Ok(fx) };
    if let Some(ended) = outcome(d, OffsetDateTime::now_utc()) {
        if let (Some(instance), Some(node), false) = (d.instance_id, d.node_id, d.instance_gone) {
            repo::fleet::lock_nodes(conn, &[node]).await?;
            repo::databases::remove_instance(conn, instance, 0).await?;
            fx.bumped = repo::fleet::bump_generations(conn, &[node], false).await?;
            busy.retain(|n| *n != node);
        }
        match ended {
            Ok(size) => {
                sqlx::query(
                    "UPDATE backup_downloads SET status = 'ready', size_bytes = $2, ready_at = now(), \
                            expires_at = now() + keep WHERE id = $1 AND status = 'preparing'",
                )
                .bind(d.id)
                .bind(size)
                .execute(&mut *conn)
                .await?;
            }
            Err(error) => {
                sqlx::query(
                    "UPDATE backup_downloads SET status = 'failed', error = $2 WHERE id = $1 AND status = 'preparing'",
                )
                .bind(d.id)
                .bind(&error)
                .execute(&mut *conn)
                .await?;
            }
        }
        tracing::info!(database_id = %row.id, download_id = %d.id, "backup download ended");
        return Ok(fx);
    }
    if d.instance_id.is_some() {
        return Ok(fx);
    }
    let mut exclude = busy.clone();
    exclude.extend(cap.other_arch(row.inst_node_id));
    // Another node than the serving one when one fits: no load next to the database.
    let mut elsewhere = exclude.clone();
    elsewhere.extend(row.inst_node_id);
    let node = match cap.place(&row, None, &elsewhere).or_else(|_| cap.place(&row, None, &exclude)) {
        Ok(node) => node,
        Err(reason) => {
            tracing::debug!(database_id = %row.id, reason, "backup download waits for a node");
            return Ok(fx);
        }
    };
    let client = s3::S3Client::new(storage, state.fleet.provider.clone()).map_err(AppError::internal)?;
    let valid = std::time::Duration::from_secs(TIMEOUT.whole_seconds().unsigned_abs());
    let upload_url = client.presign_put(&d.object_key, None, valid).to_string();
    let init = spec::init_dump(spec::key_prefix(Some(storage)), row.id, &d.backup, &upload_url, row.quota_bytes.max(1));
    repo::fleet::lock_nodes(conn, &[node]).await?;
    let instance = create_instance(conn, state, &row, node, init).await?;
    sqlx::query("UPDATE backup_downloads SET instance_id = $2, node_id = $3 WHERE id = $1")
        .bind(d.id)
        .bind(instance)
        .bind(node)
        .execute(&mut *conn)
        .await?;
    fx.bumped = repo::fleet::bump_generations(conn, &[node], false).await?;
    busy.push(node);
    Ok(fx)
}

/// How a preparing download ended: its size, or why it failed.
fn outcome(d: &Open, now: OffsetDateTime) -> Option<Result<Option<i64>, String>> {
    if let Some(block) = &d.block {
        let size = block.get("size_bytes").and_then(Value::as_i64);
        if block.get("result").and_then(Value::as_str) == Some("passed") {
            return Some(Ok(size));
        }
        let error = block.get("error").and_then(Value::as_str).unwrap_or("the dump failed");
        return Some(Err(cut(error, ERROR_MAX)));
    }
    if d.instance_gone {
        return Some(Err("the copy was removed before it reported".into()));
    }
    if d.instance_failed {
        let message = d.instance_message.clone().unwrap_or_default();
        if message.contains(OLD_AGENT) {
            return Some(Err("the node's agent does not support backup downloads".into()));
        }
        // The restore failed: the agent's own words stay with operators.
        tracing::info!(download_id = %d.id, backup = %d.backup, message = %cut(&message, ERROR_MAX), "backup download copy failed");
        return Some(Err("the backup could not be restored".into()));
    }
    if d.requested_at + TIMEOUT < now {
        let error = if d.instance_id.is_some() { "timed out" } else { "no node had room within 6 hours" };
        return Some(Err(error.into()));
    }
    None
}

/// Deletes dumps past their time (`expired`); a storage error is retried next pass.
async fn expire(conn: &mut PgConnection, state: &AppState, storage: &crate::config::BackupStorage) {
    let due: Vec<(Uuid, String)> = match sqlx::query_as(
        "SELECT id, object_key FROM backup_downloads WHERE status = 'ready' AND expires_at <= now() \
          ORDER BY expires_at LIMIT $1",
    )
    .bind(EXPIRE_PER_PASS)
    .fetch_all(&mut *conn)
    .await
    {
        Ok(due) => due,
        Err(err) => {
            tracing::warn!(error = %err, "listing expired backup downloads failed");
            return;
        }
    };
    if due.is_empty() {
        return;
    }
    let client = match s3::S3Client::new(storage, state.fleet.provider.clone()) {
        Ok(client) => client,
        Err(err) => {
            tracing::warn!(error = %err, "backup storage client");
            return;
        }
    };
    let keys: Vec<String> = due.iter().map(|(_, k)| k.clone()).collect();
    if let Err(err) = client.delete_keys(&keys).await {
        tracing::warn!(error = %err, "deleting expired backup downloads failed; retrying");
        return;
    }
    let ids: Vec<Uuid> = due.iter().map(|(id, _)| *id).collect();
    if let Err(err) =
        sqlx::query("UPDATE backup_downloads SET status = 'expired' WHERE id = ANY($1)").bind(&ids).execute(conn).await
    {
        tracing::warn!(error = %err, "marking backup downloads expired failed");
    }
}

fn cut(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn open(block: Option<Value>) -> Open {
        Open {
            id: Uuid::nil(),
            database_id: Uuid::nil(),
            backup: "base_1".into(),
            object_key: object_key(Uuid::nil(), Uuid::nil()),
            instance_id: Some(Uuid::nil()),
            node_id: Some(Uuid::nil()),
            requested_at: OffsetDateTime::now_utc(),
            instance_gone: false,
            instance_failed: false,
            instance_message: None,
            block,
        }
    }

    #[test]
    fn outcomes() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(outcome(&open(None), now), None, "still working");
        assert_eq!(outcome(&open(Some(json!({ "result": "passed", "size_bytes": 7 }))), now), Some(Ok(Some(7))));
        assert_eq!(
            outcome(&open(Some(json!({ "result": "failed", "error": "upload: storage answered HTTP 403" }))), now),
            Some(Err("upload: storage answered HTTP 403".into()))
        );
        let mut failed = open(None);
        failed.instance_failed = true;
        failed.instance_message = Some("restore: /var/lib/x on node-7 failed".into());
        assert_eq!(outcome(&failed, now), Some(Err("the backup could not be restored".into())), "no agent text");
        let mut old = open(None);
        old.instance_failed = true;
        old.instance_message = Some(format!("invalid spec: {OLD_AGENT}"));
        assert!(matches!(outcome(&old, now), Some(Err(e)) if e.contains("does not support")));
        assert!(matches!(outcome(&open(None), now + Duration::hours(7)), Some(Err(e)) if e == "timed out"));
    }
}
