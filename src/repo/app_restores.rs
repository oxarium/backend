//! The SQL of the disks that come back from a backup (contract app-backups.md "Restore"): new ones, which a
//! server fills, and which take the place of the old ones when a deployment starts the app with them.
//!
//! Whoever writes here holds the server of the app, as its reports do.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use super::app_backups::{SavedDisk, Trouble};
use super::apps::VolumeRow;

/// A restore that is on its way, and the end of a deployment that has not become ready.
macro_rules! open {
    () => {
        "('waiting', 'running', 'filled')"
    };
}
macro_rules! gone {
    () => {
        "('failed', 'canceled', 'superseded')"
    };
}

/// A disk that comes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comes {
    /// What it is known by over all versions of the file.
    pub key: String,
    pub name: String,
    /// None: the app had no such disk before the restore that is taken back.
    pub new: Option<Uuid>,
    /// Whose place it has taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old: Option<Uuid>,
}

#[derive(Clone, Debug, FromRow)]
pub struct RestoreRow {
    pub id: Uuid,
    pub environment_id: Uuid,
    /// The server that fills the disks.
    pub node_id: Uuid,
    /// The deployment that starts the app with them.
    pub deployment_id: Uuid,
    /// The one that served when somebody asked.
    pub deployment_before: Option<Uuid>,
    pub set_id: Option<Uuid>,
    /// None: the newest one of the set.
    pub backup_id: Option<Uuid>,
    /// The restore that this one takes back.
    pub undoes: Option<Uuid>,
    /// `waiting`, `running`, `filled`, `done`, `failed`, or `undone`: taken back.
    pub state: String,
    pub disks: Json<Vec<Comes>>,
    /// `<code>: <text>`
    pub error: Option<String>,
    pub finished_at: Option<OffsetDateTime>,
}

impl RestoreRow {
    /// How long it can be taken back: as long as the disks from before it are there.
    pub fn undo_until(&self) -> Option<OffsetDateTime> {
        Some(self.finished_at? + time::Duration::hours(24))
    }

    /// The disks that it has for the app.
    pub fn new_ids(&self) -> Vec<Uuid> {
        self.disks.iter().filter_map(|disk| disk.new).collect()
    }
}

macro_rules! restore_columns {
    () => {
        "r.id, r.environment_id, r.node_id, r.deployment_id, r.deployment_before, r.set_id, r.backup_id, r.undoes, \
         r.state, r.disks, r.error, r.finished_at"
    };
}

macro_rules! restore_select {
    () => {
        concat!("SELECT ", restore_columns!(), " FROM app_restores r ")
    };
}

/// A backup that disks can come from.
#[derive(Clone, Debug, FromRow)]
pub struct Backup {
    pub set_id: Uuid,
    pub state: String,
    /// The version of the app that ran.
    pub deployment_id: Option<Uuid>,
    pub moment: Option<OffsetDateTime>,
    pub disks: Json<Vec<SavedDisk>>,
}

/// One of the backups of an environment, also of a set that nobody writes to any more.
pub async fn backup(db: impl PgExecutor<'_>, environment_id: Uuid, id: Uuid) -> Result<Option<Backup>, sqlx::Error> {
    sqlx::query_as(
        "SELECT b.set_id, b.state, b.deployment_id, b.moment, coalesce(b.disks, '[]') AS disks \
         FROM app_backups b JOIN app_backup_sets s ON s.id = b.set_id WHERE b.id = $1 AND s.environment_id = $2",
    )
    .bind(id)
    .bind(environment_id)
    .fetch_optional(db)
    .await
}

/// Somebody has asked for it.
pub async fn insert(db: impl PgExecutor<'_>, of: &RestoreRow) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO app_restores (id, environment_id, node_id, deployment_id, deployment_before, set_id, backup_id, \
                                   undoes, state, disks) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(of.id)
    .bind(of.environment_id)
    .bind(of.node_id)
    .bind(of.deployment_id)
    .bind(of.deployment_before)
    .bind(of.set_id)
    .bind(of.backup_id)
    .bind(of.undoes)
    .bind(&of.state)
    .bind(&of.disks)
    .execute(db)
    .await
    .map(|_| ())
}

/// New disks for a restore; those with `left_out` are in no backup later, as the ones whose place they take.
/// Until the app runs with them they are as deleted: nobody takes them for its disks, and they go by themselves
/// when nothing comes of it.
pub async fn add_disks(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    of: &RestoreRow,
    left_out: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO service_volumes (id, project_id, environment_id, node_id, key, name, backed_up, deleted_at, \
                                      delete_after) \
         SELECT x.new, $1, $2, $3, x.key, x.name, x.key <> ALL($5), now(), now() + interval '14 days' \
         FROM jsonb_to_recordset($4) AS x(new uuid, key text, name text)",
    )
    .bind(project_id)
    .bind(of.environment_id)
    .bind(of.node_id)
    .bind(&of.disks)
    .bind(left_out)
    .execute(db)
    .await
    .map(|_| ())
}

/// The disks from before a restore stay until it is taken back. `false`: they are not all there any more, or
/// their server has been told to delete them.
pub async fn keep_disks(db: impl PgExecutor<'_>, of: &RestoreRow) -> Result<bool, sqlx::Error> {
    let ids = of.new_ids();
    let kept = sqlx::query(
        "UPDATE service_volumes v SET delete_after = now() + interval '14 days' \
         WHERE v.id = ANY($1) AND v.node_id = $2 AND v.deleted_at IS NOT NULL AND v.lost_at IS NULL \
           AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.volume_id = v.id AND o.kind = 'volume.delete')",
    )
    .bind(&ids)
    .bind(of.node_id)
    .execute(db)
    .await?;
    Ok(kept.rows_affected() == ids.len() as u64)
}

/// The restore that a deployment waits for, or that it has started the app with.
pub async fn of_deployment(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Option<RestoreRow>, sqlx::Error> {
    sqlx::query_as(concat!(restore_select!(), "WHERE r.deployment_id = $1 ORDER BY r.id DESC LIMIT 1"))
        .bind(deployment_id)
        .fetch_optional(db)
        .await
}

/// The disks with these ids, also those that no app has yet.
pub async fn disks(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<Vec<VolumeRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, environment_id, key, name, node_id, bytes_used, lost_at FROM service_volumes WHERE id = ANY($1)",
    )
    .bind(ids)
    .fetch_all(db)
    .await
}

/// The last restore of an environment that somebody can take back: for a day.
pub async fn last(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<RestoreRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        restore_select!(),
        "WHERE r.environment_id = $1 AND r.undoes IS NULL AND r.state = 'done' \
           AND r.finished_at > now() - interval '24 hours' \
           AND NOT EXISTS (SELECT 1 FROM app_restores l WHERE l.environment_id = $1 AND l.id > r.id \
                             AND l.undoes IS NULL AND l.state IN ('done', 'undone')) \
         ORDER BY r.id DESC LIMIT 1"
    ))
    .bind(environment_id)
    .fetch_optional(db)
    .await
}

/// A restore as the API shows it.
#[derive(Clone, Debug, FromRow, Serialize)]
pub struct Shown {
    pub backup_id: Option<Uuid>,
    /// It takes the one before it back.
    pub undo: bool,
    pub state: String,
    /// The deployment that starts the app with the disks.
    pub deployment_id: Uuid,
    /// The names of the disks.
    pub disks: Json<Vec<String>>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// How far the server is, while it fills them.
    pub progress: Option<Value>,
    #[serde(flatten)]
    #[sqlx(rename = "error", try_from = "Option<String>")]
    pub trouble: Trouble,
}

/// The newest restore of an environment. One whose deployment is over has failed, also before anybody has
/// written it down.
pub async fn shown(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<Shown>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT r.backup_id, r.undoes IS NOT NULL AS undo, r.deployment_id, r.created_at, r.finished_at, \
                o.progress, r.error, \
                CASE WHEN r.state IN ",
        open!(),
        " AND d.status IN ",
        gone!(),
        " THEN 'failed' ELSE r.state END AS state, \
                (SELECT coalesce(jsonb_agg(x.disk->'name' ORDER BY x.disk->>'name'), '[]') \
                 FROM jsonb_array_elements(r.disks) AS x(disk)) AS disks \
         FROM app_restores r LEFT JOIN deployments d ON d.id = r.deployment_id \
         LEFT JOIN operations o ON o.id = r.operation_id AND r.state = 'running' \
         WHERE r.environment_id = $1 ORDER BY r.id DESC LIMIT 1"
    ))
    .bind(environment_id)
    .fetch_optional(db)
    .await
}

// ------------------------------------------------------------------ on a server

/// What waits for this server the longest, and a deployment for it.
pub async fn waiting(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Option<RestoreRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        restore_select!(),
        "JOIN deployments d ON d.id = r.deployment_id \
         WHERE r.state = 'waiting' AND r.node_id = $1 AND d.status NOT IN ",
        gone!(),
        " ORDER BY r.id LIMIT 1"
    ))
    .bind(node_id)
    .fetch_optional(db)
    .await
}

/// A server is told to fill its disks.
pub async fn begin(db: impl PgExecutor<'_>, id: Uuid, operation_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_restores SET state = 'running', operation_id = $2, started_at = now() WHERE id = $1")
        .bind(id)
        .bind(operation_id)
        .execute(db)
        .await
        .map(|_| ())
}

/// The restore that an operation does, as long as somebody waits for it.
pub async fn running(db: impl PgExecutor<'_>, operation_id: Uuid) -> Result<Option<RestoreRow>, sqlx::Error> {
    sqlx::query_as(concat!(restore_select!(), "WHERE r.operation_id = $1 AND r.state = 'running'"))
        .bind(operation_id)
        .fetch_optional(db)
        .await
}

/// Its disks are full, and it is the deployment's turn. `backup`: the one that they came from.
pub async fn filled(db: impl PgExecutor<'_>, id: Uuid, backup: Option<Uuid>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_restores SET state = 'filled', backup_id = coalesce($2, backup_id) WHERE id = $1")
        .bind(id)
        .bind(backup)
        .execute(db)
        .await
        .map(|_| ())
}

/// Nothing comes of it, and its new disks go. Those from before another restore are there as long as they would
/// have been.
pub async fn failed(db: impl PgExecutor<'_>, of: &RestoreRow, error: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH it AS (UPDATE app_restores SET state = 'failed', finished_at = now(), error = $2 WHERE id = $1) \
         UPDATE service_volumes SET delete_after = greatest(now(), (SELECT u.finished_at + interval '24 hours' \
                                                                    FROM app_restores u WHERE u.id = $3)) \
         WHERE id = ANY($4) AND deleted_at IS NOT NULL",
    )
    .bind(of.id)
    .bind(error)
    .bind(of.undoes)
    .bind(of.new_ids())
    .execute(db)
    .await
    .map(|_| ())
}

/// A restore on a server whose deployment has come to its end without it.
#[derive(FromRow)]
pub struct Over {
    #[sqlx(flatten)]
    pub restore: RestoreRow,
    /// What became of the deployment. None: it is gone with its project.
    pub became: Option<String>,
}

pub async fn over(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<Over>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        restore_columns!(),
        ", d.status AS became FROM app_restores r LEFT JOIN deployments d ON d.id = r.deployment_id \
         WHERE r.node_id = $1 AND r.state IN ",
        open!(),
        " AND (d.id IS NULL OR d.status IN ",
        gone!(),
        ")"
    ))
    .bind(node_id)
    .fetch_all(db)
    .await
}

/// Those that have waited for this server for a day, or whose server is gone.
pub async fn stranded(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<RestoreRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        restore_select!(),
        "JOIN nodes n ON n.id = r.node_id WHERE r.node_id = $1 AND r.state = 'waiting' \
           AND (r.created_at < now() - interval '1 day' OR n.status = 'removed')"
    ))
    .bind(node_id)
    .fetch_all(db)
    .await
}

/// Where the restore of an environment is on its way.
pub async fn open_on(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(concat!("SELECT node_id FROM app_restores WHERE environment_id = $1 AND state IN ", open!()))
        .bind(environment_id)
        .fetch_all(db)
        .await
}

/// Those of a month ago are of no use to anybody.
pub async fn forget(db: impl PgExecutor<'_>) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM app_restores WHERE finished_at < now() - interval '30 days'").execute(db).await.map(|_| ())
}

// ------------------------------------------------------------------ the switch

/// The new disks are the app's from now on, and the old ones are there for one more day. The caller holds the
/// environment and the server.
pub async fn take_place(conn: &mut PgConnection, of: &RestoreRow) -> Result<(), sqlx::Error> {
    let keys: Vec<&str> = of.disks.iter().map(|disk| disk.key.as_str()).collect();
    let old: Vec<(String, Uuid)> = sqlx::query_as(
        "UPDATE service_volumes SET deleted_at = now(), delete_after = now() + interval '24 hours' \
         WHERE environment_id = $1 AND key = ANY($2) AND deleted_at IS NULL RETURNING key, id",
    )
    .bind(of.environment_id)
    .bind(&keys)
    .fetch_all(&mut *conn)
    .await?;
    sqlx::query("UPDATE service_volumes SET deleted_at = NULL, delete_after = NULL WHERE id = ANY($1)")
        .bind(of.new_ids())
        .execute(&mut *conn)
        .await?;
    let whose = |disk: &Comes| {
        let old = old.iter().find(|(key, _)| *key == disk.key).map(|(_, id)| *id);
        Comes { old, ..disk.clone() }
    };
    sqlx::query(
        "WITH undone AS (UPDATE app_restores SET state = 'undone' WHERE id = $3) \
         UPDATE app_restores SET state = 'done', finished_at = now(), disks = $2 WHERE id = $1",
    )
    .bind(of.id)
    .bind(Json(of.disks.iter().map(whose).collect::<Vec<_>>()))
    .bind(of.undoes)
    .execute(&mut *conn)
    .await?;
    // The next backup looks at the files again, and compares with the one that they came from.
    sqlx::query(
        "UPDATE app_backup_sets SET based_on = CASE WHEN id = $2 THEN $3 END \
         WHERE environment_id = $1 AND ended_at IS NULL",
    )
    .bind(of.environment_id)
    .bind(of.set_id)
    .bind(of.backup_id)
    .execute(conn)
    .await
    .map(|_| ())
}

/// How much of its disk a server has said to be used, and how much to be free.
pub async fn room(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Option<(i64, i64)>, sqlx::Error> {
    let said: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT (usage->>'disk_bytes_used')::bigint, (usage->>'disk_bytes_available')::bigint FROM nodes WHERE id = $1",
    )
    .bind(node_id)
    .fetch_optional(db)
    .await?;
    Ok(said.and_then(|(used, free)| used.zip(free)))
}
