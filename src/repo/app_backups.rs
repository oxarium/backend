//! The SQL of the backups of the apps (contract app-backups.md "Model"): the sets with their keys, what is in
//! them, and what a server is told to do for them. A project whose own services have disks is one of them here.
//!
//! Whoever writes here holds the server that makes them: one after the other.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::config::BackupStorage;
use crate::crypto::Sealed;
use crate::domain::Actor;

/// The operations that are about the disks of apps.
macro_rules! kinds {
    () => {
        "('disks.backup', 'disks.restore', 'disks.check')"
    };
}

// ------------------------------------------------------------------ apps and their disks

/// An app that can be backed up.
#[derive(Clone, Debug, FromRow)]
pub struct AppRow {
    /// It is a project with code of its own, whose services have disks.
    pub own: bool,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub project_name: String,
    pub environment_id: Uuid,
    /// The version that runs.
    pub deployment_id: Option<Uuid>,
    /// Its containers end for a backup.
    pub stop_for_backup: bool,
    pub check_backups: bool,
    /// What it is called in the project that it was added to. None: it is no add-on.
    pub addon: Option<String>,
    pub removed_at: Option<OffsetDateTime>,
}

impl AppRow {
    /// How a sentence calls it.
    pub fn word(&self) -> &'static str {
        if self.own { "project" } else { "app" }
    }
}

/// The app that an environment runs, or the project whose own services have disks there. None: neither.
pub async fn app(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<AppRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.project_id IS NULL AS own, e.workspace_id, e.project_id, p.name AS project_name, \
                e.id AS environment_id, e.active_deployment_id AS deployment_id, \
                coalesce(a.stop_for_backup, p.stop_for_backup) AS stop_for_backup, \
                coalesce(a.check_backups, p.check_backups) AS check_backups, x.name AS addon, x.removed_at \
         FROM environments e JOIN projects p ON p.id = e.project_id \
         LEFT JOIN project_apps a ON a.project_id = e.project_id LEFT JOIN addons x ON x.id = e.project_id \
         WHERE e.id = $1 \
           AND (a.project_id IS NOT NULL \
             OR EXISTS (SELECT 1 FROM service_volumes v WHERE v.environment_id = e.id AND v.deleted_at IS NULL) \
             OR EXISTS (SELECT 1 FROM app_backup_sets s WHERE s.environment_id = e.id))",
    )
    .bind(environment_id)
    .fetch_optional(db)
    .await
}

#[derive(Clone, Debug, FromRow)]
pub struct DiskRow {
    pub id: Uuid,
    /// What it is known by over all versions of the file.
    pub key: String,
    pub name: String,
    pub node_id: Option<Uuid>,
    pub backed_up: bool,
    /// Since when its server is gone, and what was on it.
    pub lost_at: Option<OffsetDateTime>,
}

/// The disks of an environment, also those that went with their server: until others take their place.
pub async fn disks(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<DiskRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, key, name, node_id, backed_up, lost_at FROM service_volumes \
         WHERE environment_id = $1 AND deleted_at IS NULL ORDER BY name, id",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// Which of the disks of an environment are backed up from now on; how many of `ids` it has.
pub async fn set_backed_up(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    ids: &[Uuid],
    backed_up: &[bool],
) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "UPDATE service_volumes v SET backed_up = w.backed_up, \
                backed_up_since = CASE WHEN w.backed_up AND NOT v.backed_up THEN now() ELSE v.backed_up_since END \
         FROM UNNEST($2::uuid[], $3::bool[]) AS w(id, backed_up) \
         WHERE v.id = w.id AND v.environment_id = $1 AND v.deleted_at IS NULL",
    )
    .bind(environment_id)
    .bind(ids)
    .bind(backed_up)
    .execute(db)
    .await
    .map(|done| done.rows_affected())
}

/// What an app does about its backups. None: as before.
pub async fn configure(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    stop_app: Option<bool>,
    check: Option<bool>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH an_app AS (UPDATE project_apps SET stop_for_backup = coalesce($2, stop_for_backup), \
                                check_backups = coalesce($3, check_backups) WHERE project_id = $1 RETURNING project_id) \
         UPDATE projects SET stop_for_backup = coalesce($2, stop_for_backup), \
                check_backups = coalesce($3, check_backups) \
         WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM an_app)",
    )
    .bind(project_id)
    .bind(stop_app)
    .bind(check)
    .execute(db)
    .await
    .map(|_| ())
}

// ------------------------------------------------------------------ when

/// The night of an environment `e`: once a day at a minute of its own between one and five, where its
/// project is, which is for an add-on the one that it was added to. `night.due_at` was the last time, `night.next_at`
/// is the one after.
macro_rules! nights {
    () => {
        "LEFT JOIN analytics_settings z ON z.project_id = coalesce( \
             (SELECT o.project_id FROM projects h JOIN environments o ON o.id = h.addon_of WHERE h.id = e.project_id), \
             e.project_id) \
         CROSS JOIN LATERAL (SELECT coalesce(z.time_zone, 'Asia/Jakarta') AS zone_name, make_interval(mins => \
             60 + (get_byte(uuid_send(e.id), 14) * 256 + get_byte(uuid_send(e.id), 15)) % 240) AS its_minute) c \
         CROSS JOIN LATERAL (SELECT date_trunc('day', (now() AT TIME ZONE c.zone_name) - c.its_minute) + c.its_minute \
             AS on_the_clock) h \
         CROSS JOIN LATERAL (SELECT h.on_the_clock AT TIME ZONE c.zone_name AS due_at, \
             (h.on_the_clock + interval '1 day') AT TIME ZONE c.zone_name AS next_at) night "
    };
}

/// When the next night of an environment is.
pub async fn next_night(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<OffsetDateTime>, sqlx::Error> {
    sqlx::query_scalar(concat!("SELECT night.next_at FROM environments e ", nights!(), "WHERE e.id = $1"))
        .bind(environment_id)
        .fetch_optional(db)
        .await
}

/// An app on this server that has no backup of the last night in this place yet: one with disks here, or with a
/// database here when it has no disks. One that failed is tried again after an hour, so many times. One of up to
/// two hours before counts as the night's; an hour that a clock shows twice makes no second one.
pub async fn night(
    db: impl PgExecutor<'_>,
    node_id: Uuid,
    place: &Place,
    tries: i64,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT e.id FROM (SELECT environment_id FROM service_volumes WHERE node_id = $1 \
                           UNION SELECT environment_id FROM app_databases) w \
         JOIN environments e ON e.id = w.environment_id ",
        nights!(),
        "WHERE e.kind = 'production' \
           AND NOT EXISTS (SELECT 1 FROM app_restores r \
                           WHERE r.environment_id = e.id AND r.state IN ('waiting', 'running', 'filled')) \
           AND night.due_at > coalesce(\
               (SELECT min(v.created_at) FROM service_volumes v \
                WHERE v.environment_id = e.id AND v.node_id = $1 AND v.backed_up \
                  AND v.deleted_at IS NULL AND v.lost_at IS NULL), \
               (SELECT min(x.backed_up_since) FROM app_databases x JOIN databases d ON d.id = x.database_id \
                JOIN instances i ON i.id = d.instance_id \
                WHERE x.environment_id = e.id AND x.locked_at IS NULL AND x.told > 0 AND i.node_id = $1 \
                  AND NOT EXISTS (SELECT 1 FROM service_volumes v \
                                  WHERE v.environment_id = e.id AND v.deleted_at IS NULL \
                                    AND (v.lost_at IS NOT NULL OR (v.backed_up AND v.node_id IS NOT NULL))))) \
           AND NOT EXISTS (SELECT 1 FROM app_backup_sets s JOIN app_backups b ON b.set_id = s.id \
                           WHERE s.environment_id = e.id AND s.ended_at IS NULL AND s.node_id = $1 \
                             AND s.place->>'endpoint' = $2 AND s.place->>'bucket' = $3 AND s.place->>'prefix' = $4 \
                             AND b.state <> 'failed' AND b.created_at >= night.due_at - interval '2 hours') \
           AND (SELECT count(*) < $5 AND coalesce(max(b.finished_at) <= now() - interval '1 hour', true) \
                FROM app_backup_sets s JOIN app_backups b ON b.set_id = s.id \
                WHERE s.environment_id = e.id AND s.ended_at IS NULL AND b.state = 'failed' \
                  AND b.created_at >= night.due_at - interval '2 hours') \
         ORDER BY night.due_at, e.id LIMIT 1"
    ))
    .bind(node_id)
    .bind(&place.endpoint)
    .bind(&place.bucket)
    .bind(&place.prefix)
    .bind(tries)
    .fetch_optional(db)
    .await
}

/// A set on this server whose newest backup nobody has read for a month, once its app was backed up this
/// night. A check that came to no end is tried again another night, so many times in a month.
pub async fn to_check(
    db: impl PgExecutor<'_>,
    node_id: Uuid,
    place: &Place,
    tries: i64,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT s.id FROM app_backup_sets s JOIN environments e ON e.id = s.environment_id \
         JOIN projects p ON p.id = e.project_id LEFT JOIN project_apps a ON a.project_id = e.project_id ",
        nights!(),
        "CROSS JOIN LATERAL (SELECT count(*) AS made, max(o.created_at) AS last_at FROM operations o \
                             WHERE o.kind = 'disks.check' AND o.node_id = $1 AND o.params->>'set_id' = s.id::text \
                               AND o.created_at > now() - interval '30 days') t \
         WHERE s.node_id = $1 AND s.ended_at IS NULL AND e.kind = 'production' \
           AND coalesce(a.check_backups, p.check_backups) \
           AND s.place->>'endpoint' = $2 AND s.place->>'bucket' = $3 AND s.place->>'prefix' = $4 \
           AND coalesce(s.checked_at, s.created_at) < now() - interval '30 days' \
           AND t.made < $5 AND coalesce(t.last_at < now() - interval '20 hours', true) \
           AND EXISTS (SELECT 1 FROM app_backups b WHERE b.set_id = s.id AND b.state = 'done' \
                         AND b.finished_at > now() - interval '4 hours' \
                         AND b.created_at >= night.due_at - interval '2 hours' \
                         AND (b.why = 'night' OR b.created_at < night.due_at)) \
         ORDER BY coalesce(s.checked_at, s.created_at), s.id LIMIT 1"
    ))
    .bind(node_id)
    .bind(&place.endpoint)
    .bind(&place.bucket)
    .bind(&place.prefix)
    .bind(tries)
    .fetch_optional(db)
    .await
}

// ------------------------------------------------------------------ sets

/// Where a set is. The way in is the installation's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// What stands before everything that the installation writes there.
    pub prefix: String,
    pub force_path_style: bool,
}

impl Place {
    pub fn of(storage: &BackupStorage) -> Self {
        Self {
            endpoint: storage.endpoint.clone(),
            region: storage.region.clone(),
            bucket: storage.bucket.clone(),
            prefix: storage.prefix.clone(),
            force_path_style: storage.force_path_style,
        }
    }

    /// Whether what is in the one is in the other. How it is asked for may change.
    pub fn is(&self, other: &Self) -> bool {
        (&self.endpoint, &self.bucket, &self.prefix) == (&other.endpoint, &other.bucket, &other.prefix)
    }
}

#[derive(FromRow)]
pub struct SetRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    /// The server that writes to it.
    pub node_id: Uuid,
    pub place: Json<Place>,
    pub key_id: String,
    pub sealed: Vec<u8>,
    /// Since when a backup of the platform has its key.
    pub key_saved_at: Option<OffsetDateTime>,
    pub stored_bytes: Option<i64>,
    /// The backup that the disks came back from, when it was not the last one.
    pub based_on: Option<Uuid>,
}

macro_rules! set_columns {
    () => {
        "id, workspace_id, project_id, environment_id, node_id, place, key_id, sealed, key_saved_at, stored_bytes, based_on"
    };
}

macro_rules! set_select {
    () => {
        concat!("SELECT ", set_columns!(), " FROM app_backup_sets ")
    };
}

/// The set that an environment's backups go to.
pub async fn open_set(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<SetRow>, sqlx::Error> {
    sqlx::query_as(concat!(set_select!(), "WHERE environment_id = $1 AND ended_at IS NULL"))
        .bind(environment_id)
        .fetch_optional(db)
        .await
}

/// All sets of an environment, the newest first.
pub async fn sets_of(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<SetRow>, sqlx::Error> {
    sqlx::query_as(concat!(set_select!(), "WHERE environment_id = $1 ORDER BY id DESC"))
        .bind(environment_id)
        .fetch_all(db)
        .await
}

pub async fn sets(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<Vec<SetRow>, sqlx::Error> {
    sqlx::query_as(concat!(set_select!(), "WHERE id = ANY($1)")).bind(ids).fetch_all(db).await
}

pub async fn insert_set(
    db: impl PgExecutor<'_>,
    id: Uuid,
    app: &AppRow,
    node_id: Uuid,
    place: &Place,
    key: &Sealed,
) -> Result<SetRow, sqlx::Error> {
    sqlx::query_as(concat!(
        "INSERT INTO app_backup_sets (id, workspace_id, project_id, environment_id, node_id, place, key_id, sealed) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING ",
        set_columns!()
    ))
    .bind(id)
    .bind(app.workspace_id)
    .bind(app.project_id)
    .bind(app.environment_id)
    .bind(node_id)
    .bind(Json(place))
    .bind(&key.key_id)
    .bind(&key.blob)
    .fetch_one(db)
    .await
}

/// Nobody writes to a set any more: the disks of its app are on another server now, their backups go to another
/// place, or it is damaged. It stays for so many days.
pub async fn end_set(db: impl PgExecutor<'_>, id: Uuid, days: i32) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH ended AS (UPDATE app_backup_sets SET ended_at = now(), delete_after = now() + make_interval(days => $2) \
                        WHERE id = $1 AND ended_at IS NULL RETURNING id) \
         UPDATE app_backups SET state = 'failed', finished_at = now(), \
                error = 'moved: the backups of this app go to another place now' \
         WHERE state = 'waiting' AND set_id IN (SELECT id FROM ended)",
    )
    .bind(id)
    .bind(days)
    .execute(db)
    .await
    .map(|_| ())
}

/// The sets of apps that are gone end as well: `here` days for one in the storage at that endpoint, and
/// `days` for any other. What was a workspace's goes with it.
pub async fn end_sets_of_gone(
    conn: &mut PgConnection,
    storage_here: Option<&str>,
    here: i32,
    days: i32,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE app_backup_sets s SET ended_at = now(), delete_after = now() + \
                make_interval(days => CASE WHEN s.place->>'endpoint' = $1 THEN $2 ELSE $3 END) \
         WHERE s.ended_at IS NULL AND NOT EXISTS (SELECT 1 FROM environments e WHERE e.id = s.environment_id)",
    )
    .bind(storage_here)
    .bind(here)
    .bind(days)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE app_backup_sets s SET delete_after = now() WHERE s.delete_after > now() \
           AND NOT EXISTS (SELECT 1 FROM workspaces w WHERE w.id = s.workspace_id)",
    )
    .execute(conn)
    .await
    .map(|_| ())
}

/// Sets whose time is over, and that nobody is at. The last good backup of an app that is still there does not
/// go: its set stays until a newer one has a good one as well. And none goes while a disk that went with a lost server
/// may still come back from it: that waits for a service whose image is not there.
pub async fn sets_due(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<SetRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        set_select!(),
        "WHERE ended_at IS NOT NULL AND delete_after <= now() \
           AND NOT EXISTS (SELECT 1 FROM app_backups b WHERE b.set_id = app_backup_sets.id AND b.state = 'running') \
           AND NOT EXISTS (SELECT 1 FROM app_restores r \
                           WHERE r.set_id = app_backup_sets.id AND r.state IN ('waiting', 'running')) \
           AND NOT EXISTS (SELECT 1 FROM service_volumes v \
                           WHERE v.environment_id = app_backup_sets.environment_id AND v.lost_at IS NOT NULL \
                             AND v.deleted_at IS NULL AND v.backed_up) \
           AND (NOT EXISTS (SELECT 1 FROM environments e WHERE e.id = app_backup_sets.environment_id) \
             OR NOT EXISTS (SELECT 1 FROM app_backups b WHERE b.set_id = app_backup_sets.id AND b.state = 'done') \
             OR EXISTS (SELECT 1 FROM app_backup_sets n JOIN app_backups b ON b.set_id = n.id \
                        WHERE n.environment_id = app_backup_sets.environment_id AND n.id > app_backup_sets.id \
                          AND b.state = 'done')) \
         ORDER BY delete_after LIMIT $1"
    ))
    .bind(limit)
    .fetch_all(db)
    .await
}

/// The key goes with it: what is left of it in a bucket cannot be read any more.
pub async fn delete_set(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM app_backup_sets WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

/// Its place could not be reached: an hour later again.
pub async fn delete_set_later(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_backup_sets SET delete_after = now() + interval '1 hour' WHERE id = $1")
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}

/// The sets whose keys are in no backup of the platform yet.
pub async fn unsaved_keys(db: impl PgExecutor<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM app_backup_sets WHERE key_saved_at IS NULL").fetch_all(db).await
}

pub async fn keys_saved(db: impl PgExecutor<'_>, sets: &[Uuid]) -> Result<(), sqlx::Error> {
    if sets.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE app_backup_sets SET key_saved_at = now() WHERE id = ANY($1) AND key_saved_at IS NULL")
        .bind(sets)
        .execute(db)
        .await
        .map(|_| ())
}

// ------------------------------------------------------------------ checks

/// What came of a check of a set. `damaged`: a list of what is not as it was stored.
pub async fn checked(
    db: impl PgExecutor<'_>,
    id: Uuid,
    bytes: Option<i64>,
    damaged: Option<&Value>,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_backup_sets SET checked_at = now(), checked_bytes = $2, damaged = $3 WHERE id = $1")
        .bind(id)
        .bind(bytes)
        .bind(damaged)
        .execute(db)
        .await
        .map(|_| ())
}

/// The last look at everything in the newest backup of an app.
#[derive(Clone, Copy, Debug, FromRow)]
pub struct Checked {
    pub at: OffsetDateTime,
    /// So much it read, when it came that far.
    pub bytes: Option<i64>,
    pub ok: bool,
}

/// None as well when the newest good backup is in a set that nobody has checked yet.
pub async fn last_check(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<Checked>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.checked_at AS at, s.checked_bytes AS bytes, s.damaged IS NULL AS ok FROM app_backup_sets s \
         WHERE s.environment_id = $1 AND s.checked_at IS NOT NULL \
           AND NOT EXISTS (SELECT 1 FROM app_backup_sets n JOIN app_backups b ON b.set_id = n.id \
                           WHERE n.environment_id = $1 AND n.id > s.id AND b.state = 'done') \
         ORDER BY s.id DESC LIMIT 1",
    )
    .bind(environment_id)
    .fetch_optional(db)
    .await
}

// ------------------------------------------------------------------ backups

/// One of the disks in a backup.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedDisk {
    /// What it is known by over all versions of the file.
    pub key: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<i64>,
    /// About what it takes on a server: a hole in a file takes nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_bytes: Option<i64>,
    /// Sockets, devices, and attributes that nobody could take along.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_out: Option<i64>,
}

/// One of the app's databases in a backup.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedDatabase {
    /// The service of the compose file that it stands in for.
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<i64>,
    /// What it took in Postgres, its indexes among it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_bytes: Option<i64>,
}

impl SavedDatabase {
    pub fn of(service: &str) -> Self {
        Self { service: service.to_owned(), ..Self::default() }
    }
}

/// Why something has failed, as the API shows it: a word that a console has a sentence of its own for, and
/// what its server has said. Kept as `<word>: <text>`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Trouble {
    pub problem: Option<String>,
    pub problem_detail: Option<String>,
}

impl From<Option<String>> for Trouble {
    fn from(error: Option<String>) -> Self {
        let Some(error) = error else { return Self::default() };
        let (word, text) = error.split_once(": ").map_or((&*error, None), |(word, text)| (word, Some(text)));
        if !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_lowercase() || byte == b'_') {
            return Self { problem: Some(word.to_owned()), problem_detail: text.map(ToOwned::to_owned) };
        }
        Self { problem: Some("unknown".to_owned()), problem_detail: Some(error) }
    }
}

/// A backup as the API shows it.
#[derive(Clone, Debug, FromRow, Serialize)]
pub struct BackupRow {
    pub id: Uuid,
    pub why: String,
    pub state: String,
    /// The version of the app that ran.
    pub deployment_id: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub started_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub moment: Option<OffsetDateTime>,
    pub whole: Option<bool>,
    pub stood_still_ms: Option<i64>,
    pub disks: Option<Json<Vec<SavedDisk>>>,
    pub databases: Option<Json<Vec<SavedDatabase>>>,
    pub files: Option<i64>,
    pub bytes: Option<i64>,
    pub new_bytes: Option<i64>,
    /// How far it is, while it runs.
    pub progress: Option<Value>,
    /// Nobody writes to its set any more, and it goes then.
    #[serde(with = "time::serde::rfc3339::option")]
    pub delete_after: Option<OffsetDateTime>,
    #[serde(flatten)]
    #[sqlx(rename = "error", try_from = "Option<String>")]
    pub trouble: Trouble,
}

macro_rules! backup_select {
    () => {
        "SELECT b.id, b.why, b.state, b.deployment_id, b.created_at, b.started_at, b.finished_at, b.moment, b.whole, \
                b.stood_still_ms, b.disks, \
                CASE WHEN b.disks IS NOT NULL THEN coalesce(b.databases, '[]') END AS databases, \
                b.files, b.bytes, b.new_bytes, o.progress, s.delete_after, b.error \
         FROM app_backups b JOIN app_backup_sets s ON s.id = b.set_id \
         LEFT JOIN operations o ON o.id = b.operation_id AND b.state = 'running' "
    };
}

/// The backups of an environment, the newest first.
pub async fn backups(db: impl PgExecutor<'_>, environment_id: Uuid, limit: i64) -> Result<Vec<BackupRow>, sqlx::Error> {
    sqlx::query_as(concat!(backup_select!(), "WHERE s.environment_id = $1 ORDER BY b.id DESC LIMIT $2"))
        .bind(environment_id)
        .bind(limit)
        .fetch_all(db)
        .await
}

pub async fn backup(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<BackupRow>, sqlx::Error> {
    sqlx::query_as(concat!(backup_select!(), "WHERE b.id = $1")).bind(id).fetch_optional(db).await
}

/// Whether a backup of a set is being made.
pub async fn is_running(db: impl PgExecutor<'_>, set_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM app_backups WHERE set_id = $1 AND state = 'running')")
        .bind(set_id)
        .fetch_one(db)
        .await
}

/// A backup that is made as soon as its server has the time. One that waits already is the one; an update that
/// waits for it still does.
pub async fn want(db: impl PgExecutor<'_>, id: Uuid, set_id: Uuid, why: &str) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO app_backups AS b (id, set_id, why, state) VALUES ($1, $2, $3, 'waiting') \
         ON CONFLICT (set_id) WHERE state = 'waiting' \
         DO UPDATE SET why = CASE WHEN b.why = 'update' THEN b.why ELSE EXCLUDED.why END RETURNING id",
    )
    .bind(id)
    .bind(set_id)
    .bind(why)
    .fetch_one(db)
    .await
}

/// What waits for this server the longest: `(backup, its set, why)`. An update goes first: somebody waits for
/// it. While disks of an app come back from a backup, none is made of it.
pub async fn waiting(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Option<(Uuid, Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT b.id, b.set_id, b.why FROM app_backups b JOIN app_backup_sets s ON s.id = b.set_id \
         WHERE b.state = 'waiting' AND s.node_id = $1 \
           AND NOT EXISTS (SELECT 1 FROM app_restores r \
                           WHERE r.environment_id = s.environment_id AND r.state IN ('waiting', 'running', 'filled')) \
         ORDER BY b.why <> 'update', b.id LIMIT 1",
    )
    .bind(node_id)
    .fetch_optional(db)
    .await
}

/// A server is told to make it.
pub async fn begin(
    db: impl PgExecutor<'_>,
    id: Uuid,
    operation_id: Uuid,
    deployment_id: Option<Uuid>,
    disks: &[SavedDisk],
    databases: &[SavedDatabase],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE app_backups SET state = 'running', operation_id = $2, deployment_id = $3, disks = $4, \
                databases = $5, started_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(operation_id)
    .bind(deployment_id)
    .bind(Json(disks))
    .bind(Json(databases))
    .execute(db)
    .await
    .map(|_| ())
}

/// Those that waited for a day: their server was away.
pub async fn give_up_waiting(db: impl PgExecutor<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE app_backups SET state = 'failed', finished_at = now(), \
                error = 'server_away: the server has not come to it within a day' \
         WHERE state = 'waiting' AND created_at < now() - interval '1 day'",
    )
    .execute(db)
    .await
    .map(|_| ())
}

/// The backup that an operation makes.
#[derive(Clone, Debug, FromRow)]
pub struct Running {
    pub id: Uuid,
    pub set_id: Uuid,
    pub environment_id: Uuid,
    pub why: String,
}

pub async fn running(db: impl PgExecutor<'_>, operation_id: Uuid) -> Result<Option<Running>, sqlx::Error> {
    sqlx::query_as(
        "SELECT b.id, b.set_id, s.environment_id, b.why FROM app_backups b JOIN app_backup_sets s ON s.id = b.set_id \
         WHERE b.state = 'running' AND b.operation_id = $1",
    )
    .bind(operation_id)
    .fetch_optional(db)
    .await
}

/// What a backup became, as far as its server said it.
#[derive(Clone, Debug, Default)]
pub struct Saved {
    pub moment: Option<OffsetDateTime>,
    pub whole: Option<bool>,
    pub stood_still_ms: Option<i64>,
    pub disks: Option<Vec<SavedDisk>>,
    pub databases: Option<Vec<SavedDatabase>>,
    pub files: Option<i64>,
    pub bytes: Option<i64>,
    pub new_bytes: Option<i64>,
}

/// It is there. The next one compares with it.
pub async fn done(
    db: impl PgExecutor<'_>,
    of: &Running,
    saved: &Saved,
    stored_bytes: Option<i64>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH its_set AS (UPDATE app_backup_sets SET stored_bytes = coalesce($10, stored_bytes), based_on = NULL \
                          WHERE id = $2) \
         UPDATE app_backups SET state = 'done', finished_at = now(), moment = $3, whole = $4, stood_still_ms = $5, \
                disks = coalesce($6, disks), files = $7, bytes = $8, new_bytes = $9, \
                databases = coalesce($11, databases) WHERE id = $1",
    )
    .bind(of.id)
    .bind(of.set_id)
    .bind(saved.moment)
    .bind(saved.whole)
    .bind(saved.stood_still_ms)
    .bind(saved.disks.as_ref().map(Json))
    .bind(saved.files)
    .bind(saved.bytes)
    .bind(saved.new_bytes)
    .bind(stored_bytes)
    .bind(saved.databases.as_ref().map(Json))
    .execute(db)
    .await
    .map(|_| ())
}

/// Nothing came of it. `true`: the one before it went well.
pub async fn failed(db: impl PgExecutor<'_>, of: &Running, error: &str) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE app_backups b SET state = 'failed', finished_at = now(), error = $2 WHERE b.id = $1 \
         RETURNING coalesce((SELECT o.state = 'done' FROM app_backups o \
                             WHERE o.set_id = b.set_id AND o.id < b.id AND o.state IN ('done', 'failed') \
                             ORDER BY o.id DESC LIMIT 1), true)",
    )
    .bind(of.id)
    .bind(error)
    .fetch_one(db)
    .await
}

/// A backup that is in a set, as its server says.
#[derive(Clone, Debug, Deserialize)]
pub struct Known {
    pub id: Uuid,
    pub why: String,
    #[serde(with = "time::serde::rfc3339")]
    pub moment: OffsetDateTime,
    pub whole: bool,
    /// Their keys.
    #[serde(default)]
    pub disks: Vec<String>,
    /// Their services.
    #[serde(default)]
    pub databases: Vec<String>,
    pub bytes: i64,
    pub new_bytes: i64,
    #[serde(default)]
    pub deployment_id: Option<Uuid>,
}

/// The backups of a set are these from now on. `all`: there are no older ones either. One that this
/// database does not know (it was restored from an older backup itself), or that it has given up, is
/// written down. `named`: the disk with this key.
pub async fn follow(
    conn: &mut PgConnection,
    set_id: Uuid,
    known: &[Known],
    named: impl Fn(&str) -> SavedDisk,
    all: bool,
) -> Result<(), sqlx::Error> {
    let ids: Vec<Uuid> = known.iter().map(|of| of.id).collect();
    let Some(oldest) = ids.iter().min().copied() else { return Ok(()) };
    let disks: Vec<_> =
        known.iter().map(|of| Json(of.disks.iter().map(|key| named(key)).collect::<Vec<_>>())).collect();
    let databases = |of: &Known| Json(of.databases.iter().map(|of| SavedDatabase::of(of)).collect::<Vec<_>>());
    let why = |of: &Known| if matches!(of.why.as_str(), "night" | "update") { of.why.clone() } else { "asked".into() };
    sqlx::query(
        "INSERT INTO app_backups AS b (id, set_id, why, state, deployment_id, created_at, started_at, finished_at, \
                                       moment, whole, disks, bytes, new_bytes, databases) \
         SELECT k.id, $1, k.why, 'done', k.deployment_id, k.moment, k.moment, k.moment, k.moment, k.whole, k.disks, \
                k.bytes, k.new_bytes, k.databases \
         FROM UNNEST($2::uuid[], $3::text[], $4::uuid[], $5::timestamptz[], $6::bool[], $7::jsonb[], $8::bigint[], \
                     $9::bigint[], $10::jsonb[]) \
              AS k(id, why, deployment_id, moment, whole, disks, bytes, new_bytes, databases) \
         ON CONFLICT (id) DO UPDATE SET state = 'done', error = NULL, moment = EXCLUDED.moment, \
                whole = EXCLUDED.whole, bytes = EXCLUDED.bytes, new_bytes = EXCLUDED.new_bytes, \
                finished_at = coalesce(b.finished_at, EXCLUDED.finished_at) \
         WHERE b.set_id = EXCLUDED.set_id AND (b.state = 'failed' OR (b.state = 'done' AND b.moment IS NULL))",
    )
    .bind(set_id)
    .bind(&ids)
    .bind(known.iter().map(why).collect::<Vec<String>>())
    .bind(known.iter().map(|of| of.deployment_id).collect::<Vec<_>>())
    .bind(known.iter().map(|of| of.moment).collect::<Vec<_>>())
    .bind(known.iter().map(|of| of.whole).collect::<Vec<_>>())
    .bind(disks)
    .bind(known.iter().map(|of| of.bytes).collect::<Vec<_>>())
    .bind(known.iter().map(|of| of.new_bytes).collect::<Vec<_>>())
    .bind(known.iter().map(databases).collect::<Vec<_>>())
    .execute(&mut *conn)
    .await?;
    // Why one failed is of interest for a week.
    sqlx::query(
        "DELETE FROM app_backups WHERE set_id = $1 \
           AND ((state = 'done' AND id <> ALL($2) AND ($3 OR id > $4)) \
             OR (state = 'failed' AND created_at < now() - interval '7 days'))",
    )
    .bind(set_id)
    .bind(&ids)
    .bind(all)
    .bind(oldest)
    .execute(conn)
    .await
    .map(|_| ())
}

// ------------------------------------------------------------------ updates

/// What an update of an app does about what is in it, and what became of the backup that it waits for.
#[derive(Clone, Debug, FromRow)]
pub struct UpdateRow {
    pub without_backup: bool,
    pub empty_disks: bool,
    /// Of its backup. None: there is none, or not any more.
    pub state: Option<String>,
    /// `<code>: <text>`
    pub error: Option<String>,
}

pub async fn insert_update(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    without_backup: bool,
    empty_disks: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO app_updates (deployment_id, without_backup, empty_disks) VALUES ($1, $2, $3)")
        .bind(deployment_id)
        .bind(without_backup)
        .bind(empty_disks)
        .execute(db)
        .await
        .map(|_| ())
}

/// None: this deployment is no update of an app in production.
pub async fn update(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Option<UpdateRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT u.without_backup, u.empty_disks, b.state, b.error \
         FROM app_updates u LEFT JOIN app_backups b ON b.id = u.backup_id WHERE u.deployment_id = $1",
    )
    .bind(deployment_id)
    .fetch_optional(db)
    .await
}

pub async fn update_waits_for(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
    backup_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_updates SET backup_id = $2 WHERE deployment_id = $1")
        .bind(deployment_id)
        .bind(backup_id)
        .execute(db)
        .await
        .map(|_| ())
}

// ------------------------------------------------------------------ operations

/// The version of a server's agent, when the server answers and has none of these to do.
pub async fn idle(db: impl PgExecutor<'_>, node_id: Uuid, kinds: &[&str]) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT n.agent_version FROM nodes n \
         WHERE n.id = $1 AND n.status IN ('ready', 'draining') AND n.health = 'healthy' AND n.agent_version IS NOT NULL \
           AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.node_id = n.id AND o.state IN ('pending', 'running') \
                             AND o.kind = ANY($2))",
    )
    .bind(node_id)
    .bind(kinds)
    .fetch_optional(db)
    .await
}

/// Tells a server what to do. `false`: it has something to do already.
pub async fn insert_operation(
    db: impl PgExecutor<'_>,
    id: Uuid,
    node_id: Uuid,
    kind: &str,
    params: &Value,
    by: &Actor,
    deadline_s: i64,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "INSERT INTO operations (id, node_id, kind, params, deadline, created_by_type, created_by_id, created_by_name) \
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5), $6, $7, $8) ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(node_id)
    .bind(kind)
    .bind(params)
    .bind(deadline_s as f64)
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .execute(db)
    .await
    .map(|done| done.rows_affected() == 1)
}

/// An operation that has ended, and that nobody has looked at.
#[derive(Clone, Debug, FromRow)]
pub struct Ended {
    pub id: Uuid,
    pub kind: String,
    /// The set that it was about.
    pub set_id: Option<Uuid>,
    pub succeeded: bool,
    pub message: Option<String>,
    pub result: Option<Value>,
}

impl Ended {
    /// Why it has failed, as `<code>: <text>`. What the console has ended itself has no code.
    pub fn why(&self) -> &str {
        match self.message.as_deref() {
            None => "unknown: the server gave no reason",
            Some("node removed") => "server_gone: the server is not there any more",
            Some("deadline exceeded") => "too_late: the server has not come to an end with it",
            Some(message) => message,
        }
    }
}

pub async fn ended(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<Ended>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT id, kind, (params->>'set_id')::uuid AS set_id, state = 'succeeded' AS succeeded, message, result \
         FROM operations \
         WHERE handled_at IS NULL AND node_id = $1 AND state IN ('succeeded', 'failed') AND kind IN ",
        kinds!(),
        " ORDER BY id"
    ))
    .bind(node_id)
    .fetch_all(db)
    .await
}

/// What they said is written down where it belongs.
pub async fn handled(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE operations SET handled_at = now(), result = NULL, progress = NULL WHERE id = ANY($1)")
        .bind(ids)
        .execute(db)
        .await
        .map(|_| ())
}

/// What a server is to do for the disks of its apps, and the place of the set that it is about. None: the
/// set is gone.
pub async fn open_operations(
    db: impl PgExecutor<'_>,
    node_id: Uuid,
) -> Result<Vec<(Uuid, Option<Json<Place>>)>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT o.id, s.place FROM operations o LEFT JOIN app_backup_sets s ON s.id::text = o.params->>'set_id' \
         WHERE o.node_id = $1 AND o.state IN ('pending', 'running') AND o.kind IN ",
        kinds!()
    ))
    .bind(node_id)
    .fetch_all(db)
    .await
}

pub async fn fail_operation(db: impl PgExecutor<'_>, id: Uuid, error: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE operations SET state = 'failed', message = $2, updated_at = now(), completed_at = now() \
         WHERE id = $1 AND state IN ('pending', 'running')",
    )
    .bind(id)
    .bind(error)
    .execute(db)
    .await
    .map(|_| ())
}

/// A year of nights is no use to anybody here.
pub async fn forget_operations(db: impl PgExecutor<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(concat!("DELETE FROM operations WHERE handled_at < now() - interval '30 days' AND kind IN ", kinds!()))
        .execute(db)
        .await
        .map(|_| ())
}

/// How far a server is with what it was told to do.
pub async fn record_progress(db: impl PgExecutor<'_>, node_id: Uuid, of: &[(Uuid, Value)]) -> Result<(), sqlx::Error> {
    if of.is_empty() {
        return Ok(());
    }
    let (ids, progress): (Vec<Uuid>, Vec<Value>) = of.iter().cloned().unzip();
    sqlx::query(concat!(
        "UPDATE operations o SET progress = r.progress FROM UNNEST($2::uuid[], $3::jsonb[]) AS r(id, progress) \
         WHERE o.id = r.id AND o.node_id = $1 AND o.state IN ('pending', 'running') \
           AND o.progress IS DISTINCT FROM r.progress AND o.kind IN ",
        kinds!()
    ))
    .bind(node_id)
    .bind(&ids)
    .bind(&progress)
    .execute(db)
    .await
    .map(|_| ())
}

/// The servers that have disks or databases of apps, or have something to do for them, or have done it.
pub async fn nodes(db: impl PgExecutor<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT node_id FROM service_volumes WHERE node_id IS NOT NULL AND deleted_at IS NULL \
         UNION SELECT i.node_id FROM databases d JOIN instances i ON i.id = d.instance_id \
               WHERE d.kind = 'apps' AND EXISTS (SELECT 1 FROM app_databases a \
                                                 WHERE a.database_id = d.id AND a.locked_at IS NULL) \
         UNION SELECT node_id FROM app_restores WHERE state IN ('waiting', 'running', 'filled') \
         UNION SELECT node_id FROM operations WHERE handled_at IS NULL AND kind IN ",
        kinds!(),
        " ORDER BY node_id"
    ))
    .fetch_all(db)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_is_a_word_and_a_text() {
        for (error, problem, detail) in [
            ("no_room: the disks need 3 MB: too much", "no_room", Some("the disks need 3 MB: too much")),
            ("interrupted", "interrupted", None),
            ("deadline exceeded", "unknown", Some("deadline exceeded")),
            ("Error: no", "unknown", Some("Error: no")),
            ("", "unknown", Some("")),
        ] {
            let trouble = Trouble::from(Some(error.to_owned()));
            let said = (trouble.problem.as_deref(), trouble.problem_detail.as_deref());
            assert_eq!(said, (Some(problem), detail), "{error}");
        }
        assert_eq!(Trouble::from(None), Trouble::default());
    }
}
