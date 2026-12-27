//! The SQL of the disks and the databases that come back from a backup (contract app-backups.md "A restore"): new
//! ones, which a server fills, and which take the place of the old ones when a deployment starts the app with
//! them.
//!
//! Whoever writes here holds the server that fills them, as its reports do.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use super::app_backups::{SavedDatabase, SavedDisk, Trouble};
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

/// A database that comes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComesDatabase {
    /// The service of the compose file that it stands in for.
    pub service: String,
    /// Its row of `app_databases`. None: the app had no such one before the restore that is taken back.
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
    pub databases: Json<Vec<ComesDatabase>>,
    /// Since when the app's logins lead to its databases.
    pub databases_at: Option<OffsetDateTime>,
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

    /// The databases that it has for the app.
    pub fn new_databases(&self) -> Vec<Uuid> {
        self.databases.iter().filter_map(|of| of.new).collect()
    }

    /// Those whose places they have taken.
    pub fn old_databases(&self) -> Vec<Uuid> {
        self.databases.iter().filter_map(|of| of.old).collect()
    }
}

macro_rules! restore_columns {
    () => {
        "r.id, r.environment_id, r.node_id, r.deployment_id, r.deployment_before, r.set_id, r.backup_id, r.undoes, \
         r.state, r.disks, r.databases, r.databases_at, r.error, r.finished_at"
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
    pub databases: Json<Vec<SavedDatabase>>,
}

/// One of the backups of an environment, also of a set that nobody writes to any more.
pub async fn backup(db: impl PgExecutor<'_>, environment_id: Uuid, id: Uuid) -> Result<Option<Backup>, sqlx::Error> {
    sqlx::query_as(
        "SELECT b.set_id, b.state, b.deployment_id, b.moment, coalesce(b.disks, '[]') AS disks, \
                coalesce(b.databases, '[]') AS databases \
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
                                   undoes, state, disks, databases, newest) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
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
    .bind(&of.databases)
    .bind(of.backup_id.is_none() && of.undoes.is_none())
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

/// The databases from before a restore, as [`keep_disks`]. `false`: their Postgres has dropped one, or has been
/// told to.
pub async fn keep_databases(db: impl PgExecutor<'_>, of: &RestoreRow) -> Result<bool, sqlx::Error> {
    let ids = of.new_databases();
    let kept = sqlx::query(
        "UPDATE app_databases a SET delete_after = now() + interval '14 days' \
         WHERE a.id = ANY($1) AND a.locked_at IS NOT NULL AND a.deleted_at IS NULL \
           AND NOT EXISTS (SELECT 1 FROM operations o \
                           WHERE o.database_id = a.database_id AND o.kind = 'postgres.app_database.delete' \
                             AND o.params->>'name' = a.name AND o.state IN ('pending', 'running'))",
    )
    .bind(&ids)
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

/// The last restore of an environment that somebody can take back: for a day, and only while all disks and
/// databases from before it are there.
pub async fn last(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<RestoreRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        restore_select!(),
        "WHERE r.environment_id = $1 AND r.undoes IS NULL AND r.state = 'done' \
           AND r.finished_at > now() - interval '24 hours' \
           AND NOT EXISTS (SELECT 1 FROM app_restores l WHERE l.environment_id = $1 AND l.id > r.id \
                             AND l.undoes IS NULL AND l.state IN ('done', 'undone')) \
           AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(r.disks) AS x(disk) \
                           LEFT JOIN service_volumes v ON v.id = (x.disk->>'old')::uuid \
                           WHERE x.disk ? 'old' AND (v.node_id IS DISTINCT FROM r.node_id OR v.lost_at IS NOT NULL)) \
           AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(r.databases) AS x(one) \
                           LEFT JOIN app_databases a ON a.id = (x.one->>'old')::uuid \
                           WHERE x.one ? 'old' AND (a.id IS NULL OR a.deleted_at IS NOT NULL)) \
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
    /// The services whose database comes back with them.
    pub databases: Json<Vec<String>>,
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
                 FROM jsonb_array_elements(r.disks) AS x(disk)) AS disks, \
                (SELECT coalesce(jsonb_agg(x.one->'service' ORDER BY x.one->>'service'), '[]') \
                 FROM jsonb_array_elements(r.databases) AS x(one)) AS databases \
         FROM app_restores r LEFT JOIN deployments d ON d.id = r.deployment_id \
         LEFT JOIN operations o ON o.id = r.operation_id AND r.state = 'running' \
         WHERE r.environment_id = $1 ORDER BY r.id DESC LIMIT 1"
    ))
    .bind(environment_id)
    .fetch_optional(db)
    .await
}

// ------------------------------------------------------------------ after a lost server

/// The apps whose disks went with a server and are in backups, and that wait for no restore: the smallest first. And
/// the projects of which a service that would start with its disk is without it. One whose image is gone too waits for a
/// deployment.
pub async fn without_disks(db: impl PgExecutor<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT e.id FROM environments e \
         WHERE e.kind = 'production' AND e.active_deployment_id IS NOT NULL \
           AND e.id IN (SELECT v.environment_id FROM service_volumes v \
                        WHERE v.lost_at IS NOT NULL AND v.deleted_at IS NULL AND v.backed_up \
                          AND (EXISTS (SELECT 1 FROM project_apps a WHERE a.project_id = v.project_id) \
                            OR EXISTS (SELECT 1 FROM service_runtimes r JOIN services s ON s.id = r.service_id \
                                       WHERE r.environment_id = v.environment_id AND r.deployment_id IS NOT NULL \
                                         AND r.paused_at IS NULL AND r.status_message IS DISTINCT FROM 'image_lost' \
                                         AND s.name = split_part(v.key, '/', 1) \
                                         AND r.config->'disks' ? split_part(v.key, '/', 2)))) \
           AND EXISTS (SELECT 1 FROM app_backup_sets s WHERE s.environment_id = e.id) \
           AND NOT EXISTS (SELECT 1 FROM app_restores r WHERE r.environment_id = e.id AND r.state IN ",
        open!(),
        ") ORDER BY (SELECT b.bytes FROM app_backups b JOIN app_backup_sets s ON s.id = b.set_id \
                     WHERE s.environment_id = e.id AND b.state = 'done' ORDER BY b.id DESC LIMIT 1) NULLS LAST, e.id"
    ))
    .fetch_all(db)
    .await
}

/// A time that the disks of an app were to come back, and what became of it.
#[derive(Clone, Debug, FromRow)]
pub struct Tried {
    pub set_id: Option<Uuid>,
    /// The disks, by their keys.
    pub keys: Vec<String>,
    /// Nobody has asked for it: a server was lost.
    pub by_itself: bool,
    /// A deployment needed them, and took the newest backup. Otherwise somebody has chosen one.
    pub by_deployment: bool,
    /// The word of its failure. None: it has not failed.
    pub why: Option<String>,
    pub finished_at: Option<OffsetDateTime>,
}

impl Tried {
    /// Whether its set is of no use for these disks: it did not have all of those that were asked for, and these are
    /// among them, or nobody has the way to it any more.
    pub fn in_vain_for(&self, wanted: &[String]) -> bool {
        match self.why.as_deref() {
            Some("moved") => true,
            Some("no_backup") => self.keys.iter().all(|key| wanted.contains(key)),
            _ => false,
        }
    }
}

pub async fn tried(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    since: OffsetDateTime,
) -> Result<Vec<Tried>, sqlx::Error> {
    sqlx::query_as(
        "SELECT r.set_id, r.finished_at, CASE WHEN r.state = 'failed' THEN split_part(r.error, ':', 1) END AS why, \
                ARRAY(SELECT x.disk->>'key' FROM jsonb_array_elements(r.disks) AS x(disk)) AS keys, \
                b.by_itself, r.newest AND NOT b.by_itself AS by_deployment \
         FROM app_restores r LEFT JOIN deployments d ON d.id = r.deployment_id \
         CROSS JOIN LATERAL (SELECT coalesce(d.created_by_type = 'system' AND d.source_kind = 'restart', true)) \
             AS b(by_itself) \
         WHERE r.environment_id = $1 AND r.created_at >= $2 ORDER BY r.id",
    )
    .bind(environment_id)
    .bind(since)
    .fetch_all(db)
    .await
}

/// The disks in the newest good backup of each of these sets, by their keys, as far as anybody knows here.
pub async fn saved_in(db: impl PgExecutor<'_>, sets: &[Uuid]) -> Result<Vec<(Uuid, Vec<String>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT DISTINCT ON (b.set_id) b.set_id, \
                ARRAY(SELECT x.disk->>'key' FROM jsonb_array_elements(b.disks) AS x(disk)) \
         FROM app_backups b WHERE b.set_id = ANY($1) AND b.state = 'done' ORDER BY b.set_id, b.id DESC",
    )
    .bind(sets)
    .fetch_all(db)
    .await
}

/// The restores of apps that have no container now: each is to run on the server that fills its disks. One without
/// disks runs anywhere, and so does a service of a project that has none.
pub async fn awaited(db: impl PgExecutor<'_>) -> Result<Vec<RestoreRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        restore_select!(),
        "JOIN deployments d ON d.id = r.deployment_id WHERE r.state IN ",
        open!(),
        " AND d.status NOT IN ",
        gone!(),
        " AND r.disks <> '[]' \
          AND NOT EXISTS (SELECT 1 FROM instances i WHERE i.environment_id = r.environment_id \
                            AND (i.spec ? 'volumes' \
                              OR (i.spec ? 'stack' AND NOT coalesce((i.spec->'stack'->>'joins')::boolean, false))))"
    ))
    .fetch_all(db)
    .await
}

/// About what the disks of a backup take on a server. `backup_id` None: of the newest one of its set. 0: nobody
/// here knows it.
pub async fn disk_bytes(db: impl PgExecutor<'_>, set_id: Uuid, backup_id: Option<Uuid>) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT coalesce(sum((x.disk->>'disk_bytes')::bigint), 0)::bigint \
         FROM (SELECT disks FROM app_backups WHERE set_id = $1 AND state = 'done' AND ($2::uuid IS NULL OR id = $2) \
               ORDER BY id DESC LIMIT 1) b CROSS JOIN LATERAL jsonb_array_elements(b.disks) AS x(disk)",
    )
    .bind(set_id)
    .bind(backup_id)
    .fetch_one(db)
    .await
}

/// Whether the disks of an environment are on their way back. Not any more once its deployment is over, also
/// before anybody has written that down.
pub async fn is_on_its_way(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT EXISTS (SELECT 1 FROM app_restores r JOIN deployments d ON d.id = r.deployment_id \
                        WHERE r.environment_id = $1 AND r.state IN ",
        open!(),
        " AND d.status NOT IN ",
        gone!(),
        ")"
    ))
    .bind(environment_id)
    .fetch_one(db)
    .await
}

// ------------------------------------------------------------------ on a server

/// What waits for this server the longest, and a deployment for it. Not one whose Postgres does not run there now.
pub async fn waiting(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Option<RestoreRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        restore_select!(),
        "JOIN deployments d ON d.id = r.deployment_id \
         WHERE r.state = 'waiting' AND r.node_id = $1 AND d.status NOT IN ",
        gone!(),
        " AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(r.databases) AS x(one) \
                          LEFT JOIN app_databases a ON a.id = (x.one->>'new')::uuid \
                          LEFT JOIN databases p ON p.id = a.database_id LEFT JOIN instances i ON i.id = p.instance_id \
                          WHERE i.node_id IS DISTINCT FROM r.node_id) \
         ORDER BY r.id LIMIT 1"
    ))
    .bind(node_id)
    .fetch_optional(db)
    .await
}

/// Its databases as their server knows them: `(service, the instance, the name there)`.
pub async fn to_fill(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<(String, Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT x.one->>'service', i.id, a.name \
         FROM app_restores r CROSS JOIN LATERAL jsonb_array_elements(r.databases) AS x(one) \
         JOIN app_databases a ON a.id = (x.one->>'new')::uuid AND a.deleted_at IS NULL \
         JOIN databases d ON d.id = a.database_id JOIN instances i ON i.id = d.instance_id AND i.node_id = r.node_id \
         WHERE r.id = $1 ORDER BY 1",
    )
    .bind(id)
    .fetch_all(db)
    .await
}

/// A server is told to fill its disks and databases.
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

/// All of it is there, and it is the deployment's turn. `backup`: the one that it came from.
pub async fn filled(db: impl PgExecutor<'_>, id: Uuid, backup: Option<Uuid>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_restores SET state = 'filled', backup_id = coalesce($2, backup_id) WHERE id = $1")
        .bind(id)
        .bind(backup)
        .execute(db)
        .await
        .map(|_| ())
}

/// Nothing comes of it, and its new disks and databases go. Those from before another restore are there as long as
/// they would have been. When the app is gone after it had taken the databases, they are the app's, and go as the
/// ones from before it a day later.
pub async fn failed(conn: &mut PgConnection, of: &RestoreRow, error: &str) -> Result<(), sqlx::Error> {
    if of.databases_at.is_none() {
        sqlx::query(
            "UPDATE app_databases SET filled_by = NULL, revision = revision + (filled_by IS NOT NULL)::int, \
                    delete_after = greatest(now(), (SELECT u.finished_at + interval '24 hours' \
                                                    FROM app_restores u WHERE u.id = $2)) \
             WHERE id = ANY($1) AND locked_at IS NOT NULL AND deleted_at IS NULL",
        )
        .bind(of.new_databases())
        .bind(of.undoes)
        .execute(&mut *conn)
        .await?;
    } else {
        drop_in_a_day(&mut *conn, &of.old_databases()).await?;
    }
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
    .execute(conn)
    .await
    .map(|_| ())
}

async fn drop_in_a_day(db: impl PgExecutor<'_>, databases: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE app_databases SET delete_after = now() + interval '24 hours' \
         WHERE id = ANY($1) AND locked_at IS NOT NULL AND deleted_at IS NULL",
    )
    .bind(databases)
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

/// One that waits for a server in vain.
#[derive(FromRow)]
pub struct Stranded {
    #[sqlx(flatten)]
    pub restore: RestoreRow,
    /// The Postgres with its databases is on another server now.
    pub moved: bool,
}

/// Those that have waited for this server for a day, or whose server is gone, or that have nothing to fill there.
pub async fn stranded(db: impl PgExecutor<'_>, node_id: Uuid) -> Result<Vec<Stranded>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        restore_columns!(),
        ", m.moved FROM app_restores r JOIN nodes n ON n.id = r.node_id \
         CROSS JOIN LATERAL (SELECT EXISTS (\
             SELECT 1 FROM jsonb_array_elements(r.databases) AS x(one) \
             JOIN app_databases a ON a.id = (x.one->>'new')::uuid JOIN databases d ON d.id = a.database_id \
             JOIN instances i ON i.id = d.instance_id WHERE i.node_id <> r.node_id) AS moved) m \
         WHERE r.node_id = $1 AND r.state = 'waiting' \
           AND (r.created_at < now() - interval '1 day' OR n.status = 'removed' OR m.moved)"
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

/// The app's logins lead to its new databases from now on. What each has taken the place of is in `databases`.
pub async fn changed_over(db: impl PgExecutor<'_>, id: Uuid, databases: &[ComesDatabase]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_restores SET databases = $2, databases_at = now() WHERE id = $1")
        .bind(id)
        .bind(Json(databases))
        .execute(db)
        .await
        .map(|_| ())
}

/// The app has the databases from before again, with the logins that they had, and nobody gets into the new ones.
/// These go as in [`failed`].
pub async fn go_back(conn: &mut PgConnection, of: &RestoreRow) -> Result<(), sqlx::Error> {
    // First: a service has one at a time.
    sqlx::query(
        "UPDATE app_databases SET locked_at = now(), revision = revision + 1, \
                delete_after = greatest(now(), (SELECT u.finished_at + interval '24 hours' \
                                                FROM app_restores u WHERE u.id = $2)) \
         WHERE id = ANY($1) AND locked_at IS NULL",
    )
    .bind(of.new_databases())
    .bind(of.undoes)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE app_databases SET locked_at = NULL, delete_after = NULL, revision = revision + 1 \
         WHERE id = ANY($1) AND deleted_at IS NULL",
    )
    .bind(of.old_databases())
    .execute(&mut *conn)
    .await?;
    let databases: Vec<_> = of.databases.iter().map(|one| ComesDatabase { old: None, ..one.clone() }).collect();
    sqlx::query("UPDATE app_restores SET databases = $2, databases_at = NULL WHERE id = $1")
        .bind(of.id)
        .bind(Json(databases))
        .execute(conn)
        .await
        .map(|_| ())
}

/// The new disks and databases are the app's from now on, and the old ones are there for one more day. The caller
/// holds the environment and the server.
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
    drop_in_a_day(&mut *conn, &of.old_databases()).await?;
    // One that this version of the app does not use after all.
    sqlx::query(
        "UPDATE app_databases SET filled_by = NULL, delete_after = now(), revision = revision + 1 \
         WHERE id = ANY($1) AND filled_by IS NOT NULL",
    )
    .bind(of.new_databases())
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
