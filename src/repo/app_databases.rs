//! The databases of a workspace's apps (0125, contract apps.md "Managed services"): each is a role
//! and a database of the same name in the workspace's one Postgres of the kind `apps`.
//!
//! A release writes a row while it holds its environment and the database controller marks it told
//! while it holds the Postgres and its nodes. Nobody who holds a node waits for a row here
//! ([`told`]), so a release may write one before or after it takes a node.

use serde::Serialize;
use serde_json::Value;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::db::scram::{self, ScramKeys};

/// Databases one Postgres may have, the locked ones too (fleet-protocol.md, `apps`).
pub const MAX_IN_ONE: i64 = 256;

/// The apps that a report of a Postgres names, by `$postgres`: a set of `reported.app` (jsonb). The
/// column has to be named: `app` alone is the column of `instances`.
macro_rules! reported_apps {
    ($postgres:literal) => {
        concat!(
            "jsonb_array_elements(CASE jsonb_typeof(",
            $postgres,
            "->'apps') WHEN 'array' THEN ",
            $postgres,
            "->'apps' ELSE '[]'::jsonb END) AS reported(app)"
        )
    };
}

/// Who may come in and where to, as a release says it.
#[derive(Clone, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    pub database: String,
    pub stored_key: Vec<u8>,
    pub server_key: Vec<u8>,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login").field("user", &self.user).field("database", &self.database).finish_non_exhaustive()
    }
}

/// One as the releases of its environment see it, with how far its Postgres is.
#[derive(Clone, FromRow)]
pub struct AppDatabaseRow {
    pub id: Uuid,
    pub database_id: Uuid,
    pub service: String,
    pub name: String,
    pub app_user: String,
    pub app_database: String,
    pub iterations: i32,
    pub salt: Vec<u8>,
    pub stored_key: Vec<u8>,
    pub server_key: Vec<u8>,
    pub wished_at: OffsetDateTime,
    pub previous_user: Option<String>,
    pub previous_database: Option<String>,
    pub previous_stored_key: Option<Vec<u8>>,
    pub previous_server_key: Option<Vec<u8>>,
    pub extensions: Vec<String>,
    pub asked_at: Option<OffsetDateTime>,
    pub locked_at: Option<OffsetDateTime>,
    /// Everything about it is in the spec of its Postgres.
    pub told: bool,
    /// Its Postgres (`databases`), and whether that runs, or sleeps, with the spec it has now.
    pub status: String,
    pub status_message: Option<String>,
    pub settled: bool,
    /// What the agent said of this one last (`ready`, `locked`, `failed`).
    pub state: Option<String>,
    pub message: Option<String>,
}

impl AppDatabaseRow {
    pub fn login(&self) -> Login {
        Login {
            user: self.app_user.clone(),
            database: self.app_database.clone(),
            stored_key: self.stored_key.clone(),
            server_key: self.server_key.clone(),
        }
    }

    pub fn previous(&self) -> Option<Login> {
        Some(Login {
            user: self.previous_user.clone()?,
            database: self.previous_database.clone()?,
            stored_key: self.previous_stored_key.clone()?,
            server_key: self.previous_server_key.clone()?,
        })
    }
}

/// Those of an environment that are not dropped and will not be, the last locked first.
pub async fn of_environment(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<AppDatabaseRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT a.id, a.database_id, a.service, a.name, a.app_user, a.app_database, a.iterations, a.salt, \
                a.stored_key, a.server_key, a.wished_at, a.previous_user, a.previous_database, \
                a.previous_stored_key, a.previous_server_key, a.extensions, a.asked_at, a.locked_at, \
                a.told >= a.revision AS told, d.status, d.status_message, \
                COALESCE(i.state IN ('running', 'sleeping') AND i.state_generation = i.generation, false) AS settled, \
                r.app->>'state' AS state, r.app->>'message' AS message \
         FROM app_databases a JOIN databases d ON d.id = a.database_id \
         LEFT JOIN instances i ON i.id = d.instance_id \
         LEFT JOIN LATERAL (SELECT reported.app FROM ",
        reported_apps!("i.postgres"),
        " WHERE reported.app->>'name' = a.name LIMIT 1) r ON true \
         WHERE a.environment_id = $1 AND a.delete_after IS NULL ORDER BY a.locked_at DESC NULLS FIRST, a.id",
    ))
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// One that an app uses, and where it is.
#[derive(Clone, Debug, FromRow)]
pub struct InUse {
    pub service: String,
    pub name: String,
    /// Its Postgres has been told of it.
    pub told: bool,
    /// None: its Postgres runs nowhere now.
    pub instance_id: Option<Uuid>,
    pub node_id: Option<Uuid>,
}

impl InUse {
    /// Where it can be saved.
    pub fn server(&self) -> Option<Uuid> {
        self.node_id.filter(|_| self.told)
    }
}

/// Those that the app of an environment uses now, by their services.
pub async fn in_use(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<InUse>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.service, a.name, a.told > 0 AS told, i.id AS instance_id, i.node_id \
         FROM app_databases a JOIN databases d ON d.id = a.database_id LEFT JOIN instances i ON i.id = d.instance_id \
         WHERE a.environment_id = $1 AND a.locked_at IS NULL ORDER BY a.service",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

pub struct NewAppDatabase<'a> {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub service: &'a str,
    pub database_id: Uuid,
    pub name: &'a str,
    pub user: &'a str,
    pub database: &'a str,
    /// Of the password that the app has.
    pub keys: &'a ScramKeys,
    /// Of the role's own.
    pub role: &'a ScramKeys,
    pub client_key: &'a Sealed,
    pub extensions: &'a [String],
    /// The restore that fills it: until the app takes it nobody gets in, and it goes when nothing comes of that.
    pub filled_by: Option<Uuid>,
}

pub async fn insert(db: impl PgExecutor<'_>, a: &NewAppDatabase<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO app_databases (id, workspace_id, project_id, environment_id, service, database_id, name, \
                                    app_user, app_database, iterations, salt, stored_key, server_key, \
                                    role_iterations, role_salt, role_stored_key, role_server_key, \
                                    client_key_key_id, client_key_sealed, extensions, filled_by, asked_at, \
                                    locked_at, delete_after) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, \
                 CASE WHEN $21::uuid IS NULL THEN now() END, CASE WHEN $21::uuid IS NOT NULL THEN now() END, \
                 CASE WHEN $21::uuid IS NOT NULL THEN now() + interval '14 days' END)",
    )
    .bind(a.id)
    .bind(a.workspace_id)
    .bind(a.project_id)
    .bind(a.environment_id)
    .bind(a.service)
    .bind(a.database_id)
    .bind(a.name)
    .bind(a.user)
    .bind(a.database)
    .bind(iterations(a.keys))
    .bind(&a.keys.salt)
    .bind(&a.keys.stored_key[..])
    .bind(&a.keys.server_key[..])
    .bind(iterations(a.role))
    .bind(&a.role.salt)
    .bind(&a.role.stored_key[..])
    .bind(&a.role.server_key[..])
    .bind(&a.client_key.key_id)
    .bind(&a.client_key.blob)
    .bind(a.extensions)
    .bind(a.filled_by)
    .execute(db)
    .await
    .map(|_| ())
}

fn iterations(keys: &ScramKeys) -> i32 {
    i32::try_from(keys.iterations).unwrap_or(i32::MAX)
}

/// What a release changes of one.
pub struct Wished<'a> {
    pub service: &'a str,
    pub login: &'a Login,
    pub previous: Option<&'a Login>,
    pub extensions: &'a [String],
    /// Its Postgres has to be told: it was locked, or it needs another extension.
    pub tell: bool,
}

/// Opens it, if it was locked. `wished_at` stays while the login does.
pub async fn update(db: impl PgExecutor<'_>, id: Uuid, w: &Wished<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE app_databases \
         SET service = $2, app_user = $3, app_database = $4, stored_key = $5, server_key = $6, \
             wished_at = CASE WHEN (app_user, app_database, stored_key, server_key) = ($3, $4, $5, $6) \
                              THEN wished_at ELSE now() END, \
             previous_user = $7, previous_database = $8, previous_stored_key = $9, previous_server_key = $10, \
             extensions = $11, locked_at = NULL, revision = revision + CASE WHEN $12 THEN 1 ELSE 0 END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(w.service)
    .bind(&w.login.user)
    .bind(&w.login.database)
    .bind(&w.login.stored_key)
    .bind(&w.login.server_key)
    .bind(w.previous.map(|p| p.user.as_str()))
    .bind(w.previous.map(|p| p.database.as_str()))
    .bind(w.previous.map(|p| p.stored_key.as_slice()))
    .bind(w.previous.map(|p| p.server_key.as_slice()))
    .bind(w.extensions)
    .bind(w.tell)
    .execute(db)
    .await
    .map(|_| ())
}

/// A release waits for it: the environment is looked at again when its Postgres has it ([`waiting`]).
pub async fn asked(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_databases SET asked_at = now() WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

/// Whether the containers that run in an environment came after `since`: its release went through.
pub async fn released_since(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    since: OffsetDateTime,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM environments e JOIN deployments d ON d.id = e.active_deployment_id \
                        WHERE e.id = $1 AND COALESCE(d.switched_at, d.finished_at) >= $2)",
    )
    .bind(environment_id)
    .bind(since)
    .fetch_one(db)
    .await
}

/// The release of an environment is through and what was before it is gone. Those of its services
/// that it has not (`keep`) are locked and stay, and the logins of the one before end. Returns
/// whether anything changed, and whether a Postgres has to be told.
pub async fn release(
    conn: &mut PgConnection,
    environment_id: Uuid,
    keep: &[&str],
) -> Result<(bool, bool), sqlx::Error> {
    sqlx::query_as(
        "WITH u AS (UPDATE app_databases \
                    SET locked_at = CASE WHEN service = ANY($2) THEN NULL ELSE now() END, \
                        revision = revision + CASE WHEN service = ANY($2) THEN 0 ELSE 1 END, \
                        previous_user = NULL, previous_database = NULL, \
                        previous_stored_key = NULL, previous_server_key = NULL \
                    WHERE environment_id = $1 AND locked_at IS NULL \
                      AND (service <> ALL($2) OR previous_user IS NOT NULL) \
                    RETURNING locked_at) \
         SELECT count(*) > 0, count(locked_at) > 0 FROM u",
    )
    .bind(environment_id)
    .bind(keep)
    .fetch_one(conn)
    .await
}

/// Their project, their environment or their workspace goes: nobody gets in any more, and `after`
/// hours later they are dropped. Those of its add-ons go with it, and those of a preview's at once.
/// Returns whether there was one.
pub async fn end(
    db: impl PgExecutor<'_>,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
    after: i32,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "WITH added AS (SELECT a.inside_id, e.kind = 'preview' AS at_once \
                        FROM addons a JOIN environments e ON e.id = a.environment_id \
                        WHERE e.project_id = $1 OR e.id = $2) \
         UPDATE app_databases \
         SET locked_at = COALESCE(locked_at, now()), \
             delete_after = CASE WHEN environment_id IN (SELECT inside_id FROM added WHERE at_once) THEN now() \
                                 ELSE now() + make_interval(hours => $3) END, \
             revision = revision + CASE WHEN locked_at IS NULL THEN 1 ELSE 0 END, \
             previous_user = NULL, previous_database = NULL, previous_stored_key = NULL, previous_server_key = NULL \
         WHERE deleted_at IS NULL \
           AND (project_id = $1 OR environment_id = $2 OR environment_id IN (SELECT inside_id FROM added)) \
           AND (delete_after IS NULL OR environment_id IN (SELECT inside_id FROM added WHERE at_once))",
    )
    .bind(project_id)
    .bind(environment_id)
    .bind(after)
    .execute(db)
    .await?;
    Ok(done.rows_affected() > 0)
}

// ------------------------------------------------------------------ the Postgres

/// The workspace's Postgres for its apps, if it has one.
pub async fn instance_of(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM databases WHERE workspace_id = $1 AND kind = 'apps' AND status <> 'deleting'")
        .bind(workspace_id)
        .fetch_optional(db)
        .await
}

/// Whether the caller's transaction may make it: one at a time, and nobody waits for another.
pub async fn try_make(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended('oxarium.apps_postgres:' || $1::text, 0))")
        .bind(workspace_id)
        .fetch_one(db)
        .await
}

/// How many it has, the locked ones too.
pub async fn count(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM app_databases WHERE database_id = $1 AND deleted_at IS NULL")
        .bind(database_id)
        .fetch_one(db)
        .await
}

/// How many of them an app uses now, or as soon as they are filled.
pub async fn count_open(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM app_databases WHERE database_id = $1 AND (locked_at IS NULL OR filled_by IS NOT NULL)",
    )
    .bind(database_id)
    .fetch_one(db)
    .await
}

/// The Postgres is deleted, and every database in it.
pub async fn forget_all(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM app_databases WHERE database_id = $1").bind(database_id).execute(db).await.map(|_| ())
}

pub async fn forget(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM app_databases WHERE id = ANY($1)").bind(ids).execute(db).await.map(|_| ())
}

/// What the spec of a Postgres says of one app.
#[derive(Clone, FromRow)]
pub struct SpecRow {
    pub id: Uuid,
    pub revision: i64,
    pub name: String,
    pub role_iterations: i32,
    pub role_salt: Vec<u8>,
    pub role_stored_key: Vec<u8>,
    pub role_server_key: Vec<u8>,
    pub extensions: Vec<String>,
    pub connections: i32,
    pub limit_bytes: Option<i64>,
    pub locked: bool,
    /// Dropped: not in the spec, which says that it is told.
    pub deleted: bool,
}

impl SpecRow {
    pub fn verifier(&self) -> String {
        scram::verifier(
            u32::try_from(self.role_iterations).unwrap_or(scram::ITERATIONS),
            &self.role_salt,
            &self.role_stored_key,
            &self.role_server_key,
        )
    }
}

/// One that a restore fills is open there: what fills it signs in as its role. The routers lead nobody to it.
pub async fn for_spec(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<Vec<SpecRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, revision, name, role_iterations, role_salt, role_stored_key, role_server_key, extensions, \
                connections, limit_bytes, locked_at IS NOT NULL AND filled_by IS NULL AS locked, \
                deleted_at IS NOT NULL AS deleted \
         FROM app_databases WHERE database_id = $1 AND (deleted_at IS NULL OR told < revision) ORDER BY name",
    )
    .bind(database_id)
    .fetch_all(db)
    .await
}

/// The spec says what these rows said. One that a release is changing right now is passed over: the
/// caller holds nodes, and that release may want one. It stays due, and so does one that changed
/// since it was read.
pub async fn told(db: impl PgExecutor<'_>, rows: &[SpecRow]) -> Result<(), sqlx::Error> {
    if rows.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let revisions: Vec<i64> = rows.iter().map(|r| r.revision).collect();
    sqlx::query(
        "WITH t AS MATERIALIZED \
           (SELECT a.id, r.revision FROM app_databases a \
            JOIN UNNEST($1::uuid[], $2::bigint[]) AS r(id, revision) ON r.id = a.id \
            WHERE a.told < r.revision ORDER BY a.id FOR UPDATE OF a SKIP LOCKED) \
         UPDATE app_databases a SET told = t.revision FROM t WHERE a.id = t.id",
    )
    .bind(&ids)
    .bind(&revisions)
    .execute(db)
    .await
    .map(|_| ())
}

/// Postgres that run without something they have to be told.
pub async fn due(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT d.id FROM databases d \
         WHERE d.id IN (SELECT database_id FROM app_databases WHERE told < revision) AND d.status <> 'deleting' \
           AND EXISTS (SELECT 1 FROM instances i WHERE i.database_id = d.id) \
         ORDER BY d.id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// One whose day is over, and the instance that has to drop it.
#[derive(Clone, Debug, FromRow)]
pub struct DropRow {
    pub id: Uuid,
    pub database_id: Uuid,
    pub name: String,
    pub instance_id: Uuid,
    pub node_id: Uuid,
}

/// One for each Postgres that serves: an operation of a kind is open once for a database. One that
/// failed is tried again an hour later, after the others. Its server drops none that it has not been
/// told to lock.
pub async fn to_drop(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<DropRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT DISTINCT ON (a.database_id) a.id, a.database_id, a.name, i.id AS instance_id, i.node_id \
         FROM app_databases a JOIN databases d ON d.id = a.database_id AND d.status = 'ready' AND d.op IS NULL \
         JOIN instances i ON i.id = d.instance_id AND i.state IN ('running', 'sleeping') \
         WHERE a.delete_after <= now() AND (a.deleted_at IS NULL OR a.deleted_at < a.delete_after) \
           AND a.told >= a.revision \
           AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.database_id = a.database_id \
                             AND o.kind = 'postgres.app_database.delete' AND o.state IN ('pending', 'running')) \
         ORDER BY a.database_id, a.delete_after LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// The agent dropped it, or could not: then again an hour later.
pub async fn drop_ended(
    conn: &mut PgConnection,
    database_id: Uuid,
    name: &str,
    dropped: bool,
) -> Result<(), sqlx::Error> {
    if !dropped {
        return sqlx::query(
            "UPDATE app_databases SET delete_after = now() + interval '1 hour' \
             WHERE database_id = $1 AND name = $2 AND delete_after IS NOT NULL",
        )
        .bind(database_id)
        .bind(name)
        .execute(conn)
        .await
        .map(|_| ());
    }
    // Its secrets go with it. No backup reaches back further than the others that are forgotten here.
    sqlx::query(
        "WITH old AS (DELETE FROM app_databases \
                      WHERE database_id = $1 AND name <> $2 AND deleted_at < now() - interval '90 days' \
                        AND deleted_at >= delete_after) \
         UPDATE app_databases \
         SET deleted_at = now(), delete_after = LEAST(delete_after, now()), revision = revision + 1, \
             stored_key = '', server_key = '', client_key_sealed = '', role_stored_key = '', role_server_key = '' \
         WHERE database_id = $1 AND name = $2 AND delete_after IS NOT NULL",
    )
    .bind(database_id)
    .bind(name)
    .execute(conn)
    .await
    .map(|_| ())
}

/// A Postgres went back to its backups: what was dropped since may be there again, and goes again.
pub async fn came_back(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE app_databases SET delete_after = now() WHERE database_id = $1 AND deleted_at IS NOT NULL")
        .bind(database_id)
        .execute(db)
        .await
        .map(|_| ())
}

/// The environments whose releases wait for one of these Postgres, by the instance that serves it or
/// by itself.
pub async fn waiting(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<Vec<Uuid>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_scalar(
        "SELECT DISTINCT a.environment_id FROM app_databases a JOIN databases d ON d.id = a.database_id \
         WHERE d.kind = 'apps' AND (d.id = ANY($1) OR d.instance_id = ANY($1)) \
           AND a.locked_at IS NULL AND a.asked_at > now() - interval '1 hour'",
    )
    .bind(ids)
    .fetch_all(db)
    .await
}

/// The agents of every node that could have a Postgres: (node, version).
pub async fn agents(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, Option<String>)>, sqlx::Error> {
    sqlx::query_as("SELECT id, agent_version FROM nodes WHERE status <> 'removed'").fetch_all(db).await
}

/// The versions that database routers said they are, on servers that are not down.
pub async fn routers(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT r.router_version FROM router_reports r JOIN instances i ON i.id = r.instance_id \
         JOIN system_workloads w ON w.id = i.workload_id AND w.spec->>'identity' = 'db-router' \
         JOIN nodes n ON n.id = i.node_id AND n.status <> 'removed' AND n.health <> 'down'",
    )
    .fetch_all(db)
    .await
}

// ------------------------------------------------------------------ back from a backup

/// The Postgres that a workspace's apps have now, and the server that it runs on.
pub async fn server_of(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Option<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, i.node_id FROM databases d JOIN instances i ON i.id = d.instance_id \
         WHERE d.workspace_id = $1 AND d.kind = 'apps' AND d.status <> 'deleting'",
    )
    .bind(workspace_id)
    .fetch_optional(db)
    .await
}

/// Of those that are not dropped: the service, and with what the password of a login is made into keys.
pub async fn filled(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<Vec<(Uuid, String, Vec<u8>, i32)>, sqlx::Error> {
    sqlx::query_as("SELECT id, service, salt, iterations FROM app_databases WHERE id = ANY($1) AND deleted_at IS NULL")
        .bind(ids)
        .fetch_all(db)
        .await
}

/// Nobody gets into these any more, because others take their places. They stay: whether the app goes on without
/// them is known only at the end of the deployment.
pub async fn give_way(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE app_databases SET locked_at = now(), delete_after = now() + interval '14 days', \
                revision = revision + 1 \
         WHERE id = ANY($1) AND locked_at IS NULL",
    )
    .bind(ids)
    .execute(db)
    .await
    .map(|_| ())
}

/// It is what this service of its app uses from now on, with this login.
pub async fn take_place(
    db: impl PgExecutor<'_>,
    id: Uuid,
    service: &str,
    login: &Login,
    extensions: &[String],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE app_databases \
         SET service = $2, app_user = $3, app_database = $4, stored_key = $5, server_key = $6, wished_at = now(), \
             previous_user = NULL, previous_database = NULL, previous_stored_key = NULL, previous_server_key = NULL, \
             extensions = $7, filled_by = NULL, locked_at = NULL, delete_after = NULL, revision = revision + 1 \
         WHERE id = $1",
    )
    .bind(id)
    .bind(service)
    .bind(&login.user)
    .bind(&login.database)
    .bind(&login.stored_key)
    .bind(&login.server_key)
    .bind(extensions)
    .execute(db)
    .await
    .map(|_| ())
}

/// Whether the Postgres of each of these has said that nobody gets in any more. One that is dropped needs no word.
pub async fn are_locked(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT NOT EXISTS (SELECT 1 FROM app_databases a JOIN databases d ON d.id = a.database_id \
                            LEFT JOIN instances i ON i.id = d.instance_id \
                            WHERE a.id = ANY($1) AND a.deleted_at IS NULL \
                              AND NOT EXISTS (SELECT 1 FROM ",
        reported_apps!("i.postgres"),
        " WHERE reported.app->>'name' = a.name AND reported.app->>'state' = 'locked'))",
    ))
    .bind(ids)
    .fetch_one(db)
    .await
}

// ------------------------------------------------------------------ routes

/// What the database routers need of one that is open.
#[derive(FromRow)]
pub struct RouteRow {
    pub database_id: Uuid,
    pub environment_id: Uuid,
    #[sqlx(rename = "ref")]
    pub db_ref: String,
    pub name: String,
    pub app_user: String,
    pub app_database: String,
    pub iterations: i32,
    pub salt: Vec<u8>,
    pub stored_key: Vec<u8>,
    pub server_key: Vec<u8>,
    pub previous_user: Option<String>,
    pub previous_database: Option<String>,
    pub previous_stored_key: Option<Vec<u8>>,
    pub previous_server_key: Option<Vec<u8>>,
    pub role_server_key: Vec<u8>,
    pub client_key_key_id: String,
    pub client_key_sealed: Vec<u8>,
}

pub async fn route_rows(conn: &mut PgConnection) -> Result<Vec<RouteRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.database_id, a.environment_id, d.ref, a.name, a.app_user, a.app_database, a.iterations, a.salt, \
                a.stored_key, a.server_key, a.previous_user, a.previous_database, a.previous_stored_key, \
                a.previous_server_key, a.role_server_key, a.client_key_key_id, a.client_key_sealed \
         FROM app_databases a JOIN databases d ON d.id = a.database_id AND d.status <> 'deleting' \
         WHERE a.locked_at IS NULL \
           AND NOT EXISTS (SELECT 1 FROM workspaces w WHERE w.id = a.workspace_id AND w.status = 'pending_deletion') \
         ORDER BY a.environment_id, a.name",
    )
    .fetch_all(conn)
    .await
}

/// A container of an environment with such a database, where the routers may ask its node about it.
#[derive(FromRow)]
pub struct RouteInstance {
    pub environment_id: Uuid,
    pub id: Uuid,
    pub node_id: Uuid,
    pub address: String,
    pub overlay_address: String,
}

pub async fn route_instances(conn: &mut PgConnection) -> Result<Vec<RouteInstance>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.environment_id, i.id, i.node_id, i.address, n.overlay_address \
         FROM instances i JOIN nodes n ON n.id = i.node_id \
         WHERE i.kind = 'container' AND i.address IS NOT NULL AND n.overlay_address IS NOT NULL \
           AND i.environment_id IN (SELECT environment_id FROM app_databases WHERE locked_at IS NULL) \
         ORDER BY i.environment_id, i.id",
    )
    .fetch_all(conn)
    .await
}

// ------------------------------------------------------------------ lists

/// One of the apps that use a workspace's Postgres.
#[derive(Clone, Debug, FromRow, Serialize)]
pub struct ListRow {
    pub project_id: Uuid,
    pub project_name: String,
    pub service: String,
    pub bytes_used: Option<i64>,
}

pub async fn list(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<Vec<ListRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT a.project_id, p.name AS project_name, a.service, \
                CASE jsonb_typeof(r.app->'bytes_used') WHEN 'number' THEN (r.app->>'bytes_used')::bigint END \
                  AS bytes_used \
         FROM app_databases a JOIN projects p ON p.id = a.project_id JOIN databases d ON d.id = a.database_id \
         LEFT JOIN instances i ON i.id = d.instance_id \
         LEFT JOIN LATERAL (SELECT reported.app FROM ",
        reported_apps!("i.postgres"),
        " WHERE reported.app->>'name' = a.name LIMIT 1) r ON true \
         WHERE a.database_id = $1 AND a.locked_at IS NULL ORDER BY lower(p.name), a.service, a.id",
    ))
    .bind(database_id)
    .fetch_all(db)
    .await
}

/// How large each database of an environment's app was at the last report, by its service in the compose file.
pub async fn sizes(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<(String, i64)>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT a.service, (r.app->>'bytes_used')::bigint \
         FROM app_databases a JOIN databases d ON d.id = a.database_id JOIN instances i ON i.id = d.instance_id \
         JOIN LATERAL (SELECT reported.app FROM ",
        reported_apps!("i.postgres"),
        " WHERE reported.app->>'name' = a.name AND jsonb_typeof(reported.app->'bytes_used') = 'number' LIMIT 1) r \
           ON true \
         WHERE a.environment_id = $1 AND a.locked_at IS NULL",
    ))
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// Entries of a report's `apps` that are kept: what a Postgres may have, and as many again that a
/// restore brought back.
const REPORTED_MAX: usize = 2 * 256;
/// Characters of one's message that are kept.
const REPORTED_MESSAGE_MAX: usize = 200;

/// A report's `apps` as it is stored: only what is known here, each short. The agent names every
/// database it finds, and a long list must not make its whole report invalid.
pub fn reported(apps: &Value) -> Value {
    let entries = apps.as_array().map(Vec::as_slice).unwrap_or_default();
    let known = entries.iter().take(REPORTED_MAX).filter_map(|app| {
        let name = app["name"].as_str().filter(|n| n.len() <= 63)?;
        let state = app["state"].as_str().filter(|s| matches!(*s, "ready" | "locked" | "failed"))?;
        let mut kept = serde_json::json!({ "name": name, "state": state });
        if let Some(bytes) = app["bytes_used"].as_i64().filter(|b| *b >= 0) {
            kept["bytes_used"] = bytes.into();
        }
        if app["over_limit"] == true {
            kept["over_limit"] = true.into();
        }
        if let Some(message) = app["message"].as_str() {
            kept["message"] = message.chars().take(REPORTED_MESSAGE_MAX).collect::<String>().into();
        }
        Some(kept)
    });
    Value::Array(known.collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_long_report_is_cut_and_not_refused() {
        let long = "é".repeat(4000);
        let app = |n: usize| {
            let name = format!("a_{n:08}");
            json!({ "name": name, "state": "failed", "bytes_used": 7, "message": long, "x": 1 })
        };
        let kept = reported(&Value::Array((0..2000).map(app).collect()));
        let list = kept.as_array().map(Vec::as_slice).unwrap_or_default();
        assert_eq!(list.len(), REPORTED_MAX);
        assert_eq!(list[1]["name"], "a_00000001");
        assert_eq!(list[1]["message"].as_str().map(|m| m.chars().count()), Some(REPORTED_MESSAGE_MAX));
        assert!(list[1].get("x").is_none());

        let odd = json!([{ "name": "a_1", "state": "gone" }, 5, { "state": "ready" },
                         { "name": "a_2", "state": "ready", "bytes_used": null, "over_limit": true }]);
        assert_eq!(reported(&odd), json!([{ "name": "a_2", "state": "ready", "over_limit": true }]));
        assert_eq!(reported(&json!({ "a": 1 })), json!([]));
    }
}
