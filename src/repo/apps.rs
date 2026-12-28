//! The SQL of apps from compose files (contract apps.md "Model"): what each deployment was made
//! from, its containers, and the disks that outlive them.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::domain::Actor;
use crate::repo::databases::VolumeReport;

// ------------------------------------------------------------------ projects

/// What a project was made for.
#[derive(Clone, Debug, FromRow)]
pub struct AppRow {
    pub project_id: Uuid,
    /// None: a file of one's own.
    pub slug: Option<String>,
    /// None: as the project is called.
    pub name: Option<String>,
    pub installed_at: OffsetDateTime,
}

/// The app of a project becomes this one; who installed it first stays.
pub async fn put_app(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    slug: Option<&str>,
    name: Option<&str>,
    by: &Actor,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO project_apps (project_id, slug, name, installed_by_type, installed_by_id, installed_by_name) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (project_id) DO UPDATE SET slug = EXCLUDED.slug, name = EXCLUDED.name",
    )
    .bind(project_id)
    .bind(slug)
    .bind(name)
    .bind(by.kind.as_str())
    .bind(by.id)
    .bind(&by.name)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn app(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<AppRow>, sqlx::Error> {
    sqlx::query_as("SELECT project_id, slug, name, installed_at FROM project_apps WHERE project_id = $1")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

/// Which of these projects are apps.
pub async fn apps_of(db: impl PgExecutor<'_>, project_ids: &[Uuid]) -> Result<Vec<AppRow>, sqlx::Error> {
    if project_ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as("SELECT project_id, slug, name, installed_at FROM project_apps WHERE project_id = ANY($1)")
        .bind(project_ids)
        .fetch_all(db)
        .await
}

// ------------------------------------------------------------------ compose files in repositories

/// The compose file of its repository that a project runs.
#[derive(FromRow)]
pub struct ProjectCompose {
    /// Its path from the top of the repository.
    pub file: String,
    pub key_id: String,
    /// What somebody has said about it ([`crate::apps::repository::Chosen`]).
    pub sealed: Vec<u8>,
}

pub async fn project_compose(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<ProjectCompose>, sqlx::Error> {
    sqlx::query_as("SELECT file, key_id, sealed FROM project_compose WHERE project_id = $1")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

pub async fn compose_file_of(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT file FROM project_compose WHERE project_id = $1")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

pub async fn put_project_compose(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    file: &str,
    sealed: &Sealed,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO project_compose (project_id, file, key_id, sealed) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (project_id) DO UPDATE \
         SET file = EXCLUDED.file, key_id = EXCLUDED.key_id, sealed = EXCLUDED.sealed, updated_at = now()",
    )
    .bind(project_id)
    .bind(file)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

/// `false`: the project had none.
pub async fn delete_project_compose(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("DELETE FROM project_compose WHERE project_id = $1").bind(project_id).execute(db).await?;
    Ok(done.rows_affected() == 1)
}

/// The project gets another repository, and nothing of the file has run yet: it is no choice for that one.
pub async fn drop_unused_compose(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM project_compose c WHERE c.project_id = $1 \
         AND NOT EXISTS (SELECT 1 FROM project_apps a WHERE a.project_id = c.project_id)",
    )
    .bind(project_id)
    .execute(db)
    .await
    .map(|_| ())
}

/// What the build of a deployment that failed has found, in place of what an earlier one of its environment had.
pub async fn put_found(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    deployment_id: Uuid,
    sealed: &Sealed,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO found_compose (environment_id, deployment_id, key_id, sealed) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (environment_id) DO UPDATE \
         SET deployment_id = EXCLUDED.deployment_id, key_id = EXCLUDED.key_id, sealed = EXCLUDED.sealed, \
             created_at = now()",
    )
    .bind(environment_id)
    .bind(deployment_id)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn found(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Option<Sealed>, sqlx::Error> {
    let row: Option<(String, Vec<u8>)> =
        sqlx::query_as("SELECT key_id, sealed FROM found_compose WHERE deployment_id = $1")
            .bind(deployment_id)
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(key_id, blob)| Sealed { key_id, blob }))
}

pub async fn forget_found(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM found_compose WHERE environment_id = $1")
        .bind(environment_id)
        .execute(db)
        .await
        .map(|_| ())
}

// ------------------------------------------------------------------ sources

pub struct NewSource<'a> {
    pub id: Uuid,
    pub project_id: Uuid,
    /// The app of the catalogue and its revision. None: a file of one's own.
    pub from: Option<(&'a str, &'a str)>,
    pub sealed: &'a Sealed,
}

pub async fn insert_source(db: impl PgExecutor<'_>, s: &NewSource<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO app_sources (id, project_id, slug, revision, key_id, sealed) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(s.id)
    .bind(s.project_id)
    .bind(s.from.map(|(slug, _)| slug))
    .bind(s.from.map(|(_, revision)| revision))
    .bind(&s.sealed.key_id)
    .bind(&s.sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

/// What a deployment was made from ([`crate::apps::source`]).
#[derive(FromRow)]
pub struct SourceRow {
    pub id: Uuid,
    pub slug: Option<String>,
    pub revision: Option<String>,
    pub key_id: String,
    pub sealed: Vec<u8>,
}

/// One of the sources that count in an environment, and what its deployment is there.
#[derive(FromRow)]
pub struct VersionRow {
    #[sqlx(flatten)]
    pub source: SourceRow,
    /// It serves the environment now.
    pub serves: bool,
    /// It is on its way.
    pub open: bool,
    /// Nobody took it back, and it needs no yes, or a person has said so.
    pub wanted: bool,
}

macro_rules! wanted {
    ($deployment:literal) => {
        concat!(
            "(",
            $deployment,
            ".status NOT IN ('canceled', 'superseded') AND COALESCE(",
            $deployment,
            ".status_message, '') NOT IN ('approval_rejected', 'approval_expired') AND NOT (",
            $deployment,
            ".needs_approval AND ",
            $deployment,
            ".status IN ('queued', 'planned', 'awaiting_approval')))"
        )
    };
}

macro_rules! newest_source {
    () => {
        concat!(
            "(SELECT n.id FROM deployments n WHERE n.environment_id = e.id AND n.app_source_id IS NOT NULL ORDER BY ",
            wanted!("n"),
            " DESC, n.number DESC LIMIT 1)"
        )
    };
}

/// The source of the newest deployment of an environment that somebody wanted, whatever became of
/// it, and the source of the one that serves. The newest one is first; often they are the same one.
///
/// Not wanted is what somebody canceled or replaced before it began, and what still needs a
/// person's yes or got a no: an agent's proposal is not what the next change begins with, unless
/// there is nothing else.
pub async fn sources_of(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<VersionRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT s.id, s.slug, s.revision, s.key_id, s.sealed, \
                (d.id = e.active_deployment_id) IS TRUE AS serves, \
                d.status NOT IN ('ready', 'failed', 'canceled', 'superseded') AS open, ",
        wanted!("d"),
        " AS wanted \
         FROM environments e \
         JOIN deployments d ON d.environment_id = e.id \
         JOIN app_sources s ON s.id = d.app_source_id \
         WHERE e.id = $1 AND (d.id = e.active_deployment_id OR d.id = ",
        newest_source!(),
        ") ORDER BY (d.id = ",
        newest_source!(),
        ") DESC"
    ))
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// The first of [`sources_of`] by its id: the one that the next change begins with.
pub async fn newest_source(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(concat!(
        "SELECT d.app_source_id FROM environments e JOIN deployments d ON d.id = ",
        newest_source!(),
        " WHERE e.id = $1"
    ))
    .bind(environment_id)
    .fetch_optional(db)
    .await
}

/// The source of one deployment.
pub async fn source_of(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<Option<SourceRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.id, s.slug, s.revision, s.key_id, s.sealed \
         FROM deployments d JOIN app_sources s ON s.id = d.app_source_id WHERE d.id = $1",
    )
    .bind(deployment_id)
    .fetch_optional(db)
    .await
}

/// Deletes the files that no deployment is made from any more, with whatever people have pasted into them: those of
/// versions that neither serve nor are on their way, that nobody can go back to, and that the next change does not
/// begin with. A day is left to look at one that failed.
pub async fn forget_sources(db: impl PgExecutor<'_>, limit: i64) -> Result<u64, sqlx::Error> {
    sqlx::query(concat!(
        "DELETE FROM app_sources WHERE id IN ( \
             SELECT s.id FROM app_sources s \
             WHERE s.created_at < now() - interval '1 day' AND NOT EXISTS ( \
                 SELECT 1 FROM deployments d JOIN environments e ON e.id = d.environment_id \
                 WHERE d.app_source_id = s.id \
                   AND (d.id = e.active_deployment_id \
                        OR d.status NOT IN ('ready', 'failed', 'canceled', 'superseded') \
                        OR (d.status = 'ready' AND d.images_pruned_at IS NULL) \
                        OR d.id = ",
        newest_source!(),
        ")) \
             ORDER BY s.id LIMIT $1)"
    ))
    .bind(limit)
    .execute(db)
    .await
    .map(|done| done.rows_affected())
}

// ------------------------------------------------------------------ containers

pub async fn put_containers(db: impl PgExecutor<'_>, deployment_id: Uuid, sealed: &Sealed) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO deployment_containers (deployment_id, key_id, sealed) VALUES ($1, $2, $3) \
         ON CONFLICT (deployment_id) DO UPDATE SET key_id = EXCLUDED.key_id, sealed = EXCLUDED.sealed",
    )
    .bind(deployment_id)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

/// The sealed containers of those of `deployment_ids` that are of a compose file.
pub async fn containers(
    db: impl PgExecutor<'_>,
    deployment_ids: &[Uuid],
) -> Result<Vec<(Uuid, String, Vec<u8>)>, sqlx::Error> {
    if deployment_ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as("SELECT deployment_id, key_id, sealed FROM deployment_containers WHERE deployment_id = ANY($1)")
        .bind(deployment_ids)
        .fetch_all(db)
        .await
}

/// The sealed containers of one deployment, and since when they are written down.
pub async fn containers_of(
    db: impl PgExecutor<'_>,
    deployment_id: Uuid,
) -> Result<Option<(String, Vec<u8>, OffsetDateTime)>, sqlx::Error> {
    sqlx::query_as("SELECT key_id, sealed, created_at FROM deployment_containers WHERE deployment_id = $1")
        .bind(deployment_id)
        .fetch_optional(db)
        .await
}

/// A deployment has failed: nothing runs with its containers.
pub async fn delete_containers(db: impl PgExecutor<'_>, deployment_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM deployment_containers WHERE deployment_id = $1")
        .bind(deployment_id)
        .execute(db)
        .await
        .map(|_| ())
}

/// The newest released deployment of an environment, once: as soon as no container of a compose file
/// is left there but those that serve. None: not yet, or it was said before.
pub async fn settled(conn: &mut PgConnection, environment_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    let settled: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE deployment_containers c SET settled_at = now() FROM deployments d \
         WHERE d.id = c.deployment_id AND d.environment_id = $1 AND d.status = 'ready' AND c.settled_at IS NULL \
           AND NOT EXISTS (SELECT 1 FROM instances i JOIN deployment_containers o ON o.deployment_id = i.deployment_id \
                           WHERE i.environment_id = $1 \
                             AND NOT EXISTS (SELECT 1 FROM service_runtimes r \
                                             WHERE r.service_id = i.service_id AND r.environment_id = $1 \
                                               AND r.deployment_id = i.deployment_id)) \
         RETURNING c.deployment_id",
    )
    .bind(environment_id)
    .fetch_all(conn)
    .await?;
    // Their ids are in the order of their time.
    Ok(settled.into_iter().max())
}

/// Deletes the containers of those deployments of an environment that serve no more.
pub async fn forget_containers(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM deployment_containers c USING deployments d \
         WHERE c.deployment_id = d.id AND d.environment_id = $1 \
           AND d.status IN ('ready', 'failed', 'canceled', 'superseded') \
           AND NOT EXISTS (SELECT 1 FROM service_runtimes r WHERE r.deployment_id = d.id)",
    )
    .bind(environment_id)
    .execute(db)
    .await
    .map(|_| ())
}

// ------------------------------------------------------------------ disks

#[derive(Clone, Debug, FromRow)]
pub struct VolumeRow {
    pub id: Uuid,
    pub environment_id: Uuid,
    /// What it is known by over all versions of the file.
    pub key: String,
    pub name: String,
    /// None: no container has been placed with it yet.
    pub node_id: Option<Uuid>,
    pub bytes_used: Option<i64>,
    /// Its server is gone since then, and what was on it too. Another one from a backup takes its place, or it
    /// begins empty when somebody says so.
    pub lost_at: Option<OffsetDateTime>,
}

/// The disks that a deployment mounts, `(key, name)`, made where they are missing. The caller holds
/// the environment's lock.
pub async fn ensure_volumes(
    conn: &mut PgConnection,
    project_id: Uuid,
    environment_id: Uuid,
    volumes: &[(&str, &str)],
) -> Result<Vec<VolumeRow>, sqlx::Error> {
    if volumes.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = volumes.iter().map(|_| Uuid::now_v7()).collect();
    let (keys, names): (Vec<&str>, Vec<&str>) = volumes.iter().copied().unzip();
    sqlx::query_as(
        "INSERT INTO service_volumes (id, project_id, environment_id, key, name) \
         SELECT v.id, $1, $2, v.key, v.name FROM UNNEST($3::uuid[], $4::text[], $5::text[]) AS v(id, key, name) \
         ON CONFLICT (environment_id, key) WHERE deleted_at IS NULL DO UPDATE SET name = EXCLUDED.name \
         RETURNING id, environment_id, key, name, node_id, bytes_used, lost_at",
    )
    .bind(project_id)
    .bind(environment_id)
    .bind(&ids)
    .bind(&keys)
    .bind(&names)
    .fetch_all(conn)
    .await
}

/// The disks of an environment, by name.
pub async fn volumes(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<VolumeRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, environment_id, key, name, node_id, bytes_used, lost_at FROM service_volumes \
         WHERE environment_id = $1 AND deleted_at IS NULL ORDER BY name, id",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// A disk as its environment shows it, when it is one of a project's own services.
#[derive(Clone, Debug, FromRow)]
pub struct ShownVolumeRow {
    pub id: Uuid,
    pub key: String,
    pub bytes_used: Option<i64>,
    pub backed_up: bool,
    pub lost_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

/// The disks of an environment that a container has had, by name.
pub async fn shown_volumes(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<ShownVolumeRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, key, bytes_used, backed_up, lost_at, created_at FROM service_volumes \
         WHERE environment_id = $1 AND deleted_at IS NULL AND (node_id IS NOT NULL OR lost_at IS NOT NULL) \
         ORDER BY key",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// How many there are of them.
pub async fn count_volumes(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM service_volumes \
         WHERE environment_id = $1 AND deleted_at IS NULL AND (node_id IS NOT NULL OR lost_at IS NOT NULL)",
    )
    .bind(environment_id)
    .fetch_one(db)
    .await
}

/// Those that were deleted all at once, at this time.
pub async fn volumes_deleted(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    at: OffsetDateTime,
) -> Result<Vec<VolumeRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, environment_id, key, name, node_id, bytes_used, lost_at FROM service_volumes \
         WHERE environment_id = $1 AND deleted_at = $2 ORDER BY name, id",
    )
    .bind(environment_id)
    .bind(at)
    .fetch_all(db)
    .await
}

/// The disks of an environment that have no server yet are on this one from now on: all containers of
/// an app run on one.
///
/// `deployment_id`: whose containers begin there. A disk whose place one from a backup takes with it is not made
/// there, and stays lost until then.
pub async fn place_volumes(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    node_id: Uuid,
    deployment_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE service_volumes v SET node_id = $2, lost_at = NULL, backed_up_since = now() \
         WHERE v.environment_id = $1 AND v.node_id IS NULL \
           AND NOT EXISTS (SELECT 1 FROM app_restores r CROSS JOIN LATERAL jsonb_array_elements(r.disks) AS x(disk) \
                           WHERE r.deployment_id = $3 AND r.state = 'filled' AND x.disk->>'key' = v.key)",
    )
    .bind(environment_id)
    .bind(node_id)
    .bind(deployment_id)
    .execute(db)
    .await
    .map(|_| ())
}

/// Those of these disks that have no server yet are on this one from now on. A lost one begins empty there.
pub async fn place(db: impl PgExecutor<'_>, ids: &[Uuid], node_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE service_volumes SET node_id = $2, lost_at = NULL, backed_up_since = now() \
         WHERE id = ANY($1) AND node_id IS NULL",
    )
    .bind(ids)
    .bind(node_id)
    .execute(db)
    .await
    .map(|_| ())
}

/// Deletes one disk of an environment, a day from now; `false`: it has no such disk.
pub async fn delete_volume(db: impl PgExecutor<'_>, environment_id: Uuid, id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE service_volumes SET deleted_at = now(), delete_after = now() + interval '24 hours' \
         WHERE id = $1 AND environment_id = $2 AND deleted_at IS NULL",
    )
    .bind(id)
    .bind(environment_id)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// The same of every disk of the environments, which are deleted. What was added to a preview goes with it at once,
/// also what somebody has removed there before: nobody could bring it back any more. Its containers may take two
/// minutes to stop, and until then a server deletes no disk. The caller's transaction may lock nodes after this: those
/// of the disks are locked first, as a report has its node locked when it writes here.
pub async fn delete_volumes_of(db: impl PgExecutor<'_>, environments: &[Uuid]) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH added AS MATERIALIZED \
           (SELECT a.inside_id FROM addons a JOIN environments e ON e.id = a.environment_id \
             WHERE e.id = ANY($1) AND e.kind = 'preview'), \
         ended AS MATERIALIZED \
           (SELECT id, node_id, environment_id IN (SELECT inside_id FROM added) AS at_once FROM service_volumes \
             WHERE environment_id = ANY($1) \
               AND (deleted_at IS NULL OR environment_id IN (SELECT inside_id FROM added))), \
         held AS MATERIALIZED \
           (SELECT id FROM nodes WHERE id IN (SELECT node_id FROM ended) ORDER BY id FOR NO KEY UPDATE) \
         UPDATE service_volumes v SET deleted_at = COALESCE(v.deleted_at, now()), \
                delete_after = LEAST(v.delete_after, \
                  now() + CASE WHEN n.at_once THEN interval '3 minutes' ELSE interval '24 hours' END) \
         FROM ended n WHERE n.id = v.id AND (SELECT count(*) FROM held) >= 0",
    )
    .bind(environments)
    .execute(db)
    .await
    .map(|_| ())
}

/// Disks whose day is over, with their servers. Those that no server has got yet go at once.
pub async fn volumes_due(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "WITH unplaced AS (DELETE FROM service_volumes \
                           WHERE deleted_at IS NOT NULL AND delete_after <= now() AND node_id IS NULL) \
         SELECT v.id, v.node_id FROM service_volumes v JOIN nodes n ON n.id = v.node_id \
         WHERE v.deleted_at IS NOT NULL AND v.delete_after <= now() AND n.status <> 'removed' \
         ORDER BY v.delete_after LIMIT $1",
    )
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Its server is told to delete it. Without an answer it is told again later. `false`: somebody has taken it
/// back since. The caller holds the server.
pub async fn volume_deleting(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE service_volumes SET delete_after = now() + interval '2 hours' \
         WHERE id = $1 AND deleted_at IS NOT NULL AND delete_after <= now()",
    )
    .bind(id)
    .execute(db)
    .await
    .map(|done| done.rows_affected() == 1)
}

/// What became of it: gone, or tried again after an hour. Any id that is no disk of an app is passed over.
pub async fn volume_delete_ended(db: impl PgExecutor<'_>, id: Uuid, succeeded: bool) -> Result<(), sqlx::Error> {
    let statement = if succeeded {
        "DELETE FROM service_volumes WHERE id = $1 AND deleted_at IS NOT NULL"
    } else {
        "UPDATE service_volumes SET delete_after = now() + interval '1 hour' WHERE id = $1 AND deleted_at IS NOT NULL"
    };
    sqlx::query(statement).bind(id).execute(db).await.map(|_| ())
}

/// The answers that nobody has acted on yet: `(operation, disk, succeeded)`. With databases on,
/// their controller acts on them.
pub async fn volume_deletes_ended(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, Uuid, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, volume_id, state = 'succeeded' FROM operations \
         WHERE handled_at IS NULL AND state IN ('succeeded', 'failed') \
           AND kind = 'volume.delete' AND volume_id IS NOT NULL \
         ORDER BY id LIMIT 100",
    )
    .fetch_all(db)
    .await
}

/// How much the disks on a server take (from its reports).
pub async fn record_volume_reports(
    conn: &mut PgConnection,
    node_id: Uuid,
    reports: &[VolumeReport<'_>],
) -> Result<(), sqlx::Error> {
    if reports.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = reports.iter().map(|r| r.id).collect();
    let drivers: Vec<&str> = reports.iter().map(|r| r.driver).collect();
    let used: Vec<i64> = reports.iter().map(|r| r.bytes_used).collect();
    sqlx::query(
        "UPDATE service_volumes v SET driver = r.driver, bytes_used = r.bytes_used, reported_at = now() \
         FROM UNNEST($2::uuid[], $3::text[], $4::bigint[]) AS r(id, driver, bytes_used) \
         WHERE v.id = r.id AND v.node_id = $1",
    )
    .bind(node_id)
    .bind(&ids)
    .bind(&drivers)
    .bind(&used)
    .execute(conn)
    .await
    .map(|_| ())
}

/// A server is gone, and the disks on it with it. Answers with the environments that had some. Of those that nobody
/// uses any more it remembers the ones that went with an add-on: whoever brings that back is told.
pub async fn forget_node(conn: &mut PgConnection, node_id: Uuid) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query(
        "DELETE FROM service_volumes v WHERE v.node_id = $1 AND v.deleted_at IS NOT NULL \
           AND NOT EXISTS (SELECT FROM addons a WHERE a.inside_id = v.environment_id AND a.removed_at = v.deleted_at)",
    )
    .bind(node_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query_scalar(
        "WITH lost AS ( \
           UPDATE service_volumes \
           SET node_id = NULL, driver = NULL, bytes_used = NULL, reported_at = NULL, lost_at = now() \
           WHERE node_id = $1 RETURNING environment_id, deleted_at) \
         SELECT DISTINCT environment_id FROM lost WHERE deleted_at IS NULL",
    )
    .bind(node_id)
    .fetch_all(conn)
    .await
}
