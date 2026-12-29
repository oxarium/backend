//! Add-ons (contract addons.md): what was added to an environment of a project from the catalogue, such as Redis. SQL
//! only. Inside, each is an app with a project and an environment of its own, which are hidden (`projects.addon_of`):
//! whatever lists projects or finds one by its id passes them over, and here is how they are found.

use std::collections::BTreeMap;

use serde::Deserialize;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::domain::{Actor, AddonPreviews, EnvironmentKind};

/// The most that an environment can have.
pub const MAX: i64 = 10;

/// An add-on that something is a part of, and where it was added.
#[derive(Clone, Debug, Deserialize)]
pub struct Added {
    pub id: Uuid,
    pub name: String,
    pub project_id: Uuid,
    pub environment_id: Uuid,
}

#[derive(Clone, Debug, FromRow)]
pub struct AddonRow {
    /// Also of the project that it is inside.
    pub id: Uuid,
    pub workspace_id: Uuid,
    /// Where it was added.
    pub project_id: Uuid,
    pub project_name: String,
    pub environment_id: Uuid,
    pub environment_name: String,
    #[sqlx(try_from = "String")]
    pub environment_kind: EnvironmentKind,
    /// The environment that it runs in.
    pub inside_id: Uuid,
    pub name: String,
    /// What each variable that it gives is called where it was added.
    #[sqlx(json)]
    pub variables: BTreeMap<String, String>,
    /// The names that the project has for parts of its address, beside those, and the part that each takes.
    #[sqlx(json)]
    pub names: BTreeMap<String, String>,
    /// Somebody has said them, so no deployment adds to them.
    pub names_said: bool,
    #[sqlx(try_from = "String")]
    pub previews: AddonPreviews,
    pub removed_at: Option<OffsetDateTime>,
    pub purge_at: Option<OffsetDateTime>,
    pub slug: Option<String>,
    /// Its name in the catalogue.
    pub title: Option<String>,
    added_by_type: String,
    added_by_id: Option<Uuid>,
    added_by_name: String,
    pub added_at: OffsetDateTime,
    /// The one that serves. None: nothing of it does, also not of one that was removed or has not come back yet.
    pub active_deployment_id: Option<Uuid>,
}

impl AddonRow {
    pub fn added_by(&self) -> Actor {
        Actor::from_columns(&self.added_by_type, self.added_by_id, self.added_by_name.clone())
    }
}

macro_rules! addon_select {
    () => {
        "SELECT a.id, e.workspace_id, e.project_id, p.name AS project_name, a.environment_id, \
                e.name AS environment_name, e.kind AS environment_kind, a.inside_id, a.name, a.variables, a.names, \
                a.names_said, a.previews, a.removed_at, a.purge_at, m.slug, m.name AS title, \
                m.installed_by_type AS added_by_type, m.installed_by_id AS added_by_id, \
                m.installed_by_name AS added_by_name, m.installed_at AS added_at, \
                CASE WHEN EXISTS (SELECT FROM service_runtimes r \
                                  WHERE r.environment_id = i.id AND r.deployment_id IS NOT NULL) \
                     THEN i.active_deployment_id END AS active_deployment_id \
         FROM addons a JOIN environments e ON e.id = a.environment_id JOIN projects p ON p.id = e.project_id \
         JOIN environments i ON i.id = a.inside_id JOIN project_apps m ON m.project_id = a.id "
    };
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<AddonRow>, sqlx::Error> {
    sqlx::query_as(concat!(addon_select!(), "WHERE a.id = $1")).bind(id).fetch_optional(db).await
}

/// By their names. One that was removed is among them for as long as its disks are there.
pub async fn of_environment(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<AddonRow>, sqlx::Error> {
    sqlx::query_as(concat!(addon_select!(), "WHERE a.environment_id = $1 ORDER BY a.name, a.id"))
        .bind(environment_id)
        .fetch_all(db)
        .await
}

/// The name of the one that gives this variable to the environment.
pub async fn whose(db: impl PgExecutor<'_>, environment_id: Uuid, key: &str) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT a.name FROM variables v JOIN addons a ON a.id = v.addon_id WHERE v.environment_id = $1 AND v.key = $2",
    )
    .bind(environment_id)
    .bind(key)
    .fetch_optional(db)
    .await
}

/// How many the environment has. One that was removed does not count.
pub async fn count(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM addons WHERE environment_id = $1 AND removed_at IS NULL")
        .bind(environment_id)
        .fetch_one(db)
        .await
}

/// The add-ons of an environment, for who has to be where they are.
#[derive(Clone, Copy, Debug, FromRow)]
pub struct Beside {
    /// The server where a service of the project itself has a disk, else one of them, else a container of them. `None`:
    /// nothing keeps them anywhere yet.
    pub node_id: Option<Uuid>,
    /// When the first of them was added.
    pub since: OffsetDateTime,
}

/// `None`: the environment has none.
pub async fn beside(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<Beside>, sqlx::Error> {
    sqlx::query_as(
        "WITH added AS (SELECT id, inside_id FROM addons WHERE environment_id = $1 AND removed_at IS NULL) \
         SELECT (SELECT min(created_at) FROM projects WHERE id IN (SELECT id FROM added)) AS since, COALESCE( \
           (SELECT node_id FROM service_volumes \
             WHERE environment_id = $1 AND node_id IS NOT NULL AND deleted_at IS NULL ORDER BY id LIMIT 1), \
           (SELECT node_id FROM service_volumes \
             WHERE environment_id IN (SELECT inside_id FROM added) AND node_id IS NOT NULL AND deleted_at IS NULL \
             ORDER BY id LIMIT 1), \
           (SELECT node_id FROM instances \
             WHERE environment_id IN (SELECT inside_id FROM added) AND draining_since IS NULL \
             ORDER BY id LIMIT 1)) AS node_id \
         WHERE EXISTS (SELECT 1 FROM added)",
    )
    .bind(environment_id)
    .fetch_optional(db)
    .await
}

/// One of which nothing serves yet.
#[derive(Debug, FromRow)]
pub struct NotYet {
    pub id: Uuid,
    pub name: String,
    /// A deployment of it is on its way. `false`: that one has failed, or somebody has canceled it.
    pub starting: bool,
}

/// Those of an environment that do not run yet, by their names.
pub async fn not_yet(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Vec<NotYet>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.id, a.name, \
                EXISTS (SELECT FROM deployments d WHERE d.environment_id = a.inside_id \
                        AND d.status NOT IN ('ready', 'failed', 'canceled', 'superseded')) AS starting \
         FROM addons a WHERE a.environment_id = $1 AND a.removed_at IS NULL \
           AND NOT EXISTS (SELECT FROM service_runtimes r \
                           WHERE r.environment_id = a.inside_id AND r.deployment_id IS NOT NULL) \
         ORDER BY a.name",
    )
    .bind(environment_id)
    .fetch_all(db)
    .await
}

pub struct NewAddon<'a> {
    /// The project that it is inside, and its environment there ([`crate::repo::projects::insert_addon`]).
    pub id: Uuid,
    pub inside_id: Uuid,
    pub environment_id: Uuid,
    pub name: &'a str,
    pub variables: &'a BTreeMap<String, String>,
    pub names: &'a BTreeMap<String, String>,
    pub names_said: bool,
    pub previews: AddonPreviews,
}

pub async fn insert(db: impl PgExecutor<'_>, new: &NewAddon<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO addons (id, inside_id, environment_id, name, variables, names, names_said, previews) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(new.id)
    .bind(new.inside_id)
    .bind(new.environment_id)
    .bind(new.name)
    .bind(Json(new.variables))
    .bind(Json(new.names))
    .bind(new.names_said)
    .bind(new.previews.as_str())
    .execute(db)
    .await
    .map(|_| ())
}

/// What its variables are called, the names that the project has beside those, and what a preview gets that is made
/// from now on.
pub async fn set(db: impl PgExecutor<'_>, addon: &AddonRow) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE addons SET variables = $2, names = $3, names_said = $4, previews = $5 WHERE id = $1")
        .bind(addon.id)
        .bind(Json(&addon.variables))
        .bind(Json(&addon.names))
        .bind(addon.names_said)
        .bind(addon.previews.as_str())
        .execute(db)
        .await
        .map(|_| ())
}

// ------------------------------------------------------------------ gone, for a day

/// It is removed from now on. Its disks and databases end in the same transaction, so that they have the same times:
/// what comes back with it is known by these.
pub async fn remove(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE addons SET removed_at = now(), purge_at = now() + interval '24 hours' WHERE id = $1")
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}

/// It is there again, and so are the disks and the databases that went with it. The databases stay locked until a
/// release has them. The caller holds its environment, and has given it another name when somebody has its own.
pub async fn bring_back(conn: &mut PgConnection, addon: &AddonRow) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE addons SET removed_at = NULL, purge_at = NULL WHERE id = $1")
        .bind(addon.id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "UPDATE service_volumes SET deleted_at = NULL, delete_after = NULL \
         WHERE environment_id = $1 AND deleted_at = $2",
    )
    .bind(addon.inside_id)
    .bind(addon.removed_at)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE app_databases SET delete_after = NULL \
         WHERE environment_id = $1 AND deleted_at IS NULL AND delete_after = $2",
    )
    .bind(addon.inside_id)
    .bind(addon.purge_at)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Calls it and its services by other names. Their ids stay, and with these what they have logged.
pub async fn rename(
    conn: &mut PgConnection,
    id: Uuid,
    name: &str,
    services: &[(Uuid, &str)],
) -> Result<(), sqlx::Error> {
    let (ids, names): (Vec<Uuid>, Vec<&str>) = services.iter().copied().unzip();
    sqlx::query("UPDATE addons SET name = $2 WHERE id = $1").bind(id).bind(name).execute(&mut *conn).await?;
    sqlx::query("UPDATE projects SET name = $2 WHERE id = $1").bind(id).bind(name).execute(&mut *conn).await?;
    sqlx::query(
        "UPDATE services s SET name = n.name FROM unnest($2::uuid[], $3::text[]) AS n (id, name) \
         WHERE s.id = n.id AND s.project_id = $1",
    )
    .bind(id)
    .bind(ids)
    .bind(names)
    .execute(conn)
    .await
    .map(|_| ())
}

/// Those whose day is over.
pub async fn due(db: impl PgExecutor<'_>, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM addons WHERE purge_at <= now() ORDER BY purge_at LIMIT $1")
        .bind(limit)
        .fetch_all(db)
        .await
}

/// Deletes one of them with everything that it is inside. `false`: somebody has brought it back.
pub async fn purge(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    let done =
        sqlx::query("DELETE FROM projects p USING addons a WHERE a.id = p.id AND p.id = $1 AND a.purge_at <= now()")
            .bind(id)
            .execute(db)
            .await?;
    Ok(done.rows_affected() == 1)
}

// ------------------------------------------------------------------ names

/// What a service of an add-on cannot be called in the environment: the names of the project's own services, those of
/// the other add-ons' services there, and what these are called in the network that they share. The caller holds the
/// project's lock when it takes one of the others.
pub async fn names_in_use(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    environment_id: Uuid,
    but: Option<Uuid>,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT name FROM services WHERE project_id = $1 \
         UNION \
         SELECT n.name FROM addons a JOIN services s ON s.project_id = a.id \
         CROSS JOIN LATERAL (SELECT s.name UNION ALL \
                             SELECT jsonb_array_elements_text(s.config #> '{compose,names}')) AS n (name) \
         WHERE a.environment_id = $2 AND a.removed_at IS NULL AND a.id IS DISTINCT FROM $3",
    )
    .bind(project_id)
    .bind(environment_id)
    .bind(but)
    .fetch_all(db)
    .await
}

/// Which of the names, each in lower case, something of an add-on has in any environment of the project. The caller
/// holds the project's lock, as with [`names_in_use`].
pub async fn have_name(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    names: &[&str],
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT lower(n.name) FROM environments e JOIN addons a ON a.environment_id = e.id \
         JOIN services s ON s.project_id = a.id \
         CROSS JOIN LATERAL (SELECT s.name UNION ALL \
                             SELECT jsonb_array_elements_text(s.config #> '{compose,names}')) AS n (name) \
         WHERE e.project_id = $1 AND a.removed_at IS NULL AND lower(n.name) = ANY($2) ORDER BY 1 LIMIT 1",
    )
    .bind(project_id)
    .bind(names)
    .fetch_optional(db)
    .await
}

/// Whether anything was added to the project. The caller holds its lock when that has to stay so.
pub async fn any(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM environments e JOIN addons a ON a.environment_id = e.id \
                        WHERE e.project_id = $1 AND a.removed_at IS NULL)",
    )
    .bind(project_id)
    .fetch_one(db)
    .await
}

// ------------------------------------------------------------------ what they give

/// The variables that an add-on gives, as they are: name, key id, sealed value.
pub async fn given(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<(String, String, Vec<u8>)>, sqlx::Error> {
    sqlx::query_as("SELECT key, value_key_id, value_sealed FROM variables WHERE addon_id = $1 ORDER BY key")
        .bind(id)
        .fetch_all(db)
        .await
}

/// Writes variables that an add-on gives, new ones and those that it has given before. `false`: one of the names has
/// somebody else, and that one stays.
pub async fn give(
    conn: &mut PgConnection,
    environment_id: Uuid,
    id: Uuid,
    variables: &[(&str, Sealed)],
) -> Result<bool, sqlx::Error> {
    let keys: Vec<&str> = variables.iter().map(|(key, _)| *key).collect();
    let key_ids: Vec<&str> = variables.iter().map(|(_, sealed)| sealed.key_id.as_str()).collect();
    let blobs: Vec<&[u8]> = variables.iter().map(|(_, sealed)| sealed.blob.as_slice()).collect();
    let done = sqlx::query(
        "INSERT INTO variables (environment_id, key, value_key_id, value_sealed, managed, updated_by_type, \
                                updated_by_id, updated_by_name, addon_id) \
         SELECT $1, key, key_id, blob, true, 'system', NULL, 'system', $2 \
           FROM unnest($3::text[], $4::text[], $5::bytea[]) AS n (key, key_id, blob) \
         ON CONFLICT (environment_id, key) DO UPDATE SET \
           value_key_id = EXCLUDED.value_key_id, value_sealed = EXCLUDED.value_sealed, updated_at = now() \
         WHERE variables.addon_id = EXCLUDED.addon_id",
    )
    .bind(environment_id)
    .bind(id)
    .bind(keys)
    .bind(key_ids)
    .bind(blobs)
    .execute(conn)
    .await?;
    Ok(usize::try_from(done.rows_affected()).is_ok_and(|written| written == variables.len()))
}

/// Takes back what an add-on has given, but for `keys`.
pub async fn take_back(db: impl PgExecutor<'_>, id: Uuid, keys: &[&str]) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM variables WHERE addon_id = $1 AND key <> ALL($2)")
        .bind(id)
        .bind(keys)
        .execute(db)
        .await
        .map(|_| ())
}
