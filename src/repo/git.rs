//! Repositories linked by their address (`git_links`).

use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::domain::Actor;

/// Branches of one link that wait for their turn; a push to one more is lost.
const WAITING_MAX: i32 = 100;

#[derive(Clone, FromRow)]
pub struct LinkRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub url: String,
    pub auth: String,
    pub username: Option<String>,
    pub secret_key_id: Option<String>,
    pub secret_sealed: Option<Vec<u8>>,
    pub public_key: Option<String>,
    pub host_key: Option<String>,
    pub production_branch: Option<String>,
    pub previews: String,
    pub webhook_key_id: String,
    pub webhook_sealed: Vec<u8>,
    pub webhook_last_at: Option<OffsetDateTime>,
    pub webhook_result: Option<String>,
    pub linked_by_type: String,
    pub linked_by_id: Option<Uuid>,
    pub linked_by_name: String,
    pub linked_at: OffsetDateTime,
}

macro_rules! link_select {
    () => {
        "SELECT id, project_id, workspace_id, url, auth, username, secret_key_id, secret_sealed, public_key, host_key, \
                production_branch, previews, webhook_key_id, webhook_sealed, webhook_last_at, webhook_result, \
                linked_by_type, linked_by_id, linked_by_name, linked_at FROM git_links "
    };
}

pub async fn of_project(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<LinkRow>, sqlx::Error> {
    sqlx::query_as(concat!(link_select!(), "WHERE project_id = $1")).bind(project_id).fetch_optional(db).await
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<LinkRow>, sqlx::Error> {
    sqlx::query_as(concat!(link_select!(), "WHERE id = $1")).bind(id).fetch_optional(db).await
}

pub struct NewLink<'a> {
    pub id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub url: &'a str,
    pub auth: &'a str,
    pub username: Option<&'a str>,
    pub secret: Option<&'a Sealed>,
    pub public_key: Option<&'a str>,
    pub host_key: Option<&'a str>,
    pub production_branch: Option<&'a str>,
    pub previews: &'a str,
    pub webhook: &'a Sealed,
    pub by: &'a Actor,
}

/// The project's link from now on. What is known of the last message stays with the same `id`.
pub async fn put(db: impl PgExecutor<'_>, l: &NewLink<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO git_links AS l (id, project_id, workspace_id, url, auth, username, secret_key_id, secret_sealed, \
                                     public_key, host_key, production_branch, previews, webhook_key_id, \
                                     webhook_sealed, linked_by_type, linked_by_id, linked_by_name) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) \
         ON CONFLICT (project_id) DO UPDATE SET id = EXCLUDED.id, url = EXCLUDED.url, auth = EXCLUDED.auth, \
             username = EXCLUDED.username, secret_key_id = EXCLUDED.secret_key_id, \
             secret_sealed = EXCLUDED.secret_sealed, public_key = EXCLUDED.public_key, \
             host_key = EXCLUDED.host_key, production_branch = EXCLUDED.production_branch, \
             previews = EXCLUDED.previews, webhook_key_id = EXCLUDED.webhook_key_id, \
             webhook_sealed = EXCLUDED.webhook_sealed, \
             webhook_last_at = CASE WHEN l.id = EXCLUDED.id THEN l.webhook_last_at END, \
             webhook_result = CASE WHEN l.id = EXCLUDED.id THEN l.webhook_result END, waiting = '{}', \
             linked_by_type = EXCLUDED.linked_by_type, linked_by_id = EXCLUDED.linked_by_id, \
             linked_by_name = EXCLUDED.linked_by_name, linked_at = now()",
    )
    .bind(l.id)
    .bind(l.project_id)
    .bind(l.workspace_id)
    .bind(l.url)
    .bind(l.auth)
    .bind(l.username)
    .bind(l.secret.map(|s| &s.key_id))
    .bind(l.secret.map(|s| &s.blob))
    .bind(l.public_key)
    .bind(l.host_key)
    .bind(l.production_branch)
    .bind(l.previews)
    .bind(&l.webhook.key_id)
    .bind(&l.webhook.blob)
    .bind(l.by.kind.as_str())
    .bind(l.by.id)
    .bind(&l.by.name)
    .execute(db)
    .await
    .map(|_| ())
}

/// The address of the link that is gone now.
pub async fn delete(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("DELETE FROM git_links WHERE project_id = $1 RETURNING url")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

pub async fn set_webhook_secret(db: impl PgExecutor<'_>, id: Uuid, sealed: &Sealed) -> Result<bool, sqlx::Error> {
    sqlx::query("UPDATE git_links SET webhook_key_id = $2, webhook_sealed = $3 WHERE id = $1")
        .bind(id)
        .bind(&sealed.key_id)
        .bind(&sealed.blob)
        .execute(db)
        .await
        .map(|r| r.rows_affected() == 1)
}

/// The next build learns the key of the server again. `false`: none was learned.
pub async fn forget_host_key(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query("UPDATE git_links SET host_key = NULL WHERE id = $1 AND host_key IS NOT NULL")
        .bind(id)
        .execute(db)
        .await
        .map(|r| r.rows_affected() == 1)
}

/// What a build has found out about the repository. Only what nobody knows yet is taken.
pub async fn learned(
    db: impl PgExecutor<'_>,
    id: Uuid,
    host_key: Option<&str>,
    default_branch: Option<&str>,
) -> Result<bool, sqlx::Error> {
    sqlx::query(
        "UPDATE git_links SET host_key = COALESCE(host_key, $2), production_branch = COALESCE(production_branch, $3) \
         WHERE id = $1 AND ((host_key IS NULL AND $2::text IS NOT NULL) \
                            OR (production_branch IS NULL AND $3::text IS NOT NULL))",
    )
    .bind(id)
    .bind(host_key)
    .bind(default_branch)
    .execute(db)
    .await
    .map(|r| r.rows_affected() == 1)
}

/// A message with a proof has come.
pub async fn heard(db: impl PgExecutor<'_>, id: Uuid, result: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE git_links SET webhook_last_at = now(), webhook_result = $2 WHERE id = $1")
        .bind(id)
        .bind(result)
        .execute(db)
        .await
        .map(|_| ())
}

/// `branch` is deployed with the next minute; a branch that waits already keeps its place.
pub async fn wait(db: impl PgExecutor<'_>, id: Uuid, branch: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE git_links SET waiting = array_append(waiting, $2) \
         WHERE id = $1 AND NOT ($2 = ANY (waiting)) AND cardinality(waiting) < $3",
    )
    .bind(id)
    .bind(branch)
    .bind(WAITING_MAX)
    .execute(db)
    .await
    .map(|_| ())
}

/// The first `each` branches that wait at every link: whoever takes them deploys them.
pub async fn take_waiting(db: impl PgExecutor<'_>, each: i32) -> Result<Vec<(Uuid, Vec<String>)>, sqlx::Error> {
    sqlx::query_as(
        "WITH due AS (SELECT project_id, id, waiting FROM git_links WHERE cardinality(waiting) > 0 \
                      ORDER BY project_id LIMIT 100 FOR UPDATE SKIP LOCKED) \
         UPDATE git_links l SET waiting = due.waiting[$1 + 1:] FROM due WHERE l.project_id = due.project_id \
         RETURNING due.id, due.waiting[:$1]",
    )
    .bind(each)
    .fetch_all(db)
    .await
}

/// The commit of an environment's newest deployment, unless that has failed or was stopped.
pub async fn newest_commit(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT CASE WHEN status NOT IN ('failed', 'canceled') THEN git->>'sha' END FROM deployments \
         WHERE environment_id = $1 ORDER BY number DESC LIMIT 1",
    )
    .bind(environment_id)
    .fetch_optional(db)
    .await
    .map(Option::flatten)
}
