//! Imports (migration.md). The sealed source and the staged variables are
//! written once, read only by the job, and erased whenever an import ends.

use futures_util::TryStreamExt;
use serde::Serialize;
use serde_json::Value;
use serde_json::value::RawValue;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;
use crate::domain::Actor;
use crate::validation::LongRows;

/// States in which a worker holds the import.
pub const RUNNING: &[&str] = &["importing", "verifying", "cutting_over"];
/// States after which nothing changes any more.
pub const ENDED: &[&str] = &["completed", "failed", "canceled", "expired"];
/// A worker's lease, renewed while it runs.
pub const LEASE_S: i32 = 60;

#[derive(Debug, Clone, FromRow)]
pub struct ImportRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub preview_environment_id: Option<Uuid>,
    pub sources: Vec<String>,
    pub state: String,
    pub request_cutover: bool,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    /// As text: it is long for a source of many objects.
    pub report: Json<Box<RawValue>>,
    pub source_key_id: Option<String>,
    pub source_sealed: Option<Vec<u8>>,
    pub approval_id: Option<Uuid>,
    pub attempts: i32,
    pub created_by_type: String,
    pub created_by_id: Option<Uuid>,
    pub created_by_name: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub ready_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
}

impl ImportRow {
    pub fn has(&self, source: &str) -> bool {
        self.sources.iter().any(|s| s == source)
    }

    pub fn created_by(&self) -> Actor {
        Actor::from_columns(&self.created_by_type, self.created_by_id, self.created_by_name.clone())
    }

    pub fn ended(&self) -> bool {
        ENDED.contains(&self.state.as_str())
    }
}

const COLUMNS: &str = "id, workspace_id, project_id, preview_environment_id, sources, state, request_cutover, \
     error_code, error_message, report, source_key_id, source_sealed, approval_id, attempts, created_by_type, \
     created_by_id, created_by_name, created_at, updated_at, ready_at, finished_at";

pub struct NewImport<'a> {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub preview_environment_id: Option<Uuid>,
    pub sources: Vec<String>,
    pub state: &'a str,
    pub request_cutover: bool,
    pub error: Option<(&'a str, &'a str)>,
    pub report: &'a Value,
    pub source: Option<&'a Sealed>,
    pub created_by: &'a Actor,
}

pub async fn insert(db: impl PgExecutor<'_>, n: &NewImport<'_>) -> Result<ImportRow, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO imports (id, workspace_id, project_id, preview_environment_id, sources, state, request_cutover, \
                              error_code, error_message, report, source_key_id, source_sealed, created_by_type, \
                              created_by_id, created_by_name, finished_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
                 CASE WHEN $6 = ANY ($16::text[]) THEN now() END) \
         RETURNING {COLUMNS}"
    )))
    .bind(n.id)
    .bind(n.workspace_id)
    .bind(n.project_id)
    .bind(n.preview_environment_id)
    .bind(&n.sources)
    .bind(n.state)
    .bind(n.request_cutover)
    .bind(n.error.map(|e| e.0))
    .bind(n.error.map(|e| e.1))
    .bind(n.report)
    .bind(n.source.map(|s| s.key_id.as_str()))
    .bind(n.source.map(|s| s.blob.as_slice()))
    .bind(n.created_by.kind.as_str())
    .bind(n.created_by.id)
    .bind(&n.created_by.name)
    .bind(ENDED)
    .fetch_one(db)
    .await
}

pub async fn get(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ImportRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLUMNS} FROM imports WHERE id = $1")))
        .bind(id)
        .fetch_optional(db)
        .await
}

pub async fn lock(conn: &mut PgConnection, id: Uuid) -> Result<Option<ImportRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLUMNS} FROM imports WHERE id = $1 FOR UPDATE")))
        .bind(id)
        .fetch_optional(conn)
        .await
}

/// Whether the project has an import that has not ended.
pub async fn is_open(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM imports WHERE project_id = $1 AND state <> ALL ($2::text[]))")
        .bind(project_id)
        .bind(ENDED)
        .fetch_one(db)
        .await
}

/// Newest first (`id` is a UUIDv7), keyset-paginated. A page of long reports ends early.
pub async fn list(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    before: Option<Uuid>,
    limit: i64,
) -> Result<LongRows<ImportRow>, sqlx::Error> {
    let sql = format!(
        "SELECT {COLUMNS} FROM imports WHERE project_id = $1 AND ($2::uuid IS NULL OR id < $2) \
         ORDER BY id DESC LIMIT $3"
    );
    let mut found =
        sqlx::query_as::<_, ImportRow>(sqlx::AssertSqlSafe(sql)).bind(project_id).bind(before).bind(limit).fetch(db);
    let mut rows = LongRows::default();
    while let Some(row) = found.try_next().await? {
        let bytes = row.report.get().len();
        if !rows.push(row, bytes) {
            break;
        }
    }
    Ok(rows)
}

/// Takes the oldest queued job, or one whose worker stopped renewing its
/// lease, and leases it to the caller (`attempts` + 1). A job waits while
/// another one of its workspace runs. (Of two replicas that ask in the same
/// moment each may take one: that only costs the others their turn.)
pub async fn claim(db: impl PgExecutor<'_>) -> Result<Option<ImportRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE imports SET \
           state = CASE WHEN state IN ('queued', 'verifying') THEN 'importing' \
                        WHEN state = 'cutover_queued' THEN 'cutting_over' ELSE state END, \
           attempts = attempts + 1, lease_until = now() + make_interval(secs => $1), updated_at = now() \
         WHERE id = (SELECT i.id FROM imports i \
                      WHERE (i.state IN ('queued', 'cutover_queued') \
                             OR (i.state IN ('importing', 'verifying', 'cutting_over') AND i.lease_until < now())) \
                        AND NOT EXISTS (SELECT 1 FROM imports r \
                                         WHERE r.workspace_id = i.workspace_id AND r.id <> i.id \
                                           AND r.state IN ('importing', 'verifying', 'cutting_over') \
                                           AND r.lease_until >= now()) \
                      ORDER BY i.lease_until NULLS FIRST, i.id LIMIT 1 FOR UPDATE OF i SKIP LOCKED) \
         RETURNING {COLUMNS}"
    )))
    .bind(f64::from(LEASE_S))
    .fetch_optional(db)
    .await
}

/// Renews the lease while the job runs; `false`: the job is no longer ours
/// (canceled, or taken over after a lost lease).
pub async fn renew(db: impl PgExecutor<'_>, id: Uuid, attempts: i32) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE imports SET lease_until = now() + make_interval(secs => $3) \
         WHERE id = $1 AND attempts = $2 AND state IN ('importing', 'verifying', 'cutting_over')",
    )
    .bind(id)
    .bind(attempts)
    .bind(f64::from(LEASE_S))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Stores the report of a running job (only while the job is still ours).
pub async fn save_report(
    db: impl PgExecutor<'_>,
    id: Uuid,
    attempts: i32,
    report: &(impl Serialize + Sync),
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE imports SET report = $3, updated_at = now() \
         WHERE id = $1 AND attempts = $2 AND state IN ('importing', 'verifying', 'cutting_over')",
    )
    .bind(id)
    .bind(attempts)
    .bind(Json(report))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn set_state(db: impl PgExecutor<'_>, id: Uuid, state: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE imports SET state = $2, updated_at = now(), \
                ready_at = CASE WHEN $2 = 'ready' AND ready_at IS NULL THEN now() ELSE ready_at END, \
                lease_until = CASE WHEN $2 = ANY ($3::text[]) THEN lease_until END, \
                finished_at = CASE WHEN $2 = ANY ($4::text[]) THEN now() END \
         WHERE id = $1",
    )
    .bind(id)
    .bind(state)
    .bind(RUNNING)
    .bind(ENDED)
    .execute(db)
    .await
    .map(|_| ())
}

/// Records an error (`None` clears it).
pub async fn set_error(db: impl PgExecutor<'_>, id: Uuid, error: Option<(&str, &str)>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE imports SET error_code = $2, error_message = $3, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(error.map(|e| e.0))
        .bind(error.map(|e| e.1))
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_approval(db: impl PgExecutor<'_>, id: Uuid, approval_id: Option<Uuid>) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE imports SET approval_id = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(approval_id)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn set_report(
    db: impl PgExecutor<'_>,
    id: Uuid,
    report: &(impl Serialize + Sync),
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE imports SET report = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(Json(report))
        .execute(db)
        .await
        .map(|_| ())
}

/// Whether the cutover that this approval allowed brings the users' sessions. One from before there was a choice did
/// not name them.
pub async fn with_sessions(db: impl PgExecutor<'_>, approval_id: Option<Uuid>) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT coalesce((SELECT (params->>'sessions')::boolean FROM approvals WHERE id = $1), false)")
        .bind(approval_id)
        .fetch_one(db)
        .await
}

/// Resets the attempts of a job queued again (a new cutover).
pub async fn requeue(db: impl PgExecutor<'_>, id: Uuid, state: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE imports SET state = $2, attempts = 0, lease_until = NULL, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(state)
        .execute(db)
        .await
        .map(|_| ())
}

/// Erases every secret the import holds, and the addresses of the project's users in its report.
pub async fn erase_secrets(conn: &mut PgConnection, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE imports SET source_key_id = NULL, source_sealed = NULL, report = report #- '{auth,taken_addresses}' \
          WHERE id = $1",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM import_variables WHERE import_id = $1").bind(id).execute(&mut *conn).await?;
    Ok(())
}

pub async fn stage_variable(db: impl PgExecutor<'_>, id: Uuid, key: &str, sealed: &Sealed) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO import_variables (import_id, key, value_key_id, value_sealed) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (import_id, key) DO UPDATE SET value_key_id = EXCLUDED.value_key_id, \
                                                    value_sealed = EXCLUDED.value_sealed",
    )
    .bind(id)
    .bind(key)
    .bind(&sealed.key_id)
    .bind(&sealed.blob)
    .execute(db)
    .await
    .map(|_| ())
}

#[derive(FromRow)]
pub struct StagedVariable {
    pub key: String,
    pub value_key_id: String,
    pub value_sealed: Vec<u8>,
}

pub async fn staged_variables(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<StagedVariable>, sqlx::Error> {
    sqlx::query_as("SELECT key, value_key_id, value_sealed FROM import_variables WHERE import_id = $1 ORDER BY key")
        .bind(id)
        .fetch_all(db)
        .await
}

pub async fn production_environment(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM environments WHERE project_id = $1 AND kind = 'production'")
        .bind(project_id)
        .fetch_optional(db)
        .await
}

/// Imports waiting for a cutover that expire now (7 days after `ready`).
pub async fn due_to_expire(db: impl PgExecutor<'_>) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM imports WHERE state IN ('ready', 'awaiting_approval') \
           AND ready_at < now() - interval '7 days' ORDER BY ready_at LIMIT 100",
    )
    .fetch_all(db)
    .await
}

/// Imports whose cutover approval was rejected or expired: back to `ready`.
pub async fn release_undecided(db: impl PgExecutor<'_>) -> Result<u64, sqlx::Error> {
    sqlx::query(
        "UPDATE imports i SET state = 'ready', updated_at = now() FROM approvals a \
         WHERE a.id = i.approval_id AND i.state = 'awaiting_approval' \
           AND (a.status IN ('rejected', 'expired') OR (a.status = 'pending' AND a.expires_at <= now()))",
    )
    .execute(db)
    .await
    .map(|r| r.rows_affected())
}

/// A look at the source after the cutover (`import_follows`).
#[derive(FromRow)]
pub struct Follow {
    pub import_id: Uuid,
    pub workspace_id: Uuid,
    pub source_key_id: String,
    pub source_sealed: Vec<u8>,
    pub seen_id: i64,
    pub after_id: i64,
    pub round_after: Uuid,
    /// Its day is over.
    pub over: bool,
}

/// What the report says of the looks.
#[derive(FromRow)]
pub struct FollowState {
    pub import_id: Uuid,
    pub until: OffsetDateTime,
    pub silent_since: Option<OffsetDateTime>,
    pub renewed: i64,
    pub ended: i64,
}

/// Keeps `source`, the connection of an import that ends, sealed for the looks at it. They begin after the token
/// `after`.
pub async fn follow(
    db: impl PgExecutor<'_>,
    id: Uuid,
    source: &Sealed,
    after: i64,
) -> Result<FollowState, sqlx::Error> {
    sqlx::query_as(
        "INSERT INTO import_follows (import_id, source_key_id, source_sealed, seen_id, after_id) \
         VALUES ($1, $2, $3, $4, $4) RETURNING import_id, until, silent_since, renewed, ended",
    )
    .bind(id)
    .bind(&source.key_id)
    .bind(&source.blob)
    .bind(after)
    .fetch_one(db)
    .await
}

/// Takes the look that has been due for the longest time, but for those of the workspaces `busy`; the next one of its
/// import is due in a minute.
pub async fn due_follow(db: impl PgExecutor<'_>, busy: &[Uuid]) -> Result<Option<Follow>, sqlx::Error> {
    sqlx::query_as(
        "UPDATE import_follows f SET due_at = now() + interval '1 minute' \
           FROM imports i \
          WHERE i.id = f.import_id \
            AND f.import_id = (SELECT d.import_id FROM import_follows d JOIN imports o ON o.id = d.import_id \
                                WHERE d.due_at <= now() AND o.workspace_id <> ALL ($1) \
                                ORDER BY d.due_at LIMIT 1 FOR UPDATE OF d SKIP LOCKED) \
         RETURNING f.import_id, i.workspace_id, f.source_key_id, f.source_sealed, f.seen_id, f.after_id, \
                   f.round_after, f.until <= now() AS over",
    )
    .bind(busy)
    .fetch_optional(db)
    .await
}

/// Whether nobody has ended the looks meanwhile.
pub async fn follow_goes_on(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM import_follows WHERE import_id = $1)").bind(id).fetch_one(db).await
}

/// The source did not say what became of its sessions; whether it has not for ten minutes.
pub async fn follow_silent(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    let silent: Option<bool> = sqlx::query_scalar(
        "UPDATE import_follows SET silent_since = coalesce(silent_since, now()) WHERE import_id = $1 \
         RETURNING silent_since <= now() - interval '10 minutes'",
    )
    .bind(id)
    .fetch_optional(db)
    .await?;
    Ok(silent == Some(true))
}

/// How far a look came.
#[derive(Clone, Copy, Debug)]
pub enum Saw {
    /// It saw every token up to this one. Those that it saw first are read once more by the next look.
    Tokens(i64),
    /// The source said what became of the sessions of every account up to this one.
    Accounts(Uuid),
}

/// Notes how far the look `follow` came, and how many sessions it renewed and ended on the way. `false`: somebody has
/// ended the looks meanwhile.
pub async fn follow_saw(
    db: impl PgExecutor<'_>,
    follow: &Follow,
    saw: Saw,
    renewed: u64,
    ended: u64,
) -> Result<bool, sqlx::Error> {
    let count = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    let (upto, round_after) = match saw {
        Saw::Tokens(upto) => (Some(upto), None),
        Saw::Accounts(last) => (None, Some(last)),
    };
    let done = sqlx::query(
        "UPDATE import_follows \
            SET after_id = CASE WHEN $2::bigint IS NULL THEN after_id ELSE least($2, $3) END, \
                seen_id = greatest(seen_id, $2), round_after = coalesce($4, round_after), \
                silent_since = CASE WHEN $4::uuid IS NULL THEN silent_since END, \
                renewed = renewed + $5, ended = ended + $6 \
          WHERE import_id = $1",
    )
    .bind(follow.import_id)
    .bind(upto)
    .bind(follow.seen_id)
    .bind(round_after)
    .bind(count(renewed))
    .bind(count(ended))
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Those of the imports `ids` whose source is still looked at.
pub async fn follows(db: impl PgExecutor<'_>, ids: &[Uuid]) -> Result<Vec<FollowState>, sqlx::Error> {
    sqlx::query_as(
        "SELECT import_id, until, silent_since, renewed, ended FROM import_follows WHERE import_id = ANY ($1)",
    )
    .bind(ids)
    .fetch_all(db)
    .await
}

/// Ends the looks and erases the connection to the source; what they came to. `None`: there were none.
pub async fn end_follow(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<FollowState>, sqlx::Error> {
    sqlx::query_as(
        "DELETE FROM import_follows WHERE import_id = $1 RETURNING import_id, until, silent_since, renewed, ended",
    )
    .bind(id)
    .fetch_optional(db)
    .await
}

/// After a recovery no look goes on: a platform backup holds no connection to a source. The reports say so.
pub async fn follows_lost(db: impl PgExecutor<'_>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE imports SET updated_at = now(), \
                report = jsonb_set(report, '{cutover,sessions,looks}', \
                                   report #> '{cutover,sessions,looks}' || jsonb_build_object( \
                                     'source_kept_until', NULL, 'source_erased_at', now(), 'ended_by', 'recovery')) \
          WHERE report #> '{cutover,sessions,looks}' IS NOT NULL \
            AND report #>> '{cutover,sessions,looks,ended_by}' IS NULL",
    )
    .execute(db)
    .await
    .map(|_| ())
}

/// Writes into the report of an import what its looks came to.
pub async fn set_looks(db: impl PgExecutor<'_>, id: Uuid, told: &Value) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE imports SET report = jsonb_set(report, '{cutover,sessions,looks}', $2), updated_at = now() \
          WHERE id = $1",
    )
    .bind(id)
    .bind(told)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn service_id(db: impl PgExecutor<'_>, project_id: Uuid, name: &str) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM services WHERE project_id = $1 AND name = $2")
        .bind(project_id)
        .bind(name)
        .fetch_optional(db)
        .await
}
