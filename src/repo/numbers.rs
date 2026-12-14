//! The AN-02 copies (insights.md "Numbers of auth and billing"): what the
//! counting job reads from each Workspace DB, and what analytics answers read.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

/// Claims up to `limit` workspaces whose users were last counted over an hour
/// ago (or never): sign-in on, the Workspace DB ready with `migration` (the
/// sign-in schema) and not asleep. A sleeping database is never woken for a
/// count: nothing changes while it sleeps. The claim moves `users_counted_at`,
/// so a failing workspace is tried again an hour later, not every minute.
pub async fn claim(db: impl PgExecutor<'_>, migration: &str, limit: i64) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE workspace_auth SET users_counted_at = now() WHERE workspace_id IN ( \
           SELECT a.workspace_id FROM workspace_auth a \
             JOIN databases d ON d.workspace_id = a.workspace_id AND d.kind = 'workspace' AND d.status = 'ready' \
             LEFT JOIN instances i ON i.id = d.instance_id \
            WHERE a.enabled AND i.state IS DISTINCT FROM 'sleeping' \
              AND (a.users_counted_at IS NULL OR a.users_counted_at < now() - interval '1 hour') \
              AND EXISTS (SELECT 1 FROM database_system_migrations m WHERE m.database_id = d.id AND m.name = $1) \
            ORDER BY a.users_counted_at NULLS FIRST LIMIT $2 \
              FOR UPDATE OF a SKIP LOCKED) \
         RETURNING workspace_id",
    )
    .bind(migration)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// One project's users in one window, as the Workspace DB counted them.
#[derive(Debug, Default, Clone)]
pub struct ProjectWindow {
    pub project_id: Uuid,
    pub window_h: i32,
    pub total: i64,
    pub banned: i64,
    pub new_users: i64,
    pub new_users_previous: i64,
    pub active_users: i64,
}

/// Writes every window of every project of the workspace (a project without
/// a row has no users: zeros) and the project's `users` counters from the
/// 7-day window, in `conn`'s transaction.
pub async fn put_projects(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    windows: &[i32],
    rows: &[ProjectWindow],
) -> Result<(), sqlx::Error> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.project_id).collect();
    let hours: Vec<i32> = rows.iter().map(|r| r.window_h).collect();
    let column = |f: fn(&ProjectWindow) -> i64| rows.iter().map(f).collect::<Vec<i64>>();
    let (total, banned) = (column(|r| r.total), column(|r| r.banned));
    let (new, previous, active) =
        (column(|r| r.new_users), column(|r| r.new_users_previous), column(|r| r.active_users));
    sqlx::query(
        "INSERT INTO auth_numbers (project_id, window_h, new_users, new_users_previous, active_users, counted_at) \
         SELECT p.id, w.h, COALESCE(t.new, 0), COALESCE(t.previous, 0), COALESCE(t.active, 0), now() \
           FROM projects p CROSS JOIN unnest($2::int[]) AS w(h) \
           LEFT JOIN unnest($3::uuid[], $4::int[], $5::bigint[], $6::bigint[], $7::bigint[]) \
                  AS t(project_id, h, new, previous, active) ON t.project_id = p.id AND t.h = w.h \
          WHERE p.workspace_id = $1 \
         ON CONFLICT (project_id, window_h) DO UPDATE SET new_users = EXCLUDED.new_users, \
           new_users_previous = EXCLUDED.new_users_previous, active_users = EXCLUDED.active_users, \
           counted_at = EXCLUDED.counted_at",
    )
    .bind(workspace_id)
    .bind(windows)
    .bind(&ids)
    .bind(&hours)
    .bind(&new)
    .bind(&previous)
    .bind(&active)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO project_auth (project_id, workspace_id, users_total, users_new_7d, users_active_7d, users_banned) \
         SELECT p.id, p.workspace_id, COALESCE(t.total, 0), COALESCE(t.new, 0), COALESCE(t.active, 0), \
                COALESCE(t.banned, 0) \
           FROM projects p \
           LEFT JOIN unnest($2::uuid[], $3::int[], $4::bigint[], $5::bigint[], $6::bigint[], $7::bigint[]) \
                  AS t(project_id, h, total, banned, new, active) ON t.project_id = p.id AND t.h = 168 \
          WHERE p.workspace_id = $1 \
         ON CONFLICT (project_id) DO UPDATE SET users_total = EXCLUDED.users_total, \
           users_new_7d = EXCLUDED.users_new_7d, users_active_7d = EXCLUDED.users_active_7d, \
           users_banned = EXCLUDED.users_banned",
    )
    .bind(workspace_id)
    .bind(&ids)
    .bind(&hours)
    .bind(&total)
    .bind(&banned)
    .bind(&new)
    .bind(&active)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// One environment's paying users in one window.
#[derive(Debug, Default, Clone)]
pub struct PayerWindow {
    pub environment_id: Uuid,
    pub window_h: i32,
    pub payers: i64,
    pub payers_previous: i64,
}

/// Writes every window of every environment of the workspace (zeros where
/// nobody paid).
pub async fn put_payers(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    windows: &[i32],
    rows: &[PayerWindow],
) -> Result<(), sqlx::Error> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.environment_id).collect();
    let hours: Vec<i32> = rows.iter().map(|r| r.window_h).collect();
    let payers: Vec<i64> = rows.iter().map(|r| r.payers).collect();
    let previous: Vec<i64> = rows.iter().map(|r| r.payers_previous).collect();
    sqlx::query(
        "INSERT INTO payer_numbers (environment_id, window_h, payers, payers_previous, counted_at) \
         SELECT e.id, w.h, COALESCE(t.payers, 0), COALESCE(t.previous, 0), now() \
           FROM environments e JOIN projects p ON p.id = e.project_id CROSS JOIN unnest($2::int[]) AS w(h) \
           LEFT JOIN unnest($3::uuid[], $4::int[], $5::bigint[], $6::bigint[]) AS t(environment_id, h, payers, previous) \
                  ON t.environment_id = e.id AND t.h = w.h \
          WHERE p.workspace_id = $1 \
         ON CONFLICT (environment_id, window_h) DO UPDATE SET payers = EXCLUDED.payers, \
           payers_previous = EXCLUDED.payers_previous, counted_at = EXCLUDED.counted_at",
    )
    .bind(workspace_id)
    .bind(windows)
    .bind(&ids)
    .bind(&hours)
    .bind(&payers)
    .bind(&previous)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// What an analytics answer shows for one project, environment and window.
#[derive(Debug, Default, FromRow)]
pub struct Numbers {
    pub new_users: Option<i64>,
    pub new_users_previous: Option<i64>,
    pub active_users: Option<i64>,
    pub auth_counted_at: Option<OffsetDateTime>,
    pub payers: Option<i64>,
    pub payers_previous: Option<i64>,
    pub billing_counted_at: Option<OffsetDateTime>,
}

pub async fn numbers(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    environment_id: Uuid,
    window_h: i32,
) -> Result<Numbers, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.new_users, a.new_users_previous, a.active_users, a.counted_at AS auth_counted_at, \
                b.payers, b.payers_previous, b.counted_at AS billing_counted_at \
           FROM (SELECT 1) AS one \
           LEFT JOIN auth_numbers a ON a.project_id = $1 AND a.window_h = $3 \
           LEFT JOIN payer_numbers b ON b.environment_id = $2 AND b.window_h = $3",
    )
    .bind(project_id)
    .bind(environment_id)
    .bind(window_h)
    .fetch_one(db)
    .await
}

/// Revenue (paid minus refunded, live mode) of an environment over the last
/// `days` UTC days and the `days` before, from the hourly volume copy, in the
/// currency with the largest revenue; `None` when nothing was paid.
#[derive(Debug, FromRow)]
pub struct Revenue {
    pub currency: String,
    pub current: i64,
    pub previous: i64,
}

pub async fn revenue(db: impl PgExecutor<'_>, environment_id: Uuid, days: i32) -> Result<Option<Revenue>, sqlx::Error> {
    sqlx::query_as(
        "WITH t AS (SELECT (now() AT TIME ZONE 'UTC')::date AS today) \
         SELECT v.currency, \
                COALESCE(sum(v.paid_amount - v.refunded_amount) FILTER (WHERE v.day > t.today - $2), 0)::bigint AS current, \
                COALESCE(sum(v.paid_amount - v.refunded_amount) FILTER (WHERE v.day <= t.today - $2), 0)::bigint AS previous \
           FROM billing_volume_daily v, t \
          WHERE v.environment_id = $1 AND v.mode = 'live' AND v.day > t.today - 2 * $2 \
          GROUP BY v.currency ORDER BY current DESC, v.currency LIMIT 1",
    )
    .bind(environment_id)
    .bind(days)
    .fetch_optional(db)
    .await
}

/// Whether the project can take payments: a billing connection of its own or
/// of its workspace.
pub async fn has_billing(db: impl PgExecutor<'_>, workspace_id: Uuid, project_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM billing_connections \
                         WHERE workspace_id = $1 AND (project_id IS NULL OR project_id = $2))",
    )
    .bind(workspace_id)
    .bind(project_id)
    .fetch_one(db)
    .await
}
