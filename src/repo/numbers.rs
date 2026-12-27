//! The AN-02 copies (insights.md "Numbers of auth and billing"): what the
//! counting job reads from each Workspace DB, and what analytics answers read.

use serde::Deserialize;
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
          WHERE p.workspace_id = $1 AND p.addon_of IS NULL \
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
          WHERE p.workspace_id = $1 AND p.addon_of IS NULL \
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
          WHERE p.workspace_id = $1 AND p.addon_of IS NULL \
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

/// Writes the workspace's own user windows (`(window_h, new, active)`).
pub async fn put_workspace(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    rows: &[(i32, i64, i64)],
) -> Result<(), sqlx::Error> {
    let hours: Vec<i32> = rows.iter().map(|r| r.0).collect();
    let new: Vec<i64> = rows.iter().map(|r| r.1).collect();
    let active: Vec<i64> = rows.iter().map(|r| r.2).collect();
    sqlx::query(
        "INSERT INTO workspace_user_numbers (workspace_id, window_h, new_users, active_users, counted_at) \
         SELECT $1, t.h, t.new, t.active, now() FROM unnest($2::int[], $3::bigint[], $4::bigint[]) AS t(h, new, active) \
         ON CONFLICT (workspace_id, window_h) DO UPDATE SET new_users = EXCLUDED.new_users, \
           active_users = EXCLUDED.active_users, counted_at = EXCLUDED.counted_at",
    )
    .bind(workspace_id)
    .bind(&hours)
    .bind(&new)
    .bind(&active)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// The workspace's users for the summary: total, and new and active in the
/// window; `None` while sign-in is off or before the first count.
#[derive(Debug, FromRow)]
pub struct WorkspaceUsers {
    pub total: i64,
    pub new_users: i64,
    pub active_users: i64,
}

pub async fn workspace_users(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    window_h: i32,
) -> Result<Option<WorkspaceUsers>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.users_total AS total, n.new_users, n.active_users FROM workspace_auth a \
           JOIN workspace_user_numbers n ON n.workspace_id = a.workspace_id AND n.window_h = $2 \
          WHERE a.workspace_id = $1 AND a.enabled",
    )
    .bind(workspace_id)
    .bind(window_h)
    .fetch_optional(db)
    .await
}

/// Revenue per currency (paid minus refunded, live mode) over the last `days`
/// UTC days and the `days` before, largest first.
#[derive(Debug, FromRow)]
pub struct CurrencyRevenue {
    pub currency: String,
    pub amount: i64,
    pub previous: i64,
}

pub async fn workspace_revenue(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    days: i32,
) -> Result<Vec<CurrencyRevenue>, sqlx::Error> {
    sqlx::query_as(
        "WITH t AS (SELECT (now() AT TIME ZONE 'UTC')::date AS today) \
         SELECT v.currency, \
                COALESCE(sum(v.paid_amount - v.refunded_amount) FILTER (WHERE v.day > t.today - $2), 0)::bigint AS amount, \
                COALESCE(sum(v.paid_amount - v.refunded_amount) FILTER (WHERE v.day <= t.today - $2), 0)::bigint AS previous \
           FROM billing_volume_daily v CROSS JOIN t \
          WHERE v.workspace_id = $1 AND v.mode = 'live' AND v.day > t.today - 2 * $2 \
          GROUP BY v.currency ORDER BY amount DESC, v.currency",
    )
    .bind(workspace_id)
    .bind(days)
    .fetch_all(db)
    .await
}

/// When the workspace's billing volume was last copied (`as_of`).
pub async fn metered_at(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Option<OffsetDateTime>, sqlx::Error> {
    sqlx::query_scalar("SELECT metered_at FROM billing_workspaces WHERE workspace_id = $1")
        .bind(workspace_id)
        .fetch_optional(db)
        .await
        .map(Option::flatten)
}

pub async fn firing_alerts(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM alerts WHERE workspace_id = $1 AND status = 'firing'")
        .bind(workspace_id)
        .fetch_one(db)
        .await
}

/// One project of the summary: users with a consent (as last counted), its
/// largest currency's revenue, the production environment's traffic over the
/// last `days` UTC days, and its firing alerts.
#[derive(Debug, FromRow)]
pub struct ProjectLine {
    pub project_id: Uuid,
    pub name: String,
    pub users: Option<i64>,
    pub revenue: Option<i64>,
    pub currency: Option<String>,
    pub visitors: i64,
    pub pageviews: i64,
    pub firing_alerts: i64,
}

pub async fn project_lines(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    days: i32,
) -> Result<Vec<ProjectLine>, sqlx::Error> {
    sqlx::query_as(
        "WITH t AS (SELECT (now() AT TIME ZONE 'UTC')::date AS today), \
         prod AS (SELECT DISTINCT ON (e.project_id) e.project_id, e.id FROM environments e \
                    JOIN projects p ON p.id = e.project_id \
                   WHERE p.workspace_id = $1 AND p.addon_of IS NULL AND e.kind = 'production' \
                   ORDER BY e.project_id, e.id), \
         traffic AS (SELECT prod.project_id, sum(a.visitors)::bigint AS visitors, sum(a.pageviews)::bigint AS pageviews \
                       FROM prod JOIN analytics_daily a ON a.environment_id = prod.id AND a.dimension = 0 AND a.key = '' \
                       CROSS JOIN t WHERE a.day > t.today - $2 GROUP BY prod.project_id), \
         rev AS (SELECT DISTINCT ON (v.project_id) v.project_id, v.currency, \
                        sum(v.paid_amount - v.refunded_amount)::bigint AS amount \
                   FROM billing_volume_daily v CROSS JOIN t \
                  WHERE v.workspace_id = $1 AND v.mode = 'live' AND v.day > t.today - $2 \
                  GROUP BY v.project_id, v.currency ORDER BY v.project_id, amount DESC, v.currency), \
         firing AS (SELECT project_id, count(*) AS n FROM alerts \
                     WHERE workspace_id = $1 AND status = 'firing' AND project_id IS NOT NULL GROUP BY project_id) \
         SELECT p.id AS project_id, p.name, pa.users_total AS users, rev.amount AS revenue, rev.currency, \
                COALESCE(traffic.visitors, 0) AS visitors, COALESCE(traffic.pageviews, 0) AS pageviews, \
                COALESCE(firing.n, 0) AS firing_alerts \
           FROM projects p \
           LEFT JOIN project_auth pa ON pa.project_id = p.id \
           LEFT JOIN rev ON rev.project_id = p.id \
           LEFT JOIN traffic ON traffic.project_id = p.id \
           LEFT JOIN firing ON firing.project_id = p.id \
          WHERE p.workspace_id = $1 AND p.addon_of IS NULL ORDER BY p.name, p.id",
    )
    .bind(workspace_id)
    .bind(days)
    .fetch_all(db)
    .await
}

/// One environment and mode of `project_billing_numbers`.
#[derive(Debug, Deserialize)]
pub struct BillingCounts {
    pub environment_id: Uuid,
    pub mode: String,
    pub pending: i64,
    pub review: i64,
    pub subscriptions: i64,
}

/// Writes the billing counts of every environment of the workspace in both
/// modes, 0 where the Workspace DB had none.
pub async fn put_billing(
    conn: &mut PgConnection,
    workspace_id: Uuid,
    rows: &[BillingCounts],
) -> Result<(), sqlx::Error> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.environment_id).collect();
    let modes: Vec<&str> = rows.iter().map(|r| r.mode.as_str()).collect();
    let pending: Vec<i64> = rows.iter().map(|r| r.pending).collect();
    let review: Vec<i64> = rows.iter().map(|r| r.review).collect();
    let subscriptions: Vec<i64> = rows.iter().map(|r| r.subscriptions).collect();
    sqlx::query(
        "INSERT INTO project_billing_numbers \
           (environment_id, mode, pending_payments, awaiting_review, active_subscriptions, counted_at) \
         SELECT e.id, m.mode, COALESCE(t.pending, 0), COALESCE(t.review, 0), COALESCE(t.subs, 0), now() \
           FROM environments e JOIN projects p ON p.id = e.project_id \
          CROSS JOIN (VALUES ('test'), ('live')) AS m(mode) \
           LEFT JOIN unnest($2::uuid[], $3::text[], $4::bigint[], $5::bigint[], $6::bigint[]) \
                     AS t(environment_id, mode, pending, review, subs) \
                  ON t.environment_id = e.id AND t.mode = m.mode \
          WHERE p.workspace_id = $1 AND p.addon_of IS NULL \
         ON CONFLICT (environment_id, mode) DO UPDATE SET pending_payments = EXCLUDED.pending_payments, \
           awaiting_review = EXCLUDED.awaiting_review, active_subscriptions = EXCLUDED.active_subscriptions, \
           counted_at = EXCLUDED.counted_at",
    )
    .bind(workspace_id)
    .bind(&ids)
    .bind(&modes)
    .bind(&pending)
    .bind(&review)
    .bind(&subscriptions)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// `ProjectSummary.billing` from the copies: the environment's largest
/// currency over the last 30 UTC days in `mode`, and the last counts.
#[derive(Debug, FromRow)]
pub struct EnvironmentBilling {
    pub currency: String,
    pub revenue_30d: i64,
    pub payments_30d: i64,
    pub pending_payments: i64,
    pub awaiting_review: i64,
    pub active_subscriptions: i64,
}

pub async fn environment_billing(
    db: impl PgExecutor<'_>,
    environment_id: Uuid,
    mode: &str,
) -> Result<EnvironmentBilling, sqlx::Error> {
    sqlx::query_as(
        "WITH t AS (SELECT (now() AT TIME ZONE 'UTC')::date AS today), \
         v AS (SELECT v.currency, sum(v.paid_amount - v.refunded_amount)::bigint AS revenue, \
                      sum(v.paid_count)::bigint AS payments \
                 FROM billing_volume_daily v CROSS JOIN t \
                WHERE v.environment_id = $1 AND v.mode = $2 AND v.day > t.today - 30 \
                GROUP BY v.currency ORDER BY revenue DESC, v.currency LIMIT 1) \
         SELECT COALESCE(v.currency, 'IDR') AS currency, COALESCE(v.revenue, 0) AS revenue_30d, \
                COALESCE(v.payments, 0) AS payments_30d, COALESCE(n.pending_payments, 0) AS pending_payments, \
                COALESCE(n.awaiting_review, 0) AS awaiting_review, \
                COALESCE(n.active_subscriptions, 0) AS active_subscriptions \
           FROM (SELECT 1) one LEFT JOIN v ON true \
           LEFT JOIN project_billing_numbers n ON n.environment_id = $1 AND n.mode = $2",
    )
    .bind(environment_id)
    .bind(mode)
    .fetch_one(db)
    .await
}

/// The project's 24 h active users (`ProjectSummary.auth.sign_ins_24h`).
pub async fn project_active_24h(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE((SELECT active_users FROM auth_numbers WHERE project_id = $1 AND window_h = 24), 0)",
    )
    .bind(project_id)
    .fetch_one(db)
    .await
}
