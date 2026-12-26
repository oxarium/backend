//! AN-02 (insights.md "Numbers of auth and billing"): copies the numbers of
//! auth and billing from each Workspace DB into the control plane, at most
//! hourly and only while that database runs. Analytics answers and the auth
//! `users` counters read the copies; neither touches a Workspace DB.

use serde::Deserialize;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::numbers::{PayerWindow, ProjectWindow};
use crate::state::AppState;
use crate::wsdb::{self, statement};

/// The rolling windows in hours: the analytics ranges 24h, 7d, 30d and 90d.
pub const WINDOWS_H: [i32; 4] = [24, 168, 720, 2160];
/// Workspaces counted per pass of the minute job.
const PER_PASS: i64 = 20;

const WORKSPACE_SQL: &str = "SELECT jsonb_build_object('total', count(*), \
    'banned', count(*) FILTER (WHERE status = 'banned' AND (banned_until IS NULL OR banned_until > now())), \
    'new_7d', count(*) FILTER (WHERE created_at > now() - interval '7 days'), \
    'active_7d', count(*) FILTER (WHERE last_seen_at > now() - interval '7 days')) FROM auth.users";

/// The workspace's own users per window (one user of several projects once).
const WORKSPACE_WINDOWS_SQL: &str = "WITH w(h) AS (VALUES (24), (168), (720), (2160)) \
    SELECT jsonb_build_object('h', w.h, \
      'new', count(u.id) FILTER (WHERE u.created_at > now() - make_interval(hours => w.h)), \
      'active', count(u.id) FILTER (WHERE u.last_seen_at > now() - make_interval(hours => w.h))) \
    FROM w LEFT JOIN auth.users u ON true GROUP BY w.h";

/// Per project and window: a project's users are those with a consent to it.
const PROJECTS_SQL: &str = "WITH w(h) AS (VALUES (24), (168), (720), (2160)) \
    SELECT jsonb_build_object('project_id', c.project_id, 'h', w.h, 'total', count(*), \
      'banned', count(*) FILTER (WHERE (u.status = 'banned' AND (u.banned_until IS NULL OR u.banned_until > now())) \
                                    OR c.banned_until > now()), \
      'new', count(*) FILTER (WHERE c.granted_at > now() - make_interval(hours => w.h)), \
      'new_previous', count(*) FILTER (WHERE c.granted_at > now() - make_interval(hours => 2 * w.h) \
                                        AND c.granted_at <= now() - make_interval(hours => w.h)), \
      'active', count(*) FILTER (WHERE c.last_seen_at > now() - make_interval(hours => w.h))) \
    FROM auth.consents c JOIN auth.users u ON u.id = c.user_id CROSS JOIN w GROUP BY c.project_id, w.h";

const HAS_PAYMENTS_SQL: &str = "SELECT to_jsonb(to_regclass('billing.payments') IS NOT NULL)";

/// Per environment and window: distinct users with a live payment paid in it.
const PAYERS_SQL: &str = "WITH w(h) AS (VALUES (24), (168), (720), (2160)) \
    SELECT jsonb_build_object('environment_id', p.environment_id, 'h', w.h, \
      'payers', count(DISTINCT p.user_id) FILTER (WHERE p.paid_at > now() - make_interval(hours => w.h)), \
      'payers_previous', count(DISTINCT p.user_id) FILTER ( \
          WHERE p.paid_at > now() - make_interval(hours => 2 * w.h) AND p.paid_at <= now() - make_interval(hours => w.h))) \
    FROM billing.payments p CROSS JOIN w \
    WHERE p.mode = 'live' AND p.paid_at > now() - interval '180 days' \
    GROUP BY p.environment_id, w.h";

/// Per environment and mode: open checkouts, payments awaiting a person, and
/// subscriptions (which have no mode: counted under both).
const BILLING_COUNTS_SQL: &str = "WITH m(mode) AS (VALUES ('test'), ('live')), \
    p AS (SELECT environment_id, mode, \
            count(*) FILTER (WHERE status = 'pending' AND expires_at > now()) AS pending, \
            count(*) FILTER (WHERE status = 'awaiting_review') AS review \
          FROM billing.payments WHERE status IN ('pending', 'awaiting_review') GROUP BY environment_id, mode), \
    s AS (SELECT environment_id, count(*) AS subs FROM billing.subscriptions \
          WHERE status IN ('active', 'ending') GROUP BY environment_id), \
    k AS (SELECT environment_id, mode FROM p UNION SELECT s.environment_id, m.mode FROM s CROSS JOIN m) \
    SELECT jsonb_build_object('environment_id', k.environment_id, 'mode', k.mode, \
      'pending', COALESCE(p.pending, 0), 'review', COALESCE(p.review, 0), 'subscriptions', COALESCE(s.subs, 0)) \
    FROM k LEFT JOIN p ON p.environment_id = k.environment_id AND p.mode = k.mode \
    LEFT JOIN s ON s.environment_id = k.environment_id";

#[derive(Deserialize)]
struct WorkspaceRow {
    total: i64,
    banned: i64,
    new_7d: i64,
    active_7d: i64,
}

#[derive(Deserialize)]
struct WindowRow {
    h: i32,
    new: i64,
    active: i64,
}

#[derive(Deserialize)]
struct ProjectRow {
    project_id: Uuid,
    h: i32,
    total: i64,
    banned: i64,
    new: i64,
    new_previous: i64,
    active: i64,
}

#[derive(Deserialize)]
struct PayerRow {
    environment_id: Uuid,
    h: i32,
    payers: i64,
    payers_previous: i64,
}

/// Counts the workspaces that are due (the minute job calls this).
pub async fn maintenance(state: &AppState) {
    if !state.config.auth_enabled() {
        return;
    }
    let due = match repo::numbers::claim(&state.db, crate::enduser::schema::LATEST, PER_PASS).await {
        Ok(due) => due,
        Err(err) => {
            tracing::warn!(error = %err, "claiming workspaces to count failed");
            return;
        }
    };
    for workspace_id in due {
        let work = count(state, workspace_id);
        if let Some(Err(err)) = crate::jobs::at_workspace("user counts", workspace_id, work).await {
            tracing::warn!(workspace = %workspace_id, error = %err, "counting auth and billing numbers failed");
        }
    }
}

/// Counts one workspace: one round trip to its Workspace DB for auth (and
/// one for billing when it has the billing schema), one transaction here.
pub async fn count(state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    let Some((db_ref, _, true)) =
        repo::enduser::workspace_database(&state.db, workspace_id, crate::enduser::schema::LATEST).await?
    else {
        return Ok(());
    };
    let (workspace, projects, payers, windows, billing) = {
        let mut conn = state.wsdb.acquire(state, &db_ref).await?;
        let results = conn
            .run(&[
                statement(WORKSPACE_SQL, Vec::new()),
                statement(PROJECTS_SQL, Vec::new()),
                statement(HAS_PAYMENTS_SQL, Vec::new()),
                statement(WORKSPACE_WINDOWS_SQL, Vec::new()),
            ])
            .await?;
        let [workspace, projects, has_payments, windows] = results.as_slice() else {
            return Err(AppError::internal("the Workspace DB answered the wrong number of statements"));
        };
        let workspace: WorkspaceRow =
            wsdb::rows(workspace)?.into_iter().next().ok_or_else(|| AppError::internal("no auth.users count"))?;
        let projects: Vec<ProjectRow> = wsdb::rows(projects)?;
        let windows: Vec<WindowRow> = wsdb::rows(windows)?;
        let has_payments = wsdb::rows::<bool>(has_payments)?.first().copied().unwrap_or(false);
        let (payers, billing) = if has_payments {
            let payers: Vec<PayerRow> = conn.query(PAYERS_SQL, Vec::new()).await?;
            let billing: Vec<repo::numbers::BillingCounts> = conn.query(BILLING_COUNTS_SQL, Vec::new()).await?;
            (Some(payers), Some(billing))
        } else {
            (None, None)
        };
        (workspace, projects, payers, windows, billing)
    };

    let projects: Vec<ProjectWindow> = projects
        .into_iter()
        .map(|r| ProjectWindow {
            project_id: r.project_id,
            window_h: r.h,
            total: r.total,
            banned: r.banned,
            new_users: r.new,
            new_users_previous: r.new_previous,
            active_users: r.active,
        })
        .collect();
    let mut tx = state.db.begin().await?;
    repo::enduser::set_workspace_counts(
        &mut *tx,
        workspace_id,
        repo::enduser::UserCounts {
            total: workspace.total,
            new_7d: workspace.new_7d,
            active_7d: workspace.active_7d,
            banned: workspace.banned,
        },
    )
    .await?;
    repo::numbers::put_projects(&mut tx, workspace_id, &WINDOWS_H, &projects).await?;
    let windows: Vec<(i32, i64, i64)> = windows.into_iter().map(|w| (w.h, w.new, w.active)).collect();
    repo::numbers::put_workspace(&mut tx, workspace_id, &windows).await?;
    if let Some(payers) = payers {
        let payers: Vec<PayerWindow> = payers
            .into_iter()
            .map(|r| PayerWindow {
                environment_id: r.environment_id,
                window_h: r.h,
                payers: r.payers,
                payers_previous: r.payers_previous,
            })
            .collect();
        repo::numbers::put_payers(&mut tx, workspace_id, &WINDOWS_H, &payers).await?;
    }
    if let Some(billing) = billing {
        repo::numbers::put_billing(&mut tx, workspace_id, &billing).await?;
    }
    tx.commit().await?;
    Ok(())
}
