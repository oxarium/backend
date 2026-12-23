//! `GET /v1/workspaces/{id}/summary` (WS-06, insights.md "Workspace summary"):
//! the iteration-1 counts plus users, revenue, traffic, alerts and one line
//! per project. Every number is a control-plane copy: the summary never
//! touches a Workspace DB.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::WorkspaceSummary;
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::repo;
use crate::state::AppState;

#[derive(Debug, Default, Deserialize)]
pub struct SummaryQuery {
    pub range: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Users {
    pub total: i64,
    pub new: i64,
    pub active: i64,
}

#[derive(Debug, Serialize)]
pub struct Revenue {
    pub currency: String,
    pub amount: i64,
    pub previous: i64,
}

#[derive(Debug, Serialize)]
pub struct Traffic {
    pub visitors: i64,
    pub pageviews: i64,
}

#[derive(Debug, Serialize)]
pub struct ProjectLine {
    pub project_id: Uuid,
    pub name: String,
    pub users: Option<i64>,
    pub revenue: Option<i64>,
    pub currency: Option<String>,
    pub visitors: Option<i64>,
    pub pageviews: Option<i64>,
    pub firing_alerts: i64,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    #[serde(flatten)]
    pub counts: WorkspaceSummary,
    /// The workspace's status, as `Workspace.status`: the overview shows `pending_payment`,
    /// `grace`, `suspended` and `pending_deletion` (rehearsal N1).
    pub status: String,
    /// When a workspace `pending_deletion` is purged (leaving.md); null otherwise.
    #[serde(with = "crate::domain::rfc3339::option")]
    pub purge_at: Option<OffsetDateTime>,
    pub range: &'static str,
    pub firing_alerts: i64,
    pub users: Option<Users>,
    pub revenue: Option<Vec<Revenue>>,
    pub traffic: Option<Traffic>,
    #[serde(with = "crate::domain::rfc3339::option")]
    pub as_of: Option<OffsetDateTime>,
    pub by_project: Vec<ProjectLine>,
}

pub async fn get(state: &AppState, caller: &Caller, workspace_id: Uuid, query: SummaryQuery) -> AppResult<Summary> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceSummaryRead)?;
    let (range, days) = match query.range.as_deref().unwrap_or("30d") {
        "7d" => ("7d", 7),
        "30d" => ("30d", 30),
        _ => return Err(AppError::field("range", "invalid_value")),
    };
    let mut conn = state.db.acquire().await?;
    let counts = repo::workspaces::summary(&mut *conn, workspace_id).await?;
    let workspace = repo::workspaces::get(&mut *conn, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let firing_alerts = repo::numbers::firing_alerts(&mut *conn, workspace_id).await?;
    let auth = state.config.auth_enabled();
    let billing = state.config.billing_enabled();
    let analytics = state.config.compute.enabled();
    let users = if auth {
        repo::numbers::workspace_users(&mut *conn, workspace_id, days * 24).await?.map(|u| Users {
            total: u.total,
            new: u.new_users,
            active: u.active_users,
        })
    } else {
        None
    };
    let (revenue, as_of) = if billing {
        let rows = repo::numbers::workspace_revenue(&mut *conn, workspace_id, days).await?;
        let rows = rows.into_iter().map(|r| Revenue { currency: r.currency, amount: r.amount, previous: r.previous });
        (Some(rows.collect()), repo::numbers::metered_at(&mut *conn, workspace_id).await?)
    } else {
        (None, None)
    };
    let lines = repo::numbers::project_lines(&mut *conn, workspace_id, days).await?;
    conn.done();
    let traffic = analytics.then(|| Traffic {
        visitors: lines.iter().map(|l| l.visitors).sum(),
        pageviews: lines.iter().map(|l| l.pageviews).sum(),
    });
    let by_project = lines
        .into_iter()
        .map(|l| ProjectLine {
            project_id: l.project_id,
            name: l.name,
            // Users only once the workspace's own users were counted.
            users: users.as_ref().map(|_| l.users.unwrap_or(0)),
            revenue: billing.then_some(l.revenue.unwrap_or(0)),
            currency: l.currency.filter(|_| billing),
            visitors: analytics.then_some(l.visitors),
            pageviews: analytics.then_some(l.pageviews),
            firing_alerts: l.firing_alerts,
        })
        .collect();
    Ok(Summary {
        counts,
        status: workspace.status,
        purge_at: workspace.purge_at,
        range,
        firing_alerts,
        users,
        revenue,
        traffic,
        as_of,
        by_project,
    })
}
