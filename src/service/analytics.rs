//! The analytics API (`openapi.yaml` tag `analytics`, insights.md "API"):
//! the numbers of a project's environment, its settings, and erasing.

use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::analytics::event::Dimension;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::analytics::{BreakdownRow, SeriesRow, SettingsRow, Totals};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::service::workspaces::ConfirmNameRequest;
use crate::state::AppState;

/// What a project's pages include to be counted.
pub const SCRIPT_TAG: &str = r#"<script defer src="/_oxarium/a.js"></script>"#;
const TOP: i64 = 20;
const TIME_ZONE_MAX: usize = 64;
const EXCLUDED_MAX: usize = 20;
const EXCLUDED_PATH_MAX: usize = 200;
/// Erasing waits this long for queued events of the project to be counted
/// (so they are erased too).
const ERASE_FLUSH: std::time::Duration = std::time::Duration::from_secs(2);

/// Analytics needs the HTTP router (`Meta.features: analytics`).
pub fn ensure_enabled(state: &AppState) -> AppResult<()> {
    if state.config.compute.enabled() { Ok(()) } else { Err(AppError::not_supported("analytics")) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Range {
    Day,
    Days(i32),
}

impl Range {
    /// The range's part of the answer cache's key.
    fn index(self) -> u8 {
        match self {
            Range::Day => 0,
            Range::Days(days) => u8::try_from(days).unwrap_or(u8::MAX),
        }
    }

    fn parse(raw: Option<&str>) -> AppResult<(Self, &'static str)> {
        match raw.unwrap_or("7d") {
            "24h" => Ok((Range::Day, "24h")),
            "7d" => Ok((Range::Days(7), "7d")),
            "30d" => Ok((Range::Days(30), "30d")),
            "90d" => Ok((Range::Days(90), "90d")),
            _ => Err(AppError::field("range", "invalid_value")),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct AnalyticsQuery {
    pub range: Option<String>,
    pub environment_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Point {
    #[serde(with = "crate::domain::rfc3339")]
    pub at: OffsetDateTime,
    pub visitors: i64,
    pub pageviews: i64,
}

impl From<SeriesRow> for Point {
    fn from(row: SeriesRow) -> Self {
        Self { at: row.at, visitors: row.visitors, pageviews: row.pageviews }
    }
}

/// `AnalyticsTotals`. The numbers of auth and billing (AN-02) come from the
/// counting job's copies ([`crate::analytics::numbers`]), set by [`compute`].
#[derive(Debug, Serialize)]
pub struct TotalsView {
    pub visitors: i64,
    pub pageviews: i64,
    pub visits: i64,
    pub new_users: Option<i64>,
    pub active_users: Option<i64>,
    pub revenue: Option<i64>,
    pub signup_conversion: Option<f64>,
    pub purchase_conversion: Option<f64>,
}

impl From<Totals> for TotalsView {
    fn from(t: Totals) -> Self {
        Self {
            visitors: t.visitors,
            pageviews: t.pageviews,
            visits: t.visits,
            new_users: None,
            active_users: None,
            revenue: None,
            signup_conversion: None,
            purchase_conversion: None,
        }
    }
}

/// When the numbers of auth and billing were counted (`null` before the
/// first count).
#[derive(Debug, Serialize)]
pub struct NumbersAsOf {
    #[serde(with = "crate::domain::rfc3339::option")]
    pub auth: Option<OffsetDateTime>,
    #[serde(with = "crate::domain::rfc3339::option")]
    pub billing: Option<OffsetDateTime>,
}

/// `count ÷ visitors`; `None` without either.
fn ratio(count: Option<i64>, visitors: i64) -> Option<f64> {
    #[allow(clippy::cast_precision_loss)]
    count.filter(|_| visitors > 0).map(|n| n as f64 / visitors as f64)
}

#[derive(Debug, Serialize)]
pub struct Row {
    pub key: String,
    pub visitors: i64,
    pub pageviews: i64,
}

#[derive(Debug, Serialize)]
pub struct Analytics {
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub range: &'static str,
    pub time_zone: String,
    pub currency: Option<String>,
    pub numbers_as_of: NumbersAsOf,
    pub enabled: bool,
    pub receiving: bool,
    pub script_tag: &'static str,
    pub estimated: bool,
    pub series: Vec<Point>,
    pub totals: TotalsView,
    pub previous: TotalsView,
    pub pages: Vec<Row>,
    pub referrers: Vec<Row>,
    pub campaigns: Vec<Row>,
    pub events: Vec<Row>,
}

#[derive(Debug, Serialize)]
pub struct Settings {
    pub project_id: Uuid,
    pub enabled: bool,
    pub time_zone: String,
    pub excluded_paths: Vec<String>,
    pub script_tag: &'static str,
}

impl Settings {
    fn of(project_id: Uuid, row: SettingsRow) -> Self {
        Self {
            project_id,
            enabled: row.enabled,
            time_zone: row.time_zone,
            excluded_paths: row.excluded_paths,
            script_tag: SCRIPT_TAG,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct SettingsUpdate {
    pub enabled: Option<bool>,
    pub time_zone: Option<String>,
    pub excluded_paths: Option<Vec<String>>,
}

fn rows_of(rows: &mut Vec<BreakdownRow>, dimension: Dimension) -> Vec<Row> {
    let mut out = Vec::new();
    rows.retain_mut(|row| {
        let take = row.dimension == dimension as i16;
        if take {
            out.push(Row { key: std::mem::take(&mut row.key), visitors: row.visitors, pageviews: row.pageviews });
        }
        !take
    });
    out
}

/// `GET /v1/projects/{id}/analytics` as JSON. An answer is three
/// index-range queries on one connection (series, totals with the previous
/// range, the top keys); it is kept for 15 seconds per environment and
/// range, or until the project counts its next batch, and at most two are
/// computed at a time, so a busy dashboard costs the database one query set
/// per environment and range, whatever the number of viewers.
pub async fn get(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    query: AnalyticsQuery,
) -> AppResult<axum::body::Bytes> {
    ensure_enabled(state)?;
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AnalyticsRead, project.id)?;
    let (range, range_name) = Range::parse(query.range.as_deref())?;
    let environment_id = match query.environment_id.as_deref() {
        Some(raw) => {
            let id = Uuid::try_parse(raw).map_err(|_| AppError::field("environment_id", "invalid_format"))?;
            let environment = repo::environments::get_ref(&state.db, id).await?;
            environment.filter(|e| e.project_id == project.id).ok_or_else(AppError::not_found)?.id
        }
        None => {
            repo::analytics::production_environment(&state.db, project.id).await?.ok_or_else(AppError::not_found)?
        }
    };
    let cache = &state.analytics.answers;
    let key = (environment_id, range.index());
    if let Some((_, body)) = cache.get(&key) {
        return Ok(body);
    }
    let _permit = state.analytics.queries.acquire().await.map_err(AppError::internal)?;
    // Whoever held the permit may have computed this very answer.
    if let Some((_, body)) = cache.get(&key) {
        return Ok(body);
    }
    let epoch = cache.epoch();
    let answer = compute(state, project.workspace_id, project.id, environment_id, range, range_name).await?;
    let body = axum::body::Bytes::from(serde_json::to_vec(&answer).map_err(AppError::internal)?);
    cache.insert_if_epoch(epoch, key, (project.id, body.clone()));
    Ok(body)
}

async fn compute(
    state: &AppState,
    workspace_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
    range: Range,
    range_name: &'static str,
) -> AppResult<Analytics> {
    let mut conn = state.db.acquire().await?;
    let settings = repo::analytics::settings(&mut *conn, project_id).await?;
    let zone = settings.time_zone.as_str();
    let (series, (totals, previous), estimated, mut rows) = match range {
        Range::Day => (
            repo::analytics::hourly_series(&mut *conn, environment_id, zone, 24).await?,
            repo::analytics::hourly_totals(&mut *conn, environment_id, zone, 24).await?,
            repo::analytics::recently_estimated(&mut *conn, environment_id).await?,
            repo::analytics::hourly_breakdown(&mut *conn, environment_id, zone, 24, TOP).await?,
        ),
        Range::Days(days) => {
            let (totals, previous, estimated) =
                repo::analytics::daily_totals(&mut *conn, environment_id, zone, days).await?;
            (
                repo::analytics::daily_series(&mut *conn, environment_id, zone, days).await?,
                (totals, previous),
                estimated,
                repo::analytics::daily_breakdown(&mut *conn, environment_id, zone, days, TOP).await?,
            )
        }
    };
    // AN-02: the counting job's copies, never the Workspace DB.
    let (window_h, days) = match range {
        Range::Day => (24, 1),
        Range::Days(days) => (days * 24, days),
    };
    let numbers = repo::numbers::numbers(&mut *conn, project_id, environment_id, window_h).await?;
    let production = repo::analytics::production_environment(&mut *conn, project_id).await? == Some(environment_id);
    let revenue = if !state.config.billing_enabled() {
        None
    } else if let Some(r) = repo::numbers::revenue(&mut *conn, environment_id, days).await? {
        Some((Some(r.currency), r.current, r.previous))
    } else if repo::numbers::has_billing(&mut *conn, workspace_id, project_id).await? {
        Some((None, 0, 0))
    } else {
        None
    };
    conn.done();
    let (mut totals, mut previous): (TotalsView, TotalsView) = (totals.into(), previous.into());
    totals.new_users = numbers.new_users;
    previous.new_users = numbers.new_users_previous;
    // Only the last activity is kept: no active users of an earlier window.
    totals.active_users = numbers.active_users;
    totals.revenue = revenue.as_ref().map(|r| r.1);
    previous.revenue = revenue.as_ref().map(|r| r.2);
    // Users are per project, visitors per environment: only production compares.
    totals.signup_conversion = ratio(numbers.new_users.filter(|_| production), totals.visitors);
    previous.signup_conversion = ratio(numbers.new_users_previous.filter(|_| production), previous.visitors);
    totals.purchase_conversion = ratio(numbers.payers, totals.visitors);
    previous.purchase_conversion = ratio(numbers.payers_previous, previous.visitors);
    Ok(Analytics {
        project_id,
        environment_id,
        range: range_name,
        currency: revenue.and_then(|r| r.0),
        numbers_as_of: NumbersAsOf { auth: numbers.auth_counted_at, billing: numbers.billing_counted_at },
        enabled: settings.enabled,
        receiving: settings.receiving,
        script_tag: SCRIPT_TAG,
        estimated,
        series: series.into_iter().map(Point::from).collect(),
        totals,
        previous,
        pages: rows_of(&mut rows, Dimension::Path),
        referrers: rows_of(&mut rows, Dimension::Referrer),
        campaigns: rows_of(&mut rows, Dimension::UtmCampaign),
        events: rows_of(&mut rows, Dimension::Event),
        time_zone: settings.time_zone,
    })
}

pub async fn settings(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<Settings> {
    ensure_enabled(state)?;
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AnalyticsRead, project.id)?;
    Ok(Settings::of(project.id, repo::analytics::settings(&state.db, project.id).await?))
}

/// An exact path, or a prefix ending in `*`.
fn valid_excluded_path(path: &str) -> bool {
    path.starts_with('/')
        && path.chars().count() <= EXCLUDED_PATH_MAX
        && !path.chars().any(char::is_control)
        && path.find('*').is_none_or(|at| at == path.len() - 1)
}

pub async fn update_settings(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    req: SettingsUpdate,
) -> AppResult<Settings> {
    ensure_enabled(state)?;
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AnalyticsSettingsWrite, project.id)?;
    let mut errors = Vec::new();
    if let Some(paths) = &req.excluded_paths {
        if paths.len() > EXCLUDED_MAX {
            errors.push(FieldError::new("excluded_paths", "too_many"));
        }
        for (i, path) in paths.iter().enumerate().filter(|(_, path)| !valid_excluded_path(path)) {
            let _ = path;
            errors.push(FieldError::new(format!("excluded_paths[{i}]"), "invalid_format"));
        }
    }
    if let Some(zone) = &req.time_zone
        && (zone.is_empty() || zone.len() > TIME_ZONE_MAX || !repo::analytics::is_time_zone(&state.db, zone).await?)
    {
        errors.push(FieldError::new("time_zone", "invalid_value"));
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }

    let mut tx = state.db.begin().await?;
    if repo::projects::lock(&mut tx, project.id).await?.is_none() {
        return Err(AppError::not_found());
    }
    let current = repo::analytics::settings(&mut *tx, project.id).await?;
    let mut excluded_paths = req.excluded_paths.unwrap_or_else(|| current.excluded_paths.clone());
    excluded_paths.sort_unstable();
    excluded_paths.dedup();
    let next = SettingsRow {
        enabled: req.enabled.unwrap_or(current.enabled),
        time_zone: req.time_zone.unwrap_or(current.time_zone),
        excluded_paths,
        receiving: current.receiving,
    };
    repo::analytics::put_settings(&mut *tx, project.id, next.enabled, &next.time_zone, &next.excluded_paths).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "analytics.settings_updated")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({
                "enabled": next.enabled,
                "time_zone": next.time_zone,
                "excluded_paths": next.excluded_paths.len(),
            })),
    )
    .await?;
    tx.commit().await?;
    state.analytics.forget_project(project.id);
    if next.enabled != current.enabled || (next.enabled && next.excluded_paths != current.excluded_paths) {
        // Routers learn which services collect, and what they leave out,
        // from the routes snapshot.
        crate::compute::routes::changed(state).await;
    }
    Ok(Settings::of(project.id, next))
}

/// `DELETE /v1/projects/{id}/analytics`: the counts go, the settings stay.
pub async fn erase(state: &AppState, caller: &Caller, project_id: Uuid, req: ConfirmNameRequest) -> AppResult<()> {
    ensure_enabled(state)?;
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AnalyticsErase, project.id)?;
    if req.confirm_name.as_deref() != Some(project.name.as_str()) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            "Type the project name exactly to confirm erasing its analytics.",
        ));
    }
    let _ = tokio::time::timeout(ERASE_FLUSH, state.analytics.flushed()).await;
    let mut tx = state.db.begin().await?;
    repo::analytics::erase(&mut tx, project.id).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "analytics.erased")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id),
    )
    .await?;
    tx.commit().await?;
    state.analytics.forget_project(project.id);
    Ok(())
}
