//! Plan limits (prd.md "Cloud plans"; database.md and compute.md "Plan limits"). With
//! platform billing on, the plan in force decides every row of the PRD table, not tier flags
//! an operator flips:
//! - the resource tier of the workspace's databases and services (`platform_plans.tier`):
//!   database disk, pool, sleep, replicas, the 200 concurrent requests of a Free service;
//! - the compute size ([`crate::compute::sizes`]) and the backup windows
//!   ([`crate::db::windows`]);
//! - custom domains per environment and preview environments per project.
//!
//! [`apply_plan_limits`] puts a workspace's resources on its plan. Platform billing calls it
//! when the plan in force changes; [`sweep`] calls it every minute for any workspace
//! whose resources do not match, which also catches a downgrade starting at a period's end.
//! A downgrade deletes nothing: what is over a limit keeps working and cannot grow (no new
//! custom domain or preview, a database over its disk turns read-only), and
//! `GET /v1/workspaces/{id}/limits` tells the owner what to remove.

use std::sync::OnceLock;

use serde::Serialize;
use serde_json::json;
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use crate::domain::{DatabaseTier, ServiceTier};
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::lang::pick;
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::repo;
use crate::service::AuditCtx;
use crate::state::AppState;

/// What a workspace's plan allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub plan: String,
    /// The plan's resource tier is `paid`.
    pub paid: bool,
    pub custom_domains: u32,
    pub previews: u32,
    /// Projects per workspace; `None`: no limit.
    pub projects: Option<u32>,
}

impl Limits {
    pub fn of_plan(plan: &str, paid: bool) -> Self {
        let n = numbers();
        let i = usize::from(paid);
        Self {
            plan: plan.to_owned(),
            paid,
            custom_domains: n.custom_domains[i],
            previews: n.previews[i],
            projects: Some(n.projects[i]).filter(|&p| p > 0),
        }
    }

    pub fn database_tier(&self) -> DatabaseTier {
        if self.paid { DatabaseTier::Paid } else { DatabaseTier::Free }
    }

    pub fn service_tier(&self) -> ServiceTier {
        if self.paid { ServiceTier::Paid } else { ServiceTier::Free }
    }
}

/// `[free, paid]` counts: `PLAN_CUSTOM_DOMAINS`, `PLAN_PREVIEWS` and `PLAN_PROJECTS`
/// (`free,paid`, the PRD's proposals by default; projects `0`: no limit).
struct Numbers {
    custom_domains: [u32; 2],
    previews: [u32; 2],
    projects: [u32; 2],
}

fn numbers() -> &'static Numbers {
    static NUMBERS: OnceLock<Numbers> = OnceLock::new();
    NUMBERS.get_or_init(|| Numbers {
        custom_domains: pair(std::env::var("PLAN_CUSTOM_DOMAINS").ok().as_deref(), [0, 20]),
        previews: pair(std::env::var("PLAN_PREVIEWS").ok().as_deref(), [2, 10]),
        projects: pair(std::env::var("PLAN_PROJECTS").ok().as_deref(), [2, 0]),
    })
}

fn pair(raw: Option<&str>, default: [u32; 2]) -> [u32; 2] {
    let parsed = raw.and_then(|r| {
        let (a, b) = r.split_once(',')?;
        Some([a.trim().parse().ok()?, b.trim().parse().ok()?])
    });
    if raw.is_some_and(|r| !r.trim().is_empty()) && parsed.is_none() {
        tracing::warn!(value = raw, "plan limit is not `free,paid`: using the defaults");
    }
    parsed.unwrap_or(default)
}

/// The plan in force now and its tier (no period: `free`).
const PLAN_NOW: &str = "SELECT COALESCE(cur.plan, 'free') AS plan, \
            COALESCE((SELECT tier FROM platform_plans WHERE plan = COALESCE(cur.plan, 'free')), 'free') = 'paid' AS paid \
       FROM (SELECT 1) one \
       LEFT JOIN LATERAL (SELECT plan FROM workspace_plans \
                           WHERE workspace_id = $1 AND starts_at <= now() AND (ends_at IS NULL OR ends_at > now()) \
                           ORDER BY starts_at DESC LIMIT 1) cur ON true";

/// The limits of `workspace_id`'s plan in force; `None` with platform billing off
/// (operators' tiers and the instance's settings apply).
pub async fn of(state: &AppState, db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Option<Limits>, sqlx::Error> {
    if !state.config.platform.enabled {
        return Ok(None);
    }
    let (plan, paid): (String, bool) = sqlx::query_as(PLAN_NOW).bind(workspace_id).fetch_one(db).await?;
    Ok(Some(Limits::of_plan(&plan, paid)))
}

// --------------------------------------------------------------------- texts

fn custom_domains_text(limit: u32, used: i64) -> String {
    if limit == 0 {
        pick(
            "Custom domains need the Pro plan: upgrade the workspace to add one. The default subdomain keeps working.",
            "Domain kustom memerlukan paket Pro: tingkatkan paket workspace untuk menambahkannya. Subdomain bawaan tetap berjalan.",
        )
    } else {
        pick(
            format!(
                "The workspace's plan allows {limit} custom domains per environment and this one has {used}. Remove one first, or upgrade."
            ),
            format!(
                "Paket workspace mengizinkan {limit} domain kustom per environment dan environment ini sudah punya {used}. Hapus satu dulu, atau tingkatkan paket."
            ),
        )
    }
}

pub fn previews_text(limit: u32, used: i64) -> String {
    pick(
        format!(
            "The workspace's plan allows {limit} preview environments per project and this one has {used}. Delete one first, or upgrade to Pro."
        ),
        format!(
            "Paket workspace mengizinkan {limit} preview environment per project dan project ini sudah punya {used}. Hapus satu dulu, atau tingkatkan ke Pro."
        ),
    )
}

fn projects_text(limit: u32, used: i64) -> String {
    pick(
        format!(
            "A Free workspace holds at most {limit} projects and this one has {used}. Delete one first, or upgrade to Pro."
        ),
        format!(
            "Workspace Free paling banyak berisi {limit} project dan workspace ini sudah punya {used}. Hapus satu dulu, atau tingkatkan ke Pro."
        ),
    )
}

fn database_disk_text(limit_bytes: i64) -> String {
    let gib = limit_bytes as f64 / (1u64 << 30) as f64;
    pick(
        format!(
            "This database holds more than the {gib:.0} GiB of the workspace's plan: it is read-only until you delete data or upgrade. Nothing was deleted."
        ),
        format!(
            "Database ini berisi lebih dari {gib:.0} GiB yang diizinkan paket workspace: hanya bisa dibaca sampai Anda menghapus data atau meningkatkan paket. Tidak ada data yang dihapus."
        ),
    )
}

// ---------------------------------------------------------------- enforcement

/// `403 plan_limit` when `environment_id` is at its plan's custom domains.
pub async fn ensure_custom_domain_room(
    conn: &mut PgConnection,
    state: &AppState,
    workspace_id: Uuid,
    environment_id: Uuid,
) -> AppResult<()> {
    let Some(limits) = of(state, &mut *conn, workspace_id).await? else { return Ok(()) };
    let used: i64 = sqlx::query_scalar("SELECT count(*) FROM domains WHERE environment_id = $1")
        .bind(environment_id)
        .fetch_one(&mut *conn)
        .await?;
    if used >= i64::from(limits.custom_domains) {
        return Err(AppError::plan_limit("hostname", custom_domains_text(limits.custom_domains, used)));
    }
    Ok(())
}

/// The currency `workspace_id` pays in (platform-billing.md "Currencies"): IDR until
/// workspaces carry one (`workspaces.currency`).
pub async fn workspace_currency(_db: &crate::pool::Db, _workspace_id: Uuid) -> AppResult<String> {
    Ok("IDR".to_owned())
}

/// `403 plan_limit` (field `name`) when `workspace_id` holds its plan's projects. The
/// caller holds the workspace's lock.
pub async fn ensure_project_room(conn: &mut PgConnection, state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    let Some(limit) = of(state, &mut *conn, workspace_id).await?.and_then(|l| l.projects) else { return Ok(()) };
    let used: i64 = sqlx::query_scalar("SELECT count(*) FROM projects WHERE workspace_id = $1 AND addon_of IS NULL")
        .bind(workspace_id)
        .fetch_one(&mut *conn)
        .await?;
    if used >= i64::from(limit) {
        return Err(AppError::plan_limit("name", projects_text(limit, used)));
    }
    Ok(())
}

/// Preview environments a project of `workspace_id` may have: the plan's with
/// platform billing on, else the instance's `PREVIEW_LIMIT`.
pub async fn preview_limit(conn: &mut PgConnection, state: &AppState, workspace_id: Uuid) -> AppResult<(u32, bool)> {
    Ok(match of(state, &mut *conn, workspace_id).await? {
        Some(limits) => (limits.previews, true),
        None => (state.config.compute.preview_limit, false),
    })
}

// ------------------------------------------------------------------ applying

/// What one [`apply_plan_limits`] changed.
#[derive(Debug, Default, Serialize)]
pub struct Applied {
    pub databases: usize,
    /// Databases busy with other work: the next sweep takes them.
    pub databases_deferred: usize,
    pub services: usize,
}

/// Puts every database and service of `workspace_id` on its plan in force
/// (idempotent). Call it after a change of the plan in force commits.
pub async fn apply_plan_limits(state: &AppState, workspace_id: Uuid) -> AppResult<Applied> {
    let mut applied = Applied::default();
    let Some(limits) = of(state, &state.db, workspace_id).await? else { return Ok(applied) };
    let audit = AuditCtx::system();
    let databases: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM databases WHERE workspace_id = $1 AND status <> 'deleting' AND deleted_at IS NULL ORDER BY id",
    )
    .bind(workspace_id)
    .fetch_all(&state.db)
    .await?;
    for id in databases {
        let mut tx = state.db.begin().await?;
        let Some(row) = repo::databases::lock_one(&mut tx, id).await? else { continue };
        match crate::service::databases::apply_plan(&mut tx, state, &row, &limits, &audit).await? {
            Some((changed, effects)) => {
                applied.databases += usize::from(changed);
                effects.commit(state, tx).await?;
            }
            None => applied.databases_deferred += 1,
        }
    }
    let environments: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT r.environment_id FROM service_runtimes r JOIN environments e ON e.id = r.environment_id \
         WHERE e.workspace_id = $1 ORDER BY 1",
    )
    .bind(workspace_id)
    .fetch_all(&state.db)
    .await?;
    for environment_id in environments {
        let mut tx = state.db.begin().await?;
        let changed = crate::service::compute::apply_plan(&mut tx, state, environment_id, &limits, &audit).await?;
        applied.services += changed;
        let effects = if changed > 0 {
            Effects { attention: vec![environment_id], ..Effects::default() }
        } else {
            Effects::default()
        };
        effects.commit(state, tx).await?;
    }
    if applied.databases + applied.services > 0 {
        let over = over_limit(state, workspace_id, &limits).await?;
        let mut tx = state.db.begin().await?;
        let mut meta = json!({ "plan": limits.plan, "databases": applied.databases, "services": applied.services });
        if !over.is_empty() {
            meta["over_limit"] = over
                .iter()
                .map(|o| json!({ "kind": o.kind, "id": o.id, "name": o.name, "limit": o.limit, "used": o.used }))
                .collect();
        }
        let event = audit.event(Some(workspace_id), "workspace.plan_limits_applied").meta(meta);
        repo::audit::insert(&mut *tx, &event).await?;
        tx.commit().await?;
    }
    tracing::info!(%workspace_id, plan = %limits.plan, databases = applied.databases,
        deferred = applied.databases_deferred, services = applied.services, "plan limits applied");
    Ok(applied)
}

/// Platform billing's hook after a change of the plan in force commits:
/// [`apply_plan_limits`] at once. An error is logged; the sweep comes back.
pub async fn plan_changed(state: &AppState, workspace_id: Uuid) {
    if let Err(err) = apply_plan_limits(state, workspace_id).await {
        tracing::warn!(%workspace_id, error = %err, "cannot apply the plan's limits yet: the sweep retries");
    }
}

/// Applies the plans of workspaces whose resources do not match their plan's
/// tier (a period that started or ended, a hook that failed). The platform's
/// own workspace (`PLATFORM_BILLING_PROJECT`) is left to its operators.
pub async fn sweep(state: &AppState) -> AppResult<usize> {
    if !state.config.platform.enabled {
        return Ok(0);
    }
    let platform = platform_workspace(&state.db, state).await?;
    let workspaces: Vec<Uuid> = sqlx::query_scalar(
        "WITH plan AS ( \
           SELECT w.id, COALESCE((SELECT p.tier FROM workspace_plans wp JOIN platform_plans p USING (plan) \
                                   WHERE wp.workspace_id = w.id AND wp.starts_at <= now() \
                                     AND (wp.ends_at IS NULL OR wp.ends_at > now()) \
                                   ORDER BY wp.starts_at DESC LIMIT 1), 'free') AS tier \
             FROM workspaces w WHERE w.id IS DISTINCT FROM $1) \
         SELECT plan.id FROM plan \
          WHERE EXISTS (SELECT 1 FROM databases d WHERE d.workspace_id = plan.id AND d.status <> 'deleting' \
                          AND d.deleted_at IS NULL AND d.op IS NULL AND d.tier <> plan.tier) \
             OR EXISTS (SELECT 1 FROM service_runtimes r JOIN environments e ON e.id = r.environment_id \
                         WHERE e.workspace_id = plan.id AND r.tier <> plan.tier) \
          ORDER BY plan.id LIMIT 50",
    )
    .bind(platform)
    .fetch_all(&state.db)
    .await?;
    let mut done = 0;
    for workspace_id in workspaces {
        match apply_plan_limits(state, workspace_id).await {
            Ok(_) => done += 1,
            Err(e) => tracing::warn!(%workspace_id, error = %e, "cannot apply the plan's limits"),
        }
    }
    Ok(done)
}

/// The workspace of `PLATFORM_BILLING_PROJECT` (`workspace-slug/project-slug` or a
/// project id), if any.
pub(crate) async fn platform_workspace(db: impl PgExecutor<'_>, state: &AppState) -> Result<Option<Uuid>, sqlx::Error> {
    let Some(named) = state.config.platform.billing_project.as_deref() else { return Ok(None) };
    if let Ok(project_id) = Uuid::parse_str(named) {
        return sqlx::query_scalar("SELECT workspace_id FROM projects WHERE id = $1")
            .bind(project_id)
            .fetch_optional(db)
            .await;
    }
    let workspace = named.split_once('/').map_or(named, |(w, _)| w);
    sqlx::query_scalar("SELECT id FROM workspaces WHERE slug = $1").bind(workspace).fetch_optional(db).await
}

// ---------------------------------------------------------------------- view

/// One thing over a limit of the plan, and what to do about it.
#[derive(Clone, Debug, Serialize)]
pub struct OverLimit {
    /// `projects` (the workspace), `custom_domains` (an environment), `previews` (a
    /// project) or `database_disk` (a database).
    pub kind: &'static str,
    pub id: Uuid,
    pub name: String,
    pub limit: i64,
    pub used: Option<i64>,
    pub message: String,
}

async fn over_limit(state: &AppState, workspace_id: Uuid, limits: &Limits) -> AppResult<Vec<OverLimit>> {
    let mut out = Vec::new();
    if let Some(limit) = limits.projects {
        let (name, used): (String, i64) = sqlx::query_as(
            "SELECT w.name, (SELECT count(*) FROM projects p WHERE p.workspace_id = w.id AND p.addon_of IS NULL) \
               FROM workspaces w WHERE w.id = $1",
        )
        .bind(workspace_id)
        .fetch_one(&state.db)
        .await?;
        if used > i64::from(limit) {
            out.push(OverLimit {
                kind: "projects",
                id: workspace_id,
                name,
                limit: i64::from(limit),
                used: Some(used),
                message: projects_text(limit, used),
            });
        }
    }
    let domains: Vec<(Uuid, String, String, i64)> = sqlx::query_as(
        "SELECT e.id, p.name, e.name, count(*) FROM domains d JOIN environments e ON e.id = d.environment_id \
           JOIN projects p ON p.id = e.project_id \
          WHERE d.workspace_id = $1 GROUP BY e.id, p.name, e.name HAVING count(*) > $2 ORDER BY p.name, e.name",
    )
    .bind(workspace_id)
    .bind(i64::from(limits.custom_domains))
    .fetch_all(&state.db)
    .await?;
    for (id, project, environment, used) in domains {
        out.push(OverLimit {
            kind: "custom_domains",
            id,
            name: format!("{project} / {environment}"),
            limit: i64::from(limits.custom_domains),
            used: Some(used),
            message: custom_domains_text(limits.custom_domains, used),
        });
    }
    let previews: Vec<(Uuid, String, i64)> = sqlx::query_as(
        "SELECT p.id, p.name, count(*) FROM environments e JOIN projects p ON p.id = e.project_id \
          WHERE p.workspace_id = $1 AND p.addon_of IS NULL AND e.kind = 'preview' \
          GROUP BY p.id, p.name HAVING count(*) > $2 ORDER BY p.name",
    )
    .bind(workspace_id)
    .bind(i64::from(limits.previews))
    .fetch_all(&state.db)
    .await?;
    for (id, name, used) in previews {
        out.push(OverLimit {
            kind: "previews",
            id,
            name,
            limit: i64::from(limits.previews),
            used: Some(used),
            message: previews_text(limits.previews, used),
        });
    }
    let databases: Vec<(Uuid, String, i64)> = sqlx::query_as(
        "SELECT d.id, COALESCE(p.name || ' / ' || e.name, 'Workspace DB'), d.write_limit_bytes FROM databases d \
           LEFT JOIN projects p ON p.id = d.project_id LEFT JOIN environments e ON e.id = d.environment_id \
          WHERE d.workspace_id = $1 AND d.write_limit_bytes IS NOT NULL AND d.status <> 'deleting' ORDER BY 2",
    )
    .bind(workspace_id)
    .fetch_all(&state.db)
    .await?;
    for (id, name, limit) in databases {
        out.push(OverLimit { kind: "database_disk", id, name, limit, used: None, message: database_disk_text(limit) });
    }
    Ok(out)
}

/// `GET /v1/workspaces/{id}/limits`: the plan's limits and what is over them.
#[derive(Debug, Serialize)]
pub struct WorkspaceLimits {
    pub plan: String,
    pub limits: LimitsView,
    pub over_limit: Vec<OverLimit>,
}

#[derive(Debug, Serialize)]
pub struct LimitsView {
    /// The fixed size (Free) or the size included with each service and database.
    pub size: String,
    pub size_selectable: bool,
    pub replicas_max: i32,
    /// `null`: no limit.
    pub concurrent_requests_per_service: Option<u32>,
    /// `null`: services never sleep unless set to.
    pub service_sleep_after_s: Option<i32>,
    pub database_sleep_after_s: Option<i32>,
    pub database_disk_bytes: i64,
    pub database_pool: u32,
    pub pitr_days: i64,
    pub backup_download_days: i64,
    pub custom_domains_per_environment: u32,
    pub previews_per_project: u32,
    /// `null`: no limit.
    pub projects_per_workspace: Option<u32>,
    /// Free workspaces an account may own (with any plan in force).
    pub free_workspaces_per_account: Option<u32>,
    /// Free projects an account may run at once, across its workspaces.
    pub active_free_projects_per_account: Option<u32>,
    /// A Free web service or database with no request this long is paused; `null` on Pro.
    pub idle_pause_days: Option<u32>,
}

pub fn limits_view(state: &AppState, limits: &Limits) -> LimitsView {
    let catalog = crate::compute::sizes::catalog();
    let db = match limits.database_tier() {
        DatabaseTier::Free => state.config.databases.free,
        DatabaseTier::Paid => state.config.databases.paid,
    };
    let app = state.config.compute.tier(limits.service_tier());
    let allowed = crate::limits::app(&state.config, limits.service_tier());
    let windows = crate::db::windows::of_plan(&limits.plan);
    LimitsView {
        size: catalog.default_for(&limits.plan).name.clone(),
        size_selectable: crate::compute::sizes::selectable(&limits.plan),
        replicas_max: allowed.max_replicas,
        concurrent_requests_per_service: allowed.max_requests,
        service_sleep_after_s: app.sleep_after_s,
        database_sleep_after_s: db.sleep_after_s,
        database_disk_bytes: db.quota_bytes,
        database_pool: crate::db::spec::pool_size(limits.database_tier()),
        pitr_days: windows.pitr_days,
        backup_download_days: windows.download_days,
        custom_domains_per_environment: limits.custom_domains,
        previews_per_project: limits.previews,
        projects_per_workspace: limits.projects,
        free_workspaces_per_account: Some(state.config.platform.free.workspaces_per_account).filter(|&n| n > 0),
        active_free_projects_per_account: Some(state.config.platform.free.active_projects_per_account)
            .filter(|&n| n > 0),
        idle_pause_days: Some(state.config.platform.free.idle_pause_days).filter(|&d| d > 0 && !limits.paid),
    }
}

pub async fn workspace_limits(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<WorkspaceLimits> {
    workspace_access(&state.db, &caller.principal, workspace_id).await?.require(Action::PlanRead)?;
    let limits = of(state, &state.db, workspace_id)
        .await?
        .ok_or_else(|| AppError::not_supported("plan limits (platform billing is off)"))?;
    Ok(WorkspaceLimits {
        limits: limits_view(state, &limits),
        over_limit: over_limit(state, workspace_id, &limits).await?,
        plan: limits.plan,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_follow_the_tier() {
        assert_eq!(pair(None, [0, 20]), [0, 20]);
        assert_eq!(pair(Some("1, 30"), [0, 20]), [1, 30]);
        assert_eq!(pair(Some("x"), [2, 10]), [2, 10]);
        let free = Limits::of_plan("free", false);
        let pro = Limits::of_plan("pro", true);
        assert_eq!((free.database_tier(), free.service_tier()), (DatabaseTier::Free, ServiceTier::Free));
        assert_eq!((pro.database_tier(), pro.service_tier()), (DatabaseTier::Paid, ServiceTier::Paid));
        assert!(free.custom_domains <= pro.custom_domains && free.previews <= pro.previews);
    }
}
