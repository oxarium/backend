//! Free-tier safety for open cloud sign-ups (prd.md "Cloud plans"; compute.md and
//! database.md "Plan limits"). With platform billing on:
//! - an account owns at most `FREE_WORKSPACES_PER_ACCOUNT` Free workspaces
//!   ([`ensure_workspace_room`]); projects per Free workspace are a plan limit
//!   ([`crate::platform::limits`]); at most `FREE_ACTIVE_PROJECTS_PER_ACCOUNT` of its
//!   Free projects run at once ([`ensure_active_room`]);
//! - a Free web service with no request for `FREE_IDLE_PAUSE_DAYS` is paused, after a
//!   notice `FREE_IDLE_NOTICE_DAYS` before ([`pause_idle`]); the owner resumes it
//!   ([`crate::service::compute::resume`]). Free databases follow the archive rule with
//!   the same days ([`reap_days`]). Pro never pauses;
//! - while the fleet's free capacity for a Free resource is under
//!   `FREE_CAPACITY_MIN_PERCENT`, new Free databases and services answer `503 capacity`
//!   ([`ensure_capacity`]). Pro is never refused for Free's sake.

use serde_json::json;
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::Pool;
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::lang::pick;
use crate::mailer::{Mail, Priority};
use crate::repo;
use crate::repo::audit::Resource;
use crate::service::AuditCtx;
use crate::state::AppState;

/// The free tier's settings (PRD defaults); `0` turns a rule off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeTier {
    pub workspaces_per_account: u32,
    pub active_projects_per_account: u32,
    pub idle_pause_days: u32,
    pub idle_notice_days: u32,
    pub capacity_min_percent: u32,
}

impl Default for FreeTier {
    fn default() -> Self {
        Self {
            workspaces_per_account: 2,
            active_projects_per_account: 2,
            idle_pause_days: 7,
            idle_notice_days: 1,
            capacity_min_percent: 15,
        }
    }
}

pub fn parse(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> FreeTier {
    let d = FreeTier::default();
    let mut num = |name: &str, default: u32, max: u32| match get(name).map(|v| v.trim().to_owned()) {
        None => default,
        Some(v) if v.is_empty() => default,
        Some(v) => match v.parse::<u32>() {
            Ok(n) if n <= max => n,
            _ => {
                errors.push(format!("{name} must be a whole number from 0 to {max}"));
                default
            }
        },
    };
    let tier = FreeTier {
        workspaces_per_account: num("FREE_WORKSPACES_PER_ACCOUNT", d.workspaces_per_account, 1000),
        active_projects_per_account: num("FREE_ACTIVE_PROJECTS_PER_ACCOUNT", d.active_projects_per_account, 1000),
        idle_pause_days: num("FREE_IDLE_PAUSE_DAYS", d.idle_pause_days, 365),
        idle_notice_days: num("FREE_IDLE_NOTICE_DAYS", d.idle_notice_days, 30),
        capacity_min_percent: num("FREE_CAPACITY_MIN_PERCENT", d.capacity_min_percent, 90),
    };
    if tier.idle_pause_days > 0 && tier.idle_notice_days >= tier.idle_pause_days {
        errors.push("FREE_IDLE_NOTICE_DAYS must be less than FREE_IDLE_PAUSE_DAYS".into());
    }
    tier
}

/// The archive rule's days for Free databases with platform billing on
/// (`unused`, `idle`, `grace`): archived after `FREE_IDLE_PAUSE_DAYS` without a client,
/// warned `FREE_IDLE_NOTICE_DAYS` before. `None`: the rule is off.
pub fn reap_days(free: &FreeTier) -> Option<(u32, u32, u32)> {
    (free.idle_pause_days > 0).then(|| {
        let warn = free.idle_pause_days - free.idle_notice_days;
        (warn, warn, free.idle_notice_days)
    })
}

// --------------------------------------------------------------------- texts

fn workspaces_text(limit: u32, used: i64) -> String {
    pick(
        format!(
            "Your account already owns {used} Free workspaces, the most allowed ({limit}). Upgrade one to Pro or delete one first."
        ),
        format!(
            "Akun Anda sudah memiliki {used} workspace Free, batas maksimalnya {limit}. Tingkatkan salah satunya ke Pro atau hapus satu dulu."
        ),
    )
}

fn capacity_text() -> String {
    pick(
        "The free tier is at capacity right now, so new Free databases and services can't be created. Try again later, or upgrade the workspace to Pro.",
        "Kapasitas paket Free sedang penuh, jadi database dan service Free baru belum bisa dibuat. Coba lagi nanti, atau tingkatkan workspace ke Pro.",
    )
}

// ------------------------------------------------------------- free workspaces

/// Workspaces `$1` owns whose latest plan (in force or scheduled) is Free, other than `$2`.
/// A workspace waiting for its first payment is not Free.
const FREE_OWNED: &str = "SELECT count(*) FROM memberships m JOIN workspaces w ON w.id = m.workspace_id \
     WHERE m.account_id = $1 AND m.role = 'owner' AND w.id IS DISTINCT FROM $2 \
       AND w.status NOT IN ('pending_payment', 'pending_deletion') \
       AND COALESCE((SELECT p.tier FROM workspace_plans wp JOIN platform_plans p USING (plan) \
                      WHERE wp.workspace_id = w.id ORDER BY wp.starts_at DESC LIMIT 1), 'free') = 'free'";

/// `403 plan_limit` (field `plan`) when `account_id` already owns the Free workspaces it
/// may: before creating a Free workspace, or scheduling `except` down to Free. Locks the
/// account so two requests cannot both pass.
pub async fn ensure_workspace_room(
    conn: &mut PgConnection,
    state: &AppState,
    account_id: Uuid,
    except: Option<Uuid>,
) -> AppResult<()> {
    let limit = state.config.platform.free.workspaces_per_account;
    if !state.config.platform.enabled || limit == 0 {
        return Ok(());
    }
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE").bind(account_id).execute(&mut *conn).await?;
    let used: i64 = sqlx::query_scalar(FREE_OWNED).bind(account_id).bind(except).fetch_one(&mut *conn).await?;
    if used >= i64::from(limit) {
        return Err(AppError::plan_limit("plan", workspaces_text(limit, used)));
    }
    Ok(())
}

// ------------------------------------------------------------ active projects

/// The Free projects `$1` owns that run (a deployed service with replicas, not paused, or a
/// project database not archived), oldest first; the platform's workspace (`$2`) aside.
/// A workspace is Free by the plan in force.
const ACTIVE_FREE: &str = "SELECT p.id, p.name, w.name FROM memberships m JOIN workspaces w ON w.id = m.workspace_id \
     JOIN projects p ON p.workspace_id = w.id AND p.addon_of IS NULL \
     WHERE m.account_id = $1 AND m.role = 'owner' AND w.status NOT IN ('pending_payment', 'pending_deletion') \
       AND w.id IS DISTINCT FROM $2 \
       AND COALESCE((SELECT pl.tier FROM workspace_plans wp JOIN platform_plans pl USING (plan) \
                      WHERE wp.workspace_id = w.id AND wp.starts_at <= now() \
                      ORDER BY wp.starts_at DESC LIMIT 1), 'free') = 'free' \
       AND (EXISTS (SELECT 1 FROM service_runtimes r WHERE r.project_id = p.id AND r.deployment_id IS NOT NULL \
                      AND r.replicas > 0 AND r.paused_at IS NULL) \
            OR EXISTS (SELECT 1 FROM databases d WHERE d.project_id = p.id AND d.kind = 'project' \
                      AND d.status NOT IN ('archived', 'deleting') AND d.deleted_at IS NULL \
                      AND d.op IS DISTINCT FROM 'archive')) \
     ORDER BY p.created_at, p.id";

fn active_text(limit: u32, running: &[String]) -> String {
    let names = running.join(", ");
    pick(
        format!(
            "Your account already runs {limit} Free projects ({names}), the most allowed at once. Pause one of them first, or upgrade its workspace to Pro."
        ),
        format!(
            "Akun Anda sudah menjalankan {limit} project Free ({names}), batas maksimal yang boleh berjalan bersamaan. Jeda salah satunya dulu, atau tingkatkan workspace-nya ke Pro."
        ),
    )
}

/// `409 free_active_limit` when starting `project_id` (a deploy, a new database, a resume,
/// an unarchive, replicas from 0) would make one more running Free project than an owner
/// of its workspace may have. A project already running, or on Pro, passes. Locks the
/// owners' accounts so two starts cannot both pass.
pub async fn ensure_active_room(
    conn: &mut PgConnection,
    state: &AppState,
    workspace_id: Uuid,
    project_id: Uuid,
) -> AppResult<()> {
    let limit = state.config.platform.free.active_projects_per_account;
    if !state.config.platform.enabled || limit == 0 {
        return Ok(());
    }
    match crate::platform::limits::of(state, &mut *conn, workspace_id).await? {
        Some(l) if !l.paid => {}
        _ => return Ok(()),
    }
    let platform = crate::platform::limits::platform_workspace(&mut *conn, state).await?;
    let owners: Vec<Uuid> = sqlx::query_scalar(
        "SELECT a.id FROM memberships m JOIN accounts a ON a.id = m.account_id \
          WHERE m.workspace_id = $1 AND m.role = 'owner' ORDER BY a.id FOR UPDATE OF a",
    )
    .bind(workspace_id)
    .fetch_all(&mut *conn)
    .await?;
    for owner in owners {
        let running: Vec<(Uuid, String, String)> =
            sqlx::query_as(ACTIVE_FREE).bind(owner).bind(platform).fetch_all(&mut *conn).await?;
        if running.iter().any(|(id, _, _)| *id == project_id) {
            return Ok(());
        }
        if running.len() >= usize::try_from(limit).unwrap_or(usize::MAX) {
            let names: Vec<String> = running.iter().map(|(_, p, w)| format!("{w} / {p}")).collect();
            return Err(AppError::free_active_limit(active_text(limit, &names)));
        }
    }
    Ok(())
}

// -------------------------------------------------------------------- capacity

/// `503 capacity` when the pool a new Free resource goes to (`db-free` or `compute`, with
/// `system` nodes) has less free CPU or memory than `FREE_CAPACITY_MIN_PERCENT`. Call it
/// for Free resources only. A pool without nodes is left to the scheduler.
pub async fn ensure_capacity(conn: &mut PgConnection, state: &AppState, pool: Pool) -> AppResult<()> {
    let min = state.config.platform.free.capacity_min_percent;
    if !state.config.platform.enabled || min == 0 {
        return Ok(());
    }
    let pools = repo::fleet::pool_summaries(&mut *conn).await?;
    let free = free_share(pools.iter().filter(|p| p.pool == pool || p.pool == Pool::System).map(|p| {
        let (cpu, memory) = p.pool.placeable(p.nodes, p.capacity.cpu_millis, p.capacity.memory_bytes);
        (cpu, p.allocated.cpu_millis, memory, p.allocated.memory_bytes)
    }));
    match free {
        Some(share) if share * 100.0 < f64::from(min) => {
            tracing::warn!(pool = pool.as_str(), free_percent = share * 100.0, "free tier at capacity");
            // Beside the caller, who holds a connection and takes back what they have begun.
            let (state, pool) = (state.clone(), pool.as_str());
            tokio::spawn(async move {
                crate::platform::notify::capacity_tripped(&state, pool, share * 100.0).await;
            });
            Err(AppError::capacity(capacity_text()))
        }
        _ => Ok(()),
    }
}

/// The smaller free share of CPU and memory over `(cpu, cpu used, memory, memory used)`.
fn free_share(pools: impl Iterator<Item = (i64, i64, i64, i64)>) -> Option<f64> {
    let (cpu, cpu_used, memory, memory_used) =
        pools.fold((0i64, 0i64, 0i64, 0i64), |a, p| (a.0 + p.0, a.1 + p.1, a.2 + p.2, a.3 + p.3));
    if cpu <= 0 || memory <= 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let share = |total: i64, used: i64| (total - used).max(0) as f64 / total as f64;
    Some(share(cpu, cpu_used).min(share(memory, memory_used)))
}

// ------------------------------------------------------------------ idle pause

#[derive(sqlx::FromRow)]
struct Idle {
    id: Uuid,
    environment_id: Uuid,
    project_id: Uuid,
    workspace_id: Uuid,
    service_name: String,
    environment_name: String,
    project_name: String,
    /// A request (or a deploy or resume) came after the notice, or the workspace went Pro.
    keep: bool,
}

/// Idle since: the later of the last request and `activity_since`.
macro_rules! idle_from {
    () => {
        "FROM service_runtimes r JOIN services s ON s.id = r.service_id JOIN environments e ON e.id = r.environment_id \
         JOIN projects p ON p.id = r.project_id LEFT JOIN http_service_stats st ON st.runtime_id = r.id "
    };
}

macro_rules! idle_columns {
    () => {
        "SELECT r.id, r.environment_id, r.project_id, p.workspace_id, s.name AS service_name, \
                e.name AS environment_name, p.name AS project_name, "
    };
}

/// Notices and pauses (one maintenance pass): Free web services idle for the pause days
/// minus the notice get `pause_at` and an email to the workspace's owners; at `pause_at`
/// they are paused unless a request, deploy or resume came, or the workspace went Pro.
pub async fn pause_idle(state: &AppState) -> AppResult<usize> {
    let free = state.config.platform.free;
    if !state.config.platform.enabled || free.idle_pause_days == 0 {
        return Ok(0);
    }
    let notice = i32::try_from(free.idle_notice_days).unwrap_or(1);
    let warn_after = i32::try_from(free.idle_pause_days - free.idle_notice_days).unwrap_or(6);
    let audit = AuditCtx::system();
    let platform = crate::platform::limits::platform_workspace(&state.db, state).await?;
    let mut paused = 0;

    let due: Vec<Idle> = sqlx::query_as(concat!(
        idle_columns!(),
        "(r.tier <> 'free' OR GREATEST(st.last_request_at, r.activity_since) > r.pause_at - make_interval(days => $1)) AS keep ",
        idle_from!(),
        "WHERE r.pause_at IS NOT NULL AND r.paused_at IS NULL \
           AND (r.pause_at <= now() OR r.tier <> 'free' \
                OR GREATEST(st.last_request_at, r.activity_since) > r.pause_at - make_interval(days => $1)) \
         ORDER BY r.pause_at LIMIT 50"
    ))
    .bind(notice)
    .fetch_all(&state.db)
    .await?;
    for d in due {
        let mut tx = state.db.begin().await?;
        repo::compute::lock_environment(&mut tx, d.environment_id).await?;
        let (sql, action) = if d.keep {
            (
                "UPDATE service_runtimes SET pause_at = NULL WHERE id = $1 AND paused_at IS NULL",
                "service.pause_canceled",
            )
        } else {
            (
                "UPDATE service_runtimes SET pause_at = NULL, paused_at = now(), updated_at = now() \
                  WHERE id = $1 AND paused_at IS NULL",
                "service.paused",
            )
        };
        if sqlx::query(sql).bind(d.id).execute(&mut *tx).await?.rows_affected() == 0 {
            continue;
        }
        let event = audit
            .event(Some(d.workspace_id), action)
            .resource(Resource::new("service", d.id, &d.service_name))
            .project(d.project_id)
            .meta(json!({ "environment_id": d.environment_id, "environment_name": d.environment_name }));
        repo::audit::insert(&mut *tx, &event).await?;
        let effects = if d.keep {
            Effects::default()
        } else {
            paused += 1;
            // Its instances leave; routes answer without waking it.
            Effects { attention: vec![d.environment_id], http_routes_changed: true, ..Effects::default() }
        };
        effects.commit(state, tx).await?;
    }

    let candidates: Vec<Idle> = sqlx::query_as(concat!(
        idle_columns!(),
        "false AS keep ",
        idle_from!(),
        "WHERE r.tier = 'free' AND s.kind IN ('web', 'api') AND r.deployment_id IS NOT NULL \
           AND r.pause_at IS NULL AND r.paused_at IS NULL AND p.workspace_id IS DISTINCT FROM $2 \
           AND GREATEST(st.last_request_at, r.activity_since) < now() - make_interval(days => $1) \
         ORDER BY r.id LIMIT 50"
    ))
    .bind(warn_after)
    .bind(platform)
    .fetch_all(&state.db)
    .await?;
    for c in candidates {
        let pause_at = OffsetDateTime::now_utc() + time::Duration::days(i64::from(notice));
        let mut tx = state.db.begin().await?;
        let set = sqlx::query(
            "UPDATE service_runtimes SET pause_at = $2 WHERE id = $1 AND pause_at IS NULL AND paused_at IS NULL",
        )
        .bind(c.id)
        .bind(pause_at)
        .execute(&mut *tx)
        .await?;
        if set.rows_affected() == 0 {
            continue;
        }
        let event = audit
            .event(Some(c.workspace_id), "service.pause_warning")
            .resource(Resource::new("service", c.id, &c.service_name))
            .project(c.project_id)
            .meta(json!({
                "environment_id": c.environment_id,
                "environment_name": c.environment_name,
                "pause_at": rfc3339(pause_at),
            }));
        repo::audit::insert(&mut *tx, &event).await?;
        let owners = repo::databases::workspace_owner_emails(&mut *tx, c.workspace_id).await?;
        tx.commit().await?;
        notify_owners(state, &owners, &c, pause_at, free.idle_pause_days);
    }
    Ok(paused)
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// The notice, from the instance's sender; without one the audit event is the only notice.
fn notify_owners(state: &AppState, owners: &[String], c: &Idle, pause_at: OffsetDateTime, days: u32) {
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else { return };
    let (subject, paragraphs) =
        pause_notice_text(&c.service_name, &c.project_name, &c.environment_name, &rfc3339(pause_at), days);
    for to in owners {
        let mail = Mail {
            smtp: smtp.clone(),
            from: from.clone(),
            to: to.clone(),
            subject: subject.clone(),
            text: paragraphs.join("\n\n"),
            html: format!(
                "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
                paragraphs.iter().map(|p| format!("<p>{}</p>", escape(p))).collect::<String>()
            ),
        };
        if state.mailer.send(mail, Priority::Notice).is_err() {
            tracing::warn!(runtime_id = %c.id, "pause notice not queued");
        }
    }
}

pub fn pause_notice_text(
    service: &str,
    project: &str,
    environment: &str,
    date: &str,
    days: u32,
) -> (String, Vec<String>) {
    (
        format!("Your free service {service} will be paused"),
        vec![
            format!(
                "Your free service {service} ({project} / {environment}) will be paused on {date} (UTC): \
                 it has had no requests for almost {days} days."
            ),
            "Pausing frees its server. Its code, settings and data stay. Visits will not wake it: \
             open it in the console and resume it when you need it again."
                .to_owned(),
            "To keep it running, send it a request before that date, or upgrade the workspace to Pro (Pro never pauses)."
                .to_owned(),
        ],
    )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn settings_default_to_the_prd_and_refuse_a_notice_as_long_as_the_pause() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
        };
        let mut errors = Vec::new();
        assert_eq!(parse(&env(&[]), &mut errors), FreeTier::default());
        assert!(errors.is_empty());
        let t = parse(&env(&[("FREE_IDLE_PAUSE_DAYS", "3"), ("FREE_IDLE_NOTICE_DAYS", "3")]), &mut errors);
        assert_eq!(t.idle_pause_days, 3);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(reap_days(&FreeTier::default()), Some((6, 6, 1)));
        assert_eq!(reap_days(&FreeTier { idle_pause_days: 0, ..FreeTier::default() }), None);
    }

    #[test]
    fn capacity_is_the_smaller_free_share() {
        let share = free_share([(600, 300, 1000, 0), (400, 200, 0, 900)].into_iter()).unwrap();
        assert!((share - 0.1).abs() < 1e-9, "memory is the scarcer: {share}");
        assert_eq!(free_share(std::iter::empty()), None);
        assert_eq!(free_share([(1000, 1200, 1000, 0)].into_iter()), Some(0.0), "overcommitted CPU is full");
    }

    #[test]
    fn the_notice_names_the_service_the_date_and_the_way_back() {
        let (subject, p) = pause_notice_text("web", "Shop", "production", "2026-12-22T06:00:00Z", 7);
        assert!(subject.contains("web"));
        let all = p.join(" ");
        assert!(all.contains("2026-12-22T06:00:00Z") && all.contains("resume") && all.contains("Pro"), "{all}");
    }
}
