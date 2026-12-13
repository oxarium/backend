//! Maintenance window and notice for planned work (YouTube #35, database.md
//! "Maintenance window and notice").
//!
//! Planned work (an operator's image update or restart, a drain's move) is
//! written to `databases.maintenance` first with its `starts_at`: the next
//! window start, or [`NOTICE`] later without a window. The maintenance job
//! sends `database.maintenance_imminent` [`NOTICE`] ahead, starts restarts
//! and image updates in the window (the controller's `maintenance`
//! operation runs them), and reports moves when they end. Work that cannot
//! start within the window's hour waits for the next one.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::{Duration, OffsetDateTime, Time, Weekday};
use uuid::Uuid;

use super::controller::{self, Effects};
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::audit::Resource;
use crate::repo::databases::DatabaseRow;
use crate::service::AuditCtx;
use crate::state::AppState;

/// The notice ahead of planned work.
pub const NOTICE: Duration = Duration::minutes(10);
/// A window is one hour.
pub const LENGTH: Duration = Duration::HOUR;
const BATCH: i64 = 50;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Day {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Day {
    fn weekday(self) -> Weekday {
        match self {
            Self::Mon => Weekday::Monday,
            Self::Tue => Weekday::Tuesday,
            Self::Wed => Weekday::Wednesday,
            Self::Thu => Weekday::Thursday,
            Self::Fri => Weekday::Friday,
            Self::Sat => Weekday::Saturday,
            Self::Sun => Weekday::Sunday,
        }
    }
}

/// One hour a week, or every day (`weekday: null`), UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub weekday: Option<Day>,
    pub hour: u8,
}

impl Window {
    /// A window from a request body: `None` when it is not one.
    pub fn parse(v: &Value) -> Option<Self> {
        serde_json::from_value::<Self>(v.clone()).ok().filter(|w| w.hour < 24 && v.get("weekday").is_some())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    ImageUpdate,
    Restart,
    Move,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImageUpdate => "image_update",
            Self::Restart => "restart",
            Self::Move => "move",
        }
    }
}

/// `databases.maintenance`; the API shows all but `notified` and `node_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Planned {
    pub kind: Kind,
    pub reason: String,
    #[serde(with = "time::serde::rfc3339")]
    pub starts_at: OffsetDateTime,
    pub urgent: bool,
    #[serde(default)]
    pub started: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notified: bool,
    /// Where a move started from: still there afterwards = it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<Uuid>,
}

/// What the API shows of planned work.
pub fn shown(row: &DatabaseRow) -> Option<Value> {
    planned(row).map(|p| {
        json!({ "kind": p.kind.as_str(), "reason": p.reason, "starts_at": rfc3339(p.starts_at),
                "urgent": p.urgent, "started": p.started })
    })
}

pub fn window_of(row: &DatabaseRow) -> Option<Window> {
    row.maintenance_window.as_ref().and_then(Window::parse)
}

pub fn planned(row: &DatabaseRow) -> Option<Planned> {
    row.maintenance.as_ref().and_then(|v| serde_json::from_value(v.clone()).ok())
}

/// The first window start at least [`NOTICE`] from `now`; without a window,
/// `now` + [`NOTICE`].
pub fn next_start(window: Option<Window>, now: OffsetDateTime) -> OffsetDateTime {
    let earliest = now + NOTICE;
    let Some(w) = window else { return earliest };
    let Ok(at) = Time::from_hms(w.hour.min(23), 0, 0) else { return earliest };
    let mut t = earliest.replace_time(at);
    for _ in 0..9 {
        if t >= earliest && w.weekday.is_none_or(|d| t.weekday() == d.weekday()) {
            return t;
        }
        t += Duration::DAY;
    }
    earliest
}

/// Whether the work may start now: in its hour, or urgent.
pub fn may_start(p: &Planned, now: OffsetDateTime) -> bool {
    p.urgent || (p.starts_at <= now && now < p.starts_at + LENGTH)
}

async fn audit(conn: &mut PgConnection, row: &DatabaseRow, action: &'static str, meta: Value) -> AppResult<()> {
    let ctx = AuditCtx::system();
    let mut event = ctx.event(row.workspace_id, action).resource(Resource::new("database", row.id, &row.db_ref));
    if let Some(project) = row.project_id {
        event = event.project(project);
    }
    repo::audit::insert(&mut *conn, &event.meta(meta)).await?;
    Ok(())
}

/// Audit event and webhook (per environment: a Workspace DB has none).
async fn announce(conn: &mut PgConnection, row: &DatabaseRow, event: &'static str, data: Value) -> AppResult<()> {
    audit(conn, row, event, data.clone()).await?;
    if let Some(environment_id) = row.environment_id {
        let data = json!({ "database_id": row.id, "ref": row.db_ref, "maintenance": data });
        let new = crate::webhooks::NewEvent {
            id: None,
            event_type: event,
            environment_id,
            subject: Some(&row.db_ref),
            data: &data,
        };
        crate::webhooks::enqueue(conn, &new).await?;
    }
    Ok(())
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

async fn save(conn: &mut PgConnection, id: Uuid, p: &Planned) -> AppResult<()> {
    let value = serde_json::to_value(p).map_err(AppError::internal)?;
    repo::databases::set_maintenance(&mut *conn, id, Some(&value)).await?;
    Ok(())
}

async fn notice(conn: &mut PgConnection, row: &DatabaseRow, p: &mut Planned) -> AppResult<()> {
    let data = json!({ "kind": p.kind.as_str(), "reason": p.reason, "starts_at": rfc3339(p.starts_at) });
    announce(conn, row, "database.maintenance_imminent", data).await?;
    p.notified = true;
    Ok(())
}

/// Schedules planned work on a locked row (replacing work not started).
/// Urgent work is due at once, without notice.
pub async fn schedule(
    conn: &mut PgConnection,
    row: &DatabaseRow,
    kind: Kind,
    reason: &str,
    urgent: bool,
    audit_ctx: &AuditCtx,
) -> AppResult<Planned> {
    let now = OffsetDateTime::now_utc();
    let starts_at = if urgent { now } else { next_start(window_of(row), now) };
    let mut p =
        Planned { kind, reason: reason.to_owned(), starts_at, urgent, started: false, notified: urgent, node_id: None };
    let action = if urgent { "database.maintenance_urgent" } else { "database.maintenance_scheduled" };
    let mut event = audit_ctx.event(row.workspace_id, action).resource(Resource::new("database", row.id, &row.db_ref));
    if let Some(project) = row.project_id {
        event = event.project(project);
    }
    let meta = json!({ "kind": kind.as_str(), "reason": reason, "starts_at": rfc3339(starts_at) });
    repo::audit::insert(&mut *conn, &event.meta(meta)).await?;
    if !urgent && p.starts_at - NOTICE <= now {
        notice(conn, row, &mut p).await?;
    }
    save(conn, row.id, &p).await?;
    Ok(p)
}

/// The work ended: `database.maintenance_done` and the record cleared.
pub async fn done(
    conn: &mut PgConnection,
    row: &DatabaseRow,
    kind: Kind,
    ok: bool,
    detail: Option<&str>,
) -> AppResult<()> {
    repo::databases::set_maintenance(&mut *conn, row.id, None).await?;
    let data = json!({ "kind": kind.as_str(), "result": if ok { "succeeded" } else { "failed" }, "detail": detail });
    announce(conn, row, "database.maintenance_done", data).await
}

/// A new window moves work not started to it (notice again).
pub async fn rescheduled(conn: &mut PgConnection, row: &DatabaseRow) -> AppResult<()> {
    let Some(mut p) = planned(row).filter(|p| !p.started && !p.urgent) else { return Ok(()) };
    let now = OffsetDateTime::now_utc();
    p.starts_at = next_start(window_of(row), now);
    p.notified = false;
    if p.starts_at - NOTICE <= now {
        notice(conn, row, &mut p).await?;
    }
    save(conn, row.id, &p).await
}

/// Starts a restart or image update on a locked, idle, ready row.
pub async fn start(
    conn: &mut PgConnection,
    state: &AppState,
    row: &DatabaseRow,
    p: &mut Planned,
) -> AppResult<Effects> {
    let mut fx = Effects { kick: true, ..Effects::default() };
    let params = match p.kind {
        Kind::Restart => json!({ "kind": "restart", "phase": "stopping" }),
        Kind::ImageUpdate => {
            let image = state.config.databases.postgres_image.clone().unwrap_or_default();
            if image.is_empty() || image == row.image {
                done(conn, row, p.kind, true, Some("the image is already current")).await?;
                return Ok(Effects::default());
            }
            repo::databases::set_image(&mut *conn, row.id, &image).await?;
            fx.bumped = controller::respec(conn, state, row.id).await?;
            json!({ "kind": "image_update", "phase": "applying", "from": row.image, "to": image })
        }
        Kind::Move => return Ok(Effects::default()),
    };
    repo::databases::set_op(&mut *conn, row.id, "ready", Some("maintenance"), Some(&params)).await?;
    repo::fleet::notify_scheduler(&mut *conn).await?;
    p.started = true;
    save(conn, row.id, p).await?;
    Ok(fx)
}

/// Marks a drain's move started (the controller starts the move itself).
pub async fn move_started(conn: &mut PgConnection, row: &DatabaseRow, p: &mut Planned) -> AppResult<()> {
    p.started = true;
    p.node_id = row.inst_node_id;
    save(conn, row.id, p).await
}

/// From the maintenance job: notices, missed windows, starts, ended moves.
pub async fn run(state: &AppState) -> AppResult<()> {
    let mut kick = false;
    for id in repo::databases::maintenance_pending(&state.db, BATCH).await? {
        let mut tx = state.db.begin().await?;
        let Some(row) = repo::databases::lock_one(&mut tx, id).await? else { continue };
        let Some(mut p) = planned(&row) else {
            repo::databases::set_maintenance(&mut *tx, id, None).await?;
            tx.commit().await?;
            continue;
        };
        let now = OffsetDateTime::now_utc();
        let mut fx = Effects::default();
        if matches!(row.status.as_str(), "deleting" | "archived") {
            repo::databases::set_maintenance(&mut *tx, id, None).await?;
        } else if p.started {
            // A drain's move ended: still on the old node = it failed.
            if p.kind == Kind::Move && row.op.is_none() {
                let ok = row.status == "ready" && row.inst_node_id != p.node_id;
                done(&mut tx, &row, p.kind, ok, (!ok).then_some("the move did not finish")).await?;
            }
        } else if !p.urgent && now >= p.starts_at + LENGTH {
            // Missed (another operation ran): the next window.
            rescheduled(&mut tx, &row).await?;
        } else {
            if !p.notified && p.starts_at - NOTICE <= now {
                notice(&mut tx, &row, &mut p).await?;
                save(&mut tx, id, &p).await?;
            }
            if may_start(&p, now) {
                if p.kind == Kind::Move {
                    kick = true;
                } else if row.status == "ready" && row.op.is_none() && row.instance_id.is_some() {
                    fx = start(&mut tx, state, &row, &mut p).await?;
                }
            }
        }
        fx.commit(state, tx).await?;
    }
    if kick {
        state.fleet.kick_scheduler();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn the_next_window_start_leaves_room_for_the_notice() {
        // 2026-12-13 is a Sunday.
        let now = datetime!(2026-12-13 10:55 UTC);
        assert_eq!(next_start(None, now), datetime!(2026-12-13 11:05 UTC));
        let daily = |hour| Window { weekday: None, hour };
        assert_eq!(next_start(Some(daily(11)), now), datetime!(2026-12-14 11:00 UTC), "11:00 is too close");
        assert_eq!(next_start(Some(daily(12)), now), datetime!(2026-12-13 12:00 UTC));
        assert_eq!(next_start(Some(daily(3)), now), datetime!(2026-12-14 03:00 UTC));
        let weekly = Window { weekday: Some(Day::Wed), hour: 2 };
        assert_eq!(next_start(Some(weekly), now), datetime!(2026-12-16 02:00 UTC));
        let sunday = Window { weekday: Some(Day::Sun), hour: 11 };
        assert_eq!(next_start(Some(sunday), now), datetime!(2026-12-20 11:00 UTC));
    }

    #[test]
    fn windows_parse_strictly_and_work_starts_within_the_hour() {
        assert_eq!(
            Window::parse(&json!({ "weekday": "mon", "hour": 3 })),
            Some(Window { weekday: Some(Day::Mon), hour: 3 })
        );
        assert_eq!(Window::parse(&json!({ "weekday": null, "hour": 23 })), Some(Window { weekday: None, hour: 23 }));
        for bad in [
            json!({ "hour": 3 }),
            json!({ "weekday": "monday", "hour": 3 }),
            json!({ "weekday": null, "hour": 24 }),
            json!({ "weekday": null, "hour": 3, "minute": 5 }),
            json!("mon 03"),
        ] {
            assert_eq!(Window::parse(&bad), None, "{bad}");
        }
        let at = datetime!(2026-12-13 02:00 UTC);
        let p = Planned {
            kind: Kind::Restart,
            reason: "x".into(),
            starts_at: at,
            urgent: false,
            started: false,
            notified: true,
            node_id: None,
        };
        assert!(!may_start(&p, at - Duration::SECOND));
        assert!(may_start(&p, at + Duration::minutes(59)));
        assert!(!may_start(&p, at + LENGTH));
        assert!(may_start(&Planned { urgent: true, ..p.clone() }, at - Duration::DAY));
        let shown = serde_json::to_value(&p).unwrap_or_default();
        assert_eq!(shown["kind"], "restart");
        assert!(shown.get("notified").is_some(), "kept in the row");
    }
}
