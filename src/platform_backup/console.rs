//! What the console shows of the platform's own backup (`GET /v1/instance/backups`), the
//! operators' word that the recovery key is kept safe, and the alert when backups are late
//! (self-host.md "When"): `platform.backup_late` once per lapse, `platform.backup_ok` with the
//! next good one, as operator events like `node.disk_high`. The control plane checks it itself
//! every hour too ([`sweep`]): a timer that never runs leaves no attempt to look at.

use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{AppError, AppResult, ErrorCode};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

/// Attempts shown.
const SHOWN: i64 = 50;
/// Without a good backup for this long while a bucket is set: late.
const LATE_AFTER: time::Duration = time::Duration::hours(24);
/// This many failed attempts in a row: late.
const FAILURES: i64 = 3;

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// What decides whether backups to the bucket are late.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lateness {
    /// The newest good backup to the bucket.
    pub last_good: Option<OffsetDateTime>,
    /// Since when a bucket is configured (without a good backup, 24 h count from here).
    pub bucket_since: Option<OffsetDateTime>,
    /// Failures among the three newest attempts that ended (three: three in a row).
    pub failures_in_a_row: i64,
}

impl Lateness {
    pub async fn of(db: impl sqlx::PgExecutor<'_>) -> Result<Self, sqlx::Error> {
        let (last_good, bucket_since, failures_in_a_row) = sqlx::query_as(
            "SELECT (SELECT max(started_at) FROM platform_backups WHERE object_key IS NOT NULL AND trigger <> 'file'), \
                    (SELECT bucket_since FROM platform_installation), \
                    (SELECT count(*) FROM ( \
                       SELECT error FROM platform_backups WHERE trigger <> 'file' AND finished_at IS NOT NULL \
                        ORDER BY started_at DESC LIMIT $1) newest WHERE error IS NOT NULL)",
        )
        .bind(FAILURES)
        .fetch_one(db)
        .await?;
        Ok(Self { last_good, bucket_since, failures_in_a_row })
    }

    pub fn late(&self, now: OffsetDateTime) -> bool {
        let since = self.last_good.or(self.bucket_since);
        self.failures_in_a_row >= FAILURES || since.is_some_and(|t| t + LATE_AFTER < now)
    }
}

/// The hourly check of the control plane (self-host only): keeps since when a bucket is
/// configured, and tells the operators when backups are late although no run said so (a
/// disabled timer, a missing key, a unit that cannot start leave no attempt).
pub async fn sweep(state: &AppState) {
    let bucket = state.config.databases.backup.is_some();
    let done = async {
        sqlx::query(
            "UPDATE platform_installation SET bucket_since = CASE WHEN $1 THEN coalesce(bucket_since, now()) END \
              WHERE (bucket_since IS NULL) = $1",
        )
        .bind(bucket)
        .execute(&state.db)
        .await?;
        if bucket { alert(&state.db).await } else { Ok(()) }
    }
    .await;
    if let Err(err) = done {
        tracing::warn!(error = %err, "platform backup: the hourly check failed");
    }
}

/// After a run to the bucket: the operators hear once when backups became late, and once when
/// a good one came again.
pub async fn alert(db: &crate::pool::Db) -> Result<(), sqlx::Error> {
    let lateness = Lateness::of(db).await?;
    let late = lateness.late(OffsetDateTime::now_utc());
    let mut tx = db.begin().await?;
    let changed: Option<bool> = sqlx::query_scalar(
        "UPDATE platform_installation SET backup_late_at = CASE WHEN $1 THEN now() END \
          WHERE (backup_late_at IS NULL) = $1 RETURNING $1",
    )
    .bind(late)
    .fetch_optional(&mut *tx)
    .await?;
    if changed.is_some() {
        let action = if late { "platform.backup_late" } else { "platform.backup_ok" };
        let ctx = AuditCtx::system();
        repo::audit::insert(
            &mut *tx,
            &ctx.event(None, action).meta(json!({
                "last_good_at": lateness.last_good.map(rfc3339),
                "failures_in_a_row": lateness.failures_in_a_row,
            })),
        )
        .await?;
    }
    tx.commit().await
}

#[derive(sqlx::FromRow)]
struct Attempt {
    id: Uuid,
    trigger: String,
    started_at: OffsetDateTime,
    finished_at: Option<OffsetDateTime>,
    object_key: Option<String>,
    bytes: Option<i64>,
    error: Option<String>,
}

impl Attempt {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "trigger": self.trigger,
            "started_at": rfc3339(self.started_at),
            "finished_at": self.finished_at.map(rfc3339),
            "object": self.object_key,
            "bytes": self.bytes,
            "error": self.error,
        })
    }
}

const ATTEMPT: &str = "SELECT id, trigger, started_at, finished_at, object_key, bytes, error FROM platform_backups";

/// `GET /v1/instance/backups` (`InstanceBackups`).
pub async fn view(state: &AppState) -> AppResult<Value> {
    let db = &state.db;
    let attempts: Vec<Attempt> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("{ATTEMPT} ORDER BY started_at DESC LIMIT $1")))
            .bind(SHOWN)
            .fetch_all(db)
            .await?;
    let last_good: Option<Attempt> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{ATTEMPT} WHERE object_key IS NOT NULL ORDER BY started_at DESC LIMIT 1"
    )))
    .fetch_optional(db)
    .await?;
    #[allow(clippy::type_complexity)]
    let (key_id, confirmed_at, confirmed_by, recovered_at, recovered_from, superseded_at): (
        Option<String>,
        Option<OffsetDateTime>,
        Option<String>,
        Option<OffsetDateTime>,
        Option<OffsetDateTime>,
        Option<OffsetDateTime>,
    ) = sqlx::query_as(
        "SELECT p.key_id, p.key_confirmed_at, a.email, p.recovered_at, p.recovered_from, p.superseded_at \
           FROM platform_installation p LEFT JOIN accounts a ON a.id = p.key_confirmed_by",
    )
    .fetch_one(db)
    .await?;
    let lateness = Lateness::of(db).await?;
    let state_name = if superseded_at.is_some() {
        "superseded"
    } else if state.config.databases.backup.is_none() {
        "off"
    } else if lateness.late(OffsetDateTime::now_utc()) {
        "late"
    } else if lateness.last_good.is_none() {
        "none"
    } else {
        "ok"
    };
    Ok(json!({
        "state": state_name,
        "last_good": last_good.as_ref().map(Attempt::json),
        "recovery_key": {
            "id": key_id,
            "confirmed_at": confirmed_at.map(rfc3339),
            "confirmed_by": confirmed_at.and(confirmed_by),
        },
        "recovered": recovered_at.map(|at| json!({ "at": rfc3339(at), "backup_at": recovered_from.map(rfc3339) })),
        "superseded": superseded_at.map(|since| json!({ "since": rfc3339(since) })),
        "data": attempts.iter().map(Attempt::json).collect::<Vec<_>>(),
    }))
}

/// `POST /v1/instance/backups/recovery-key/confirm`: for the key in use only.
pub async fn confirm(state: &AppState, caller: &Caller, account_id: Uuid, body: &Value) -> AppResult<()> {
    let key_id = body
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get("key_id"))
        .and_then(Value::as_str)
        .filter(|k| k.len() == 16 && k.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .ok_or_else(|| AppError::field("key_id", "invalid"))?;
    let mut tx = state.db.begin().await?;
    let updated = sqlx::query(
        "UPDATE platform_installation SET key_confirmed_at = now(), key_confirmed_by = $2 WHERE key_id = $1",
    )
    .bind(key_id)
    .bind(account_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(AppError::conflict(
            ErrorCode::Conflict,
            "another recovery key is in use by now (or none yet): look at the key again",
        ));
    }
    let ctx = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &ctx.event(None, "platform.recovery_key_confirmed")
            .resource(Resource { kind: "recovery_key", id: None, name: key_id })
            .meta(json!({ "key_id": key_id })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_after_a_day_without_a_good_one_or_three_failures() {
        let now = OffsetDateTime::now_utc();
        let hours = |h: i64| Some(now - time::Duration::hours(h));
        let at = |last_good, bucket_since, failures_in_a_row| Lateness { last_good, bucket_since, failures_in_a_row };
        assert!(!at(None, None, 0).late(now), "nothing tried yet");
        assert!(!at(None, hours(2), 1).late(now), "a new bucket, one failure");
        assert!(at(None, hours(25), 0).late(now), "a bucket for a day and never a good one, not even an attempt");
        assert!(!at(hours(23), hours(100), 2).late(now));
        assert!(at(hours(25), hours(100), 0).late(now));
        assert!(at(hours(1), hours(100), 3).late(now), "three in a row");
    }
}
