//! Backup windows by plan (database.md "Retention by plan", prd.md "Cloud
//! plans"). With platform billing on, a database's PITR window and backup
//! download window come from its workspace's plan: Free 1 and 7 days, Pro 7
//! and 14. A wider window applies at once; a narrower one only to new data:
//! for the days after a change at `t` it is `max(new, old - (now - t))`.
//! The agent keeps `download_days` full backups (`retain_full`) and the WAL
//! between them.

use time::{Duration, OffsetDateTime};

use crate::compute::sizes::selectable;
use crate::platform::usage::Period;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Windows {
    pub pitr_days: i64,
    pub download_days: i64,
}

/// The windows of a self-hosted server (database.md "Self-hosted servers"): every
/// database restores to a point in the last 7 days. That is the span of the full
/// backups the agent keeps by default ([`crate::db::spec::RETAIN_FULL`], one a day)
/// and the WAL between them, so the specs need no other retention.
pub const SELF_HOST: Windows = Windows { pitr_days: 7, download_days: 7 };
/// The same with the backups on the server itself (`oxarium-backend storage`), which share the
/// databases' disk: any point of the last 3 days. Four full backups a day apart: as a new one makes
/// the oldest go, the one after it is 3 days old. On a disk without room for the next one the agent
/// keeps two, and the earliest restore point is a later one.
pub const OWN_STORAGE: Windows = Windows { pitr_days: 3, download_days: 4 };
// Restore points need their base backup: never a longer PITR window than downloads keep.
const _: () = assert!(SELF_HOST.pitr_days <= SELF_HOST.download_days);
const _: () = assert!(OWN_STORAGE.pitr_days < OWN_STORAGE.download_days);

/// The windows of a self-hosted server; `own`: its backups are on its own disk.
pub const fn self_hosted(own: bool) -> Windows {
    if own { OWN_STORAGE } else { SELF_HOST }
}

/// The windows a plan gives.
pub fn of_plan(plan: &str) -> Windows {
    if selectable(plan) {
        Windows { pitr_days: 7, download_days: 14 }
    } else {
        Windows { pitr_days: 1, download_days: 7 }
    }
}

/// The windows in force at `now`, narrowing for new data only.
pub fn at(periods: &[Period], now: OffsetDateTime) -> Windows {
    let current = periods.iter().rposition(|p| p.starts_at <= now && p.ends_at.is_none_or(|end| end > now));
    let Some(i) = current else { return of_plan("free") };
    let new = of_plan(&periods[i].plan);
    let Some(previous) = i.checked_sub(1).map(|j| &periods[j]) else { return new };
    let old = of_plan(&previous.plan);
    let since = now - periods[i].starts_at;
    let narrowing = |old_days: i64, new_days: i64| {
        let left = old_days * 86_400 - since.whole_seconds();
        // Whole days, rounded up: a backup promised for part of a day is kept that day.
        new_days.max((left + 86_399).div_euclid(86_400))
    };
    Windows {
        pitr_days: narrowing(old.pitr_days, new.pitr_days),
        download_days: narrowing(old.download_days, new.download_days),
    }
}

/// The earliest restore target the plan shows: the later of the oldest kept
/// backup and now - `pitr_days`.
pub fn earliest(
    oldest_backup: Option<OffsetDateTime>,
    windows: Windows,
    now: OffsetDateTime,
) -> Option<OffsetDateTime> {
    oldest_backup.map(|oldest| oldest.max(now - Duration::days(windows.pitr_days)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use time::macros::datetime;

    use super::*;

    fn period(plan: &str, starts_at: OffsetDateTime, ends_at: Option<OffsetDateTime>) -> Period {
        Period { plan: plan.to_owned(), starts_at, ends_at }
    }

    #[test]
    fn self_host_window_is_what_the_agent_keeps() {
        assert_eq!(u32::try_from(SELF_HOST.download_days).unwrap(), crate::db::spec::RETAIN_FULL);
    }

    #[test]
    fn plans_and_no_plan() {
        let now = datetime!(2026-12-15 03:00 UTC);
        assert_eq!(at(&[], now), Windows { pitr_days: 1, download_days: 7 });
        assert_eq!(
            at(&[period("pro", now - Duration::days(30), None)], now),
            Windows { pitr_days: 7, download_days: 14 }
        );
    }

    #[test]
    fn wider_at_once_narrower_for_new_data() {
        let t = datetime!(2026-12-01 00:00 UTC);
        let up = [period("free", t - Duration::days(30), Some(t)), period("pro", t, None)];
        assert_eq!(at(&up, t + Duration::hours(1)), Windows { pitr_days: 7, download_days: 14 }, "at once");

        let down = [period("pro", t - Duration::days(30), Some(t)), period("free", t, None)];
        assert_eq!(at(&down, t), Windows { pitr_days: 7, download_days: 14 }, "nothing promised goes");
        assert_eq!(at(&down, t + Duration::hours(36)), Windows { pitr_days: 6, download_days: 13 });
        assert_eq!(at(&down, t + Duration::days(7)), Windows { pitr_days: 1, download_days: 7 });
        assert_eq!(at(&down, t + Duration::days(20)), Windows { pitr_days: 1, download_days: 7 });
    }

    #[test]
    fn the_earliest_target_is_clamped() {
        let now = datetime!(2026-12-15 03:00 UTC);
        let free = of_plan("free");
        assert_eq!(earliest(Some(now - Duration::days(6)), free, now), Some(now - Duration::days(1)));
        assert_eq!(earliest(Some(now - Duration::hours(3)), free, now), Some(now - Duration::hours(3)));
        assert_eq!(earliest(None, free, now), None);
    }
}
