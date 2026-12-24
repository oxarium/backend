//! Object names and what is kept (self-host.md "When"): every object of the last 24 hours, then the
//! last one of each day (UTC) for 7 days. Only after a new object was written.

use time::{Date, Duration, Month, OffsetDateTime, PrimitiveDateTime, Time};

/// Where the objects are, under `BACKUP_S3_PREFIX`.
pub const DIR: &str = "platform/";

/// `platform/<yyyymmddThhmmssZ>.oxp` of a backup made at `at` (whole seconds).
pub fn object_key(at: OffsetDateTime) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!(
        "{DIR}{:04}{:02}{:02}T{:02}{:02}{:02}Z.oxp",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// The time in an object's name; `None` for anything else under [`DIR`] (never deleted).
pub fn time_of(key: &str) -> Option<OffsetDateTime> {
    let stamp = key.strip_prefix(DIR)?.strip_suffix("Z.oxp")?;
    let (date, clock) = stamp.split_once('T')?;
    if date.len() != 8 || clock.len() != 6 || !stamp.bytes().all(|b| b.is_ascii_digit() || b == b'T') {
        return None;
    }
    let num = |s: &str| s.parse::<u16>().ok();
    let year = i32::from(num(&date[..4])?);
    let month = Month::try_from(u8::try_from(num(&date[4..6])?).ok()?).ok()?;
    let day = u8::try_from(num(&date[6..])?).ok()?;
    let part = |r: std::ops::Range<usize>| num(&clock[r]).and_then(|v| u8::try_from(v).ok());
    let time = Time::from_hms(part(0..2)?, part(2..4)?, part(4..6)?).ok()?;
    let date = Date::from_calendar_date(year, month, day).ok()?;
    Some(PrimitiveDateTime::new(date, time).assume_utc())
}

/// The objects among `keys` to delete at `now`: all of the last 3 hours stay, then the last of
/// each hour for 24 hours, then the last of each day (UTC) for 7 days. `keep` (the one just
/// written) always stays.
pub fn to_delete(now: OffsetDateTime, keys: &[String], keep: &str) -> Vec<String> {
    let mut dated: Vec<(OffsetDateTime, &String)> = keys.iter().filter_map(|k| time_of(k).map(|t| (t, k))).collect();
    // Newest first: the first of an hour or a day is its last one.
    dated.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    let mut hours: Vec<(Date, u8)> = Vec::new();
    let mut days: Vec<Date> = Vec::new();
    let mut out = Vec::new();
    for (at, key) in dated {
        let age = now - at;
        let hour = (at.date(), at.hour());
        let kept = key == keep
            || age < Duration::hours(3)
            || (age < Duration::hours(24) && !hours.contains(&hour))
            || (age < Duration::days(7) && !days.contains(&at.date()));
        if kept {
            hours.push(hour);
            days.push(at.date());
        } else {
            out.push(key.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> OffsetDateTime {
        time_of(&format!("{DIR}{s}Z.oxp")).unwrap()
    }

    #[test]
    fn names_go_both_ways_and_others_are_not_backups() {
        let t = at("20261224T061530");
        assert_eq!(object_key(t), "platform/20261224T061530Z.oxp");
        assert_eq!(time_of(&object_key(t)), Some(t));
        for other in [
            "platform/owner.json",
            "platform/2026122T061530Z.oxp",
            "platform/20261324T061530Z.oxp",
            "x/20261224T061530Z.oxp",
            "platform/20261224T061530Z.oxp.part",
        ] {
            assert_eq!(time_of(other), None, "{other}");
        }
    }

    #[test]
    fn three_hours_whole_then_the_last_of_each_hour_then_of_each_day() {
        let now = at("20261224T120000");
        let keys: Vec<String> = [
            "20261224T115000", // minutes old
            "20261224T091000", // 2 h 50 min: all of 3 h stay
            "20261224T090500", // 2 h 55 min
            "20261224T085000", // 3 h 10 min: the last of the 8th hour
            "20261224T084000", // not the last of its hour: gone
            "20261223T130000", // 23 h: the last of its hour
            "20261223T110000", // 25 h, 13:00 is the 23rd's last: gone
            "20261222T235000", // the 22nd's last
            "20261222T100000", // not the 22nd's last: gone
            "20261218T090000", // 6 days: the 18th's only one
            "20261217T110000", // 7 days and an hour: gone
            "20261201T000000",
        ]
        .iter()
        .map(|s| object_key(at(s)))
        .chain(["platform/owner.json".to_owned()])
        .collect();
        let gone = to_delete(now, &keys, &object_key(at("20261224T115000")));
        let gone: Vec<&str> = gone.iter().map(|k| &k["platform/".len()..k.len() - "Z.oxp".len()]).collect();
        assert_eq!(
            gone,
            ["20261224T084000", "20261223T110000", "20261222T100000", "20261217T110000", "20261201T000000"]
        );
        // The one just written stays whatever its age (a clock that went back).
        let old = object_key(at("20261201T000000"));
        assert!(!to_delete(now, std::slice::from_ref(&old), &old).contains(&old));
    }

    #[test]
    fn a_week_of_runs_every_ten_minutes_keeps_at_most_46() {
        let now = at("20261224T120000");
        let keys: Vec<String> = (0..7 * 24 * 6).map(|i| object_key(now - Duration::minutes(10 * i))).collect();
        let gone = to_delete(now, &keys, &keys[0]);
        let kept = keys.len() - gone.len();
        assert!(kept <= 46, "{kept} kept");
        assert!(kept >= 40, "{kept} kept");
    }
}
