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

/// The objects among `keys` to delete at `now`. `keep` (the one just written) always stays.
pub fn to_delete(now: OffsetDateTime, keys: &[String], keep: &str) -> Vec<String> {
    let mut dated: Vec<(OffsetDateTime, &String)> = keys.iter().filter_map(|k| time_of(k).map(|t| (t, k))).collect();
    // Newest first: the first of a day is its last one.
    dated.sort_by(|a, b| b.0.cmp(&a.0));
    let mut days_kept: Vec<Date> = Vec::new();
    let mut out = Vec::new();
    for (at, key) in dated {
        let age = now - at;
        let kept = if key == keep || age < Duration::hours(24) {
            true
        } else if age < Duration::days(7) && !days_kept.contains(&at.date()) {
            days_kept.push(at.date());
            true
        } else {
            false
        };
        if kept {
            days_kept.push(at.date());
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
    fn a_day_whole_then_the_last_of_each_day_for_a_week() {
        let now = at("20261224T120000");
        let keys: Vec<String> = [
            "20261224T115000", // minutes old
            "20261223T130000", // 23 h
            "20261223T110000", // 25 h, and 13:00 is the 23rd's last: gone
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
        assert_eq!(gone, ["20261223T110000", "20261222T100000", "20261217T110000", "20261201T000000"]);
        // The one just written stays whatever its age (a clock that went back).
        let old = object_key(at("20261201T000000"));
        assert!(!to_delete(now, std::slice::from_ref(&old), &old).contains(&old));
    }
}
