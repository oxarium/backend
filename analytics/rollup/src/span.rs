//! The range a query covers, as both stores read it: `last` (instants up to
//! now) or `from`/`to` (whole days in the query's time zone), and the
//! period compared with it.

use serde::Deserialize;
use time::{Date, Duration, OffsetDateTime};

/// Why a range is refused (`422` with this text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadRange(pub String);

fn bad<T>(why: impl Into<String>) -> Result<T, BadRange> {
    Err(BadRange(why.into()))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Range {
    Dates { from: String, to: String },
    Last { last: String },
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Compare {
    #[default]
    None,
    PreviousPeriod,
    PreviousYear,
}

/// The instants a query covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Span {
    /// Whole days in the query's time zone: `[from, to)`.
    Days { from: Date, to: Date },
    /// `[from, to)` in UTC.
    Instants { from: OffsetDateTime, to: OffsetDateTime },
}

const MAX_DAYS: i64 = 400;
/// `YYYY-MM-DD`.
pub const DATE: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day]");

impl Span {
    /// # Errors
    /// A malformed or too long range.
    pub fn of(range: &Range, now: OffsetDateTime) -> Result<Self, BadRange> {
        match range {
            Range::Dates { from, to } => {
                let (Ok(from), Ok(to)) = (Date::parse(from, DATE), Date::parse(to, DATE)) else {
                    return bad("range: dates as YYYY-MM-DD");
                };
                let to = to.next_day().ok_or(BadRange("range.to".into()))?;
                if to <= from || (to - from).whole_days() > MAX_DAYS {
                    return bad(format!("range: from before to, at most {MAX_DAYS} days"));
                }
                Ok(Self::Days { from, to })
            }
            Range::Last { last } => {
                let (n, unit) = last.split_at(last.find(|c: char| !c.is_ascii_digit()).unwrap_or(last.len()));
                let n: i64 = n.parse().map_err(|_| BadRange("range.last: such as 30m, 24h, 7d, 12mo".into()))?;
                let length = match unit {
                    "m" => Duration::minutes(n),
                    "h" => Duration::hours(n),
                    "d" => Duration::days(n),
                    "mo" => Duration::days(n * 30),
                    _ => return bad("range.last: such as 30m, 24h, 7d, 12mo"),
                };
                if n < 1 || length > Duration::days(MAX_DAYS) {
                    return bad(format!("range.last: at most {MAX_DAYS} days"));
                }
                Ok(Self::Instants { from: now - length, to: now + Duration::minutes(1) })
            }
        }
    }

    /// The period compared with this one.
    #[must_use]
    pub fn compared(self, compare: Compare) -> Option<Self> {
        let year = |d: Date| d.replace_year(d.year() - 1).unwrap_or(d - Duration::days(365));
        match (compare, self) {
            (Compare::None, _) => None,
            (Compare::PreviousPeriod, Self::Days { from, to }) => {
                Some(Self::Days { from: from - (to - from), to: from })
            }
            (Compare::PreviousPeriod, Self::Instants { from, to }) => {
                Some(Self::Instants { from: from - (to - from), to: from })
            }
            (Compare::PreviousYear, Self::Days { from, to }) => Some(Self::Days { from: year(from), to: year(to) }),
            (Compare::PreviousYear, Self::Instants { from, to }) => {
                Some(Self::Instants { from: from - Duration::days(365), to: to - Duration::days(365) })
            }
        }
    }

    /// UTC days whose partitions may hold events of the span (a time zone
    /// is at most 14 hours away from UTC).
    #[must_use]
    pub fn utc_days(self) -> (Date, Date) {
        match self {
            Self::Days { from, to } => (from.previous_day().unwrap_or(from), to),
            Self::Instants { from, to } => (from.date(), to.date()),
        }
    }
}
