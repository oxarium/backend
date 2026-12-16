//! Answers (contract/insights.md "Answers", "The general query"): the
//! request is checked against fixed lists of metrics, dimensions and filter
//! operators and compiled to parameterised SQL; nothing from it reaches SQL
//! as text.
//!
//! Events are read from the environment's Parquet files (only those of
//! committed flushes: see `store`) and its staged rows, in one transaction,
//! so a flush running at the same time never counts a row twice or not at
//! all.
//!
//! Session metrics (`sessions`, `bounce_rate`, …) group sessions by the
//! values of their first event; event metrics group events by their own.

use std::path::{Path, PathBuf};

use duckdb::Connection;
use duckdb::types::Value as Db;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::{Date, Duration, OffsetDateTime};
use uuid::Uuid;

use crate::store::events_dir;

/// Why a query was refused: `422` with this text.
#[derive(Debug)]
pub struct Invalid(pub String);

fn invalid<T>(why: impl Into<String>) -> Result<T, Invalid> {
    Err(Invalid(why.into()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub environment_id: Uuid,
    #[serde(default = "utc")]
    pub time_zone: String,
    pub range: Range,
    #[serde(default)]
    pub compare: Compare,
    pub metrics: Vec<String>,
    #[serde(default)]
    pub dimensions: Vec<String>,
    pub interval: Option<Interval>,
    #[serde(default)]
    pub filters: Vec<Filter>,
    #[serde(default)]
    pub order_by: Vec<Order>,
    pub limit: Option<u32>,
}

fn utc() -> String {
    "UTC".into()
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

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Interval {
    Minute,
    Hour,
    Day,
    Week,
    Month,
}

impl Interval {
    fn unit(self) -> &'static str {
        match self {
            Self::Minute => "minute",
            Self::Hour => "hour",
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub field: String,
    pub op: String,
    #[serde(default)]
    pub value: Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub metric: String,
    #[serde(default)]
    pub dir: Dir,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Dir {
    #[default]
    Desc,
    Asc,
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
const DATE: &[time::format_description::FormatItem<'static>] =
    time::macros::format_description!("[year]-[month]-[day]");

impl Span {
    pub fn of(range: &Range, now: OffsetDateTime) -> Result<Self, Invalid> {
        match range {
            Range::Dates { from, to } => {
                let (Ok(from), Ok(to)) = (Date::parse(from, DATE), Date::parse(to, DATE)) else {
                    return invalid("range: dates as YYYY-MM-DD");
                };
                let to = to.next_day().ok_or(Invalid("range.to".into()))?;
                if to <= from || (to - from).whole_days() > MAX_DAYS {
                    return invalid(format!("range: from before to, at most {MAX_DAYS} days"));
                }
                Ok(Self::Days { from, to })
            }
            Range::Last { last } => {
                let (n, unit) = last.split_at(last.find(|c: char| !c.is_ascii_digit()).unwrap_or(last.len()));
                let n: i64 = n.parse().map_err(|_| Invalid("range.last: such as 30m, 24h, 7d, 12mo".into()))?;
                let length = match unit {
                    "m" => Duration::minutes(n),
                    "h" => Duration::hours(n),
                    "d" => Duration::days(n),
                    "mo" => Duration::days(n * 30),
                    _ => return invalid("range.last: such as 30m, 24h, 7d, 12mo"),
                };
                if n < 1 || length > Duration::days(MAX_DAYS) {
                    return invalid(format!("range.last: at most {MAX_DAYS} days"));
                }
                Ok(Self::Instants { from: now - length, to: now + Duration::minutes(1) })
            }
        }
    }

    /// The period compared with this one.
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
    fn utc_days(self) -> (Date, Date) {
        match self {
            Self::Days { from, to } => (from.previous_day().unwrap_or(from), to),
            Self::Instants { from, to } => (from.date(), to.date()),
        }
    }
}

/// SQL text with its parameters, built in order.
#[derive(Default)]
pub struct Sql {
    pub text: String,
    pub params: Vec<Db>,
}

impl Sql {
    pub fn s(&mut self, text: &str) -> &mut Self {
        self.text.push_str(text);
        self
    }

    pub fn p(&mut self, value: Db) -> &mut Self {
        self.text.push('?');
        self.params.push(value);
        self
    }

    pub fn text_param(&mut self, value: &str) -> &mut Self {
        self.p(Db::Text(value.to_owned()))
    }
}

fn key_ok(key: &str) -> bool {
    let mut chars = key.chars();
    key.len() <= 40
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The plain columns a dimension may name.
const COLUMNS: [&str; 25] = [
    "name",
    "source",
    "host",
    "path",
    "title",
    "referrer_source",
    "referrer_host",
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "device",
    "browser",
    "browser_version",
    "os",
    "os_version",
    "screen",
    "language",
    "country",
    "region",
    "city",
    "currency",
    "visitor_id",
    "user_id",
];

#[derive(Clone, Debug, PartialEq)]
pub enum Dim {
    Column(&'static str),
    Prop(String),
    EntryPage,
    ExitPage,
    HourOfDay,
    DayOfWeek,
    Goal,
    Bucket(Interval),
}

impl Dim {
    pub fn parse(name: &str) -> Result<Self, Invalid> {
        if let Some(key) = name.strip_prefix("prop:") {
            return if key_ok(key) { Ok(Self::Prop(key.to_owned())) } else { invalid(format!("property key {key:?}")) };
        }
        Ok(match name {
            "entry_page" => Self::EntryPage,
            "exit_page" => Self::ExitPage,
            "hour_of_day" => Self::HourOfDay,
            "day_of_week" => Self::DayOfWeek,
            "goal" => Self::Goal,
            // Ids are filters only.
            "visitor_id" | "user_id" => return invalid(format!("{name} is a filter, not a dimension")),
            _ => match COLUMNS.iter().find(|c| **c == name) {
                Some(c) => Self::Column(c),
                None => return invalid(format!("unknown dimension {name:?}")),
            },
        })
    }

    fn filter(name: &str) -> Result<Self, Invalid> {
        match name {
            "visitor_id" | "user_id" => Ok(Self::Column(if name == "user_id" { "user_id" } else { "visitor_id" })),
            _ => Self::parse(name),
        }
    }

    fn window(&self) -> bool {
        matches!(self, Self::EntryPage | Self::ExitPage)
    }

    /// The expression, as text.
    pub fn emit(&self, sql: &mut Sql) {
        match self {
            Self::Column(c) => {
                sql.s("CAST(\"").s(c).s("\" AS VARCHAR)");
            }
            Self::Prop(key) => {
                sql.s("json_extract_string(props, ").text_param(&format!("$.{key}")).s(")");
            }
            Self::EntryPage => {
                sql.s("entry_page");
            }
            Self::ExitPage => {
                sql.s("exit_page");
            }
            Self::HourOfDay => {
                sql.s("CAST(hour(local) AS VARCHAR)");
            }
            Self::DayOfWeek => {
                sql.s("CAST(isodow(local) AS VARCHAR)");
            }
            Self::Goal => {
                sql.s("CASE WHEN name NOT IN ('pageview', 'engagement', 'vitals') THEN name END");
            }
            // A timestamp: the answer's text is made per bucket, not per row (`Plan::compile`).
            Self::Bucket(interval) => {
                sql.s("date_trunc('").s(interval.unit()).s("', local)");
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Metric {
    Visitors,
    Sessions,
    Pageviews,
    Events(Option<String>),
    ViewsPerSession,
    BounceRate,
    EngagedSeconds,
    SessionSeconds,
    Conversions(String),
    ConversionRate(String),
    Revenue(Option<String>),
    Purchases,
    Users,
    P75(&'static str),
    SumProp(String),
    AvgProp(String),
}

impl Metric {
    fn parse(name: &str) -> Result<Self, Invalid> {
        let named =
            |rest: &str| if key_ok(rest) { Ok(rest.to_owned()) } else { invalid(format!("event name {rest:?}")) };
        Ok(match name.split_once(':') {
            None => match name {
                "visitors" => Self::Visitors,
                "sessions" => Self::Sessions,
                "pageviews" => Self::Pageviews,
                "events" => Self::Events(None),
                "views_per_session" => Self::ViewsPerSession,
                "bounce_rate" => Self::BounceRate,
                "engaged_seconds" => Self::EngagedSeconds,
                "session_seconds" => Self::SessionSeconds,
                "revenue" => Self::Revenue(None),
                "purchases" => Self::Purchases,
                "users" => Self::Users,
                "lcp_p75" => Self::P75("lcp_ms"),
                "inp_p75" => Self::P75("inp_ms"),
                "cls_p75" => Self::P75("cls"),
                "ttfb_p75" => Self::P75("ttfb_ms"),
                _ => return invalid(format!("unknown metric {name:?}")),
            },
            Some(("events", rest)) => Self::Events(Some(named(rest)?)),
            Some(("conversions", rest)) => Self::Conversions(named(rest)?),
            Some(("conversion_rate", rest)) => Self::ConversionRate(named(rest)?),
            Some(("revenue", cur)) if cur.len() == 3 && cur.chars().all(|c| c.is_ascii_uppercase()) => {
                Self::Revenue(Some(cur.to_owned()))
            }
            Some(("sum", rest)) if rest.starts_with("prop:") && key_ok(&rest[5..]) => {
                Self::SumProp(rest[5..].to_owned())
            }
            Some(("avg", rest)) if rest.starts_with("prop:") && key_ok(&rest[5..]) => {
                Self::AvgProp(rest[5..].to_owned())
            }
            _ => return invalid(format!("unknown metric {name:?}")),
        })
    }

    fn per_session(&self) -> bool {
        matches!(
            self,
            Self::Sessions | Self::ViewsPerSession | Self::BounceRate | Self::EngagedSeconds | Self::SessionSeconds
        )
    }

    /// Event-grain aggregate over `f` (session metrics: over `s0`).
    fn emit(&self, sql: &mut Sql) {
        match self {
            Self::Visitors => sql.s("count(DISTINCT visitor_id)"),
            Self::Pageviews => sql.s("coalesce(sum(weight) FILTER (WHERE name = 'pageview'), 0)"),
            Self::Events(None) => {
                sql.s("coalesce(sum(weight) FILTER (WHERE name NOT IN ('pageview', 'engagement', 'vitals')), 0)")
            }
            Self::Events(Some(n)) => sql.s("coalesce(sum(weight) FILTER (WHERE name = ").text_param(n).s("), 0)"),
            Self::Conversions(n) => sql.s("count(DISTINCT visitor_id) FILTER (WHERE name = ").text_param(n).s(")"),
            Self::ConversionRate(n) => sql
                .s("count(DISTINCT visitor_id) FILTER (WHERE name = ")
                .text_param(n)
                .s(") / nullif(count(DISTINCT visitor_id), 0)"),
            Self::Revenue(None) => sql.s("coalesce(sum(revenue_minor), 0)"),
            Self::Revenue(Some(c)) => {
                sql.s("coalesce(sum(revenue_minor) FILTER (WHERE currency = ").text_param(c).s("), 0)")
            }
            Self::Purchases => sql.s("count(*) FILTER (WHERE name = 'purchase')"),
            Self::Users => sql.s("count(DISTINCT user_id)"),
            Self::P75(col) => sql.s("quantile_cont(\"").s(col).s("\", 0.75)"),
            Self::SumProp(k) => {
                sql.s("sum(TRY_CAST(json_extract_string(props, ").text_param(&format!("$.{k}")).s(") AS DOUBLE))")
            }
            Self::AvgProp(k) => {
                sql.s("avg(TRY_CAST(json_extract_string(props, ").text_param(&format!("$.{k}")).s(") AS DOUBLE))")
            }
            Self::Sessions => sql.s("count(*)"),
            Self::ViewsPerSession => sql.s("avg(pv)"),
            Self::BounceRate => sql.s("avg(CASE WHEN pv <= 1 AND eng < 10000 THEN 1.0 ELSE 0.0 END)"),
            Self::EngagedSeconds => sql.s("avg(eng) / 1000.0"),
            Self::SessionSeconds => sql.s("avg(dur)"),
        };
    }
}

/// A checked query, ready to run for one span.
pub struct Plan {
    environment_id: Uuid,
    time_zone: String,
    metric_names: Vec<String>,
    metrics: Vec<Metric>,
    dim_names: Vec<String>,
    dims: Vec<Dim>,
    filters: Filters,
    order: Vec<(usize, Dir)>,
    limit: u32,
    interval: Option<Interval>,
    pub span: Span,
    pub compared: Option<Span>,
    /// A temp table holding the rows of `span` ([`Base`]): read instead of the files.
    base: Option<&'static str>,
}

const OPS: [&str; 11] =
    ["eq", "neq", "in", "not_in", "contains", "not_contains", "starts_with", "gt", "lt", "is_set", "is_not_set"];

pub fn time_zone_ok(tz: &str) -> bool {
    !tz.is_empty()
        && tz.len() <= 64
        && tz.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
}

/// Checked filters: (dimension, operator, value).
pub type Filters = Vec<(Dim, String, Value)>;

pub fn checked_filters(list: Vec<Filter>) -> Result<Filters, Invalid> {
    if list.len() > 20 {
        return invalid("filters: at most 20");
    }
    let mut filters = Vec::new();
    for f in list {
        if !OPS.contains(&f.op.as_str()) {
            return invalid(format!("unknown filter op {:?}", f.op));
        }
        let needs_value = !matches!(f.op.as_str(), "is_set" | "is_not_set");
        let ok = match (&f.value, f.op.as_str()) {
            (Value::Array(items), "in" | "not_in") => {
                !items.is_empty() && items.len() <= 50 && items.iter().all(|v| v.is_string() || v.is_number())
            }
            (Value::Number(_), "gt" | "lt") => true,
            (Value::String(_) | Value::Number(_) | Value::Bool(_), op) => !matches!(op, "in" | "not_in" | "gt" | "lt"),
            (Value::Null, _) => !needs_value,
            _ => false,
        };
        if !ok {
            return invalid(format!("filter {} {}: wrong value", f.field, f.op));
        }
        filters.push((Dim::filter(&f.field)?, f.op, f.value));
    }
    Ok(filters)
}

impl Plan {
    pub fn new(q: Query, now: OffsetDateTime) -> Result<Self, Invalid> {
        if !time_zone_ok(&q.time_zone) {
            return invalid("time_zone: an IANA name such as Europe/Berlin");
        }
        if q.metrics.is_empty() || q.metrics.len() > 12 {
            return invalid("metrics: 1 to 12");
        }
        if q.dimensions.len() > 3 {
            return invalid("dimensions: at most 3");
        }
        let metrics = q.metrics.iter().map(|m| Metric::parse(m)).collect::<Result<Vec<_>, _>>()?;
        let dims = q.dimensions.iter().map(|d| Dim::parse(d)).collect::<Result<Vec<_>, _>>()?;
        let filters = checked_filters(q.filters)?;
        let mut order = Vec::new();
        for o in &q.order_by {
            let Some(i) = q.metrics.iter().position(|m| *m == o.metric) else {
                return invalid(format!("order_by {:?}: not among the metrics", o.metric));
            };
            order.push((i, o.dir));
        }
        if order.is_empty() {
            order.push((0, Dir::Desc));
        }
        let span = Span::of(&q.range, now)?;
        Ok(Self {
            environment_id: q.environment_id,
            time_zone: q.time_zone,
            metric_names: q.metrics,
            metrics,
            dim_names: q.dimensions,
            dims,
            filters,
            order,
            limit: q.limit.unwrap_or(100).clamp(1, 1000),
            interval: q.interval,
            compared: span.compared(q.compare),
            span,
            base: None,
        })
    }

    pub fn environment_id(&self) -> Uuid {
        self.environment_id
    }

    /// `SELECT` of one grouping (`dims`) over `span`, reading `base`.
    fn compile(&self, span: Span, dims: &[Dim], files: &[PathBuf], limit: Option<u32>, order_by_dims: bool) -> Sql {
        let mut sql = Sql::default();
        let windows = dims.iter().chain(self.filters.iter().map(|(d, _, _)| d)).any(Dim::window);
        match self.base {
            Some(table) if span == self.span => {
                sql.s("WITH ev AS (SELECT * FROM ").s(table).s(")");
                filtered(&mut sql, &self.filters);
            }
            _ => prefix(&mut sql, self.environment_id, &self.time_zone, &self.filters, span, files, windows),
        }

        let event_metrics: Vec<usize> = (0..self.metrics.len()).filter(|i| !self.metrics[*i].per_session()).collect();
        let session_metrics: Vec<usize> = (0..self.metrics.len()).filter(|i| self.metrics[*i].per_session()).collect();
        // e: event grain.
        sql.s(", e AS (SELECT ");
        for (i, d) in dims.iter().enumerate() {
            d.emit(&mut sql);
            sql.s(&format!(" AS d{i}, "));
        }
        for i in &event_metrics {
            self.metrics[*i].emit(&mut sql);
            sql.s(&format!(" AS m{i}, "));
        }
        sql.s("max(\"at\") AS newest FROM f GROUP BY ALL)");
        if !session_metrics.is_empty() {
            // s0: one row per session, with its first event's values.
            sql.s(", s0 AS (SELECT ");
            for (i, d) in dims.iter().enumerate() {
                sql.s("arg_min(");
                d.emit(&mut sql);
                sql.s(&format!(", \"at\") AS d{i}, "));
            }
            sql.s(
                "coalesce(sum(weight) FILTER (WHERE name = 'pageview'), 0) AS pv, coalesce(sum(engaged_ms), 0) AS eng, \
                 epoch(max(\"at\")) - epoch(min(\"at\")) AS dur FROM f WHERE session_id IS NOT NULL GROUP BY session_id)",
            );
            sql.s(", s AS (SELECT ");
            for i in 0..dims.len() {
                sql.s(&format!("d{i}, "));
            }
            for i in &session_metrics {
                self.metrics[*i].emit(&mut sql);
                sql.s(&format!(" AS m{i}, "));
            }
            sql.s("1 AS one FROM s0 GROUP BY ALL)");
        }
        sql.s(" SELECT ");
        for (i, d) in dims.iter().enumerate() {
            let value =
                if session_metrics.is_empty() { format!("e.d{i}") } else { format!("coalesce(e.d{i}, s.d{i})") };
            if matches!(d, Dim::Bucket(_)) {
                sql.s(&format!("strftime({value}, '%Y-%m-%dT%H:%M:%S') AS d{i}, "));
            } else {
                sql.s(&format!("{value} AS d{i}, "));
            }
        }
        for (i, metric) in self.metrics.iter().enumerate() {
            let from = if metric.per_session() { "s" } else { "e" };
            sql.s(&format!("CAST({from}.m{i} AS DOUBLE) AS m{i}, "));
        }
        sql.s("strftime(e.newest, '%Y-%m-%dT%H:%M:%SZ') AS newest FROM e");
        if !session_metrics.is_empty() {
            if dims.is_empty() {
                sql.s(" CROSS JOIN s");
            } else {
                sql.s(" FULL JOIN s ON ");
                for i in 0..dims.len() {
                    if i > 0 {
                        sql.s(" AND ");
                    }
                    sql.s(&format!("e.d{i} IS NOT DISTINCT FROM s.d{i}"));
                }
            }
        }
        if !dims.is_empty() {
            sql.s(" ORDER BY ");
            if order_by_dims {
                sql.s("d0 ASC");
            } else {
                for (n, (i, dir)) in self.order.iter().enumerate() {
                    if n > 0 {
                        sql.s(", ");
                    }
                    sql.s(&format!("m{i} {} NULLS LAST", if *dir == Dir::Asc { "ASC" } else { "DESC" }));
                }
                sql.s(", d0 ASC NULLS LAST");
            }
        }
        if let Some(limit) = limit {
            sql.s(&format!(" LIMIT {limit}"));
        }
        sql
    }
}

/// `WITH base AS (…), ev AS (…), f AS (…)`: the environment's events of
/// `span` (`ev`, with `local` time, and `entry_page`/`exit_page` when
/// `windows`), and those passing the filters (`f`).
pub fn prefix(
    sql: &mut Sql,
    environment_id: Uuid,
    time_zone: &str,
    filters: &Filters,
    span: Span,
    files: &[PathBuf],
    windows: bool,
) {
    // raw: committed files and staged rows of the environment; base: without erased users
    // and the sessions they were identified in (erase.rs).
    sql.s("WITH raw AS (");
    if !files.is_empty() {
        sql.s("SELECT * FROM read_parquet([");
        for (i, f) in files.iter().enumerate() {
            if i > 0 {
                sql.s(", ");
            }
            // Our own file names: no quote can occur (checked when listed).
            sql.s("'").s(&f.to_string_lossy()).s("'");
        }
        sql.s("], union_by_name = true, hive_partitioning = false) UNION ALL BY NAME ");
    }
    let env = environment_id.to_string();
    sql.s("SELECT * FROM staged_events WHERE environment_id = ").text_param(&env).s("::UUID)");
    sql.s(", erased AS (SELECT user_id FROM tombstones WHERE environment_id = ").text_param(&env).s(")");
    sql.s(", base AS (SELECT * FROM raw WHERE NOT EXISTS (SELECT 1 FROM erased WHERE erased.user_id = raw.user_id) ");
    sql.s("AND (session_id IS NULL OR session_id NOT IN (SELECT r.session_id FROM raw r JOIN erased USING (user_id) ");
    sql.s("WHERE r.session_id IS NOT NULL)))");
    // Read twice when windows are wanted: once.
    sql.s(if windows {
        ", spanned AS MATERIALIZED (SELECT * FROM base WHERE "
    } else {
        ", spanned AS (SELECT * FROM base WHERE "
    });
    match span {
        Span::Days { from, to } => {
            for (i, d) in [from, to].into_iter().enumerate() {
                sql.s(if i == 0 { "\"at\" >= " } else { " AND \"at\" < " })
                    .s("timezone(")
                    .text_param(time_zone)
                    .s("::VARCHAR, ")
                    .text_param(&format!("{d} 00:00:00"))
                    .s("::TIMESTAMP)");
            }
        }
        Span::Instants { from, to } => {
            let rfc = |t: OffsetDateTime| t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
            sql.s("\"at\" >= ")
                .text_param(&rfc(from))
                .s("::TIMESTAMPTZ AND \"at\" < ")
                .text_param(&rfc(to))
                .s("::TIMESTAMPTZ");
        }
    }
    sql.s(")");
    // The session's first and last page view of the span: a join on an aggregate (a window
    // over every row sorts them all); rows without a session form one group, as in a window.
    sql.s(", ev AS (SELECT spanned.*, timezone(").text_param(time_zone).s("::VARCHAR, \"at\") AS local");
    if windows {
        sql.s(
            ", pages.entry_page, pages.exit_page FROM spanned LEFT JOIN (SELECT session_id, \
             arg_min(path, \"at\") FILTER (WHERE name = 'pageview') AS entry_page, \
             arg_max(path, \"at\") FILTER (WHERE name = 'pageview') AS exit_page FROM spanned GROUP BY session_id) pages \
             ON spanned.session_id IS NOT DISTINCT FROM pages.session_id)",
        );
    } else {
        sql.s(" FROM spanned)");
    }
    filtered(sql, filters);
}

/// `f`: the rows of `ev` the filters keep.
fn filtered(sql: &mut Sql, filters: &Filters) {
    sql.s(", f AS (SELECT * FROM ev WHERE true");
    for (dim, op, value) in filters {
        sql.s(" AND ");
        emit_filter(sql, dim, op, value);
    }
    sql.s(")");
}

/// The rows of one span, read once for the many groupings of an overview or a realtime
/// answer: a temp table on the reader's connection, with the columns those read (and
/// what `filters` name). [`drop_base`] removes it.
const BASE: &str = "base_rows";

const BASE_COLUMNS: [&str; 16] = [
    "at",
    "local",
    "visitor_id",
    "session_id",
    "name",
    "weight",
    "engaged_ms",
    "path",
    "entry_page",
    "exit_page",
    "referrer_source",
    "utm_campaign",
    "country",
    "device",
    "browser",
    "os",
];

fn make_base(
    conn: &mut Connection,
    data: &Path,
    environment_id: Uuid,
    time_zone: &str,
    span: Span,
    filters: &Filters,
) -> Result<(), Failed> {
    let mut columns: Vec<&str> = BASE_COLUMNS.to_vec();
    for (dim, _, _) in filters {
        let c = match dim {
            Dim::Column(c) => c,
            Dim::Prop(_) => "props",
            _ => continue,
        };
        if !columns.contains(&c) {
            columns.push(c);
        }
    }
    crate::journeys::snapshot(conn, |tx, newest| {
        let files = files(data, environment_id, span, newest);
        let mut sql = Sql::default();
        sql.s("CREATE OR REPLACE TEMP TABLE ").s(BASE).s(" AS ");
        prefix(&mut sql, environment_id, time_zone, &Vec::new(), span, &files, true);
        sql.s(" SELECT ");
        for (i, c) in columns.iter().enumerate() {
            sql.s(if i > 0 { ", \"" } else { "\"" }).s(c).s("\"");
        }
        sql.s(" FROM ev");
        let time_zone_err = |e: duckdb::Error| {
            let text = e.to_string();
            if text.contains("time zone") || text.contains("Unknown TimeZone") {
                Failed::Invalid(Invalid("time_zone: unknown".into()))
            } else {
                crate::journeys::db_err(e)
            }
        };
        let mut stmt = tx.prepare(&sql.text).map_err(time_zone_err)?;
        stmt.execute(duckdb::params_from_iter(sql.params.iter())).map_err(time_zone_err)?;
        Ok(())
    })
}

fn drop_base(conn: &Connection) {
    let _ = conn.execute_batch(&format!("DROP TABLE IF EXISTS {BASE}"));
}

/// Runs `f` with the base rows of `span` made (see [`BASE`]), and removes them after.
fn with_base<T>(
    conn: &mut Connection,
    data: &Path,
    (environment_id, time_zone, span, filters): (Uuid, &str, Span, &Filters),
    f: impl FnOnce(&mut Connection) -> Result<T, Failed>,
) -> Result<T, Failed> {
    let made = make_base(conn, data, environment_id, time_zone, span, filters);
    let out = made.and_then(|()| f(conn));
    drop_base(conn);
    out
}

pub fn emit_filter(sql: &mut Sql, dim: &Dim, op: &str, value: &Value) {
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    match op {
        "is_set" | "is_not_set" => {
            sql.s("(");
            dim.emit(sql);
            sql.s(if op == "is_set" { ") IS NOT NULL" } else { ") IS NULL" });
        }
        "eq" | "neq" => {
            sql.s("(");
            dim.emit(sql);
            sql.s(if op == "eq" { ") = " } else { ") IS DISTINCT FROM " }).text_param(&text(value));
        }
        "in" | "not_in" => {
            sql.s(if op == "in" { "(" } else { "NOT coalesce((" });
            dim.emit(sql);
            sql.s(") IN (");
            for (i, v) in value.as_array().into_iter().flatten().enumerate() {
                if i > 0 {
                    sql.s(", ");
                }
                sql.text_param(&text(v));
            }
            sql.s(if op == "in" { ")" } else { "), false)" });
        }
        "contains" | "not_contains" | "starts_with" => {
            sql.s(match op {
                "contains" => "coalesce(contains((",
                "not_contains" => "NOT coalesce(contains((",
                _ => "coalesce(starts_with((",
            });
            dim.emit(sql);
            sql.s("), ").text_param(&text(value)).s("), false)");
        }
        _ => {
            sql.s("TRY_CAST((");
            dim.emit(sql);
            sql.s(if op == "gt" { ") AS DOUBLE) > " } else { ") AS DOUBLE) < " })
                .p(Db::Double(value.as_f64().unwrap_or(0.0)));
        }
    }
}

/// The committed files of an environment that may hold events of `span`.
/// `newest_flush`: the newest committed flush id; later files are a flush
/// still in progress (their rows are still staged).
pub fn files(data: &Path, environment: Uuid, span: Span, newest_flush: Option<&str>) -> Vec<PathBuf> {
    let (lo, hi) = span.utc_days();
    let env_dir = events_dir(data).join(format!("env={environment}"));
    let mut out = Vec::new();
    let Ok(days) = std::fs::read_dir(&env_dir) else { return out };
    for day in days.flatten() {
        let name = day.file_name();
        let Some(d) = name.to_str().and_then(|n| n.strip_prefix("day=")).and_then(|d| Date::parse(d, DATE).ok()) else {
            continue;
        };
        if d < lo || d > hi {
            continue;
        }
        let Ok(parts) = std::fs::read_dir(day.path()) else { continue };
        for part in parts.flatten() {
            let path = part.path();
            let Some(file) = path.file_name().and_then(|n| n.to_str()) else { continue };
            let Some(flush) = flush_of(file) else { continue };
            if newest_flush.is_none_or(|newest| flush > newest)
                || path.to_string_lossy().contains('\'')
                || crate::compact::hidden(&path, newest_flush)
            {
                continue;
            }
            out.push(path);
        }
    }
    out.sort();
    out
}

/// `part-<shard>-<flush>-<n>.parquet` → `<flush>`.
pub fn flush_of(file: &str) -> Option<&str> {
    let stem = file.strip_prefix("part-")?.strip_suffix(".parquet")?;
    let mut parts = stem.rsplitn(3, '-');
    let _n = parts.next()?;
    let flush = parts.next()?;
    parts.next()?;
    (flush.len() == 32 && flush.bytes().all(|b| b.is_ascii_hexdigit())).then_some(flush)
}

/// Why running a query failed.
#[derive(Debug)]
pub enum Failed {
    Invalid(Invalid),
    /// Over the time limit (the connection was interrupted).
    TooLong,
    Internal(String),
}

impl From<Invalid> for Failed {
    fn from(i: Invalid) -> Self {
        Self::Invalid(i)
    }
}

pub fn number(v: f64) -> Value {
    if v.fract() == 0.0 && v.abs() < 9.0e15 {
        // Exact: the value is a whole number well inside i64.
        #[allow(clippy::cast_possible_truncation)]
        let whole = v as i64;
        json!(whole)
    } else {
        json!((v * 10_000.0).round() / 10_000.0)
    }
}

fn run_one(
    conn: &Connection,
    sql: &Sql,
    dims: &[String],
    metrics: &[String],
    newest: &mut Option<String>,
) -> Result<Vec<Value>, Failed> {
    let map_err = |e: duckdb::Error| {
        let text = e.to_string();
        if text.contains("INTERRUPT") || text.contains("nterrupted") {
            Failed::TooLong
        } else if text.contains("time zone") || text.contains("Unknown TimeZone") {
            Failed::Invalid(Invalid("time_zone: unknown".into()))
        } else {
            Failed::Internal(text)
        }
    };
    let mut stmt = conn.prepare(&sql.text).map_err(map_err)?;
    let mut rows = stmt.query(duckdb::params_from_iter(sql.params.iter())).map_err(map_err)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(map_err)? {
        let mut obj = Map::new();
        for (i, name) in dims.iter().enumerate() {
            let v: Option<String> = row.get(i).map_err(map_err)?;
            obj.insert(name.clone(), v.map_or(Value::Null, Value::String));
        }
        for (i, name) in metrics.iter().enumerate() {
            let v: Option<f64> = row.get(dims.len() + i).map_err(map_err)?;
            obj.insert(name.clone(), v.map_or(Value::Null, number));
        }
        let n: Option<String> = row.get(dims.len() + metrics.len()).map_err(map_err)?;
        if n > *newest {
            *newest = n;
        }
        out.push(Value::Object(obj));
    }
    Ok(out)
}

/// Runs a plan: rows, totals, series, and the compared period.
pub fn run(conn: &mut Connection, data: &Path, plan: &Plan) -> Result<Value, Failed> {
    let tx = conn.transaction().map_err(crate::journeys::db_err)?;
    let newest_flush: Option<String> =
        tx.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).map_err(crate::journeys::db_err)?;
    let mut newest = None;
    let period = |span: Span, newest: &mut Option<String>| -> Result<Value, Failed> {
        let files = files(data, plan.environment_id, span, newest_flush.as_deref());
        let totals = run_one(&tx, &plan.compile(span, &[], &files, None, false), &[], &plan.metric_names, newest)?;
        let mut out = json!({ "totals": totals.into_iter().next().unwrap_or(Value::Null) });
        if !plan.dims.is_empty() {
            let sql = plan.compile(span, &plan.dims, &files, Some(plan.limit), false);
            out["rows"] = Value::Array(run_one(&tx, &sql, &plan.dim_names, &plan.metric_names, newest)?);
        }
        if let Some(interval) = plan.interval {
            let sql = plan.compile(span, &[Dim::Bucket(interval)], &files, Some(2000), true);
            out["series"] = Value::Array(run_one(&tx, &sql, &["bucket".into()], &plan.metric_names, newest)?);
        }
        Ok(out)
    };
    let mut answer = period(plan.span, &mut newest)?;
    if let Some(compared) = plan.compared {
        let mut ignored = None;
        answer["compare"] = period(compared, &mut ignored)?;
    }
    tx.commit().map_err(crate::journeys::db_err)?;
    answer["estimated"] = json!(false);
    answer["data_until"] = newest.map_or(Value::Null, Value::String);
    Ok(answer)
}

/// `overview`: the totals and their series, and the top pages, sources,
/// campaigns, countries, devices, browsers, systems and events.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Overview {
    pub environment_id: Uuid,
    #[serde(default = "utc")]
    pub time_zone: String,
    pub range: Range,
    #[serde(default)]
    pub compare: Compare,
    #[serde(default)]
    pub filters: Vec<Filter>,
    /// Read every event, not the rollups (rollup.rs): exact visitors.
    #[serde(default)]
    pub exact: bool,
}

/// An unknown time zone named in DuckDB's error: `422`.
fn time_zone_failed(f: Failed) -> Failed {
    match f {
        Failed::Internal(t) if t.contains("time zone") || t.contains("Unknown TimeZone") => {
            Failed::Invalid(Invalid("time_zone: unknown".into()))
        }
        other => other,
    }
}

pub fn overview(conn: &mut Connection, data: &Path, o: Overview, now: OffsetDateTime) -> Result<Value, Failed> {
    let span = Span::of(&o.range, now)?;
    let short = match span {
        Span::Days { from, to } => (to - from).whole_days() <= 2,
        Span::Instants { from, to } => to - from <= Duration::days(2),
    };
    if !time_zone_ok(&o.time_zone) {
        return Err(Failed::Invalid(Invalid("time_zone: an IANA name such as Europe/Berlin".into())));
    }
    let filters = checked_filters(o.filters.clone())?;
    // Estimated, from the rollups, unless filtered or asked exact (contract D4).
    if !o.exact && filters.is_empty() && crate::rollup::usable(conn, o.environment_id)? {
        let unit = if short { Interval::Hour } else { Interval::Day }.unit();
        return crate::rollup::overview(conn, o.environment_id, &o.time_zone, span, span.compared(o.compare), unit)
            .map_err(time_zone_failed);
    }
    let ask = |conn: &mut Connection, metrics: &[&str], dims: &[&str], extra: Option<Filter>, top: bool| {
        let q = Query {
            environment_id: o.environment_id,
            time_zone: o.time_zone.clone(),
            range: o.range.clone(),
            compare: if top { Compare::None } else { o.compare },
            metrics: metrics.iter().map(|m| (*m).to_owned()).collect(),
            dimensions: dims.iter().map(|d| (*d).to_owned()).collect(),
            interval: (!top).then_some(if short { Interval::Hour } else { Interval::Day }),
            filters: o.filters.iter().cloned().chain(extra).collect(),
            order_by: vec![],
            limit: Some(10),
        };
        let mut plan = Plan::new(q, now)?;
        plan.base = Some(BASE);
        run(conn, data, &plan)
    };
    let pageviews = || Filter { field: "name".into(), op: "eq".into(), value: json!("pageview") };
    with_base(conn, data, (o.environment_id, &o.time_zone, span, &filters), |conn| {
        let mut answer = ask(
            conn,
            &["visitors", "sessions", "pageviews", "views_per_session", "bounce_rate", "session_seconds"],
            &[],
            None,
            false,
        )?;
        for (key, metrics, dim, filter) in [
            ("pages", &["visitors", "pageviews"][..], "path", Some(pageviews())),
            ("entry_pages", &["sessions", "bounce_rate"][..], "entry_page", Some(pageviews())),
            ("sources", &["visitors", "sessions"][..], "referrer_source", None),
            ("campaigns", &["visitors"][..], "utm_campaign", None),
            ("countries", &["visitors"][..], "country", None),
            ("devices", &["visitors"][..], "device", None),
            ("browsers", &["visitors"][..], "browser", None),
            ("operating_systems", &["visitors"][..], "os", None),
            (
                "events",
                &["events", "visitors"][..],
                "goal",
                Some(Filter { field: "goal".into(), op: "is_set".into(), value: Value::Null }),
            ),
        ] {
            answer[key] = ask(conn, metrics, &[dim], filter, true)?["rows"].take();
        }
        Ok(answer)
    })
}

/// `realtime`: visitors in the last 5 and 30 minutes, events per minute,
/// and what is on now.
pub fn realtime(
    conn: &mut Connection,
    data: &Path,
    environment_id: Uuid,
    now: OffsetDateTime,
) -> Result<Value, Failed> {
    if crate::rollup::usable(conn, environment_id)? {
        return crate::rollup::realtime(conn, environment_id, now);
    }
    let thirty_span = Span::of(&Range::Last { last: "30m".into() }, now)?;
    let ask = |conn: &mut Connection,
               last: &str,
               metrics: &[&str],
               dims: &[&str],
               interval: Option<Interval>,
               filters: Vec<Filter>| {
        let q = Query {
            environment_id,
            time_zone: "UTC".into(),
            range: Range::Last { last: last.into() },
            compare: Compare::None,
            metrics: metrics.iter().map(|m| (*m).to_owned()).collect(),
            dimensions: dims.iter().map(|d| (*d).to_owned()).collect(),
            interval,
            filters,
            order_by: vec![],
            limit: Some(10),
        };
        let mut plan = Plan::new(q, now)?;
        if plan.span == thirty_span {
            plan.base = Some(BASE);
        }
        run(conn, data, &plan)
    };
    with_base(conn, data, (environment_id, "UTC", thirty_span, &Vec::new()), |conn| {
        // The last 5 minutes are part of the 30.
        let since =
            (now - Duration::minutes(5)).format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
        let five: i64 = conn
            .query_row(
                &format!("SELECT count(DISTINCT visitor_id) FROM {BASE} WHERE \"at\" >= ?::TIMESTAMPTZ"),
                [since],
                |r| r.get(0),
            )
            .map_err(crate::journeys::db_err)?;
        let thirty = ask(conn, "30m", &["visitors", "pageviews", "events"], &[], Some(Interval::Minute), vec![])?;
        let pages = ask(
            conn,
            "30m",
            &["visitors", "pageviews"],
            &["path"],
            None,
            vec![Filter { field: "name".into(), op: "eq".into(), value: json!("pageview") }],
        )?;
        let sources = ask(conn, "30m", &["visitors"], &["referrer_source"], None, vec![])?;
        let countries = ask(conn, "30m", &["visitors"], &["country"], None, vec![])?;
        let events = ask(
            conn,
            "30m",
            &["events", "visitors"],
            &["goal"],
            None,
            vec![Filter { field: "goal".into(), op: "is_set".into(), value: Value::Null }],
        )?;
        Ok(json!({
            "visitors_5m": five,
            "visitors_30m": thirty["totals"]["visitors"],
            "per_minute": thirty["series"],
            "pages": pages["rows"],
            "sources": sources["rows"],
            "countries": countries["rows"],
            "events": events["rows"],
            "estimated": false,
            "data_until": thirty["data_until"],
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(q: Value) -> Result<Plan, Invalid> {
        let mut q = q;
        q["environment_id"] = json!(Uuid::nil());
        Plan::new(serde_json::from_value(q).unwrap(), time::macros::datetime!(2026-12-15 12:00 UTC))
    }

    #[test]
    fn checks_every_name_and_value() {
        assert!(plan(json!({ "range": { "last": "7d" }, "metrics": ["visitors", "conversion_rate:signup", "sum:prop:amount"] })).is_ok());
        for bad in [
            json!({ "range": { "last": "7d" }, "metrics": ["visitors; DROP"] }),
            json!({ "range": { "last": "7d" }, "metrics": ["visitors"], "dimensions": ["path\" --"] }),
            json!({ "range": { "last": "7d" }, "metrics": ["visitors"], "dimensions": ["prop:Bad Key"] }),
            json!({ "range": { "last": "7d" }, "metrics": ["visitors"], "dimensions": ["user_id"] }),
            json!({ "range": { "last": "7d" }, "metrics": ["visitors"], "filters": [{ "field": "path", "op": "like", "value": "/" }] }),
            json!({ "range": { "last": "7d" }, "metrics": ["visitors"], "filters": [{ "field": "path", "op": "in", "value": "/" }] }),
            json!({ "range": { "last": "7d" }, "metrics": ["visitors"], "time_zone": "Europe/Berlin'; --" }),
            json!({ "range": { "from": "2026-12-15", "to": "2026-12-01" }, "metrics": ["visitors"] }),
            json!({ "range": { "last": "2y" }, "metrics": ["visitors"] }),
            json!({ "range": { "last": "7d" }, "metrics": ["visitors"], "order_by": [{ "metric": "pageviews" }] }),
        ] {
            assert!(plan(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn periods_and_comparisons() {
        let p = plan(json!({ "range": { "from": "2026-12-01", "to": "2026-12-15" }, "metrics": ["visitors"], "compare": "previous_period" })).unwrap();
        let d = |s: &str| Date::parse(s, DATE).unwrap();
        assert_eq!(p.span, Span::Days { from: d("2026-12-01"), to: d("2026-12-16") });
        assert_eq!(p.compared, Some(Span::Days { from: d("2026-11-16"), to: d("2026-12-01") }));
        let y = Span::Days { from: d("2026-12-01"), to: d("2026-12-16") }.compared(Compare::PreviousYear);
        assert_eq!(y, Some(Span::Days { from: d("2025-12-01"), to: d("2025-12-16") }));
    }

    /// Runs real SQL over flushed and staged events.
    #[tokio::test]
    async fn answers_from_parquet_and_staging_together() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let map = std::collections::HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.path().to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
        ]);
        let cfg = crate::config::Config::from(|k| map.get(k).cloned()).unwrap();
        let (w, handle, reader) = crate::store::start(cfg).unwrap();
        let env = Uuid::now_v7();
        let ev = |at: &str, name: &str, visitor: &str, path: Option<&str>, extra: Value| {
            let mut j = json!({ "environment_id": env, "at": at, "name": name, "visitor": visitor, "path": path, "utm_source": "news" });
            if let (Value::Object(o), Value::Object(e)) = (&mut j, extra) {
                o.extend(e);
            }
            let e: crate::event::Incoming = serde_json::from_value(j).unwrap();
            let at = crate::event::check(&e).unwrap();
            (e, at)
        };
        let send = |job_events: Vec<(crate::event::Incoming, i64)>| {
            let w = w.clone();
            async move {
                let (tx, rx) = tokio::sync::oneshot::channel();
                assert!(w.send(crate::store::Job::Append(job_events, 0, tx)).is_ok());
                rx.await.unwrap().unwrap()
            }
        };
        // Visitor a: two pages in one session (not a bounce), then a signup.
        // Visitor b: one page (a bounce). Visitor c, the day before: one page.
        send(vec![
            ev("2026-12-14T09:00:00Z", "pageview", "c", Some("/"), json!({})),
            ev("2026-12-15T10:00:00Z", "pageview", "a", Some("/"), json!({})),
            ev("2026-12-15T10:01:00Z", "pageview", "a", Some("/pricing"), json!({})),
        ])
        .await;
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(w.send(crate::store::Job::Flush(tx)).is_ok());
        assert_eq!(rx.await.unwrap(), Ok(3));
        send(vec![
            ev("2026-12-15T10:02:00Z", "signup", "a", None, json!({ "props": { "plan": "pro", "seats": 3 } })),
            ev("2026-12-15T11:00:00Z", "pageview", "b", Some("/blog/x"), json!({ "utm_source": "ads" })),
        ])
        .await;

        let now = time::macros::datetime!(2026-12-15 12:00 UTC);
        let mut conn = reader;
        let ask = |conn: &mut Connection, q: Value| {
            let mut q = q;
            q["environment_id"] = json!(env);
            let plan = Plan::new(serde_json::from_value(q).unwrap(), now).unwrap();
            run(conn, dir.path(), &plan).unwrap()
        };
        let a = ask(
            &mut conn,
            json!({
                "range": { "from": "2026-12-15", "to": "2026-12-15" }, "compare": "previous_period", "interval": "hour",
                "metrics": ["visitors", "sessions", "pageviews", "bounce_rate", "events:signup", "conversion_rate:signup", "sum:prop:seats"],
                "dimensions": ["path"], "filters": [{ "field": "name", "op": "eq", "value": "pageview" }]
            }),
        );
        assert_eq!(a["data_until"], "2026-12-15T11:00:00Z", "{a}");
        let t = &a["totals"];
        assert_eq!(
            (t["visitors"].clone(), t["sessions"].clone(), t["pageviews"].clone()),
            (json!(2), json!(2), json!(3)),
            "{a}"
        );
        assert_eq!(t["bounce_rate"], json!(0.5));
        assert_eq!(t["events:signup"], json!(0), "filtered to page views");
        assert_eq!(
            a["rows"][0],
            json!({ "path": "/", "visitors": 1, "sessions": 1, "pageviews": 1, "bounce_rate": 0,
            "events:signup": 0, "conversion_rate:signup": 0, "sum:prop:seats": null }),
            "{a}"
        );
        assert_eq!(a["series"].as_array().unwrap().len(), 2, "hours 10 and 11");
        assert_eq!(a["compare"]["totals"]["visitors"], json!(1), "visitor c the day before");

        let b = ask(
            &mut conn,
            json!({
                "range": { "last": "24h" }, "time_zone": "Asia/Jakarta",
                "metrics": ["conversions:signup", "conversion_rate:signup", "sum:prop:seats", "events"],
                "dimensions": ["prop:plan", "entry_page"], "filters": [{ "field": "utm_source", "op": "in", "value": ["news"] }]
            }),
        );
        assert_eq!(b["totals"]["conversions:signup"], json!(1), "{b}");
        assert_eq!(b["totals"]["conversion_rate:signup"], json!(1), "c is older than 24 h, b came from ads");
        assert_eq!(b["totals"]["sum:prop:seats"], json!(3));
        let pro = b["rows"].as_array().unwrap().iter().find(|r| r["prop:plan"] == "pro").unwrap();
        assert_eq!(pro["entry_page"], "/", "{b}");

        let r = realtime(&mut conn, dir.path(), env, time::macros::datetime!(2026-12-15 11:10 UTC)).unwrap();
        assert_eq!((r["visitors_5m"].clone(), r["visitors_30m"].clone()), (json!(0), json!(1)), "{r}");
        assert_eq!(r["pages"][0]["path"], "/blog/x");
        let o = overview(
            &mut conn,
            dir.path(),
            serde_json::from_value(json!({ "environment_id": env, "range": { "last": "7d" } })).unwrap(),
            now,
        )
        .unwrap();
        assert_eq!(o["totals"]["visitors"], json!(3), "{o}");
        assert_eq!(o["events"][0]["goal"], "signup");
        assert_eq!(o["entry_pages"][0]["entry_page"], "/");
        drop(w);
        handle.join().unwrap();
    }

    #[test]
    fn file_names_and_flushes() {
        assert_eq!(
            flush_of("part-local-01a27a0ad8b677278b974d4c1a1b75c0-0.parquet"),
            Some("01a27a0ad8b677278b974d4c1a1b75c0")
        );
        assert_eq!(
            flush_of("part-eu-1-01a27a0ad8b677278b974d4c1a1b75c0-12.parquet"),
            Some("01a27a0ad8b677278b974d4c1a1b75c0")
        );
        assert_eq!(flush_of("part-local-deadbeef-0.parquet"), None);
        assert_eq!(flush_of("notes.txt"), None);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod base_tests {
    use super::*;
    use crate::store::{Job, start};

    /// The overview's groupings read from the base rows answer what the plain queries do.
    #[tokio::test]
    async fn overview_from_the_base_rows_matches_the_plain_queries() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let map = std::collections::HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.path().to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
        ]);
        let (w, handle, reader) = start(crate::config::Config::from(|k| map.get(k).cloned()).unwrap()).unwrap();
        let env = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let paths = ["/", "/pricing", "/blog/a", "/docs"];
        for b in 0..4_usize {
            let events: Vec<_> = (0..300_usize)
                .map(|i| {
                    let n = b * 300 + i;
                    let at = now - Duration::minutes(i64::try_from(n * 37 % (3 * 24 * 60)).unwrap());
                    let name = ["pageview", "pageview", "pageview", "signup"][n % 4];
                    let e: crate::event::Incoming = serde_json::from_value(json!({
                        "environment_id": env,
                        "at": at.format(&time::format_description::well_known::Rfc3339).unwrap(),
                        "name": name,
                        "visitor": format!("{:016x}", n % 97), "path": paths[n % 4],
                        "referrer": if n % 3 == 0 { json!("https://news.example/x") } else { json!(null) },
                        "utm_campaign": if n % 5 == 0 { json!("winter") } else { json!(null) },
                        "weight": 1,
                    }))
                    .unwrap();
                    let at = crate::event::check(&e).unwrap();
                    (e, at)
                })
                .collect();
            let (tx, rx) = tokio::sync::oneshot::channel();
            assert!(w.send(Job::Append(events, 0, tx)).is_ok());
            rx.await.unwrap().unwrap();
            if b == 1 {
                w.ask(Job::Flush).await.unwrap().unwrap();
            }
        }
        let mut conn = reader.try_clone().unwrap();
        for (range, filters) in [
            (json!({"last": "7d"}), json!([])),
            (json!({"last": "24h"}), json!([{"field": "path", "op": "neq", "value": "/docs"}])),
        ] {
            let o: Overview = serde_json::from_value(json!({
                "environment_id": env, "range": range, "time_zone": "Asia/Jakarta", "filters": filters,
                "exact": true
            }))
            .unwrap();
            let got = overview(&mut conn, Path::new(dir.path()), o, now).unwrap();
            let plain = |metrics: &[&str], dims: &[&str], extra: Option<Value>, top: bool| {
                let mut f: Vec<Value> = serde_json::from_value(filters.clone()).unwrap();
                f.extend(extra);
                let q: Query = serde_json::from_value(json!({
                    "environment_id": env, "range": range, "time_zone": "Asia/Jakarta", "metrics": metrics,
                    "dimensions": dims, "filters": f, "limit": 10,
                    "interval": if top { Value::Null } else if range["last"] == "24h" { json!("hour") } else { json!("day") }
                }))
                .unwrap();
                run(&mut reader.try_clone().unwrap(), dir.path(), &Plan::new(q, now).unwrap()).unwrap()
            };
            let main = plain(
                &["visitors", "sessions", "pageviews", "views_per_session", "bounce_rate", "session_seconds"],
                &[],
                None,
                false,
            );
            assert_eq!(got["totals"], main["totals"]);
            assert_eq!(got["series"], main["series"]);
            assert!(got["totals"]["visitors"].as_i64().unwrap() > 0, "{got}");
            let pv = json!({"field": "name", "op": "eq", "value": "pageview"});
            for (key, metrics, dim, extra) in [
                ("pages", &["visitors", "pageviews"][..], "path", Some(pv.clone())),
                ("entry_pages", &["sessions", "bounce_rate"][..], "entry_page", Some(pv.clone())),
                ("sources", &["visitors", "sessions"][..], "referrer_source", None),
                ("campaigns", &["visitors"][..], "utm_campaign", None),
                ("events", &["events", "visitors"][..], "goal", Some(json!({"field": "goal", "op": "is_set"}))),
            ] {
                assert_eq!(got[key], plain(metrics, &[dim], extra, true)["rows"], "{key}");
            }
        }
        // Realtime: the last 5 minutes come from the same rows.
        let r = realtime(&mut conn, dir.path(), env, now).unwrap();
        assert!(r["visitors_30m"].as_i64().unwrap() >= r["visitors_5m"].as_i64().unwrap());
        let tables: i64 = conn
            .query_row("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'base_rows'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tables, 0, "the base rows are dropped");
        drop(w);
        handle.join().unwrap();
    }
}
