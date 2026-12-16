//! Funnels, retention and paths (contract/insights.md "Answers"), over the
//! same events as the general query (`query::prefix`), in one snapshot.

use std::path::Path;

use duckdb::Connection;
use duckdb::types::Value as Db;
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::query::{
    Dim, Failed, Filter, Filters, Invalid, Range, Span, Sql, checked_filters, emit_filter, files, prefix, time_zone_ok,
};

fn invalid<T>(why: impl Into<String>) -> Result<T, Failed> {
    Err(Failed::Invalid(Invalid(why.into())))
}

fn utc() -> String {
    "UTC".into()
}

/// A step: an event by name, or a page view of a path (`/blog/*`: a
/// prefix), with property filters.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub event: Option<String>,
    pub page: Option<String>,
    #[serde(default)]
    pub filters: Vec<Filter>,
}

pub(crate) struct CheckedStep {
    event: Option<String>,
    page: Option<String>,
    filters: Filters,
}

fn name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 40
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

impl Step {
    pub(crate) fn check(self) -> Result<CheckedStep, Failed> {
        match (&self.event, &self.page) {
            (Some(e), None) if name_ok(e) => {}
            (None, Some(p)) if p.starts_with('/') && p.len() <= 200 && !p.chars().any(char::is_control) => {}
            _ => return invalid("a step names an `event` (^[a-z][a-z0-9_]{0,39}$) or a `page` (starting with /)"),
        }
        Ok(CheckedStep { event: self.event, page: self.page, filters: checked_filters(self.filters)? })
    }
}

impl CheckedStep {
    /// The condition an event meets to be this step.
    pub(crate) fn emit(&self, sql: &mut Sql) {
        sql.s("(");
        match (&self.event, &self.page) {
            (Some(e), _) => {
                sql.s("name = ").text_param(e);
            }
            (_, Some(p)) => match p.strip_suffix('*') {
                Some(prefix) => {
                    sql.s("name = 'pageview' AND starts_with(path, ").text_param(prefix).s(")");
                }
                None => {
                    sql.s("name = 'pageview' AND path = ").text_param(p);
                }
            },
            _ => {
                sql.s("false");
            }
        }
        for (dim, op, value) in &self.filters {
            sql.s(" AND ");
            emit_filter(sql, dim, op, value);
        }
        sql.s(")");
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum By {
    #[default]
    Visitor,
    User,
}

impl By {
    fn column(self) -> &'static str {
        match self {
            Self::Visitor => "visitor_id",
            Self::User => "user_id",
        }
    }
}

/// Reads in one snapshot (see `query::run`): `f` gets the newest committed flush.
pub(crate) fn snapshot<T>(
    conn: &mut Connection,
    f: impl FnOnce(&Connection, Option<&str>) -> Result<T, Failed>,
) -> Result<T, Failed> {
    let tx = conn.transaction().map_err(crate::journeys::db_err)?;
    let newest: Option<String> =
        tx.query_row("SELECT max(id) FROM flushes", [], |r| r.get(0)).map_err(crate::journeys::db_err)?;
    let out = f(&tx, newest.as_deref())?;
    tx.commit().map_err(crate::journeys::db_err)?;
    Ok(out)
}

/// A DuckDB error as an answer: an interrupted query (the time limit) is `TooLong`.
pub(crate) fn db_err(e: duckdb::Error) -> Failed {
    let text = e.to_string();
    if text.contains("INTERRUPT") || text.contains("nterrupted") { Failed::TooLong } else { Failed::Internal(text) }
}

/// Rows of a statement as JSON values (text, numbers, nulls).
pub(crate) fn rows(conn: &Connection, sql: &Sql, columns: usize) -> Result<Vec<Vec<Value>>, Failed> {
    let mut stmt = conn.prepare(&sql.text).map_err(db_err)?;
    let mut rows = stmt.query(duckdb::params_from_iter(sql.params.iter())).map_err(db_err)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().map_err(db_err)? {
        let mut values = Vec::with_capacity(columns);
        for i in 0..columns {
            let v: Db = row.get(i).map_err(db_err)?;
            values.push(match v {
                Db::Null => Value::Null,
                Db::Text(t) => Value::String(t),
                Db::Boolean(b) => Value::Bool(b),
                Db::TinyInt(n) => json!(n),
                Db::SmallInt(n) => json!(n),
                Db::Int(n) => json!(n),
                Db::BigInt(n) => json!(n),
                Db::UTinyInt(n) => json!(n),
                Db::USmallInt(n) => json!(n),
                Db::UInt(n) => json!(n),
                Db::UBigInt(n) => json!(n),
                Db::HugeInt(n) => json!(i64::try_from(n).unwrap_or(i64::MAX)),
                Db::Float(n) => crate::query::number(f64::from(n)),
                Db::Double(n) => crate::query::number(n),
                other => Value::String(format!("{other:?}")),
            });
        }
        out.push(values);
    }
    Ok(out)
}

/// What every journey shares: environment, time zone, range, filters.
struct Scope {
    environment_id: Uuid,
    time_zone: String,
    range: Range,
    filters: Vec<Filter>,
}

struct CheckedScope {
    environment_id: Uuid,
    time_zone: String,
    span: Span,
    filters: Filters,
}

fn scope(s: Scope, now: OffsetDateTime) -> Result<CheckedScope, Failed> {
    if !time_zone_ok(&s.time_zone) {
        return invalid("time_zone: an IANA name such as Europe/Berlin");
    }
    Ok(CheckedScope {
        environment_id: s.environment_id,
        time_zone: s.time_zone,
        span: Span::of(&s.range, now)?,
        filters: checked_filters(s.filters)?,
    })
}

impl CheckedScope {
    fn prefix(&self, sql: &mut Sql, data: &Path, newest: Option<&str>) {
        let files = files(data, self.environment_id, self.span, newest);
        prefix(sql, self.environment_id, &self.time_zone, &self.filters, self.span, &files, false);
    }
}

// ---------------------------------------------------------------- funnels

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Order {
    /// Each step after the one before; other events may come between.
    #[default]
    Ordered,
    /// Each step the actor's very next event after the one before.
    Strict,
    /// Every step after the first, in any order.
    Any,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Funnel {
    pub environment_id: Uuid,
    #[serde(default = "utc")]
    pub time_zone: String,
    pub range: Range,
    #[serde(default)]
    pub filters: Vec<Filter>,
    pub steps: Vec<Step>,
    /// From the first step: `30m`, `24h`, `7d` (1 minute to 90 days).
    #[serde(default = "day")]
    pub window: String,
    #[serde(default)]
    pub by: By,
    #[serde(default)]
    pub order: Order,
    pub breakdown: Option<String>,
}

fn day() -> String {
    "1d".into()
}

fn window_seconds(w: &str) -> Result<i64, Failed> {
    let split = w.find(|c: char| !c.is_ascii_digit()).unwrap_or(w.len());
    let (n, unit) = w.split_at(split);
    let n: i64 = n.parse().unwrap_or(0);
    let secs = match unit {
        "m" => n * 60,
        "h" => n * 3600,
        "d" => n * 86_400,
        _ => 0,
    };
    if (60..=90 * 86_400).contains(&secs) { Ok(secs) } else { invalid("window: 1m to 90d, such as 30m, 24h, 7d") }
}

fn funnel_sql(sc: &CheckedScope, data: &Path, newest: Option<&str>, f: &CheckedFunnel, breakdown: Option<&Dim>) -> Sql {
    let mut sql = Sql::default();
    sc.prefix(&mut sql, data, newest);
    let actor = f.by.column();
    sql.s(", r AS (SELECT \"").s(actor).s("\" AS actor, \"at\", row_number() OVER (PARTITION BY \"").s(actor);
    sql.s("\" ORDER BY \"at\") AS rn, ");
    match breakdown {
        Some(d) => d.emit(&mut sql),
        None => {
            sql.s("NULL::VARCHAR");
        }
    }
    sql.s(" AS b");
    for (i, step) in f.steps.iter().enumerate() {
        sql.s(", coalesce(");
        step.emit(&mut sql);
        sql.s(&format!(", false) AS c{i}"));
    }
    sql.s(" FROM f WHERE \"").s(actor).s("\" IS NOT NULL AND name NOT IN ('engagement', 'vitals'))");
    // s0: each actor's first occurrence of step 0.
    sql.s(", s0 AS (SELECT actor, arg_min(b, \"at\") AS b, min(\"at\") AS t0, arg_min(rn, \"at\") AS rn0 FROM r WHERE c0 GROUP BY actor)");
    for i in 1..f.steps.len() {
        let prev = i - 1;
        sql.s(&format!(", s{i} AS (SELECT s.*, min(r.\"at\") AS t{i}, arg_min(r.rn, r.\"at\") AS rn{i} FROM s{prev} s JOIN r ON r.actor = s.actor AND r.c{i}"));
        sql.s(" AND r.\"at\" <= s.t0 + to_seconds(").p(Db::BigInt(f.window)).s(")");
        match f.order {
            Order::Ordered => sql.s(&format!(" AND r.rn > s.rn{prev}")),
            Order::Strict => sql.s(&format!(" AND r.rn = s.rn{prev} + 1")),
            Order::Any => sql.s(" AND r.rn <> s.rn0 AND r.\"at\" >= s.t0"),
        };
        sql.s(" GROUP BY ALL)");
    }
    sql.s(" SELECT b, 0 AS step, count(*) AS actors, NULL::DOUBLE AS median_s FROM s0 GROUP BY ALL");
    for i in 1..f.steps.len() {
        let gap = if f.order == Order::Any { "t0".to_owned() } else { format!("t{}", i - 1) };
        sql.s(&format!(
            " UNION ALL SELECT b, {i} AS step, count(*) AS actors, median(epoch(t{i}) - epoch({gap}))::DOUBLE AS median_s FROM s{i} GROUP BY ALL"
        ));
    }
    sql.s(" ORDER BY step, actors DESC");
    sql
}

struct CheckedFunnel {
    steps: Vec<CheckedStep>,
    window: i64,
    by: By,
    order: Order,
}

/// `[{ step, actors, conversion, conversion_from_previous, median_seconds }]`
/// of rows `(b, step, actors, median)` with one value of `b`.
fn funnel_steps(rows: &[&Vec<Value>], n: usize) -> Vec<Value> {
    let mut counts = vec![0_i64; n];
    let mut medians = vec![Value::Null; n];
    for r in rows {
        let step = r[1].as_u64().and_then(|s| usize::try_from(s).ok()).unwrap_or(n);
        if step < n {
            counts[step] = r[2].as_i64().unwrap_or(0);
            medians[step] = r[3].clone();
        }
    }
    let rate = |a: i64, b: i64| if b == 0 { json!(0) } else { crate::query::number(a as f64 / b as f64) };
    (0..n)
        .map(|i| {
            json!({
                "step": i,
                "actors": counts[i],
                "conversion": rate(counts[i], counts[0]),
                "conversion_from_previous": if i == 0 { json!(1) } else { rate(counts[i], counts[i - 1]) },
                "median_seconds": medians[i],
            })
        })
        .collect()
}

pub fn funnel(conn: &mut Connection, data: &Path, q: Funnel, now: OffsetDateTime) -> Result<Value, Failed> {
    if !(2..=8).contains(&q.steps.len()) {
        return invalid("steps: 2 to 8");
    }
    let breakdown = q.breakdown.as_deref().map(Dim::parse).transpose()?;
    let f = CheckedFunnel {
        steps: q.steps.into_iter().map(Step::check).collect::<Result<_, _>>()?,
        window: window_seconds(&q.window)?,
        by: q.by,
        order: q.order,
    };
    let sc = scope(
        Scope { environment_id: q.environment_id, time_zone: q.time_zone, range: q.range, filters: q.filters },
        now,
    )?;
    let n = f.steps.len();
    snapshot(conn, |tx, newest| {
        let all = rows(tx, &funnel_sql(&sc, data, newest, &f, None), 4)?;
        let mut answer = json!({ "steps": funnel_steps(&all.iter().collect::<Vec<_>>(), n), "estimated": false });
        if let Some(dim) = &breakdown {
            let split = rows(tx, &funnel_sql(&sc, data, newest, &f, Some(dim)), 4)?;
            // The 10 values with the most actors at the first step.
            let mut firsts: Vec<(Value, i64)> =
                split.iter().filter(|r| r[1] == json!(0)).map(|r| (r[0].clone(), r[2].as_i64().unwrap_or(0))).collect();
            firsts.sort_by_key(|a| std::cmp::Reverse(a.1));
            answer["breakdown"] = firsts
                .into_iter()
                .take(10)
                .map(|(value, _)| {
                    let mine: Vec<&Vec<Value>> = split.iter().filter(|r| r[0] == value).collect();
                    json!({ "value": value, "steps": funnel_steps(&mine, n) })
                })
                .collect();
        }
        Ok(answer)
    })
}

// ---------------------------------------------------------------- retention

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Day,
    #[default]
    Week,
    Month,
}

impl Period {
    fn unit(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    pub environment_id: Uuid,
    #[serde(default = "utc")]
    pub time_zone: String,
    pub range: Range,
    #[serde(default)]
    pub filters: Vec<Filter>,
    /// The cohort's first event; `signup` by default.
    pub start: Option<Step>,
    /// What counts as coming back; any event or page view by default.
    #[serde(rename = "return")]
    pub return_step: Option<Step>,
    #[serde(default)]
    pub period: Period,
    #[serde(default = "user")]
    pub by: By,
}

fn user() -> By {
    By::User
}

pub fn retention(conn: &mut Connection, data: &Path, q: Retention, now: OffsetDateTime) -> Result<Value, Failed> {
    let start = q.start.unwrap_or(Step { event: Some("signup".into()), page: None, filters: vec![] }).check()?;
    let back = q.return_step.map(Step::check).transpose()?;
    let sc = scope(
        Scope { environment_id: q.environment_id, time_zone: q.time_zone, range: q.range, filters: q.filters },
        now,
    )?;
    let actor = q.by.column();
    let unit = q.period.unit();
    snapshot(conn, |tx, newest| {
        let mut sql = Sql::default();
        sc.prefix(&mut sql, data, newest);
        sql.s(", r AS (SELECT \"").s(actor).s("\" AS actor, local, coalesce(");
        start.emit(&mut sql);
        sql.s(", false) AS cs, ");
        match &back {
            Some(step) => {
                sql.s("coalesce(");
                step.emit(&mut sql);
                sql.s(", false)");
            }
            None => {
                sql.s("name NOT IN ('engagement', 'vitals')");
            }
        }
        sql.s(" AS cr FROM f WHERE \"").s(actor).s("\" IS NOT NULL)");
        sql.s(&format!(", first AS (SELECT actor, date_trunc('{unit}', min(local) FILTER (WHERE cs)) AS cohort FROM r GROUP BY actor HAVING cohort IS NOT NULL)"));
        sql.s(&format!(", act AS (SELECT DISTINCT actor, date_trunc('{unit}', local) AS p FROM r WHERE cr)"));
        sql.s(", sizes AS (SELECT cohort, count(*) AS size FROM first GROUP BY cohort)");
        sql.s(&format!(
            " SELECT strftime(c.cohort, '%Y-%m-%d'), s.size, datediff('{unit}', c.cohort, a.p) AS k, count(DISTINCT c.actor) \
             FROM first c JOIN act a ON a.actor = c.actor AND a.p >= c.cohort JOIN sizes s ON s.cohort = c.cohort \
             GROUP BY ALL ORDER BY 1, 3"
        ));
        let found = rows(tx, &sql, 4)?;
        let mut cohorts: Vec<Value> = Vec::new();
        for r in found {
            if cohorts.last().is_none_or(|c| c["cohort"] != r[0]) {
                cohorts.push(json!({ "cohort": r[0], "size": r[1], "returned": [] }));
            }
            let k = r[2].as_u64().and_then(|k| usize::try_from(k).ok()).unwrap_or(0);
            if let Some(list) = cohorts.last_mut().and_then(|c| c["returned"].as_array_mut()) {
                while list.len() < k {
                    list.push(json!(0));
                }
                list.push(r[3].clone());
            }
        }
        Ok(json!({ "period": unit, "by": actor, "cohorts": cohorts, "estimated": false }))
    })
}

// ---------------------------------------------------------------- paths

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    #[default]
    Next,
    Previous,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Paths {
    pub environment_id: Uuid,
    #[serde(default = "utc")]
    pub time_zone: String,
    pub range: Range,
    #[serde(default)]
    pub filters: Vec<Filter>,
    pub from: Step,
    #[serde(default)]
    pub direction: Direction,
    #[serde(default = "three")]
    pub steps: u8,
}

fn three() -> u8 {
    3
}

/// `/pricing` → `{ page }`, `#signup` → `{ event }`.
fn node(v: &Value) -> Value {
    match v.as_str() {
        Some(s) => match s.strip_prefix('#') {
            Some(e) => json!({ "event": e }),
            None => json!({ "page": s }),
        },
        None => Value::Null,
    }
}

pub fn paths(conn: &mut Connection, data: &Path, q: Paths, now: OffsetDateTime) -> Result<Value, Failed> {
    if !(1..=5).contains(&q.steps) {
        return invalid("steps: 1 to 5");
    }
    let from = q.from.check()?;
    if !from.filters.is_empty() {
        return invalid("from: no filters (paths follow events, not their properties)");
    }
    let sc = scope(
        Scope { environment_id: q.environment_id, time_zone: q.time_zone, range: q.range, filters: q.filters },
        now,
    )?;
    let dir: i64 = if q.direction == Direction::Next { 1 } else { -1 };
    snapshot(conn, |tx, newest| {
        let mut sql = Sql::default();
        sc.prefix(&mut sql, data, newest);
        // One step per page view or event; repeats in a row are one step.
        sql.s(
            ", seq0 AS (SELECT session_id, \"at\", CASE WHEN name = 'pageview' THEN path ELSE '#' || name END AS step \
             FROM f WHERE session_id IS NOT NULL AND name NOT IN ('engagement', 'vitals') AND (name <> 'pageview' OR path IS NOT NULL)), \
             seq1 AS (SELECT *, lag(step) OVER (PARTITION BY session_id ORDER BY \"at\") AS prev FROM seq0), \
             seq AS (SELECT session_id, step, row_number() OVER (PARTITION BY session_id ORDER BY \"at\") AS rn FROM seq1 WHERE prev IS DISTINCT FROM step), \
             start AS (SELECT session_id, min(rn) AS rn FROM seq WHERE ",
        );
        match (&from.event, &from.page) {
            (Some(e), _) => {
                sql.s("step = ").text_param(&format!("#{e}"));
            }
            (_, Some(p)) => match p.strip_suffix('*') {
                Some(prefix) => {
                    sql.s("starts_with(step, ").text_param(prefix).s(") AND NOT starts_with(step, '#')");
                }
                None => {
                    sql.s("step = ").text_param(p);
                }
            },
            _ => {
                sql.s("false");
            }
        }
        sql.s(" GROUP BY session_id), edges AS (SELECT t.k, a.step AS source, b.step AS target, count(*) AS sessions \
               FROM start s CROSS JOIN range(1, ")
            .p(Db::BigInt(i64::from(q.steps) + 1))
            .s(") t(k) JOIN seq a ON a.session_id = s.session_id AND a.rn = s.rn + (t.k - 1) * ")
            .p(Db::BigInt(dir))
            .s(" JOIN seq b ON b.session_id = s.session_id AND b.rn = s.rn + t.k * ")
            .p(Db::BigInt(dir))
            .s(" GROUP BY t.k, a.step, b.step QUALIFY row_number() OVER (PARTITION BY t.k ORDER BY count(*) DESC, a.step, b.step) <= 10) \
               SELECT k, source, target, sessions, NULL FROM edges \
               UNION ALL SELECT 0, NULL, NULL, NULL, (SELECT count(*) FROM start) ORDER BY 1, 4 DESC, 2, 3");
        let found = rows(tx, &sql, 5)?;
        let sessions = found.iter().find(|r| r[0] == json!(0)).map_or(json!(0), |r| r[4].clone());
        let edges: Vec<Value> = found
            .iter()
            .filter(|r| r[0] != json!(0))
            .map(|r| json!({ "step": r[0], "from": node(&r[1]), "to": node(&r[2]), "sessions": r[3] }))
            .collect();
        Ok(
            json!({ "sessions": sessions, "direction": if dir == 1 { "next" } else { "previous" }, "edges": edges, "estimated": false }),
        )
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn funnels_retention_and_paths() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let map = std::collections::HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.path().to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
        ]);
        let cfg = crate::config::Config::from(|k| map.get(k).cloned()).unwrap();
        let (w, handle, mut conn) = crate::store::start(cfg).unwrap();
        let env = Uuid::now_v7();
        let raw = [
            // a: / → /pricing → signup (news), as user u1, who comes back a week later.
            json!({ "at": "2026-12-01T10:00:00Z", "name": "pageview", "visitor": "a", "path": "/", "utm_source": "news" }),
            json!({ "at": "2026-12-01T10:01:00Z", "name": "pageview", "visitor": "a", "path": "/pricing", "utm_source": "news" }),
            json!({ "at": "2026-12-01T10:02:00Z", "name": "signup", "visitor": "a", "user_id": "u1", "utm_source": "news" }),
            json!({ "at": "2026-12-09T09:00:00Z", "name": "pageview", "visitor": "a2", "user_id": "u1", "path": "/app" }),
            // b: / → signup (ads), as user u2.
            json!({ "at": "2026-12-02T10:00:00Z", "name": "pageview", "visitor": "b", "path": "/", "utm_source": "ads" }),
            json!({ "at": "2026-12-02T10:05:00Z", "name": "signup", "visitor": "b", "user_id": "u2", "utm_source": "ads" }),
            // c: /pricing only.
            json!({ "at": "2026-12-03T10:00:00Z", "name": "pageview", "visitor": "c", "path": "/pricing" }),
        ];
        let events: Vec<_> = raw
            .iter()
            .map(|j| {
                let mut j = j.clone();
                j["environment_id"] = json!(env);
                let e: crate::event::Incoming = serde_json::from_value(j).unwrap();
                let at = crate::event::check(&e).unwrap();
                (e, at)
            })
            .collect();
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(w.send(crate::store::Job::Append(events, 0, tx)).is_ok());
        assert_eq!(rx.await.unwrap(), Ok(7));
        let now = time::macros::datetime!(2026-12-15 12:00 UTC);
        let range = json!({ "from": "2026-12-01", "to": "2026-12-14" });
        let actors = |a: &Value| {
            a["steps"].as_array().unwrap().iter().map(|s| s["actors"].as_i64().unwrap()).collect::<Vec<_>>()
        };

        let steps = json!([{ "page": "/" }, { "page": "/pric*" }, { "event": "signup" }]);
        for order in ["ordered", "strict", "any"] {
            let q = json!({ "environment_id": env, "range": range, "steps": steps, "order": order, "breakdown": "utm_source" });
            let a = funnel(&mut conn, dir.path(), serde_json::from_value(q).unwrap(), now).unwrap();
            assert_eq!(actors(&a), vec![2, 1, 1], "{order}: {a}");
            assert_eq!(a["steps"][1]["conversion"], json!(0.5));
            assert_eq!(a["breakdown"].as_array().unwrap().len(), 2, "{a}");
            if order == "ordered" {
                assert_eq!(a["steps"][2]["median_seconds"], json!(60), "{a}");
            }
        }
        // Signup before the pricing page: not in order, but in any order.
        let backwards = json!([{ "page": "/" }, { "event": "signup" }, { "page": "/pricing" }]);
        let q = |order: &str| {
            serde_json::from_value(json!({ "environment_id": env, "range": range, "steps": backwards, "order": order }))
                .unwrap()
        };
        assert_eq!(actors(&funnel(&mut conn, dir.path(), q("ordered"), now).unwrap()), vec![2, 2, 0]);
        assert_eq!(actors(&funnel(&mut conn, dir.path(), q("any"), now).unwrap()), vec![2, 2, 1]);
        // A window shorter than a's two minutes from / to signup.
        let q = json!({ "environment_id": env, "range": range, "steps": steps, "window": "1m" });
        assert_eq!(
            actors(&funnel(&mut conn, dir.path(), serde_json::from_value(q).unwrap(), now).unwrap()),
            vec![2, 1, 0]
        );

        let q = json!({ "environment_id": env, "range": range, "period": "week" });
        let r = retention(&mut conn, dir.path(), serde_json::from_value(q).unwrap(), now).unwrap();
        assert_eq!(r["cohorts"], json!([{ "cohort": "2026-11-30", "size": 2, "returned": [2, 1] }]), "{r}");

        let q = json!({ "environment_id": env, "range": range, "from": { "page": "/" }, "steps": 2 });
        let p = paths(&mut conn, dir.path(), serde_json::from_value(q).unwrap(), now).unwrap();
        assert_eq!(p["sessions"], json!(2), "{p}");
        assert_eq!(
            p["edges"],
            json!([
                { "step": 1, "from": { "page": "/" }, "to": { "event": "signup" }, "sessions": 1 },
                { "step": 1, "from": { "page": "/" }, "to": { "page": "/pricing" }, "sessions": 1 },
                { "step": 2, "from": { "page": "/pricing" }, "to": { "event": "signup" }, "sessions": 1 },
            ]),
            "{p}"
        );
        let q = json!({ "environment_id": env, "range": range, "from": { "event": "signup" }, "direction": "previous", "steps": 1 });
        let p = paths(&mut conn, dir.path(), serde_json::from_value(q).unwrap(), now).unwrap();
        assert_eq!(p["edges"].as_array().unwrap().len(), 2, "/pricing and / lead to signup: {p}");

        for bad in [
            json!({ "environment_id": env, "range": range, "steps": [{ "page": "/" }] }),
            json!({ "environment_id": env, "range": range, "steps": [{ "page": "/" }, { "event": "Bad Name" }] }),
            json!({ "environment_id": env, "range": range, "steps": [{ "page": "/" }, { "page": "/", "event": "x" }] }),
            json!({ "environment_id": env, "range": range, "steps": steps, "window": "100d" }),
        ] {
            assert!(funnel(&mut conn, dir.path(), serde_json::from_value(bad.clone()).unwrap(), now).is_err(), "{bad}");
        }
        drop(w);
        handle.join().unwrap();
    }
}
