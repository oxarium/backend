//! Attribution (contract/insights.md "Attribution"): conversions and revenue by the source,
//! campaign or landing page of the sessions that led to them. Read through `query::prefix`,
//! like every answer, so erased users never count.

use std::collections::BTreeMap;
use std::path::Path;

use duckdb::Connection;
use duckdb::types::Value as Db;
use serde::Deserialize;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::journeys::{Step, rows, snapshot};
use crate::query::{Failed, Filter, Invalid, Range, Span, Sql, checked_filters, files, prefix, time_zone_ok};

fn invalid<T>(why: impl Into<String>) -> Result<T, Failed> {
    Err(Failed::Invalid(Invalid(why.into())))
}

fn utc() -> String {
    "UTC".into()
}

fn thirty() -> i64 {
    30
}

fn fifty() -> u32 {
    50
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Model {
    #[default]
    FirstTouch,
    LastTouch,
    Linear,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attribution {
    pub environment_id: Uuid,
    #[serde(default = "utc")]
    pub time_zone: String,
    pub range: Range,
    #[serde(default)]
    pub filters: Vec<Filter>,
    /// Default `{ event: purchase }`.
    pub conversion: Option<Step>,
    #[serde(default)]
    pub model: Model,
    #[serde(default = "thirty")]
    pub lookback_days: i64,
    pub dimension: Option<String>,
    #[serde(default = "fifty")]
    pub limit: u32,
}

/// The session's value of a dimension: its first event's column (constant SQL, never input).
fn dimension(name: &str) -> Option<&'static str> {
    Some(match name {
        "source" => "first(referrer_source ORDER BY \"at\")",
        "referrer_host" => "first(referrer_host ORDER BY \"at\")",
        "utm_source" => "first(utm_source ORDER BY \"at\")",
        "utm_medium" => "first(utm_medium ORDER BY \"at\")",
        "utm_campaign" => "first(utm_campaign ORDER BY \"at\")",
        "utm_term" => "first(utm_term ORDER BY \"at\")",
        "utm_content" => "first(utm_content ORDER BY \"at\")",
        "landing_page" => "first(path ORDER BY \"at\") FILTER (WHERE name = 'pageview')",
        "country" => "first(country ORDER BY \"at\")",
        "device" => "first(device ORDER BY \"at\")",
        _ => return None,
    })
}

/// `span` reaching `days` earlier: the touches before the range's first conversions.
fn widened(span: Span, days: i64) -> Span {
    match span {
        Span::Days { from, to } => Span::Days { from: from - Duration::days(days), to },
        Span::Instants { from, to } => Span::Instants { from: from - Duration::days(days), to },
    }
}

/// `"at" >= <the range's start>`, in the query's time zone for days.
fn from_condition(sql: &mut Sql, span: Span, time_zone: &str) {
    match span {
        Span::Days { from, .. } => {
            sql.s("\"at\" >= timezone(").text_param(time_zone).s("::VARCHAR, ").text_param(&format!("{from} 00:00:00"));
            sql.s("::TIMESTAMP)");
        }
        Span::Instants { from, .. } => {
            let rfc = from.format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
            sql.s("\"at\" >= ").text_param(&rfc).s("::TIMESTAMPTZ");
        }
    }
}

pub fn attribution(conn: &mut Connection, data: &Path, q: Attribution, now: OffsetDateTime) -> Result<Value, Failed> {
    if !time_zone_ok(&q.time_zone) {
        return invalid("time_zone: an IANA name such as Europe/Berlin");
    }
    if !(1..=90).contains(&q.lookback_days) {
        return invalid("lookback_days: 1 to 90");
    }
    if !(1..=200).contains(&q.limit) {
        return invalid("limit: 1 to 200");
    }
    let dim_name = q.dimension.as_deref().unwrap_or("source");
    let Some(dim) = dimension(dim_name) else {
        return invalid(
            "dimension: source, referrer_host, utm_source, utm_medium, utm_campaign, utm_term, utm_content, \
             landing_page, country or device",
        );
    };
    let step =
        q.conversion.unwrap_or(Step { event: Some("purchase".into()), page: None, filters: Vec::new() }).check()?;
    let filters = checked_filters(q.filters)?;
    let span = Span::of(&q.range, now)?;
    let wide = widened(span, q.lookback_days);

    snapshot(conn, |tx, newest| {
        let mut sql = Sql::default();
        let list = files(data, q.environment_id, wide, newest);
        prefix(&mut sql, q.environment_id, &q.time_zone, &filters, wide, &list, false);
        // The conversions in the range (filters apply to them, not to the touches).
        sql.s(", conv AS (SELECT row_number() OVER () AS cid, \"at\", user_id, visitor_id, ");
        sql.s("coalesce(revenue_minor, 0) AS rev, currency, coalesce(weight, 1)::DOUBLE AS w FROM f WHERE ");
        step.emit(&mut sql);
        sql.s(" AND ");
        from_condition(&mut sql, span, &q.time_zone);
        // Visitors a user was seen with: `identify`, or a linked sign-in.
        sql.s("), links AS (SELECT DISTINCT user_id, visitor_id FROM ev WHERE user_id IS NOT NULL AND visitor_id IS NOT NULL)");
        sql.s(", sess AS (SELECT session_id, min(\"at\") AS start, ").s(dim).s(" AS val, ");
        sql.s("max(user_id) AS uid, first(visitor_id ORDER BY \"at\") AS vid FROM ev WHERE session_id IS NOT NULL GROUP BY session_id ");
        // A touch is a visit: a session with a page view (a server event's own session is not).
        sql.s("HAVING count(*) FILTER (WHERE name = 'pageview') > 0)");
        sql.s(", t AS (SELECT c.cid, s.val, s.start FROM conv c JOIN sess s ON s.start <= c.\"at\" ");
        sql.s("AND s.start >= c.\"at\" - to_days(").p(Db::BigInt(q.lookback_days)).s("::INTEGER) AND (");
        sql.s("(c.user_id IS NOT NULL AND (s.uid = c.user_id OR s.vid IN (SELECT l.visitor_id FROM links l WHERE l.user_id = c.user_id))) ");
        sql.s("OR (c.user_id IS NULL AND s.vid = c.visitor_id)))");
        sql.s(", ranked AS (SELECT cid, val, row_number() OVER (PARTITION BY cid ORDER BY start, val) AS fa, ");
        sql.s("row_number() OVER (PARTITION BY cid ORDER BY start DESC, val) AS la, count(*) OVER (PARTITION BY cid) AS n FROM t)");
        sql.s(", credit AS (SELECT cid, val, ");
        match q.model {
            Model::FirstTouch => sql.s("1.0 AS share FROM ranked WHERE fa = 1)"),
            Model::LastTouch => sql.s("1.0 AS share FROM ranked WHERE la = 1)"),
            Model::Linear => sql.s("1.0 / n AS share FROM ranked)"),
        };
        let body = sql.text.clone();
        let params = sql.params.clone();

        // By value and currency.
        let mut by = Sql { text: body.clone(), params: params.clone() };
        by.s(" SELECT coalesce(nullif(cr.val, ''), '(direct)') AS v, sum(cr.share * c.w) AS conversions, c.currency, ");
        by.s("sum(cr.share * c.rev * c.w) AS revenue FROM credit cr JOIN conv c USING (cid) GROUP BY ALL");
        let split = rows(tx, &by, 4)?;
        // Totals by currency, and how much of it found a touch.
        let mut tot = Sql { text: body, params };
        tot.s(" SELECT c.currency, sum(c.w), sum(c.rev * c.w), sum(c.w) FILTER (WHERE c.cid IN (SELECT cid FROM credit)) ");
        tot.s("FROM conv c GROUP BY ALL");
        let totals = rows(tx, &tot, 4)?;
        let newest_at: Option<String> = None;
        Ok(shape(split, totals, q.limit as usize, newest_at))
    })
}

/// Conversions, and revenue by currency.
type Tally = (f64, BTreeMap<String, f64>);

fn f(v: &Value) -> f64 {
    v.as_f64().unwrap_or(0.0)
}

fn money(by_currency: &BTreeMap<String, f64>) -> Value {
    Value::Array(
        by_currency
            .iter()
            .filter(|(_, minor)| **minor != 0.0)
            .map(|(currency, minor)| json!({ "currency": currency, "minor": minor.round() as i64 }))
            .collect(),
    )
}

fn round2(x: f64) -> Value {
    crate::query::number((x * 100.0).round() / 100.0)
}

/// `rows` (value, conversions, currency, revenue) and `totals` (currency, conversions,
/// revenue, attributed) as the answer.
fn shape(split: Vec<Vec<Value>>, totals: Vec<Vec<Value>>, limit: usize, data_until: Option<String>) -> Value {
    let mut values: BTreeMap<String, Tally> = BTreeMap::new();
    for r in &split {
        let entry = values.entry(r[0].as_str().unwrap_or("(direct)").to_owned()).or_default();
        entry.0 += f(&r[1]);
        if let Some(currency) = r[2].as_str() {
            *entry.1.entry(currency.to_owned()).or_default() += f(&r[3]);
        }
    }
    let (mut conversions, mut attributed) = (0.0, 0.0);
    let mut revenue = BTreeMap::new();
    for r in &totals {
        conversions += f(&r[1]);
        attributed += f(&r[3]);
        if let Some(currency) = r[0].as_str() {
            *revenue.entry(currency.to_owned()).or_insert(0.0) += f(&r[2]);
        }
    }
    let mut list: Vec<(String, Tally)> = values.into_iter().collect();
    list.sort_by(|a, b| b.1.0.total_cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
    let rows: Vec<Value> = list
        .into_iter()
        .take(limit)
        .map(|(value, (n, money_by))| {
            let share = if attributed > 0.0 { n / attributed } else { 0.0 };
            json!({ "value": value, "conversions": round2(n), "revenue": money(&money_by), "share": round2(share) })
        })
        .collect();
    json!({
        "rows": rows,
        "totals": {
            "conversions": round2(conversions),
            "revenue": money(&revenue),
            "attributed": round2(attributed),
            "unattributed": round2(conversions - attributed),
        },
        "estimated": false,
        "data_until": data_until,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn touches_are_found_by_user_link_and_visitor() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let map = std::collections::HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.path().to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
        ]);
        let cfg = crate::config::Config::from(|k| map.get(k).cloned()).unwrap();
        let (w, _handle, reader) = crate::store::start(cfg).unwrap();
        let env = Uuid::now_v7();
        let ev = |at: &str, name: &str, extra: Value| {
            let mut j = json!({ "environment_id": env, "at": at, "name": name });
            if let (Value::Object(o), Value::Object(e)) = (&mut j, extra) {
                o.extend(e);
            }
            let e: crate::event::Incoming = serde_json::from_value(j).unwrap();
            let at = crate::event::check(&e).unwrap();
            (e, at)
        };
        let page = |at: &str, visitor: &str, path: &str, utm: &str| {
            ev(at, "pageview", json!({ "visitor": visitor, "path": path, "utm_source": utm }))
        };
        let events = vec![
            // u1: anonymous from a newsletter, linked by a sign-in that day; back from an ad,
            // identified; then pays (a server event, no visitor).
            page("2026-12-10T08:00:00Z", "v1", "/blog", "news"),
            ev("2026-12-10T08:05:00Z", "sign_in", json!({ "visitor": "v1", "user_id": "u1", "source": "platform" })),
            page("2026-12-14T09:00:00Z", "v2", "/pricing", "ads"),
            ev("2026-12-14T09:01:00Z", "engagement", json!({ "visitor": "v2", "user_id": "u1" })),
            ev(
                "2026-12-15T10:00:00Z",
                "purchase",
                json!({ "user_id": "u1", "source": "server", "revenue_minor": 2000, "currency": "USD" }),
            ),
            // An anonymous buyer from a mailing.
            page("2026-12-15T10:30:00Z", "v3", "/shop", "mail"),
            ev("2026-12-15T10:40:00Z", "purchase", json!({ "visitor": "v3", "revenue_minor": 500, "currency": "IDR" })),
            // A buyer never seen before: unattributed.
            ev(
                "2026-12-15T11:00:00Z",
                "purchase",
                json!({ "user_id": "u9", "revenue_minor": 1000, "currency": "USD" }),
            ),
        ];
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(w.send(crate::store::Job::Append(events, 0, tx)).is_ok());
        rx.await.unwrap().unwrap();

        let now = time::macros::datetime!(2026-12-15 12:00 UTC);
        let mut conn = reader;
        let mut ask = |extra: Value| {
            let mut q = json!({ "environment_id": env, "range": { "from": "2026-12-15", "to": "2026-12-15" }, "dimension": "utm_source" });
            if let (Value::Object(o), Value::Object(e)) = (&mut q, extra) {
                o.extend(e);
            }
            attribution(&mut conn, dir.path(), serde_json::from_value(q).unwrap(), now).unwrap()
        };
        let values = |a: &Value| -> Vec<(String, f64)> {
            a["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| (r["value"].as_str().unwrap().to_owned(), r["conversions"].as_f64().unwrap()))
                .collect()
        };

        let first = ask(json!({}));
        assert_eq!(values(&first), [("mail".to_owned(), 1.0), ("news".to_owned(), 1.0)], "{first}");
        assert_eq!(first["totals"]["conversions"], json!(3), "{first}");
        assert_eq!(first["totals"]["unattributed"], json!(1), "{first}");
        assert_eq!(
            first["totals"]["revenue"],
            json!([{ "currency": "IDR", "minor": 500 }, { "currency": "USD", "minor": 3000 }])
        );
        let news = first["rows"].as_array().unwrap().iter().find(|r| r["value"] == "news").unwrap().clone();
        assert_eq!(news["revenue"], json!([{ "currency": "USD", "minor": 2000 }]), "{first}");

        let last = ask(json!({ "model": "last_touch" }));
        assert_eq!(values(&last), [("ads".to_owned(), 1.0), ("mail".to_owned(), 1.0)], "{last}");

        let linear = ask(json!({ "model": "linear" }));
        assert_eq!(
            values(&linear),
            [("mail".to_owned(), 1.0), ("ads".to_owned(), 0.5), ("news".to_owned(), 0.5)],
            "{linear}"
        );

        // A 3-day look-back no longer reaches the newsletter visit.
        let short = ask(json!({ "lookback_days": 3 }));
        assert_eq!(values(&short), [("ads".to_owned(), 1.0), ("mail".to_owned(), 1.0)], "{short}");

        let landing = ask(json!({ "dimension": "landing_page" }));
        assert_eq!(values(&landing), [("/blog".to_owned(), 1.0), ("/shop".to_owned(), 1.0)], "{landing}");
        assert!(matches!(
            attribution(
                &mut conn,
                dir.path(),
                serde_json::from_value(
                    json!({ "environment_id": env, "range": { "last": "7d" }, "dimension": "path; DROP" })
                )
                .unwrap(),
                now
            ),
            Err(Failed::Invalid(_))
        ));
    }
}
