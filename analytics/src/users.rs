//! Identified users (contract/insights.md "Answers": `users`, `users/{user_id}`).
//! A user's events are those that name the user, and every event of a
//! session the user was identified in, so the anonymous page views before
//! `identify` count too. Erased users are already gone (`query::prefix`).

use std::path::Path;

use duckdb::Connection;
use duckdb::types::Value as Db;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::journeys::{rows, snapshot};
use crate::query::{Failed, Filter, Invalid, Range, Span, Sql, checked_filters, files, prefix, time_zone_ok};

fn invalid<T>(why: impl Into<String>) -> Result<T, Failed> {
    Err(Failed::Invalid(Invalid(why.into())))
}

fn utc() -> String {
    "UTC".into()
}

fn last_30_days() -> Range {
    Range::Last { last: "30d".into() }
}

/// A user id as the backend sends it: Oxarium's own (`sub`) or the app's.
fn user_id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 255 && !id.chars().any(char::is_control)
}

/// `WITH …, f AS (…)` and then `ue`: the user events of the range, each with
/// its user (`uid`), session-identified ones included.
fn user_events(
    sql: &mut Sql,
    data: &Path,
    newest: Option<&str>,
    env: Uuid,
    time_zone: &str,
    span: Span,
    filters: Vec<Filter>,
) -> Result<(), Failed> {
    let filters = checked_filters(filters)?;
    let files = files(data, env, span, newest);
    prefix(sql, env, time_zone, &filters, span, &files, false);
    sql.s(", su AS (SELECT session_id, min(user_id) AS uid FROM f \
           WHERE user_id IS NOT NULL AND session_id IS NOT NULL GROUP BY session_id), \
         ue AS (SELECT f.*, coalesce(f.user_id, su.uid) AS uid FROM f LEFT JOIN su USING (session_id) \
           WHERE coalesce(f.user_id, su.uid) IS NOT NULL AND f.name NOT IN ('engagement', 'vitals'))");
    Ok(())
}

// ------------------------------------------------------------------- list

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Sort {
    #[default]
    LastSeen,
    Events,
    Revenue,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Users {
    pub environment_id: Uuid,
    #[serde(default = "utc")]
    pub time_zone: String,
    #[serde(default = "last_30_days")]
    pub range: Range,
    #[serde(default)]
    pub filters: Vec<Filter>,
    /// User ids starting with this.
    pub search: Option<String>,
    #[serde(default)]
    pub sort: Sort,
    #[serde(default = "fifty")]
    pub limit: u32,
    #[serde(default)]
    pub offset: u32,
}

fn fifty() -> u32 {
    50
}

/// Identified users seen in the range: first and last seen, sessions,
/// events, page views, revenue per currency, and where they first came from.
pub fn users(conn: &mut Connection, data: &Path, q: Users, now: OffsetDateTime) -> Result<Value, Failed> {
    if !time_zone_ok(&q.time_zone) {
        return invalid("time_zone: an IANA name such as Europe/Berlin");
    }
    if !(1..=200).contains(&q.limit) || q.offset > 10_000 {
        return invalid("limit: 1 to 200; offset: at most 10 000");
    }
    if q.search.as_deref().is_some_and(|s| !user_id_ok(s)) {
        return invalid("search: at most 255 characters");
    }
    let span = Span::of(&q.range, now)?;
    snapshot(conn, |tx, newest| {
        let mut sql = Sql::default();
        user_events(&mut sql, data, newest, q.environment_id, &q.time_zone, span, q.filters)?;
        sql.s(", per AS (SELECT uid, min(\"at\") AS first_seen, max(\"at\") AS last_seen, \
               count(DISTINCT session_id) AS sessions, count(*) FILTER (WHERE name <> 'pageview') AS events, \
               count(*) FILTER (WHERE name = 'pageview') AS pageviews, \
               arg_min(coalesce(utm_source, referrer_source, 'direct'), \"at\") AS first_source, \
               arg_min(utm_campaign, \"at\") AS first_campaign, arg_max(country, \"at\") AS country, \
               arg_max(device, \"at\") AS device FROM ue");
        if let Some(s) = &q.search {
            sql.s(" WHERE starts_with(uid, ").text_param(s).s(")");
        }
        sql.s(
            " GROUP BY uid), money AS (SELECT uid, currency, sum(revenue_minor) AS minor FROM ue \
               WHERE revenue_minor IS NOT NULL AND currency IS NOT NULL GROUP BY uid, currency), \
             paid AS (SELECT uid, list(struct_pack(currency := currency, minor := minor) ORDER BY minor DESC) AS revenue, \
               max(minor) AS top FROM money GROUP BY uid) \
             SELECT per.uid, strftime(per.first_seen, '%Y-%m-%dT%H:%M:%SZ'), strftime(per.last_seen, '%Y-%m-%dT%H:%M:%SZ'), \
               per.sessions, per.events, per.pageviews, per.first_source, per.first_campaign, per.country, per.device, \
               to_json(coalesce(paid.revenue, [])), count(*) OVER () FROM per LEFT JOIN paid USING (uid) ORDER BY ",
        );
        sql.s(match q.sort {
            Sort::LastSeen => "per.last_seen DESC",
            Sort::Events => "per.events + per.pageviews DESC",
            Sort::Revenue => "coalesce(paid.top, 0) DESC, per.last_seen DESC",
        });
        sql.s(", per.uid LIMIT ").p(Db::BigInt(i64::from(q.limit))).s(" OFFSET ").p(Db::BigInt(i64::from(q.offset)));
        let found = rows(tx, &sql, 12)?;
        let total = found.first().map_or(json!(0), |r| r[11].clone());
        let users: Vec<Value> = found
            .into_iter()
            .map(|r| {
                json!({
                    "user_id": r[0], "first_seen": r[1], "last_seen": r[2], "sessions": r[3], "events": r[4],
                    "pageviews": r[5], "first_source": r[6], "first_campaign": r[7], "country": r[8], "device": r[9],
                    "revenue": parse_json(&r[10]),
                })
            })
            .collect();
        Ok(json!({ "users": users, "total": total, "estimated": false }))
    })
}

fn parse_json(v: &Value) -> Value {
    v.as_str().and_then(|s| serde_json::from_str(s).ok()).unwrap_or(Value::Null)
}

// --------------------------------------------------------------- timeline

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub environment_id: Uuid,
    pub user_id: String,
    #[serde(default = "utc")]
    pub time_zone: String,
    #[serde(default = "last_90_days")]
    pub range: Range,
    /// Events before this instant (RFC 3339): the page after `next_before`.
    pub before: Option<String>,
    #[serde(default = "hundred")]
    pub limit: u32,
}

fn last_90_days() -> Range {
    Range::Last { last: "90d".into() }
}

fn hundred() -> u32 {
    100
}

/// One user's timeline, newest first: its events grouped by session (page
/// views, events, payments), paged by `before`.
pub fn user(conn: &mut Connection, data: &Path, q: User, now: OffsetDateTime) -> Result<Value, Failed> {
    if !time_zone_ok(&q.time_zone) {
        return invalid("time_zone: an IANA name such as Europe/Berlin");
    }
    if !user_id_ok(&q.user_id) {
        return invalid("user_id: 1 to 255 characters");
    }
    if !(1..=500).contains(&q.limit) {
        return invalid("limit: 1 to 500");
    }
    let before = match &q.before {
        Some(b) => Some(
            OffsetDateTime::parse(b, &time::format_description::well_known::Rfc3339)
                .or_else(|_| invalid("before: an RFC 3339 time"))?,
        ),
        None => None,
    };
    let span = Span::of(&q.range, now)?;
    snapshot(conn, |tx, newest| {
        let mut sql = Sql::default();
        user_events(&mut sql, data, newest, q.environment_id, &q.time_zone, span, Vec::new())?;
        sql.s(", mine AS (SELECT * FROM ue WHERE uid = ").text_param(&q.user_id).s(")");
        // The summary over the whole range, then one page of events.
        sql.s(
            " SELECT 0 AS part, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, \
               strftime(min(\"at\"), '%Y-%m-%dT%H:%M:%SZ'), strftime(max(\"at\"), '%Y-%m-%dT%H:%M:%SZ'), \
               count(DISTINCT session_id), count(*) FILTER (WHERE name <> 'pageview'), count(*) FILTER (WHERE name = 'pageview') \
             FROM mine UNION ALL \
             SELECT * FROM (SELECT 1, strftime(\"at\", '%Y-%m-%dT%H:%M:%S.%fZ'), CAST(session_id AS VARCHAR), name, path, props, \
               revenue_minor, currency, coalesce(utm_source, referrer_source), utm_campaign, device, country, \
               CAST(epoch_us(\"at\") AS VARCHAR), NULL, NULL, NULL, NULL, NULL FROM mine",
        );
        if let Some(b) = before {
            let us = i64::try_from(b.unix_timestamp_nanos() / 1000).unwrap_or(i64::MAX);
            sql.s(" WHERE epoch_us(\"at\") < ").p(Db::BigInt(us));
        }
        sql.s(" ORDER BY \"at\" DESC, name LIMIT ").p(Db::BigInt(i64::from(q.limit) + 1)).s(") ORDER BY 1");
        let found = rows(tx, &sql, 18)?;
        let summary = found.iter().find(|r| r[0] == json!(0)).cloned().unwrap_or_default();
        let mut events: Vec<&Vec<Value>> = found.iter().filter(|r| r[0] == json!(1)).collect();
        events.sort_by(|a, b| {
            b[12].as_str().and_then(|s| s.parse::<i64>().ok()).cmp(&a[12].as_str().and_then(|s| s.parse::<i64>().ok()))
        });
        let more = events.len() > q.limit as usize;
        events.truncate(q.limit as usize);
        let next_before = if more { events.last().map(|r| r[1].clone()) } else { None };
        // Consecutive events of one session form one entry, newest first.
        let mut sessions: Vec<Map<String, Value>> = Vec::new();
        for r in events {
            let item = json!({
                "at": r[1], "name": r[3], "path": r[4], "props": parse_json(&r[5]),
                "revenue_minor": r[6], "currency": r[7],
            });
            let same = sessions.last().is_some_and(|s| s.get("session") == Some(&r[2]) && !r[2].is_null());
            if !same {
                let mut s = Map::new();
                s.insert("session".into(), r[2].clone());
                s.insert("source".into(), r[8].clone());
                s.insert("campaign".into(), r[9].clone());
                s.insert("device".into(), r[10].clone());
                s.insert("country".into(), r[11].clone());
                s.insert("events".into(), json!([]));
                sessions.push(s);
            }
            if let Some(Value::Array(list)) = sessions.last_mut().and_then(|s| s.get_mut("events")) {
                list.push(item);
            }
        }
        let get = |i: usize| summary.get(i).cloned().unwrap_or(Value::Null);
        Ok(json!({
            "user_id": q.user_id,
            "first_seen": get(13), "last_seen": get(14), "sessions": get(15), "events": get(16), "pageviews": get(17),
            "timeline": sessions.into_iter().map(Value::Object).collect::<Vec<_>>(),
            "next_before": next_before,
            "estimated": false,
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Incoming;
    use crate::store::{Job, start};

    fn cfg(dir: &Path) -> crate::config::Config {
        let map = std::collections::HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
        ]);
        crate::config::Config::from(|k| map.get(k).cloned()).unwrap()
    }

    fn event(env: Uuid, at: &str, name: &str, line: Value) -> (Incoming, i64) {
        let mut v = json!({ "environment_id": env, "at": at, "name": name, "visitor": "00000000000000aa" });
        if let (Value::Object(base), Value::Object(more)) = (&mut v, line) {
            base.extend(more);
        }
        let e: Incoming = serde_json::from_value(v).unwrap();
        let at = crate::event::check(&e).unwrap();
        (e, at)
    }

    #[tokio::test]
    async fn users_and_a_timeline_include_the_pages_before_identify() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (writer, handle, mut conn) = start(cfg(dir.path())).unwrap();
        let env = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let t =
            |m: i64| (now - time::Duration::minutes(m)).format(&time::format_description::well_known::Rfc3339).unwrap();
        let batch = vec![
            // Anonymous, then identified in the same session.
            event(env, &t(30), "pageview", json!({ "path": "/pricing", "utm_source": "newsletter" })),
            event(env, &t(29), "signup", json!({ "user_id": "u1", "props": { "plan": "pro" } })),
            event(env, &t(28), "purchase", json!({ "user_id": "u1", "revenue_minor": 15000, "currency": "IDR" })),
            // Another visitor, another user.
            event(env, &t(10), "pageview", json!({ "path": "/", "visitor": "00000000000000bb", "user_id": "u2" })),
            // Anonymous only: not a user.
            event(env, &t(5), "pageview", json!({ "path": "/blog", "visitor": "00000000000000cc" })),
        ];
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(writer.send(Job::Append(batch, 0, tx)).is_ok());
        assert_eq!(rx.await.unwrap(), Ok(5));
        // Some rows in files, the newest still staged: both are read.
        let (tx, rx) = tokio::sync::oneshot::channel();
        assert!(writer.send(Job::Flush(tx)).is_ok());
        assert!(rx.await.unwrap().is_ok());

        let q = |v: Value| serde_json::from_value::<Users>(v).unwrap();
        let list = users(&mut conn, dir.path(), q(json!({ "environment_id": env })), now).unwrap();
        assert_eq!(list["total"], 2, "{list}");
        let u1 = &list["users"][1];
        assert_eq!(list["users"][0]["user_id"], "u2", "the last seen first");
        assert_eq!(
            (u1["user_id"].as_str(), u1["pageviews"].as_i64(), u1["events"].as_i64()),
            (Some("u1"), Some(1), Some(2)),
            "{u1}"
        );
        assert_eq!(u1["first_source"], "newsletter", "from the page view before identify");
        assert_eq!(u1["revenue"], json!([{ "currency": "IDR", "minor": 15000 }]));
        let by_revenue =
            users(&mut conn, dir.path(), q(json!({ "environment_id": env, "sort": "revenue" })), now).unwrap();
        assert_eq!(by_revenue["users"][0]["user_id"], "u1");
        let found = users(&mut conn, dir.path(), q(json!({ "environment_id": env, "search": "u2" })), now).unwrap();
        assert_eq!(found["total"], 1);

        let one = |v: Value| serde_json::from_value::<User>(v).unwrap();
        let page = user(&mut conn, dir.path(), one(json!({ "environment_id": env, "user_id": "u1", "limit": 2 })), now)
            .unwrap();
        assert_eq!((page["events"].as_i64(), page["pageviews"].as_i64()), (Some(2), Some(1)), "{page}");
        let events = &page["timeline"][0]["events"];
        assert_eq!((events[0]["name"].as_str(), events[1]["name"].as_str()), (Some("purchase"), Some("signup")));
        assert_eq!(events[1]["props"], json!({ "plan": "pro" }));
        let next = page["next_before"].as_str().unwrap().to_owned();
        let rest =
            user(&mut conn, dir.path(), one(json!({ "environment_id": env, "user_id": "u1", "before": next })), now)
                .unwrap();
        assert_eq!(rest["timeline"][0]["events"][0]["path"], "/pricing", "{rest}");
        assert_eq!(rest["next_before"], Value::Null);
        assert!(user(&mut conn, dir.path(), one(json!({ "environment_id": env, "user_id": "" })), now).is_err());

        drop((conn, writer));
        handle.join().unwrap();
    }
}
