//! Events each ingest flush stored, for the platform's `analytics_events` meter
//! (contract/insights.md `GET /internal/v1/counts`, platform-billing.md "Meters").
//!
//! Written in the flush's own transaction, from the rows it writes, so a count exists exactly
//! when its files do. Compaction, erasure rewrites and imports record flushes but no counts:
//! moving or rewriting a file never counts its events again.

use duckdb::{Connection, params};
use serde_json::{Value, json};

use crate::query::{Failed, Invalid};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS flush_counts (
    flush_id VARCHAR NOT NULL,
    environment_id VARCHAR NOT NULL,
    workspace_id VARCHAR,
    project_id VARCHAR,
    day DATE NOT NULL,
    events BIGINT NOT NULL,
    counted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (flush_id, environment_id, day)
);
";

/// WIB (UTC+7, no daylight saving): the platform's billing day.
const WIB_US: i64 = 7 * 3600 * 1_000_000;

/// Records the staged rows' counts under `flush`, inside the flush's transaction. Engagement
/// and vitals are measurements of page views already counted, not events of their own.
pub fn record(tx: &Connection, flush: &str) -> Result<usize, String> {
    tx.execute(
        "INSERT INTO flush_counts (flush_id, environment_id, workspace_id, project_id, day, events) \
         SELECT ?, environment_id, any_value(workspace_id), any_value(project_id), day, count(*) \
           FROM (SELECT environment_id, workspace_id, project_id, CAST(make_timestamp(at_us + ?) AS DATE) AS day \
                   FROM staging WHERE name NOT IN ('engagement', 'vitals')) \
          GROUP BY environment_id, day",
        params![flush, WIB_US],
    )
    .map_err(|e| format!("flush counts: {e}"))?;
    tx.execute("DELETE FROM flush_counts WHERE counted_at < now() - INTERVAL 35 DAY", [])
        .map_err(|e| format!("flush counts: {e}"))
}

#[derive(Debug, Default)]
pub struct Ask {
    pub after: Option<String>,
    pub limit: Option<u32>,
}

impl Ask {
    /// `after=<flush id>&limit=<n>`: flush ids are hex, so nothing needs decoding.
    pub fn parse(query: Option<&str>) -> Result<Self, String> {
        let mut ask = Self::default();
        for pair in query.unwrap_or_default().split('&').filter(|p| !p.is_empty()) {
            match pair.split_once('=') {
                Some(("after", v)) if v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') => {
                    ask.after = Some(v.to_owned());
                }
                Some(("limit", v)) => ask.limit = Some(v.parse().map_err(|_| "limit is 1 to 1000".to_owned())?),
                _ => return Err(format!("unknown or malformed parameter {pair:?}")),
            }
        }
        Ok(ask)
    }
}

/// The counts of up to `limit` flushes after `after`, in flush order.
pub fn read(conn: &Connection, ask: &Ask) -> Result<Value, Failed> {
    let limit = ask.limit.unwrap_or(500);
    if !(1..=1000).contains(&limit) {
        return Err(Failed::Invalid(Invalid("limit is 1 to 1000".into())));
    }
    let after = ask.after.clone().unwrap_or_default();
    let db = |e: duckdb::Error| Failed::Internal(format!("flush counts: {e}"));
    let mut stmt = conn
        .prepare(
            "WITH f AS (SELECT DISTINCT flush_id FROM flush_counts WHERE flush_id > ? ORDER BY flush_id LIMIT ?) \
             SELECT c.flush_id, c.environment_id, c.workspace_id, c.project_id, strftime(c.day, '%Y-%m-%d'), c.events \
               FROM flush_counts c JOIN f USING (flush_id) ORDER BY c.flush_id, c.environment_id, c.day",
        )
        .map_err(db)?;
    let rows = stmt
        .query_map(params![after, limit], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })
        .map_err(db)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db)?;
    let next = rows.last().map_or(after, |r| r.0.clone());
    let counts: Vec<Value> = rows
        .into_iter()
        .map(|(flush_id, environment_id, workspace_id, project_id, day, events)| {
            json!({ "flush_id": flush_id, "environment_id": environment_id, "workspace_id": workspace_id,
                    "project_id": project_id, "day": day, "events": events })
        })
        .collect();
    Ok(json!({ "counts": counts, "next": next }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Job;
    use uuid::Uuid;

    #[tokio::test]
    async fn each_ingest_flush_is_counted_once_per_environment_and_wib_day() {
        crate::extensions::register().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let map = std::collections::HashMap::from([
            ("OXA_ANALYTICS_DATA_DIR".to_owned(), dir.path().to_str().unwrap().to_owned()),
            ("OXA_ANALYTICS_FLUSH_SECS".to_owned(), "3600".to_owned()),
        ]);
        let cfg = crate::config::Config::from(|k| map.get(k).cloned()).unwrap();
        let (w, handle, reader) = crate::store::start(cfg.clone()).unwrap();
        let (env, other) = (Uuid::now_v7(), Uuid::now_v7());
        let ws = Uuid::now_v7();
        let ev = |env: Uuid, at: &str, name: &str| {
            let e: crate::event::Incoming = serde_json::from_value(json!({
                "environment_id": env, "workspace_id": ws, "at": at, "name": name, "visitor": "v", "path": "/"
            }))
            .unwrap();
            let at = crate::event::check(&e).unwrap();
            (e, at)
        };
        let append = async |events: Vec<(crate::event::Incoming, i64)>| {
            let (tx, rx) = tokio::sync::oneshot::channel();
            assert!(w.send(Job::Append(events, 0, tx)).is_ok());
            rx.await.unwrap().unwrap()
        };
        // 17:30 UTC is the next day in WIB; engagement and vitals are not events of their own.
        let first = vec![
            ev(env, "2026-12-14T10:00:00Z", "pageview"),
            ev(env, "2026-12-14T10:00:05Z", "engagement"),
            ev(env, "2026-12-14T10:00:06Z", "vitals"),
            ev(env, "2026-12-14T17:30:00Z", "signup"),
            ev(other, "2026-12-14T11:00:00Z", "pageview"),
        ];
        assert_eq!(append(first).await, 5);
        assert_eq!(w.ask(Job::Flush).await.unwrap(), Ok(5));
        assert_eq!(append(vec![ev(env, "2026-12-15T01:00:00Z", "purchase")]).await, 1);
        assert_eq!(w.ask(Job::Flush).await.unwrap(), Ok(1));

        let read_all = |after: Option<String>, limit: u32| read(&reader, &Ask { after, limit: Some(limit) }).unwrap();
        let page = read_all(None, 1);
        let rows = page["counts"].as_array().unwrap();
        let mut got: Vec<(String, String, i64)> = rows
            .iter()
            .map(|r| {
                (
                    r["environment_id"].as_str().unwrap().to_owned(),
                    r["day"].as_str().unwrap().to_owned(),
                    r["events"].as_i64().unwrap(),
                )
            })
            .collect();
        got.sort();
        let mut want = vec![
            (env.to_string(), "2026-12-14".to_owned(), 1),
            (env.to_string(), "2026-12-15".to_owned(), 1),
            (other.to_string(), "2026-12-14".to_owned(), 1),
        ];
        want.sort();
        assert_eq!(got, want, "one flush per page: {page}");
        assert_eq!(rows[0]["workspace_id"], json!(ws));
        let next = page["next"].as_str().unwrap().to_owned();
        let page = read_all(Some(next.clone()), 10);
        assert_eq!(page["counts"].as_array().unwrap().len(), 1, "{page}");
        assert_eq!(page["counts"][0]["events"], 1);
        let last = page["next"].as_str().unwrap().to_owned();
        assert!(last > next);
        assert!(Ask::parse(Some("after=x;drop")).is_err() && Ask::parse(Some("limit=a")).is_err());
        assert_eq!(Ask::parse(Some(&format!("after={last}&limit=7"))).unwrap().limit, Some(7));
        let empty = read_all(Some(last.clone()), 10);
        assert_eq!(empty, json!({ "counts": [], "next": last }));
        drop(w);
        handle.join().unwrap();
    }
}
