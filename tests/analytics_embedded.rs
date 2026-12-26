#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]
//! Embedded analytics (self-host default without a shard): realtime from
//! memory, overview from the Postgres rollups, the rest `501`.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::memory;
use oxa_rollup::{HOUR_US, Period, Sessions, Sketch, hours, overview_answer, register};
use oxarium_backend::analytics::embedded::Embedded;
use oxarium_backend::analytics::event::{Target, WireEvent};
use oxarium_backend::analytics::{self, Chunk};
use serde_json::{Value, json};
use time::{Date, Duration, OffsetDateTime};
use uuid::Uuid;

/// The server's allocator (`main.rs`).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

async fn spawn() -> common::TestApp {
    let app = common::TestApp::spawn_with(|env| {
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
        env.remove("ANALYTICS_V2");
    })
    .await;
    assert!(app.state.config.analytics_embedded, "embedded is the default without a shard");
    app
}

async fn chunk(app: &common::TestApp, environment: Uuid, events: &[Value]) -> Chunk {
    let target = analytics::target_of_environment(&app.state, environment).await.unwrap().expect("analytics is on");
    let mut chunk = Chunk::with_capacity(events.len());
    let index = chunk.add_target(target);
    let now = OffsetDateTime::now_utc();
    for event in events {
        let text = event.to_string();
        let wire: WireEvent<'_> = serde_json::from_str(&text).unwrap();
        assert!(chunk.push(index, &wire, now), "{event}");
    }
    chunk
}

#[tokio::test]
async fn embedded_answers_realtime_and_overview_without_a_shard() {
    let app = spawn().await;
    let owner = app.setup_owner().await;
    let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let r =
        app.patch(&format!("/v1/projects/{project}/analytics/settings"), &owner.auth, json!({ "enabled": true })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    let worker = analytics::spawn_worker(&app.state);
    let fifty_ago = (OffsetDateTime::now_utc() - Duration::minutes(50))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let events = [
        json!({ "path": "/", "visitor": "00000000000000aa", "referrer": "google" }),
        json!({ "path": "/pricing", "visitor": "00000000000000aa" }),
        json!({ "name": "signup", "visitor": "00000000000000bb" }),
        // A session over by the time the rollups are written: one page, a bounce.
        json!({ "path": "/old", "visitor": "00000000000000cc", "referrer": "news", "at": fifty_ago }),
    ];
    app.state.analytics.push(chunk(&app, environment, &events).await);
    app.state.analytics.flushed().await;

    // Realtime, from memory, at once.
    let base = format!("/v1/environments/{environment}/analytics/v2");
    let r = app.get(&format!("{base}/realtime"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["visitors_30m"], json!(2), "{}", r.text);
    assert_eq!(r.body["estimated"], json!(true));
    assert_eq!(r.body["events"], json!([{ "goal": "signup", "events": 1, "visitors": 1 }]), "{}", r.text);

    // The rest needs full analytics.
    let r = app
        .post(&format!("{base}/query"), &owner.auth, json!({ "range": { "last": "24h" }, "metrics": ["visitors"] }))
        .await;
    assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED, "{}", r.text);
    let r = app
        .post(
            &format!("{base}/overview"),
            &owner.auth,
            json!({ "range": { "last": "24h" }, "filters": [{ "field": "path", "op": "eq", "value": "/" }] }),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED, "{}", r.text);

    // Stopping writes the rollups; the overview reads them.
    analytics::shutdown(&app.state, worker).await;
    // Whole UTC days, so the hour now is read at any minute ("last 24h" reads an hour only once
    // its middle is inside the range).
    let today = OffsetDateTime::now_utc().date();
    let days = json!({ "from": today.previous_day().unwrap().to_string(), "to": today.to_string() });
    let r = app.post(&format!("{base}/overview"), &owner.auth, json!({ "range": days, "time_zone": "UTC" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let o = &r.body;
    assert_eq!((o["estimated"].clone(), o["refreshed_at"].is_string()), (json!(true), true), "{o}");
    assert_eq!(o["totals"]["visitors"], json!(3), "{o}");
    assert_eq!(o["totals"]["pageviews"], json!(3), "{o}");
    // Only cc's session is over (aa's and bb's are still open).
    assert_eq!((o["totals"]["sessions"].clone(), o["totals"]["bounce_rate"].clone()), (json!(1), json!(1)), "{o}");
    assert_eq!(o["entry_pages"], json!([{ "entry_page": "/old", "sessions": 1, "bounce_rate": 1 }]), "{o}");
    assert_eq!(o["pages"][0], json!({ "path": "/", "visitors": 1, "pageviews": 1 }), "{o}");
    assert_eq!(o["events"], json!([{ "goal": "signup", "events": 1, "visitors": 1 }]), "{o}");
    let sources: Vec<&str> =
        o["sources"].as_array().unwrap().iter().filter_map(|s| s["referrer_source"].as_str()).collect();
    assert!(sources.contains(&"google") && sources.contains(&"news"), "{o}");
    assert_eq!(o["countries"], json!([]), "not derived without a shard");

    let r = app
        .post(&format!("{base}/overview"), &owner.auth, json!({ "range": { "last": "24h" }, "time_zone": "Mars/Base" }))
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
}

/// Rows go to the database some thousand at a time, and none is lost or counted twice on the way.
#[tokio::test]
async fn many_values_and_sessions_are_written_in_pieces() {
    let app = spawn().await;
    let owner = app.setup_owner().await;
    let ago = |minutes: i64| {
        (OffsetDateTime::now_utc() - Duration::minutes(minutes))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let at = ago(50);
    let worker = analytics::spawn_worker(&app.state);
    let mut environments = Vec::new();
    for shop in 0..4 {
        let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, &format!("Shop {shop}")).await;
        let r = app
            .patch(&format!("/v1/projects/{project}/analytics/settings"), &owner.auth, json!({ "enabled": true }))
            .await;
        r.assert(StatusCode::OK, "");
        // 900 people, each with a session that is over, 450 pages and 450 sources.
        let events: Vec<Value> = (0..900)
            .map(|i| {
                json!({ "path": format!("/{}", i % 450), "referrer": format!("s{}", i % 450),
                        "visitor": format!("{:016x}", i + 1), "at": at })
            })
            .collect();
        app.state.analytics.push(chunk(&app, environment, &events).await);
        environments.push(environment);
    }
    app.state.analytics.flushed().await;
    analytics::shutdown(&app.state, worker).await;

    for environment in environments {
        let stored: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT sum(pageviews)::bigint FROM analytics_rollup_hours WHERE environment_id = $1 AND dim = 'path'), \
                    (SELECT count(DISTINCT value) FROM analytics_rollup_hours WHERE environment_id = $1 AND dim = 'path')",
        )
        .bind(environment)
        .fetch_one(&app.state.db)
        .await
        .unwrap();
        assert_eq!(stored, (900, 450));
        let sessions: Vec<(String, i64, i64)> = sqlx::query_as(
            "SELECT dim, sum(sessions)::bigint, count(DISTINCT value) FROM analytics_rollup_sessions \
             WHERE environment_id = $1 GROUP BY dim ORDER BY dim",
        )
        .bind(environment)
        .fetch_all(&app.state.db)
        .await
        .unwrap();
        let expected = [("", 900, 0), ("entry_page", 900, 450), ("referrer_source", 900, 450)];
        assert_eq!(sessions, expected.map(|(dim, sessions, values)| (dim.to_owned(), sessions, values)));
    }
}

/// Thirty apps whose visitors make up pages, sources and goals as long as they may be, for half an hour.
#[tokio::test]
async fn made_up_events_of_many_apps_take_little() {
    if !memory::alone("made_up_events_of_many_apps_take_little") {
        return;
    }
    let (embedded, now) = (Embedded::start(), OffsetDateTime::now_utc());
    let work = async {
        for _ in 0..30 {
            let target = Arc::new(Target {
                environment_id: Uuid::now_v7(),
                project_id: Uuid::now_v7(),
                workspace_id: Uuid::now_v7(),
                offset_s: 0,
                excluded_paths: Vec::new(),
                receiving: true,
                preview: false,
            });
            for minute in 0..30 {
                let mut chunk = Chunk::with_capacity(400);
                let index = chunk.add_target(target.clone());
                for i in 0..200 {
                    let (visitor, value) = (minute * 200 + i, format!("{minute:0>2}{i:0>3}"));
                    let long = |characters: usize| "\u{10348}".repeat(characters - value.len() - 1);
                    for event in [
                        format!(
                            r#"{{"path":"/{value}{}","referrer":"{value}{}","visitor":"{visitor:016x}"}}"#,
                            long(200),
                            long(100)
                        ),
                        format!(r#"{{"name":"goal_{value}","visitor":"{visitor:016x}"}}"#),
                    ] {
                        let wire: WireEvent<'_> = serde_json::from_str(&event).unwrap();
                        assert!(chunk.push(index, &wire, now - Duration::minutes(minute)), "{event}");
                    }
                }
                embedded.add(&[chunk], now);
            }
        }
    };
    let ((), took) = memory::most(work).await;
    println!("30 apps with 400 made-up events a minute each, for 30 minutes: {} MiB", took >> 10);
    assert!(took < 72 << 10, "{took} KiB");
}

/// A stored hour's row with its series bucket: dimension, value, bucket, sketch, page views, events, newest.
type HourRow = (String, Option<String>, Option<String>, Vec<u8>, i64, i64, Option<i64>);
/// A stored row of sessions with its series bucket: how many, how many bounced, page views, seconds.
type SessionRow = (String, Option<String>, Option<String>, i64, i64, i64, f64);

/// A period with every row that is stored of it, all at once: as an overview was read before.
async fn every_row(app: &common::TestApp, environment: Uuid, span: (i64, i64)) -> Period {
    let unit = if span.1 - span.0 <= 48 * HOUR_US { "hour" } else { "day" };
    let (first, last) = hours(span);
    let sql = |table: &str, numbers: &str| {
        format!(
            "SELECT dim, value, CASE WHEN dim = '' THEN to_char(date_trunc($4, to_timestamp(hour / 1000000.0) \
             AT TIME ZONE 'UTC'), 'YYYY-MM-DD\"T\"HH24:MI:SS') END, {numbers} FROM {table} \
             WHERE environment_id = $1 AND hour >= $2 AND hour < $3"
        )
    };
    let mut p = Period::default();
    let rows: Vec<HourRow> =
        sqlx::query_as(sqlx::AssertSqlSafe(sql("analytics_rollup_hours", "visitors, pageviews, events, newest")))
            .bind(environment)
            .bind(first * HOUR_US)
            .bind((last + 1) * HOUR_US)
            .bind(unit)
            .fetch_all(&app.state.db)
            .await
            .unwrap();
    let mut sketch = Sketch::default();
    for (dim, value, bucket, blob, pageviews, events, newest) in rows {
        sketch.clear();
        sketch.merge_blob(&blob).unwrap();
        p.add(&dim, value.as_deref(), bucket, &sketch, [pageviews, events], newest);
    }
    let rows: Vec<SessionRow> =
        sqlx::query_as(sqlx::AssertSqlSafe(sql("analytics_rollup_sessions", "sessions, bounced, pv, dur")))
            .bind(environment)
            .bind(first * HOUR_US)
            .bind((last + 1) * HOUR_US)
            .bind(unit)
            .fetch_all(&app.state.db)
            .await
            .unwrap();
    for (dim, value, bucket, sessions, bounced, pv, dur) in rows {
        p.add_sessions(&dim, value.as_deref(), bucket, Sessions { sessions, bounced, pv, dur });
    }
    p
}

/// The last `days` whole days until today, in UTC.
struct Days {
    days: i64,
    today: Date,
}

impl Days {
    fn until_today(days: i64) -> Self {
        Self { days, today: OffsetDateTime::now_utc().date() }
    }

    /// `[from, to)` in µs.
    fn span(&self) -> (i64, i64) {
        let end = (self.today.midnight().assume_utc().unix_timestamp() + 86_400) * 1_000_000;
        (end - self.days * 24 * HOUR_US, end)
    }

    /// The overview as it is, and `compared` with the days before.
    async fn overview(&self, app: &common::TestApp, environment: Uuid, compared: bool) -> Value {
        let from = self.today - Duration::days(self.days - 1);
        let ask = json!({ "range": { "from": from.to_string(), "to": self.today.to_string() }, "time_zone": "UTC",
                          "compare": if compared { "previous_period" } else { "none" } });
        Embedded::default().answer(&app.state.db, environment, "overview", ask).await.unwrap()
    }

    /// The same from every row.
    async fn overview_of_every_row(&self, app: &common::TestApp, environment: Uuid, compared: bool) -> Value {
        let (start, end) = self.span();
        let mut p = every_row(app, environment, (start, end)).await;
        let mut q = if compared { Some(every_row(app, environment, (2 * start - end, start)).await) } else { None };
        overview_answer(&mut p, q.as_mut(), None)
    }
}

/// An environment of a project of its own.
async fn environment(app: &common::TestApp, owner: &common::User, name: &str) -> Uuid {
    app.create_project(&owner.auth, owner.workspace_id, name).await.1
}

/// An hour's values to store: dimension, value, how many people, page views, events.
type Row = (&'static str, Option<String>, u64, i64, i64);

/// Stores these hours, and as many sessions as there are page views.
async fn store(app: &common::TestApp, environment: Uuid, hours: (i64, i64), rows: impl Fn(i64) -> Vec<Row>) {
    // Some of the five hundred people who come here, the same ones for the same number.
    let people = |some: u64, many: u64| {
        let mut sketch = Sketch::default();
        for i in 0..many {
            let mut x = ((some * 31 + i * 17) % 500 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let (register, rank) = register(x ^ (x >> 27));
            sketch.add(register, rank);
        }
        sketch.blob()
    };
    for hour in hours.0..=hours.1 {
        let rows = rows(hour);
        let visitors: Vec<Vec<u8>> =
            rows.iter().zip(0..).map(|(row, i)| people(i + hour.unsigned_abs() % 7, row.2)).collect();
        sqlx::query(
            "INSERT INTO analytics_rollup_hours \
               (environment_id, hour, dim, value, visitors, pageviews, events, newest) \
             SELECT $1, $2, *, $2 FROM unnest($3::text[], $4::text[], $5::bytea[], $6::bigint[], $7::bigint[])",
        )
        .bind(environment)
        .bind(hour * HOUR_US)
        .bind(rows.iter().map(|row| row.0).collect::<Vec<_>>())
        .bind(rows.iter().map(|row| row.1.clone()).collect::<Vec<_>>())
        .bind(visitors)
        .bind(rows.iter().map(|row| row.3).collect::<Vec<_>>())
        .bind(rows.iter().map(|row| row.4).collect::<Vec<_>>())
        .execute(&app.state.db)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO analytics_rollup_sessions (environment_id, hour, dim, value, sessions, bounced, pv, dur) \
         SELECT environment_id, hour, CASE dim WHEN 'path' THEN 'entry_page' ELSE dim END, value, \
                pageviews / 2 + 1, pageviews / 5, pageviews, 30 * pageviews \
         FROM analytics_rollup_hours WHERE environment_id = $1 AND dim IN ('', 'path', 'referrer_source')",
    )
    .bind(environment)
    .execute(&app.state.db)
    .await
    .unwrap();
}

/// The lists look at 200 values of a dimension: a site with fewer has the answer that every row gives, and one with
/// one more as well, for its ten best are among them.
#[tokio::test]
async fn an_overview_is_what_every_row_says() {
    let app = spawn().await;
    let owner = app.setup_owner().await;
    let days = Days::until_today(2);
    let (start, end) = days.span();
    for values in [199, 201_i64] {
        let environment = environment(&app, &owner, &format!("Shop {values}")).await;
        // Some come from nowhere and with no campaign.
        store(&app, environment, hours((2 * start - end, end)), |hour| {
            let mut rows = vec![
                ("", None, 400, 2_000, 300),
                ("referrer_source", None, 300, 1_500, 20),
                ("utm_campaign", None, 300, 1_500, 100),
            ];
            for i in 1..=values {
                let much = (values - i) / 4 + (i * 7 + hour) % 5 + 1;
                let people = much.unsigned_abs();
                rows.push(("path", Some(format!("/{i}")), people, much * 2, 0));
                rows.push(("goal", Some(format!("goal_{i}")), people, 0, much));
                if i < values {
                    rows.push(("referrer_source", Some(format!("site-{i}.example")), people, much + i % 3, much % 2));
                    rows.push(("utm_campaign", Some(format!("campaign {i}")), people, much, 0));
                }
            }
            rows
        })
        .await;
        let answer = days.overview(&app, environment, true).await;
        assert_eq!(answer, days.overview_of_every_row(&app, environment, true).await, "{values} values");
        for list in ["pages", "entry_pages", "sources", "campaigns", "events"] {
            assert_eq!(answer[list].as_array().map(Vec::len), Some(10), "{list}: {answer}");
        }
        assert!(answer["sources"][0]["referrer_source"].is_null(), "from nowhere, the most: {answer}");
        assert_eq!(answer["series"].as_array().map(Vec::len), Some(48));
        assert_eq!(answer["compare"]["totals"]["pageviews"], json!(48 * 2_000));
    }
}

/// One address that opens a page in the name of another browser ten times a second, for five hours: each a session with
/// a page and a source of its own.
#[tokio::test]
async fn an_overview_of_made_up_values_takes_little() {
    if !memory::alone("an_overview_of_made_up_values_takes_little") {
        return;
    }
    let app = spawn().await;
    let owner = app.setup_owner().await;
    let days = Days::until_today(1);
    let quiet = environment(&app, &owner, "Quiet").await;
    let environment = environment(&app, &owner, "Shop").await;
    store(&app, environment, hours(days.span()), |hour| {
        let mut rows = vec![("", None, 500, 36_000, 0)];
        for dim in ["path", "referrer_source", "utm_campaign", "goal"] {
            rows.extend((0..500).map(|i| (dim, Some(format!("{hour}-{i}{}", "x".repeat(150))), 1, 1, 1)));
        }
        rows
    })
    .await;
    sqlx::query(
        "INSERT INTO analytics_rollup_sessions (environment_id, hour, dim, value, sessions, bounced, pv, dur) \
         SELECT $1, $2 + (i % 5) * 3600000000, dim, '/' || repeat('x', 150) || i, 1, 1, 1, 0 \
         FROM generate_series(1, 180000) i, unnest(ARRAY['referrer_source', 'entry_page']) dim",
    )
    .bind(environment)
    .bind(days.span().0)
    .execute(&app.state.db)
    .await
    .unwrap();

    // The statements, the connections: what the first one takes.
    days.overview(&app, quiet, true).await;
    let started = std::time::Instant::now();
    let (answer, took) = memory::most(days.overview(&app, environment, true)).await;
    println!("an overview of 180,000 made-up entry pages and sources: {took} KiB in {:?}", started.elapsed());
    assert_eq!(answer["entry_pages"].as_array().map(Vec::len), Some(10), "{answer}");
    assert_eq!(answer["totals"]["pageviews"], json!(24 * 36_000), "{answer}");
    let started = std::time::Instant::now();
    let (_, before) = memory::most(days.overview_of_every_row(&app, environment, true)).await;
    println!("the same from every row: {} MiB in {:?}", before >> 10, started.elapsed());
    assert!(took < 24 << 10, "{took} KiB");
    assert!(before > 5 * (24 << 10), "that the limit says something: {before} KiB");
}

/// How long an overview of 30 days takes for a usual site, beside one that reads every row. Only said: the machine is
/// not ours alone, and neither is optimised here.
#[tokio::test]
async fn an_overview_of_a_usual_site() {
    // In a process of its own, whose output the run's log has.
    if !memory::alone("an_overview_of_a_usual_site") {
        return;
    }
    let app = spawn().await;
    let owner = app.setup_owner().await;
    let days = Days::until_today(30);
    let environment = environment(&app, &owner, "Shop").await;
    let (start, end) = days.span();
    store(&app, environment, hours((2 * start - end, end)), |hour| {
        let mut rows = vec![
            ("", None, 120, 400, 12),
            ("referrer_source", None, 60, 150, 6),
            ("utm_campaign", None, 100, 380, 12),
            ("utm_campaign", Some("december".to_owned()), 10, 20, 0),
        ];
        rows.extend((0..50).map(|i| ("path", Some(format!("/shop/{}", (hour + i) % 120)), 12, 8, 0)));
        rows.extend((1..20).map(|i| ("referrer_source", Some(format!("site-{}.example", (hour + i) % 60)), 5, 10, 0)));
        rows.extend((0..3).map(|i| ("goal", Some(format!("goal_{i}")), 4, 0, 4)));
        rows
    })
    .await;
    sqlx::raw_sql("ANALYZE analytics_rollup_hours, analytics_rollup_sessions").execute(&app.state.db).await.unwrap();
    for compared in [false, true] {
        let (mut now, mut before) = (Vec::new(), Vec::new());
        for _ in 0..5 {
            let started = std::time::Instant::now();
            let answer = days.overview(&app, environment, compared).await;
            now.push(started.elapsed());
            let started = std::time::Instant::now();
            assert_eq!(answer, days.overview_of_every_row(&app, environment, compared).await);
            before.push(started.elapsed());
        }
        now.sort();
        before.sort();
        let of = if compared { "30 days, compared with the 30 before" } else { "30 days" };
        println!("an overview of {of}: {:?} (from every row {:?})", now[2], before[2]);
    }
}
