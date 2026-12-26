#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]
//! Embedded analytics (self-host default without a shard): realtime from
//! memory, overview from the Postgres rollups, the rest `501`.

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::memory;
use oxarium_backend::analytics::embedded::Embedded;
use oxarium_backend::analytics::event::{Target, WireEvent};
use oxarium_backend::analytics::{self, Chunk};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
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
