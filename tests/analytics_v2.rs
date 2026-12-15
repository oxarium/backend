//! Analytics v2 forwarding (insights.md "Backend → `oxa-analytics`"): the
//! writer counts v1, then forwards the events to the shard; a busy shard
//! gets the same batch id again; an unreachable one makes batches wait.
//! The shard here is a fake on a Unix socket that records what it stores.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use common::TestApp;
use oxarium_backend::analytics::event::WireEvent;
use oxarium_backend::analytics::{self, Chunk};
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Default)]
struct Shard {
    /// Every request's batch id, in order (refused ones too).
    tries: Vec<String>,
    /// Stored events (each batch id once).
    stored: Vec<Value>,
    stored_ids: Vec<String>,
    busy_left: u32,
}

/// Serves the fake shard on `path` until the returned task is aborted.
fn serve(path: &Path, shard: Arc<Mutex<Shard>>) -> tokio::task::JoinHandle<()> {
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let ingest = move |headers: HeaderMap, body: Bytes| {
        let shard = shard.clone();
        async move {
            let id = headers.get("x-batch-id").unwrap().to_str().unwrap().to_owned();
            let mut s = shard.lock().unwrap();
            s.tries.push(id.clone());
            if s.busy_left > 0 {
                s.busy_left -= 1;
                return (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "1")]).into_response();
            }
            if !s.stored_ids.contains(&id) {
                s.stored_ids.push(id);
                for line in body.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                    s.stored.push(serde_json::from_slice(line).unwrap());
                }
            }
            StatusCode::ACCEPTED.into_response()
        }
    };
    let router = axum::Router::new().route("/internal/v1/ingest", axum::routing::post(ingest));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    })
}

async fn chunk(app: &TestApp, environment: Uuid, events: &[Value]) -> Chunk {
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

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn events_are_forwarded_once_through_busy_and_down_shards() {
    let dir: PathBuf = std::env::temp_dir().join(format!("oxa-an2-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("analytics.sock");
    let app = TestApp::spawn_with(|env| {
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
        env.insert("ANALYTICS_V2".to_owned(), "on".to_owned());
        env.insert("ANALYTICS_V2_SHARD".to_owned(), format!("unix:{}", socket.display()));
    })
    .await;
    let owner = app.setup_owner().await;
    let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let r =
        app.patch(&format!("/v1/projects/{project}/analytics/settings"), &owner.auth, json!({ "enabled": true })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // Busy at first: the batch waits and is sent again with the same id.
    let shard = Arc::new(Mutex::new(Shard { busy_left: 1, ..Shard::default() }));
    let server = serve(&socket, shard.clone());
    let worker = analytics::spawn_worker(&app.state);
    let events = [
        json!({ "path": "/", "visitor": "00000000000000aa", "referrer": "google", "utm_source": "news" }),
        json!({ "path": "/pricing", "visitor": "00000000000000aa" }),
        json!({ "name": "signup", "visitor": "00000000000000bb" }),
    ];
    app.state.analytics.push(chunk(&app, environment, &events).await);
    app.state.analytics.flushed().await;
    for _ in 0..100 {
        if shard.lock().unwrap().stored.len() == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    {
        let f = app.state.analytics.forward.get().map(|f| (f.buffered(), f.stats.retries.load(std::sync::atomic::Ordering::Relaxed)));
        let s = shard.lock().unwrap();
        assert_eq!(s.stored.len(), 3, "tries {:?}, forward (buffered, retries) {f:?}, socket exists {}", s.tries, socket.exists());
    }
    {
        let s = shard.lock().unwrap();
        assert_eq!(s.tries.len(), 2, "{:?}", s.tries);
        assert_eq!(s.tries[0], s.tries[1], "a retry keeps its batch id");
        let first = &s.stored[0];
        assert_eq!(first["environment_id"], json!(environment));
        assert_eq!(first["project_id"], json!(project));
        assert_eq!((first["name"].as_str(), first["path"].as_str()), (Some("pageview"), Some("/")));
        assert_eq!((first["referrer"].as_str(), first["utm_source"].as_str()), (Some("google"), Some("news")));
        assert_eq!(first["visitor"], "00000000000000aa");
        assert_eq!((s.stored[2]["name"].as_str(), s.stored[2]["path"].as_str()), (Some("signup"), None));
    }
    let forward = app.state.analytics.forward.get().expect("v2 is on").clone();
    assert_eq!(forward.stats.forwarded.load(std::sync::atomic::Ordering::Relaxed), 3);
    // v1 still counts.
    let counted: i64 =
        sqlx::query_scalar("SELECT coalesce(sum(pageviews), 0)::bigint FROM analytics_daily WHERE environment_id = $1")
            .bind(environment)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert!(counted > 0, "v1 counters are kept");

    // Down: ingest is not refused, events wait, and arrive once it is back.
    server.abort();
    let _ = std::fs::remove_file(&socket);
    app.state
        .analytics
        .push(chunk(&app, environment, &[json!({ "path": "/late", "visitor": "00000000000000cc" })]).await);
    app.state.analytics.flushed().await;
    assert!(app.state.analytics.has_room(1), "an unreachable shard never refuses ingest");
    wait_for("a retry against the missing socket", || {
        forward.stats.retries.load(std::sync::atomic::Ordering::Relaxed) >= 2
    })
    .await;
    assert_eq!(forward.buffered(), 1);
    let _server = serve(&socket, shard.clone());
    wait_for("the late event", || shard.lock().unwrap().stored.len() == 4).await;
    assert_eq!(shard.lock().unwrap().stored[3]["path"], "/late");
    assert_eq!(forward.buffered(), 0);

    analytics::shutdown(&app.state, worker).await;
    let _ = std::fs::remove_dir_all(&dir);
}
