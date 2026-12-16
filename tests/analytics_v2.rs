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
        let f = app
            .state
            .analytics
            .forward
            .get()
            .map(|f| (f.buffered(), f.stats.retries.load(std::sync::atomic::Ordering::Relaxed)));
        let s = shard.lock().unwrap();
        assert_eq!(
            s.stored.len(),
            3,
            "tries {:?}, forward (buffered, retries) {f:?}, socket exists {}",
            s.tries,
            socket.exists()
        );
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

/// A fake shard's query routes: echoes what it was asked, or a problem.
fn serve_queries(path: &Path) -> tokio::task::JoinHandle<()> {
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let answer = |axum::extract::Path(kind): axum::extract::Path<String>, axum::Json(body): axum::Json<Value>| async move {
        match body["metrics"][0].as_str() {
            Some("bad") => (
                StatusCode::UNPROCESSABLE_ENTITY,
                axum::Json(json!({ "code": "invalid", "detail": "unknown metric \"bad\"" })),
            )
                .into_response(),
            Some("slow") => (
                StatusCode::UNPROCESSABLE_ENTITY,
                axum::Json(json!({ "code": "query_too_large", "detail": "over 10 s" })),
            )
                .into_response(),
            Some("busy") => (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "3")]).into_response(),
            _ => axum::Json(json!({ "kind": kind, "got": body })).into_response(),
        }
    };
    let router = axum::Router::new().route("/internal/v1/query/{kind}", axum::routing::post(answer));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    })
}

#[tokio::test]
async fn v2_answers_check_access_and_ask_the_shard() {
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
    let r = app
        .patch(
            &format!("/v1/projects/{project}/analytics/settings"),
            &owner.auth,
            json!({ "enabled": true, "time_zone": "Asia/Jakarta" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let base = format!("/v1/environments/{environment}/analytics/v2");

    // Down: 503 with Retry-After.
    let r = app.post(&format!("{base}/query"), &owner.auth, json!({ "metrics": ["visitors"] })).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text);

    let _shard = serve_queries(&socket);
    let query = json!({ "range": { "last": "7d" }, "metrics": ["visitors"] });
    let r = app.post(&format!("{base}/query"), &owner.auth, query.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["kind"], "query");
    assert_eq!(r.body["got"]["environment_id"], json!(environment), "the backend names the environment");
    assert_eq!(r.body["got"]["time_zone"], "Asia/Jakarta", "the project's time zone by default");
    assert_eq!(r.body["got"]["metrics"], json!(["visitors"]));
    let r = app
        .post(&format!("{base}/overview"), &owner.auth, json!({ "range": { "last": "7d" }, "time_zone": "UTC" }))
        .await;
    assert_eq!((r.body["kind"].as_str(), r.body["got"]["time_zone"].as_str()), (Some("overview"), Some("UTC")));
    for kind in ["funnel", "retention", "paths"] {
        let r = app.post(&format!("{base}/{kind}"), &owner.auth, json!({ "range": { "last": "7d" } })).await;
        assert_eq!((r.status, r.body["kind"].as_str()), (StatusCode::OK, Some(kind)), "{}", r.text);
        assert_eq!(r.body["got"]["time_zone"], "Asia/Jakarta");
    }
    assert_eq!(app.post(&format!("{base}/sql_drop"), &owner.auth, json!({})).await.status, StatusCode::NOT_FOUND);
    let r = app.get(&format!("{base}/realtime"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["got"], json!({ "environment_id": environment }));
    // Identified users and a timeline: GET with query parameters.
    let r = app.get(&format!("{base}/users?last=30d&search=u&sort=revenue&limit=20"), &owner.auth).await;
    assert_eq!((r.status, r.body["kind"].as_str()), (StatusCode::OK, Some("users")), "{}", r.text);
    assert_eq!(
        r.body["got"],
        json!({ "environment_id": environment, "range": { "last": "30d" }, "search": "u", "sort": "revenue",
                "limit": 20, "time_zone": "Asia/Jakarta" })
    );
    let r = app.get(&format!("{base}/users/u%201?before=2026-12-01T00:00:00Z&limit=5"), &owner.auth).await;
    assert_eq!((r.status, r.body["kind"].as_str()), (StatusCode::OK, Some("user")), "{}", r.text);
    assert_eq!((r.body["got"]["user_id"].as_str(), r.body["got"]["limit"].as_i64()), (Some("u 1"), Some(5)));
    assert_eq!(
        app.get(&format!("{base}/users?last=7d&from=2026-12-01"), &owner.auth).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(app.get(&format!("{base}/users/u1?sort=events"), &owner.auth).await.status, StatusCode::BAD_REQUEST);

    // The caller cannot pick another environment through the body.
    let r = app
        .post(&format!("{base}/query"), &owner.auth, json!({ "environment_id": Uuid::nil(), "metrics": ["visitors"] }))
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    // The shard's refusals keep their meaning.
    let r = app.post(&format!("{base}/query"), &owner.auth, json!({ "metrics": ["bad"] })).await;
    assert_eq!(
        (r.status, r.body["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("validation_failed")),
        "{}",
        r.text
    );
    assert!(r.body["detail"].as_str().unwrap().contains("unknown metric"));
    let r = app.post(&format!("{base}/query"), &owner.auth, json!({ "metrics": ["slow"] })).await;
    assert_eq!(r.body["code"], "query_too_large", "{}", r.text);
    let r = app.post(&format!("{base}/query"), &owner.auth, json!({ "metrics": ["busy"] })).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);

    // Viewers read; an unknown environment is 404; a token needs metrics:read.
    let viewer = app.add_member(&owner.auth, owner.workspace_id, "viewer@example.test", "viewer").await;
    assert_eq!(app.post(&format!("{base}/query"), &viewer.auth, query.clone()).await.status, StatusCode::OK);
    let r =
        app.post(&format!("/v1/environments/{}/analytics/v2/query", Uuid::now_v7()), &owner.auth, query.clone()).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    // The SQL console: developers and up; audited by hash, never the text.
    let statement = json!({ "sql": "SELECT count(*) FROM events -- secret-marker" });
    let r = app.post(&format!("{base}/sql"), &viewer.auth, statement.clone()).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    let r = app.post(&format!("{base}/sql"), &owner.auth, statement.clone()).await;
    assert_eq!((r.status, r.body["kind"].as_str()), (StatusCode::OK, Some("sql")), "{}", r.text);
    assert_eq!(r.body["got"]["environment_id"], json!(environment));
    assert!(r.body["got"].get("time_zone").is_none());
    let audit: Vec<Value> = sqlx::query_scalar("SELECT metadata FROM audit_events WHERE action = 'analytics.sql_run'")
        .fetch_all(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(audit.len(), 1, "one run audited (the viewer was refused first)");
    assert_eq!(audit[0]["sql_sha256"].as_str().map(str::len), Some(64));
    assert!(!audit[0].to_string().contains("secret-marker"), "{}", audit[0]);
    let meta = app.get("/v1/meta", &owner.auth).await;
    assert!(meta.text.contains("analytics_v2"), "{}", meta.text);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn annotations_are_notes_and_production_deployments() {
    let app = TestApp::spawn_with(|env| {
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
    })
    .await;
    let owner = app.setup_owner().await;
    let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let r = app
        .patch(
            &format!("/v1/projects/{project}/analytics/settings"),
            &owner.auth,
            json!({ "time_zone": "Asia/Jakarta" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let base = format!("/v1/projects/{project}/analytics/annotations");

    let r = app.post(&base, &owner.auth, json!({ "date": "2026-12-01", "text": "Black Friday email" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let note = r.body["id"].as_str().unwrap().to_owned();
    assert_eq!((r.body["kind"].as_str(), r.body["date"].as_str()), (Some("note"), Some("2026-12-01")));
    for bad in [json!({ "date": "2026-13-01", "text": "x" }), json!({ "date": "2026-12-01", "text": " " })] {
        assert_eq!(app.post(&base, &owner.auth, bad).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    // A release that went live at 18:30 UTC is on the next day in Jakarta;
    // a failed one and a preview are not annotations.
    let preview: Uuid = sqlx::query_scalar(
        "INSERT INTO environments (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, 'pr-1', 'preview') RETURNING id",
    )
    .bind(Uuid::now_v7())
    .bind(project)
    .bind(owner.workspace_id)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    for (number, env, status) in [(1, environment, "ready"), (2, environment, "failed"), (1, preview, "ready")] {
        sqlx::query(
            "INSERT INTO deployments (id, number, workspace_id, project_id, environment_id, status, source_type, git, \
             created_by_type, created_by_name, switched_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'git', $7, 'system', 'github', '2026-12-01T18:30:00Z')",
        )
        .bind(Uuid::now_v7())
        .bind(number)
        .bind(owner.workspace_id)
        .bind(project)
        .bind(env)
        .bind(status)
        .bind(json!({ "sha": "0123456789abcdef0123456789abcdef01234567", "message": "Faster checkout" }))
        .execute(&app.owner_db)
        .await
        .unwrap();
    }
    let r = app.get(&format!("{base}?from=2026-11-25&to=2026-12-05"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let data = r.body["data"].as_array().unwrap();
    assert_eq!(data.len(), 2, "{}", r.text);
    assert_eq!((data[0]["kind"].as_str(), data[0]["text"].as_str()), (Some("note"), Some("Black Friday email")));
    assert_eq!(
        (data[1]["kind"].as_str(), data[1]["date"].as_str(), data[1]["text"].as_str()),
        (Some("deployment"), Some("2026-12-02"), Some("Deployment #1: Faster checkout"))
    );
    assert_eq!(
        app.get(&format!("{base}?from=2026-12-05&to=2026-12-01"), &owner.auth).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Viewers read; developers and up write.
    let viewer = app.add_member(&owner.auth, owner.workspace_id, "viewer@example.test", "viewer").await;
    assert_eq!(app.get(&format!("{base}?from=2026-11-25&to=2026-12-05"), &viewer.auth).await.status, StatusCode::OK);
    let r = app.post(&base, &viewer.auth, json!({ "date": "2026-12-01", "text": "mine" })).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_eq!(app.delete(&format!("{base}/{note}"), &viewer.auth).await.status, StatusCode::FORBIDDEN);

    assert_eq!(app.delete(&format!("{base}/{note}"), &owner.auth).await.status, StatusCode::NO_CONTENT);
    assert_eq!(app.delete(&format!("{base}/{note}"), &owner.auth).await.status, StatusCode::NOT_FOUND);
    let audit: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_events WHERE action LIKE 'analytics.annotation_%' ORDER BY occurred_at",
    )
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(audit, ["analytics.annotation_created", "analytics.annotation_deleted"]);
}
