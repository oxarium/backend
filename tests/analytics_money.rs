//! Analytics v2, money and privacy (insights.md "Money, privacy and delivery"): console
//! sign-ins become events in the operator's site, with the visitor hash the router gives that
//! site; attribution reaches the environment's shard. The shard is a fake on a Unix socket.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use common::TestApp;
use http::{Request, StatusCode};
use oxarium_backend::analytics::server::{account_user, visitor_hash};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Default)]
struct Shard {
    stored: Vec<Value>,
    asked: Vec<(String, Value)>,
}

fn serve(path: &Path, shard: Arc<Mutex<Shard>>) -> tokio::task::JoinHandle<()> {
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let keep = shard.clone();
    let ingest = move |body: Bytes| {
        let keep = keep.clone();
        async move {
            for line in body.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                keep.lock().unwrap().stored.push(serde_json::from_slice(line).unwrap());
            }
            StatusCode::ACCEPTED
        }
    };
    let query = move |axum::extract::Path(kind): axum::extract::Path<String>, body: Bytes| {
        let shard = shard.clone();
        async move {
            shard.lock().unwrap().asked.push((kind, serde_json::from_slice(&body).unwrap()));
            axum::Json(json!({ "rows": [], "totals": { "conversions": 0 } }))
        }
    };
    let router = axum::Router::new()
        .route("/internal/v1/ingest", axum::routing::post(ingest))
        .route("/internal/v1/query/{kind}", axum::routing::post(query));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    })
}

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..100 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn console_sign_ins_link_the_site_visitor_and_attribution_reaches_the_shard() {
    let dir = std::env::temp_dir().join(format!("oxa-money-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("analytics.sock");
    let app = TestApp::spawn_with(|env| {
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
        env.insert("ANALYTICS_V2".to_owned(), "on".to_owned());
        env.insert("ANALYTICS_V2_SHARD".to_owned(), format!("unix:{}", socket.display()));
        env.insert("PLATFORM_ANALYTICS_ENVIRONMENT".to_owned(), "acme/site".to_owned());
    })
    .await;
    let owner = app.setup_owner().await;
    let ws = app.get(&format!("/v1/workspaces/{}", owner.workspace_id), &owner.auth).await;
    assert_eq!(ws.body["slug"], "acme", "the setting names this workspace");
    let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Site").await;
    let r =
        app.patch(&format!("/v1/projects/{project}/analytics/settings"), &owner.auth, json!({ "enabled": true })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let shard = Arc::new(Mutex::new(Shard::default()));
    let server = serve(&socket, shard.clone());
    let worker = oxarium_backend::analytics::spawn_worker(&app.state);

    // A sign-in from a browser: the same visitor the router counts on the site today.
    let ua = "Mozilla/5.0 (X11; Linux x86_64) Test/1";
    let req = Request::post("/v1/auth/login")
        .header("content-type", "application/json")
        .header("origin", common::ORIGIN_OK)
        .header("user-agent", ua)
        .body(Body::from(json!({ "email": common::OWNER_EMAIL, "password": common::PASSWORD }).to_string()))
        .unwrap();
    let r = app.send(req).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    wait_for("the sign-in event", || shard.lock().unwrap().stored.iter().any(|e| e["name"] == "sign_in")).await;
    let event = shard.lock().unwrap().stored.iter().find(|e| e["name"] == "sign_in").cloned().unwrap();
    let salt = oxarium_backend::analytics::salt::current(&app.state).await.unwrap();
    let salt = data_encoding::BASE64.decode(salt.salt.as_bytes()).unwrap();
    assert_eq!(
        (&event["environment_id"], &event["source"], &event["user_id"]),
        (&json!(environment), &json!("platform"), &json!(account_user(owner.account_id))),
        "{event}"
    );
    assert_eq!(event["visitor"], json!(visitor_hash(&salt, project, app.peer.ip(), ua)), "{event}");

    // Attribution goes to the environment's shard, with the project's time zone added.
    let r = app
        .post(
            &format!("/v1/environments/{environment}/analytics/v2/attribution"),
            &owner.auth,
            json!({ "range": { "last": "30d" }, "model": "linear", "dimension": "utm_campaign" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (kind, body) = shard.lock().unwrap().asked.last().cloned().unwrap();
    assert_eq!(kind, "attribution");
    assert_eq!((&body["environment_id"], &body["model"]), (&json!(environment), &json!("linear")), "{body}");
    assert!(body["time_zone"].is_string(), "{body}");
    worker.abort();
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
