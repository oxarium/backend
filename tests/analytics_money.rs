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
    /// Erase requests, and whether the next answers say `done`.
    erased: Vec<Value>,
    erase_done: bool,
    dropped: Vec<Uuid>,
    /// Flush counts the shard serves, in flush order (insights.md `GET /internal/v1/counts`).
    counts: Vec<Value>,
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
    let erase_shard = shard.clone();
    let erase = move |body: Bytes| {
        let shard = erase_shard.clone();
        async move {
            let mut s = shard.lock().unwrap();
            s.erased.push(serde_json::from_slice(&body).unwrap());
            axum::Json(json!({ "done": s.erase_done }))
        }
    };
    let drop_shard = shard.clone();
    let drop_env = move |axum::extract::Path(env): axum::extract::Path<Uuid>| {
        let shard = drop_shard.clone();
        async move {
            shard.lock().unwrap().dropped.push(env);
            StatusCode::NO_CONTENT
        }
    };
    let counts_shard = shard.clone();
    let query = move |axum::extract::Path(kind): axum::extract::Path<String>, body: Bytes| {
        let shard = shard.clone();
        async move {
            shard.lock().unwrap().asked.push((kind, serde_json::from_slice(&body).unwrap()));
            axum::Json(json!({
                "rows": [{ "currency": "IDR", "purchases": 2, "revenue": 150000 }],
                "totals": { "conversions": 0, "visitors": 12, "pageviews": 30, "lcp_p75": 3000 },
                "compare": { "totals": { "visitors": 10, "lcp_p75": 2000 } },
                "pages": [{ "path": "/pricing", "visitors": 7 }],
            }))
        }
    };
    let counts = move |axum::extract::RawQuery(q): axum::extract::RawQuery| {
        let shard = counts_shard.clone();
        async move {
            let after = q
                .unwrap_or_default()
                .split('&')
                .find_map(|p| p.strip_prefix("after=").map(str::to_owned))
                .unwrap_or_default();
            let rows: Vec<Value> = shard
                .lock()
                .unwrap()
                .counts
                .iter()
                .filter(|c| c["flush_id"].as_str().unwrap() > after.as_str())
                .cloned()
                .collect();
            let next = rows.last().map_or(after, |c| c["flush_id"].as_str().unwrap().to_owned());
            axum::Json(json!({ "counts": rows, "next": next }))
        }
    };
    let files = move |axum::extract::Path(env): axum::extract::Path<Uuid>| async move {
        let path = format!("env={env}/day=2026-12-14/part-local-01a27a0ad8b677278b974d4c1a1b75c0-0.parquet");
        axum::Json(json!({ "environment_id": env, "files": [{ "day": "2026-12-14", "path": path, "size_bytes": 4 }] }))
    };
    let file = |axum::extract::Path(path): axum::extract::Path<String>| async move {
        assert!(path.ends_with(".parquet"), "{path}");
        Bytes::from_static(b"PAR1")
    };
    let router = axum::Router::new()
        .route("/internal/v1/ingest", axum::routing::post(ingest))
        .route("/internal/v1/query/{kind}", axum::routing::post(query))
        .route("/internal/v1/erase", axum::routing::post(erase))
        .route("/internal/v1/counts", axum::routing::get(counts))
        .route("/internal/v1/environments/{id}", axum::routing::delete(drop_env))
        .route("/internal/v1/environments/{id}/files", axum::routing::get(files))
        .route("/internal/v1/files/{*path}", axum::routing::get(file));
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    })
}

async fn count(app: &TestApp, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.state.db).await.unwrap()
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

#[tokio::test]
async fn erasures_and_purges_reach_the_shards_until_done() {
    let dir = std::env::temp_dir().join(format!("oxa-erase-{}", Uuid::now_v7().simple()));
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
    let ws = owner.workspace_id;
    let (project, site) = app.create_project(&owner.auth, ws, "Site").await;
    let staging = app.create_environment(&owner.auth, project, "staging").await;
    let r =
        app.patch(&format!("/v1/projects/{project}/analytics/settings"), &owner.auth, json!({ "enabled": true })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let shard = Arc::new(Mutex::new(Shard::default()));
    let server = serve(&socket, shard.clone());
    // Both environments are placed on the (only) shard.
    let forward = app.state.analytics.forwarder(app.state.config.analytics_v2.as_ref()).unwrap();
    for env in [site, staging] {
        forward.map.resolve(&app.state.db, &app.state.keyring, env).await.unwrap().unwrap();
    }

    // An end user's erasure goes out each minute until the shard has rewritten its files.
    oxarium_backend::analytics::erasure::request(&app.state.db, ws, "user-7").await.unwrap();
    oxarium_backend::analytics::erasure::tick(&app.state).await;
    {
        let s = shard.lock().unwrap();
        assert_eq!(s.erased.len(), 1);
        let mut envs: Vec<String> =
            s.erased[0]["environment_ids"].as_array().unwrap().iter().map(|e| e.as_str().unwrap().to_owned()).collect();
        envs.sort();
        let mut want = vec![site.to_string(), staging.to_string()];
        want.sort();
        assert_eq!((s.erased[0]["user_id"].clone(), envs), (json!("user-7"), want));
    }
    assert_eq!(count(&app, "SELECT count(*) FROM analytics_erasures WHERE done_at IS NULL AND tries = 1").await, 1);
    shard.lock().unwrap().erase_done = true;
    oxarium_backend::analytics::erasure::tick(&app.state).await;
    assert_eq!(count(&app, "SELECT count(*) FROM analytics_erasures WHERE done_at IS NOT NULL").await, 1);
    oxarium_backend::analytics::erasure::tick(&app.state).await;
    assert_eq!(shard.lock().unwrap().erased.len(), 2, "done: not sent again");

    // A member deleting their account: `account:<id>` in the site's workspace.
    let ann = app.add_member(&owner.auth, ws, "ann@example.com", "developer").await;
    let r = app.delete_json("/v1/me", &ann.auth, json!({ "confirm_email": "ann@example.com" })).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let user: String = sqlx::query_scalar("SELECT user_id FROM analytics_erasures WHERE done_at IS NULL")
        .fetch_one(&app.state.db)
        .await
        .unwrap();
    assert_eq!(user, account_user(ann.account_id));
    oxarium_backend::analytics::erasure::tick(&app.state).await;
    assert_eq!(shard.lock().unwrap().erased.last().unwrap()["user_id"], json!(account_user(ann.account_id)));

    // Deleting an environment drops its rows on the shard, after its placement is gone.
    let r = app.delete(&format!("/v1/environments/{staging}"), &owner.auth).await;
    assert!(r.status.is_success(), "{}", r.text);
    assert_eq!(count(&app, "SELECT count(*) FROM analytics_drops").await, 1);
    oxarium_backend::analytics::erasure::tick(&app.state).await;
    assert_eq!(shard.lock().unwrap().dropped, [staging]);
    assert_eq!(count(&app, "SELECT count(*) FROM analytics_drops").await, 0);

    // An account's erasure covers its own project's environments only: another project may know
    // somebody else by the same id.
    let (_, other) = app.create_project(&owner.auth, ws, "Other").await;
    forward.map.resolve(&app.state.db, &app.state.keyring, other).await.unwrap().unwrap();
    let sub = Uuid::now_v7();
    let account = oxarium_backend::enduser::users::ErasedAccount { project_id: project, id: sub };
    oxarium_backend::analytics::erasure::request_accounts(&app.state.db, ws, &[account]).await.unwrap();
    oxarium_backend::analytics::erasure::tick(&app.state).await;
    let last = shard.lock().unwrap().erased.last().unwrap().clone();
    assert_eq!((last["user_id"].clone(), last["environment_ids"].clone()), (json!(sub.to_string()), json!([site])));
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn settings_exports_and_digests() {
    let dir = std::env::temp_dir().join(format!("oxa-deliver-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("analytics.sock");
    let s3 = common::s3::FakeS3::start().await;
    let s3_host = s3.endpoint.trim_start_matches("http://").to_owned();
    let app = TestApp::spawn_with(|env| {
        for (k, v) in [
            ("APPS_DOMAIN", "apps.example.test".to_owned()),
            ("HTTP_ROUTER_IMAGE", "registry.example/oxarium-http-router:0.4.0".to_owned()),
            ("ANALYTICS_V2", "on".to_owned()),
            ("ANALYTICS_V2_SHARD", format!("unix:{}", socket.display())),
            ("BACKUP_S3_ENDPOINT", s3.endpoint.clone()),
            ("BACKUP_S3_BUCKET", common::s3::BUCKET.to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
            ("OUTBOUND_ALLOW_HOSTS", s3_host.clone()),
            ("MAIL_CAPTURE", "on".to_owned()),
            ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none".to_owned()),
            ("MAIL_FROM", "Oxarium <login@example.test>".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (project, production) = app.create_project(&owner.auth, ws, "Shop").await;
    let staging = app.create_environment(&owner.auth, project, "staging").await;
    let r =
        app.patch(&format!("/v1/projects/{project}/analytics/settings"), &owner.auth, json!({ "enabled": true })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let shard = Arc::new(Mutex::new(Shard::default()));
    let server = serve(&socket, shard.clone());
    let dev = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    let settings = format!("/v1/projects/{project}/analytics/v2/settings");

    // Settings: viewers read; only admins (humans) change digests and destinations.
    let r = app.get(&settings, &dev.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["digest"]["schedule"], "off");
    assert_eq!(r.body["environments"].as_array().unwrap().len(), 2, "{}", r.text);
    app.put(&settings, &dev.auth, json!({ "digest": { "schedule": "weekly" } }))
        .await
        .assert(StatusCode::FORBIDDEN, "");
    let stranger = Uuid::now_v7();
    let r = app
        .put(&settings, &owner.auth, json!({ "digest": { "email_member_ids": [owner.account_id, stranger] } }))
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let r = app
        .put(&settings, &owner.auth, json!({ "digest": { "telegram": { "bot_token": "nope", "chat_id": "-100" } } }))
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let bot = "123456:AAbbCCddEEffGGhhIIjjKKllMMnnOOppQQ";
    let secret = "export-secret-key-9876543210";
    let r = app
        .put(
            &settings,
            &owner.auth,
            json!({
                "digest": { "schedule": "weekly", "email_member_ids": [owner.account_id, dev.account_id],
                            "telegram": { "bot_token": bot, "chat_id": "-100123" } },
                "export": { "destination": { "endpoint": s3.endpoint, "bucket": common::s3::BUCKET, "prefix": "acme",
                                             "access_key_id": "test-access-key", "secret_access_key": secret } },
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["digest"]["telegram"], json!({ "chat_id": "-100123", "bot_token": { "set": true } }));
    assert_eq!(r.body["export"]["destination"]["secret_access_key"], json!({ "set": true }));
    assert_eq!(r.body["export"]["destination"]["prefix"], "acme/");
    assert!(!r.text.contains(bot) && !r.text.contains(secret), "secrets never come back");
    // A blocked endpoint (not https, not allowed) is refused.
    let r = app
        .put(
            &settings,
            &owner.auth,
            json!({ "export": { "destination": { "endpoint": "http://10.0.0.1:9000", "bucket": "b-1", "access_key_id": "k" } } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);

    // Exports: to Oxarium's storage with links, one a day; to the workspace's bucket.
    let exports = format!("/v1/environments/{production}/analytics/v2/exports");
    let body = json!({ "from": "2026-12-14", "to": "2026-12-14" });
    app.post(&exports, &dev.auth, body.clone()).await.assert(StatusCode::FORBIDDEN, "");
    let r = app.post(&exports, &owner.auth, body.clone()).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text);
    assert_eq!(r.body["status"], "preparing");
    let id = r.body["id"].as_str().unwrap().to_owned();
    let r = app.post(&exports, &owner.auth, body.clone()).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text);
    let staged = format!("/v1/environments/{staging}/analytics/v2/exports");
    let r = app
        .post(&staged, &owner.auth, json!({ "from": "2026-12-14", "to": "2026-12-14", "destination": "bucket" }))
        .await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text);
    oxarium_backend::service::analytics_delivery::tick(&app.state).await;
    let r = app.get(&exports, &owner.auth).await;
    let first = &r.body["data"][0];
    assert_eq!((first["id"].as_str(), first["status"].as_str()), (Some(id.as_str()), Some("ready")), "{}", r.text);
    // This storage is inside: the link leads through the console.
    let file = app.open_link(first["files"][0]["url"].as_str().unwrap()).await;
    assert_eq!((file.status, file.text.as_str()), (StatusCode::OK, "PAR1"));
    assert_eq!(first["files"][0]["size_bytes"], 4);
    // The fake keeps keys as sent (percent-encoded); S3 decodes them.
    let keys: Vec<String> = s3.keys().iter().map(|k| k.replace("%3D", "=")).collect();
    assert!(keys.iter().any(|k| k.starts_with(&format!("exports/{ws}/analytics/{id}/env={production}/"))), "{keys:?}");
    assert!(keys.iter().any(|k| k.starts_with(&format!("acme/env={staging}/day=2026-12-14/"))), "{keys:?}");
    let r = app.get(&staged, &owner.auth).await;
    assert_eq!(r.body["data"][0]["status"], "ready", "{}", r.text);
    assert_eq!(r.body["data"][0]["files"][0]["url"], Value::Null, "the workspace's bucket: no link");
    let subjects: Vec<String> = app.state.mailer.captured().into_iter().map(|m| m.subject).collect();
    assert_eq!(subjects.iter().filter(|s| s.as_str() == "Your analytics export is ready").count(), 2, "{subjects:?}");

    // The digest test goes to the caller only, with the shard's numbers.
    let r = app.post_empty(&format!("{settings}/digest/test"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let digest = app.state.mailer.captured().into_iter().find(|m| m.subject.contains("analytics for")).unwrap();
    assert_eq!(digest.to, common::OWNER_EMAIL);
    assert!(digest.text.contains("Visitors: 12 (+20%)") && digest.text.contains("/pricing"), "{}", digest.text);
    assert!(digest.text.contains("LCP p75 got worse"), "{}", digest.text);
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Stored v2 events feed the `analytics_events` meter once per shard and flush; an environment
/// without v2 counts keeps its v1 page views (platform-billing.md "Meters").
#[tokio::test]
async fn stored_events_feed_the_usage_meter_once() {
    use oxarium_backend::analytics::meter;
    let dir = std::env::temp_dir().join(format!("oxa-meter-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("analytics.sock");
    let app = TestApp::spawn_with(|env| {
        // The usage view is a cloud route.
        common::cloud(env);
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
        env.insert("ANALYTICS_V2".to_owned(), "on".to_owned());
        env.insert("ANALYTICS_V2_SHARD".to_owned(), format!("unix:{}", socket.display()));
    })
    .await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (project, site) = app.create_project(&owner.auth, ws, "Site").await;
    let staging = app.create_environment(&owner.auth, project, "staging").await;
    let legacy = app.create_environment(&owner.auth, project, "legacy").await;
    let shard = Arc::new(Mutex::new(Shard::default()));
    let server = serve(&socket, shard.clone());
    let forward = app.state.analytics.forwarder(app.state.config.analytics_v2.as_ref()).unwrap();
    forward.map.resolve(&app.state.db, &app.state.keyring, site).await.unwrap().unwrap();

    // Today in WIB, the meter's day.
    let today = (time::OffsetDateTime::now_utc() + time::Duration::hours(7)).date().to_string();
    let row = |flush: &str, env: Uuid, events: i64| {
        json!({ "flush_id": flush, "environment_id": env, "workspace_id": null, "project_id": null,
                "day": today, "events": events })
    };
    shard.lock().unwrap().counts = vec![
        row("01a", site, 40),
        row("01b", site, 2),
        row("01b", staging, 5),
        // An environment the control plane doesn't know, and the shard knows no owner of: skipped.
        row("01b", Uuid::now_v7(), 9),
    ];
    // v1 page views: staging has v2 counts, so they are not counted; legacy has none.
    for (env, views) in [(staging, 100), (legacy, 30)] {
        sqlx::query(
            "INSERT INTO analytics_daily (environment_id, day, dimension, key, pageviews) VALUES ($1, $2::date, 0, '', $3)",
        )
        .bind(env)
        .bind(&today)
        .bind(views)
        .execute(&app.owner_db)
        .await
        .unwrap();
    }
    let events = async || -> f64 {
        let r = app.get(&format!("/v1/workspaces/{ws}/usage"), &owner.auth).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let meters = r.body["meters"].as_array().unwrap();
        let m = meters.iter().find(|m| m["meter"] == "analytics_events").expect("the meter");
        m["quantity"].as_f64().unwrap()
    };
    assert_eq!(events().await, 130.0, "v1 only before the first read");

    meter::tick(&app.state).await;
    assert_eq!(count(&app, "SELECT count(*) FROM analytics_event_counts").await, 3);
    assert_eq!(events().await, 40.0 + 2.0 + 5.0 + 30.0);
    // Read again: nothing new after the cursor.
    meter::tick(&app.state).await;
    assert_eq!(events().await, 77.0);
    // A shard answering the same flushes again (a lost cursor): stored once.
    sqlx::query("DELETE FROM analytics_count_cursors").execute(&app.owner_db).await.unwrap();
    meter::tick(&app.state).await;
    assert_eq!(events().await, 77.0);
    // A later flush moves the meter.
    shard.lock().unwrap().counts.push(row("01c", site, 3));
    meter::tick(&app.state).await;
    assert_eq!(events().await, 80.0);
    let cursor: String =
        sqlx::query_scalar("SELECT flush_id FROM analytics_count_cursors").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(cursor, "01c");
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
