//! Webhooks (auth.md "Webhooks", `openapi.yaml` tag `webhooks`): endpoints
//! and their limits, permissions and URL rules; the queue, signing,
//! retries, disabling, redelivery, test events, key rotation and the
//! well-known key document; the Workspace DB outbox relay.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::web::{Answer, FakeWeb};
use common::{TestApp, User};
use data_encoding::BASE64;
use http::StatusCode;
use oxarium_backend::webhooks::{self, NewEvent};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use uuid::Uuid;

const AUTH_DOMAIN: &str = "auth.example.test";

async fn spawn(web: &FakeWeb) -> TestApp {
    let host = web.host.clone();
    TestApp::spawn_with(|env| {
        for (k, v) in [
            ("POSTGRES_IMAGE", "registry.example/postgres:18"),
            ("ROUTER_IMAGE", "registry.example/oxarium-router:0.4.0"),
            ("BACKUP_S3_ENDPOINT", "http://127.0.0.1:9"),
            ("BACKUP_S3_BUCKET", "backups"),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key"),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789"),
            ("APPS_DOMAIN", "apps.example.test"),
            ("HTTP_ROUTER_IMAGE", "registry.example/http-router:1"),
            ("AUTH_DOMAIN", AUTH_DOMAIN),
            ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none"),
            ("MAIL_FROM", "Oxarium <login@example.test>"),
            ("MAIL_CAPTURE", "on"),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), host);
    })
    .await
}

fn hooks(env: Uuid) -> String {
    format!("/v1/environments/{env}/webhooks")
}

async fn enqueue(app: &TestApp, event_type: &str, env: Uuid, data: Value) -> Option<Uuid> {
    let mut tx = app.db.begin().await.unwrap();
    let id = webhooks::enqueue(
        &mut tx,
        &NewEvent { id: None, event_type, environment_id: env, subject: Some("ana@example.test"), data: &data },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    id
}

/// Runs the queue until nothing is due and every attempt it started is recorded.
async fn drain(app: &TestApp) {
    for _ in 0..400 {
        webhooks::run_due(&app.state).await.unwrap();
        let due: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM webhook_deliveries d JOIN webhook_endpoints w ON w.id = d.endpoint_id \
             WHERE d.status = 'retrying' AND w.enabled AND d.next_attempt_at <= now()",
        )
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
        if due == 0 && app.state.webhooks.in_flight() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("webhook queue does not drain");
}

/// Makes every queued retry due now.
async fn due_now(app: &TestApp) {
    sqlx::query("UPDATE webhook_deliveries SET next_attempt_at = now() WHERE status = 'retrying'")
        .execute(&app.owner_db)
        .await
        .unwrap();
}

async fn setup(app: &TestApp) -> (User, Uuid, Uuid, Uuid) {
    let owner = app.setup_owner().await;
    let (project, prod) = app.create_project(&owner.auth, owner.workspace_id, "shop").await;
    let preview = app.create_environment(&owner.auth, project, "pr-1").await;
    (owner, project, prod, preview)
}

#[tokio::test]
async fn endpoints_limits_permissions_and_url_rules() {
    let web = FakeWeb::start().await;
    let app = spawn(&web).await;
    let (owner, _project, prod, preview) = setup(&app).await;
    let auth = &owner.auth;

    // URL rules: https to public addresses; http only for `<service>.internal`.
    for (url, code) in [
        ("https://127.0.0.1/hook", "private_address"),
        ("https://10.1.2.3/hook", "private_address"),
        ("https://169.254.169.254/latest", "private_address"),
        ("https://[::1]/hook", "private_address"),
        ("https://localhost/hook", "private_address"),
        ("http://example.com/hook", "invalid_format"),
        ("https://user:pw@example.com/hook", "invalid_format"),
        ("ftp://example.com/", "invalid_format"),
    ] {
        let r = app.post(&hooks(prod), auth, json!({ "url": url })).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(r.body["errors"][0]["field"], "url", "{url}: {}", r.text);
        assert_eq!(r.body["errors"][0]["code"], code, "{url}: {}", r.text);
    }
    let r = app.post(&hooks(prod), auth, json!({ "url": web.url("/h"), "events": ["user.nope"] })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["field"], "events[0]");
    let r = app.post(&hooks(prod), auth, json!({ "url": web.url("/h"), "extra": 1 })).await;
    assert!(r.status.is_client_error(), "{}", r.text);

    let r = app.post(&hooks(prod), auth, json!({ "url": "http://api.internal/hooks" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.body["events"], json!(["*"]));
    assert_eq!(r.body["enabled"], true);
    assert_eq!(r.body["disabled_reason"], Value::Null);
    assert_eq!(r.body["last_delivery"], Value::Null);
    for i in 0..4 {
        let r = app.post(&hooks(prod), auth, json!({ "url": web.url(&format!("/h{i}")), "enabled": i != 0 })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        if i == 0 {
            assert_eq!(r.body["disabled_reason"], "by_user");
        }
    }
    let r = app.post(&hooks(prod), auth, json!({ "url": web.url("/h5") })).await;
    r.assert(StatusCode::CONFLICT, "webhook_limit_reached");
    let list = app.get(&hooks(prod), auth).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text);
    assert_eq!(list.body["data"].as_array().unwrap().len(), 5);
    assert_eq!(list.body["limits"]["webhooks_per_environment"], 5);
    let keys = list.body["signing_keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert!(keys[0]["key_id"].as_str().unwrap().starts_with("whk_"));
    assert_eq!(BASE64.decode(keys[0]["public_key"].as_str().unwrap().as_bytes()).unwrap().len(), 32);
    assert_eq!(keys[0]["retires_at"], Value::Null);

    // Developers write preview endpoints only; production needs an admin.
    let dev = app.add_member(auth, owner.workspace_id, "dev@example.test", "developer").await;
    let r = app.post(&hooks(prod), &dev.auth, json!({ "url": web.url("/d") })).await;
    r.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = app.post(&hooks(preview), &dev.auth, json!({ "url": web.url("/d") })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let preview_hook = r.id_at("/id");
    assert_eq!(app.get(&hooks(prod), &dev.auth).await.status, StatusCode::OK);
    let viewer = app.add_member(auth, owner.workspace_id, "viewer@example.test", "viewer").await;
    app.get(&hooks(prod), &viewer.auth).await.assert(StatusCode::FORBIDDEN, "forbidden");

    // Change and delete.
    let r = app
        .patch(
            &format!("/v1/webhooks/{preview_hook}"),
            &dev.auth,
            json!({ "events": ["user.deleted", "user.deleted"], "enabled": false }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["events"], json!(["user.deleted"]));
    assert_eq!(r.body["disabled_reason"], "by_user");
    let r =
        app.patch(&format!("/v1/webhooks/{preview_hook}"), &dev.auth, json!({ "url": "https://192.168.1.1/x" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(app.delete(&format!("/v1/webhooks/{preview_hook}"), &dev.auth).await.status, StatusCode::NO_CONTENT);
    app.delete(&format!("/v1/webhooks/{preview_hook}"), &dev.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    let actions: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_events WHERE action LIKE 'webhook.%' ORDER BY id")
            .fetch_all(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(actions.iter().filter(|a| *a == "webhook.created").count(), 6);
    assert!(actions.contains(&"webhook.updated".to_owned()) && actions.contains(&"webhook.deleted".to_owned()));
}

fn verify(public_key: &[u8], timestamp: &str, body: &[u8], signature: &str) -> bool {
    let mut message = timestamp.as_bytes().to_vec();
    message.push(b'.');
    message.extend_from_slice(body);
    let sig = BASE64.decode(signature.as_bytes()).unwrap();
    UnparsedPublicKey::new(&ED25519, public_key).verify(&message, &sig).is_ok()
}

/// An idle queue lets the worker sleep: nothing queued is `None`, not "due
/// now", and a retry of a disabled endpoint does not count.
#[tokio::test]
async fn an_idle_queue_is_not_due() {
    let web = FakeWeb::start().await;
    web.on(|_| Answer::empty(500));
    let app = spawn(&web).await;
    let next = || oxarium_backend::repo::webhooks::next_due_in(&app.db);
    assert_eq!(next().await.unwrap(), None, "no deliveries at all");
    let (owner, _, prod, _) = setup(&app).await;
    let hook = app.post(&hooks(prod), &owner.auth, json!({ "url": web.url("/h") })).await.id_at("/id");
    enqueue(&app, "user.created", prod, json!({})).await.unwrap();
    drain(&app).await;
    let wait = next().await.unwrap().expect("the failed attempt is retried");
    assert!(wait > 0.0, "the retry is in the future: {wait}");
    due_now(&app).await;
    assert!(next().await.unwrap().is_some_and(|s| s <= 0.0), "overdue");
    let r = app.patch(&format!("/v1/webhooks/{hook}"), &owner.auth, json!({ "enabled": false })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(next().await.unwrap(), None, "the claim never takes a disabled endpoint's retry");
}

/// Order 31 W1: one endpoint never holds the queue. A claim gives an
/// endpoint at most 4 attempts in flight on this replica, and redeliver and
/// test are limited per endpoint.
#[tokio::test]
async fn one_endpoint_cannot_hold_the_queue() {
    let web = FakeWeb::start().await;
    web.on(|_| Answer::empty(204));
    let app = spawn(&web).await;
    let (owner, _, prod, _) = setup(&app).await;
    let auth = &owner.auth;
    let slow = app.post(&hooks(prod), auth, json!({ "url": web.url("/slow"), "events": ["user.banned"] })).await;
    let slow = slow.id_at("/id");
    let fast = app.post(&hooks(prod), auth, json!({ "url": web.url("/fast"), "events": ["user.created"] })).await;
    let fast = fast.id_at("/id");
    for _ in 0..10 {
        enqueue(&app, "user.banned", prod, json!({})).await.unwrap();
    }
    enqueue(&app, "user.created", prod, json!({})).await.unwrap();
    let claim = async |in_flight: &[(Uuid, i32)]| -> (usize, usize) {
        let mut tx = app.db.begin().await.unwrap();
        let rows = oxarium_backend::repo::webhooks::claim_due(&mut tx, 32, 60, 4, in_flight).await.unwrap();
        tx.commit().await.unwrap();
        due_now(&app).await;
        let of = |id: Uuid| rows.iter().filter(|r| r.endpoint_id == id).count();
        (of(slow), of(fast))
    };
    assert_eq!(claim(&[]).await, (4, 1), "4 of the slow endpoint's 10, and the other endpoint's");
    assert_eq!(claim(&[(slow, 3)]).await, (1, 1), "3 running here: one more");
    assert_eq!(claim(&[(slow, 4)]).await, (0, 1), "4 running here: none, the other endpoint still goes");

    // Redeliver and test share a limit per endpoint: 10, then 429.
    let delivery: Uuid = sqlx::query_scalar("SELECT id FROM webhook_deliveries WHERE endpoint_id = $1 LIMIT 1")
        .bind(slow)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    for i in 0..10 {
        let r = app.post_empty(&format!("/v1/webhook-deliveries/{delivery}/redeliver"), auth).await;
        assert_eq!(r.status, StatusCode::ACCEPTED, "{i}: {}", r.text);
    }
    let r = app.post_empty(&format!("/v1/webhook-deliveries/{delivery}/redeliver"), auth).await;
    r.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(r.headers.contains_key("retry-after"));
    app.post_empty(&format!("/v1/webhooks/{slow}/test"), auth)
        .await
        .assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    // Another endpoint has its own allowance.
    let r = app.post_empty(&format!("/v1/webhooks/{fast}/test"), auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
}

#[tokio::test]
async fn events_are_signed_retried_disabled_and_redelivered() {
    let web = FakeWeb::start().await;
    web.on(|_| Answer::empty(204));
    let app = spawn(&web).await;
    let (owner, project, prod, preview) = setup(&app).await;
    let auth = &owner.auth;
    let all = app.post(&hooks(prod), auth, json!({ "url": web.url("/all") })).await.id_at("/id");
    let r = app.post(&hooks(prod), auth, json!({ "url": web.url("/deleted"), "events": ["user.deleted"] })).await;
    let only_deleted = r.id_at("/id");
    let list = app.get(&hooks(prod), auth).await;
    let key = &list.body["signing_keys"][0];
    let public = BASE64.decode(key["public_key"].as_str().unwrap().as_bytes()).unwrap();

    // Nobody listens on preview: nothing is stored.
    assert_eq!(enqueue(&app, "user.created", preview, json!({})).await, None);
    let data = json!({ "user": { "id": Uuid::now_v7(), "email": "ana@example.test" } });
    let id = enqueue(&app, "user.created", prod, data.clone()).await.unwrap();
    drain(&app).await;
    let seen = web.requests();
    assert_eq!(seen.len(), 1, "only the endpoint subscribed to every event");
    let req = &seen[0];
    assert_eq!(req.path, "/all");
    assert_eq!(req.method, "POST");
    assert_eq!(req.header("content-type"), Some("application/json"));
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(body["id"], webhooks::event_id(id));
    assert_eq!(req.header("x-event-id"), Some(webhooks::event_id(id).as_str()));
    assert_eq!(body["type"], "user.created");
    assert_eq!(body["workspace_id"], owner.workspace_id.to_string());
    assert_eq!(body["project_id"], project.to_string());
    assert_eq!(body["environment"], "production");
    assert_eq!(body["data"], data);
    assert!(body["created_at"].as_str().unwrap().ends_with('Z'));
    let ts = req.header("x-timestamp").unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    assert!((now - ts.parse::<i64>().unwrap()).abs() < 30);
    assert_eq!(req.header("x-signature-key"), key["key_id"].as_str());
    assert!(verify(&public, ts, &req.body, req.header("x-signature").unwrap()), "signature over <ts>.<body>");
    assert!(!verify(&public, "1", &req.body, req.header("x-signature").unwrap()));
    let page = app.get(&format!("/v1/webhooks/{all}/deliveries"), auth).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let d = &page.body["data"][0];
    assert_eq!(d["status"], "delivered");
    assert_eq!(d["attempts"], 1);
    assert_eq!(d["response_status"], 204);
    assert_eq!(d["event"], "user.created");
    assert_eq!(d["subject"], "ana@example.test");
    assert_eq!(d["next_attempt_at"], Value::Null);
    assert_eq!(app.get(&format!("/v1/webhooks/{only_deleted}/deliveries"), auth).await.body["data"], json!([]));
    let listed = app.get(&hooks(prod), auth).await;
    let first = listed.body["data"].as_array().unwrap().iter().find(|w| w["id"] == all.to_string()).unwrap().clone();
    assert_eq!(first["last_delivery"]["status"], "delivered");

    // Failures are retried on the schedule; a redirect is a failure.
    web.clear();
    web.on(|_| Answer::empty(302).header("location", "https://example.com/"));
    let failing = enqueue(&app, "user.banned", prod, json!({})).await.unwrap();
    drain(&app).await;
    assert_eq!(web.requests().len(), 1, "the redirect is not followed");
    let page = app.get(&format!("/v1/webhooks/{all}/deliveries?status=retrying"), auth).await;
    let d = page.body["data"][0].clone();
    assert_eq!(d["attempts"], 1);
    assert_eq!(d["response_status"], 302);
    let next = time::OffsetDateTime::parse(
        d["next_attempt_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let wait = next - time::OffsetDateTime::now_utc();
    assert!(wait > time::Duration::seconds(5) && wait <= time::Duration::seconds(10), "{wait}");
    web.on(|_| Answer::empty(500));
    due_now(&app).await;
    drain(&app).await;
    let page = app.get(&format!("/v1/webhooks/{all}/deliveries?status=retrying&event=user.banned"), auth).await;
    assert_eq!(page.body["data"][0]["attempts"], 2);
    assert_eq!(page.body["data"][0]["response_status"], 500);
    // Out of retries after 8 of them.
    sqlx::query("UPDATE webhook_deliveries SET attempts = 8 WHERE status = 'retrying'")
        .execute(&app.owner_db)
        .await
        .unwrap();
    due_now(&app).await;
    drain(&app).await;
    let page = app.get(&format!("/v1/webhooks/{all}/deliveries?status=failed"), auth).await;
    assert_eq!(page.body["data"][0]["attempts"], 9);
    assert_eq!(page.body["data"][0]["next_attempt_at"], Value::Null);
    let failed_delivery = page.body["data"][0]["id"].as_str().unwrap().to_owned();

    // Three days of nothing but failures disable the endpoint.
    sqlx::query("UPDATE webhook_endpoints SET failing_since = now() - interval '3 days 1 minute' WHERE id = $1")
        .bind(all)
        .execute(&app.owner_db)
        .await
        .unwrap();
    enqueue(&app, "user.updated", prod, json!({})).await.unwrap();
    enqueue(&app, "user.updated", prod, json!({})).await.unwrap();
    webhooks::run_due(&app.state).await.unwrap();
    for _ in 0..200 {
        let enabled: bool = sqlx::query_scalar("SELECT enabled FROM webhook_endpoints WHERE id = $1")
            .bind(all)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
        if !enabled {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // The other event's attempt may still be on its way: wait for it, so
    // it does not arrive after the requests are cleared below.
    drain(&app).await;
    let listed = app.get(&hooks(prod), auth).await;
    let first = listed.body["data"].as_array().unwrap().iter().find(|w| w["id"] == all.to_string()).unwrap().clone();
    assert_eq!(first["enabled"], false, "{first}");
    assert_eq!(first["disabled_reason"], "failing");
    let disabled: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'webhook.disabled'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(disabled, 1);
    // The workspace's admins are told by email, once.
    let told: Vec<_> = app
        .state
        .mailer
        .captured()
        .into_iter()
        .filter(|m| m.subject.starts_with("Webhook endpoint disabled"))
        .collect();
    assert_eq!(told.len(), 1, "{:?}", told.iter().map(|m| (&m.to, &m.subject)).collect::<Vec<_>>());
    assert_eq!(told[0].to, common::OWNER_EMAIL);
    assert!(told[0].text.contains("failed every delivery for 3 days"), "{}", told[0].text);
    let queued: i64 =
        sqlx::query_scalar("SELECT count(*) FROM webhook_deliveries WHERE endpoint_id = $1 AND status = 'retrying'")
            .bind(all)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(queued, 0, "nothing stays queued for a disabled endpoint");

    // A redelivery of a disabled endpoint is refused; enabled again, it goes
    // out with the same event id.
    let redeliver = format!("/v1/webhook-deliveries/{failed_delivery}/redeliver");
    assert_eq!(app.post_empty(&redeliver, auth).await.status, StatusCode::CONFLICT);
    let r = app.patch(&format!("/v1/webhooks/{all}"), auth, json!({ "enabled": true })).await;
    assert_eq!(r.body["disabled_reason"], Value::Null, "{}", r.text);
    web.clear();
    web.on(|_| Answer::empty(200));
    let r = app.post_empty(&redeliver, auth).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text);
    assert_eq!(r.body["event_id"], webhooks::event_id(failing));
    drain(&app).await;
    let seen = web.requests();
    let ids: Vec<Option<&str>> = seen.iter().map(|r| r.header("x-event-id")).collect();
    assert_eq!(seen.len(), 1, "event ids: {ids:?}");
    assert_eq!(seen[0].header("x-event-id"), Some(webhooks::event_id(failing).as_str()));

    // A test event is sent at once and answered.
    web.clear();
    let r = app.post_empty(&format!("/v1/webhooks/{all}/test"), auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["event"], "webhook.test");
    assert_eq!(r.body["status"], "delivered");
    assert_eq!(r.body["response_status"], 200);
    let body: Value = serde_json::from_slice(&web.requests()[0].body).unwrap();
    assert_eq!(body["type"], "webhook.test");
    web.on(|_| Answer::empty(503));
    let r = app.post_empty(&format!("/v1/webhooks/{all}/test"), auth).await;
    assert_eq!(r.body["status"], "failed", "a test is not retried: {}", r.text);

    // Rotation: the previous key stays listed for 24 h, the new one signs.
    let r = app.post_empty(&format!("/v1/projects/{project}/webhook-signing-key/rotate"), auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let keys = r.body["signing_keys"].as_array().unwrap().clone();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0]["retires_at"], Value::Null);
    assert_eq!(keys[1]["key_id"], key["key_id"]);
    assert!(keys[1]["retires_at"].is_string());
    web.clear();
    web.on(|_| Answer::empty(200));
    app.post_empty(&format!("/v1/webhooks/{all}/test"), auth).await;
    let seen = web.requests();
    let new_public = BASE64.decode(keys[0]["public_key"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(seen[0].header("x-signature-key"), keys[0]["key_id"].as_str());
    assert!(verify(
        &new_public,
        seen[0].header("x-timestamp").unwrap(),
        &seen[0].body,
        seen[0].header("x-signature").unwrap()
    ));
    let dev = app.add_member(auth, owner.workspace_id, "dev@example.test", "developer").await;
    let rotate = format!("/v1/projects/{project}/webhook-signing-key/rotate");
    app.post_empty(&rotate, &dev.auth).await.assert(StatusCode::FORBIDDEN, "forbidden");

    // The well-known document on the sign-in host.
    let r = app
        .put(&format!("/v1/workspaces/{}/auth", owner.workspace_id), auth, json!({ "enabled": true, "slug": "kopi" }))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let project_ref: String = sqlx::query_scalar("SELECT ref FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    let host = format!("kopi.{AUTH_DOMAIN}");
    let (status, headers, body) =
        runtime_get(&app, &host, &format!("/.well-known/oxarium-webhook-keys/{project_ref}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers[http::header::CACHE_CONTROL], "public, max-age=600");
    let listed: Vec<&str> = body["keys"].as_array().unwrap().iter().map(|k| k["key_id"].as_str().unwrap()).collect();
    assert_eq!(listed, [keys[0]["key_id"].as_str().unwrap(), keys[1]["key_id"].as_str().unwrap()]);
    assert!(body["keys"][0]["public_key"].is_string() && body["keys"][0]["created_at"].is_string());
    let (status, _, _) = runtime_get(&app, &host, "/.well-known/oxarium-webhook-keys/zzzzzzzzzz").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_preview_signs_with_a_key_of_its_own() {
    let web = FakeWeb::start().await;
    web.on(|_| Answer::empty(204));
    let app = spawn(&web).await;
    let (owner, project, prod, preview) = setup(&app).await;
    let auth = &owner.auth;
    app.post(&hooks(prod), auth, json!({ "url": web.url("/production") })).await.id_at("/id");
    app.post(&hooks(preview), auth, json!({ "url": web.url("/preview") })).await.id_at("/id");
    let prod_keys = app.get(&hooks(prod), auth).await.body["signing_keys"].clone();
    let preview_keys = app.get(&hooks(preview), auth).await.body["signing_keys"].clone();
    assert_eq!((prod_keys.as_array().unwrap().len(), preview_keys.as_array().unwrap().len()), (1, 1));
    assert_ne!(prod_keys[0]["key_id"], preview_keys[0]["key_id"], "each page shows its own kind's key");
    let public = |keys: &Value| BASE64.decode(keys[0]["public_key"].as_str().unwrap().as_bytes()).unwrap();

    // The same kind of event at both: each is signed with its own kind's key
    // and does not verify with the other's.
    let delivered = |seen: Vec<common::web::Seen>, preview_keys: &Value| {
        assert_eq!(seen.len(), 2, "one at each");
        for req in &seen {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let (kind, own, other) = if req.path == "/preview" {
                ("preview", preview_keys, &prod_keys)
            } else {
                ("production", &prod_keys, preview_keys)
            };
            assert_eq!(body["environment"], kind);
            assert_eq!(req.header("x-signature-key"), own[0]["key_id"].as_str(), "{kind}");
            let (at, signature) = (req.header("x-timestamp").unwrap(), req.header("x-signature").unwrap());
            assert!(verify(&public(own), at, &req.body, signature), "{kind}: its own key");
            assert!(!verify(&public(other), at, &req.body, signature), "{kind}: not the other's");
        }
    };
    for env in [prod, preview] {
        enqueue(&app, "user.created", env, json!({ "user": { "id": Uuid::now_v7() } })).await.unwrap();
    }
    drain(&app).await;
    delivered(web.requests(), &preview_keys);

    // Without a key of its kind, the first signed event makes one.
    sqlx::query("DELETE FROM webhook_signing_keys WHERE project_id = $1 AND preview")
        .bind(project)
        .execute(&app.owner_db)
        .await
        .unwrap();
    web.clear();
    for env in [prod, preview] {
        enqueue(&app, "user.updated", env, json!({ "user": { "id": Uuid::now_v7() } })).await.unwrap();
    }
    drain(&app).await;
    let preview_keys = app.get(&hooks(preview), auth).await.body["signing_keys"].clone();
    assert_eq!(preview_keys.as_array().unwrap().len(), 1);
    delivered(web.requests(), &preview_keys);
    assert_eq!(app.get(&hooks(prod), auth).await.body["signing_keys"], prod_keys);

    // Rotation is per key: the other kind's is left alone.
    let rotate = format!("/v1/projects/{project}/webhook-signing-key/rotate");
    let r = app.post(&rotate, auth, json!({ "environment": "preview" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let rotated = r.body["signing_keys"].clone();
    assert_eq!(rotated.as_array().unwrap().len(), 2);
    assert_eq!(rotated[1]["key_id"], preview_keys[0]["key_id"]);
    assert_eq!(app.get(&hooks(preview), auth).await.body["signing_keys"], rotated);
    assert_eq!(app.get(&hooks(prod), auth).await.body["signing_keys"], prod_keys, "production's is left alone");
    let r = app.post_empty(&rotate, auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let prod_rotated = r.body["signing_keys"].clone();
    assert_eq!(prod_rotated[1]["key_id"], prod_keys[0]["key_id"], "production is the default");
    assert_eq!(app.get(&hooks(preview), auth).await.body["signing_keys"], rotated, "the previews' is left alone");
    app.post(&rotate, auth, json!({ "environment": "staging" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Two documents on the sign-in host; neither lists the other's keys.
    let r = app
        .put(&format!("/v1/workspaces/{}/auth", owner.workspace_id), auth, json!({ "enabled": true, "slug": "kopi" }))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let project_ref: String = sqlx::query_scalar("SELECT ref FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    let host = format!("kopi.{AUTH_DOMAIN}");
    let ids = |keys: &Value| -> Vec<String> {
        keys.as_array().unwrap().iter().map(|k| k["key_id"].as_str().unwrap().to_owned()).collect()
    };
    let document = format!("/.well-known/oxarium-webhook-keys/{project_ref}");
    let (status, _, production_doc) = runtime_get(&app, &host, &document).await;
    assert_eq!(status, StatusCode::OK, "{production_doc}");
    let (status, headers, preview_doc) = runtime_get(&app, &host, &format!("{document}/preview")).await;
    assert_eq!(status, StatusCode::OK, "{preview_doc}");
    assert_eq!(headers[http::header::CACHE_CONTROL], "public, max-age=600");
    assert_eq!(ids(&production_doc["keys"]), ids(&prod_rotated));
    assert_eq!(ids(&preview_doc["keys"]), ids(&rotated));
    let (status, _, _) = runtime_get(&app, &host, "/.well-known/oxarium-webhook-keys/zzzzzzzzzz/preview").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A request to the auth runtime (the second listener) for `host`.
async fn runtime_get(app: &TestApp, host: &str, path: &str) -> (StatusCode, http::HeaderMap, Value) {
    use tower::ServiceExt;
    let router = oxarium_backend::enduser::runtime::router(app.state.clone());
    let req =
        http::Request::builder().uri(path).header(http::header::HOST, host).body(axum::body::Body::empty()).unwrap();
    let response = router.oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = http_body_util::BodyExt::collect(response.into_body()).await.unwrap().to_bytes();
    (status, headers, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_outbox_relay_moves_rows_once() {
    let web = FakeWeb::start().await;
    let app = spawn(&web).await;
    let (owner, project, prod, preview) = setup(&app).await;
    for env in [prod, preview] {
        let r = app.post(&hooks(env), &owner.auth, json!({ "url": web.url("/h") })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    }
    // A stand-in for the Workspace DB: the same table in a schema of its own.
    let mut ws = app.owner_db.acquire().await.unwrap();
    sqlx::raw_sql(
        "CREATE SCHEMA auth_private; CREATE TABLE auth_private.outbox (id uuid PRIMARY KEY, type text NOT NULL, \
         project_id uuid, user_id uuid NOT NULL, payload jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now())",
    )
    .execute(&mut *ws)
    .await
    .unwrap();
    let row = Uuid::now_v7();
    let insert = |id: Uuid, env: Option<Uuid>| {
        sqlx::query("INSERT INTO auth_private.outbox (id, type, project_id, user_id, payload) VALUES ($1, 'user.updated', $2, $3, $4)")
            .bind(id)
            .bind(project)
            .bind(Uuid::now_v7())
            .bind(json!({ "data": { "user": { "id": "u1" } }, "subject": "ana@example.test", "environment_id": env }))
    };
    insert(row, None).execute(&mut *ws).await.unwrap();
    insert(Uuid::now_v7(), Some(preview)).execute(&mut *ws).await.unwrap();
    let moved = webhooks::outbox::relay(&app.state, owner.workspace_id, &mut ws, webhooks::outbox::OutboxTable::Auth)
        .await
        .unwrap();
    assert_eq!(moved, 2);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_private.outbox").fetch_one(&mut *ws).await.unwrap();
    assert_eq!(left, 0, "moved rows are deleted");
    let events: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT environment_id, subject FROM webhook_events ORDER BY environment_id")
            .fetch_all(&app.owner_db)
            .await
            .unwrap();
    // The first row goes to both environments, the second to preview only.
    assert_eq!(events.len(), 3, "{events:?}");
    assert_eq!(events.iter().filter(|(e, _)| *e == preview).count(), 2);
    // The same row again (a crash between the two commits): no second copy.
    insert(row, None).execute(&mut *ws).await.unwrap();
    assert_eq!(
        webhooks::outbox::relay(&app.state, owner.workspace_id, &mut ws, webhooks::outbox::OutboxTable::Auth)
            .await
            .unwrap(),
        1
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM webhook_events").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(count, 3);
    // A row relayed from another workspace's database that names this project: dropped, nothing queued.
    insert(Uuid::now_v7(), None).execute(&mut *ws).await.unwrap();
    let other = Uuid::now_v7();
    assert_eq!(
        webhooks::outbox::relay(&app.state, other, &mut ws, webhooks::outbox::OutboxTable::Auth).await.unwrap(),
        1
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM webhook_events").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(count, 3, "another workspace's outbox reaches no project of this one");
    let deliveries: i64 =
        sqlx::query_scalar("SELECT count(*) FROM webhook_deliveries").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(deliveries, 3);
}

/// `cargo test --release --test webhooks -- --ignored enqueue_latency --nocapture`:
/// p50/p99 of one event written with its deliveries (two matching endpoints)
/// in its own transaction, commit included.
#[tokio::test]
#[ignore = "benchmark: run with --release"]
async fn enqueue_latency() {
    let web = FakeWeb::start().await;
    let app = spawn(&web).await;
    let (owner, _project, prod, _preview) = setup(&app).await;
    for _ in 0..2 {
        let r = app.post(&hooks(prod), &owner.auth, json!({ "url": web.url("/h") })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    }
    let data = json!({ "user": { "id": "usr_0123456789", "email": "ana@example.test" } });
    for _ in 0..100 {
        enqueue(&app, "user.updated", prod, data.clone()).await;
    }
    let mut samples = Vec::with_capacity(2000);
    for _ in 0..2000 {
        let started = std::time::Instant::now();
        enqueue(&app, "user.updated", prod, data.clone()).await;
        samples.push(started.elapsed());
    }
    samples.sort();
    let at = |q: f64| samples[((samples.len() as f64 * q) as usize).min(samples.len() - 1)];
    println!("webhook enqueue: n={} p50={:?} p99={:?}", samples.len(), at(0.50), at(0.99));
}
