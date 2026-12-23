//! Operator notices on Telegram (platform-billing.md "Operator notifications") and the
//! instance sender's hourly mail quota per plan (prd.md "Cloud plans"). Telegram is a fake
//! Bot API on a loopback port: tests never call the real one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::routing::post;
use common::stack::Stack;
use common::{OWNER_EMAIL, TestApp};
use http::{Request, StatusCode};
use oxarium_backend::http::extract::PeerAddr;
use oxarium_backend::platform::notify::{self, Notice};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const TOKEN: &str = "1:never-in-a-message";
const CHAT: i64 = -100_777;

/// A Bot API: `sendMessage` answers the scripted replies first, then `ok`; every call's
/// method and body is recorded.
#[derive(Clone, Default)]
struct Bot {
    calls: Arc<Mutex<Vec<(String, Value)>>>,
    script: Arc<Mutex<VecDeque<(u16, Value)>>>,
}

async fn bot_method(
    State(bot): State<Bot>,
    Path((token, method)): Path<(String, String)>,
    body: String,
) -> (StatusCode, String) {
    assert_eq!(token, format!("bot{TOKEN}"), "the token travels in the path only");
    bot.calls.lock().unwrap().push((method, serde_json::from_str(&body).unwrap_or(Value::Null)));
    match bot.script.lock().unwrap().pop_front() {
        Some((status, answer)) => (StatusCode::from_u16(status).unwrap(), answer.to_string()),
        None => (StatusCode::OK, json!({ "ok": true, "result": { "message_id": 1 } }).to_string()),
    }
}

impl Bot {
    async fn start() -> (Self, String) {
        let bot = Self::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let app = Router::new().route("/{token}/{method}", post(bot_method)).with_state(bot.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        (bot, host)
    }

    fn then(&self, status: u16, answer: Value) {
        self.script.lock().unwrap().push_back((status, answer));
    }

    fn sent(&self) -> Vec<Value> {
        self.calls.lock().unwrap().iter().filter(|(m, _)| m == "sendMessage").map(|(_, b)| b.clone()).collect()
    }
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(&app.owner_db).await.unwrap()
}

#[tokio::test]
async fn operator_notices_are_queued_in_the_event_and_retried_with_backoff() {
    let (bot, host) = Bot::start().await;
    let app = TestApp::spawn_with(|env| {
        env.insert("TELEGRAM_BOT_TOKEN".to_owned(), TOKEN.to_owned());
        env.insert("TELEGRAM_CHAT_ID".to_owned(), CHAT.to_string());
        env.insert("TELEGRAM_API_URL".to_owned(), format!("http://{host}"));
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), host.clone());
    })
    .await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let console = app.state.config.public_dashboard_url.trim_end_matches('/').to_owned();
    assert!(app.state.config.telegram.is_none(), "no alert bot without its @name");
    assert!(!format!("{:?}", app.state.config).contains(TOKEN), "the token is redacted");

    // Written in the event's transaction: rolled back, nothing is sent.
    let mut tx = app.state.db.begin().await.unwrap();
    notify::workspace_suspended(&mut tx, ws).await.unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(count(&app, "SELECT count(*) FROM operator_notices").await, 0);
    let mut tx = app.state.db.begin().await.unwrap();
    notify::workspace_suspended(&mut tx, ws).await.unwrap();
    tx.commit().await.unwrap();

    // A flapping node and a capacity guard tripping on every request: one notice each.
    let node = Uuid::now_v7();
    for _ in 0..3 {
        let mut conn = app.state.db.acquire().await.unwrap();
        notify::node_health(&mut conn, node, "node-7.example", true).await.unwrap();
        notify::capacity_tripped(&app.state, "db-free", 9.4).await;
    }
    assert_eq!(count(&app, "SELECT count(*) FROM operator_notices").await, 3);

    // Telegram fails, then rate-limits: nothing is lost, the 429 is honoured uncounted.
    bot.then(500, json!({ "ok": false, "description": "Internal Server Error" }));
    bot.then(429, json!({ "ok": false, "description": "Too Many Requests", "parameters": { "retry_after": 1 } }));
    assert_eq!(notify::send_due(&app.state).await.unwrap(), 0);
    assert_eq!(bot.sent().len(), 2);
    let waiting: Vec<(i32, Option<String>, bool)> = sqlx::query_as(
        "SELECT attempts, last_error, next_at > now() + interval '20 seconds' FROM operator_notices ORDER BY created_at",
    )
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(waiting[0], (1, Some("Internal Server Error".to_owned()), true), "backoff after a failure");
    assert_eq!((waiting[1].0, waiting[2].0), (0, 0), "a rate limit is not an attempt");
    assert_eq!(notify::send_due(&app.state).await.unwrap(), 0, "all wait");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    sqlx::query("UPDATE operator_notices SET next_at = now() WHERE attempts = 1").execute(&app.owner_db).await.unwrap();
    assert_eq!(notify::send_due(&app.state).await.unwrap(), 3);
    assert_eq!(count(&app, "SELECT count(*) FROM operator_notices WHERE sent_at IS NULL").await, 0);

    let sent = bot.sent();
    assert!(sent.iter().all(|b| b["chat_id"] == CHAT));
    let texts: Vec<&str> = sent[2..].iter().map(|b| b["text"].as_str().unwrap()).collect();
    let suspended = texts.iter().find(|t| t.starts_with("Workspace suspended")).unwrap();
    assert!(suspended.contains(&format!("{console}/admin/workspaces/{ws}")), "{suspended}");
    assert!(texts.iter().any(|t| t.starts_with("Node down: node-7.example")), "{texts:?}");
    assert!(texts.iter().any(|t| t.contains("pool db-free has 9% free")), "{texts:?}");
    assert!(sent.iter().all(|b| b.get("reply_markup").is_none()), "buttons only for a review");

    // A payment waiting for review: Approve and Reject open the review page, nothing more.
    // Telegram refusing the buttons (400) still gets the message out, without them.
    let review = |key: &str| Notice {
        kind: "payment_review",
        dedupe_key: Some(key.to_owned()),
        text: "Payment waiting for review".to_owned(),
        link: Some("/admin/payments/0190".to_owned()),
        review: true,
    };
    notify::enqueue(&app.state.db, &review("a")).await.unwrap();
    assert!(!notify::enqueue(&app.state.db, &review("a")).await.unwrap(), "once per key");
    assert_eq!(notify::send_due(&app.state).await.unwrap(), 1);
    let last = bot.sent().pop().unwrap();
    let buttons = &last["reply_markup"]["inline_keyboard"][0];
    assert_eq!(buttons[0]["url"], format!("{console}/admin/payments/0190?review=approve"));
    assert_eq!(buttons[1]["url"], format!("{console}/admin/payments/0190?review=reject"));
    notify::enqueue(&app.state.db, &review("b")).await.unwrap();
    bot.then(400, json!({ "ok": false, "description": "Bad Request: BUTTON_URL_INVALID" }));
    assert_eq!(notify::send_due(&app.state).await.unwrap(), 1);
    let last = bot.sent().pop().unwrap();
    assert!(last.get("reply_markup").is_none() && last["text"].as_str().unwrap().contains("/admin/payments/0190"));

    // Given up after the last attempt; the token is in no stored error.
    notify::enqueue(&app.state.db, &review("c")).await.unwrap();
    sqlx::query("UPDATE operator_notices SET attempts = 9 WHERE dedupe_key = 'c'")
        .execute(&app.owner_db)
        .await
        .unwrap();
    bot.then(502, json!({ "ok": false, "description": "Bad Gateway" }));
    assert_eq!(notify::send_due(&app.state).await.unwrap(), 0);
    assert_eq!(count(&app, "SELECT count(*) FROM operator_notices WHERE failed_at IS NOT NULL").await, 1);
    assert_eq!(
        count(&app, &format!("SELECT count(*) FROM operator_notices WHERE last_error LIKE '%{TOKEN}%'")).await,
        0
    );
}

/// `POST /auth/v1/otp` on the API host of the key's project.
async fn otp(stack: &Stack, key: &str, email: &str) -> (StatusCode, Value) {
    let mut req = Request::post("/auth/v1/otp")
        .header("host", common::stack::api_host(key))
        .header("apikey", key)
        .header("content-type", "application/json")
        .body(Body::from(json!({ "email": email }).to_string()))
        .unwrap();
    let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
    req.extensions_mut().insert(PeerAddr(peer));
    let response = oxarium_backend::enduser::runtime::router(stack.app.state.clone()).oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn the_instance_sender_is_limited_per_workspace_and_plan() {
    let stack = Stack::start_with(|vars| {
        vars.insert("MAIL_CAPTURE".into(), "on".into());
        vars.insert("PLATFORM_BILLING".into(), "on".into());
        vars.insert("INSTANCE_MAIL_PER_HOUR".into(), "2,4".into());
    })
    .await;
    let (app, owner) = (&stack.app, &stack.owner);
    let ws = owner.workspace_id;
    let auth_path = format!("/v1/workspaces/{ws}/auth");
    let methods = json!({ "enabled": true, "slug": "kopi", "methods": { "email_code": true, "password": true } });
    app.put(&auth_path, &owner.auth, methods.clone()).await.assert(StatusCode::OK, "");
    let (project, _) = app.create_project(&owner.auth, ws, "Shop").await;
    let r = app
        .patch(
            &format!("/v1/projects/{project}/auth"),
            &owner.auth,
            json!({ "redirect_uris": ["https://app.example.test/cb"] }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let key = r.body["oidc"]["client_id"].as_str().unwrap().to_owned();
    let alerts = || {
        app.state.mailer.captured().into_iter().filter(|m| m.to == OWNER_EMAIL && m.subject.contains("paused")).count()
    };

    // Free: 2 an hour through the instance's sender.
    for i in 0..2 {
        let (status, body) = otp(&stack, &key, &format!("user{i}@example.test")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, body) = otp(&stack, &key, "user2@example.test").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error_code"], "over_email_send_rate_limit", "GoTrue's code: {body}");
    assert!(app.state.mailer.captured().iter().all(|m| m.to != "user2@example.test"), "not sent");
    otp(&stack, &key, "user3@example.test").await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(alerts(), 1, "the owners hear once an hour");
    let alert = app.state.mailer.captured().into_iter().find(|m| m.subject.contains("paused")).unwrap();
    assert!(alert.text.contains("own SMTP") && alert.text.contains("SMTP sendiri"), "{}", alert.text);
    assert_eq!(count(app, "SELECT count(*) FROM audit_events WHERE action = 'auth.mail_quota_reached'").await, 1);
    let (sent, refused): (i32, i32) =
        sqlx::query_as("SELECT sent, refused FROM instance_mail_hours WHERE workspace_id = $1")
            .bind(ws)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!((sent, refused), (2, 2));

    // Pro: 4 an hour. The plan is set in place: the API's plan change also moves the
    // Workspace DB to the paid pool, and sign-in waits for that move.
    sqlx::query(
        "WITH ended AS (UPDATE workspace_plans SET ends_at = now() WHERE workspace_id = $1 AND ends_at IS NULL) \
         INSERT INTO workspace_plans (workspace_id, plan, starts_at) VALUES ($1, 'pro', now())",
    )
    .bind(ws)
    .execute(&app.owner_db)
    .await
    .unwrap();
    for i in 4..6 {
        assert_eq!(otp(&stack, &key, &format!("user{i}@example.test")).await.0, StatusCode::OK);
    }
    assert_eq!(otp(&stack, &key, "user6@example.test").await.0, StatusCode::TOO_MANY_REQUESTS);

    // Its own SMTP: not counted, not limited.
    let mut own = methods.clone();
    own["sender"] = json!({ "from": "Shop <login@shop.example>", "smtp_host": "smtp.shop.example", "smtp_port": 587 });
    app.put(&auth_path, &owner.auth, own).await.assert(StatusCode::OK, "");
    let (status, body) = otp(&stack, &key, "user7@example.test").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(alerts(), 1);
}
