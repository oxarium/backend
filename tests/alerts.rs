//! OB-02 alerts: rules, channels (email, Telegram), firing, resolving,
//! acknowledging, permissions.

mod common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::routing::post;
use common::{Auth, OWNER_EMAIL, TestApp, build};
use http::{Method, Request, StatusCode};
use oxarium_backend::alerts::{self, links, queue};
use serde_json::{Value, json};
use uuid::Uuid;

/// A Bot API that records `sendMessage` calls; chat 666 has thrown the bot out.
#[derive(Clone, Default)]
struct Bot {
    sent: Arc<Mutex<Vec<(i64, String)>>>,
}

async fn bot_method(
    State(bot): State<Bot>,
    Path((_token, method)): Path<(String, String)>,
    body: String,
) -> (StatusCode, String) {
    let body: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    if method == "sendMessage" {
        let chat = body["chat_id"].as_i64().unwrap_or(0);
        if chat == 666 {
            return (
                StatusCode::FORBIDDEN,
                json!({ "ok": false, "description": "Forbidden: bot was kicked" }).to_string(),
            );
        }
        bot.sent.lock().unwrap().push((chat, body["text"].as_str().unwrap_or("").to_owned()));
    }
    (StatusCode::OK, json!({ "ok": true, "result": [] }).to_string())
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

    fn to(&self, chat: i64) -> Vec<String> {
        self.sent.lock().unwrap().iter().filter(|(c, _)| *c == chat).map(|(_, t)| t.clone()).collect()
    }
}

fn start_update(chat: i64, title: &str, text: &str) -> Value {
    json!({ "update_id": 1, "message": { "chat": { "id": chat, "type": "group", "title": title }, "text": text } })
}

#[tokio::test]
async fn alerts_rules_channels_firing_and_resolving() {
    let (bot, bot_host) = Bot::start().await;
    let app = TestApp::spawn_with(|env| {
        for (k, v) in [
            ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none".to_owned()),
            ("MAIL_FROM", "Oxarium <alerts@example.test>".to_owned()),
            ("MAIL_CAPTURE", "on".to_owned()),
            ("TELEGRAM_BOT_TOKEN", "1:test".to_owned()),
            ("TELEGRAM_BOT_USERNAME", "oxa_test_bot".to_owned()),
            ("TELEGRAM_API_URL", format!("http://{bot_host}")),
            ("OUTBOUND_ALLOW_HOSTS", bot_host.clone()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let owner = app.setup_owner().await;
    let (auth, ws) = (&owner.auth, owner.workspace_id);
    let viewer = app.add_member(auth, ws, "viewer@example.test", "viewer").await;
    let cfg = app.state.config.telegram.clone().expect("telegram configured");

    // Rules: the defaults, the locked one, thresholds.
    let r = app.get(&format!("/v1/workspaces/{ws}/alert-rules"), auth).await;
    r.assert(StatusCode::OK, "");
    let rules = r.body["data"].as_array().unwrap().clone();
    assert_eq!(rules.len(), 10);
    let spike = rules.iter().find(|r| r["rule"] == "error_spike").unwrap();
    assert_eq!(spike["thresholds"], json!({ "error_rate": 0.05, "min_errors": 20.0 }));
    let ledger = rules.iter().find(|r| r["rule"] == "ledger_integrity_failed").unwrap();
    assert_eq!((&ledger["locked"], &ledger["enabled"]), (&json!(true), &json!(true)));
    let path = format!("/v1/workspaces/{ws}/alert-rules");
    let bad = app
        .put(
            &path,
            auth,
            json!({ "data": [{ "rule": "ledger_integrity_failed", "enabled": false },
                                         { "rule": "error_spike", "thresholds": { "p99": 1 } }] }),
        )
        .await;
    bad.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert!(bad.text.contains("locked") && bad.text.contains("unknown"), "{}", bad.text);
    let r = app
        .put(
            &path,
            auth,
            json!({ "data": [{ "rule": "error_spike", "thresholds": { "min_errors": 5 } },
                                                  { "rule": "crash_loop", "enabled": false }] }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let data = r.body["data"].as_array().unwrap();
    assert_eq!(data.iter().find(|r| r["rule"] == "error_spike").unwrap()["thresholds"]["min_errors"], 5.0);
    assert_eq!(data.iter().find(|r| r["rule"] == "crash_loop").unwrap()["enabled"], false);

    // Channels: owners and admins by email, a Telegram chat, listed addresses.
    let channels = format!("/v1/workspaces/{ws}/alert-channels");
    let r = app.get(&channels, auth).await;
    assert_eq!((&r.body["telegram_available"], &r.body["data"]), (&json!(true), &json!([])));
    let email = app.post(&channels, auth, json!({ "type": "email" })).await;
    email.assert(StatusCode::CREATED, "");
    assert_eq!(
        (&email.body["status"], &email.body["name"], &email.body["addresses"]),
        (&json!("active"), &json!("Email"), &Value::Null)
    );
    let tg = app.post(&channels, auth, json!({ "type": "telegram", "name": "Ops chat" })).await;
    tg.assert(StatusCode::CREATED, "");
    assert_eq!(tg.body["status"], "pending");
    let link = tg.body["link_url"].as_str().unwrap().to_owned();
    let code = link.strip_prefix("https://t.me/oxa_test_bot?start=").expect("a bot link").to_owned();
    assert!(tg.body["link_expires_at"].is_string());

    links::handle_update(&app.state, &cfg, &start_update(42, "Ops", &format!("/start@oxa_test_bot {code}"))).await;
    let r = app.get(&channels, auth).await;
    let linked = r.body["data"].as_array().unwrap().iter().find(|c| c["type"] == "telegram").unwrap().clone();
    assert_eq!(
        (&linked["status"], &linked["chat_title"], &linked["link_url"]),
        (&json!("active"), &json!("Ops"), &Value::Null)
    );
    assert!(bot.to(42)[0].contains("now receives"), "{:?}", bot.to(42));
    // A code works once.
    links::handle_update(&app.state, &cfg, &start_update(43, "Other", &format!("/start {code}"))).await;
    assert!(bot.to(43)[0].contains("expired"), "{:?}", bot.to(43));

    let listed = app.post(&channels, auth, json!({ "type": "email", "addresses": ["Ops@Example.test"] })).await;
    listed.assert(StatusCode::CREATED, "");
    assert_eq!((&listed.body["status"], &listed.body["addresses"]), (&json!("pending"), &json!(["ops@example.test"])));
    let mail = app.state.mailer.captured();
    let confirm = mail.iter().find(|m| m.to == "ops@example.test").expect("a confirmation email");
    let token = confirm.text.split("token=").nth(1).unwrap().split_whitespace().next().unwrap().to_owned();
    let open = |t: String| {
        let app = &app;
        async move { app.send(Request::get(format!("/alerts/confirm?token={t}")).body(Body::empty()).unwrap()).await }
    };
    // A form post with no Origin and no cookie: the token is the credential.
    let press = |t: String| {
        let app = &app;
        async move {
            let req = Request::post("/alerts/confirm")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("token={t}")))
                .unwrap();
            app.send(req).await
        }
    };
    let confirmed = || async {
        sqlx::query_scalar::<_, bool>(
            "SELECT confirmed_at IS NOT NULL FROM alert_channel_addresses WHERE address = 'ops@example.test'",
        )
        .fetch_one(&app.db)
        .await
        .unwrap()
    };
    assert_eq!(open("x".repeat(43)).await.status, StatusCode::NOT_FOUND);
    assert_eq!(press("x".repeat(43)).await.status, StatusCode::NOT_FOUND);
    // Opening the link (as a mail scanner does) changes nothing.
    let r = open(token.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.text.contains("<form method=\"post\"") && r.text.contains(&token), "{}", r.text);
    assert!(!confirmed().await);
    let r = press(token).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.text.contains("now receives"), "{}", r.text);
    assert!(confirmed().await);
    let listed_id = listed.body["id"].as_str().unwrap().to_owned();

    // Fire: a payment connection in error.
    sqlx::query(
        "INSERT INTO billing_connections (id, workspace_id, provider, mode, methods, status, status_message) \
         VALUES ($1, $2, 'manual', 'test', ARRAY['manual_transfer'], 'error', 'refused')",
    )
    .bind(Uuid::now_v7())
    .bind(ws)
    .execute(&app.db)
    .await
    .unwrap();
    let changes = alerts::pass(&app.state).await.unwrap();
    assert_eq!(changes.len(), 1);
    assert!(changes[0].fired);
    queue::send_waiting(&app.state).await.unwrap();
    let fired = bot.to(42).last().cloned().unwrap();
    assert!(fired.contains("Firing") && fired.contains("manual payment connection"), "{fired}");
    assert!(fired.contains("/w/") && fired.ends_with("/alerts"), "{fired}");
    let subjects = |to: &str| -> Vec<String> {
        app.state.mailer.captured().into_iter().filter(|m| m.to == to).map(|m| m.subject).collect()
    };
    assert!(subjects(OWNER_EMAIL).iter().any(|s| s.starts_with("[Oxarium] Firing")), "{:?}", subjects(OWNER_EMAIL));
    assert!(subjects("ops@example.test").iter().any(|s| s.starts_with("[Oxarium] Firing")));
    assert!(subjects("viewer@example.test").is_empty(), "owners and admins only");

    let alerts_path = format!("/v1/workspaces/{ws}/alerts");
    let r = app.get(&alerts_path, auth).await;
    r.assert(StatusCode::OK, "");
    let alert = r.body["data"][0].clone();
    assert_eq!(
        (&alert["rule"], &alert["status"], &alert["target"]["type"]),
        (&json!("payment_connection_error"), &json!("firing"), &json!("payment_connection"))
    );
    assert_eq!(r.body["next_cursor"], Value::Null);
    let r = app.get(&format!("{alerts_path}?status=resolved"), auth).await;
    assert_eq!(r.body["data"], json!([]));
    assert!(alerts::pass(&app.state).await.unwrap().is_empty(), "no second message while firing");

    // Resolve, then break again within 30 minutes: the same alert, no message.
    sqlx::query("UPDATE billing_connections SET status = 'connected' WHERE workspace_id = $1")
        .bind(ws)
        .execute(&app.db)
        .await
        .unwrap();
    let changes = alerts::pass(&app.state).await.unwrap();
    assert_eq!((changes.len(), changes[0].fired), (1, false));
    queue::send_waiting(&app.state).await.unwrap();
    assert!(bot.to(42).last().unwrap().contains("Resolved"));
    sqlx::query("UPDATE billing_connections SET status = 'error' WHERE workspace_id = $1")
        .bind(ws)
        .execute(&app.db)
        .await
        .unwrap();
    assert!(alerts::pass(&app.state).await.unwrap().is_empty());
    let r = app.get(&alerts_path, auth).await;
    assert_eq!(r.body["data"].as_array().unwrap().len(), 1);
    assert_eq!((&r.body["data"][0]["id"], &r.body["data"][0]["status"]), (&alert["id"], &json!("firing")));
    let ack = format!("{alerts_path}/{}/acknowledge", alert["id"].as_str().unwrap());
    app.post_empty(&ack, auth).await.assert(StatusCode::CONFLICT, "conflict");

    // The locked rule: only acknowledging closes it, and it stays closed.
    sqlx::query(
        "INSERT INTO ledgers (id, workspace_id, name, unit, integrity_status, integrity_checked_at) \
         VALUES ($1, $2, 'credits', 'cr', 'failed', now())",
    )
    .bind(Uuid::now_v7())
    .bind(ws)
    .execute(&app.db)
    .await
    .unwrap();
    let changes = alerts::pass(&app.state).await.unwrap();
    assert_eq!(changes.len(), 1);
    let r = app.get(&format!("{alerts_path}?status=firing"), auth).await;
    let ledger_alert =
        r.body["data"].as_array().unwrap().iter().find(|a| a["rule"] == "ledger_integrity_failed").unwrap().clone();
    let ack = format!("{alerts_path}/{}/acknowledge", ledger_alert["id"].as_str().unwrap());
    app.post_empty(&ack, &viewer.auth).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = app.post_empty(&ack, auth).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "resolved");
    assert!(alerts::pass(&app.state).await.unwrap().is_empty(), "acknowledged: not fired again");

    // Paging: firing first.
    let r = app.get(&format!("{alerts_path}?limit=1"), auth).await;
    assert_eq!(r.body["data"][0]["status"], "firing");
    let cursor = r.body["next_cursor"].as_str().unwrap().to_owned();
    let r = app.get(&format!("{alerts_path}?limit=1&cursor={cursor}"), auth).await;
    assert_eq!(r.body["data"][0]["rule"], "ledger_integrity_failed");

    // Test messages; a chat the bot was thrown out of makes the channel failing.
    let tg_id = linked["id"].as_str().unwrap();
    let r = app.post_empty(&format!("/v1/alert-channels/{tg_id}/test"), auth).await;
    assert_eq!(r.body, json!({ "delivered": true, "error": null }));
    let kicked = app.post(&channels, auth, json!({ "type": "telegram" })).await;
    let code = kicked.body["link_url"].as_str().unwrap().rsplit('=').next().unwrap().to_owned();
    links::handle_update(&app.state, &cfg, &start_update(666, "Gone", &format!("/start {code}"))).await;
    let kicked_id = kicked.body["id"].as_str().unwrap();
    let r = app.post_empty(&format!("/v1/alert-channels/{kicked_id}/test"), auth).await;
    assert_eq!(r.body["delivered"], false, "{}", r.body);
    let r = app.get(&channels, auth).await;
    let status =
        r.body["data"].as_array().unwrap().iter().find(|c| c["id"] == kicked.body["id"]).unwrap()["status"].clone();
    assert_eq!(status, "failing");

    // Change and remove.
    let one = format!("/v1/alert-channels/{listed_id}");
    let r = app.patch(&one, auth, json!({ "rules": ["deploy_failed"], "enabled": false })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(
        (&r.body["rules"], &r.body["enabled"], &r.body["status"]),
        (&json!(["deploy_failed"]), &json!(false), &json!("active"))
    );
    app.patch(&one, auth, json!({ "rules": ["nope"] }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.patch(&one, auth, json!({ "rules": null })).await;
    assert_eq!(r.body["rules"], Value::Null);
    app.delete(&one, auth).await.assert(StatusCode::NO_CONTENT, "");

    // At most 10 channels.
    let count = app.get(&channels, auth).await.body["data"].as_array().unwrap().len();
    for _ in count..10 {
        app.post(&channels, auth, json!({ "type": "email" })).await.assert(StatusCode::CREATED, "");
    }
    app.post(&channels, auth, json!({ "type": "email" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Viewers read alerts and rules, never channels or changes.
    let v = &viewer.auth;
    app.get(&alerts_path, v).await.assert(StatusCode::OK, "");
    app.get(&path, v).await.assert(StatusCode::OK, "");
    app.get(&channels, v).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.put(&path, v, json!({ "data": [] })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post_empty(&format!("/v1/alert-channels/{tg_id}/test"), v).await.assert(StatusCode::FORBIDDEN, "forbidden");
}

/// Telegram posts updates with no `Origin` and no token: the CSRF check must
/// let them through to the secret check.
#[tokio::test]
async fn telegram_updates_pass_the_csrf_check_and_need_the_secret() {
    let app = TestApp::spawn_with(|env| {
        for (k, v) in [
            ("TELEGRAM_BOT_TOKEN", "1:test"),
            ("TELEGRAM_BOT_USERNAME", "oxa_test_bot"),
            ("TELEGRAM_WEBHOOK_SECRET", "hook-secret_1-0123456789"),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
    })
    .await;
    let update = start_update(7, "Ops", "hello");
    let unread = Request::post("/webhooks/telegram").header("x-telegram-bot-api-secret-token", "wrong");
    let answer = app.send(unread.body(common::never_comes()).unwrap());
    let answer = tokio::time::timeout(std::time::Duration::from_secs(10), answer).await;
    answer.expect("an answer without the body").assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    for (secret, status) in [("hook-secret_1-0123456789", StatusCode::OK), ("wrong", StatusCode::UNAUTHORIZED)] {
        let mut req = build(Method::POST, "/webhooks/telegram", &Auth::None, Some(update.clone()));
        req.headers_mut().insert("x-telegram-bot-api-secret-token", secret.parse().unwrap());
        app.send(req).await.assert(status, "");
    }
}

/// Confirmations and test sends come from the installation's sender and
/// bot: a workspace gets 20 at once, then 429 and nothing is sent.
#[tokio::test]
async fn on_demand_alert_messages_are_rate_limited() {
    let app = TestApp::spawn_with(|env| {
        for (k, v) in [
            ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none"),
            ("MAIL_FROM", "Oxarium <alerts@example.test>"),
            ("MAIL_CAPTURE", "on"),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
    })
    .await;
    let owner = app.setup_owner().await;
    let (auth, ws) = (&owner.auth, owner.workspace_id);
    let channels = format!("/v1/workspaces/{ws}/alert-channels");
    let addresses =
        |from: usize, n: usize| -> Vec<String> { (from..from + n).map(|i| format!("a{i}@example.test")).collect() };
    let sent = || app.state.mailer.captured().into_iter().filter(|m| m.subject.contains("Confirm")).count();

    for batch in 0..2 {
        let r = app.post(&channels, auth, json!({ "type": "email", "addresses": addresses(batch * 10, 10) })).await;
        r.assert(StatusCode::CREATED, "");
    }
    assert_eq!(sent(), 20);
    let r = app.post(&channels, auth, json!({ "type": "email", "addresses": addresses(20, 1) })).await;
    r.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert_eq!(sent(), 20, "nothing sent past the limit");
    let listed = app.get(&channels, auth).await;
    assert_eq!(listed.body["data"].as_array().unwrap().len(), 2, "no channel created past the limit");

    // Test sends share the budget; a channel without addresses still works.
    let plain = app.post(&channels, auth, json!({ "type": "email" })).await;
    plain.assert(StatusCode::CREATED, "");
    let id = plain.body["id"].as_str().unwrap();
    app.post_empty(&format!("/v1/alert-channels/{id}/test"), auth)
        .await
        .assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
}
