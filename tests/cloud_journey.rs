//! One cloud customer, end to end (lead order 40): invite-only sign-up → Free workspace and its
//! limits → Pro in US dollars → manual transfer with a proof → operator approval → active →
//! analytics v2 events, attribution and the usage meter → renewal due → grace → suspended →
//! paid again → active → deletion → restore → purge.
//!
//! Fakes: mail (MAIL_CAPTURE), the Telegram Bot API, an analytics shard on a Unix socket, and
//! object storage (the stack's). Each step names itself in its assertion messages, so a failure
//! says which step broke.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use common::stack::{HOST, Stack};
use common::{Auth, Resp};
use http::{Method, Request, StatusCode};
use oxarium_backend::analytics::server::account_user;
use oxarium_backend::platform::{notify, prepaid};
use oxarium_backend::service::leaving;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

const BOT_TOKEN: &str = "4242:journey";
const CHAT: i64 = -100_777;
const CUSTOMER: &str = "customer@example.com";

// ------------------------------------------------------------------ fakes

/// The Telegram Bot API: every sendMessage text.
#[derive(Clone, Default)]
struct Bot(Arc<Mutex<Vec<String>>>);

impl Bot {
    async fn start() -> (Self, String) {
        let bot = Self::default();
        let keep = bot.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let method = move |axum::extract::Path((_token, method)): axum::extract::Path<(String, String)>,
                           body: Bytes| {
            let keep = keep.clone();
            async move {
                if method == "sendMessage" {
                    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    keep.0.lock().unwrap().push(body["text"].as_str().unwrap_or_default().to_owned());
                }
                axum::Json(json!({ "ok": true, "result": { "message_id": 1 } }))
            }
        };
        let app = axum::Router::new().route("/{token}/{method}", axum::routing::post(method));
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        (bot, host)
    }

    fn sent(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

/// An analytics shard: stored lines, questions asked, and flush counts it serves.
#[derive(Default)]
struct Shard {
    stored: Vec<Value>,
    asked: Vec<String>,
    counts: Vec<Value>,
}

fn serve_shard(path: &Path, shard: Arc<Mutex<Shard>>) -> tokio::task::JoinHandle<()> {
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let (a, b, c) = (shard.clone(), shard.clone(), shard);
    let ingest = move |body: Bytes| {
        let keep = a.clone();
        async move {
            for line in body.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                keep.lock().unwrap().stored.push(serde_json::from_slice(line).unwrap());
            }
            StatusCode::ACCEPTED
        }
    };
    let query = move |axum::extract::Path(kind): axum::extract::Path<String>| {
        let keep = b.clone();
        async move {
            keep.lock().unwrap().asked.push(kind);
            axum::Json(
                json!({ "rows": [{ "value": "newsletter", "revenue": [{ "currency": "USD", "amount": 2000 }] }], "totals": {} }),
            )
        }
    };
    let counts = move |axum::extract::RawQuery(q): axum::extract::RawQuery| {
        let keep = c.clone();
        async move {
            let after = q
                .unwrap_or_default()
                .split('&')
                .find_map(|p| p.strip_prefix("after=").map(str::to_owned))
                .unwrap_or_default();
            let rows: Vec<Value> = keep
                .lock()
                .unwrap()
                .counts
                .iter()
                .filter(|r| r["flush_id"].as_str().unwrap() > after.as_str())
                .cloned()
                .collect();
            let next = rows.last().map_or(after, |r| r["flush_id"].as_str().unwrap().to_owned());
            axum::Json(json!({ "counts": rows, "next": next }))
        }
    };
    let router = axum::Router::new()
        .route("/internal/v1/ingest", axum::routing::post(ingest))
        .route("/internal/v1/query/{kind}", axum::routing::post(query))
        .route("/internal/v1/counts", axum::routing::get(counts));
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

// ------------------------------------------------------------------ helpers

/// A request to the billing workspace's sign-in host, where `/pay/<token>` lives.
async fn on_host(stack: &Stack, req: http::request::Builder, body: Body) -> Resp {
    let router = oxarium_backend::enduser::runtime::router(stack.app.state.clone());
    let response = router.oneshot(req.header("host", HOST).body(body).unwrap()).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Resp { status, headers, body, text }
}

fn multipart(bytes: &[u8]) -> (String, Vec<u8>) {
    let boundary = "----oxariumjourney";
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"proof\"; filename=\"proof.png\"\r\nContent-Type: image/png\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// The payer opens the checkout, chooses the bank transfer and uploads a proof; the payment
/// then waits for review. Returns its id.
async fn transfer_with_proof(stack: &Stack, step: &str, ws: Uuid, checkout_url: &str) -> Uuid {
    let path = checkout_url[format!("https://{HOST}").len()..].to_owned();
    let page = on_host(stack, Request::builder().method(Method::GET).uri(&path), Body::empty()).await;
    assert_eq!(page.status, StatusCode::OK, "{step}: the checkout page: {}", page.text);
    let form = Request::builder()
        .method(Method::POST)
        .uri(format!("{path}/method"))
        .header("content-type", "application/x-www-form-urlencoded");
    let r = on_host(stack, form, Body::from("method=manual_transfer")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{step}: choosing the transfer: {}", r.text);
    let (content_type, body) = multipart(b"\x89PNG\r\n\x1a\n-journey-proof-");
    let upload =
        Request::builder().method(Method::POST).uri(format!("{path}/proof")).header("content-type", content_type);
    let r = on_host(stack, upload, Body::from(body)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{step}: the proof upload: {}", r.text);
    let (id, review): (Uuid, bool) = sqlx::query_as(
        "SELECT payment_id, review_at IS NOT NULL FROM platform_payments WHERE workspace_id = $1 \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(ws)
    .fetch_one(&stack.app.owner_db)
    .await
    .unwrap();
    assert!(review, "{step}: the proof puts the payment in the review queue");
    id
}

async fn approve(stack: &Stack, step: &str, payment: Uuid) {
    let r = stack
        .app
        .post(
            &format!("/v1/admin/platform-payments/{payment}/review"),
            &stack.owner.auth,
            json!({ "decision": "approve", "reason": "seen on the statement" }),
        )
        .await;
    assert_eq!((r.status, &r.body["status"]), (StatusCode::OK, &json!("paid")), "{step}: approval: {}", r.text);
}

async fn plan(stack: &Stack, auth: &Auth, ws: Uuid) -> Value {
    let r = stack.app.get(&format!("/v1/workspaces/{ws}/plan"), auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body
}

// ------------------------------------------------------------------ the journey

#[tokio::test]
async fn a_cloud_customer_from_invitation_to_purge() {
    let (bot, bot_host) = Bot::start().await;
    let dir = std::env::temp_dir().join(format!("oxa-journey-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("analytics.sock");
    let shard_url = format!("unix:{}", socket.display());
    let stack = Stack::start_with(|vars| {
        for (k, v) in [
            ("OXARIUM_EDITION", "cloud"),
            ("CONSOLE_SIGNUPS", "invite_only"),
            ("MAIL_CAPTURE", "on"),
            ("PLATFORM_BILLING", "on"),
            ("PLATFORM_BILLING_PROJECT", "biome/billing"),
            ("PLATFORM_BILLING_PROJECT_USD", "biome/billing-usd"),
            ("PLATFORM_LEGAL_NAME", "PT Oxarium Cloud"),
            ("PLATFORM_LEGAL_ADDRESS", "Jakarta"),
            ("PLATFORM_ANALYTICS_ENVIRONMENT", "biome/site"),
            ("ANALYTICS_V2", "on"),
            ("ANALYTICS_V2_SHARD", &shard_url),
            ("TELEGRAM_BOT_TOKEN", BOT_TOKEN),
            ("TELEGRAM_CHAT_ID", &CHAT.to_string()),
            ("TELEGRAM_API_URL", &format!("http://{bot_host}")),
            ("OUTBOUND_ALLOW_HOSTS", &bot_host),
        ] {
            vars.insert(k.to_owned(), v.to_owned());
        }
    })
    .await;
    let (app, operator) = (&stack.app, &stack.owner);
    let shard = Arc::new(Mutex::new(Shard::default()));
    let shard_task = serve_shard(&socket, shard.clone());
    let worker = oxarium_backend::analytics::spawn_worker(&app.state);
    let telegram = async || {
        notify::send_due(&app.state).await.unwrap();
        bot.sent()
    };

    // ---- 0. The operator's own workspace: enterprise, the billing projects, the site.
    let r = app
        .post(
            &format!("/v1/admin/workspaces/{}/plan", operator.workspace_id),
            &operator.auth,
            json!({ "plan": "enterprise" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "setup: the operator's workspace on enterprise: {}", r.text);
    for (name, currency) in [("Billing", "IDR"), ("Billing USD", "USD")] {
        let (project, _) = app.create_project(&operator.auth, operator.workspace_id, name).await;
        let base = format!("/v1/projects/{project}/billing");
        let r = app
            .patch(
                &format!("{base}/settings"),
                &operator.auth,
                json!({ "currency": currency, "allow_test_in_production": true }),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "setup: {name} settings: {}", r.text);
        let bank = json!({ "methods": ["manual_transfer"],
            "bank": { "name": "BCA", "account_number": "1234567890", "account_holder": "PT Oxarium Cloud" } });
        let r = app.put(&format!("{base}/connections/manual/test"), &operator.auth, bank).await;
        assert_eq!(r.status, StatusCode::OK, "setup: {name} bank transfer: {}", r.text);
    }
    let (site_project, site) = app.create_project(&operator.auth, operator.workspace_id, "Site").await;
    let r = app
        .patch(&format!("/v1/projects/{site_project}/analytics/settings"), &operator.auth, json!({ "enabled": true }))
        .await;
    assert_eq!(r.status, StatusCode::OK, "setup: analytics on the site: {}", r.text);

    // ---- 1. Invite-only sign-up: a stranger gets nothing; the invited customer gets in.
    let link = |email: &str| app.post("/v1/auth/email-link", &Auth::None, json!({ "email": email }));
    link("stranger@example.com").await.assert(StatusCode::ACCEPTED, "");
    assert!(
        app.state.mailer.captured().iter().all(|m| m.to != "stranger@example.com"),
        "1 sign-up: no mail for a stranger"
    );
    let invite = json!({ "email": CUSTOMER, "role": "viewer" });
    let r = app.post(&format!("/v1/workspaces/{}/invitations", operator.workspace_id), &operator.auth, invite).await;
    assert!(r.status.is_success(), "1 sign-up: the invitation: {}", r.text);
    link(CUSTOMER).await.assert(StatusCode::ACCEPTED, "");
    let mail = app.state.mailer.captured().into_iter().rev().find(|m| m.to == CUSTOMER && m.text.contains("#token="));
    let mail = mail.expect("1 sign-up: the sign-in link is mailed");
    let at = mail.text.find("#token=").unwrap();
    let token = mail.text[at + "#token=".len()..].split_whitespace().next().unwrap().to_owned();
    let r = app.post("/v1/auth/email-link/verify", &Auth::None, json!({ "token": token })).await;
    assert_eq!((r.status, &r.body["created"]), (StatusCode::OK, &json!(true)), "1 sign-up: {}", r.text);
    let customer = Auth::Cookie(r.session_cookie().expect("1 sign-up: a session"));
    let customer_id: Uuid = sqlx::query_scalar("SELECT id FROM accounts WHERE email = $1")
        .bind(CUSTOMER)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    wait_for("1 sign-up: the signup event on the operator's site", || {
        shard.lock().unwrap().stored.iter().any(|e| e["name"] == "signup" && e["environment_id"] == json!(site))
    })
    .await;

    // ---- 2. A Free workspace (in US dollars) and its limits.
    let r = app.post("/v1/workspaces", &customer, json!({ "name": "Kopi", "plan": "free", "currency": "USD" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "2 free: {}", r.text);
    let ws: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    let p = plan(&stack, &customer, ws).await;
    assert_eq!((&p["plan"]["plan"], &p["status"]), (&json!("free"), &json!("active")), "2 free: {p}");
    for name in ["Shop", "Blog"] {
        let r = app.post(&format!("/v1/workspaces/{ws}/projects"), &customer, json!({ "name": name })).await;
        assert_eq!(r.status, StatusCode::CREATED, "2 free: project {name}: {}", r.text);
    }
    let r = app.post(&format!("/v1/workspaces/{ws}/projects"), &customer, json!({ "name": "Third" })).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "2 free: a third project is over the plan: {}", r.text);
    assert_eq!(r.body["code"], "plan_limit", "2 free: {}", r.text);

    // ---- 3. Pro in US dollars, paid by bank transfer with a proof.
    let r = app.post(&format!("/v1/workspaces/{ws}/plan"), &customer, json!({ "plan": "pro" })).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "3 pro: {}", r.text);
    assert_eq!(
        (&r.body["due"]["purpose"], &r.body["due"]["amount"], &r.body["due"]["currency"]),
        (&json!("upgrade"), &json!(2000), &json!("USD")),
        "3 pro: US$20.00 is due first: {}",
        r.text
    );
    let url = r.body["due"]["checkout"]["checkout_url"].as_str().expect("3 pro: a checkout").to_owned();
    let payment = transfer_with_proof(&stack, "3 pro", ws, &url).await;
    let sent = telegram().await;
    assert!(sent.iter().any(|t| t.contains("review")), "3 pro: operators are told a proof waits: {sent:?}");
    assert!(sent.iter().all(|t| !t.contains(CUSTOMER)), "3 pro: no payer email on Telegram: {sent:?}");

    // ---- 4. The operator approves: active on Pro, invoiced in dollars.
    approve(&stack, "4 approve", payment).await;
    let p = plan(&stack, &customer, ws).await;
    assert_eq!(
        (&p["plan"]["plan"], &p["status"], &p["due"]),
        (&json!("pro"), &json!("active"), &Value::Null),
        "4 approve: {p}"
    );
    let r = app.post(&format!("/v1/workspaces/{ws}/projects"), &customer, json!({ "name": "Third" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "4 approve: Pro takes a third project: {}", r.text);
    let invoices = app.get(&format!("/v1/workspaces/{ws}/invoices"), &customer).await;
    let first = &invoices.body["data"][0];
    assert_eq!((&first["currency"], &first["total"]), (&json!("USD"), &json!(2000)), "4 approve: {}", invoices.text);
    assert!(
        app.state.mailer.captured().iter().any(|m| m.to == CUSTOMER && m.subject.starts_with("Invoice OXA-")),
        "4 approve: the invoice is mailed"
    );

    // ---- 5. Analytics v2: the payment is a purchase on the operator's site, attribution answers,
    // and stored events reach the usage meter.
    wait_for("5 analytics: the purchase event", || {
        shard.lock().unwrap().stored.iter().any(|e| e["name"] == "purchase" && e["environment_id"] == json!(site))
    })
    .await;
    let purchase = shard.lock().unwrap().stored.iter().find(|e| e["name"] == "purchase").cloned().unwrap();
    assert_eq!(
        (&purchase["user_id"], &purchase["revenue_minor"], &purchase["currency"]),
        (&json!(account_user(customer_id)), &json!(2000), &json!("USD")),
        "5 analytics: {purchase}"
    );
    let r = app
        .post(
            &format!("/v1/environments/{site}/analytics/v2/attribution"),
            &operator.auth,
            json!({ "range": { "last": "30d" }, "model": "first", "dimension": "utm_campaign" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "5 analytics: attribution: {}", r.text);
    assert_eq!(shard.lock().unwrap().asked.last().map(String::as_str), Some("attribution"));
    let today = (time::OffsetDateTime::now_utc() + time::Duration::hours(7)).date().to_string();
    shard.lock().unwrap().counts = vec![json!({ "flush_id": "01j", "environment_id": site, "workspace_id": null,
        "project_id": null, "day": today, "events": 3 })];
    oxarium_backend::analytics::meter::tick(&app.state).await;
    oxarium_backend::analytics::meter::tick(&app.state).await;
    let usage = app.get(&format!("/v1/workspaces/{}/usage", operator.workspace_id), &operator.auth).await;
    let events = usage.body["meters"].as_array().unwrap().iter().find(|m| m["meter"] == "analytics_events").cloned();
    assert_eq!(events.map(|m| m["quantity"].clone()), Some(json!(3.0)), "5 analytics: the meter: {}", usage.text);

    // ---- 6. Renewal due, then grace, then suspended.
    let end = time::OffsetDateTime::now_utc() + time::Duration::days(6);
    sqlx::query("UPDATE workspaces SET period_start = $2 - interval '1 month', period_end = $2 WHERE id = $1")
        .bind(ws)
        .bind(end)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let p = plan(&stack, &customer, ws).await;
    assert_eq!((&p["due"]["purpose"], &p["due"]["amount"]), (&json!("renewal"), &json!(2000)), "6 renewal: {p}");
    assert_eq!(prepaid::advance_periods(&app.state, time::OffsetDateTime::now_utc()).await.unwrap(), 1);
    assert!(
        app.state.mailer.captured().iter().any(|m| m.to == CUSTOMER && m.subject.contains("renews on")),
        "6 renewal: the reminder is mailed"
    );
    assert_eq!(prepaid::advance_periods(&app.state, end + time::Duration::hours(1)).await.unwrap(), 1);
    assert_eq!(plan(&stack, &customer, ws).await["status"], "grace", "6 grace");
    let r = app.post(&format!("/v1/workspaces/{ws}/projects"), &customer, json!({ "name": "During grace" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "6 grace: everything still works: {}", r.text);
    assert_eq!(prepaid::advance_periods(&app.state, end + prepaid::GRACE + time::Duration::hours(1)).await.unwrap(), 1);
    assert_eq!(plan(&stack, &customer, ws).await["status"], "suspended", "6 suspended");
    app.post(&format!("/v1/workspaces/{ws}/projects"), &customer, json!({ "name": "New" }))
        .await
        .assert(StatusCode::CONFLICT, "payment_required");
    let sent = telegram().await;
    assert!(sent.iter().any(|t| t.contains("suspended")), "6 suspended: operators are told: {sent:?}");

    // ---- 7. Paid again (a second transfer and approval): active, a month from today.
    let r = app.post_empty(&format!("/v1/workspaces/{ws}/plan/checkout"), &customer).await;
    assert_eq!(r.status, StatusCode::OK, "7 pay: {}", r.text);
    let url = r.body["checkout_url"].as_str().expect("7 pay: a checkout").to_owned();
    let payment = transfer_with_proof(&stack, "7 pay", ws, &url).await;
    approve(&stack, "7 pay", payment).await;
    let p = plan(&stack, &customer, ws).await;
    assert_eq!((&p["status"], &p["due"]), (&json!("active"), &Value::Null), "7 pay: {p}");
    app.post(&format!("/v1/workspaces/{ws}/projects"), &customer, json!({ "name": "After" }))
        .await
        .assert(StatusCode::CREATED, "");

    // ---- 8. Deletion, restore, deletion again, purge.
    let path = format!("/v1/workspaces/{ws}");
    let r = app.delete_json(&path, &customer, json!({ "confirm_name": "Kopi" })).await;
    assert_eq!(
        (r.status, &r.body["status"]),
        (StatusCode::ACCEPTED, &json!("pending_deletion")),
        "8 delete: {}",
        r.text
    );
    let sent = telegram().await;
    assert!(
        sent.iter().any(|t| t.contains("Kopi") && t.to_lowercase().contains("delet")),
        "8 delete: operators hear of it: {sent:?}"
    );
    let r = app.post_empty(&format!("{path}/restore"), &customer).await;
    assert_eq!((r.status, &r.body["status"]), (StatusCode::OK, &json!("active")), "8 restore: {}", r.text);
    assert_eq!(plan(&stack, &customer, ws).await["plan"]["plan"], "pro", "8 restore: still on Pro");
    app.delete_json(&path, &customer, json!({ "confirm_name": "Kopi" })).await.assert(StatusCode::ACCEPTED, "");
    assert_eq!(leaving::purge_due(&app.state).await.unwrap(), 0, "8 purge: not before its date");
    sqlx::query("UPDATE workspaces SET purge_at = now() - interval '1 second' WHERE id = $1")
        .bind(ws)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(leaving::purge_due(&app.state).await.unwrap(), 1, "8 purge");
    app.get(&path, &customer).await.assert(StatusCode::NOT_FOUND, "not_found");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_invoices WHERE workspace_id = $1")
        .bind(ws)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(kept, 2, "8 purge: the two invoices stay");

    worker.abort();
    shard_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
    stack.teardown().await;
}
