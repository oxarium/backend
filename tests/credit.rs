//! Usage above the plan from prepaid credit (lead order 41, platform-billing.md "Usage above
//! the plan"): a Pro workspace tops up by bank transfer, the hourly draw takes egress above the
//! included 100 GiB, `credit_low` fires, the balance goes below zero (operators hear, builds
//! wait), the deficit rides on the renewal, then reaches the plan's price and is due at once,
//! the workspace is suspended after the grace days and comes back when it pays.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use common::Resp;
use common::stack::{HOST, Stack};
use http::{Method, Request, StatusCode};
use oxarium_backend::platform::{BillingMonth, credit};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;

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

/// Pays a platform checkout by bank transfer with a proof, approved by the operator.
async fn pay(stack: &Stack, step: &str, ws: Uuid, checkout_url: &str) {
    let path = checkout_url[format!("https://{HOST}").len()..].to_owned();
    let page = on_host(stack, Request::builder().method(Method::GET).uri(&path), Body::empty()).await;
    assert_eq!(page.status, StatusCode::OK, "{step}: the checkout page: {}", page.text);
    let form = Request::builder()
        .method(Method::POST)
        .uri(format!("{path}/method"))
        .header("content-type", "application/x-www-form-urlencoded");
    let r = on_host(stack, form, Body::from("method=manual_transfer")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{step}: choosing the transfer: {}", r.text);
    let boundary = "----oxariumcredit";
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"proof\"; filename=\"proof.png\"\r\nContent-Type: image/png\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(b"\x89PNG\r\n\x1a\n-credit-proof-");
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let upload = Request::builder()
        .method(Method::POST)
        .uri(format!("{path}/proof"))
        .header("content-type", format!("multipart/form-data; boundary={boundary}"));
    let r = on_host(stack, upload, Body::from(body)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{step}: the proof upload: {}", r.text);
    let payment: Uuid = sqlx::query_scalar(
        "SELECT payment_id FROM platform_payments WHERE workspace_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(ws)
    .fetch_one(&stack.app.owner_db)
    .await
    .unwrap();
    let r = stack
        .app
        .post(
            &format!("/v1/admin/platform-payments/{payment}/review"),
            &stack.owner.auth,
            json!({ "decision": "approve", "reason": "seen on the statement" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{step}: approval: {}", r.text);
    // The plan read applies what is paid.
    let r = stack.app.get(&format!("/v1/workspaces/{ws}/plan"), &stack.owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{step}: {}", r.text);
}

/// The month's egress so far (GiB), on today's WIB day.
async fn egress(stack: &Stack, ws: Uuid, gib: i64) {
    sqlx::query(
        "INSERT INTO platform_usage (workspace_id, project_id, day, meter, quantity) \
         VALUES ($1, '00000000-0000-0000-0000-000000000000', (now() AT TIME ZONE 'Asia/Jakarta')::date, 'egress', $2) \
         ON CONFLICT (workspace_id, day, meter, project_id) DO UPDATE SET quantity = EXCLUDED.quantity",
    )
    .bind(ws)
    .bind(rust_decimal_free(gib))
    .execute(&stack.app.owner_db)
    .await
    .unwrap();
}

/// `numeric` from an integer without a decimal crate: bound as text and cast.
fn rust_decimal_free(gib: i64) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let v = gib as f64;
    v
}

async fn balance(stack: &Stack, ws: Uuid) -> (i64, Option<i64>, String) {
    sqlx::query_as("SELECT credit_idr, credit_last_topup, status FROM workspaces WHERE id = $1")
        .bind(ws)
        .fetch_one(&stack.app.owner_db)
        .await
        .unwrap()
}

/// The hourly draw, now (its once-an-hour gate opened first).
async fn draw(stack: &Stack) {
    sqlx::query("UPDATE platform_meter_state SET credit_drawn_at = NULL").execute(&stack.app.owner_db).await.unwrap();
    credit::draw(&stack.app.state, OffsetDateTime::now_utc()).await.unwrap();
}

async fn notices(stack: &Stack, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM operator_notices WHERE kind = $1")
        .bind(kind)
        .fetch_one(&stack.app.owner_db)
        .await
        .unwrap()
}

#[tokio::test]
async fn prepaid_credit_pays_usage_above_pro() {
    let stack = Stack::start_with(|vars| {
        for (k, v) in [
            ("OXARIUM_EDITION", "cloud"),
            ("MAIL_CAPTURE", "on"),
            ("PLATFORM_BILLING", "on"),
            ("PLATFORM_BILLING_PROJECT", "biome/billing"),
            ("PLATFORM_LEGAL_NAME", "PT Oxarium Cloud"),
            ("PLATFORM_LEGAL_ADDRESS", "Jakarta"),
        ] {
            vars.insert(k.to_owned(), v.to_owned());
        }
    })
    .await;
    let (app, operator) = (&stack.app, &stack.owner);
    let db = &app.owner_db;

    // ---- setup: the operator's workspace on enterprise with its IDR billing project, and a
    // customer workspace (the operator's own second one) set to Pro by the operator.
    let r = app
        .post(
            &format!("/v1/admin/workspaces/{}/plan", operator.workspace_id),
            &operator.auth,
            json!({ "plan": "enterprise" }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "setup: enterprise: {}", r.text);
    let (project, _) = app.create_project(&operator.auth, operator.workspace_id, "Billing").await;
    let base = format!("/v1/projects/{project}/billing");
    let r = app
        .patch(
            &format!("{base}/settings"),
            &operator.auth,
            json!({ "currency": "IDR", "allow_test_in_production": true }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "setup: billing settings: {}", r.text);
    let bank = json!({ "methods": ["manual_transfer"],
        "bank": { "name": "BCA", "account_number": "1234567890", "account_holder": "PT Oxarium Cloud" } });
    let r = app.put(&format!("{base}/connections/manual/test"), &operator.auth, bank).await;
    assert_eq!(r.status, StatusCode::OK, "setup: bank transfer: {}", r.text);
    let r = app.post("/v1/workspaces", &operator.auth, json!({ "name": "Kedai", "plan": "free" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "setup: workspace: {}", r.text);
    let ws: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    let topup = format!("/v1/workspaces/{ws}/credit/checkout");

    // ---- 1. Free has nothing to draw: no top-up.
    let r = app.post(&topup, &operator.auth, json!({ "amount": 100_000 })).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "1 free: {}", r.text);
    let r = app.post(&format!("/v1/admin/workspaces/{ws}/plan"), &operator.auth, json!({ "plan": "pro" })).await;
    assert_eq!(r.status, StatusCode::OK, "1 pro: {}", r.text);
    credit::require_credit(db, ws).await.expect("1 pro: builds run before any credit");

    // ---- 2. A top-up: sizes checked, paid by transfer, the balance and its invoice line.
    for amount in [1_000, 20_000_000] {
        let r = app.post(&topup, &operator.auth, json!({ "amount": amount })).await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "2 top-up {amount}: {}", r.text);
    }
    let r = app.post(&topup, &operator.auth, json!({ "amount": 100_000 })).await;
    assert_eq!(r.status, StatusCode::OK, "2 top-up: {}", r.text);
    assert_eq!(
        (&r.body["purpose"], &r.body["amount"], &r.body["currency"]),
        (&json!("credit"), &json!(100_000), &json!("IDR"))
    );
    pay(&stack, "2 top-up", ws, r.body["checkout_url"].as_str().unwrap()).await;
    assert_eq!(balance(&stack, ws).await, (100_000, Some(100_000), "active".into()), "2 top-up: the balance");
    let reason: String = sqlx::query_scalar(
        "SELECT metadata->>'reason' FROM audit_events WHERE workspace_id = $1 AND action = 'workspace.credit_added'",
    )
    .bind(ws)
    .fetch_one(db)
    .await
    .unwrap();
    assert_eq!(reason, "topup", "2 top-up: audited as a top-up");
    let line: String = sqlx::query_scalar(
        "SELECT l->>'description' FROM platform_invoices i, jsonb_array_elements(i.lines) l WHERE i.workspace_id = $1",
    )
    .bind(ws)
    .fetch_one(db)
    .await
    .unwrap();
    assert_eq!(line, "Prepaid credit", "2 top-up: its invoice line");

    // ---- 3. The hourly draw: 150 GiB served, 100 included → 50 × Rp400. Drawn once.
    egress(&stack, ws, 150).await;
    draw(&stack).await;
    assert_eq!(balance(&stack, ws).await.0, 80_000, "3 draw: 50 GiB × Rp400");
    let month = BillingMonth::containing(OffsetDateTime::now_utc());
    let again = credit::draw_month(&app.state, ws, month, OffsetDateTime::now_utc()).await.unwrap();
    assert!(!again, "3 draw: the same usage is never drawn twice");
    assert_eq!(credit::draw(&app.state, OffsetDateTime::now_utc()).await.unwrap(), 0, "3 draw: at most once an hour");
    let r = app.get(&format!("/v1/workspaces/{ws}/usage"), &operator.auth).await;
    assert_eq!(r.status, StatusCode::OK, "3 usage: {}", r.text);
    assert_eq!(
        (&r.body["currency"], &r.body["credit"]["balance"], &r.body["credit"]["drawn"]["egress"]),
        (&json!("IDR"), &json!(80_000), &json!(20_000)),
        "3 usage: the balance and the month's draw: {}",
        r.text
    );
    let egress_view = r.body["meters"].as_array().unwrap().iter().find(|m| m["meter"] == "egress").unwrap().clone();
    assert_eq!(egress_view["charge"], 20_000, "3 usage: {egress_view}");

    // ---- 4. Low: at or below 20 % of the last top-up, `credit_low` fires for the workspace.
    egress(&stack, ws, 325).await;
    draw(&stack).await;
    assert_eq!(balance(&stack, ws).await.0, 10_000, "4 low");
    oxarium_backend::alerts::pass(&app.state).await.unwrap();
    let firing: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM alerts WHERE rule = 'credit_low' AND status = 'firing' AND workspace_id = $1",
    )
    .bind(ws)
    .fetch_one(db)
    .await
    .unwrap();
    assert_eq!(firing, 1, "4 low: credit_low fires");

    // ---- 5. Below zero: egress keeps flowing and is drawn; operators hear once; builds wait.
    egress(&stack, ws, 400).await;
    draw(&stack).await;
    assert_eq!(balance(&stack, ws).await.0, -20_000, "5 negative: 300 GiB × Rp400 drawn in all");
    draw(&stack).await;
    assert_eq!(notices(&stack, "credit_exhausted").await, 1, "5 negative: one operator notice per episode");
    let err = credit::require_credit(db, ws).await.expect_err("5 negative: new builds wait");
    assert!(format!("{err:?}").contains("CreditExhausted"), "5 negative: {err:?}");

    // ---- 6. A small deficit rides on the renewal (Rp60.000 + Rp20.000).
    sqlx::query("UPDATE workspaces SET period_start = now() - interval '27 days', period_end = now() + interval '3 days' WHERE id = $1")
        .bind(ws)
        .execute(db)
        .await
        .unwrap();
    let p = app.get(&format!("/v1/workspaces/{ws}/plan"), &operator.auth).await;
    assert_eq!(
        (&p.body["due"]["purpose"], &p.body["due"]["amount"]),
        (&json!("renewal"), &json!(80_000)),
        "6 renewal: {}",
        p.text
    );
    sqlx::query("UPDATE workspaces SET period_start = NULL, period_end = NULL WHERE id = $1")
        .bind(ws)
        .execute(db)
        .await
        .unwrap();

    // ---- 7. As large as the plan's price: due at once, owners mailed, suspended after grace.
    egress(&stack, ws, 700).await;
    draw(&stack).await;
    assert_eq!(balance(&stack, ws).await.0, -140_000, "7 due");
    assert!(
        app.state.mailer.captured().iter().any(|m| m.subject.starts_with("Usage above the plan is due")),
        "7 due: the owners are mailed"
    );
    let p = app.get(&format!("/v1/workspaces/{ws}/plan"), &operator.auth).await;
    assert_eq!(
        (&p.body["due"]["purpose"], &p.body["due"]["amount"]),
        (&json!("usage"), &json!(140_000)),
        "7 due: {}",
        p.text
    );
    sqlx::query("UPDATE workspaces SET credit_due_since = now() - interval '4 days' WHERE id = $1")
        .bind(ws)
        .execute(db)
        .await
        .unwrap();
    let before = notices(&stack, "workspace_suspended").await;
    draw(&stack).await;
    assert_eq!(balance(&stack, ws).await.2, "suspended", "7 due: suspended after the grace days");
    assert_eq!(notices(&stack, "workspace_suspended").await, before + 1, "7 due: operators hear");

    // ---- 8. Paid: the balance is back to zero and the workspace runs again.
    let r = app.post(&format!("/v1/workspaces/{ws}/plan/checkout"), &operator.auth, json!({})).await;
    assert_eq!((r.status, &r.body["purpose"]), (StatusCode::OK, &json!("usage")), "8 paid: {}", r.text);
    pay(&stack, "8 paid", ws, r.body["checkout_url"].as_str().unwrap()).await;
    let (credit_now, last, status) = balance(&stack, ws).await;
    assert_eq!((credit_now, last, status.as_str()), (0, Some(100_000), "active"), "8 paid");
    draw(&stack).await;
    let since: (Option<OffsetDateTime>, Option<OffsetDateTime>) =
        sqlx::query_as("SELECT credit_negative_since, credit_due_since FROM workspaces WHERE id = $1")
            .bind(ws)
            .fetch_one(db)
            .await
            .unwrap();
    assert_eq!(since, (None, None), "8 paid: the episode ends");
}
