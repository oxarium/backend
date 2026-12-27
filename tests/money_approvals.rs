//! A token's money writes held for a human (billing.md "Approvals of a
//! token's money writes"): `ledger.adjust`, `billing.connection`,
//! `billing.product`, `billing.entitlement`. A token's request answers 202;
//! approving applies it exactly once; rejecting applies nothing; a person
//! goes straight through; credentials never leave their seal.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::providers::{self, Providers};
use common::stack::Stack;
use common::{Auth, Resp, TestApp, build};
use futures_util::future::join_all;
use http::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

async fn adjust(app: &TestApp, auth: &Auth, ws: Uuid, key: &str, body: Value) -> Resp {
    let mut req = build(Method::POST, &format!("/v1/workspaces/{ws}/ledgers/credits/adjust"), auth, Some(body));
    req.headers_mut().insert("idempotency-key", key.parse().unwrap());
    app.send(req).await
}

/// Audit events of one action (the control plane's audit log).
async fn audited(stack: &Stack, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = $1")
        .bind(action)
        .fetch_one(&stack.app.db)
        .await
        .unwrap()
}

/// One count from the control plane.
async fn count(stack: &Stack, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(&stack.app.db).await.unwrap()
}

fn held(r: &Resp, action: &str) -> String {
    r.assert(StatusCode::ACCEPTED, "");
    assert_eq!(r.body["action"], action, "{}", r.text);
    assert_eq!(r.body["status"], "pending");
    r.body["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn money_writes_from_a_token_wait_for_a_human_and_apply_once() {
    let providers = Providers::start().await;
    let env = providers.env();
    let stack = Stack::start_with(|vars| {
        for (k, v) in env {
            vars.insert(k.to_owned(), v);
        }
    })
    .await;
    let (app, owner, ws) = (&stack.app, &stack.owner.auth, stack.owner.workspace_id);
    let (project, _) = app.create_project(owner, ws, "Acme Shop").await;
    let (_, token) = app.create_token(owner, ws, &["billing:read", "billing:write"], None).await;
    let (_, pinned) = app.create_token(owner, ws, &["billing:read", "billing:write"], Some(project)).await;
    let user = stack.user("ana@example.com").await;
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), owner, json!({ "name": "credits", "unit": "credit" }))
        .await
        .assert(StatusCode::CREATED, "");
    let entries = || stack.scalar("SELECT count(*) FROM ledger.entries");
    let mv = json!({ "user_id": user, "direction": "credit", "amount": 500, "reason": "goodwill" });

    // ledger.adjust: held, workspace-level (no project); the same request finds the same approval.
    let r = adjust(app, &token, ws, "agent-key-0001", mv.clone()).await;
    let first = held(&r, "ledger.adjust");
    assert_eq!(r.body["resource"]["project_id"], Value::Null, "{}", r.text);
    assert!(r.body["resource"]["detail"].as_str().unwrap().starts_with("credit 500 credit to user"), "{}", r.text);
    let again = adjust(app, &token, ws, "agent-key-0001", mv.clone()).await;
    assert_eq!(held(&again, "ledger.adjust"), first, "a repeated request is not a second approval");
    assert_eq!(entries().await, 0, "nothing moves before a human decides");
    // A workspace-level approval is invisible to a token pinned to a project.
    app.get(&format!("/v1/approvals/{first}"), &pinned).await.assert(StatusCode::NOT_FOUND, "");
    let listed = app.get(&format!("/v1/workspaces/{ws}/approvals?status=pending"), owner).await;
    assert!(listed.text.contains(&first), "{}", listed.text);
    // Tokens cannot decide.
    app.post_empty(&format!("/v1/approvals/{first}/approve"), &token).await.assert(StatusCode::FORBIDDEN, "");

    let r = app.post_empty(&format!("/v1/approvals/{first}/approve"), owner).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "approved");
    assert_eq!(entries().await, 1);
    let balance = app.get(&format!("/v1/workspaces/{ws}/users/{user}/balances"), owner).await;
    assert_eq!(balance.body["data"][0]["balance"], 500, "{}", balance.text);
    app.post_empty(&format!("/v1/approvals/{first}/approve"), owner)
        .await
        .assert(StatusCode::CONFLICT, "approval_not_pending");
    assert_eq!(entries().await, 1, "approving twice applies once");
    assert_eq!(audited(&stack, "ledger.adjusted").await, 1);
    assert_eq!(audited(&stack, "approval.approved").await, 1);

    // Rejected: nothing happens.
    let r = adjust(app, &token, ws, "agent-key-0002", mv.clone()).await;
    let second = held(&r, "ledger.adjust");
    app.post(&format!("/v1/approvals/{second}/reject"), owner, json!({ "note": "no" }))
        .await
        .assert(StatusCode::OK, "");
    assert_eq!(entries().await, 1);
    assert_eq!(audited(&stack, "approval.rejected").await, 1);

    // The agent and its prompt (AG-05) land on the audit event of the request.
    let mut req = build(Method::POST, &format!("/v1/workspaces/{ws}/ledgers/credits/adjust"), &token, Some(mv.clone()));
    for (k, v) in [
        ("idempotency-key", "agent-key-0003"),
        ("x-agent-name", "claude-code/2.1"),
        ("x-agent-prompt", "give ana 500 credits for the outage"),
    ] {
        req.headers_mut().insert(k, v.parse().unwrap());
    }
    let noted = app.send(req).await;
    let third = held(&noted, "ledger.adjust");
    let meta: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE action = 'approval.requested' AND resource_id = $1",
    )
    .bind(&third)
    .fetch_one(&stack.app.db)
    .await
    .unwrap();
    assert_eq!(
        (&meta["agent"], &meta["prompt"]),
        (&json!("claude-code/2.1"), &json!("give ana 500 credits for the outage")),
        "{meta}"
    );
    let mut req = build(Method::POST, &format!("/v1/workspaces/{ws}/ledgers/credits/adjust"), &token, Some(mv.clone()));
    req.headers_mut().insert("idempotency-key", "agent-key-0004".parse().unwrap());
    req.headers_mut().insert("x-agent-prompt", "x".repeat(2001).parse().unwrap());
    app.send(req).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    app.post(&format!("/v1/approvals/{third}/reject"), owner, json!({})).await.assert(StatusCode::OK, "");

    // A person goes straight through.
    adjust(app, owner, ws, "owner-key-0001", mv.clone()).await.assert(StatusCode::OK, "");
    assert_eq!(entries().await, 2);

    // billing.connection: the credentials are sealed to the approval, never shown, cleared when decided.
    let path = format!("/v1/projects/{project}/billing/connections/midtrans/test");
    let body = json!({ "methods": ["qris"], "credentials": { "server_key": providers::MIDTRANS_KEY } });
    let r = app.put(&path, &token, body.clone()).await;
    let connection = held(&r, "billing.connection");
    assert!(!r.text.contains(providers::MIDTRANS_KEY), "{}", r.text);
    assert_eq!(r.body["resource"]["project_id"], project.to_string());
    assert_eq!(r.body["resource"]["environment_kind"], "production");
    let sealed = format!("SELECT count(*) FROM approvals WHERE id = '{connection}' AND value_sealed IS NOT NULL");
    assert_eq!(count(&stack, &sealed).await, 1);
    let plain = format!("SELECT count(*) FROM approvals WHERE params::text LIKE '%{}%'", providers::MIDTRANS_KEY);
    assert_eq!(count(&stack, &plain).await, 0, "credentials never stored in the clear");
    let shown = app.get(&format!("/v1/approvals/{connection}"), owner).await;
    assert!(!shown.text.contains(providers::MIDTRANS_KEY) && !shown.text.contains("credentials\":"), "{}", shown.text);
    assert_eq!(count(&stack, "SELECT count(*) FROM billing_connections").await, 0);
    app.post_empty(&format!("/v1/approvals/{connection}/approve"), owner).await.assert(StatusCode::OK, "");
    assert_eq!(count(&stack, "SELECT count(*) FROM billing_connections WHERE provider = 'midtrans'").await, 1);
    assert_eq!(count(&stack, &sealed).await, 0, "the sealed copy is gone once decided");
    // A credential name the provider does not take is refused at once.
    app.put(&path, &token, json!({ "credentials": { "api_key": "x" } }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // billing.product: checked like a person's request, then held; applied once on approval.
    let products = format!("/v1/projects/{project}/products");
    app.post(&products, &pinned, json!({ "key": "Bad Key", "name": "x", "kind": "one_time", "amount": 1 }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    let r =
        app.post(&products, &pinned, json!({ "key": "pro", "name": "Pro", "kind": "one_time", "amount": 50000 })).await;
    let product = held(&r, "billing.product");
    assert!(r.body["resource"]["detail"].as_str().unwrap().starts_with("create pro (one_time, 50000"), "{}", r.text);
    assert_eq!(count(&stack, "SELECT count(*) FROM products").await, 0);
    app.post_empty(&format!("/v1/approvals/{product}/approve"), owner).await.assert(StatusCode::OK, "");
    let list = app.get(&products, owner).await;
    assert_eq!(list.body["data"].as_array().unwrap().len(), 1, "{}", list.text);
    let product_id = list.body["data"][0]["id"].as_str().unwrap().to_owned();
    let r = app.patch(&format!("/v1/products/{product_id}"), &pinned, json!({ "amount": 75000 })).await;
    let change = held(&r, "billing.product");
    app.post(&format!("/v1/approvals/{change}/reject"), owner, json!({})).await.assert(StatusCode::OK, "");
    let unchanged = app.get(&format!("/v1/products/{product_id}"), owner).await;
    assert_eq!(unchanged.body["amount"], 50000, "{}", unchanged.text);

    // billing.entitlement.
    let path = format!("/v1/projects/{project}/users/{user}/entitlements");
    let r = app.post(&path, &pinned, json!({ "entitlement": "pro", "action": "grant", "reason": "gift" })).await;
    let grant = held(&r, "billing.entitlement");
    assert_eq!(app.get(&path, owner).await.body["data"], json!([]));
    app.post_empty(&format!("/v1/approvals/{grant}/approve"), owner).await.assert(StatusCode::OK, "");
    let has = app.get(&path, owner).await;
    assert_eq!(has.body["data"].as_array().unwrap().len(), 1, "{}", has.text);

    stack.teardown().await;
}

/// More approvals at once than the console has connections. Each is done on connections of its own while it stays
/// locked, so they take turns, and nobody is turned away.
#[tokio::test]
async fn many_approvals_at_once_leave_each_other_a_connection() {
    let stack = Stack::start_with(|vars| {
        vars.insert("DB_MAX_CONNECTIONS".to_owned(), "5".to_owned());
    })
    .await;
    let (app, owner, ws) = (&stack.app, &stack.owner.auth, stack.owner.workspace_id);
    let (_, token) = app.create_token(owner, ws, &["billing:read", "billing:write"], None).await;
    let user = stack.user("ana@example.com").await;
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), owner, json!({ "name": "credits", "unit": "credit" }))
        .await
        .assert(StatusCode::CREATED, "");
    let mut waiting = Vec::new();
    for n in 0..9 {
        let mv = json!({ "user_id": user, "direction": "credit", "amount": 100, "reason": "goodwill" });
        let r = adjust(app, &token, ws, &format!("agent-key-{n:04}"), mv).await;
        waiting.push(held(&r, "ledger.adjust"));
    }
    let rejected = waiting.split_off(7);
    let approve = waiting.iter().map(|id| async move {
        app.post_empty(&format!("/v1/approvals/{id}/approve"), owner).await.assert(StatusCode::OK, "");
    });
    let reject = rejected.iter().map(|id| async move {
        app.post(&format!("/v1/approvals/{id}/reject"), owner, json!({})).await.assert(StatusCode::OK, "");
    });
    tokio::join!(join_all(approve), join_all(reject));
    assert_eq!(stack.scalar("SELECT count(*) FROM ledger.entries").await, 7);
    let balance = app.get(&format!("/v1/workspaces/{ws}/users/{user}/balances"), owner).await;
    assert_eq!(balance.body["data"][0]["balance"], 700, "{}", balance.text);
    stack.teardown().await;
}
