//! Ledgers (iteration 6, `contract-it6/billing.md` "Ledger"): definitions,
//! adjustments with idempotency keys, balances, entries, permissions, and
//! correctness when many requests move the same balance at once.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{HashMap, HashSet};

use common::stack::Stack;
use common::{Auth, Resp, TestApp, build};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

async fn adjust(app: &TestApp, auth: &Auth, ws: Uuid, ledger: &str, key: Option<&str>, body: Value) -> Resp {
    let mut req = build(Method::POST, &format!("/v1/workspaces/{ws}/ledgers/{ledger}/adjust"), auth, Some(body));
    if let Some(key) = key {
        req.headers_mut().insert("idempotency-key", key.parse().unwrap());
    }
    app.send(req).await
}

fn mv(user: Uuid, direction: &str, amount: i64) -> Value {
    json!({ "user_id": user, "direction": direction, "amount": amount, "reason": "test" })
}

async fn define(stack: &Stack, body: Value) -> Resp {
    stack.app.post(&format!("/v1/workspaces/{}/ledgers", stack.owner.workspace_id), &stack.owner.auth, body).await
}

#[tokio::test]
async fn definitions_adjustments_and_reads() {
    let stack = Stack::start_with(|env| {
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), "127.0.0.1:9".to_owned());
    })
    .await;
    let (app, owner, ws) = (&stack.app, &stack.owner, stack.owner.workspace_id);
    // An endpoint that wants every event: adjustments reach its queue.
    let (listener, environment) = app.create_project(&owner.auth, ws, "Listener").await;
    stack.hook(environment, "http://127.0.0.1:9/hook").await;
    let base = format!("/v1/workspaces/{ws}/ledgers");

    let r = app.get("/v1/meta", &Auth::None).await;
    let features: Vec<&str> = r.body["features"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(features.contains(&"billing") && features.contains(&"ledger"), "{features:?}");

    assert_eq!(app.get(&base, &owner.auth).await.body["data"], json!([]));
    define(&stack, json!({ "name": "Bad Name", "unit": "" })).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    define(&stack, json!({ "name": "x", "unit": "pt", "min_balance": -5 }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    let r = define(&stack, json!({ "name": "credits", "unit": "credit" })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(
        (&r.body["scope"], &r.body["allow_negative"], &r.body["min_balance"], &r.body["credit_by"], &r.body["total"]),
        (&json!("workspace"), &json!(false), &json!(0), &json!("admins"), &json!(0)),
        "{}",
        r.text
    );
    assert_eq!(r.body["integrity"], json!({ "status": "unchecked", "checked_at": null }), "{}", r.text);
    define(&stack, json!({ "name": "credits", "unit": "credit" })).await.assert(StatusCode::CONFLICT, "name_taken");

    let alice = stack.user("alice@example.com").await;
    let bob = stack.user("bob@example.com").await;
    // Their entries' events go to the projects where they have an account.
    stack.join(listener, &[alice, bob]).await;

    // The key is required and well formed; the body is validated.
    adjust(app, &owner.auth, ws, "credits", None, mv(alice, "credit", 100))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    adjust(app, &owner.auth, ws, "credits", Some("short"), mv(alice, "credit", 100))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    for bad in [0, -1, 1_000_000_000_000] {
        adjust(app, &owner.auth, ws, "credits", Some("key-00000"), mv(alice, "credit", bad))
            .await
            .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    }
    adjust(app, &owner.auth, ws, "nope", Some("key-00000"), mv(alice, "credit", 1))
        .await
        .assert(StatusCode::NOT_FOUND, "");
    adjust(app, &owner.auth, ws, "credits", Some("key-00000"), mv(Uuid::now_v7(), "credit", 1))
        .await
        .assert(StatusCode::NOT_FOUND, "");

    // Credit, replay, reuse.
    let first = adjust(app, &owner.auth, ws, "credits", Some("key-00001"), mv(alice, "credit", 100)).await;
    first.assert(StatusCode::OK, "");
    assert_eq!(
        (&first.body["balance_after"], &first.body["replayed"], &first.body["email"], &first.body["direction"]),
        (&json!(100), &json!(false), &json!("alice@example.com"), &json!("credit")),
        "{}",
        first.text
    );
    let again = adjust(app, &owner.auth, ws, "credits", Some("key-00001"), mv(alice, "credit", 100)).await;
    again.assert(StatusCode::OK, "");
    assert_eq!((&again.body["id"], &again.body["replayed"]), (&first.body["id"], &json!(true)), "{}", again.text);
    adjust(app, &owner.auth, ws, "credits", Some("key-00001"), mv(alice, "credit", 101))
        .await
        .assert(StatusCode::CONFLICT, "idempotency_key_reused");
    adjust(app, &owner.auth, ws, "credits", Some("key-00001"), mv(bob, "credit", 100))
        .await
        .assert(StatusCode::CONFLICT, "idempotency_key_reused");

    // Debits stop at zero and say what is left.
    let r = adjust(app, &owner.auth, ws, "credits", Some("key-00002"), mv(alice, "debit", 30)).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["balance_after"], 70);
    let r = adjust(app, &owner.auth, ws, "credits", Some("key-00003"), mv(alice, "debit", 71)).await;
    r.assert(StatusCode::CONFLICT, "insufficient_balance");
    assert_eq!(r.body["balance"], 70, "{}", r.text);
    let r = adjust(app, &owner.auth, ws, "credits", Some("key-00004"), mv(bob, "debit", 1)).await;
    r.assert(StatusCode::CONFLICT, "insufficient_balance");
    assert_eq!(r.body["balance"], 0, "{}", r.text);
    // A refused debit leaves nothing behind: the key is free.
    adjust(app, &owner.auth, ws, "credits", Some("key-00003"), mv(alice, "debit", 70)).await.assert(StatusCode::OK, "");
    adjust(app, &owner.auth, ws, "credits", Some("key-00005"), mv(bob, "credit", 5)).await.assert(StatusCode::OK, "");

    let r = app.get(&format!("{base}/credits/balances"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    let rows: Vec<(String, i64)> = r.body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (b["email"].as_str().unwrap().to_owned(), b["balance"].as_i64().unwrap()))
        .collect();
    assert_eq!(rows, [("bob@example.com".to_owned(), 5), ("alice@example.com".to_owned(), 0)]);
    let r = app.get(&format!("{base}/credits/balances?limit=1"), &owner.auth).await;
    let cursor = r.body["next_cursor"].as_str().unwrap().to_owned();
    let r = app.get(&format!("{base}/credits/balances?limit=1&cursor={cursor}"), &owner.auth).await;
    assert_eq!(r.body["data"][0]["user_id"], json!(alice), "{}", r.text);
    assert!(r.body["next_cursor"].is_null(), "{}", r.text);

    let r = app.get(&format!("{base}/credits/entries?user_id={alice}"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    let amounts: Vec<i64> = r.body["data"].as_array().unwrap().iter().map(|e| e["amount"].as_i64().unwrap()).collect();
    assert_eq!(amounts, [70, 30, 100], "{}", r.text);
    let r = app.get(&format!("/v1/workspaces/{ws}/users/{bob}/balances"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(
        r.body["data"],
        json!([{ "ledger": "credits", "project_id": null, "unit": "credit", "balance": 5,
        "updated_at": r.body["data"][0]["updated_at"] }])
    );

    let r = app.get(&base, &owner.auth).await;
    assert_eq!((&r.body["data"][0]["accounts"], &r.body["data"][0]["total"]), (&json!(2), &json!(5)), "{}", r.text);

    // Entries are append-only, even for the platform's own role's owner.
    let mut admin = stack.admin().await;
    for sql in ["UPDATE ledger.entries SET amount = 1", "DELETE FROM ledger.entries", "TRUNCATE ledger.entries"] {
        assert!(sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.is_err(), "{sql}");
    }
    drop(admin);

    // A floor below zero.
    app.patch(&format!("{base}/credits"), &owner.auth, json!({ "allow_negative": true, "min_balance": -10 }))
        .await
        .assert(StatusCode::OK, "");
    let r = adjust(app, &owner.auth, ws, "credits", Some("key-00006"), mv(alice, "debit", 10)).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["balance_after"], -10);
    adjust(app, &owner.auth, ws, "credits", Some("key-00007"), mv(alice, "debit", 1))
        .await
        .assert(StatusCode::CONFLICT, "insufficient_balance");

    // A ledger with entries stays; an empty one goes.
    app.delete(&format!("{base}/credits"), &owner.auth).await.assert(StatusCode::CONFLICT, "conflict");
    define(&stack, json!({ "name": "empty", "unit": "pt" })).await.assert(StatusCode::CREATED, "");
    app.delete(&format!("{base}/empty"), &owner.auth).await.assert(StatusCode::NO_CONTENT, "");
    adjust(app, &owner.auth, ws, "empty", Some("key-00008"), mv(alice, "credit", 1))
        .await
        .assert(StatusCode::NOT_FOUND, "");

    let r = app.get(&format!("/v1/workspaces/{ws}/audit?action=ledger."), &owner.auth).await;
    let actions: HashSet<&str> =
        r.body["data"].as_array().unwrap().iter().filter_map(|e| e["action"].as_str()).collect();
    for action in ["ledger.created", "ledger.updated", "ledger.adjusted", "ledger.deleted"] {
        assert!(actions.contains(action), "{action}: {actions:?}");
    }
    assert_eq!(stack.events("ledger.%").await, 5);
    stack.teardown().await;
}

#[tokio::test]
async fn permissions() {
    let stack = Stack::start().await;
    let (app, owner, ws) = (&stack.app, &stack.owner, stack.owner.workspace_id);
    let base = format!("/v1/workspaces/{ws}/ledgers");
    define(&stack, json!({ "name": "credits", "unit": "credit" })).await.assert(StatusCode::CREATED, "");
    let user = stack.user("u@example.com").await;
    let viewer = app.add_member(&owner.auth, ws, "viewer@example.com", "viewer").await;
    let dev = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    let (_, token) = app.create_token(&owner.auth, ws, &["billing:read", "billing:write"], None).await;
    let (_, other) = app.create_token(&owner.auth, ws, &["projects:read"], None).await;

    app.get(&base, &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "");
    app.get(&base, &viewer.auth).await.assert(StatusCode::OK, "");
    app.get(&base, &token).await.assert(StatusCode::OK, "");
    app.get(&base, &other).await.assert(StatusCode::FORBIDDEN, "");
    // Balances and entries are personal data: developers and up.
    for path in [
        format!("{base}/credits/balances"),
        format!("{base}/credits/entries"),
        format!("/v1/workspaces/{ws}/users/{user}/balances"),
    ] {
        app.get(&path, &viewer.auth).await.assert(StatusCode::FORBIDDEN, "");
        app.get(&path, &dev.auth).await.assert(StatusCode::OK, "");
        app.get(&path, &token).await.assert(StatusCode::OK, "");
        app.get(&path, &other).await.assert(StatusCode::FORBIDDEN, "");
    }
    // Defining and moving: admins; a token's move waits for a human (approval).
    adjust(app, &token, ws, "credits", Some("key-00001"), mv(user, "credit", 5)).await.assert(StatusCode::ACCEPTED, "");
    app.post(&base, &token, json!({ "name": "x", "unit": "pt" })).await.assert(StatusCode::FORBIDDEN, "");
    for auth in [&viewer.auth, &dev.auth] {
        app.post(&base, auth, json!({ "name": "x", "unit": "pt" })).await.assert(StatusCode::FORBIDDEN, "");
        app.patch(&format!("{base}/credits"), auth, json!({ "credit_by": "projects" }))
            .await
            .assert(StatusCode::FORBIDDEN, "");
        app.delete(&format!("{base}/credits"), auth).await.assert(StatusCode::FORBIDDEN, "");
        adjust(app, auth, ws, "credits", Some("key-00001"), mv(user, "credit", 5))
            .await
            .assert(StatusCode::FORBIDDEN, "");
    }
    assert_eq!(stack.scalar("SELECT count(*) FROM ledger.entries").await, 0);
    // Another workspace's admin sees nothing of this one.
    let r = app.get(&format!("/v1/workspaces/{}/ledgers", Uuid::now_v7()), &owner.auth).await;
    assert!(matches!(r.status, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN), "{}", r.text);
    stack.teardown().await;
}

/// LEDGER=off (the default): the endpoints answer `ledger_not_enabled`;
/// without end-user sign-in on the instance there is no billing at all.
#[tokio::test]
async fn off_by_default() {
    let app = TestApp::spawn_with(|_| {}).await;
    let owner = app.setup_owner().await;
    let r = app.get(&format!("/v1/workspaces/{}/ledgers", owner.workspace_id), &owner.auth).await;
    assert_eq!(r.code(), "billing_not_ready", "{} {}", r.status, r.text);
    let r = app.get("/v1/meta", &Auth::None).await;
    let features = r.body["features"].as_array().unwrap();
    assert!(!features.contains(&json!("ledger")) && !features.contains(&json!("billing")), "{}", r.text);

    let stack = Stack::start_with(|env| {
        env.remove("LEDGER");
    })
    .await;
    let (app, owner, ws) = (&stack.app, &stack.owner, stack.owner.workspace_id);
    for r in [
        app.get(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth).await,
        define(&stack, json!({ "name": "credits", "unit": "credit" })).await,
        adjust(app, &owner.auth, ws, "credits", Some("key-00000"), mv(Uuid::now_v7(), "credit", 1)).await,
    ] {
        r.assert(StatusCode::CONFLICT, "ledger_not_enabled");
    }
    let r = app.get("/v1/meta", &Auth::None).await;
    let features = r.body["features"].as_array().unwrap();
    assert!(features.contains(&json!("billing")) && !features.contains(&json!("ledger")), "{}", r.text);
    stack.teardown().await;
}

/// Many requests at once on the same balances: every accepted request is
/// one entry, a key is applied once however often it is sent, no balance
/// passes its floor, and each balance equals the sum of its entries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_moves_lose_and_double_nothing() {
    let stack = Stack::start().await;
    let (owner, ws) = (stack.owner.clone(), stack.owner.workspace_id);
    define(&stack, json!({ "name": "credits", "unit": "credit" })).await.assert(StatusCode::CREATED, "");
    let users = stack.users(4).await;
    let app = &stack.app;

    // Phase 1: 4 users × 50 credits of 10, each key sent three times at once.
    let mut tasks = tokio::task::JoinSet::new();
    for (u, user) in users.iter().enumerate() {
        for i in 0..50 {
            for _ in 0..3 {
                let (router, peer, auth, user) = (app.router.clone(), app.peer, owner.auth.clone(), *user);
                tasks.spawn(async move {
                    let r = send(router, peer, &auth, ws, &format!("credit-{u}-{i:04}"), mv(user, "credit", 10)).await;
                    (r.status, r.body["replayed"].as_bool(), r.text)
                });
            }
        }
    }
    let (mut applied, mut replayed) = (0, 0);
    while let Some(done) = tasks.join_next().await {
        let (status, was_replay, text) = done.unwrap();
        assert_eq!(status, StatusCode::OK, "{text}");
        if was_replay == Some(true) { replayed += 1 } else { applied += 1 }
    }
    // An answer can be lost after the work was done (a 503 from a pool
    // timeout): the retry is then a replay. Never more than one per key.
    assert!(applied <= 200 && applied + replayed == 600, "{applied} applied, {replayed} replayed");
    assert_eq!(stack.scalar("SELECT count(*) FROM ledger.entries").await, 200);
    assert_eq!(stack.scalar("SELECT count(*) FROM ledger.accounts WHERE balance = 500").await, 4);

    // Phase 2: each user has 500; 80 debits of 7 at once (71 fit), mixed
    // with 20 credits of 2 that may let more through. 500 + 40 < 80 × 7, so
    // some debit is refused whatever order the requests run in.
    let mut tasks = tokio::task::JoinSet::new();
    for (u, user) in users.iter().enumerate() {
        for i in 0..100 {
            let (router, peer, auth, user) = (app.router.clone(), app.peer, owner.auth.clone(), *user);
            let body = if i % 5 == 0 { mv(user, "credit", 2) } else { mv(user, "debit", 7) };
            tasks.spawn(async move {
                let r = send(router, peer, &auth, ws, &format!("mixed-{u}-{i:04}"), body).await;
                (u, r.status, r.code().to_owned(), r.body["direction"] == "debit", r.text)
            });
        }
    }
    let mut debits = [0i64; 4];
    let mut refused = 0;
    while let Some(done) = tasks.join_next().await {
        let (u, status, code, debit, text) = done.unwrap();
        match status {
            StatusCode::OK if debit => debits[u] += 1,
            StatusCode::OK => {}
            StatusCode::CONFLICT => {
                assert_eq!(code, "insufficient_balance", "{text}");
                refused += 1;
            }
            other => panic!("{other}: {text}"),
        }
    }
    assert!(refused > 0, "the test must reach the floor");
    let mut admin = stack.admin().await;
    for (u, user) in users.iter().enumerate() {
        let (balance, sum, entries, lowest): (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT a.balance, \
                    (SELECT COALESCE(sum(CASE direction WHEN 'credit' THEN amount ELSE -amount END), 0)::bigint \
                       FROM ledger.entries e WHERE e.user_id = a.user_id), \
                    (SELECT count(*) FROM ledger.entries e WHERE e.user_id = a.user_id), \
                    (SELECT min(balance_after) FROM ledger.entries e WHERE e.user_id = a.user_id) \
               FROM ledger.accounts a WHERE a.user_id = $1",
        )
        .bind(user)
        .fetch_one(&mut admin)
        .await
        .unwrap();
        // 500 + 20 × 2 − debits × 7, and never below zero at any point.
        assert_eq!(balance, 540 - debits[u] * 7, "user {u}");
        assert_eq!(balance, sum, "user {u}: balance is the sum of the entries");
        assert_eq!(entries, 50 + 20 + debits[u], "user {u}");
        // A debit is refused only when it does not fit; credits that land
        // after the last refusal may leave more than one debit's worth.
        assert!(lowest >= 0 && (0..7 + 20 * 2).contains(&balance), "user {u}: balance {balance}, lowest {lowest}");
    }
    // The running balances form one chain per account: as multisets, the
    // balances seen before an entry are the balances left by the others,
    // plus the opening zero, minus the final balance.
    let rows: Vec<(Uuid, i64, i64)> = sqlx::query_as(
        "SELECT user_id, balance_after - CASE direction WHEN 'credit' THEN amount ELSE -amount END, balance_after \
           FROM ledger.entries",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    for user in &users {
        let mut seen: HashMap<i64, i64> = HashMap::new();
        *seen.entry(0).or_default() += 1;
        for (_, before, after) in rows.iter().filter(|(u, _, _)| u == user) {
            *seen.entry(*before).or_default() -= 1;
            *seen.entry(*after).or_default() += 1;
        }
        let left: Vec<(i64, i64)> = seen.into_iter().filter(|(_, n)| *n != 0).collect();
        assert_eq!(left.len(), 1, "user {user}: {left:?}");
        assert_eq!(left[0].1, 1, "user {user}: {left:?}");
    }
    drop(admin);
    let conn = &mut oxarium_backend::billing::connect(&stack.app.state, ws).await.unwrap();
    assert_eq!(oxarium_backend::billing::ledger::integrity_failures(conn, true).await.unwrap(), Vec::<String>::new());
    stack.teardown().await;
}

/// One adjustment, sent once.
async fn once(router: axum::Router, peer: std::net::SocketAddr, auth: &Auth, ws: Uuid, key: &str, body: Value) -> Resp {
    use tower::ServiceExt;
    let mut req = build(Method::POST, &format!("/v1/workspaces/{ws}/ledgers/credits/adjust"), auth, Some(body));
    req.headers_mut().insert("idempotency-key", key.parse().unwrap());
    req.extensions_mut().insert(oxarium_backend::http::extract::PeerAddr(peer));
    let response = router.oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Resp { status, headers, body, text }
}

/// One adjustment sent the way a well-behaved client sends it: at most 48
/// in flight, and a `503` is retried with the same key.
async fn send(router: axum::Router, peer: std::net::SocketAddr, auth: &Auth, ws: Uuid, key: &str, body: Value) -> Resp {
    static IN_FLIGHT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(48);
    let _slot = IN_FLIGHT.acquire().await.unwrap();
    for _ in 0..500 {
        let r = once(router.clone(), peer, auth, ws, key, body.clone()).await;
        if r.status != StatusCode::SERVICE_UNAVAILABLE {
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("{key}: still 503 after 500 attempts");
}

/// Far more requests at once than the control plane has room for (three
/// pool connections, 500 requests fired together, no client-side limit):
/// every answer is `200` or a `503` problem with `Retry-After`, never a
/// `500`; what was answered `200` is in the ledger exactly once; and after
/// the refused keys are sent again the balance is exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overload_is_shed_with_503_and_the_balance_stays_exact() {
    let stack = Stack::start_with(|env| {
        env.insert("DB_MAX_CONNECTIONS".to_owned(), "3".to_owned());
    })
    .await;
    let (owner, ws) = (stack.owner.clone(), stack.owner.workspace_id);
    define(&stack, json!({ "name": "credits", "unit": "credit" })).await.assert(StatusCode::CREATED, "");
    let user = stack.users(1).await[0];
    let app = &stack.app;

    for (round, direction) in ["credit", "debit"].into_iter().enumerate() {
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..500 {
            let (router, peer, auth) = (app.router.clone(), app.peer, owner.auth.clone());
            tasks.spawn(async move {
                let key = format!("{direction}-{i:05}");
                let r = once(router, peer, &auth, ws, &key, mv(user, direction, 10)).await;
                (key, r)
            });
        }
        let (mut done, mut again) = (0i64, Vec::new());
        while let Some(joined) = tasks.join_next().await {
            let (key, r) = joined.unwrap();
            match r.status {
                StatusCode::OK => done += 1,
                StatusCode::SERVICE_UNAVAILABLE => {
                    assert!(r.headers.contains_key("retry-after"), "{}", r.text);
                    assert!(matches!(r.code(), "overloaded" | "database_unavailable"), "{}", r.text);
                    assert_eq!(r.headers["content-type"], "application/problem+json", "{}", r.text);
                    again.push(key);
                }
                other => panic!("{key}: {other}: {}", r.text),
            }
        }
        println!("{direction}: {done} answered 200 at once, {} answered 503", again.len());
        // A 503 may have been applied (the answer was lost, not the work):
        // at least everything that was answered 200 is there, once each.
        let entries =
            stack.scalar(&format!("SELECT count(*) FROM ledger.entries WHERE direction = '{direction}'")).await;
        assert!((done..=500).contains(&entries), "{entries} entries for {done} accepted");
        let balance = stack.scalar("SELECT balance FROM ledger.accounts").await;
        assert_eq!(balance, if round == 0 { entries * 10 } else { 5000 - entries * 10 });
        // The refused requests again, with their keys.
        for key in again {
            send(app.router.clone(), app.peer, &owner.auth, ws, &key, mv(user, direction, 10))
                .await
                .assert(StatusCode::OK, "");
        }
        assert_eq!(stack.scalar("SELECT balance FROM ledger.accounts").await, if round == 0 { 5000 } else { 0 });
        assert_eq!(stack.scalar("SELECT count(*) FROM ledger.entries").await, 500 * (round as i64 + 1));
    }
    assert_eq!(stack.scalar("SELECT min(balance_after) FROM ledger.entries").await, 0);
    assert_eq!(
        stack
            .scalar(
                "SELECT count(*) FROM (SELECT idempotency_key FROM ledger.entries GROUP BY 1 HAVING count(*) > 1) d"
            )
            .await,
        0
    );
    stack.teardown().await;
}

/// docs/auth-parity.md section 4: `move_balances` moves an account's balances by entries, real money
/// and the previews' alike. Joining moves every balance of the holder and writes off a debt nobody
/// vouched for; a second run changes nothing; leaving moves only the project's own ledgers; an
/// account that ends has those written off while a shared balance stays with the person. Every
/// balance still equals the sum of its entries.
#[tokio::test]
async fn balances_move_with_an_account_by_entries() {
    use oxarium_backend::billing::ledger::{BalanceMove, move_balances};
    let stack = Stack::start().await;
    let (app, owner, ws) = (&stack.app, &stack.owner, stack.owner.workspace_id);
    let (project, _) = app.create_project(&owner.auth, ws, "shop").await;
    define(&stack, json!({ "name": "credits", "unit": "credit" })).await.assert(StatusCode::CREATED, "");
    for name in ["gems", "debt"] {
        let body = json!({ "name": name, "unit": "unit", "scope": "project", "project_id": project,
                           "allow_negative": true });
        define(&stack, body).await.assert(StatusCode::CREATED, "");
    }
    let users = stack.users(3).await;
    let (holder, person, next) = (users[0], users[1], users[2]);
    for (i, (ledger, user, direction, amount)) in [
        ("credits", holder, "credit", 30),
        ("gems", holder, "credit", 7),
        ("debt", holder, "debit", 4),
        ("credits", person, "credit", 10),
    ]
    .into_iter()
    .enumerate()
    {
        let r = adjust(app, &owner.auth, ws, ledger, Some(&format!("seed-{i:04}")), mv(user, direction, amount)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }
    // A balance of the project's previews, with its entry.
    let mut admin = stack.admin().await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO ledger.preview_accounts (project_id, ledger, user_id, balance) \
                  VALUES ('{project}', 'credits', '{holder}', 12); \
             INSERT INTO ledger.preview_entries (id, project_id, ledger, user_id, direction, amount, balance_after, \
                                                 idempotency_key, request_hash, reason, actor) \
                  VALUES (uuidv7(), '{project}', 'credits', '{holder}', 'credit', 12, 12, 'seed-preview', '\\x00', \
                          'seed', 'test')"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    drop(admin);
    let run = move |from: Uuid, to: Option<Uuid>, how: BalanceMove| async move {
        let moves = move_balances(project, from, to, how);
        let statements: Vec<_> =
            moves.iter().map(|(sql, params)| oxarium_backend::wsdb::statement(sql, params.clone())).collect();
        let mut conn = oxarium_backend::billing::connect(&app.state, ws).await.unwrap();
        conn.run(&statements).await.unwrap();
    };
    let s = &stack;
    let balance = move |table: &'static str, ledger: &'static str, user: Uuid| async move {
        s.scalar(&format!(
            "SELECT coalesce((SELECT balance FROM ledger.{table} WHERE ledger = '{ledger}' AND user_id = '{user}'), 0)"
        ))
        .await
    };
    let entries = move || {
        s.scalar("SELECT (SELECT count(*) FROM ledger.entries) + (SELECT count(*) FROM ledger.preview_entries)")
    };

    // Joining, nobody vouched: the debt is written off, the rest moves.
    let before = entries().await;
    run(holder, Some(person), BalanceMove::Join { vouched: false }).await;
    assert_eq!((balance("accounts", "credits", person).await, balance("accounts", "gems", person).await), (40, 7));
    assert_eq!(balance("accounts", "debt", person).await, 0, "a debt nobody vouched for does not move");
    assert_eq!(balance("preview_accounts", "credits", person).await, 12);
    for (table, ledger) in
        [("accounts", "credits"), ("accounts", "gems"), ("accounts", "debt"), ("preview_accounts", "credits")]
    {
        assert_eq!(balance(table, ledger, holder).await, 0, "{table} {ledger}");
    }
    // Out of four balances and into three: seven entries, none changed.
    assert_eq!(entries().await, before + 7);
    let write_off = "SELECT count(*) FROM ledger.entries WHERE ledger = 'debt' AND direction = 'credit' \
                     AND reason LIKE 'Written off:%'";
    assert_eq!(stack.scalar(write_off).await, 1);
    let shared = format!(
        "SELECT count(DISTINCT reference) FROM ledger.entries WHERE ledger = 'credits' AND actor = 'account move' \
          AND user_id IN ('{holder}', '{person}')"
    );
    assert_eq!(stack.scalar(&shared).await, 1, "both sides of a move share one reference");
    // The same move again: nothing.
    run(holder, Some(person), BalanceMove::Join { vouched: false }).await;
    assert_eq!(entries().await, before + 7);

    // Leaving: the project's own ledgers go to the new holder, the shared one stays.
    run(person, Some(next), BalanceMove::Leave).await;
    assert_eq!((balance("accounts", "gems", next).await, balance("accounts", "credits", next).await), (7, 0));
    assert_eq!(balance("accounts", "credits", person).await, 40);
    // Ending: written off in the project's own ledgers, the shared balance stays.
    run(next, None, BalanceMove::End { key: Uuid::now_v7() }).await;
    assert_eq!(balance("accounts", "gems", next).await, 0);
    run(person, None, BalanceMove::End { key: Uuid::now_v7() }).await;
    assert_eq!(balance("accounts", "credits", person).await, 40, "a shared balance stays with the person");
    // The same person comes back, gets a balance in the project's own ledger, and ends again: each
    // ending is a move of its own, so the second writes off too.
    let r = adjust(app, &owner.auth, ws, "gems", Some("seed-back"), mv(next, "credit", 3)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    run(next, None, BalanceMove::End { key: Uuid::now_v7() }).await;
    assert_eq!(balance("accounts", "gems", next).await, 0, "the second ending writes off too");
    let write_offs = format!(
        "SELECT count(*) FROM ledger.entries WHERE ledger = 'gems' AND user_id = '{next}' \
          AND reason = 'Written off: the account ended'"
    );
    assert_eq!(stack.scalar(&write_offs).await, 2);

    let conn = &mut oxarium_backend::billing::connect(&app.state, ws).await.unwrap();
    assert_eq!(oxarium_backend::billing::ledger::integrity_failures(conn, true).await.unwrap(), Vec::<String>::new());
    stack.teardown().await;
}
