//! The cloud admin console (contract admin.md): operators only, audited, searchable lists,
//! typed confirmations; disabling an account ends its sessions and stops its tokens.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Auth, PASSWORD, TestApp};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

fn emails(body: &Value) -> Vec<&str> {
    body["data"].as_array().unwrap().iter().map(|a| a["email"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn operators_manage_console_accounts() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let ann = app.add_member(&owner.auth, ws, "ann.lee@example.com", "admin").await;
    let bob = app.add_member(&owner.auth, ws, "bob_50%@example.com", "developer").await;
    let (_, ann_token) = app.create_token(&ann.auth, ws, &["projects:read"], None).await;
    let ann_path = format!("/v1/admin/accounts/{}", ann.account_id);

    // Not an operator: the routes do not exist (404), whatever the role or credential.
    for path in ["/v1/admin/accounts".to_owned(), ann_path.clone()] {
        app.get(&path, &ann.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
        app.get(&path, &ann_token).await.assert(StatusCode::NOT_FOUND, "not_found");
        app.get(&path, &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    let disable = json!({ "confirm_name": bob.email, "reason": "test" });
    let bob_disable = format!("/v1/admin/accounts/{}/disable", bob.account_id);
    app.post(&bob_disable, &ann.auth, disable.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.post(&bob_disable, &ann_token, disable).await.assert(StatusCode::NOT_FOUND, "not_found");

    // Lists: newest first, search matched literally (a `%` or `_` is no wildcard), filters, paging.
    let all = app.get("/v1/admin/accounts", &owner.auth).await;
    all.assert(StatusCode::OK, "");
    assert_eq!(emails(&all.body), [bob.email.as_str(), ann.email.as_str(), owner.email.as_str()]);
    assert_eq!(all.body["data"][2]["operator"], true);
    assert_eq!(all.body["data"][0]["workspaces"], 1);
    let found = app.get("/v1/admin/accounts?q=ANN.L", &owner.auth).await;
    assert_eq!(emails(&found.body), [ann.email.as_str()]);
    assert_eq!(emails(&app.get("/v1/admin/accounts?q=_50%25", &owner.auth).await.body), [bob.email.as_str()]);
    assert!(emails(&app.get("/v1/admin/accounts?q=b_b", &owner.auth).await.body).is_empty(), "_ is literal");
    let ops = app.get("/v1/admin/accounts?operator=true", &owner.auth).await;
    assert_eq!(emails(&ops.body), [owner.email.as_str()]);
    let first = app.get("/v1/admin/accounts?limit=2", &owner.auth).await;
    assert_eq!(first.body["data"].as_array().unwrap().len(), 2);
    let cursor = first.body["next_cursor"].as_str().unwrap().to_owned();
    let rest = app.get(&format!("/v1/admin/accounts?limit=2&cursor={cursor}"), &owner.auth).await;
    assert_eq!(emails(&rest.body), [owner.email.as_str()]);
    assert!(rest.body["next_cursor"].is_null());
    app.get("/v1/admin/accounts?status=gone", &owner.auth).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");

    // Detail: workspaces and live sessions; opening it is audited once an hour.
    let detail = app.get(&ann_path, &owner.auth).await;
    detail.assert(StatusCode::OK, "");
    assert_eq!(detail.body["workspaces_list"][0]["role"], "admin");
    assert_eq!(detail.body["sessions"], 1);
    app.get(&ann_path, &owner.auth).await.assert(StatusCode::OK, "");
    let viewed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'admin.viewed' AND resource_id = $1 AND workspace_id IS NULL",
    )
    .bind(ann.account_id.to_string())
    .fetch_one(&app.db)
    .await
    .unwrap();
    assert_eq!(viewed, 1);

    // Disable: typed email and a reason; not yourself, not an operator.
    let ann_disable = format!("{ann_path}/disable");
    app.post(&ann_disable, &owner.auth, json!({ "confirm_name": "ann", "reason": "abuse" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    app.post(&ann_disable, &owner.auth, json!({ "confirm_name": ann.email }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.post(
        &format!("/v1/admin/accounts/{}/disable", owner.account_id),
        &owner.auth,
        json!({ "confirm_name": owner.email, "reason": "x" }),
    )
    .await
    .assert(StatusCode::CONFLICT, "");
    let ok = app.post(&ann_disable, &owner.auth, json!({ "confirm_name": ann.email, "reason": "abuse" })).await;
    ok.assert(StatusCode::OK, "");
    assert!(ok.body["disabled_at"].is_string());
    app.post(&ann_disable, &owner.auth, json!({ "confirm_name": ann.email, "reason": "abuse" }))
        .await
        .assert(StatusCode::CONFLICT, "conflict");

    // Her session and token stop at once; sign-in with the right password answers 403.
    app.get("/v1/me", &ann.auth).await.assert(StatusCode::UNAUTHORIZED, "");
    app.get(&format!("/v1/workspaces/{ws}/projects"), &ann_token).await.assert(StatusCode::UNAUTHORIZED, "");
    app.login(&ann.email, PASSWORD).await.assert(StatusCode::FORBIDDEN, "account_disabled");
    app.login(&ann.email, "wrong password 123").await.assert(StatusCode::UNAUTHORIZED, "");
    let disabled = app.get("/v1/admin/accounts?status=disabled", &owner.auth).await;
    assert_eq!(emails(&disabled.body), [ann.email.as_str()]);

    // Enable: sign-in works again (the old token too: it was never revoked).
    app.post(&format!("{ann_path}/enable"), &owner.auth, json!({ "reason": "appeal" }))
        .await
        .assert(StatusCode::OK, "");
    app.login(&ann.email, PASSWORD).await.assert(StatusCode::OK, "");
    app.get(&format!("/v1/workspaces/{ws}/projects"), &ann_token).await.assert(StatusCode::OK, "");

    // Sign-out everywhere ends sessions but keeps the account.
    let bob_sessions = format!("/v1/admin/accounts/{}/sign-out", bob.account_id);
    app.post_empty(&bob_sessions, &owner.auth).await.assert(StatusCode::NO_CONTENT, "");
    app.get("/v1/me", &bob.auth).await.assert(StatusCode::UNAUTHORIZED, "");
    app.login(&bob.email, PASSWORD).await.assert(StatusCode::OK, "");

    // The actions are in the instance audit with the operator's reason.
    let audit = app.get("/v1/admin/audit", &owner.auth).await;
    let actions: Vec<(&str, &Value)> = audit.body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["action"].as_str().unwrap(), &e["metadata"]["reason"]))
        .filter(|(a, _)| a.starts_with("admin.account."))
        .collect();
    assert_eq!(
        actions,
        [
            ("admin.account.signed_out", &Value::Null),
            ("admin.account.enabled", &json!("appeal")),
            ("admin.account.disabled", &json!("abuse")),
        ]
    );
}

/// Every `/v1/admin/*` route, read from the router's source so a new route is covered without
/// editing this list: (method, path with sample ids).
fn admin_routes() -> Vec<(Method, String)> {
    let source = include_str!("../src/http/mod.rs");
    let mut routes = Vec::new();
    for chunk in source.split(".route(").skip(1) {
        let chunk = chunk.split(".route(").next().unwrap_or(chunk);
        let Some(start) = chunk.find('"') else { continue };
        let Some(len) = chunk[start + 1..].find('"') else { continue };
        let path = &chunk[start + 1..start + 1 + len];
        if !path.starts_with("/v1/admin") {
            continue;
        }
        // Path parameters as fresh ids: the check must answer before any lookup.
        let sample: String = path
            .split('/')
            .map(|part| if part.starts_with('{') { Uuid::now_v7().to_string() } else { part.to_owned() })
            .collect::<Vec<_>>()
            .join("/");
        let handlers = &chunk[start + 1 + len..];
        for (name, method) in [
            ("get(", Method::GET),
            ("post(", Method::POST),
            ("put(", Method::PUT),
            ("patch(", Method::PATCH),
            ("delete(", Method::DELETE),
        ] {
            let routed = handlers.match_indices(name).any(|(at, _)| {
                // `get(` as a method router, not the end of a handler's name (`admin_get(`).
                at == 0 || !handlers[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == ':')
            });
            if routed {
                routes.push((method, sample.clone()));
            }
        }
    }
    routes
}

const MANIFEST: &str = "/v1/admin/github/app/manifest";

/// OWASP (broken access control): the operator check is on the server, for every admin route
/// and method. A non-operator's session and any API token (an operator's too) get `404`; no
/// session gets `401`. Nothing is answered or changed for them.
#[tokio::test]
async fn every_admin_route_refuses_non_operators() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let member = app.add_member(&owner.auth, ws, "member@example.com", "admin").await;
    let (_, member_token) = app.create_token(&member.auth, ws, &["projects:read"], None).await;
    let (_, operator_token) = app.create_token(&owner.auth, ws, &["projects:read"], None).await;

    let routes = admin_routes();
    assert!(routes.len() >= 50, "found only {} admin routes: is the router parsed?", routes.len());
    for path in ["/v1/admin/workspaces", "/v1/admin/platform-payments", "/v1/admin/compute"] {
        assert!(routes.iter().any(|(m, p)| *m == Method::GET && p == path), "{path} missing");
    }
    let audit_before = app.get("/v1/admin/audit", &owner.auth).await.body["data"].as_array().unwrap().len();
    for (method, path) in &routes {
        let body = (*method != Method::GET).then(|| json!({}));
        for (who, auth, status, code) in [
            ("a non-operator", &member.auth, StatusCode::NOT_FOUND, "not_found"),
            ("a non-operator's token", &member_token, StatusCode::NOT_FOUND, "not_found"),
            ("an operator's token", &operator_token, StatusCode::NOT_FOUND, "not_found"),
            ("no session", &Auth::None, StatusCode::UNAUTHORIZED, "unauthenticated"),
        ] {
            // The GitHub manifest hand-off is a same-origin form post: its origin check comes
            // before any credential, so API tokens (no browser origin) are refused there.
            let (status, code) = if path == MANIFEST && matches!(auth, Auth::Bearer(_)) {
                (StatusCode::FORBIDDEN, "csrf_rejected")
            } else {
                (status, code)
            };
            let r = app.call(method.clone(), path, auth, body.clone()).await;
            assert_eq!((r.status, r.code()), (status, code), "{method} {path} for {who}: {}", r.text);
        }
    }
    let audit_after = app.get("/v1/admin/audit", &owner.auth).await.body["data"].as_array().unwrap().len();
    assert_eq!(audit_before, audit_after, "refused calls change nothing");
}

/// Admin console Money (admin.md): workspaces with plan, state, owner and credit; the
/// subscriptions, renewals due and credit views; platform payments and invoices.
#[tokio::test]
async fn operators_see_workspaces_and_money() {
    let app = TestApp::spawn_with(|env| {
        common::cloud(env);
        env.insert("PLATFORM_BILLING".into(), "on".into());
    })
    .await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let member = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    let (project, _) = app.create_project(&owner.auth, ws, "Shop").await;
    let created = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Side Project", "plan": "free" })).await;
    created.assert(StatusCode::CREATED, "");
    let other = Uuid::parse_str(created.body["id"].as_str().unwrap()).unwrap();

    // Not an operator: 404.
    for path in ["/v1/admin/workspaces".to_owned(), format!("/v1/admin/workspaces/{ws}")] {
        app.get(&path, &member.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    }

    // Pro through the operators' plan change, a period ending in 3 days and some credit.
    app.post(&format!("/v1/admin/workspaces/{ws}/plan"), &owner.auth, json!({ "plan": "pro" }))
        .await
        .assert(StatusCode::OK, "");
    sqlx::query(
        "UPDATE workspaces SET status = 'active', period_start = now() - interval '27 days', \
                period_end = now() + interval '3 days', credit_idr = 50000 WHERE id = $1",
    )
    .bind(ws)
    .execute(&app.owner_db)
    .await
    .unwrap();
    let (renewal, duplicate) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO platform_payments (payment_id, workspace_id, purpose, plan, due_key, amount_idr, expires_at, status, settled_at) VALUES \
           ($1, $3, 'renewal', 'pro', 'renewal-2', 320000, now() + interval '1 day', 'open', NULL), \
           ($2, $3, 'credit', NULL, 'credit-1', 50000, now() - interval '1 day', 'credited', now())",
    )
    .bind(renewal)
    .bind(duplicate)
    .bind(ws)
    .execute(&app.owner_db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO platform_invoices (id, workspace_id, workspace_name, number, month, status, total_idr, lines) \
         VALUES ($1, $2, 'Acme', 'OXA-2026-12-0001', '2026-11', 'paid', 320000, '[]')",
    )
    .bind(Uuid::now_v7())
    .bind(ws)
    .execute(&app.owner_db)
    .await
    .unwrap();

    let names = |r: &common::Resp| -> Vec<String> {
        r.body["data"].as_array().unwrap().iter().map(|w| w["id"].as_str().unwrap().to_owned()).collect()
    };
    let all = app.get("/v1/admin/workspaces", &owner.auth).await;
    all.assert(StatusCode::OK, "");
    assert_eq!(names(&all), [other.to_string(), ws.to_string()], "newest first");
    let acme = &all.body["data"][1];
    assert_eq!((&acme["plan"], &acme["status"], &acme["credit"]), (&json!("pro"), &json!("active"), &json!(50000)));
    assert_eq!((&acme["currency"], &acme["credit_idr"]), (&json!("IDR"), &json!(50000)));
    assert_eq!(acme["owner"]["email"], json!(owner.email));
    assert_eq!((&acme["members"], &acme["projects"]), (&json!(2), &json!(1)));
    assert_eq!(all.body["data"][0]["plan"], "free");
    for (query, expected) in [
        ("plan=pro", vec![ws]),
        ("plan=free", vec![other]),
        ("paid=true", vec![ws]),
        ("renewal_due=true", vec![ws]),
        ("credit=true", vec![ws]),
        ("status=grace", vec![]),
        ("q=SIDE", vec![other]),
        (&format!("q={}", owner.email.to_uppercase()), vec![other, ws]),
    ] {
        let r = app.get(&format!("/v1/admin/workspaces?{query}"), &owner.auth).await;
        let want: Vec<String> = expected.iter().map(Uuid::to_string).collect();
        assert_eq!(names(&r), want, "{query}");
    }
    app.get("/v1/admin/workspaces?plan=gold", &owner.auth)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Detail: members, projects, payments and invoices; audited as viewed.
    let detail = app.get(&format!("/v1/admin/workspaces/{ws}"), &owner.auth).await;
    detail.assert(StatusCode::OK, "");
    assert_eq!(detail.body["members_list"][0]["role"], "owner");
    assert_eq!(detail.body["members_list"][1]["disabled"], false);
    assert_eq!(detail.body["projects_list"][0]["id"], json!(project));
    assert_eq!(detail.body["invoices"][0]["number"], "OXA-2026-12-0001");
    let payments = detail.body["payments"].as_array().unwrap();
    assert_eq!(payments.len(), 2);
    assert_eq!((&payments[0]["status"], &payments[0]["duplicate"]), (&json!("paid"), &json!(true)));
    assert_eq!((&payments[0]["amount"], &payments[0]["currency"]), (&json!(50000), &json!("IDR")));
    assert_eq!((&payments[1]["status"], &payments[1]["paid_at"]), (&json!("pending"), &Value::Null));
    let audit = app.get("/v1/admin/audit?action=admin.viewed", &owner.auth).await;
    assert_eq!(audit.body["data"][0]["resource"]["id"], json!(ws));

    // Money: payments by status and kind, invoices by number.
    let paid = app.get("/v1/admin/platform-payments?status=paid", &owner.auth).await;
    assert_eq!(paid.body["data"][0]["id"], json!(duplicate));
    assert_eq!(paid.body["data"][0]["workspace"]["name"], "Acme");
    assert_eq!(paid.body["data"][0]["review"], false);
    let queue = app.get("/v1/admin/platform-payments?review=true", &owner.auth).await;
    assert_eq!(queue.body["data"], json!([]));

    // The review queue: an open payment whose payer uploaded a proof (review_at set).
    sqlx::query("UPDATE platform_payments SET review_at = now() WHERE payment_id = $1")
        .bind(renewal)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let queue = app.get("/v1/admin/platform-payments?review=true", &owner.auth).await;
    assert_eq!(names(&queue), [renewal.to_string()]);
    assert_eq!((&queue.body["data"][0]["review"], &queue.body["data"][0]["status"]), (&json!(true), &json!("pending")));
    // Its page; without a billing project for its currency only platform_payments' fields.
    let one = app.get(&format!("/v1/admin/platform-payments/{renewal}"), &owner.auth).await;
    one.assert(StatusCode::OK, "");
    assert_eq!(
        (&one.body["id"], &one.body["review"], &one.body["proof"]),
        (&json!(renewal), &json!(true), &json!(false))
    );
    assert_eq!((&one.body["currency"], &one.body["payer_email"]), (&json!("IDR"), &Value::Null));
    let audit = app.get("/v1/admin/audit?action=admin.viewed", &owner.auth).await;
    assert_eq!(audit.body["data"][0]["resource"]["id"], json!(renewal));
    app.get(&format!("/v1/admin/platform-payments/{}", Uuid::now_v7()), &owner.auth)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    // A workspace billed in US dollars: its amounts carry USD and no deprecated IDR copy.
    sqlx::query("UPDATE workspaces SET currency = 'USD' WHERE id = $1").bind(ws).execute(&app.owner_db).await.unwrap();
    sqlx::query("UPDATE platform_payments SET currency = 'USD' WHERE payment_id = $1")
        .bind(renewal)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let usd = app.get("/v1/admin/workspaces?q=acme", &owner.auth).await;
    assert_eq!((&usd.body["data"][0]["currency"], &usd.body["data"][0]["credit_idr"]), (&json!("USD"), &Value::Null));
    let one = app.get(&format!("/v1/admin/platform-payments/{renewal}"), &owner.auth).await;
    assert_eq!((&one.body["currency"], &one.body["amount_idr"]), (&json!("USD"), &Value::Null));
    let renewals = app.get("/v1/admin/platform-payments?kind=renewal&status=pending", &owner.auth).await;
    assert_eq!(renewals.body["data"].as_array().unwrap().len(), 1);
    app.get("/v1/admin/platform-payments?status=open", &owner.auth)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let invoices = app.get("/v1/admin/platform-invoices?q=0001", &owner.auth).await;
    assert_eq!(invoices.body["data"][0]["workspace"]["id"], json!(ws));
    assert!(
        app.get("/v1/admin/platform-invoices?q=nothing", &owner.auth).await.body["data"].as_array().unwrap().is_empty()
    );

    // leaving.md: operators see pending deletions with their purge date, and restore them.
    app.delete_json(&format!("/v1/workspaces/{other}"), &owner.auth, json!({ "confirm_name": "Side Project" }))
        .await
        .assert(StatusCode::ACCEPTED, "");
    let pending = app.get("/v1/admin/workspaces?status=pending_deletion", &owner.auth).await;
    assert_eq!(pending.body["data"].as_array().unwrap().len(), 1);
    assert_eq!(pending.body["data"][0]["id"], json!(other));
    assert!(pending.body["data"][0]["purge_at"].is_string());
    let restored = app.post_empty(&format!("/v1/admin/workspaces/{other}/restore"), &owner.auth).await;
    restored.assert(StatusCode::OK, "");
    let one = app.get(&format!("/v1/admin/workspaces/{other}"), &owner.auth).await;
    assert_eq!((&one.body["status"], &one.body["purge_at"]), (&json!("active"), &Value::Null));
}
