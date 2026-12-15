//! The cloud admin console (contract admin.md): operators only, audited, searchable lists,
//! typed confirmations; disabling an account ends its sessions and stops its tokens.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Auth, PASSWORD, TestApp};
use http::StatusCode;
use serde_json::{Value, json};

fn emails(body: &Value) -> Vec<&str> {
    body["data"].as_array().unwrap().iter().map(|a| a["email"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn operators_manage_console_accounts() {
    let app = TestApp::spawn().await;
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
