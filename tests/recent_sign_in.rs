//! Recent sign-in (README "Recent sign-in"): the actions that outlive a session need a sign-in or a
//! confirmation of that session in the last 10 minutes. Every operation the contract marks with
//! `recent_sign_in_required` (tests/recent_sign_in.json, from openapi.yaml) answers it for a
//! session confirmed 11 minutes ago, and changes nothing; `POST /v1/auth/confirm` lets it through.

mod common;

use common::stack::Stack;
use common::{Auth, PASSWORD, TestApp};
use http::{Method, StatusCode};
use oxarium_backend::domain::{Actor, ApprovalAction};
use oxarium_backend::repo::approvals::{DatabaseTarget, NewApproval};
use serde_json::{Value, json};
use uuid::Uuid;

/// Operations of the contract that are not served yet: they may answer `404`, until they are.
const NOT_SERVED_YET: &[(&str, &str)] = &[];
/// Only another name for passkeys that somebody has: `tests/api_passkeys.rs` has some.
const WITH_PASSKEYS: (&str, &str) = ("PATCH", "/v1/projects/{project_id}/auth");

fn operations() -> Vec<(String, String)> {
    let list: Value = serde_json::from_str(include_str!("recent_sign_in.json")).unwrap();
    list["operations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| (o["method"].as_str().unwrap().to_owned(), o["path"].as_str().unwrap().to_owned()))
        .collect()
}

/// The session's last sign-in or confirmation `minutes` ago, and no cached copy of it.
async fn confirmed_ago(stack: &Stack, account_id: Uuid, minutes: i32) {
    sqlx::query("UPDATE sessions SET confirmed_at = now() - make_interval(mins => $2) WHERE account_id = $1")
        .bind(account_id)
        .bind(minutes)
        .execute(&stack.app.db)
        .await
        .unwrap();
    stack.app.state.sessions.remove_where(|_| true);
}

async fn count(stack: &Stack, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(&stack.app.db).await.unwrap()
}

#[tokio::test]
async fn every_marked_operation_needs_a_recent_sign_in() {
    let stack = Stack::start().await;
    let app = &stack.app;
    let owner = &stack.owner;
    let ws = owner.workspace_id;
    let (project, prod) = app.create_project(&owner.auth, ws, "shop").await;

    // A pending approval of an action that counts (a new credential).
    let approval = Uuid::now_v7();
    let requester = Actor::account(owner.account_id, "Olivia Owner");
    let mut conn = app.db.acquire().await.unwrap();
    oxarium_backend::repo::approvals::insert(
        &mut conn,
        &NewApproval {
            id: approval,
            workspace_id: ws,
            project_id: Some(project),
            environment_id: Some(prod),
            action: ApprovalAction::DatabaseCredentialsRotate,
            key: None,
            replaces_existing: false,
            value: None,
            requested_by: &requester,
            reason: None,
            database: Some(DatabaseTarget {
                id: stack.db_id,
                db_ref: &stack.db_ref,
                detail: "rotate the app password".to_owned(),
                params: json!({ "role": "app" }),
                fingerprint: None,
            }),
            compute: None,
            billing: None,
            end_user: None,
        },
    )
    .await
    .unwrap();
    drop(conn);

    confirmed_ago(&stack, owner.account_id, 11).await;
    let audit_before = count(&stack, "SELECT count(*) FROM audit_events").await;
    let tokens_before = count(&stack, "SELECT count(*) FROM api_tokens").await;
    let invitations_before = count(&stack, "SELECT count(*) FROM invitations").await;

    let operations = operations();
    assert!(operations.len() >= 15, "{operations:?}");
    for (method, template) in operations.iter().filter(|(method, path)| (&**method, &**path) != WITH_PASSKEYS) {
        let path = template
            .replace("{workspace_id}", &ws.to_string())
            .replace("{project_id}", &project.to_string())
            .replace("{environment_id}", &prod.to_string())
            .replace("{database_id}", &stack.db_id.to_string())
            .replace("{approval_id}", &approval.to_string())
            .replace("{addon_id}", &Uuid::now_v7().to_string())
            .replace("{account_id}", &Uuid::now_v7().to_string())
            .replace("{user_id}", &Uuid::now_v7().to_string())
            .replace("{group}", "mail");
        // Bodies that would act: an admin, a new way in, the right names.
        let body = match (method.as_str(), template.as_str()) {
            ("POST", "/v1/approvals/{approval_id}/approve")
            | ("POST", "/v1/addons/{addon_id}/variables/reveal")
            | ("POST", "/v1/environments/{environment_id}/auth/secret-key/rotate")
            | ("DELETE", "/v1/instance/settings/{group}")
            | ("POST", "/v1/projects/{project_id}/workspace-database/rotate-preview") => None,
            ("DELETE", "/v1/workspaces/{workspace_id}") => Some(json!({ "confirm_name": "Acme" })),
            ("DELETE", "/v1/projects/{project_id}") => Some(json!({ "confirm_name": "shop" })),
            ("DELETE", "/v1/databases/{database_id}") => Some(json!({ "confirm_name": stack.db_ref })),
            ("PATCH", "/v1/workspaces/{workspace_id}/members/{account_id}") => Some(json!({ "role": "admin" })),
            ("POST", "/v1/workspaces/{workspace_id}/invitations") => {
                Some(json!({ "email": "late@example.com", "role": "admin" }))
            }
            ("POST", "/v1/workspaces/{workspace_id}/tokens") => {
                Some(json!({ "name": "late", "scopes": ["projects:read"] }))
            }
            ("PUT", "/v1/workspaces/{workspace_id}/auth") => Some(json!({
                "enabled": true, "slug": "kopi", "methods": { "email_code": true, "password": true }
            })),
            ("PUT", "/v1/instance/settings/{group}") => Some(json!({ "host": "smtp.example.test" })),
            ("POST", "/v1/instance/backups/recovery-key/confirm") => Some(json!({ "key_id": "0123456789abcdef" })),
            ("POST", "/v1/instance/release/upgrade") => Some(json!({ "version": "0.1.2" })),
            ("PATCH", "/v1/projects/{project_id}/data-api") => Some(json!({ "enabled": true })),
            ("DELETE", "/v1/projects/{project_id}/users/{user_id}") => Some(json!({ "confirm": "nobody@example.com" })),
            (_, t) if t.contains("/users/{user_id}") => Some(json!({ "confirm_email": "nobody@example.com" })),
            _ => Some(json!({ "role": "app" })),
        };
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let r = app.call(method.clone(), &path, &owner.auth, body).await;
        if NOT_SERVED_YET.contains(&(method.as_str(), template.as_str())) && r.status == StatusCode::NOT_FOUND {
            continue;
        }
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::FORBIDDEN, "recent_sign_in_required"),
            "{method} {template}: {}",
            r.text
        );
    }

    // Nothing changed.
    assert_eq!(count(&stack, "SELECT count(*) FROM audit_events").await, audit_before);
    assert_eq!(count(&stack, "SELECT count(*) FROM api_tokens").await, tokens_before);
    assert_eq!(count(&stack, "SELECT count(*) FROM invitations").await, invitations_before);
    let pending = format!("SELECT count(*) FROM approvals WHERE id = '{approval}' AND status = 'pending'");
    assert_eq!(count(&stack, &pending).await, 1);
    let password = format!("SELECT count(*) FROM workspace_auth WHERE workspace_id = '{ws}' AND method_password");
    assert_eq!(count(&stack, &password).await, 0);
    let alive = format!("SELECT count(*) FROM workspaces WHERE id = '{ws}' AND status = 'active'");
    assert_eq!(count(&stack, &alive).await, 1);

    // The whole sign-in document comes each time: a change that gives no way in needs nothing.
    let passkeys = json!({ "enabled": true, "slug": "kopi", "methods": { "passkey": true } });
    let r = app.put(&format!("/v1/workspaces/{ws}/auth"), &owner.auth, passkeys).await;
    r.assert(StatusCode::FORBIDDEN, "recent_sign_in_required");
    let r = app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &owner.auth,
            json!({ "enabled": true, "slug": "kopi", "notify_new_device": true }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    // Nor does a role below admin.
    let r = app
        .post(
            &format!("/v1/workspaces/{ws}/invitations"),
            &owner.auth,
            json!({ "email": "dev@example.com", "role": "developer" }),
        )
        .await;
    r.assert(StatusCode::CREATED, "");

    stack.teardown().await;
}

#[tokio::test]
async fn confirming_lets_the_session_through_for_ten_minutes() {
    let stack = Stack::start().await;
    let app = &stack.app;
    let owner = &stack.owner;
    let ws = owner.workspace_id;
    let tokens = format!("/v1/workspaces/{ws}/tokens");
    let token_body = || json!({ "name": "after", "scopes": ["projects:read"] });

    let me = app.get("/v1/me", &owner.auth).await;
    me.assert(StatusCode::OK, "");
    assert_eq!(me.body["account"]["confirm_with"], "password", "{}", me.text);

    // A sign-in confirms.
    app.post(&tokens, &owner.auth, token_body()).await.assert(StatusCode::CREATED, "");

    confirmed_ago(&stack, owner.account_id, 11).await;
    app.post(&tokens, &owner.auth, token_body()).await.assert(StatusCode::FORBIDDEN, "recent_sign_in_required");

    // Without two-step verification: the password, never a code.
    let r = app.post("/v1/auth/confirm", &owner.auth, json!({ "code": "123456" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.post("/v1/auth/confirm", &owner.auth, json!({ "password": "not the password" })).await;
    r.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    let failed = count(&stack, "SELECT count(*) FROM audit_events WHERE action = 'account.confirm_failed'").await;
    assert_eq!(failed, 1);
    app.post(&tokens, &owner.auth, token_body()).await.assert(StatusCode::FORBIDDEN, "recent_sign_in_required");

    let r = app.post("/v1/auth/confirm", &owner.auth, json!({ "password": PASSWORD })).await;
    r.assert(StatusCode::NO_CONTENT, "");
    app.post(&tokens, &owner.auth, token_body()).await.assert(StatusCode::CREATED, "");

    // The confirmation belongs to the session: another session of the account still needs one.
    let other = app.login(&owner.email, PASSWORD).await;
    other.assert(StatusCode::OK, "");
    let other = Auth::Cookie(other.session_cookie().unwrap());
    let other_id: Uuid =
        sqlx::query_scalar("SELECT id FROM sessions WHERE account_id = $1 ORDER BY created_at DESC LIMIT 1")
            .bind(owner.account_id)
            .fetch_one(&app.db)
            .await
            .unwrap();
    sqlx::query("UPDATE sessions SET confirmed_at = now() - interval '11 minutes' WHERE id = $1")
        .bind(other_id)
        .execute(&app.db)
        .await
        .unwrap();
    app.state.sessions.remove_where(|_| true);
    app.post(&tokens, &other, token_body()).await.assert(StatusCode::FORBIDDEN, "recent_sign_in_required");
    app.post(&tokens, &owner.auth, token_body()).await.assert(StatusCode::CREATED, "");

    // A cached session that looks too old reads the row before it refuses (another replica
    // confirmed): the cache only ever refuses wrongly, and then asks again.
    let cached = app.get("/v1/me", &other).await;
    cached.assert(StatusCode::OK, "");
    sqlx::query("UPDATE sessions SET confirmed_at = now() WHERE id = $1")
        .bind(other_id)
        .execute(&app.db)
        .await
        .unwrap();
    app.post(&tokens, &other, token_body()).await.assert(StatusCode::CREATED, "");

    // API tokens cannot confirm.
    let (_, bearer) = app.create_token(&owner.auth, ws, &["projects:read"], None).await;
    let r = app.post("/v1/auth/confirm", &bearer, json!({ "password": PASSWORD })).await;
    r.assert(StatusCode::FORBIDDEN, "forbidden");

    stack.teardown().await;
}

/// The password is checked before a connection is taken: a confirmation waiting for the hash
/// queue holds none, so with a pool of one connection the rest of the API still answers.
#[tokio::test]
async fn a_confirmation_in_the_hash_queue_holds_no_connection() {
    let app = TestApp::spawn_with(|env| {
        env.insert("DB_MAX_CONNECTIONS".to_owned(), "1".to_owned());
        // One hashing slot (`memory KiB,passes,slots`), held by the test below.
        env.insert("TEST_ARGON2".to_owned(), "64,1,1".to_owned());
    })
    .await;
    let owner = app.setup_owner().await;
    let slot = app.state.passwords.hold_slot().await.unwrap();
    let confirming = {
        let (app, auth) = (app.clone(), owner.auth.clone());
        tokio::spawn(async move { app.post("/v1/auth/confirm", &auth, json!({ "password": PASSWORD })).await })
    };
    let queued = async {
        while app.state.passwords.queued() < 1 && !confirming.is_finished() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), queued).await.expect("in the hash queue within 30 s");
    if confirming.is_finished() {
        let early = confirming.await.unwrap();
        panic!("the confirmation ended before it waited for a hash: {} {}", early.status, early.text);
    }
    let me = tokio::time::timeout(std::time::Duration::from_secs(10), app.get("/v1/me", &owner.auth))
        .await
        .expect("GET /v1/me answers while a confirmation waits for a hash");
    me.assert(StatusCode::OK, "");
    drop(slot);
    confirming.await.unwrap().assert(StatusCode::NO_CONTENT, "");
}
