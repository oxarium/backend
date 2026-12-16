//! Iteration-1 close-out and the admin area: operators, `/v1/admin/*`
//! authorization, WS-04 (MFA required), `X-Change-Reason`, the runtime
//! database role, token introspection and token-derived roles.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use common::{Auth, OWNER_EMAIL, PASSWORD, RUNTIME_ROLE, TestApp, build, totp_now};
use http::{Method, StatusCode};
use serde_json::{Value, json};

async fn enable_totp(app: &TestApp, auth: &Auth) {
    let start = app.post_empty("/v1/me/mfa/totp", auth).await;
    start.assert(StatusCode::OK, "");
    let secret = start.body["secret"].as_str().unwrap().to_owned();
    app.post("/v1/me/mfa/totp/enable", auth, json!({ "code": totp_now(&secret) })).await.assert(StatusCode::OK, "");
}

fn with_reason(method: Method, path: &str, auth: &Auth, body: Value, reason: &str) -> http::Request<Body> {
    let mut req = build(method, path, auth, Some(body));
    req.headers_mut().insert("x-change-reason", http::HeaderValue::from_bytes(reason.as_bytes()).unwrap());
    req
}

#[tokio::test]
async fn admin_area_is_for_signed_in_operators_only() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let me = app.get("/v1/me", &owner.auth).await;
    assert_eq!(me.body["account"]["operator"], true, "the setup account is an operator");
    let member = app.add_member(&owner.auth, ws, "admin@example.com", "admin").await;
    assert_eq!(app.get("/v1/me", &member.auth).await.body["account"]["operator"], false);
    let (_, token) = app.create_token(&owner.auth, ws, &["projects:read", "audit:read"], None).await;

    let reads = [
        "/v1/admin/overview",
        "/v1/admin/nodes",
        "/v1/admin/join-tokens",
        "/v1/admin/workloads",
        "/v1/admin/operators",
        "/v1/admin/audit",
    ];
    for path in reads {
        app.get(path, &owner.auth).await.assert(StatusCode::OK, "");
        // The area does not exist for anyone else, not even workspace owners' tokens.
        app.get(path, &member.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
        app.get(path, &token).await.assert(StatusCode::NOT_FOUND, "not_found");
        app.get(path, &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
        app.get(path, &Auth::Bearer("oxt_nope".into())).await.assert(StatusCode::UNAUTHORIZED, "");
    }
    app.post("/v1/admin/join-tokens", &member.auth, json!({ "pool": "edge" }))
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    app.post("/v1/admin/join-tokens", &token, json!({ "pool": "edge" }))
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    let unknown = uuid::Uuid::now_v7();
    app.get(&format!("/v1/admin/nodes/{unknown}"), &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get("/v1/admin/nodes/not-a-uuid", &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");

    // Granting: by email; the new operator gets in at once.
    app.post("/v1/admin/operators", &owner.auth, json!({ "email": "nobody@example.com" }))
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    let granted = app.post("/v1/admin/operators", &owner.auth, json!({ "email": "ADMIN@example.com" })).await;
    granted.assert(StatusCode::CREATED, "");
    assert_eq!(granted.body["account_id"], member.account_id.to_string());
    assert_eq!(granted.body["email"], "admin@example.com");
    app.post("/v1/admin/operators", &owner.auth, json!({ "email": "admin@example.com" }))
        .await
        .assert(StatusCode::CONFLICT, "conflict");
    app.get("/v1/admin/overview", &member.auth).await.assert(StatusCode::OK, "");
    assert_eq!(app.get("/v1/admin/operators", &owner.auth).await.body["data"].as_array().unwrap().len(), 2);

    // Revoking; never the last operator.
    app.delete(&format!("/v1/admin/operators/{}", owner.account_id), &member.auth)
        .await
        .assert(StatusCode::NO_CONTENT, "");
    app.get("/v1/admin/overview", &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.delete(&format!("/v1/admin/operators/{}", member.account_id), &member.auth)
        .await
        .assert(StatusCode::CONFLICT, "last_operator");
    app.delete(&format!("/v1/admin/operators/{}", owner.account_id), &member.auth)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");

    // Every change is in the instance audit log, not in the workspace's.
    let audit = app.get("/v1/admin/audit?action=operator.", &member.auth).await;
    let actions: Vec<&str> =
        audit.body["data"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(actions, vec!["operator.revoked", "operator.granted", "operator.granted"]);
    assert_eq!(audit.body["data"][2]["metadata"]["first_run_setup"], true);
    let ws_audit = app.get(&format!("/v1/workspaces/{ws}/audit?action=operator."), &owner.auth).await;
    assert!(ws_audit.body["data"].as_array().unwrap().is_empty());
    app.get("/v1/admin/audit?limit=0", &member.auth).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    let paged = app.get("/v1/admin/audit?limit=1", &member.auth).await;
    let cursor = paged.body["next_cursor"].as_str().unwrap();
    let next = app.get(&format!("/v1/admin/audit?limit=1&cursor={cursor}"), &member.auth).await;
    assert_ne!(next.body["data"][0]["id"], paged.body["data"][0]["id"]);
}

#[tokio::test]
async fn mfa_is_required_for_changes_by_operators_owners_and_admins() {
    let app = TestApp::spawn_with(|env| {
        common::cloud(env);
        env.insert("REQUIRE_MFA".into(), "true".into());
    })
    .await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let me = app.get("/v1/me", &owner.auth).await;
    assert_eq!(
        (me.body["account"]["mfa_required"].as_bool(), me.body["account"]["mfa_enabled"].as_bool()),
        (Some(true), Some(false))
    );

    // Reads work; changes do not, except under /v1/auth/* and /v1/me/*.
    app.get(&format!("/v1/workspaces/{ws}"), &owner.auth).await.assert(StatusCode::OK, "");
    app.get("/v1/admin/overview", &owner.auth).await.assert(StatusCode::OK, "");
    app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "Api" }))
        .await
        .assert(StatusCode::FORBIDDEN, "mfa_setup_required");
    app.post("/v1/admin/join-tokens", &owner.auth, json!({ "pool": "edge" }))
        .await
        .assert(StatusCode::FORBIDDEN, "mfa_setup_required");
    app.post(
        &format!("/v1/workspaces/{ws}/invitations"),
        &owner.auth,
        json!({ "email": "d@example.com", "role": "developer" }),
    )
    .await
    .assert(StatusCode::FORBIDDEN, "mfa_setup_required");
    app.patch("/v1/me", &owner.auth, json!({ "name": "Olivia" })).await.assert(StatusCode::OK, "");

    // Tokens are never asked for MFA (their creator was, when creating them).
    enable_totp(&app, &owner.auth).await;
    let (_, token) = app.create_token(&owner.auth, ws, &["projects:read", "projects:write"], None).await;
    let me = app.get("/v1/me", &owner.auth).await;
    assert_eq!(me.body["account"]["mfa_required"], false);
    app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "Api" }))
        .await
        .assert(StatusCode::CREATED, "");
    app.post("/v1/admin/join-tokens", &owner.auth, json!({ "pool": "edge" })).await.assert(StatusCode::CREATED, "");

    // Developers and viewers need no MFA; becoming an admin changes that.
    let r = app
        .post(
            &format!("/v1/workspaces/{ws}/invitations"),
            &owner.auth,
            json!({ "email": "dev@example.com", "role": "developer" }),
        )
        .await;
    r.assert(StatusCode::CREATED, "");
    let invite = common::invitation_token(&r);
    let accepted = app
        .post(&format!("/v1/invitations/{invite}/accept"), &Auth::None, json!({ "name": "Dev", "password": PASSWORD }))
        .await;
    accepted.assert(StatusCode::OK, "");
    let dev = Auth::Cookie(accepted.session_cookie().unwrap());
    let dev_me = app.get("/v1/me", &dev).await;
    assert_eq!(dev_me.body["account"]["mfa_required"], false);
    let dev_id = dev_me.id_at("/account/id");
    app.post(&format!("/v1/workspaces/{ws}/projects"), &dev, json!({ "name": "Web" }))
        .await
        .assert(StatusCode::CREATED, "");
    let project = app.get(&format!("/v1/workspaces/{ws}/projects"), &token).await.body["data"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.patch(&format!("/v1/projects/{project}"), &token, json!({ "name": "Api 2" })).await.assert(StatusCode::OK, "");
    app.patch(&format!("/v1/workspaces/{ws}/members/{dev_id}"), &owner.auth, json!({ "role": "admin" }))
        .await
        .assert(StatusCode::OK, "");
    assert_eq!(app.get("/v1/me", &dev).await.body["account"]["mfa_required"], true);
    app.post(&format!("/v1/workspaces/{ws}/projects"), &dev, json!({ "name": "Docs" }))
        .await
        .assert(StatusCode::FORBIDDEN, "mfa_setup_required");
    app.post_empty("/v1/auth/logout", &dev).await.assert(StatusCode::NO_CONTENT, "");
}

#[tokio::test]
async fn change_reasons_reach_the_audit_log_and_approvals() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;

    let r = app
        .send(with_reason(
            Method::POST,
            &format!("/v1/workspaces/{ws}/projects"),
            &owner.auth,
            json!({ "name": "Api" }),
            "  INC-42:\trotate keys  ",
        ))
        .await;
    r.assert(StatusCode::CREATED, "");
    let audit = app.get(&format!("/v1/workspaces/{ws}/audit?action=project.created"), &owner.auth).await;
    assert_eq!(audit.body["data"][0]["metadata"]["reason"], "INC-42:rotate keys");
    let without = app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "Web" })).await;
    without.assert(StatusCode::CREATED, "");
    let audit = app.get(&format!("/v1/workspaces/{ws}/audit?action=project.created"), &owner.auth).await;
    assert!(audit.body["data"][0]["metadata"].get("reason").is_none());

    // Bounds: at most 500 characters; blank is no reason.
    let long = "x".repeat(501);
    let r = app
        .send(with_reason(
            Method::POST,
            &format!("/v1/workspaces/{ws}/projects"),
            &owner.auth,
            json!({ "name": "Db" }),
            &long,
        ))
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert!(r.text.contains("X-Change-Reason"));
    let r = app
        .send(with_reason(
            Method::POST,
            &format!("/v1/workspaces/{ws}/projects"),
            &owner.auth,
            json!({ "name": "Db" }),
            &"é".repeat(500),
        ))
        .await;
    r.assert(StatusCode::CREATED, "");

    // Approvals carry the reason given with the held change.
    let project = without.id_at("/id");
    let envs = app.get(&format!("/v1/projects/{project}/environments"), &owner.auth).await;
    let production = envs.body["data"].as_array().unwrap().iter().find(|e| e["kind"] == "production").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, token) =
        app.create_token(&owner.auth, ws, &["variables:read", "variables:write", "approvals:read"], None).await;
    let held = app
        .send(with_reason(
            Method::PUT,
            &format!("/v1/environments/{production}/variables/KEY"),
            &token,
            json!({ "value": "v1" }),
            "CHG-7 new key",
        ))
        .await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["reason"], "CHG-7 new key");
    let fetched = app.get(&format!("/v1/approvals/{}", held.id_at("/id")), &owner.auth).await;
    assert_eq!(fetched.body["reason"], "CHG-7 new key");

    // Instance-level actions too.
    let r = app
        .send(with_reason(
            Method::POST,
            "/v1/admin/join-tokens",
            &owner.auth,
            json!({ "pool": "edge" }),
            "adding edge-7",
        ))
        .await;
    r.assert(StatusCode::CREATED, "");
    let audit = app.get("/v1/admin/audit?action=join_token.created", &owner.auth).await;
    assert_eq!(audit.body["data"][0]["metadata"]["reason"], "adding edge-7");
}

#[tokio::test]
async fn the_api_runs_as_a_dml_only_database_role() {
    let app = TestApp::spawn_cloud().await;
    let _owner = app.setup_owner().await;
    let role: String = sqlx::query_scalar("SELECT current_user::text").fetch_one(&app.db).await.unwrap();
    assert_eq!(role, RUNTIME_ROLE);

    for ddl in [
        "CREATE TABLE intruder (id int)",
        "DROP TABLE accounts",
        "ALTER TABLE accounts ADD COLUMN pwned boolean",
        "TRUNCATE sessions",
        "TRUNCATE audit_events",
        "UPDATE audit_events SET action = 'tampered'",
        "DELETE FROM audit_events",
        "DELETE FROM _sqlx_migrations",
        "SELECT oxarium_grant_runtime('oxarium_test_runtime')",
        "CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
    ] {
        let result = sqlx::raw_sql(sqlx::AssertSqlSafe(ddl)).execute(&app.db).await;
        assert!(result.is_err(), "runtime role could run: {ddl}");
    }
    // What it needs, it has.
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts").fetch_one(&app.db).await.unwrap();
    assert_eq!(accounts, 1);
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events").fetch_one(&app.db).await.unwrap();
    assert!(events > 0);
    sqlx::query("UPDATE accounts SET name = 'Renamed'").execute(&app.db).await.unwrap();
}

#[tokio::test]
async fn tokens_describe_themselves_and_imply_the_narrowest_role() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;

    let (id, reader) = app.create_token(&owner.auth, ws, &["projects:read"], None).await;
    let info = app.get("/v1/auth/token", &reader).await;
    info.assert(StatusCode::OK, "");
    assert_eq!(info.body["token"]["id"], id.to_string());
    assert_eq!(info.body["token"]["scopes"], json!(["projects:read"]));
    assert_eq!(info.body["workspace"]["id"], ws.to_string());
    assert_eq!(info.body["workspace"]["role"], "viewer");
    assert!(!info.text.contains(reader_secret(&reader)), "no secret echoed");
    // Bearer only.
    app.get("/v1/auth/token", &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get("/v1/auth/token", &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "");

    for (scopes, role) in [
        (vec!["projects:read", "members:read"], "viewer"),
        (vec!["variables:write"], "developer"),
        (vec!["projects:read", "audit:read"], "admin"),
    ] {
        let (_, token) = app.create_token(&owner.auth, ws, &scopes, None).await;
        assert_eq!(app.get(&format!("/v1/workspaces/{ws}"), &token).await.body["role"], role, "{scopes:?}");
        assert_eq!(app.get("/v1/auth/token", &token).await.body["workspace"]["role"], role);
    }

    // members:read lets a token list members; nothing else about members.
    let (_, members) = app.create_token(&owner.auth, ws, &["members:read"], None).await;
    let list = app.get(&format!("/v1/workspaces/{ws}/members"), &members).await;
    list.assert(StatusCode::OK, "");
    assert_eq!(list.body["data"][0]["email"], OWNER_EMAIL);
    app.get(&format!("/v1/workspaces/{ws}/members"), &reader).await.assert(StatusCode::FORBIDDEN, "");
    app.post(
        &format!("/v1/workspaces/{ws}/invitations"),
        &members,
        json!({ "email": "x@example.com", "role": "viewer" }),
    )
    .await
    .assert(StatusCode::FORBIDDEN, "");

    // Renaming a workspace keeps its slug.
    let before = app.get(&format!("/v1/workspaces/{ws}"), &owner.auth).await.body["slug"].clone();
    app.patch(&format!("/v1/workspaces/{ws}"), &owner.auth, json!({ "name": "Renamed Co" }))
        .await
        .assert(StatusCode::OK, "");
    let after = app.get(&format!("/v1/workspaces/{ws}"), &owner.auth).await;
    assert_eq!(after.body["name"], "Renamed Co");
    assert_eq!(after.body["slug"], before);
}

fn reader_secret(auth: &Auth) -> &str {
    match auth {
        Auth::Bearer(secret) => secret,
        _ => "",
    }
}
