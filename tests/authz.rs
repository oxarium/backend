//! Authorization: cross-workspace isolation (IDOR), role matrix, token scopes
//! and project restriction, last-owner protection, CSRF.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use http::header::{CONTENT_TYPE, COOKIE, ORIGIN};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use uuid::Uuid;

struct World {
    app: TestApp,
    owner: User,
    project: Uuid,
    production: Uuid,
    preview: Uuid,
    approval: Uuid,
    token_id: Uuid,
    invitation: Uuid,
    member: User,
}

/// Workspace W1 with a project, preview env, variable, token, pending
/// approval, invitation and a viewer member.
async fn world() -> World {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (project, production) = app.create_project(&owner.auth, ws, "Web").await;
    let preview = app.create_environment(&owner.auth, project, "staging").await;
    app.put(&format!("/v1/environments/{preview}/variables/API_URL"), &owner.auth, json!({ "value": "x" })).await.ok();
    let (token_id, token) = app.create_token(&owner.auth, ws, &["variables:write", "variables:read"], None).await;
    let held =
        app.put(&format!("/v1/environments/{production}/variables/DB_URL"), &token, json!({ "value": "y" })).await;
    held.assert(StatusCode::ACCEPTED, "");
    let approval = held.id_at("/id");
    let inv = app
        .post(
            &format!("/v1/workspaces/{ws}/invitations"),
            &owner.auth,
            json!({ "email": "pending@example.com", "role": "viewer" }),
        )
        .await;
    let invitation = inv.id_at("/id");
    let member = app.add_member(&owner.auth, ws, "viewer@example.com", "viewer").await;
    World { app, owner, project, production, preview, approval, token_id, invitation, member }
}

/// Every endpoint that names a W1 resource, with a plausible body.
fn w1_endpoints(w: &World) -> Vec<(Method, String, Option<Value>)> {
    let ws = w.owner.workspace_id;
    let (p, e, prod, a, t, i, m) =
        (w.project, w.preview, w.production, w.approval, w.token_id, w.invitation, w.member.account_id);
    vec![
        (Method::GET, format!("/v1/workspaces/{ws}"), None),
        (Method::PATCH, format!("/v1/workspaces/{ws}"), Some(json!({ "name": "Hijacked" }))),
        (Method::DELETE, format!("/v1/workspaces/{ws}"), Some(json!({ "confirm_name": "Acme" }))),
        (Method::GET, format!("/v1/workspaces/{ws}/summary"), None),
        (Method::GET, format!("/v1/workspaces/{ws}/members"), None),
        (Method::PATCH, format!("/v1/workspaces/{ws}/members/{m}"), Some(json!({ "role": "admin" }))),
        (Method::DELETE, format!("/v1/workspaces/{ws}/members/{m}"), None),
        (Method::GET, format!("/v1/workspaces/{ws}/invitations"), None),
        (
            Method::POST,
            format!("/v1/workspaces/{ws}/invitations"),
            Some(json!({ "email": "x@example.com", "role": "viewer" })),
        ),
        (Method::DELETE, format!("/v1/workspaces/{ws}/invitations/{i}"), None),
        (Method::GET, format!("/v1/workspaces/{ws}/projects"), None),
        (Method::POST, format!("/v1/workspaces/{ws}/projects"), Some(json!({ "name": "Evil" }))),
        (Method::GET, format!("/v1/workspaces/{ws}/tokens"), None),
        (Method::DELETE, format!("/v1/workspaces/{ws}/tokens/{t}"), None),
        (Method::GET, format!("/v1/workspaces/{ws}/approvals"), None),
        (Method::GET, format!("/v1/workspaces/{ws}/audit"), None),
        (Method::GET, format!("/v1/projects/{p}"), None),
        (Method::PATCH, format!("/v1/projects/{p}"), Some(json!({ "name": "Renamed" }))),
        (Method::DELETE, format!("/v1/projects/{p}"), Some(json!({ "confirm_name": "Web" }))),
        (Method::GET, format!("/v1/projects/{p}/environments"), None),
        (Method::POST, format!("/v1/projects/{p}/environments"), Some(json!({ "name": "evil" }))),
        (Method::DELETE, format!("/v1/environments/{e}"), None),
        (Method::GET, format!("/v1/environments/{e}/variables"), None),
        (Method::GET, format!("/v1/environments/{prod}/variables"), None),
        (Method::PUT, format!("/v1/environments/{e}/variables/API_URL"), Some(json!({ "value": "pwned" }))),
        (Method::DELETE, format!("/v1/environments/{e}/variables/API_URL"), None),
        (Method::GET, format!("/v1/approvals/{a}"), None),
    ]
}

#[tokio::test]
async fn other_workspaces_resources_are_not_found() {
    let w = world().await;
    let app = &w.app;
    // Outsider: owner of another workspace, never a member of W1.
    let ws2 = app.post("/v1/workspaces", &w.owner.auth, json!({ "name": "Other" })).await.id_at("/id");
    let outsider = app.add_member(&w.owner.auth, ws2, "outsider@example.com", "owner").await;
    let (_, outsider_token) = app
        .create_token(
            &outsider.auth,
            ws2,
            &["projects:read", "projects:write", "variables:read", "variables:write", "approvals:read", "audit:read"],
            None,
        )
        .await;

    for (method, path, body) in w1_endpoints(&w) {
        for auth in [&outsider.auth, &outsider_token] {
            let r = app.call(method.clone(), &path, auth, body.clone()).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{method} {path} as {auth:?}: {}", r.text);
            assert_eq!(r.code(), "not_found");
        }
    }
    // Human-only endpoints: the outsider (human) gets 404 too.
    for (method, path) in [
        (Method::POST, format!("/v1/workspaces/{}/tokens", w.owner.workspace_id)),
        (Method::POST, format!("/v1/approvals/{}/approve", w.approval)),
        (Method::POST, format!("/v1/approvals/{}/reject", w.approval)),
    ] {
        let body = Some(json!({ "name": "t", "scopes": ["projects:read"] }));
        let r = app.call(method.clone(), &path, &outsider.auth, body).await;
        r.assert(StatusCode::NOT_FOUND, "not_found");
    }
    // A W1 project id cannot be smuggled into a W2 token either.
    let r = app
        .post(
            &format!("/v1/workspaces/{ws2}/tokens"),
            &outsider.auth,
            json!({ "name": "t", "scopes": ["projects:read"], "project_id": w.project }),
        )
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    // W1 stays intact.
    assert_eq!(app.get(&format!("/v1/projects/{}", w.project), &w.owner.auth).await.body["name"], "Web");
    let listed = app.get("/v1/workspaces", &outsider.auth).await;
    assert_eq!(listed.body["data"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn role_matrix() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let admin = app.add_member(&owner.auth, ws, "admin@example.com", "admin").await;
    let dev = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    let viewer = app.add_member(&owner.auth, ws, "viewer@example.com", "viewer").await;
    let (project, production) = app.create_project(&owner.auth, ws, "Api").await;

    let status = |r: Resp| r.status;
    // Reads: everyone.
    for u in [&owner, &admin, &dev, &viewer] {
        assert_eq!(status(app.get(&format!("/v1/workspaces/{ws}"), &u.auth).await), StatusCode::OK);
        assert_eq!(status(app.get(&format!("/v1/workspaces/{ws}/projects"), &u.auth).await), StatusCode::OK);
        assert_eq!(status(app.get(&format!("/v1/workspaces/{ws}/members"), &u.auth).await), StatusCode::OK);
        assert_eq!(status(app.get(&format!("/v1/workspaces/{ws}/summary"), &u.auth).await), StatusCode::OK);
        assert_eq!(status(app.get(&format!("/v1/environments/{production}/variables"), &u.auth).await), StatusCode::OK);
    }
    // Viewer cannot write.
    app.post(&format!("/v1/workspaces/{ws}/projects"), &viewer.auth, json!({ "name": "V" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.put(&format!("/v1/environments/{production}/variables/K"), &viewer.auth, json!({ "value": "v" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&format!("/v1/projects/{project}/environments"), &viewer.auth, json!({ "name": "pr-1" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    // Developer writes projects/envs/variables (production directly: humans need no approval).
    app.post(&format!("/v1/workspaces/{ws}/projects"), &dev.auth, json!({ "name": "Dev Project" }))
        .await
        .assert(StatusCode::CREATED, "");
    app.put(&format!("/v1/environments/{production}/variables/K"), &dev.auth, json!({ "value": "v" }))
        .await
        .assert(StatusCode::OK, "");
    app.patch(&format!("/v1/projects/{project}"), &dev.auth, json!({ "name": "Api v2" }))
        .await
        .assert(StatusCode::OK, "");
    // ...but cannot delete projects or administer.
    app.delete_json(&format!("/v1/projects/{project}"), &dev.auth, json!({ "confirm_name": "Api v2" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    for path in ["invitations", "tokens", "approvals", "audit"] {
        app.get(&format!("/v1/workspaces/{ws}/{path}"), &dev.auth).await.assert(StatusCode::FORBIDDEN, "forbidden");
    }
    app.post(
        &format!("/v1/workspaces/{ws}/invitations"),
        &dev.auth,
        json!({ "email": "z@example.com", "role": "viewer" }),
    )
    .await
    .assert(StatusCode::FORBIDDEN, "forbidden");
    app.patch(&format!("/v1/workspaces/{ws}/members/{}", viewer.account_id), &dev.auth, json!({ "role": "developer" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    // Admin administers non-owner roles, tokens, approvals, audit.
    for path in ["invitations", "tokens", "approvals", "audit"] {
        app.get(&format!("/v1/workspaces/{ws}/{path}"), &admin.auth).await.assert(StatusCode::OK, "");
    }
    app.patch(
        &format!("/v1/workspaces/{ws}/members/{}", viewer.account_id),
        &admin.auth,
        json!({ "role": "developer" }),
    )
    .await
    .assert(StatusCode::OK, "");
    // ...but not owner grants, workspace rename/delete.
    app.patch(&format!("/v1/workspaces/{ws}/members/{}", dev.account_id), &admin.auth, json!({ "role": "owner" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.patch(&format!("/v1/workspaces/{ws}/members/{}", owner.account_id), &admin.auth, json!({ "role": "viewer" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete(&format!("/v1/workspaces/{ws}/members/{}", owner.account_id), &admin.auth)
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(
        &format!("/v1/workspaces/{ws}/invitations"),
        &admin.auth,
        json!({ "email": "o2@example.com", "role": "owner" }),
    )
    .await
    .assert(StatusCode::FORBIDDEN, "forbidden");
    app.patch(&format!("/v1/workspaces/{ws}"), &admin.auth, json!({ "name": "Renamed" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete_json(&format!("/v1/workspaces/{ws}"), &admin.auth, json!({ "confirm_name": "Acme" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    // Admin can delete projects (with confirmation).
    app.delete_json(&format!("/v1/projects/{project}"), &admin.auth, json!({ "confirm_name": "nope" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    app.delete_json(&format!("/v1/projects/{project}"), &admin.auth, json!({ "confirm_name": "Api v2" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    // Owner: everything.
    app.patch(&format!("/v1/workspaces/{ws}/members/{}", dev.account_id), &owner.auth, json!({ "role": "owner" }))
        .await
        .assert(StatusCode::OK, "");
    app.patch(&format!("/v1/workspaces/{ws}"), &owner.auth, json!({ "name": "Acme Inc" }))
        .await
        .assert(StatusCode::OK, "");
    app.delete_json(&format!("/v1/workspaces/{ws}"), &owner.auth, json!({ "confirm_name": "Acme" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    // Scheduled, not removed: purged after 30 days unless restored (leaving.md).
    app.delete_json(&format!("/v1/workspaces/{ws}"), &owner.auth, json!({ "confirm_name": "Acme Inc" }))
        .await
        .assert(StatusCode::ACCEPTED, "");
    assert_eq!(app.get(&format!("/v1/workspaces/{ws}"), &owner.auth).await.body["status"], "pending_deletion");
}

#[tokio::test]
async fn last_owner_is_protected() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let me = owner.account_id;
    app.patch(&format!("/v1/workspaces/{ws}/members/{me}"), &owner.auth, json!({ "role": "admin" }))
        .await
        .assert(StatusCode::CONFLICT, "last_owner");
    app.delete(&format!("/v1/workspaces/{ws}/members/{me}"), &owner.auth)
        .await
        .assert(StatusCode::CONFLICT, "last_owner");

    let second = app.add_member(&owner.auth, ws, "second@example.com", "owner").await;
    app.patch(&format!("/v1/workspaces/{ws}/members/{me}"), &owner.auth, json!({ "role": "admin" }))
        .await
        .assert(StatusCode::OK, "");
    // Now `second` is the last owner; the demoted admin cannot touch them.
    app.delete(&format!("/v1/workspaces/{ws}/members/{}", second.account_id), &owner.auth)
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete(&format!("/v1/workspaces/{ws}/members/{}", second.account_id), &second.auth)
        .await
        .assert(StatusCode::CONFLICT, "last_owner");
    // Members can leave on their own.
    app.delete(&format!("/v1/workspaces/{ws}/members/{me}"), &owner.auth).await.assert(StatusCode::NO_CONTENT, "");
    app.get(&format!("/v1/workspaces/{ws}"), &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    let owners: i64 = sqlx::query_scalar("SELECT count(*) FROM memberships WHERE workspace_id = $1 AND role = 'owner'")
        .bind(ws)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(owners, 1);
}

#[tokio::test]
async fn token_scopes_and_project_restriction() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (p1, _) = app.create_project(&owner.auth, ws, "One").await;
    let (p2, _) = app.create_project(&owner.auth, ws, "Two").await;
    let p1_preview = app.create_environment(&owner.auth, p1, "dev").await;
    let p2_preview = app.create_environment(&owner.auth, p2, "dev").await;

    // Read-only token.
    let (_, reader) = app.create_token(&owner.auth, ws, &["projects:read"], None).await;
    assert_eq!(
        app.get(&format!("/v1/workspaces/{ws}/projects"), &reader).await.body["data"].as_array().unwrap().len(),
        2
    );
    app.post(&format!("/v1/workspaces/{ws}/projects"), &reader, json!({ "name": "Nope" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.get(&format!("/v1/environments/{p1_preview}/variables"), &reader)
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.get(&format!("/v1/workspaces/{ws}/audit"), &reader).await.assert(StatusCode::FORBIDDEN, "forbidden");
    // The workspace looks read-only to the token.
    assert_eq!(app.get(&format!("/v1/workspaces/{ws}"), &reader).await.body["role"], "viewer");

    // Project-restricted writer.
    let (_, pinned) =
        app.create_token(&owner.auth, ws, &["projects:read", "variables:read", "variables:write"], Some(p1)).await;
    let listed = app.get(&format!("/v1/workspaces/{ws}/projects"), &pinned).await;
    let ids: Vec<&str> = listed.body["data"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![p1.to_string().as_str()]);
    app.put(&format!("/v1/environments/{p1_preview}/variables/TOKEN_SET"), &pinned, json!({ "value": "1" }))
        .await
        .assert(StatusCode::OK, "");
    app.put(&format!("/v1/environments/{p2_preview}/variables/TOKEN_SET"), &pinned, json!({ "value": "1" }))
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    app.get(&format!("/v1/projects/{p2}"), &pinned).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get(&format!("/v1/workspaces/{ws}/summary"), &pinned).await.assert(StatusCode::FORBIDDEN, "forbidden");

    // Tokens never reach human-only endpoints.
    let (_, all) = app
        .create_token(
            &owner.auth,
            ws,
            &["projects:read", "projects:write", "variables:read", "variables:write", "approvals:read", "audit:read"],
            None,
        )
        .await;
    app.get("/v1/me", &all).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post("/v1/workspaces", &all, json!({ "name": "X" })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&format!("/v1/workspaces/{ws}/tokens"), &all, json!({ "name": "t", "scopes": ["projects:read"] }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.get(&format!("/v1/workspaces/{ws}/tokens"), &all).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete_json(&format!("/v1/projects/{p2}"), &all, json!({ "confirm_name": "Two" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.get(&format!("/v1/workspaces/{ws}/audit"), &all).await.assert(StatusCode::OK, "");

    // Invalid or revoked tokens are unauthenticated.
    app.get(&format!("/v1/workspaces/{ws}/projects"), &Auth::Bearer("oxt_nope".into()))
        .await
        .assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    let (reader_id, reader2) = app.create_token(&owner.auth, ws, &["projects:read"], None).await;
    app.get(&format!("/v1/workspaces/{ws}/projects"), &reader2).await.assert(StatusCode::OK, "");
    app.delete(&format!("/v1/workspaces/{ws}/tokens/{reader_id}"), &owner.auth)
        .await
        .assert(StatusCode::NO_CONTENT, "");
    app.get(&format!("/v1/workspaces/{ws}/projects"), &reader2)
        .await
        .assert(StatusCode::UNAUTHORIZED, "unauthenticated");

    // Every new token expires: 30 days unless asked otherwise, at most 365,
    // never "never" (#41). A token from before (no expiry) keeps working.
    let r = app.get(&format!("/v1/workspaces/{ws}/tokens"), &owner.auth).await;
    let day = |t: &Value| {
        let at = time::OffsetDateTime::parse(
            t["expires_at"].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        (at - time::OffsetDateTime::now_utc()).whole_hours()
    };
    let listed = r.body["data"].as_array().unwrap();
    assert!(listed.iter().all(|t| (29 * 24..=30 * 24).contains(&day(t))), "{}", r.text);
    let tokens = format!("/v1/workspaces/{ws}/tokens");
    for (days, hours) in [(json!(null), 30 * 24), (json!(365), 365 * 24), (json!(1), 24)] {
        let body = json!({ "name": "t", "scopes": ["projects:read"], "expires_in_days": days });
        let r = app.post(&tokens, &owner.auth, body).await;
        r.assert(StatusCode::CREATED, "");
        assert!((hours - 1..=hours).contains(&day(&r.body)), "{days}: {}", r.text);
    }
    let r = app
        .post(&tokens, &owner.auth, json!({ "name": "t", "scopes": ["projects:read"], "expires_in_days": 366 }))
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let (old_id, old) = app.create_token(&owner.auth, ws, &["projects:read"], None).await;
    sqlx::query("UPDATE api_tokens SET expires_at = NULL WHERE id = $1").bind(old_id).execute(&app.db).await.unwrap();
    app.get(&format!("/v1/workspaces/{ws}/projects"), &old).await.assert(StatusCode::OK, "");
    let r = app.get(&tokens, &owner.auth).await;
    let listed = r.body["data"].as_array().unwrap();
    assert!(listed.iter().any(|t| t["id"] == old_id.to_string() && t["expires_at"].is_null()), "{}", r.text);

    // Expired tokens are unauthenticated.
    let (exp_id, expiring) = app.create_token(&owner.auth, ws, &["projects:read"], None).await;
    sqlx::query("UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(exp_id)
        .execute(&app.db)
        .await
        .unwrap();
    app.get(&format!("/v1/workspaces/{ws}/projects"), &expiring)
        .await
        .assert(StatusCode::UNAUTHORIZED, "unauthenticated");

    // The secret is shown once; listings carry only the display prefix.
    let tokens = app.get(&format!("/v1/workspaces/{ws}/tokens"), &owner.auth).await;
    assert!(!tokens.text.contains(match &all {
        Auth::Bearer(t) => t.as_str(),
        _ => unreachable!(),
    }));
    assert!(tokens.body["data"][0]["prefix"].as_str().unwrap().starts_with("oxt_"));
}

#[tokio::test]
async fn tokens_cannot_exceed_their_creator() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let admin = app.add_member(&owner.auth, ws, "admin@example.com", "admin").await;
    let (_, token) = app.create_token(&admin.auth, ws, &["projects:read", "projects:write", "audit:read"], None).await;
    app.get(&format!("/v1/workspaces/{ws}/audit"), &token).await.assert(StatusCode::OK, "");
    app.post(&format!("/v1/workspaces/{ws}/projects"), &token, json!({ "name": "By token" }))
        .await
        .assert(StatusCode::CREATED, "");

    // Demoting the creator immediately narrows the token (cache included).
    app.patch(&format!("/v1/workspaces/{ws}/members/{}", admin.account_id), &owner.auth, json!({ "role": "viewer" }))
        .await
        .assert(StatusCode::OK, "");
    app.get(&format!("/v1/workspaces/{ws}/audit"), &token).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post(&format!("/v1/workspaces/{ws}/projects"), &token, json!({ "name": "Again" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.get(&format!("/v1/workspaces/{ws}/projects"), &token).await.assert(StatusCode::OK, "");

    // A developer can create tokens? No: token management is admin+.
    let dev = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    app.post(&format!("/v1/workspaces/{ws}/tokens"), &dev.auth, json!({ "name": "t", "scopes": ["projects:read"] }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");

    // Removing the creator revokes their tokens.
    app.patch(&format!("/v1/workspaces/{ws}/members/{}", admin.account_id), &owner.auth, json!({ "role": "admin" }))
        .await
        .assert(StatusCode::OK, "");
    app.get(&format!("/v1/workspaces/{ws}/projects"), &token).await.assert(StatusCode::OK, "");
    app.delete(&format!("/v1/workspaces/{ws}/members/{}", admin.account_id), &owner.auth)
        .await
        .assert(StatusCode::NO_CONTENT, "");
    app.get(&format!("/v1/workspaces/{ws}/projects"), &token).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    let revoked: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE revoked_at IS NOT NULL")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(revoked, 1);

    // Scopes and fields are validated.
    let r = app
        .post(
            &format!("/v1/workspaces/{ws}/tokens"),
            &owner.auth,
            json!({ "name": "", "scopes": ["projects:read", "root:all"], "expires_in_days": 0 }),
        )
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let fields: Vec<&str> = r.body["errors"].as_array().unwrap().iter().map(|e| e["field"].as_str().unwrap()).collect();
    assert_eq!(fields, vec!["name", "scopes[1]", "expires_in_days"]);
}

/// After a step back to this version a token may have a right that only the newer one knows. It keeps its others, and
/// the list of all tokens opens.
#[tokio::test]
async fn a_right_of_a_newer_version_counts_for_nothing() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (id, token) = app.create_token(&owner.auth, ws, &["projects:read"], None).await;
    sqlx::query("UPDATE api_tokens SET scopes = scopes || '{later:run}' WHERE id = $1")
        .bind(id)
        .execute(&app.db)
        .await
        .unwrap();
    app.get(&format!("/v1/workspaces/{ws}/projects"), &token).await.assert(StatusCode::OK, "");
    let r = app.get(&format!("/v1/workspaces/{ws}/tokens"), &owner.auth).await;
    assert_eq!(r.body["data"][0]["scopes"], json!(["projects:read"]), "{}", r.text);
}

fn raw(method: Method, path: &str, cookie: &str) -> http::request::Builder {
    Request::builder().method(method).uri(path).header(COOKIE, format!("sid={cookie}"))
}

#[tokio::test]
async fn csrf_protection_for_cookie_sessions() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let Auth::Cookie(cookie) = &owner.auth else { unreachable!() };
    let path = format!("/v1/workspaces/{}/projects", owner.workspace_id);
    let body = || axum::body::Body::from(r#"{"name":"Csrf"}"#);

    // No Origin, no Sec-Fetch-Site.
    let r =
        app.send(raw(Method::POST, &path, cookie).header(CONTENT_TYPE, "application/json").body(body()).unwrap()).await;
    r.assert(StatusCode::FORBIDDEN, "csrf_rejected");
    // Foreign origin.
    let r = app
        .send(
            raw(Method::POST, &path, cookie)
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, "https://evil.example")
                .body(body())
                .unwrap(),
        )
        .await;
    r.assert(StatusCode::FORBIDDEN, "csrf_rejected");
    // Form-style content type from an allowed origin.
    let r = app
        .send(
            raw(Method::POST, &path, cookie)
                .header(CONTENT_TYPE, "text/plain")
                .header(ORIGIN, ORIGIN_OK)
                .body(body())
                .unwrap(),
        )
        .await;
    r.assert(StatusCode::FORBIDDEN, "csrf_rejected");
    // Cross-site fetch metadata.
    let r = app
        .send(
            raw(Method::POST, &path, cookie)
                .header(CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "cross-site")
                .body(body())
                .unwrap(),
        )
        .await;
    r.assert(StatusCode::FORBIDDEN, "csrf_rejected");
    // Logout is protected too (no forced sign-out).
    let r = app.send(raw(Method::POST, "/v1/auth/logout", cookie).body(axum::body::Body::empty()).unwrap()).await;
    r.assert(StatusCode::FORBIDDEN, "csrf_rejected");
    app.get("/v1/me", &owner.auth).await.assert(StatusCode::OK, "");

    // Same-origin fetch metadata (dashboard served by this backend) passes.
    let r = app
        .send(
            raw(Method::POST, &path, cookie)
                .header(CONTENT_TYPE, "application/json")
                .header("sec-fetch-site", "same-origin")
                .body(body())
                .unwrap(),
        )
        .await;
    r.assert(StatusCode::CREATED, "");
    // Allowed origin passes.
    let r = app
        .send(
            raw(Method::PATCH, &format!("/v1/projects/{}", r.id_at("/id")), cookie)
                .header(CONTENT_TYPE, "application/json")
                .header(ORIGIN, ORIGIN_OK)
                .body(axum::body::Body::from(r#"{"name":"Csrf 2"}"#))
                .unwrap(),
        )
        .await;
    r.assert(StatusCode::OK, "");
    // GET is never blocked.
    let r = app.send(raw(Method::GET, &path, cookie).body(axum::body::Body::empty()).unwrap()).await;
    r.assert(StatusCode::OK, "");

    // Bearer tokens are exempt (no Origin needed).
    let (_, token) =
        app.create_token(&owner.auth, owner.workspace_id, &["projects:read", "projects:write"], None).await;
    app.post(&path, &token, json!({ "name": "Via token" })).await.assert(StatusCode::CREATED, "");

    // CORS: allowed origin gets credentials, others get nothing.
    let preflight = |origin: &'static str| {
        Request::builder()
            .method(Method::OPTIONS)
            .uri(&path)
            .header(ORIGIN, origin)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type")
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let ok = app.send(preflight(ORIGIN_OK)).await;
    assert_eq!(ok.headers["access-control-allow-origin"], ORIGIN_OK);
    assert_eq!(ok.headers["access-control-allow-credentials"], "true");
    let evil = app.send(preflight("https://evil.example")).await;
    assert!(!evil.headers.contains_key("access-control-allow-origin"));
}
