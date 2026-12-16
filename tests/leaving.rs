//! Leaving the cloud (contract leaving.md): workspace deletion with its 30 days, restore,
//! purge, and account deletion.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::TestApp;
use http::StatusCode;
use oxarium_backend::service::leaving;
use serde_json::json;
use uuid::Uuid;

async fn app() -> TestApp {
    app_with(|_| {}).await
}

/// In cloud mode: operators restore workspaces from the admin console.
async fn cloud_app() -> TestApp {
    app_with(common::cloud).await
}

async fn app_with(customize: impl FnOnce(&mut std::collections::HashMap<String, String>)) -> TestApp {
    TestApp::spawn_with(|env| {
        customize(env);
        env.insert("MAIL_CAPTURE".into(), "on".into());
        env.insert("MAIL_SMTP_URL".into(), "smtp://mail.example.test:1025?tls=none".into());
        env.insert("MAIL_FROM".into(), "Oxarium <login@example.test>".into());
    })
    .await
}

fn subjects(app: &TestApp) -> Vec<String> {
    app.state.mailer.captured().into_iter().map(|m| m.subject).collect()
}

#[tokio::test]
async fn a_workspace_waits_thirty_days_then_is_purged() {
    let app = app().await;
    let owner = app.setup_owner().await;
    let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Leaver" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let ws: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    let (project, _) = app.create_project(&owner.auth, ws, "Shop").await;
    let dev = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    let path = format!("/v1/workspaces/{ws}");
    // An invoice the law keeps after the purge.
    sqlx::query(
        "INSERT INTO platform_invoices (id, workspace_id, workspace_name, number, month, status, total_idr, lines) \
         VALUES ($1, $2, 'Leaver', 'OXA-2026-12-009999', '2026-12', 'paid', 60000, '[]')",
    )
    .bind(Uuid::now_v7())
    .bind(ws)
    .execute(&app.owner_db)
    .await
    .unwrap();

    // Owner only, the name typed exactly.
    app.delete_json(&path, &dev.auth, json!({ "confirm_name": "Leaver" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete_json(&path, &owner.auth, json!({ "confirm_name": "leaver" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    let r = app.delete_json(&path, &owner.auth, json!({ "confirm_name": "Leaver" })).await;
    assert_eq!((r.status, &r.body["status"]), (StatusCode::ACCEPTED, &json!("pending_deletion")), "{}", r.text);
    let purge_at = time::OffsetDateTime::parse(
        r.body["purge_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let days = (purge_at - time::OffsetDateTime::now_utc()).whole_days();
    assert!((29..=30).contains(&days), "{days}");
    assert!(subjects(&app).iter().any(|s| s == "Leaver is scheduled for deletion"), "{:?}", subjects(&app));
    app.delete_json(&path, &owner.auth, json!({ "confirm_name": "Leaver" }))
        .await
        .assert(StatusCode::CONFLICT, "conflict");

    // Members still see it; nothing new starts.
    assert_eq!(app.get(&path, &dev.auth).await.body["status"], "pending_deletion");
    app.post(&format!("{path}/projects"), &owner.auth, json!({ "name": "More" }))
        .await
        .assert(StatusCode::CONFLICT, "workspace_pending_deletion");
    app.post(&format!("{path}/invitations"), &owner.auth, json!({ "email": "x@example.com", "role": "viewer" }))
        .await
        .assert(StatusCode::CONFLICT, "workspace_pending_deletion");

    // Restored by its owner; scheduled again.
    app.post_empty(&format!("{path}/restore"), &dev.auth).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = app.post_empty(&format!("{path}/restore"), &owner.auth).await;
    assert_eq!(
        (r.status, &r.body["status"], &r.body["purge_at"]),
        (StatusCode::OK, &json!("active"), &json!(null)),
        "{}",
        r.text
    );
    app.post_empty(&format!("{path}/restore"), &owner.auth).await.assert(StatusCode::CONFLICT, "conflict");
    app.delete_json(&path, &owner.auth, json!({ "confirm_name": "Leaver" })).await.assert(StatusCode::ACCEPTED, "");

    // Not before its date; after it, gone with what it held. The invoice and audit stay.
    assert_eq!(leaving::purge_due(&app.state).await.unwrap(), 0);
    sqlx::query("UPDATE workspaces SET purge_at = now() - interval '1 second' WHERE id = $1")
        .bind(ws)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(leaving::purge_due(&app.state).await.unwrap(), 1);
    app.get(&path, &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    let count =
        async |sql: &'static str| -> i64 { sqlx::query_scalar(sql).bind(ws).fetch_one(&app.owner_db).await.unwrap() };
    assert_eq!(count("SELECT count(*) FROM projects WHERE workspace_id = $1").await, 0);
    assert_eq!(count("SELECT count(*) FROM platform_invoices WHERE workspace_id = $1").await, 1);
    assert_eq!(
        count("SELECT count(*) FROM audit_events WHERE workspace_id = $1 AND action IN ('workspace.deletion_requested', 'workspace.restored', 'workspace.purged')").await,
        4,
        "requested, restored, requested, purged"
    );
    let _ = project;
    assert!(subjects(&app).iter().any(|s| s == "Leaver was deleted"), "{:?}", subjects(&app));
}

#[tokio::test]
async fn an_operator_restores_and_a_transfer_under_review_blocks_deletion() {
    let app = cloud_app().await;
    let owner = app.setup_owner().await;
    let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Paid" })).await;
    let ws: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    let path = format!("/v1/workspaces/{ws}");
    // A manual transfer waits for review.
    sqlx::query(
        "INSERT INTO platform_payments (payment_id, workspace_id, purpose, due_key, amount_idr, expires_at, review_at) \
         VALUES ($1, $2, 'renewal', 'renewal:x', 60000, now() + interval '1 day', now())",
    )
    .bind(Uuid::now_v7())
    .bind(ws)
    .execute(&app.owner_db)
    .await
    .unwrap();
    let r = app.delete_json(&path, &owner.auth, json!({ "confirm_name": "Paid" })).await;
    r.assert(StatusCode::CONFLICT, "conflict");
    assert!(r.text.contains("review"), "{}", r.text);
    sqlx::query("UPDATE platform_payments SET review_at = NULL WHERE workspace_id = $1")
        .bind(ws)
        .execute(&app.owner_db)
        .await
        .unwrap();
    app.delete_json(&path, &owner.auth, json!({ "confirm_name": "Paid" })).await.assert(StatusCode::ACCEPTED, "");
    let expired: String = sqlx::query_scalar("SELECT status FROM platform_payments WHERE workspace_id = $1")
        .bind(ws)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(expired, "expired", "nobody pays for a workspace on its way out");
    // The setup owner is an operator.
    let r = app.post_empty(&format!("/v1/admin/workspaces/{ws}/restore"), &owner.auth).await;
    assert_eq!((r.status, &r.body["status"]), (StatusCode::OK, &json!("active")), "{}", r.text);
}

#[tokio::test]
async fn an_account_is_deleted_only_once_it_owns_nothing() {
    let app = app().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let ann = app.add_member(&owner.auth, ws, "ann@example.com", "developer").await;
    // A workspace of Ann's own, and one she shares.
    let r = app.post("/v1/workspaces", &ann.auth, json!({ "name": "Ann solo" })).await;
    let solo: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    let (_, token) = app.create_token(&owner.auth, ws, &["billing:read"], None).await;

    app.delete_json("/v1/me", &ann.auth, json!({ "confirm_email": "ann@example.org" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    let r = app.delete_json("/v1/me", &ann.auth, json!({ "confirm_email": "ann@example.com" })).await;
    r.assert(StatusCode::CONFLICT, "conflict");
    assert!(r.text.contains("Ann solo") && r.text.contains("Delete it first"), "{}", r.text);
    app.add_member(&ann.auth, solo, "bob@example.com", "viewer").await;
    let r = app.delete_json("/v1/me", &ann.auth, json!({ "confirm_email": "ann@example.com" })).await;
    assert!(r.text.contains("Transfer its ownership first"), "{}", r.text);
    // Operators are refused too.
    app.delete_json("/v1/me", &owner.auth, json!({ "confirm_email": common::OWNER_EMAIL }))
        .await
        .assert(StatusCode::CONFLICT, "conflict");

    app.delete_json(&format!("/v1/workspaces/{solo}"), &ann.auth, json!({ "confirm_name": "Ann solo" }))
        .await
        .assert(StatusCode::ACCEPTED, "");
    let r = app.delete_json("/v1/me", &ann.auth, json!({ "confirm_email": "ann@example.com" })).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    // Signed out everywhere, anonymised, gone from the shared workspace; the audit keeps the id.
    app.get("/v1/me", &ann.auth).await.assert(StatusCode::UNAUTHORIZED, "");
    let (email, name, deleted): (String, String, bool) =
        sqlx::query_as("SELECT email, name, deleted_at IS NOT NULL FROM accounts WHERE id = $1")
            .bind(ann.account_id)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!((email.ends_with("@deleted.invalid"), name.as_str(), deleted), (true, "Deleted user", true));
    let members = app.get(&format!("/v1/workspaces/{ws}/members"), &owner.auth).await;
    assert!(!members.text.contains("ann@example.com"), "{}", members.text);
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'account.deleted' AND resource_id = $1")
            .bind(ann.account_id.to_string())
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(audited, 1);
    assert!(subjects(&app).iter().any(|s| s == "Your Oxarium account was deleted"));
    // The owner's token still works; the email can sign up again later.
    assert_eq!(app.get(&format!("/v1/workspaces/{ws}"), &token).await.status, StatusCode::OK);
}
