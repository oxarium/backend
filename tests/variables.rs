//! Variables, approvals, and the guarantee that secret values never leave the
//! server: not in responses, audit rows, the database in clear, or logs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};

use common::*;
use http::StatusCode;
use serde_json::json;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;

/// All log output of this test binary, at TRACE level.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn logs() -> &'static Captured {
    static LOGS: OnceLock<Captured> = OnceLock::new();
    LOGS.get_or_init(|| {
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(captured.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        captured
    })
}

fn secret(label: &str) -> String {
    format!("{label}-{}", Uuid::now_v7().simple())
}

#[tokio::test]
async fn variables_crud_and_validation() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (project, production) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let preview = app.create_environment(&owner.auth, project, "pr-42").await;

    let set = app
        .put(
            &format!("/v1/environments/{preview}/variables/DATABASE_URL"),
            &owner.auth,
            json!({ "value": "postgres://x" }),
        )
        .await;
    set.assert(StatusCode::OK, "");
    assert_eq!(set.body["key"], "DATABASE_URL");
    assert!(set.body.get("value").is_none());
    assert_eq!(set.body["updated_by"]["type"], "account");

    for bad in ["1ABC", "WITH-DASH", "with.dot", &"A".repeat(129)] {
        app.put(&format!("/v1/environments/{preview}/variables/{bad}"), &owner.auth, json!({ "value": "v" }))
            .await
            .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    app.put(
        &format!("/v1/environments/{preview}/variables/BIG"),
        &owner.auth,
        json!({ "value": "x".repeat(32 * 1024 + 1) }),
    )
    .await
    .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.put(
        &format!("/v1/environments/{preview}/variables/MAX"),
        &owner.auth,
        json!({ "value": "x".repeat(32 * 1024) }),
    )
    .await
    .assert(StatusCode::OK, "");
    app.put(&format!("/v1/environments/{preview}/variables/NOVALUE"), &owner.auth, json!({}))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Compose files have names in small letters. Such a one is another variable than that in capitals.
    app.put(&format!("/v1/environments/{preview}/variables/database_url"), &owner.auth, json!({ "value": "other" }))
        .await
        .assert(StatusCode::OK, "");

    let list = app.get(&format!("/v1/environments/{preview}/variables"), &owner.auth).await;
    let mut keys: Vec<_> = list.body["data"].as_array().unwrap().iter().map(|v| v["key"].as_str().unwrap()).collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["DATABASE_URL", "MAX", "database_url"]);

    let envs = app.get(&format!("/v1/projects/{project}/environments"), &owner.auth).await;
    let names: Vec<&str> = envs.body["data"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["production", "pr-42"]);
    assert_eq!(envs.body["data"][1]["variables_count"], 3);

    app.delete(&format!("/v1/environments/{preview}/variables/MAX"), &owner.auth)
        .await
        .assert(StatusCode::NO_CONTENT, "");
    app.delete(&format!("/v1/environments/{preview}/variables/MAX"), &owner.auth)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");

    // Environments: duplicate name, invalid name, production protected.
    app.post(&format!("/v1/projects/{project}/environments"), &owner.auth, json!({ "name": "pr-42" }))
        .await
        .assert(StatusCode::CONFLICT, "name_taken");
    app.post(&format!("/v1/projects/{project}/environments"), &owner.auth, json!({ "name": "Bad Name" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.delete(&format!("/v1/environments/{production}"), &owner.auth)
        .await
        .assert(StatusCode::CONFLICT, "production_protected");
    app.delete(&format!("/v1/environments/{preview}"), &owner.auth).await.assert(StatusCode::NO_CONTENT, "");
    app.get(&format!("/v1/environments/{preview}/variables"), &owner.auth)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn token_changes_to_production_need_approval() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let admin = app.add_member(&owner.auth, ws, "admin@example.com", "admin").await;
    let dev = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    let (project, production) = app.create_project(&owner.auth, ws, "Api").await;
    let preview = app.create_environment(&owner.auth, project, "staging").await;
    let (_, token) =
        app.create_token(&owner.auth, ws, &["variables:read", "variables:write", "approvals:read"], None).await;

    // Preview: applied directly.
    app.put(&format!("/v1/environments/{preview}/variables/FLAG"), &token, json!({ "value": "on" }))
        .await
        .assert(StatusCode::OK, "");

    // Production: held.
    let held = app
        .put(&format!("/v1/environments/{production}/variables/STRIPE_KEY"), &token, json!({ "value": "sk_live_1" }))
        .await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["status"], "pending");
    assert_eq!(held.body["action"], "variable.set");
    assert_eq!(held.body["resource"]["key"], "STRIPE_KEY");
    assert_eq!(held.body["resource"]["replaces_existing"], false);
    assert_eq!(held.body["requested_by"]["type"], "token");
    let approval = held.id_at("/id");
    let vars = app.get(&format!("/v1/environments/{production}/variables"), &owner.auth).await;
    assert!(vars.body["data"].as_array().unwrap().is_empty(), "not applied before approval");

    // Visible to the token (approvals:read) and admins; developers cannot decide.
    app.get(&format!("/v1/approvals/{approval}"), &token).await.assert(StatusCode::OK, "");
    let pending = app.get(&format!("/v1/workspaces/{ws}/approvals?status=pending"), &admin.auth).await;
    assert_eq!(pending.body["data"].as_array().unwrap().len(), 1);
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), &dev.auth)
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), &token)
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");

    let approved = app.post_empty(&format!("/v1/approvals/{approval}/approve"), &admin.auth).await;
    approved.assert(StatusCode::OK, "");
    assert_eq!(approved.body["status"], "approved");
    assert_eq!(approved.body["decided_by"]["id"], admin.account_id.to_string());
    let vars = app.get(&format!("/v1/environments/{production}/variables"), &owner.auth).await;
    assert_eq!(vars.body["data"][0]["key"], "STRIPE_KEY");
    assert_eq!(vars.body["data"][0]["updated_by"]["type"], "token");
    app.post_empty(&format!("/v1/approvals/{approval}/approve"), &admin.auth)
        .await
        .assert(StatusCode::CONFLICT, "approval_not_pending");
    app.post_empty(&format!("/v1/approvals/{approval}/reject"), &owner.auth)
        .await
        .assert(StatusCode::CONFLICT, "approval_not_pending");

    // Pending values are cleared once decided.
    let sealed: Option<Vec<u8>> = sqlx::query_scalar("SELECT value_sealed FROM approvals WHERE id = $1")
        .bind(approval)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert!(sealed.is_none());

    // Reject with a note.
    let held = app
        .put(&format!("/v1/environments/{production}/variables/STRIPE_KEY"), &token, json!({ "value": "sk_live_2" }))
        .await;
    assert_eq!(held.body["resource"]["replaces_existing"], true);
    let rejected = app
        .post(&format!("/v1/approvals/{}/reject", held.id_at("/id")), &owner.auth, json!({ "note": "use the vault" }))
        .await;
    rejected.assert(StatusCode::OK, "");
    assert_eq!(rejected.body["status"], "rejected");
    assert_eq!(rejected.body["note"], "use the vault");
    app.post(&format!("/v1/approvals/{}/reject", held.id_at("/id")), &owner.auth, json!({ "note": "x".repeat(501) }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Deletion through a token is held as well; approve applies it.
    let held = app.delete(&format!("/v1/environments/{production}/variables/STRIPE_KEY"), &token).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "variable.delete");
    app.delete(&format!("/v1/environments/{production}/variables/MISSING"), &token)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    app.post_empty(&format!("/v1/approvals/{}/approve", held.id_at("/id")), &owner.auth)
        .await
        .assert(StatusCode::OK, "");
    let vars = app.get(&format!("/v1/environments/{production}/variables"), &owner.auth).await;
    assert!(vars.body["data"].as_array().unwrap().is_empty());

    // Humans change production directly.
    app.put(&format!("/v1/environments/{production}/variables/DIRECT"), &dev.auth, json!({ "value": "1" }))
        .await
        .assert(StatusCode::OK, "");

    // Audit trail.
    let audit = app.get(&format!("/v1/workspaces/{ws}/audit?action=approval."), &owner.auth).await;
    let actions: Vec<&str> =
        audit.body["data"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(
        actions,
        vec![
            "approval.approved",
            "approval.requested",
            "approval.rejected",
            "approval.requested",
            "approval.approved",
            "approval.requested"
        ]
    );
}

#[tokio::test]
async fn approvals_expire() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (_, production) = app.create_project(&owner.auth, ws, "Api").await;
    let (_, token) = app.create_token(&owner.auth, ws, &["variables:write"], None).await;
    let a1 = app
        .put(&format!("/v1/environments/{production}/variables/A"), &token, json!({ "value": "1" }))
        .await
        .id_at("/id");
    let a2 = app
        .put(&format!("/v1/environments/{production}/variables/B"), &token, json!({ "value": "2" }))
        .await
        .id_at("/id");
    let r = app.get(&format!("/v1/approvals/{a1}"), &owner.auth).await;
    let requested = time::OffsetDateTime::parse(
        r.body["requested_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let expires = time::OffsetDateTime::parse(
        r.body["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert_eq!((expires - requested).whole_days(), 7);

    sqlx::query("UPDATE approvals SET expires_at = now() - interval '1 second'").execute(&app.db).await.unwrap();
    // Reads report it expired right away; deciding fails.
    assert_eq!(app.get(&format!("/v1/approvals/{a1}"), &owner.auth).await.body["status"], "expired");
    app.post_empty(&format!("/v1/approvals/{a1}/approve"), &owner.auth)
        .await
        .assert(StatusCode::CONFLICT, "approval_not_pending");
    let vars = app.get(&format!("/v1/environments/{production}/variables"), &owner.auth).await;
    assert!(vars.body["data"].as_array().unwrap().is_empty());

    // The background sweep expires the rest and records it.
    oxarium_backend::jobs::run_once(&app.state).await;
    let rows: Vec<(String, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT status, value_sealed FROM approvals ORDER BY id").fetch_all(&app.db).await.unwrap();
    assert!(rows.iter().all(|(s, v)| s == "expired" && v.is_none()), "{rows:?}");
    let expired_events: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'approval.expired'")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(expired_events, 2);
    let listed = app.get(&format!("/v1/workspaces/{ws}/approvals?status=expired"), &owner.auth).await;
    assert_eq!(listed.body["data"].as_array().unwrap().len(), 2);
    assert_eq!(listed.body["data"][0]["id"], a2.to_string());
}

#[tokio::test]
async fn secret_values_never_leave_the_server() {
    let logs = logs();
    let app = TestApp::spawn_with(|env| {
        env.insert("ACCESS_LOG".into(), "true".into());
    })
    .await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (project, production) = app.create_project(&owner.auth, ws, "Vault").await;
    let preview = app.create_environment(&owner.auth, project, "dev").await;
    let (_, token) = app
        .create_token(&owner.auth, ws, &["variables:read", "variables:write", "approvals:read", "audit:read"], None)
        .await;

    let human_value = secret("human");
    let token_value = secret("token");
    let approved_value = secret("approved");
    let rejected_value = secret("rejected");
    let all = [&human_value, &token_value, &approved_value, &rejected_value];

    let mut responses = Vec::new();
    responses.push(
        app.put(
            &format!("/v1/environments/{production}/variables/HUMAN"),
            &owner.auth,
            json!({ "value": human_value }),
        )
        .await,
    );
    responses.push(
        app.put(&format!("/v1/environments/{preview}/variables/TOKEN"), &token, json!({ "value": token_value })).await,
    );
    let held = app
        .put(&format!("/v1/environments/{production}/variables/APPROVED"), &token, json!({ "value": approved_value }))
        .await;
    let held_id = held.id_at("/id");
    responses.push(held);
    let held2 = app
        .put(&format!("/v1/environments/{production}/variables/REJECTED"), &token, json!({ "value": rejected_value }))
        .await;
    let held2_id = held2.id_at("/id");
    responses.push(held2);
    // Pending value is encrypted at rest.
    let pending: Vec<u8> = sqlx::query_scalar("SELECT value_sealed FROM approvals WHERE id = $1")
        .bind(held_id)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert!(!contains(&pending, &approved_value));
    responses.push(app.get(&format!("/v1/approvals/{held_id}"), &token).await);
    responses.push(app.post_empty(&format!("/v1/approvals/{held_id}/approve"), &owner.auth).await);
    responses.push(app.post_empty(&format!("/v1/approvals/{held2_id}/reject"), &owner.auth).await);
    // Validation errors must not echo the value either.
    responses.push(
        app.put(
            &format!("/v1/environments/{production}/variables/bad-key"),
            &owner.auth,
            json!({ "value": human_value }),
        )
        .await,
    );
    responses.push(
        app.put(&format!("/v1/environments/{production}/variables/X"), &owner.auth, json!({ "value": [human_value] }))
            .await,
    );
    for path in [
        format!("/v1/environments/{production}/variables"),
        format!("/v1/environments/{preview}/variables"),
        format!("/v1/workspaces/{ws}/approvals"),
        format!("/v1/workspaces/{ws}/audit"),
        format!("/v1/projects/{project}/environments"),
        format!("/v1/workspaces/{ws}/summary"),
    ] {
        responses.push(app.get(&path, &owner.auth).await);
        responses.push(app.get(&path, &token).await);
    }
    assert_eq!(
        app.get(&format!("/v1/environments/{production}/variables"), &owner.auth).await.body["data"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    for r in &responses {
        for value in all {
            assert!(!r.text.contains(value.as_str()), "value leaked in a response: {}", r.text);
            for (name, header) in &r.headers {
                assert!(
                    !header.as_bytes().windows(value.len()).any(|w| w == value.as_bytes()),
                    "value leaked in header {name}"
                );
            }
        }
    }

    // Nothing in the database holds a value in clear: dump every table as text.
    let tables: Vec<String> = sqlx::query_scalar("SELECT tablename::text FROM pg_tables WHERE schemaname = 'public'")
        .fetch_all(&app.owner_db)
        .await
        .unwrap();
    for table in tables {
        let dump: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT string_agg(row_to_json(t)::text, E'\\n') FROM \"{table}\" t"
        )))
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
        let dump = dump.unwrap_or_default();
        for value in all {
            assert!(!dump.contains(value.as_str()), "value stored in clear in {table}");
        }
    }
    // Raw ciphertext does not contain it either (bytea rendered as hex above).
    let blobs: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT value_sealed FROM variables").fetch_all(&app.db).await.unwrap();
    for blob in &blobs {
        for value in all {
            assert!(!contains(blob, value));
        }
    }
    // Audit rows mention keys, never values.
    let audit: Vec<String> =
        sqlx::query_scalar("SELECT metadata::text FROM audit_events WHERE action LIKE 'variable.%'")
            .fetch_all(&app.db)
            .await
            .unwrap();
    assert!(audit.iter().any(|m| m.contains("HUMAN")));

    // Logs (TRACE level, including SQL statements and access logs).
    let captured = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    assert!(captured.contains("request completed"), "log capture is not working");
    for value in all {
        assert!(!captured.contains(value.as_str()), "value leaked in logs");
    }
    // Session cookies and token secrets do not reach logs either.
    if let Auth::Bearer(t) = &token {
        assert!(!captured.contains(t.as_str()), "token secret leaked in logs");
    }
    if let Auth::Cookie(c) = &owner.auth {
        assert!(!captured.contains(c.as_str()), "session cookie leaked in logs");
    }
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[tokio::test]
async fn encrypted_values_are_bound_to_their_slot() {
    // Moving a ciphertext to another environment/key must fail to decrypt
    // (AAD binding): verified through the keyring directly.
    let app = TestApp::spawn().await;
    let env_a = Uuid::now_v7();
    let env_b = Uuid::now_v7();
    let sealed = app
        .state
        .keyring
        .seal(b"value", oxarium_backend::crypto::Aad::Variable { environment_id: env_a, key: "K" })
        .unwrap();
    let ok = app.state.keyring.open(
        &sealed.key_id,
        &sealed.blob,
        oxarium_backend::crypto::Aad::Variable { environment_id: env_a, key: "K" },
    );
    assert_eq!(ok.unwrap(), b"value");
    assert!(
        app.state
            .keyring
            .open(
                &sealed.key_id,
                &sealed.blob,
                oxarium_backend::crypto::Aad::Variable { environment_id: env_b, key: "K" }
            )
            .is_err()
    );
    assert!(
        app.state
            .keyring
            .open(
                &sealed.key_id,
                &sealed.blob,
                oxarium_backend::crypto::Aad::Variable { environment_id: env_a, key: "J" }
            )
            .is_err()
    );
}
