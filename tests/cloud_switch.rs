//! `oxarium-backend cloud-switch` (cloud-operations.md section 6): what it reports missing, and
//! that the switch puts the workspaces made with platform billing off on enterprise, once.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;

use axum::http::StatusCode;
use common::{TestApp, base_env};
use oxarium_backend::platform::cloud_switch::{self, Line, Status, Switched};
use serde_json::json;
use uuid::Uuid;

fn status_of(lines: &[Line], check: &str) -> Vec<Status> {
    lines.iter().filter(|l| l.check == check).map(|l| l.status).collect()
}

fn cloud_env(database_url: &str) -> HashMap<String, String> {
    let mut env = base_env(database_url);
    for (k, v) in [
        ("OXARIUM_EDITION", "cloud"),
        ("PLATFORM_BILLING", "on"),
        ("PLATFORM_BILLING_PROJECT", "acme/billing"),
        ("MAIL_SMTP_URL", "smtps://user:secret@smtp.example.test"),
        ("MAIL_FROM", "Oxarium <no-reply@example.test>"),
        ("PUBLIC_DASHBOARD_URL", "https://console.example.test"),
        ("ALLOWED_ORIGINS", "https://console.example.test"),
        ("COOKIE_SECURE", "true"),
        ("BACKUP_S3_ENDPOINT", "https://r2.example.test"),
        ("BACKUP_S3_BUCKET", "oxarium"),
        ("BACKUP_S3_ACCESS_KEY_ID", "id"),
        ("BACKUP_S3_SECRET_ACCESS_KEY", "key"),
        ("BACKUP_S3_REGION", "auto"),
        ("TELEGRAM_BOT_TOKEN", "1:test"),
        ("TELEGRAM_CHAT_ID", "-100123"),
        ("PLATFORM_LEGAL_NAME", "PT Oxarium"),
        ("PLATFORM_LEGAL_ADDRESS", "Jakarta"),
    ] {
        env.insert(k.to_owned(), v.to_owned());
    }
    env
}

#[tokio::test]
async fn cloud_switch_names_what_is_missing_then_switches_once() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let acme = owner.workspace_id;
    let (billing, _) = app.create_project(&owner.auth, acme, "Billing").await;
    let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Beta" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let beta = r.id_at("/id");
    let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Gone" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let gone = r.id_at("/id");
    // Beta has a plan already (an earlier rehearsal); Gone waits for deletion.
    sqlx::query("INSERT INTO workspace_plans (workspace_id, plan, starts_at) VALUES ($1, 'pro', now())")
        .bind(beta)
        .execute(&app.owner_db)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE workspaces SET status = 'pending_deletion', status_before_deletion = 'active', \
             purge_at = now() + interval '30 days' WHERE id = $1",
    )
    .bind(gone)
    .execute(&app.owner_db)
    .await
    .unwrap();
    let url = app.state.config.database_url.clone();

    // A self-host installation's settings: each cloud setting is named.
    let env = base_env(&url);
    let (config, lines) = cloud_switch::settings(&|k| env.get(k).cloned());
    let config = config.expect("the test settings are valid");
    for check in ["OXARIUM_EDITION", "PLATFORM_BILLING", "Mail sender", "Object storage", "Operator Telegram", "Seller"]
    {
        assert!(status_of(&lines, check).contains(&Status::Missing), "{check}: {lines:#?}");
    }
    assert_eq!(status_of(&lines, "Console address"), [Status::Missing], "http and insecure cookies");
    let lines = cloud_switch::database(&app.db, &config).await.unwrap();
    assert_eq!(status_of(&lines, "Rupiah billing project"), [Status::Missing], "{lines:#?}");
    assert_eq!(status_of(&lines, "Dollar billing project"), [Status::Note]);

    // Settings the backend refuses: its own words, and nothing else.
    let mut bad = cloud_env(&url);
    bad.insert("MAIL_FROM".to_owned(), "nobody".to_owned());
    let (config, lines) = cloud_switch::settings(&|k| bad.get(k).cloned());
    assert!(config.is_none());
    assert!(lines.iter().all(|l| l.status == Status::Missing && l.check == "Settings"), "{lines:#?}");
    assert!(lines.iter().any(|l| l.text.contains("MAIL_FROM")), "{lines:#?}");

    // The cloud settings: only the billing project's bank transfer is missing now.
    let env = cloud_env(&url);
    let (config, mut lines) = cloud_switch::settings(&|k| env.get(k).cloned());
    let config = config.unwrap();
    lines.extend(cloud_switch::database(&app.db, &config).await.unwrap());
    let missing: Vec<&Line> = lines.iter().filter(|l| l.status == Status::Missing).collect();
    assert_eq!(missing.len(), 1, "{lines:#?}");
    assert_eq!(missing[0].check, "Rupiah billing project");
    assert!(!format!("{lines:?}").contains("secret"), "no setting's secret is printed");

    let connection = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO billing_connections (id, workspace_id, project_id, provider, mode, methods, bank_name, \
             bank_account_number, bank_account_holder) \
         VALUES ($1, $2, $3, 'manual', 'test', ARRAY['manual_transfer'], 'BCA', '123', 'PT Oxarium')",
    )
    .bind(connection)
    .bind(acme)
    .bind(billing)
    .execute(&app.owner_db)
    .await
    .unwrap();
    let rupiah = |lines: Vec<Line>| status_of(&lines, "Rupiah billing project");
    assert_eq!(rupiah(cloud_switch::database(&app.db, &config).await.unwrap()), [Status::Missing], "test mode");
    sqlx::query(
        "INSERT INTO billing_settings (project_id, workspace_id, reference_prefix, allow_test_in_production) \
         VALUES ($1, $2, 'OXA', true)",
    )
    .bind(billing)
    .bind(acme)
    .execute(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(rupiah(cloud_switch::database(&app.db, &config).await.unwrap()), [Status::Note], "test allowed");
    sqlx::query("UPDATE billing_connections SET mode = 'live' WHERE id = $1")
        .bind(connection)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let lines = cloud_switch::database(&app.db, &config).await.unwrap();
    assert!(!cloud_switch::blocked(&lines), "{lines:#?}");
    sqlx::query("UPDATE billing_settings SET currency = 'USD' WHERE project_id = $1")
        .bind(billing)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(rupiah(cloud_switch::database(&app.db, &config).await.unwrap()), [Status::Missing], "currency");
    sqlx::query("UPDATE billing_settings SET currency = 'IDR' WHERE project_id = $1")
        .bind(billing)
        .execute(&app.owner_db)
        .await
        .unwrap();
    sqlx::query("UPDATE platform_plans SET price_idr = 0 WHERE plan = 'pro'").execute(&app.owner_db).await.unwrap();
    let lines = cloud_switch::database(&app.db, &config).await.unwrap();
    assert_eq!(status_of(&lines, "Plan prices"), [Status::Missing], "{lines:#?}");

    // The switch, with the runtime role like the command: Acme on enterprise, the others kept.
    assert!(cloud_switch::migrated(&app.db).await.unwrap());
    let Switched::Now { enterprise, kept } = cloud_switch::switch(&app.db).await.unwrap() else {
        panic!("the first run switches")
    };
    assert_eq!(enterprise, ["acme"]);
    let mut kept: Vec<String> = kept.into_iter().map(|(slug, _)| slug).collect();
    kept.sort();
    assert_eq!(kept, ["beta", "gone"]);
    let plans: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT workspace_id, plan FROM workspace_plans WHERE ends_at IS NULL ORDER BY plan")
            .fetch_all(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(plans, [(acme, "enterprise".to_owned()), (beta, "pro".to_owned())]);
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'workspace.plan_changed' AND workspace_id = $1 \
           AND metadata->>'via' = 'cloud-switch'",
    )
    .bind(acme)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(audited, 1);

    // Once: a workspace made after the switch keeps its own plan.
    let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Later" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert!(matches!(cloud_switch::switch(&app.db).await.unwrap(), Switched::Already(_)));
    let enterprise: i64 = sqlx::query_scalar("SELECT count(*) FROM workspace_plans WHERE plan = 'enterprise'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(enterprise, 1);
}
