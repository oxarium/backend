//! Instance settings (contract self-host.md "Settings after install"): operators only and
//! people only, secrets write-only and sealed, checked live before storing, audited without
//! values, applied at the next start; a group the environment sets is read-only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::routing::post;
use common::{Auth, TestApp};
use http::{Method, StatusCode};
use oxarium_backend::config::Config;
use oxarium_backend::service::instance_settings::{self, Group};
use serde_json::{Value, json};

const TOKEN: &str = "4242:settings-token-never-shown";
const BOT: &str = "oxa_settings_bot";

/// A Bot API whose `getMe` answers `username` for [`TOKEN`] and refuses any other token.
#[derive(Clone)]
struct Bot {
    username: Arc<Mutex<String>>,
}

async fn bot_method(State(bot): State<Bot>, Path((token, method)): Path<(String, String)>) -> (StatusCode, String) {
    if token != format!("bot{TOKEN}") {
        return (StatusCode::UNAUTHORIZED, json!({ "ok": false, "description": "Unauthorized" }).to_string());
    }
    let username = bot.username.lock().unwrap().clone();
    match method.as_str() {
        "getMe" => (StatusCode::OK, json!({ "ok": true, "result": { "id": 4242, "username": username } }).to_string()),
        _ => (StatusCode::OK, json!({ "ok": true, "result": true }).to_string()),
    }
}

async fn bot() -> (Bot, String) {
    let bot = Bot { username: Arc::new(Mutex::new(BOT.to_owned())) };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = listener.local_addr().unwrap().to_string();
    let app = Router::new().route("/{token}/{method}", post(bot_method)).with_state(bot.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    (bot, host)
}

async fn spawn(host: &str, extra: &[(&str, &str)]) -> TestApp {
    let host = host.to_owned();
    let extra: Vec<(String, String)> = extra.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
    TestApp::spawn_with(move |env| {
        env.insert("TELEGRAM_API_URL".to_owned(), format!("http://{host}"));
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), host.clone());
        env.extend(extra);
    })
    .await
}

const PATH: &str = "/v1/instance/settings/telegram";

/// What the console starts with the next time: the environment, and what is stored under it.
async fn next_start(app: &TestApp) -> Config {
    let env = app.state.config.settings_env.clone();
    let mut fresh = Config::from_lookup(|name| env.get(name).cloned()).unwrap();
    fresh.settings_env = env;
    instance_settings::apply(fresh, &app.state.db).await
}

#[tokio::test]
async fn operators_only_and_people_only() {
    let (_bot, host) = bot().await;
    let app = spawn(&host, &[]).await;
    let owner = app.setup_owner().await;
    let member = app.add_member(&owner.auth, owner.workspace_id, "admin@example.com", "admin").await;
    let (_, token) = app.create_token(&member.auth, owner.workspace_id, &["projects:read"], None).await;
    let (_, owner_token) = app.create_token(&owner.auth, owner.workspace_id, &["projects:read"], None).await;
    let body = json!({ "bot_token": TOKEN, "bot_username": BOT });

    for (method, path, body) in [
        (Method::GET, "/v1/instance/settings", None),
        (Method::GET, PATH, None),
        (Method::PUT, PATH, Some(body.clone())),
        (Method::DELETE, PATH, None),
        (Method::POST, "/v1/instance/settings/telegram/test", None),
    ] {
        let r = app.call(method.clone(), path, &Auth::None, body.clone()).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{method} {path} as nobody: {}", r.text);
        for (who, auth) in
            [("a workspace admin", &member.auth), ("an API token", &token), ("the operator's token", &owner_token)]
        {
            let r = app.call(method.clone(), path, auth, body.clone()).await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{method} {path} as {who}: {}", r.text);
        }
    }
    assert!(!app.state.restart_requested(), "nothing was changed");
    let r = app.call(Method::GET, "/v1/instance/settings", &owner.auth, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let groups: Vec<&str> = r.body["data"].as_array().unwrap().iter().map(|g| g["group"].as_str().unwrap()).collect();
    assert_eq!(groups, ["smtp", "storage", "oauth", "telegram", "analytics", "sandboxes"]);
    let r = app.call(Method::GET, "/v1/instance/settings/nope", &owner.auth, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_group_is_checked_sealed_audited_and_applied_at_the_next_start() {
    let (_bot, host) = bot().await;
    let app = spawn(&host, &[]).await;
    let owner = app.setup_owner().await;

    let r = app.call(Method::GET, PATH, &owner.auth, None).await;
    assert_eq!((r.body["source"].as_str(), r.body["secrets"]["bot_token"].as_str()), (Some("unset"), Some("unset")));

    let r = app.call(Method::PUT, PATH, &owner.auth, Some(json!({ "bot_token": TOKEN, "bot_username": BOT }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(!r.text.contains(TOKEN), "a secret is never returned: {}", r.text);
    assert_eq!(r.body["source"], "api");
    assert_eq!(r.body["restart"], true);
    assert_eq!(r.body["applied"], false, "until the restart");
    assert_eq!(r.body["secrets"], json!({ "bot_token": "set", "webhook_secret": "unset" }));
    assert_eq!(r.body["values"]["bot_username"], BOT);
    assert_eq!(r.body["updated_by"], owner.email.as_str());
    assert!(app.state.restart_requested(), "the backend restarts to apply it");

    // Sealed at rest, and the audit names fields only.
    let row: String = sqlx::query_scalar("SELECT row_to_json(s)::text FROM instance_settings s")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert!(!row.contains(TOKEN) && !row.contains("never-shown"), "stored sealed: {row}");
    let meta: Value =
        sqlx::query_scalar("SELECT metadata FROM audit_events WHERE action = 'instance.settings_changed'")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(meta, json!({ "group": "telegram", "fields": ["bot_token", "bot_username"] }));
    let audits: String =
        sqlx::query_scalar("SELECT coalesce(string_agg(row_to_json(a)::text, ''), '') FROM audit_events a")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert!(!audits.contains(TOKEN), "no value in the audit log");

    // The next start: the stored group under the environment.
    let env = app.state.config.settings_env.clone();
    let mut fresh = Config::from_lookup(|k| env.get(k).cloned()).unwrap();
    fresh.settings_env = env;
    assert!(fresh.telegram.is_none());
    let started = instance_settings::apply(fresh, &app.state.db).await;
    let bot = started.telegram.as_ref().expect("the bot from the stored settings");
    assert_eq!((bot.token.as_str(), bot.username.as_str()), (TOKEN, BOT));
    assert_eq!(started.settings_applied.len(), 1);
    assert!(!format!("{started:?}").contains(TOKEN), "the configuration's Debug stays redacted");

    // A secret left out keeps its value (the check still passes with it).
    let r = app.call(Method::PUT, PATH, &owner.auth, Some(json!({ "bot_username": format!("@{BOT}") }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["secrets"]["bot_token"], "set");

    // Forgotten: back to unset, audited, restart.
    let r = app.call(Method::DELETE, PATH, &owner.auth, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let r = app.call(Method::GET, PATH, &owner.auth, None).await;
    assert_eq!(r.body["source"], "unset");
    let removed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'instance.settings_removed'")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(removed, 1);
    let r = app.call(Method::DELETE, PATH, &owner.auth, None).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn nothing_is_stored_when_the_check_or_the_parsing_refuses() {
    let (bot, host) = bot().await;
    let app = spawn(&host, &[]).await;
    let owner = app.setup_owner().await;

    for (body, status, code) in [
        (
            json!({ "bot_token": TOKEN, "bot_username": BOT, "chat": 1 }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
        ),
        (json!({ "bot_token": 42, "bot_username": BOT }), StatusCode::UNPROCESSABLE_ENTITY, "validation_failed"),
        // The same parsing as at start: the token and the username go together.
        (json!({ "bot_token": TOKEN }), StatusCode::UNPROCESSABLE_ENTITY, "validation_failed"),
        (
            json!({ "bot_token": TOKEN, "bot_username": BOT, "webhook_secret": "short" }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_failed",
        ),
        // Telegram refuses the token.
        (
            json!({ "bot_token": "1:wrong", "bot_username": BOT }),
            StatusCode::UNPROCESSABLE_ENTITY,
            "connection_check_failed",
        ),
    ] {
        let r = app.call(Method::PUT, PATH, &owner.auth, Some(body.clone())).await;
        assert_eq!((r.status, r.code()), (status, code), "{body}: {}", r.text);
        assert!(!r.text.contains(TOKEN), "{}", r.text);
    }
    // The token belongs to another bot.
    *bot.username.lock().unwrap() = "someone_else_bot".to_owned();
    let r = app.call(Method::PUT, PATH, &owner.auth, Some(json!({ "bot_token": TOKEN, "bot_username": BOT }))).await;
    assert_eq!((r.status, r.code()), (StatusCode::UNPROCESSABLE_ENTITY, "connection_check_failed"), "{}", r.text);
    // What the apps print would cross the internet as it is.
    let bucket = json!({
        "endpoint": "http://1.1.1.1:9000", "bucket": "logs", "access_key_id": "id", "secret_access_key": "secret",
    });
    let r = app.call(Method::PUT, "/v1/instance/settings/storage", &owner.auth, Some(bucket)).await;
    assert_eq!((r.status, r.code()), (StatusCode::UNPROCESSABLE_ENTITY, "validation_failed"), "{}", r.text);
    assert!(r.text.contains(r#"{"field":"endpoint","code":"https_required"}"#), "{}", r.text);

    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM instance_settings").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(stored, 0, "nothing stored");
    assert!(!app.state.restart_requested());
    // The running configuration has no bot: the check says so and changes nothing.
    let r = app.call(Method::POST, "/v1/instance/settings/telegram/test", &owner.auth, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["detail"], "no bot is set: nothing to check");
}

#[tokio::test]
async fn a_group_the_environment_sets_is_read_only() {
    let (_bot, host) = bot().await;
    let app = spawn(&host, &[("TELEGRAM_BOT_TOKEN", TOKEN), ("TELEGRAM_BOT_USERNAME", BOT)]).await;
    let owner = app.setup_owner().await;

    let r = app.call(Method::GET, PATH, &owner.auth, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["source"], "environment");
    assert_eq!(r.body["secrets"]["bot_token"], "set");
    assert_eq!(r.body["values"]["bot_username"], BOT);
    assert!(!r.text.contains(TOKEN), "{}", r.text);
    for (method, body) in
        [(Method::PUT, Some(json!({ "bot_token": "1:other", "bot_username": "other_bot" }))), (Method::DELETE, None)]
    {
        let r = app.call(method.clone(), PATH, &owner.auth, body).await;
        assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "set_in_environment"), "{method}: {}", r.text);
    }
    // What runs now is checked: the bot answers.
    let r = app.call(Method::POST, "/v1/instance/settings/telegram/test", &owner.auth, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["detail"], format!("the bot @{BOT} answered"));
    assert!(!app.state.restart_requested());
}

/// After a step back to this version there may be a group of the newer one. The others are read all the same.
#[tokio::test]
async fn a_group_of_a_newer_version_is_left_alone() {
    let (_bot, host) = bot().await;
    let app = spawn(&host, &[]).await;
    let owner = app.setup_owner().await;
    let bot = json!({ "bot_token": TOKEN, "bot_username": BOT });
    app.call(Method::PUT, PATH, &owner.auth, Some(bot)).await.ok();
    for later in [
        "ALTER TABLE instance_settings DROP CONSTRAINT instance_settings_settings_group_check",
        "INSERT INTO instance_settings (settings_group, vals) VALUES ('later', '{\"number\": 1}')",
    ] {
        sqlx::query(later).execute(&app.owner_db).await.unwrap();
    }
    assert_eq!(next_start(&app).await.telegram.as_ref().map(|bot| bot.username.as_str()), Some(BOT));
    let r = app.call(Method::GET, "/v1/instance/settings", &owner.auth, None).await;
    assert_eq!((r.status, r.body["data"].as_array().unwrap().len()), (StatusCode::OK, Group::ALL.len()), "{}", r.text);
}

/// What all sandboxes of a server may have together is a number: its bounds are all that there is to check.
#[tokio::test]
async fn the_sandboxes_of_a_server_get_a_number() {
    const SANDBOXES: &str = "/v1/instance/settings/sandboxes";
    let (_bot, host) = bot().await;
    let app = spawn(&host, &[]).await;
    let owner = app.setup_owner().await;
    let r = app.call(Method::GET, SANDBOXES, &owner.auth, None).await;
    assert_eq!((&r.body["source"], &r.body["values"]), (&json!("unset"), &json!({ "memory_mb": null })), "{}", r.text);
    for wrong in [json!(127), json!(-1), json!(512.5), json!(1_048_577), json!("512"), json!(true)] {
        let r = app.call(Method::PUT, SANDBOXES, &owner.auth, Some(json!({ "memory_mb": wrong }))).await;
        assert_eq!(
            (r.status, r.code()),
            (StatusCode::UNPROCESSABLE_ENTITY, "validation_failed"),
            "{wrong}: {}",
            r.text
        );
        assert_eq!(r.body["errors"][0]["field"], "memory_mb", "{wrong}: {}", r.text);
    }
    assert!(!app.state.restart_requested(), "nothing was changed");

    for mb in [0, 128, 1_048_576] {
        let r = app.call(Method::PUT, SANDBOXES, &owner.auth, Some(json!({ "memory_mb": mb }))).await;
        assert_eq!((r.status, &r.body["values"]["memory_mb"]), (StatusCode::OK, &json!(mb)), "{}", r.text);
        assert_eq!(next_start(&app).await.compute.sandboxes_memory_mb, Some(mb));
    }
    assert!(app.state.restart_requested());
    // Without a word they have a part of the server again.
    app.call(Method::PUT, SANDBOXES, &owner.auth, Some(json!({ "memory_mb": null }))).await.ok();
    assert_eq!(next_start(&app).await.compute.sandboxes_memory_mb, None);

    let app = spawn(&host, &[("SANDBOXES_MEMORY_MB", "256")]).await;
    let owner = app.setup_owner().await;
    let r = app.call(Method::GET, SANDBOXES, &owner.auth, None).await;
    let shown = (&r.body["source"], &r.body["values"]["memory_mb"]);
    assert_eq!(shown, (&json!("environment"), &json!(256)), "{}", r.text);
    let r = app.call(Method::PUT, SANDBOXES, &owner.auth, Some(json!({ "memory_mb": 0 }))).await;
    assert_eq!((r.status, r.code()), (StatusCode::CONFLICT, "set_in_environment"), "{}", r.text);
}

/// Backups on the server's own disk are nobody's setting: the group says where they are and for how
/// long, and takes a bucket.
#[tokio::test]
async fn storage_on_the_server_is_a_source_of_its_own_until_a_bucket_is_stored() {
    const STORAGE: &str = "/v1/instance/settings/storage";
    const HERE: &str = "http://10.96.0.1:3900";
    let (_bot, host) = bot().await;
    let bucket = common::s3::FakeS3::start().await;
    let root = "5a".repeat(32);
    let own = [("STORAGE_LOCAL_ENDPOINT", HERE), ("STORAGE_ROOT_SECRET", root.as_str())];
    let garage = [
        ("BACKUP_S3_ENDPOINT", HERE),
        ("BACKUP_S3_REGION", "garage"),
        ("BACKUP_S3_BUCKET", "oxarium-backups"),
        ("BACKUP_S3_ACCESS_KEY_ID", "GK1"),
        ("BACKUP_S3_SECRET_ACCESS_KEY", "garage-secret"),
    ];
    for (vars, pitr_days) in [(&own[..], 3), (&garage[..], 7)] {
        let app = spawn(&host, vars).await;
        let owner = app.setup_owner().await;
        let r = app.call(Method::GET, STORAGE, &owner.auth, None).await;
        assert_eq!((&r.body["source"], &r.body["applied"]), (&json!("server"), &json!(true)), "{}", r.text);
        let values = &r.body["values"];
        assert_eq!((&values["endpoint"], &values["bucket"]), (&json!(HERE), &json!("oxarium-backups")), "{}", r.text);
        assert_eq!((&values["pitr_days"], &values["access_key_id"]), (&json!(pitr_days), &Value::Null), "{}", r.text);
        assert_eq!(r.body["secrets"]["secret_access_key"], "unset");

        let elsewhere = json!({
            "endpoint": bucket.endpoint, "bucket": common::s3::BUCKET, "access_key_id": "id", "secret_access_key": "secret",
        });
        let r = app.call(Method::PUT, STORAGE, &owner.auth, Some(elsewhere)).await;
        assert_eq!((r.status, &r.body["source"]), (StatusCode::OK, &json!("api")), "{}", r.text);
        assert_eq!(r.body["values"]["endpoint"], bucket.endpoint);
        let started = instance_settings::apply(app.state.config.clone(), &app.state.db).await;
        assert_eq!(started.databases.backup.as_ref().map(|b| &b.endpoint), Some(&bucket.endpoint));
        assert_eq!(started.storage_left().map(|here| here.endpoint).as_deref(), Some(HERE));
    }
}
