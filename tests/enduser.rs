//! Unified Auth (iteration 5, `contract-it5/auth.md`): the control-plane
//! side: sign-in settings of workspaces and projects, secret keys, signing
//! keys.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;

use common::{Auth, TestApp, User};
use http::StatusCode;
use oxarium_backend::repo;
use serde_json::{Value, json};
use uuid::Uuid;

const AUTH_DOMAIN: &str = "auth.example.test";

/// Databases, compute and `AUTH_DOMAIN` configured (nothing is contacted:
/// the S3 endpoint and the images are never used by these tests).
async fn spawn(mail: bool) -> TestApp {
    spawn_extra(mail, &[]).await
}

async fn spawn_extra(mail: bool, extra: &[(&str, &str)]) -> TestApp {
    TestApp::spawn_with(|env| {
        for (k, v) in [
            ("POSTGRES_IMAGE", "registry.example/postgres:18"),
            ("ROUTER_IMAGE", "registry.example/oxarium-router:0.3.0"),
            ("BACKUP_S3_ENDPOINT", "http://127.0.0.1:9"),
            ("BACKUP_S3_BUCKET", "backups"),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key"),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789"),
            ("APPS_DOMAIN", "apps.example.test"),
            ("HTTP_ROUTER_IMAGE", "registry.example/http-router:1"),
            ("AUTH_DOMAIN", AUTH_DOMAIN),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
        if mail {
            env.insert("MAIL_SMTP_URL".to_owned(), "smtp://mail.example.test:1025?tls=none".to_owned());
            env.insert("MAIL_FROM".to_owned(), "Oxarium <login@example.test>".to_owned());
        }
        for (k, v) in extra {
            env.insert((*k).to_owned(), (*v).to_owned());
        }
    })
    .await
}

fn auth_path(ws: Uuid) -> String {
    format!("/v1/workspaces/{ws}/auth")
}

async fn enable(app: &TestApp, owner: &User) -> Value {
    let r = app.put(&auth_path(owner.workspace_id), &owner.auth, json!({ "enabled": true, "slug": "kopi" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body
}

async fn managed_keys(app: &TestApp, auth: &Auth, env: Uuid) -> Vec<(String, bool)> {
    let r = app.get(&format!("/v1/environments/{env}/variables"), auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let mut keys: Vec<(String, bool)> = r.body["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["key"].as_str().unwrap().starts_with("OXARIUM_"))
        .map(|v| (v["key"].as_str().unwrap().to_owned(), v["managed"].as_bool().unwrap()))
        .collect();
    keys.sort();
    keys
}

fn oxarium_vars() -> Vec<(String, bool)> {
    [
        "OXARIUM_API_URL",
        "OXARIUM_AUTH_ISSUER",
        "OXARIUM_CLIENT_ID",
        "OXARIUM_PUBLISHABLE_KEY",
        "OXARIUM_SECRET_KEY",
        "OXARIUM_SIGN_IN_URL",
    ]
    .iter()
    .map(|k| ((*k).to_owned(), true))
    .collect()
}

/// What an environment's apps are told of its sign-in, and how often its variables changed so far.
async fn told(app: &TestApp, env: Uuid) -> (BTreeMap<String, String>, i64) {
    let sealed = repo::compute::sealed_managed_variables(&app.owner_db, env).await.unwrap();
    let count = repo::compute::variables_version(&app.owner_db, env).await.unwrap();
    let mut vars = oxarium_backend::compute::spec::open_variables(&app.state, env, sealed).unwrap();
    vars.retain(|key, _| key.starts_with("OXARIUM_"));
    (vars, count)
}

async fn current_key_hash(app: &TestApp, env: Uuid) -> Vec<u8> {
    sqlx::query_scalar("SELECT key_hash FROM auth_secret_keys WHERE environment_id = $1 AND expires_at IS NULL")
        .bind(env)
        .fetch_one(&app.owner_db)
        .await
        .unwrap()
}

async fn audit_actions(app: &TestApp, owner: &User) -> Vec<String> {
    let r = app.get(&format!("/v1/workspaces/{}/audit?action=auth.", owner.workspace_id), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body["data"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap().to_owned()).collect()
}

#[tokio::test]
async fn auth_is_a_feature_only_when_configured() {
    let app = TestApp::spawn_with(|env| {
        env.insert("AUTH_DOMAIN".to_owned(), AUTH_DOMAIN.to_owned());
    })
    .await;
    let owner = app.setup_owner().await;
    let meta = app.get("/v1/meta", &Auth::None).await;
    assert!(!meta.body["features"].as_array().unwrap().iter().any(|f| f == "auth"), "{}", meta.text);
    let (project, env) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    for r in [
        app.get(&auth_path(owner.workspace_id), &owner.auth).await,
        app.put(&auth_path(owner.workspace_id), &owner.auth, json!({ "enabled": true })).await,
        app.get(&format!("/v1/projects/{project}/auth"), &owner.auth).await,
        app.patch(&format!("/v1/projects/{project}/auth"), &owner.auth, json!({})).await,
        app.post_empty(&format!("/v1/environments/{env}/auth/secret-key/rotate"), &owner.auth).await,
    ] {
        r.assert(StatusCode::CONFLICT, "auth_not_ready");
    }

    let app = spawn(false).await;
    let meta = app.get("/v1/meta", &Auth::None).await;
    assert!(meta.body["features"].as_array().unwrap().iter().any(|f| f == "auth"), "{}", meta.text);
}

#[tokio::test]
async fn workspace_settings_enable_and_replace() {
    let app = spawn(false).await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (project, production) = app.create_project(&owner.auth, ws, "Shop").await;

    let r = app.get(&auth_path(ws), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["enabled"], false);
    assert_eq!(r.body["issuer"], Value::Null);
    assert_eq!(r.body["login_url"], Value::Null);
    assert_eq!(r.body["custom_domain"], Value::Null);
    assert_eq!(r.body["signup"], "open");
    assert_eq!(r.body["methods"], json!({ "google": false, "email_code": true, "password": false, "passkey": false }));
    // No instance sender and none of the workspace's: no mail can be sent.
    assert_eq!(r.body["sender"]["source"], "none");
    assert_eq!(r.body["sender"]["from"], Value::Null);
    assert_eq!(r.body["users"], json!({ "total": 0, "new_7d": 0, "active_7d": 0, "banned": 0 }));
    assert_eq!((&r.body["state"], &r.body["state_reason"]), (&Value::Null, &Value::Null), "no state while off");

    // Codes need a sender: the instance has none, the workspace gives none.
    let r = app.put(&auth_path(ws), &owner.auth, json!({ "enabled": true, "slug": "kopi" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert!(r.text.contains("\"sender\""), "{}", r.text);
    // Turning a method that mails on fails as well, even with sign-in off.
    let r = app.put(&auth_path(ws), &owner.auth, json!({ "methods": { "password": true } })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert!(r.text.contains("\"sender\""), "{}", r.text);
    let r = app.put(&auth_path(ws), &owner.auth, json!({ "signup": "invite_only" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["sender"]["source"], "none", "what was on may stay on while sign-in is off");

    let secret = "google-secret-value-123";
    let smtp_password = "smtp-password-value-456";
    let full = json!({
        "enabled": true,
        "slug": "kopi",
        "signup": "invite_only",
        "methods": { "google": true, "email_code": true, "password": true },
        "google": { "client_id": "123.apps.googleusercontent.com", "client_secret": secret },
        "sender": {
            "from": "Kopi <login@kopi.example>",
            "smtp_host": "smtp.kopi.example",
            "smtp_port": 587,
            "smtp_username": "login",
            "smtp_password": smtp_password,
        },
    });
    let r = app.put(&auth_path(ws), &owner.auth, full.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(!r.text.contains(secret) && !r.text.contains(smtp_password), "secrets are write-only: {}", r.text);
    let issuer = format!("https://kopi.{AUTH_DOMAIN}");
    assert_eq!(r.body["slug"], "kopi");
    assert_eq!(r.body["issuer"], issuer.as_str());
    assert_eq!(r.body["login_url"], format!("{issuer}/signin").as_str());
    assert_eq!(r.body["signup"], "invite_only");
    assert_eq!(r.body["google"]["has_client_secret"], true);
    assert_eq!(r.body["google"]["redirect_uri"], format!("{issuer}/signin/google/callback").as_str());
    // No node has created the Workspace DB yet: sign-in is preparing, honestly.
    assert_eq!(
        (r.body["state"].as_str(), r.body["state_reason"].as_str()),
        (Some("preparing"), Some("creating_database"))
    );
    // A controller pass finds no database node with room: it says so, still preparing.
    oxarium_backend::db::controller::run_pass(&app.state).await.unwrap();
    let ready = app.get(&auth_path(ws), &owner.auth).await;
    assert_eq!(
        (ready.body["state"].as_str(), ready.body["state_reason"].as_str()),
        (Some("preparing"), Some("unschedulable"))
    );
    // The project carries the workspace's readiness, and everything that
    // needs the Workspace DB answers the same 409 with Retry-After meanwhile.
    let p = app.get(&format!("/v1/projects/{project}/auth"), &owner.auth).await;
    assert_eq!(
        (p.body["state"].as_str(), p.body["state_reason"].as_str()),
        (Some("preparing"), Some("unschedulable")),
        "{}",
        p.text
    );
    for path in [
        format!("/v1/workspaces/{ws}/users"),
        format!("/v1/projects/{project}/users"),
        format!("/v1/workspaces/{ws}/attributes"),
        format!("/v1/projects/{project}/billing"),
    ] {
        let w = app.get(&path, &owner.auth).await;
        w.assert(StatusCode::CONFLICT, "database_not_ready");
        assert_eq!(w.headers.get("retry-after").and_then(|v| v.to_str().ok()), Some("5"), "{path}");
    }
    assert_eq!(r.body["sender"]["source"], "workspace");
    assert_eq!(r.body["sender"]["has_smtp_password"], true);
    let workspace = app.get(&format!("/v1/workspaces/{ws}"), &owner.auth).await;
    assert_eq!(workspace.body["slug"], "kopi", "{}", workspace.text);

    // Sealed at rest: neither secret is stored in clear.
    let sealed: (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT google_secret_sealed, smtp_password_sealed FROM workspace_auth WHERE workspace_id = $1")
            .bind(ws)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    for blob in [&sealed.0, &sealed.1] {
        let text = String::from_utf8_lossy(blob);
        assert!(!text.contains(secret) && !text.contains(smtp_password));
    }

    // Enabling created the Workspace DB and the managed variables of every
    // environment.
    let db = app.get(&format!("/v1/workspaces/{ws}/database"), &owner.auth).await;
    assert_eq!(db.status, StatusCode::OK, "{}", db.text);
    assert!(!db.text.contains("platform"), "the platform role is not a tenant role: {}", db.text);
    let platform: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM database_credentials c JOIN databases d ON d.id = c.database_id \
          WHERE d.workspace_id = $1 AND c.role = 'platform'",
    )
    .bind(ws)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(platform, 1);
    assert_eq!(managed_keys(&app, &owner.auth, production).await, oxarium_vars());
    let staging = app.create_environment(&owner.auth, project, "staging").await;
    assert_eq!(managed_keys(&app, &owner.auth, staging).await, oxarium_vars());
    let (_, other_production) = app.create_project(&owner.auth, ws, "Blog").await;
    assert_eq!(managed_keys(&app, &owner.auth, other_production).await, oxarium_vars());
    // Managed: a member cannot overwrite them.
    app.put(
        &format!("/v1/environments/{production}/variables/OXARIUM_SECRET_KEY"),
        &owner.auth,
        json!({ "value": "x" }),
    )
    .await
    .assert(StatusCode::CONFLICT, "variable_managed");

    // PUT replaces the document: left-out fields return to their defaults,
    // only the write-only secrets stay.
    let r = app
        .put(
            &auth_path(ws),
            &owner.auth,
            json!({
                "enabled": true,
                "methods": { "google": true },
                "google": { "client_id": "123.apps.googleusercontent.com" },
                "sender": { "from": "Kopi <login@kopi.example>", "smtp_host": "smtp.kopi.example", "smtp_port": 465 },
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["signup"], "open");
    assert_eq!(r.body["slug"], "kopi");
    assert_eq!(r.body["methods"], json!({ "google": true, "email_code": true, "password": false, "passkey": false }));
    assert_eq!(r.body["google"]["has_client_secret"], true);
    assert_eq!(r.body["sender"]["has_smtp_password"], true);
    assert_eq!(r.body["sender"]["smtp_port"], 465);
    assert_eq!(r.body["sender"]["smtp_username"], Value::Null);
    // Without a sender object: back to the instance's sender (none here).
    let r = app
        .put(
            &auth_path(ws),
            &owner.auth,
            json!({
                "enabled": true,
                "methods": { "google": true, "email_code": false },
                "google": { "client_id": "123.apps.googleusercontent.com" },
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["sender"]["source"], "none", "Google alone needs no mail");
    assert_eq!(r.body["sender"]["from"], Value::Null);
    let r = app.get(&auth_path(ws), &owner.auth).await;
    assert_eq!(r.body["methods"], json!({ "google": true, "email_code": false, "password": false, "passkey": false }));

    // PUT replaces: without `methods`, `email_code` would be on again, and
    // nothing could mail its codes.
    let r = app.put(&auth_path(ws), &owner.auth, json!({ "enabled": false })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    // Turning sign-in off keeps the issuer's slug and answers `issuer: null`.
    let r = app
        .put(
            &auth_path(ws),
            &owner.auth,
            json!({ "enabled": false, "methods": { "google": true, "email_code": false } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["issuer"], Value::Null);
    assert_eq!(r.body["google"]["has_client_secret"], true);

    let actions = audit_actions(&app, &owner).await;
    assert_eq!(actions.iter().filter(|a| *a == "auth.settings_updated").count(), 5, "{actions:?}");
    let all = app.get(&format!("/v1/workspaces/{ws}/audit"), &owner.auth).await;
    assert!(!all.text.contains(secret) && !all.text.contains(smtp_password));
}

#[tokio::test]
async fn workspace_settings_are_validated() {
    let app = spawn(true).await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let path = auth_path(ws);
    for (body, field) in [
        (json!({ "enabled": true, "methods": { "email_code": false } }), "methods"),
        (json!({ "enabled": true, "methods": { "google": true } }), "google"),
        (json!({ "enabled": true, "methods": { "google": true }, "google": { "client_id": "x" } }), "google"),
        (json!({ "enabled": true, "slug": "Kopi" }), "slug"),
        (json!({ "enabled": true, "slug": "www" }), "slug"),
        (json!({ "enabled": true, "slug": "team-" }), "slug"),
        (json!({ "enabled": true, "signup": "closed" }), "signup"),
        (json!({ "enabled": true, "custom_domain": "login.kopi.example" }), "custom_domain"),
        (
            json!({ "enabled": true, "sender": { "from": "x", "smtp_host": "smtp.x.example", "smtp_port": 587 } }),
            "sender.from",
        ),
        (
            json!({ "enabled": true, "sender": { "from": "a@b.example", "smtp_host": "smtp.x.example", "smtp_port": 25 } }),
            "sender.smtp_port",
        ),
        (
            json!({ "enabled": true, "sender": { "from": "a@b.example", "smtp_host": "10.0.0.1", "smtp_port": 587 } }),
            "sender.smtp_host",
        ),
        (
            json!({ "enabled": true, "google": { "client_id": "x", "client_secret": "s".repeat(201) } }),
            "google.client_secret",
        ),
    ] {
        let r = app.put(&path, &owner.auth, body.clone()).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert!(r.text.contains(&format!("\"{field}\"")), "{body}: {}", r.text);
        assert!(!r.text.contains(&"s".repeat(201)), "no secret in problem documents");
    }
    // Nothing was stored by the refused requests.
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM workspace_auth").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(stored, 0);

    // The instance's sender is enough; another workspace's slug is taken.
    let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Taken" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let r = app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "taken" })).await;
    r.assert(StatusCode::CONFLICT, "name_taken");
    let body = enable(&app, &owner).await;
    assert_eq!(body["sender"]["source"], "instance");
    assert_eq!(body["sender"]["from"], "Oxarium <login@example.test>");

    // The slug may change while there are no users, never afterwards.
    let r = app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi-two" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    sqlx::query("UPDATE workspace_auth SET users_total = 1 WHERE workspace_id = $1")
        .bind(ws)
        .execute(&app.owner_db)
        .await
        .unwrap();
    app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi-three" }))
        .await
        .assert(StatusCode::CONFLICT, "issuer_in_use");
    let r = app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi-two" })).await;
    assert_eq!(r.status, StatusCode::OK, "the same slug is no change: {}", r.text);
}

/// auth.md "Phase B: passkeys": off until somebody switches them on, never the only way in, and only where the sign-in
/// pages have a name that a passkey can be bound to.
#[tokio::test]
async fn passkeys_are_a_method_where_the_pages_have_a_name() {
    let app = spawn(true).await;
    let owner = app.setup_owner().await;
    let path = auth_path(owner.workspace_id);
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    enable(&app, &owner).await;
    let body = |methods: Value| json!({ "enabled": true, "slug": "kopi", "methods": methods });

    let r = app.put(&path, &owner.auth, body(json!({ "email_code": false, "passkey": true }))).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert!(r.text.contains("\"methods\""), "whoever adds a passkey has signed in before: {}", r.text);
    let r = app.put(&path, &owner.auth, body(json!({ "passkey": true }))).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["methods"], json!({ "google": false, "email_code": true, "password": false, "passkey": true }));
    // A client that does not know them yet switches nothing off.
    for body in [body(json!({ "password": true })), json!({ "enabled": true, "slug": "kopi" })] {
        let r = app.put(&path, &owner.auth, body).await;
        assert_eq!(r.body["methods"]["passkey"], true, "{}", r.text);
    }

    let project = format!("/v1/projects/{project}/auth");
    let r = app.get(&project, &owner.auth).await;
    assert_eq!(r.body["methods"]["passkey"], true, "{}", r.text);
    let r = app.patch(&project, &owner.auth, json!({ "disabled_methods": ["passkey"] })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["disabled_methods"], json!(["passkey"]));
    assert_eq!(r.body["methods"]["passkey"], false, "{}", r.text);

    let r = app.put(&path, &owner.auth, body(json!({ "passkey": false }))).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["methods"]["passkey"], false, "{}", r.text);

    // A server without a domain of its own.
    let app = spawn_extra(true, &[("AUTH_DOMAIN", "auth.203-0-113-5.nip.io")]).await;
    let owner = app.setup_owner().await;
    let path = auth_path(owner.workspace_id);
    enable(&app, &owner).await;
    let r = app.put(&path, &owner.auth, body(json!({ "passkey": true }))).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert!(r.text.contains("\"methods.passkey\"") && r.text.contains("needs_domain"), "{}", r.text);
    // It had one when they were switched on.
    sqlx::query("UPDATE workspace_auth SET method_passkey = true WHERE workspace_id = $1")
        .bind(owner.workspace_id)
        .execute(&app.owner_db)
        .await
        .unwrap();
    for r in [app.get(&path, &owner.auth).await, app.put(&path, &owner.auth, body(json!({}))).await] {
        r.assert(StatusCode::OK, "");
        assert_eq!(r.body["methods"]["passkey"], false, "{}", r.text);
    }
}

/// auth.md "The project's API host": the variables of an environment name its own addresses, a
/// preview's its own API address. What is right is not written again, because every variable that
/// is written shows the environment's apps as behind.
#[tokio::test]
async fn an_environment_is_told_its_addresses() {
    let app = spawn(true).await;
    let owner = app.setup_owner().await;
    let path = auth_path(owner.workspace_id);
    let (project, production) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    enable(&app, &owner).await;
    let preview = app.create_environment(&owner.auth, project, "pr-7").await;
    let project_ref = app.get(&format!("/v1/projects/{project}"), &owner.auth).await.body["ref"].clone();
    let project_ref = project_ref.as_str().unwrap();
    let addresses = |label: &str, below: &str, slug: &str| -> BTreeMap<String, String> {
        [
            ("OXARIUM_API_URL", format!("https://{label}.apps.example.test{below}")),
            ("OXARIUM_AUTH_ISSUER", format!("https://{label}.apps.example.test{below}/auth/v1")),
            ("OXARIUM_CLIENT_ID", project_ref.to_owned()),
            ("OXARIUM_PUBLISHABLE_KEY", project_ref.to_owned()),
            ("OXARIUM_SIGN_IN_URL", format!("https://{slug}.{AUTH_DOMAIN}")),
        ]
        .map(|(key, value)| (key.to_owned(), value))
        .into()
    };
    let without_the_key = async |env: Uuid| {
        let (mut vars, count) = told(&app, env).await;
        assert!(vars.remove("OXARIUM_SECRET_KEY").unwrap().starts_with("oxs_"));
        (vars, count)
    };
    let (vars, at_first) = without_the_key(production).await;
    assert_eq!(vars, addresses(project_ref, "", "kopi"));
    assert_eq!(without_the_key(preview).await.0, addresses(project_ref, "/preview/pr-7", "kopi"));

    // Another setting changes no address.
    let r = app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi", "signup": "invite_only" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(told(&app, production).await.1, at_first);
    // Another slug moves the sign-in host, and only that.
    let r = app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi-two" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(without_the_key(production).await, (addresses(project_ref, "", "kopi-two"), at_first + 1));
    assert_eq!(without_the_key(preview).await.0, addresses(project_ref, "/preview/pr-7", "kopi-two"));

    // A project that keeps the API host's name it had elsewhere: its address and its issuer change in each
    // environment, the routers hear of the host, and nobody else gets that name.
    let take = async |project: Uuid, label: &str| {
        oxarium_backend::service::enduser_auth::take_api_label(&app.state, project, label).await.unwrap()
    };
    let routes = async || -> i64 {
        let sql = "SELECT http_routes_generation FROM fleet_state";
        sqlx::query_scalar(sql).fetch_one(&app.owner_db).await.unwrap()
    };
    let label = "abcdefghijklmnopqrst";
    let before = routes().await;
    assert!(take(project, label).await && routes().await > before);
    assert_eq!(without_the_key(production).await, (addresses(label, "", "kopi-two"), at_first + 3));
    assert_eq!(without_the_key(preview).await.0, addresses(label, "/preview/pr-7", "kopi-two"));
    let another = app.create_environment(&owner.auth, project, "pr-8").await;
    assert_eq!(without_the_key(another).await.0, addresses(label, "/preview/pr-8", "kopi-two"));
    let (second, other) = app.create_project(&owner.auth, owner.workspace_id, "Bakery").await;
    let vars = without_the_key(other).await;
    assert!(!take(second, label).await);
    assert_eq!(without_the_key(other).await, vars);
    // Taken again it changes nothing, and two who ask at once get one name between them.
    assert!(take(project, label).await);
    assert_eq!(without_the_key(production).await.1, at_first + 3);
    let wanted = "bbbbbbbbbbbbbbbbbbbb";
    let (one, two) = tokio::join!(take(project, wanted), take(second, wanted));
    assert!(one != two, "{one} {two}");
}

/// sandboxes.md "From an app": a project whose own code may make sandboxes has its address and a secret key in each
/// environment, in a workspace without sign-in too. What else sign-in brings comes with that, and the key stays.
#[tokio::test]
async fn an_app_that_makes_sandboxes_is_told_its_address_without_sign_in() {
    let app = spawn(true).await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (project, production) = app.create_project(&owner.auth, ws, "Shop").await;
    let staging = app.create_environment(&owner.auth, project, "staging").await;
    let (_, elsewhere) = app.create_project(&owner.auth, ws, "Bakery").await;
    let project_ref = app.get(&format!("/v1/projects/{project}"), &owner.auth).await.body["ref"].clone();
    let host = format!("https://{}.apps.example.test", project_ref.as_str().unwrap());
    let switch = async |to: &str| {
        let path = format!("/v1/projects/{project}/deploy-settings");
        app.patch(&path, &owner.auth, json!({ "sandboxes": to })).await.assert(StatusCode::OK, "");
    };
    let two = ["OXARIUM_API_URL", "OXARIUM_SECRET_KEY"];
    let rotate = format!("/v1/environments/{production}/auth/secret-key/rotate");

    switch("off").await;
    switch("people").await;
    assert_eq!(told(&app, production).await.0.len(), 0);
    app.post_empty(&rotate, &owner.auth).await.assert(StatusCode::CONFLICT, "auth_disabled");
    switch("people_and_app").await;
    let (at_first, count) = told(&app, production).await;
    assert_eq!(at_first.keys().collect::<Vec<_>>(), two);
    assert_eq!(at_first["OXARIUM_API_URL"], host);
    assert!(at_first["OXARIUM_SECRET_KEY"].starts_with("oxs_"));
    let (other, _) = told(&app, staging).await;
    assert_eq!(other.keys().collect::<Vec<_>>(), two);
    assert_ne!(other["OXARIUM_SECRET_KEY"], at_first["OXARIUM_SECRET_KEY"]);
    assert_eq!(told(&app, elsewhere).await.0.len(), 0, "another project's is a switch of its own");
    // One that is made later has them too, and the switch gives nothing twice.
    let later = app.create_environment(&owner.auth, project, "later").await;
    assert_eq!(told(&app, later).await.0.keys().collect::<Vec<_>>(), two);
    switch("people").await;
    switch("people_and_app").await;
    assert_eq!(told(&app, production).await, (at_first.clone(), count));

    // The key can be changed, as every one.
    let r = app.post_empty(&rotate, &owner.auth).await;
    r.assert(StatusCode::OK, "");
    let (now, _) = told(&app, production).await;
    assert_eq!(now["OXARIUM_SECRET_KEY"], r.body["secret_key"].as_str().unwrap());
    assert_ne!(now["OXARIUM_SECRET_KEY"], at_first["OXARIUM_SECRET_KEY"]);

    // Its address follows a name that the project had elsewhere, and nothing of sign-in comes with that.
    let label = "abcdefghijklmnopqrst";
    let state = &app.state;
    assert!(oxarium_backend::service::enduser_auth::take_api_label(state, project, label).await.unwrap());
    let (moved, _) = told(&app, production).await;
    assert_eq!(moved.keys().collect::<Vec<_>>(), two);
    assert_eq!(moved["OXARIUM_API_URL"], format!("https://{label}.apps.example.test"));

    // Sign-in brings the others.
    enable(&app, &owner).await;
    assert_eq!(managed_keys(&app, &owner.auth, production).await, oxarium_vars());
    let (all, _) = told(&app, production).await;
    assert_eq!(
        (&all["OXARIUM_API_URL"], &all["OXARIUM_SECRET_KEY"]),
        (&moved["OXARIUM_API_URL"], &now["OXARIUM_SECRET_KEY"])
    );
    assert_eq!(all["OXARIUM_AUTH_ISSUER"], format!("https://{label}.apps.example.test/auth/v1"));
    assert_eq!(
        current_key_hash(&app, production).await,
        oxarium_backend::crypto::sha256(now["OXARIUM_SECRET_KEY"].as_bytes())
    );
}

/// auth.md "Sign-in providers", "Settings": `providers` is a list the PUT replaces; Google's entry is the old
/// fields, secrets are write-only and kept when left out, a list left out keeps the stored one.
#[tokio::test]
async fn workspace_providers_are_a_list_with_write_only_secrets() {
    let app = spawn(true).await;
    let owner = app.setup_owner().await;
    let path = auth_path(owner.workspace_id);
    enable(&app, &owner).await;
    let secret = "github-secret-value-789";
    let list = json!([
        { "key": "google", "enabled": true, "client_id": "123.apps.googleusercontent.com",
          "client_secret": "google-secret-value-123" },
        { "key": "github", "enabled": true, "client_id": "Iv1.abc", "client_secret": secret },
        { "key": "custom-acme", "enabled": false, "name": "Acme", "kind": "oidc", "issuer": "https://id.acme.example",
          "scopes": ["openid", "email"],
          "claims": { "sub": "/sub", "email": "/email", "email_verified": "/email_verified" },
          "email_trust": "verified" },
    ]);
    let r = app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi", "providers": list })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(!r.text.contains(secret) && !r.text.contains("google-secret-value-123"), "write-only: {}", r.text);
    let keys: Vec<&str> = r.body["providers"].as_array().unwrap().iter().map(|p| p["key"].as_str().unwrap()).collect();
    assert_eq!(keys, ["google", "custom-acme", "github"]);
    assert_eq!(r.body["methods"]["google"], true, "the list's google is the old field: {}", r.text);
    let github = &r.body["providers"][2];
    assert_eq!((github["has_client_secret"].clone(), github["enabled"].clone()), (json!(true), json!(true)));
    assert!(github["redirect_uri"].as_str().unwrap().ends_with("/signin/github/callback"), "{github}");
    assert_eq!(r.body["providers"][1]["issuer"], "https://id.acme.example");

    // Left out: the list stays. A secret left out of an entry that stays is kept; an entry left out goes.
    let r = app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi" })).await;
    assert_eq!(r.body["providers"].as_array().map(Vec::len), Some(3), "{}", r.text);
    let shorter =
        json!([{ "key": "google", "enabled": false }, { "key": "github", "enabled": true, "client_id": "Iv1.abc" }]);
    let r = app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi", "providers": shorter })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["providers"].as_array().map(Vec::len), Some(2), "{}", r.text);
    assert_eq!(r.body["providers"][1]["has_client_secret"], true, "{}", r.text);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_providers").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(rows, 1, "custom-acme went with its row");

    // What an app may ask: off by default, for Google too; a row only where it differs, replaced with the list.
    assert_eq!(r.body["providers"][0]["app_tokens"], false, "{}", r.text);
    assert_eq!(r.body["providers"][0]["extra_client_ids"], json!([]));
    let apps = json!([
        { "key": "google", "enabled": false, "extra_client_ids": ["ios.apps.googleusercontent.com"],
          "id_token_without_nonce": true },
        { "key": "github", "enabled": true, "client_id": "Iv1.abc", "app_scopes": ["repo"], "app_tokens": true },
    ]);
    let r = app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi", "providers": apps })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (google, github) = (&r.body["providers"][0], &r.body["providers"][1]);
    assert_eq!(google["extra_client_ids"], json!(["ios.apps.googleusercontent.com"]), "{}", r.text);
    assert_eq!((google["id_token_without_nonce"].clone(), google["app_tokens"].clone()), (json!(true), json!(false)));
    assert_eq!((github["app_scopes"].clone(), github["app_tokens"].clone()), (json!(["repo"]), json!(true)));
    let r = app.get(&path, &owner.auth).await;
    assert_eq!(r.body["providers"][1]["app_scopes"], json!(["repo"]), "{}", r.text);
    let r = app.put(&path, &owner.auth, json!({ "enabled": true, "slug": "kopi", "providers": shorter })).await;
    assert_eq!(r.body["providers"][1]["app_tokens"], false, "{}", r.text);
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_provider_app").fetch_one(&app.owner_db).await.unwrap();
    assert_eq!(rows, 0, "defaults are not stored");

    let many_scopes: Vec<String> = (0..21).map(|i| format!("s{i}")).collect();
    for (list, field) in [
        (json!([{ "key": "discord", "enabled": true, "client_id": "d" }]), "providers[0].client_secret"),
        (json!([{ "key": "apple", "enabled": true, "client_id": "com.kopi" }]), "providers[0].apple"),
        (
            json!([{ "key": "custom-acme", "enabled": false, "name": "Acme", "kind": "oidc",
                  "issuer": "https://id.acme.example", "scopes": ["openid"], "claims": { "sub": "/sub" },
                  "email_trust": "authoritative" }]),
            "providers[0].email_trust",
        ),
        (json!([{ "key": "google", "enabled": false }]), "providers"),
        (json!([{ "key": "github", "enabled": false, "extra_client_ids": ["ios"] }]), "providers[0].extra_client_ids"),
        (
            json!([{ "key": "github", "enabled": false, "id_token_without_nonce": true }]),
            "providers[0].id_token_without_nonce",
        ),
        (json!([{ "key": "github", "enabled": false, "app_scopes": many_scopes }]), "providers[0].app_scopes"),
        (json!([{ "key": "github", "enabled": false, "app_scopes": ["repo user"] }]), "providers[0].app_scopes"),
        (json!([{ "key": "github", "enabled": false, "app_scopes": ["repo", "repo"] }]), "providers[0].app_scopes"),
    ] {
        let body = json!({ "enabled": true, "slug": "kopi", "methods": { "google": true }, "providers": list });
        let r = app.put(&path, &owner.auth, body).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert!(r.text.contains(&format!("\"{field}\"")), "{field}: {}", r.text);
    }
}

/// A service with a runtime in `environment`; `config` is the runtime's settings (e.g. a mount).
async fn runtime(
    app: &TestApp,
    owner: &User,
    project: Uuid,
    environment: Uuid,
    name: &str,
    public: bool,
    config: Value,
) {
    let service = Uuid::now_v7();
    sqlx::query("INSERT INTO services (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, $4, $4)")
        .bind(service)
        .bind(project)
        .bind(owner.workspace_id)
        .bind(name)
        .execute(&app.owner_db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes, public, config) \
         VALUES ($1, $2, $3, $4, 250, 268435456, $5, $6)",
    )
    .bind(Uuid::now_v7())
    .bind(service)
    .bind(environment)
    .bind(project)
    .bind(public)
    .bind(config)
    .execute(&app.owner_db)
    .await
    .unwrap();
}

/// The callback of an API mounted under `/api` of the web service is automatic too (the
/// Vite + Hono template signs in at `/api/auth/callback`).
#[tokio::test]
async fn mounted_services_get_an_automatic_callback() {
    let app = spawn(true).await;
    let owner = app.setup_owner().await;
    enable(&app, &owner).await;
    let (project, production) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    runtime(&app, &owner, project, production, "web", true, json!({ "port": 8080 })).await;
    let mount = json!({ "port": 8080, "mount": { "service": "web", "path": "/api" } });
    runtime(&app, &owner, project, production, "api", false, mount).await;
    let r = app.get(&format!("/v1/projects/{project}/auth"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let uris: Vec<&str> =
        r.body["oidc"]["automatic_redirect_uris"].as_array().unwrap().iter().map(|u| u.as_str().unwrap()).collect();
    assert_eq!(uris.len(), 2, "{uris:?}");
    let web = uris[0].strip_suffix("/auth/callback").unwrap_or_else(|| panic!("{uris:?}"));
    assert!(web.starts_with("https://web-") && web.ends_with(".apps.example.test"), "{uris:?}");
    assert_eq!(uris[1], format!("{web}/api/auth/callback"));
}

#[tokio::test]
async fn permissions() {
    let app = spawn(true).await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (project, production) = app.create_project(&owner.auth, ws, "Shop").await;
    let admin = app.add_member(&owner.auth, ws, "admin@example.com", "admin").await;
    let developer = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    let viewer = app.add_member(&owner.auth, ws, "viewer@example.com", "viewer").await;
    let path = auth_path(ws);

    // Workspace settings: read viewer+, write admin+ and humans only.
    app.put(&path, &developer.auth, json!({ "enabled": true })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = app.put(&path, &admin.auth, json!({ "enabled": true, "slug": "kopi" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = app.get(&path, &viewer.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (_, all) =
        app.create_token(&owner.auth, ws, &["projects:read", "projects:write", "auth:read", "auth:write"], None).await;
    let (_, no_auth) = app.create_token(&owner.auth, ws, &["projects:read", "projects:write"], None).await;
    app.put(&path, &all, json!({ "enabled": true })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = app.get(&path, &all).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    // `auth:read` is never implied.
    app.get(&path, &no_auth).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.get(&format!("/v1/projects/{project}/auth"), &no_auth).await.assert(StatusCode::FORBIDDEN, "forbidden");

    // Project settings: branding developer+ (`auth:write`); where users are
    // sent is a production setting (admin+).
    let project_path = format!("/v1/projects/{project}/auth");
    let r = app.patch(&project_path, &developer.auth, json!({ "branding": { "app_name": "Shop" } })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = app.patch(&project_path, &all, json!({ "branding": { "accent": "#112233" } })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let uris = json!({ "redirect_uris": ["https://shop.example/auth/callback"] });
    app.patch(&project_path, &developer.auth, uris.clone()).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.patch(&project_path, &viewer.auth, json!({ "branding": {} })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = app.patch(&project_path, &admin.auth, uris).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = app.get(&project_path, &viewer.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // Rotating a secret key: admin+, humans only.
    let rotate = format!("/v1/environments/{production}/auth/secret-key/rotate");
    app.post_empty(&rotate, &developer.auth).await.assert(StatusCode::FORBIDDEN, "forbidden");
    app.post_empty(&rotate, &all).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let r = app.post_empty(&rotate, &admin.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
}

#[tokio::test]
async fn project_settings_and_secret_keys() {
    let app = spawn(true).await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let (project, production) = app.create_project(&owner.auth, ws, "Shop").await;
    let path = format!("/v1/projects/{project}/auth");
    let project_ref: String = sqlx::query_scalar("SELECT ref FROM projects WHERE id = $1")
        .bind(project)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();

    // Before sign-in is on: settings can be prepared, no secret key exists.
    let r = app.get(&path, &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["enabled"], false);
    assert_eq!(r.body["oidc"]["issuer"], Value::Null);
    assert_eq!(r.body["oidc"]["client_id"], project_ref.as_str());
    assert_eq!(r.body["branding"]["app_name"], "Shop");
    let rotate = format!("/v1/environments/{production}/auth/secret-key/rotate");
    app.post_empty(&rotate, &owner.auth).await.assert(StatusCode::CONFLICT, "auth_disabled");

    enable(&app, &owner).await;
    let r = app.get(&path, &owner.auth).await;
    assert_eq!(r.body["enabled"], true);
    // Production's issuer, below its API host; the pages stay at the sign-in host.
    assert_eq!(r.body["oidc"]["issuer"], format!("https://{project_ref}.apps.example.test/auth/v1"));
    assert_eq!(r.body["login_url"], format!("https://kopi.{AUTH_DOMAIN}/signin?client_id={project_ref}"));
    assert_eq!(r.body["methods"], json!({ "google": false, "email_code": true, "password": false, "passkey": false }));

    for (body, field) in [
        (json!({ "redirect_uris": ["http://shop.example/cb"] }), "redirect_uris[0]"),
        (json!({ "redirect_uris": ["https://ok.example/cb", "https://*.example/cb"] }), "redirect_uris[1]"),
        (json!({ "redirect_uris": ["javascript:alert(1)"] }), "redirect_uris[0]"),
        (json!({ "post_logout_redirect_uris": ["https://x.example/#a"] }), "post_logout_redirect_uris[0]"),
        (
            json!({ "redirect_uris": (0..21).map(|i| format!("https://a{i}.example/cb")).collect::<Vec<_>>() }),
            "redirect_uris",
        ),
        (json!({ "branding": { "accent": "red" } }), "branding.accent"),
        (json!({ "branding": { "app_name": "x".repeat(61) } }), "branding.app_name"),
        (json!({ "branding": { "logo_url": "http://cdn.example/logo.png" } }), "branding.logo_url"),
        (json!({ "disabled_methods": ["sms"] }), "disabled_methods[0]"),
        (json!({ "disabled_methods": ["github", "custom-"] }), "disabled_methods[1]"),
        (json!({ "disabled_methods": ["custom-Acme"] }), "disabled_methods[0]"),
        // The only method of the workspace cannot be turned off.
        (json!({ "disabled_methods": ["email_code"] }), "disabled_methods"),
        (json!({ "api_auth": { "signup": "maybe" } }), "api_auth.signup"),
        (json!({ "api_auth": { "password_min_length": 6 } }), "api_auth.password_min_length"),
        (json!({ "api_auth": { "email_link": "https://elsewhere.example/confirm" } }), "api_auth.email_link"),
    ] {
        let r = app.patch(&path, &owner.auth, body.clone()).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert!(r.text.contains(&format!("\"{field}\"")), "{body}: {}", r.text);
    }
    let r = app
        .patch(
            &path,
            &owner.auth,
            json!({
                "branding": { "app_name": "Shop!", "accent": "#AABBCC", "logo_url": "https://cdn.example/logo.png" },
                "redirect_uris": ["https://shop.example/auth/callback", "http://localhost:3000/auth/callback",
                                  "https://shop.example/auth/callback"],
                "post_logout_redirect_uris": ["https://shop.example/"],
                "disabled_methods": ["google"],
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        r.body["oidc"]["redirect_uris"],
        json!(["https://shop.example/auth/callback", "http://localhost:3000/auth/callback"])
    );
    assert_eq!(r.body["oidc"]["post_logout_redirect_uris"], json!(["https://shop.example/"]));
    assert_eq!(r.body["branding"]["accent"], "#aabbcc");
    assert_eq!(r.body["disabled_methods"], json!(["google"]));
    // PATCH: what is left out stays; `null` clears a URL.
    let r = app.patch(&path, &owner.auth, json!({ "branding": { "logo_url": null } })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["branding"]["logo_url"], Value::Null);
    assert_eq!(r.body["branding"]["app_name"], "Shop!");
    assert_eq!(r.body["oidc"]["redirect_uris"].as_array().unwrap().len(), 2);
    assert_eq!(r.body["users"], json!({ "total": 0, "new_7d": 0, "active_7d": 0, "banned": 0 }));

    // The API host's settings: GoTrue's defaults but the length; the mailed links' address is a redirect URI.
    assert_eq!(
        r.body["api_auth"],
        json!({ "signup": null, "confirm_email": true, "anonymous": false, "manual_linking": false,
                "secure_password_change": false, "password_min_length": 10, "email_link": null,
                "passkeys": { "enabled": false, "rp_id": null, "rp_ids": [] } })
    );
    let link = "https://shop.example/auth/callback";
    let set =
        json!({ "api_auth": { "signup": "closed", "anonymous": true, "password_min_length": 12, "email_link": link } });
    let r = app.patch(&path, &owner.auth, set).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["api_auth"]["signup"], "closed");
    assert_eq!(r.body["api_auth"]["anonymous"], true);
    assert_eq!(r.body["api_auth"]["password_min_length"], 12);
    assert_eq!(r.body["api_auth"]["email_link"], link);
    let r = app.patch(&path, &owner.auth, json!({ "redirect_uris": ["http://localhost:3000/auth/callback"] })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert!(r.text.contains("email_link_removed"), "{}", r.text);
    let r = app.patch(&path, &owner.auth, json!({ "api_auth": { "signup": null, "email_link": null } })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["api_auth"]["signup"], Value::Null);

    // Rotation: a new key, the old one valid for 24 h more.
    let before = current_key_hash(&app, production).await;
    let r = app.post_empty(&rotate, &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let key = r.body["secret_key"].as_str().unwrap().to_owned();
    assert!(oxarium_backend::crypto::looks_like_secret_key(&key), "{key}");
    let until = time::OffsetDateTime::parse(
        r.body["previous_valid_until"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let hours = (until - time::OffsetDateTime::now_utc()).whole_minutes();
    assert!((23 * 60..=24 * 60).contains(&hours), "{hours} minutes");
    let after = current_key_hash(&app, production).await;
    assert_ne!(before, after);
    assert_eq!(after, oxarium_backend::crypto::sha256(key.as_bytes()).to_vec(), "stored hashed");
    let old_until: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT expires_at FROM auth_secret_keys WHERE key_hash = $1")
            .bind(&before)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert!(old_until.is_some());
    let actions = audit_actions(&app, &owner).await;
    assert!(actions.iter().any(|a| a == "auth.secret_key_rotated"), "{actions:?}");
    let audit = app.get(&format!("/v1/workspaces/{ws}/audit"), &owner.auth).await;
    assert!(!audit.text.contains(&key), "the key is never in the audit log");
}

/// A request to the auth runtime (the second listener) for `host`.
async fn runtime_get(app: &TestApp, host: &str, path: &str) -> (StatusCode, http::HeaderMap, Value) {
    use tower::ServiceExt;
    let router = oxarium_backend::enduser::runtime::router(app.state.clone());
    let req =
        http::Request::builder().uri(path).header(http::header::HOST, host).body(axum::body::Body::empty()).unwrap();
    let res = router.oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
    (status, headers, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn thumbprint_kid(jwk: &Value) -> String {
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap()
    );
    data_encoding::HEXLOWER.encode(&oxarium_backend::crypto::sha256(canonical.as_bytes()))[..16].to_owned()
}

/// auth.md "Keys": a project's public keys are at its address while the workspace's sign-in is on, and at no other
/// host. How they change: `tests/project_keys.rs`.
#[tokio::test]
async fn the_public_keys_are_at_the_projects_address() {
    const KEYS: &str = "/auth/v1/.well-known/jwks.json";
    let app = spawn(true).await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let project_ref = app.get(&format!("/v1/projects/{project}"), &owner.auth).await.body["ref"].clone();
    let project_ref = project_ref.as_str().unwrap();
    let host = format!("{project_ref}.apps.example.test");
    let unknown = async |host: &str| {
        let (status, headers, body) = runtime_get(&app, host, KEYS).await;
        assert_eq!((status, &body["code"]), (StatusCode::NOT_FOUND, &json!("not_found")), "{host}");
        assert_eq!(headers[http::header::CONTENT_SECURITY_POLICY], oxarium_backend::enduser::runtime::CSP);
    };
    unknown(&host).await;
    enable(&app, &owner).await;
    // For a few seconds a replica remembers that it did not know the host.
    app.state.enduser.api_hosts.remove(&project_ref.to_owned());
    let (deeper, sign_in) = (format!("x.{host}"), format!("kopi.{AUTH_DOMAIN}"));
    for host in ["apps.example.test", "zzzzzzzzzz.apps.example.test", &deeper, AUTH_DOMAIN, &sign_in] {
        unknown(host).await;
    }
    let (status, headers, body) = runtime_get(&app, &format!("{}:8081", host.to_uppercase()), KEYS).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers[http::header::CACHE_CONTROL], "public, max-age=600");
    assert!(headers[http::header::CONTENT_SECURITY_POLICY].to_str().unwrap().contains("frame-ancestors 'none'"));
    assert_eq!(headers[http::header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    let keys = body["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1, "{body}");
    for (name, value) in [("kty", "EC"), ("crv", "P-256"), ("alg", "ES256"), ("use", "sig")] {
        assert_eq!(keys[0][name], value, "{body}");
    }
    assert!(keys[0].get("d").is_none(), "no private member: {body}");
    assert_eq!(keys[0]["kid"].as_str().unwrap(), thumbprint_kid(&keys[0]));

    app.put(&auth_path(owner.workspace_id), &owner.auth, json!({ "enabled": false })).await.ok();
    let (status, _, body) = runtime_get(&app, &host, KEYS).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "sign-in is off again: {body}");
}

#[tokio::test]
async fn sender_domain_records_are_checked() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    let dns = common::web::FakeWeb::start().await;
    let records: Arc<Mutex<HashMap<String, Vec<&'static str>>>> = Arc::default();
    let failing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let (records, failing) = (records.clone(), failing.clone());
        dns.on(move |seen| {
            if failing.load(std::sync::atomic::Ordering::Relaxed) {
                return common::web::Answer::json(200, json!({ "Status": 2 }));
            }
            assert_eq!(seen.param("type").as_deref(), Some("TXT"));
            let name = seen.param("name").unwrap_or_default();
            let answers: Vec<Value> = records
                .lock()
                .unwrap()
                .get(&name)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|data| json!({ "name": name, "type": 16, "TTL": 60, "data": format!("\"{data}\"") }))
                .collect();
            common::web::Answer::json(200, json!({ "Status": 0, "Answer": answers }))
        });
    }
    let resolver = format!("http://{}/dns-query", dns.host);
    let app = spawn_extra(true, &[("DNS_RESOLVER_URL", &resolver), ("OUTBOUND_ALLOW_HOSTS", &dns.host)]).await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let path = format!("/v1/workspaces/{ws}/auth/sender/dns");

    // The instance's sender: SPF in place (other TXT records ignored), no DMARC.
    records.lock().unwrap().insert(
        "example.test".to_owned(),
        vec!["google-site-verification=abc", "v=spf1 include:_spf.example.test ~all"],
    );
    let r = app.get(&path, &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["domain"], "example.test");
    assert_eq!(r.body["spf"]["status"], "ok");
    assert_eq!(r.body["spf"]["records"], json!(["v=spf1 include:_spf.example.test ~all"]));
    assert_eq!(r.body["dmarc"]["name"], "_dmarc.example.test");
    assert_eq!(r.body["dmarc"]["status"], "missing");

    // The workspace's own sender: two SPF records are an error; DMARC with its policy.
    let r = app
        .put(
            &auth_path(ws),
            &owner.auth,
            json!({ "sender": { "from": "Kopi <login@Kopi.example>", "smtp_host": "smtp.kopi.example", "smtp_port": 587 } }),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    // Seven SPF records (and one `v=spf10`, not SPF): invalid, and at most 5 returned (S2, S3).
    records.lock().unwrap().insert(
        "kopi.example".to_owned(),
        vec!["v=spf1 -all", "v=spf1 mx -all", "v=spf1 a", "v=spf1 b", "v=spf1 c", "v=spf1 d", "v=spf1 e", "v=spf10 x"],
    );
    records
        .lock()
        .unwrap()
        .insert("_dmarc.kopi.example".to_owned(), vec!["v=DMARC1; p=Reject; rua=mailto:d@kopi.example"]);
    let r = app.get(&path, &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body["domain"], "kopi.example");
    assert_eq!(r.body["spf"]["status"], "invalid");
    assert_eq!(r.body["spf"]["records"].as_array().unwrap().len(), 5);
    assert!(!r.text.contains("spf10"), "{}", r.text);
    assert_eq!(r.body["dmarc"]["status"], "ok");
    assert_eq!(r.body["dmarc"]["policy"], "reject");

    // The resolver fails: unknown, not missing.
    failing.store(true, std::sync::atomic::Ordering::Relaxed);
    let r = app.get(&path, &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!((&r.body["spf"]["status"], &r.body["dmarc"]["status"]), (&json!("unknown"), &json!("unknown")));

    // Another workspace's member cannot ask (S4).
    let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Other" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let other_ws = r.id_at("/id");
    let outsider = app.add_member(&owner.auth, other_ws, "dns-outsider@example.test", "admin").await;
    let r = app.get(&path, &outsider.auth).await;
    r.assert(StatusCode::NOT_FOUND, "not_found");

    // Per workspace: 10 checks (4 used above), then 429 with Retry-After (S1).
    let mut limited = false;
    for _ in 0..8 {
        let r = app.get(&path, &owner.auth).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            assert!(r.headers.contains_key("retry-after"));
            limited = true;
            break;
        }
    }
    assert!(limited, "the check is limited per workspace");
}
