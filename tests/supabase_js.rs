//! `supabase-js` compatibility (auth.md "`supabase-js` compatibility"): the
//! real `@supabase/supabase-js` client, pinned in `tests/supabase-js`, signs
//! in with a password, a PKCE magic link, an email code and an implicit
//! magic link against the sign-in host, refreshes, reads the user and signs
//! out. Only its URL and key differ from a Supabase app.
//!
//! The sign-in host is served on a loopback port; a layer gives every
//! request the workspace's `Host`, and `/__test/mail` hands the script the
//! captured mail. Needs `node` and `npm ci --ignore-scripts` in
//! `tests/supabase-js`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use axum::Router;
use axum::extract::{RawQuery, Request, State};
use axum::routing::get;
use common::stack::{HOST, Stack};
use http::{HeaderValue, StatusCode};
use oxarium_backend::http::extract::PeerAddr;
use oxarium_backend::state::AppState;
use serde_json::{Value, json};

const CALLBACK: &str = "https://app.example.test/auth/callback";
const PASSWORD: &str = "a long and unusual pass";

/// The code and the magic link of the last captured mail to `?to=`.
async fn last_mail(State(state): State<AppState>, RawQuery(query): RawQuery) -> axum::Json<Value> {
    let to: String = url::form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .find(|(k, _)| k == "to")
        .map(|(_, v)| v.to_lowercase())
        .unwrap_or_default();
    let mail = state.mailer.captured().into_iter().rev().find(|m| m.to == to);
    let Some(mail) = mail else { return axum::Json(json!({})) };
    let code = mail.text.lines().map(str::trim).find(|l| l.len() == 6 && l.bytes().all(|b| b.is_ascii_digit()));
    let link = mail.text.split_whitespace().find(|w| w.starts_with("https://") && w.contains("token="));
    axum::Json(json!({ "code": code, "link": link }))
}

/// Serves the sign-in host on a loopback port; its URL.
async fn serve(state: AppState) -> String {
    let peer: SocketAddr = "203.0.113.7:40000".parse().unwrap();
    let app = Router::new()
        .route("/__test/mail", get(last_mail).with_state(state.clone()))
        .merge(oxarium_backend::enduser::runtime::router(state))
        .layer(axum::middleware::map_request(move |mut req: Request| async move {
            req.headers_mut().insert(http::header::HOST, HeaderValue::from_static(HOST));
            req.extensions_mut().insert(PeerAddr(peer));
            req
        }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

#[tokio::test]
async fn supabase_js_signs_in_refreshes_and_signs_out() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/supabase-js");
    assert!(
        dir.join("node_modules/@supabase/supabase-js").exists(),
        "run `npm ci --ignore-scripts` in {} first",
        dir.display()
    );
    let stack = Stack::start_with(|vars| {
        vars.insert("MAIL_CAPTURE".into(), "on".into());
    })
    .await;
    let ws = stack.owner.workspace_id;
    let r = stack
        .app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &stack.owner.auth,
            json!({ "enabled": true, "slug": "biome", "methods": { "email_code": true, "password": true } }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let (project, _) = stack.app.create_project(&stack.owner.auth, ws, "ReIntrview").await;
    let r = stack
        .app
        .patch(&format!("/v1/projects/{project}/auth"), &stack.owner.auth, json!({ "redirect_uris": [CALLBACK] }))
        .await;
    r.assert(StatusCode::OK, "");
    let key = r.body["oidc"]["client_id"].as_str().unwrap().to_owned();

    // A user with a password, as the Supabase import leaves them.
    let email_pw = "ana@example.test";
    let user = stack.user(email_pw).await;
    let hash = stack.app.state.passwords.hash(PASSWORD.to_owned()).await.unwrap();
    let mut admin = stack.admin().await;
    sqlx::query("INSERT INTO auth_private.passwords (user_id, hash) VALUES ($1, $2)")
        .bind(user)
        .bind(hash)
        .execute(&mut admin)
        .await
        .unwrap();

    let url = serve(stack.app.state.clone()).await;
    // node runs on a blocking thread, so the server keeps answering it.
    let mut command = std::process::Command::new("node");
    command
        .arg("run.mjs")
        .current_dir(&dir)
        .env("SB_URL", &url)
        .env("SB_KEY", &key)
        .env("CALLBACK", CALLBACK)
        .env("PASSWORD", PASSWORD)
        .env("EMAIL_PW", email_pw)
        .env("EMAIL_LINK", "budi@example.test")
        .env("EMAIL_CODE", "citra@example.test")
        .env("EMAIL_IMPLICIT", "dewi@example.test");
    let run = tokio::task::spawn_blocking(move || command.output());
    let out = tokio::time::timeout(Duration::from_secs(120), run)
        .await
        .expect("node finished")
        .expect("joined")
        .expect("node ran");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "supabase-js failed:\n{stderr}\n{stdout}");
    let report: Value = serde_json::from_str(stdout.lines().last().unwrap_or("")).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["steps"].as_array().unwrap().len(), 25, "{report}");

    // Three users were created by their links and codes; all four consented
    // to the project (each announced once); the password and code sessions
    // were signed out, the two link sessions remain.
    assert_eq!(stack.scalar("SELECT count(*) FROM auth.users").await, 4);
    assert_eq!(stack.scalar(&format!("SELECT count(*) FROM auth.consents WHERE project_id = '{project}'")).await, 4);
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.outbox WHERE type = 'user.created'").await, 4);
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.sessions").await, 2);
    assert_eq!(
        stack
            .scalar(&format!(
                "SELECT count(*) FROM auth_private.sessions WHERE user_id = '{user}' OR user_id = \
                   (SELECT id FROM auth.users WHERE email = 'citra@example.test')"
            ))
            .await,
        0
    );
    // Every code was used once and no password failure counts against Ana
    // beyond the one wrong attempt.
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.codes WHERE consumed_at IS NULL").await, 0);
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.attempts WHERE kind = 'password_user'").await, 1);
    stack.teardown().await;
}
