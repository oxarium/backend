//! `supabase-js` compatibility (auth.md "`supabase-js` compatibility"): the
//! real `@supabase/supabase-js` client, pinned in `tests/supabase-js`, signs
//! in with a password, a PKCE magic link, an email code and an implicit
//! magic link against the project's API host, refreshes, reads the user and signs
//! out. Only its URL and key differ from a Supabase app.
//!
//! The API host is served on a loopback port (`common::sign_in_host`),
//! and `/__test/mail` hands the script the captured mail. Needs `node` and `npm ci --ignore-scripts` in
//! `tests/supabase-js`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::time::Duration;

use common::sign_in_host::serve;
use common::stack::Stack;
use http::StatusCode;
use serde_json::{Value, json};

const CALLBACK: &str = "https://app.example.test/auth/callback";
const PASSWORD: &str = "a long and unusual pass";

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
            json!({ "enabled": true, "slug": "kopi", "methods": { "email_code": true, "password": true } }),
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

    let url = serve(stack.app.state.clone(), Some(&common::stack::api_host(&key))).await;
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
