//! Auth conformance with GoTrue:
//! `tests/conformance/run.mjs` drives the project's API host with supabase-js, the
//! same script that `tests/conformance/gotrue.sh` runs against a throwaway
//! GoTrue v2.200.0. The recording of ours is compared with the committed
//! GoTrue recording, call by call (status, error code, JSON shape). A
//! difference fails the test unless `known-differences.json` lists it with
//! its reason.
//!
//! Ignored by default: it needs `node` and `npm ci --ignore-scripts` in
//! `tests/conformance`. CI runs it in its own job with `--ignored`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use common::sign_in_host::serve;
use common::stack::Stack;
use http::StatusCode;
use serde_json::json;

const CALLBACK: &str = "https://app.example.test/auth/callback";
const PASSWORD: &str = "a long and unusual pass";
const EMAIL_PW: &str = "ana@example.test";
const EMAIL_CODE: &str = "citra@example.test";

/// Runs node in `dir` on a blocking thread, so the server keeps answering it.
async fn node(dir: &Path, args: &[&str], envs: Vec<(&'static str, String)>) -> std::process::Output {
    let mut command = Command::new("node");
    command.args(args).current_dir(dir).envs(envs);
    let run = tokio::task::spawn_blocking(move || command.output());
    tokio::time::timeout(Duration::from_secs(240), run)
        .await
        .expect("node finished")
        .expect("joined")
        .expect("node ran")
}

#[tokio::test]
#[ignore = "needs node and npm ci in tests/conformance; CI runs it in its own job"]
async fn supabase_js_calls_answer_as_gotrue_does() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/conformance");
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
    stack
        .app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &stack.owner.auth,
            json!({ "enabled": true, "slug": "kopi", "methods": { "email_code": true, "password": true } }),
        )
        .await
        .assert(StatusCode::OK, "");
    let (project, production) = stack.app.create_project(&stack.owner.auth, ws, "Conformance").await;
    let r = stack
        .app
        .patch(&format!("/v1/projects/{project}/auth"), &stack.owner.auth, json!({ "redirect_uris": [CALLBACK] }))
        .await;
    r.assert(StatusCode::OK, "");
    let client_id = r.body["oidc"]["client_id"].as_str().unwrap().to_owned();
    let r =
        stack.app.post_empty(&format!("/v1/environments/{production}/auth/secret-key/rotate"), &stack.owner.auth).await;
    r.assert(StatusCode::OK, "");
    let secret_key = r.body["secret_key"].as_str().unwrap().to_owned();

    // The confirmed password user that gotrue.sh creates with the admin API.
    let user = stack.user(EMAIL_PW).await;
    let hash = stack.app.state.passwords.hash(PASSWORD.to_owned()).await.unwrap();
    let mut admin = stack.admin().await;
    sqlx::query("INSERT INTO auth_private.passwords (user_id, hash) VALUES ($1, $2)")
        .bind(user)
        .bind(hash)
        .execute(&mut admin)
        .await
        .unwrap();

    // The confirmed user without a password, for the email code.
    stack.user(EMAIL_CODE).await;

    let url = serve(stack.app.state.clone(), &common::stack::api_host(&client_id)).await;
    let ours = std::env::temp_dir().join(format!("oxarium-conformance-{}.json", std::process::id()));
    let out = node(
        &dir,
        &["run.mjs"],
        vec![
            ("TARGET", "oxarium".to_owned()),
            ("SB_URL", url.clone()),
            ("SB_KEY", client_id),
            ("SERVICE_KEY", secret_key),
            ("MAIL_URL", format!("{url}/__test/mail")),
            ("CALLBACK", CALLBACK.to_owned()),
            ("PASSWORD", PASSWORD.to_owned()),
            ("EMAIL_PW", EMAIL_PW.to_owned()),
            ("EMAIL_CODE", EMAIL_CODE.to_owned()),
            ("OUT", ours.display().to_string()),
        ],
    )
    .await;
    assert!(out.status.success(), "recording failed:\n{}", String::from_utf8_lossy(&out.stderr));

    // Kept for CI's artefact: CONFORMANCE_OUT names where the recording goes.
    if let Ok(keep) = std::env::var("CONFORMANCE_OUT") {
        std::fs::copy(&ours, keep).unwrap();
    }
    // CONFORMANCE_BASELINE: a fresh GoTrue recording (CI); else the committed one.
    let baseline = std::env::var("CONFORMANCE_BASELINE").unwrap_or_else(|_| "gotrue-v2.200.0.json".to_owned());
    let ours_path = ours.display().to_string();
    let out = node(&dir, &["run.mjs", "--compare", &baseline, &ours_path, "known-differences.json"], vec![]).await;
    std::fs::remove_file(&ours).ok();
    stack.teardown().await;
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "differences that are not in known-differences.json:\n{report}");
}
