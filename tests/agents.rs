//! Agent documents (AG-06): `/llms.txt` and `/llms-full.txt` without a
//! sign-in, `doc_url` on every problem, and a project's `agents.md` built
//! from its state with variable names but never their values.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use common::Auth;
use common::stack::Stack;
use http::{Request, StatusCode};
use serde_json::json;

#[tokio::test]
async fn agent_documents_are_served_and_name_no_secret() {
    let stack = Stack::start().await;
    let (app, auth) = (&stack.app, &stack.owner.auth);
    let ws = stack.owner.workspace_id;

    // The platform documents: public, plain text, the full one gzip when asked.
    let r = app.get("/llms.txt", &Auth::None).await;
    r.assert(StatusCode::OK, "");
    assert!(r.headers["content-type"].to_str().unwrap().starts_with("text/plain"));
    assert!(r.text.contains("/llms-full.txt"));
    let r = app.get("/llms-full.txt", &Auth::None).await;
    r.assert(StatusCode::OK, "");
    assert!(r.text.contains("### insufficient_balance") && r.text.contains("`oxa deploy`"));
    // What an agent needs to get an app up: the file by its real name, and what waits for a person.
    assert!(r.text.contains("[services.web]") && r.text.contains("`oxarium.toml`") && !r.text.contains("oxa.toml"));
    assert!(r.text.contains("- `deployment.release`"));
    let req = Request::get("/llms-full.txt").header("accept-encoding", "gzip, br").body(Body::empty()).unwrap();
    let gz = app.send(req).await;
    assert_eq!(gz.headers["content-encoding"], "gzip");
    assert!(gz.headers["content-length"].to_str().unwrap().parse::<usize>().unwrap() < r.text.len() / 2);

    // Every problem points to the section about its code.
    let r = app.get("/v1/projects/00000000-0000-0000-0000-000000000000", auth).await;
    r.assert(StatusCode::NOT_FOUND, "not_found");
    assert!(r.body["doc_url"].as_str().unwrap().ends_with("/llms-full.txt#not_found"), "{}", r.text);

    // A project's agents.md.
    let (project, production) = app.create_project(auth, ws, "Kelas Rint").await;
    let secret = "s3cr3t-value-never-shown";
    app.put(&format!("/v1/environments/{production}/variables/STRIPE_KEY"), auth, json!({ "value": secret }))
        .await
        .assert(StatusCode::OK, "");
    app.post(&format!("/v1/projects/{project}/attributes"), auth, json!({ "name": "theme", "type": "string" }))
        .await
        .assert(StatusCode::CREATED, "");
    let r = app.get(&format!("/v1/projects/{project}/agents.md"), auth).await;
    r.assert(StatusCode::OK, "");
    assert!(r.headers["content-type"].to_str().unwrap().starts_with("text/markdown"));
    let md = &r.text;
    assert!(md.starts_with("<!-- oxarium:begin") && md.trim_end().ends_with("<!-- oxarium:end -->"), "{md}");
    assert!(md.contains("# Kelas Rint on Oxarium"), "{md}");
    assert!(md.contains("- `STRIPE_KEY`"), "{md}");
    assert!(!md.contains(secret), "a value leaked");
    assert!(md.contains("## Sign-in for end users") && md.contains("`theme` (string)"), "{md}");
    assert!(md.contains("`deployment.release`") && md.contains("`migration.cutover`"), "{md}");
    assert!(md.contains("None in this environment"), "no database yet: {md}");
    assert!(md.contains("from `oxarium.toml`"), "no service yet: {md}");

    // A token with only projects:read: the document, without the variables.
    let (_, token) = app.create_token(auth, ws, &["projects:read"], None).await;
    let r = app.get(&format!("/v1/projects/{project}/agents.md"), &token).await;
    r.assert(StatusCode::OK, "");
    assert!(!r.text.contains("## Variables") && !r.text.contains("STRIPE_KEY"), "{}", r.text);

    // Another environment by id; an unknown one, a malformed one.
    let preview = app.create_environment(auth, project, "staging").await;
    let r = app.get(&format!("/v1/projects/{project}/agents.md?environment_id={preview}"), auth).await;
    r.assert(StatusCode::OK, "");
    assert!(r.text.contains("environment `staging`") && !r.text.contains("STRIPE_KEY"), "{}", r.text);
    let r = app
        .get(&format!("/v1/projects/{project}/agents.md?environment_id=00000000-0000-0000-0000-000000000000"), auth)
        .await;
    r.assert(StatusCode::NOT_FOUND, "not_found");
    let r = app.get(&format!("/v1/projects/{project}/agents.md?environment_id=nope"), auth).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
}
