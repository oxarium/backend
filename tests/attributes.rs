//! Attribute definitions through the control-plane API (auth.md "User
//! attributes", AT-01–AT-04): define in both scopes, the rules and the
//! default, names unique where a project sees them, the session size limit,
//! the lists, what may change, values written against a definition, and
//! deletion with every value.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::stack::Stack;
use http::StatusCode;
use serde_json::json;

#[tokio::test]
async fn attributes_are_defined_listed_changed_used_and_deleted() {
    let stack = Stack::start().await;
    let (app, auth) = (&stack.app, &stack.owner.auth);
    let ws = stack.owner.workspace_id;
    let (project, _) = app.create_project(auth, ws, "ReIntrview").await;

    // The stack turned sign-in on (the Workspace DB holds the definitions).
    let r = app
        .post(
            &format!("/v1/workspaces/{ws}/attributes"),
            auth,
            json!({ "name": "plan", "type": "enum", "include_in_session": true, "default": "free",
                    "validation": { "options": ["free", "pro"] } }),
        )
        .await;
    r.assert(StatusCode::CREATED, "");
    let plan = r.body["id"].as_str().unwrap().to_owned();
    assert_eq!(r.body["scope"], "workspace");
    assert_eq!(r.body["project_id"], serde_json::Value::Null);
    assert_eq!(r.body["default"], "free");
    assert_eq!(r.body["writable_by"], "backend");

    let r = app
        .post(
            &format!("/v1/projects/{project}/attributes"),
            auth,
            json!({ "name": "theme", "type": "string", "writable_by": "user",
                    "validation": { "max_length": 20, "pattern": "^[a-z]+$" } }),
        )
        .await;
    r.assert(StatusCode::CREATED, "");
    let theme = r.body["id"].as_str().unwrap().to_owned();
    assert_eq!(r.body["project_id"], project.to_string());

    // A project sees the workspace's names: no second `plan` in it.
    let r = app
        .post(&format!("/v1/projects/{project}/attributes"), auth, json!({ "name": "plan", "type": "boolean" }))
        .await;
    r.assert(StatusCode::CONFLICT, "name_taken");
    // Rules, the default, the name and the type are checked.
    let bad = [
        (json!({ "name": "Bad", "type": "string" }), "name"),
        (json!({ "name": "x", "type": "text" }), "type"),
        (json!({ "name": "x", "type": "string", "validation": { "pattern": "(" } }), "validation.pattern"),
        (json!({ "name": "x", "type": "enum", "default": "gold", "validation": { "options": ["free"] } }), "default"),
        (json!({ "name": "x", "type": "number", "validation": { "min": 3, "max": 1 } }), "validation.min"),
        (json!({ "name": "x", "type": "boolean", "validation": { "options": ["a"] } }), "validation.options"),
    ];
    for (body, field) in bad {
        let r = app.post(&format!("/v1/projects/{project}/attributes"), auth, body).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(r.body["errors"][0]["field"], field, "{}", r.text);
    }
    // An unbounded string could not fit in the session's 2 KiB.
    let r = app
        .post(
            &format!("/v1/projects/{project}/attributes"),
            auth,
            json!({ "name": "bio", "type": "string", "include_in_session": true }),
        )
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "session_attributes_too_large");

    let r = app.get(&format!("/v1/projects/{project}/attributes"), auth).await;
    r.assert(StatusCode::OK, "");
    let names: Vec<&str> = r.body["data"].as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["plan", "theme"]);
    let r = app.get(&format!("/v1/workspaces/{ws}/attributes"), auth).await;
    assert_eq!(r.body["data"].as_array().unwrap().len(), 1);

    // What may change changes; the rest is fixed.
    let r = app
        .patch(&format!("/v1/attributes/{theme}"), auth, json!({ "include_in_session": true, "default": "light" }))
        .await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["include_in_session"], true);
    assert_eq!(r.body["default"], "light");
    assert_eq!(r.body["validation"]["max_length"], 20);
    let r = app.patch(&format!("/v1/attributes/{theme}"), auth, json!({ "default": "Dark" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.patch(&format!("/v1/attributes/{theme}"), auth, json!({ "type": "number" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.patch(&format!("/v1/attributes/{}", uuid::Uuid::now_v7()), auth, json!({ "default": null })).await;
    r.assert(StatusCode::NOT_FOUND, "not_found");

    // A defined attribute takes values, checked against it.
    let user = stack.user("ana@example.test").await;
    let path = format!("/v1/workspaces/{ws}/users/{user}/attributes?project_id={project}");
    let r = app.patch(&path, auth, json!({ "plan": "pro", "theme": "dark" })).await;
    r.assert(StatusCode::OK, "");
    let r = app.patch(&path, auth, json!({ "plan": "gold" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(stack.scalar("SELECT count(*) FROM auth.user_attributes").await, 2);

    // Deleting needs the name typed back, and takes the values with it.
    let r = app.delete_json(&format!("/v1/attributes/{plan}"), auth, json!({ "confirm_name": "plans" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.delete_json(&format!("/v1/attributes/{plan}"), auth, json!({ "confirm_name": "plan" })).await;
    r.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(stack.scalar("SELECT count(*) FROM auth.user_attributes").await, 1);
    let r = app.patch(&format!("/v1/attributes/{plan}"), auth, json!({ "default": null })).await;
    r.assert(StatusCode::NOT_FOUND, "not_found");
    // The name is free again.
    let r = app
        .post(&format!("/v1/projects/{project}/attributes"), auth, json!({ "name": "plan", "type": "boolean" }))
        .await;
    r.assert(StatusCode::CREATED, "");

    let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action LIKE 'attribute.%'")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(audited, 5, "3 created, 1 updated, 1 deleted");
    stack.teardown().await;
}
