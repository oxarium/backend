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
use sqlx::Connection;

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

/// docs/auth-parity.md rule 8: a shared attribute lists the projects that may write it. Left out at create: none;
/// a `PATCH` replaces the list; another workspace's project or a project-scope `writers` is refused; a deleted
/// project leaves every list. The migration that brought the list gives every shared attribute that existed every
/// project of the workspace. Writing with keys and users' tokens: `signin.rs`
/// `a_shared_attribute_is_written_only_by_the_projects_it_names`.
#[tokio::test]
async fn shared_attributes_name_their_writers() {
    let stack = Stack::start().await;
    let (app, auth) = (&stack.app, &stack.owner.auth);
    let ws = stack.owner.workspace_id;
    let (shop, _) = app.create_project(auth, ws, "Shop").await;
    let (blog, _) = app.create_project(auth, ws, "Blog").await;
    let attributes = format!("/v1/workspaces/{ws}/attributes");

    let r = app.post(&attributes, auth, json!({ "name": "plan", "type": "string" })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["writers"], json!([]), "none when left out");
    let plan = r.body["id"].as_str().unwrap().to_owned();
    let r = app.post(&attributes, auth, json!({ "name": "tier", "type": "string", "writers": [shop, blog] })).await;
    r.assert(StatusCode::CREATED, "");
    let mut both = [shop.to_string(), blog.to_string()];
    both.sort();
    assert_eq!(r.body["writers"], json!(both));
    let r = app.patch(&format!("/v1/attributes/{plan}"), auth, json!({ "writers": [shop] })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["writers"], json!([shop]));
    // Another field changed keeps the list.
    let r = app.patch(&format!("/v1/attributes/{plan}"), auth, json!({ "writable_by": "user" })).await;
    assert_eq!(r.body["writers"], json!([shop]), "{}", r.text);

    let bad = [
        (json!({ "writers": [uuid::Uuid::now_v7()] }), "writers"),
        (json!({ "writers": ["nope"] }), "writers[0]"),
        (json!({ "writers": [shop, shop] }), "writers"),
        (json!({ "writers": "all" }), "writers"),
    ];
    for (body, field) in bad {
        let r = app.patch(&format!("/v1/attributes/{plan}"), auth, body).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        assert_eq!(r.body["errors"][0]["field"], field, "{}", r.text);
    }
    let r = app
        .post(
            &format!("/v1/projects/{shop}/attributes"),
            auth,
            json!({ "name": "theme", "type": "string",
                                                                       "writers": [blog] }),
        )
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r =
        app.post(&format!("/v1/projects/{shop}/attributes"), auth, json!({ "name": "theme", "type": "string" })).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["writers"], serde_json::Value::Null, "a project's own: no list");

    // The migration: what existed gets every project, beside what it named.
    let mut admin = stack.admin().await;
    sqlx::query("UPDATE auth.attributes SET writers = '{}' WHERE id = $1::uuid")
        .bind(&plan)
        .execute(&mut admin)
        .await
        .unwrap();
    let production: Vec<(uuid::Uuid, uuid::Uuid)> = sqlx::query_as(
        "SELECT project_id, id FROM environments WHERE workspace_id = $1 AND kind = 'production' ORDER BY 1",
    )
    .bind(ws)
    .fetch_all(&app.db)
    .await
    .unwrap();
    let migration = oxarium_backend::db::migrations::MIGRATIONS
        .iter()
        .find(|m| m.name == oxarium_backend::enduser::schema::WRITERS)
        .unwrap();
    let sql = oxarium_backend::db::migrations::render(migration, None, Some(&production)).unwrap();
    // The test's Workspace DB has no `oxarium_system` role: the update alone, as the superuser.
    let sql = sql.replace("SET LOCAL ROLE oxarium_system;", "").replace("RESET ROLE;", "");
    for _ in 0..2 {
        // Run twice: the second changes nothing.
        let mut tx = admin.begin().await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone())).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    let r = app.get(&attributes, auth).await;
    let listed = |name: &str| r.body["data"].as_array().unwrap().iter().find(|a| a["name"] == name).unwrap().clone();
    assert_eq!(listed("plan")["writers"], json!(both), "{}", r.text);
    assert_eq!(listed("tier")["writers"], json!(both), "{}", r.text);

    // A deleted project leaves every list.
    let r = app.delete_json(&format!("/v1/projects/{blog}"), auth, json!({ "confirm_name": "Blog" })).await;
    r.assert(StatusCode::NO_CONTENT, "");
    let state = &app.state;
    while !oxarium_backend::enduser::project_end::run_one(state, ws, blog, 100).await.unwrap() {}
    let r = app.get(&attributes, auth).await;
    assert!(!r.text.contains(&blog.to_string()), "{}", r.text);
    assert!(r.text.contains(&shop.to_string()), "{}", r.text);
    admin.close().await.ok();
    stack.teardown().await;
}
