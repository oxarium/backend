//! Previews have a Workspace DB login of their own (database.md): `project_<ref>_preview`, sent to
//! the node only as `preview_verifier` beside its project; previews get it in
//! `WORKSPACE_DATABASE_URL`, production keeps the project's role; it gets a new password on demand,
//! when the last preview goes, and the first time for previews that held production's password.

mod common;

use common::TestApp;
use common::stack::Stack;
use http::StatusCode;
use serde_json::Value;
use uuid::Uuid;

const KEY: &str = "WORKSPACE_DATABASE_URL";

async fn variable(app: &TestApp, environment_id: Uuid) -> String {
    let (key_id, blob): (String, Vec<u8>) =
        sqlx::query_as("SELECT value_key_id, value_sealed FROM variables WHERE environment_id = $1 AND key = $2")
            .bind(environment_id)
            .bind(KEY)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    let plain = app
        .state
        .keyring
        .open(&key_id, &blob, oxarium_backend::crypto::Aad::Variable { environment_id, key: KEY })
        .unwrap();
    String::from_utf8(plain).unwrap()
}

/// `postgres://<login>.<ref>:<password>@…` → (login, password).
fn login_of(url: &str) -> (String, String) {
    let rest = url.strip_prefix("postgres://").unwrap();
    let (user, rest) = rest.split_once(':').unwrap();
    let (password, _) = rest.split_once('@').unwrap();
    (user.split_once('.').unwrap().0.to_owned(), password.to_owned())
}

/// `database.credentials_rotated` of the project: (actor type, role, cause), oldest first.
async fn rotations(app: &TestApp, project: Uuid) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT actor_type, metadata->>'role', metadata->>'cause' FROM audit_events \
          WHERE action = 'database.credentials_rotated' AND project_id = $1 ORDER BY id",
    )
    .bind(project)
    .fetch_all(&app.owner_db)
    .await
    .unwrap()
}

fn event(actor: &str, role: &str, cause: &str) -> (String, String, String) {
    (actor.to_owned(), role.to_owned(), cause.to_owned())
}

/// The project's entry in the Workspace DB's spec.
async fn spec_entry(stack: &Stack, role: &str) -> Value {
    stack.pass().await;
    let desired = stack.db_node.desired(0, 0).await.body;
    let spec = desired["instances"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["kind"] == "postgres" && i["spec"]["kind"] == "workspace")
        .map(|i| i["spec"].clone())
        .expect("the Workspace DB's spec");
    let projects = spec["workspace"]["projects"].as_array().unwrap();
    assert!(projects.iter().all(|p| !p["role"].as_str().unwrap().ends_with("_preview")), "{projects:?}");
    projects.iter().find(|p| p["role"] == role).cloned().expect("the project's entry")
}

#[tokio::test]
async fn previews_read_with_a_login_of_their_own() {
    let stack = Stack::start().await;
    let app = &stack.app;
    let owner = &stack.owner.auth;
    let (project, prod) = app.create_project(owner, stack.owner.workspace_id, "shop").await;
    let role: String =
        sqlx::query_scalar("SELECT role FROM database_credentials WHERE project_id = $1 AND role !~ '_preview$'")
            .bind(project)
            .fetch_one(&app.db)
            .await
            .unwrap();
    let preview_role = format!("{role}_preview");
    let production = variable(app, prod).await;
    assert_eq!(login_of(&production).0, role);
    assert!(spec_entry(&stack, &role).await.get("preview_verifier").is_none(), "no preview yet");

    // The first preview: a login of its own; production keeps its password.
    let preview = app.create_environment(owner, project, "pr-1").await;
    let (login, password) = login_of(&variable(app, preview).await);
    assert_eq!(login, preview_role);
    assert_ne!(password, login_of(&production).1);
    assert_eq!(variable(app, prod).await, production);
    let entry = spec_entry(&stack, &role).await;
    let first_verifier = entry["preview_verifier"].as_str().expect("preview_verifier").to_owned();
    assert_ne!(entry["verifier"], entry["preview_verifier"]);

    // A second preview gets the same login.
    let second = app.create_environment(owner, project, "pr-2").await;
    assert_eq!(login_of(&variable(app, second).await), (preview_role.clone(), password.clone()));

    // On demand (humans, admin+): previews get a new password, production does not.
    let path = format!("/v1/projects/{project}/workspace-database/rotate-preview");
    let (_, token) = app.create_token(owner, stack.owner.workspace_id, &["databases:write"], None).await;
    app.post_empty(&path, &token).await.assert(StatusCode::FORBIDDEN, "");
    app.post_empty(&path, owner).await.assert(StatusCode::NO_CONTENT, "");
    let (_, rotated) = login_of(&variable(app, preview).await);
    assert_ne!(rotated, password);
    assert_eq!(login_of(&variable(app, second).await).1, rotated);
    assert_eq!(variable(app, prod).await, production);
    let rotated_verifier = spec_entry(&stack, &role).await["preview_verifier"].as_str().unwrap().to_owned();
    assert_ne!(rotated_verifier, first_verifier);

    // The last preview goes: a password nobody holds.
    for env in [preview, second] {
        app.delete(&format!("/v1/environments/{env}"), owner).await.assert(StatusCode::NO_CONTENT, "");
    }
    let after = spec_entry(&stack, &role).await;
    assert_ne!(after["preview_verifier"].as_str().unwrap(), rotated_verifier);
    assert_eq!(variable(app, prod).await, production);
    // Each way is audited, in its own transaction, the platform's as `system`.
    assert_eq!(
        rotations(app, project).await,
        [
            event("system", "preview", "first_preview"),
            event("account", "preview", "requested"),
            event("system", "preview", "last_preview_deleted"),
        ]
    );

    stack.teardown().await;
}

/// Previews from before previews had their own login held production's password: they get the
/// preview login, and production a new password.
#[tokio::test]
async fn earlier_previews_get_the_login_and_production_a_new_password() {
    let stack = Stack::start().await;
    let app = &stack.app;
    let owner = &stack.owner.auth;
    let (project, prod) = app.create_project(owner, stack.owner.workspace_id, "shop").await;
    let preview = app.create_environment(owner, project, "pr-1").await;
    let role: String =
        sqlx::query_scalar("SELECT role FROM database_credentials WHERE project_id = $1 AND role !~ '_preview$'")
            .bind(project)
            .fetch_one(&app.db)
            .await
            .unwrap();
    // As before: no preview login.
    sqlx::query("DELETE FROM database_credentials WHERE project_id = $1 AND role ~ '_preview$'")
        .bind(project)
        .execute(&app.db)
        .await
        .unwrap();
    let production = variable(app, prod).await;

    oxarium_backend::service::databases::preview_logins_tick(&app.state).await;
    let (login, _) = login_of(&variable(app, preview).await);
    assert_eq!(login, format!("{role}_preview"));
    let now = variable(app, prod).await;
    assert_eq!(login_of(&now).0, role);
    assert_ne!(login_of(&now).1, login_of(&production).1, "production's password was readable by the previews");
    assert!(spec_entry(&stack, &role).await["preview_verifier"].is_string());
    // Once: the next tick finds nothing to do.
    oxarium_backend::service::databases::preview_logins_tick(&app.state).await;
    assert_eq!(variable(app, prod).await, now);
    let events = rotations(app, project).await;
    assert_eq!(
        events[events.len() - 2..],
        [event("system", "preview", "previews_moved"), event("system", "project", "previews_held_its_password")]
    );

    stack.teardown().await;
}

/// An agent that predates `preview_verifier` would refuse the whole spec: until the Workspace DB's
/// node knows it, previews read with the project's role as before and the spec has no such field;
/// once it does, maintenance gives them their own login.
#[tokio::test]
async fn an_older_agent_gets_no_preview_login_until_it_knows_one() {
    let stack = Stack::start().await;
    let app = &stack.app;
    let owner = &stack.owner.auth;
    let (project, prod) = app.create_project(owner, stack.owner.workspace_id, "shop").await;
    sqlx::query("UPDATE nodes SET agent_version = '0.2.0'").execute(&app.db).await.unwrap();
    let preview = app.create_environment(owner, project, "pr-1").await;
    let production = variable(app, prod).await;
    assert_eq!(variable(app, preview).await, production, "as before: production's login");
    let made: i64 =
        sqlx::query_scalar("SELECT count(*) FROM database_credentials WHERE project_id = $1 AND role ~ '_preview$'")
            .bind(project)
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(made, 0);
    let path = format!("/v1/projects/{project}/workspace-database/rotate-preview");
    app.post_empty(&path, owner).await.assert(StatusCode::CONFLICT, "conflict");
    oxarium_backend::service::databases::preview_logins_tick(&app.state).await;
    assert_eq!(variable(app, preview).await, production, "maintenance waits for the agent");

    sqlx::query("UPDATE nodes SET agent_version = '0.3.0'").execute(&app.db).await.unwrap();
    oxarium_backend::service::databases::preview_logins_tick(&app.state).await;
    let role = login_of(&production).0;
    assert_eq!(login_of(&variable(app, preview).await).0, format!("{role}_preview"));
    assert_ne!(login_of(&variable(app, prod).await).1, login_of(&production).1);
    stack.teardown().await;
}

/// Whether every stored spec of the Workspace DB carries a `preview_verifier`.
async fn stored(stack: &Stack) -> bool {
    let specs: Vec<Value> = sqlx::query_scalar("SELECT spec FROM instances WHERE database_id = $1")
        .bind(stack.db_id)
        .fetch_all(&stack.app.db)
        .await
        .unwrap();
    assert!(!specs.is_empty());
    specs
        .iter()
        .all(|s| s["workspace"]["projects"].as_array().unwrap().iter().any(|p| p["preview_verifier"].is_string()))
}

/// A login that exists while its node's agent does not know it yet (its first instance landed on
/// an older node): after the agent's update, maintenance builds the spec again with it.
#[tokio::test]
async fn an_agent_update_brings_the_preview_login_into_the_spec() {
    let stack = Stack::start().await;
    let app = &stack.app;
    let owner = &stack.owner.auth;
    let (project, _) = app.create_project(owner, stack.owner.workspace_id, "shop").await;
    app.create_environment(owner, project, "pr-1").await;
    oxarium_backend::db::controller::respec_learned(&app.state).await;
    assert!(stored(&stack).await, "the agent knows the field");

    sqlx::query("UPDATE nodes SET agent_version = '0.2.0'").execute(&app.db).await.unwrap();
    oxarium_backend::db::controller::respec_learned(&app.state).await;
    assert!(!stored(&stack).await, "an older agent would refuse the whole spec");
    oxarium_backend::db::controller::respec_learned(&app.state).await;
    assert!(!stored(&stack).await);

    sqlx::query("UPDATE nodes SET agent_version = '0.3.0'").execute(&app.db).await.unwrap();
    oxarium_backend::db::controller::respec_learned(&app.state).await;
    assert!(stored(&stack).await, "built again once the agent knows the field");
    let behind: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nodes WHERE specs_built_for IS DISTINCT FROM agent_version")
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(behind, 0);
    stack.teardown().await;
}
