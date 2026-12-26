//! What the server holds of JSON that people have stored, once it reads it again: an account's metadata while the account
//! is changed, and the events that wait in a workspace's outbox. A value that is short as text may take a hundred times
//! as much memory once it is parsed.
//!
//! The memory is that of the process, not our own counts: a measured test runs again in a process of its own ([`alone`]),
//! with the server's allocator set as its unit has it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;

use axum::body::Body;
use common::stack::{Stack, api_host};
use futures_util::future::join_all;
use http::{Method, Request, StatusCode};
use oxarium_backend::enduser::relay::relay_workspace;
use oxarium_backend::enduser::runtime;
use oxarium_backend::http::extract::PeerAddr;
use serde_json::{Value, json};
use tower::ServiceExt;
use two_projects::site;
use uuid::Uuid;

/// The server's allocator (`main.rs`): what it keeps for itself counts too.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Set in the process that a measured test has for itself.
const ALONE: &str = "OXARIUM_TEST_ALONE";
/// Calls at the same time, and events that wait.
const MANY: usize = 200;

/// Whether this is the process that `test` has for itself. If not, it runs there to its end.
fn alone(test: &str) -> bool {
    if std::env::var_os(ALONE).is_some() {
        return true;
    }
    let ended = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(ALONE, "yes")
        .env("MIMALLOC_PURGE_DELAY", "0")
        .status()
        .unwrap();
    assert!(ended.success(), "{test} has failed in its own process, see above");
    false
}

/// A number of this process's status.
fn kib(name: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(name)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// What `work` comes to, and the KiB that the process had more meanwhile, at the most.
async fn measured<T>(what: &str, work: impl Future<Output = T>) -> (T, u64) {
    // The peak counts from here.
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let before = kib("VmRSS:");
    let done = work.await;
    let most = kib("VmHWM:").saturating_sub(before);
    // Not through `print!`: the harness shows that of a red test only.
    std::io::stderr().write_all(format!("{what}: {most} KiB at the most\n").as_bytes()).unwrap();
    (done, most)
}

/// JSON of about so many bytes that takes the most memory once it is parsed: almost 700 bytes for each seven.
fn worst(bytes: usize) -> String {
    format!("[{}0]", r#"{"":0},"#.repeat((bytes - 3) / 7))
}

/// Many `updateUser` at once for one account that has stored as much as it may.
#[tokio::test]
async fn an_account_is_changed_in_little_memory() {
    if !alone("an_account_is_changed_in_little_memory") {
        return;
    }
    let site = site().await;
    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let bearer = format!("Bearer {}", r.body["access_token"].as_str().unwrap());
    let router = runtime::router(site.stack.app.state.clone());
    let put = |data: String| {
        let mut request = Request::builder()
            .method(Method::PUT)
            .uri("/auth/v1/user")
            .header("host", api_host(&site.a))
            .header("apikey", &site.a)
            .header("authorization", &bearer)
            .header("content-type", "application/json")
            .body(Body::from(format!(r#"{{"data":{data}}}"#)))
            .unwrap();
        request.extensions_mut().insert(PeerAddr("203.0.113.7:40000".parse().unwrap()));
        let answer = router.clone().oneshot(request);
        // What was answered goes at once, as it does once it is sent.
        async { answer.await.unwrap().status() }
    };
    // Almost as much as an account may store.
    assert_eq!(put(format!(r#"{{"x":{}}}"#, worst(16 * 1024 - 64))).await, StatusCode::OK);
    let calls = join_all((0..MANY).map(|n| put(format!(r#"{{"n":{n}}}"#))));
    let (answers, most) = measured("changes of an account at the same time", calls).await;
    let mut counts = BTreeMap::new();
    answers.iter().for_each(|status| *counts.entry(status.as_u16()).or_insert(0) += 1);
    // One after the other writes; who finds the metadata changed twice is asked to try again.
    assert!(counts.contains_key(&200) && counts.keys().all(|status| [200, 409, 503].contains(status)), "{counts:?}");
    assert!(most <= 48 << 10, "{most} KiB for {MANY} calls: {counts:?}");
    let user = site.get_user(&site.a, "", bearer.trim_start_matches("Bearer ")).await;
    assert_eq!(user.body["user_metadata"]["x"].to_string(), worst(16 * 1024 - 64), "what no call named stays");
    assert!(user.body["user_metadata"]["n"].is_u64(), "{}", user.text);
    site.stack.teardown().await;
}

/// Puts so many events of `project` into the workspace's outbox, each of a user who is `user` (JSON).
async fn wait(stack: &Stack, project: Uuid, many: usize, user: &str) {
    let mut admin = stack.admin().await;
    sqlx::query(
        "INSERT INTO auth_private.outbox (id, type, project_id, user_id, payload, created_at) \
         SELECT gen_random_uuid(), 'user.updated', $1, gen_random_uuid(), \
                jsonb_build_object('subject', 'ana@example.test', 'data', jsonb_build_object('user', $2::text::jsonb)), \
                clock_timestamp() \
           FROM generate_series(1, $3::bigint)",
    )
    .bind(project)
    .bind(user)
    .bind(many as i64)
    .execute(&mut admin)
    .await
    .unwrap();
}

/// The production environment of `project`, with an endpoint for its events.
async fn hooked(stack: &Stack, project: Uuid) {
    let production = "SELECT id FROM environments WHERE project_id = $1 AND kind = 'production'";
    let production = sqlx::query_scalar(production).bind(project).fetch_one(&stack.app.db).await.unwrap();
    stack.hook(production, "https://hooks.example.test/x").await;
}

async fn bodies(stack: &Stack) -> Vec<String> {
    sqlx::query_scalar("SELECT body FROM webhook_events ORDER BY created_at, id")
        .fetch_all(&stack.app.db)
        .await
        .unwrap()
}

/// Many events of users who have stored the worst in an attribute: whoever holds them all parsed at once has a hundred
/// times what they are, and after a restart the same rows again.
#[tokio::test]
async fn waiting_events_are_moved_in_little_memory() {
    if !alone("waiting_events_are_moved_in_little_memory") {
        return;
    }
    let site = site().await;
    hooked(&site.stack, site.a_id).await;
    let user = format!(r#"{{"id":"u1","attributes":{{"n":1.50,"x":{}}}}}"#, worst(8 * 1024));
    relay_workspace(&site.stack.app.state, site.stack.owner.workspace_id).await.unwrap();
    wait(&site.stack, site.a_id, MANY, &user).await;
    let (moved, most) =
        measured("events moved", relay_workspace(&site.stack.app.state, site.stack.owner.workspace_id)).await;
    // More than one batch, and nothing is left.
    assert_eq!(moved.unwrap(), MANY);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.outbox").await, 0);
    assert!(most <= 24 << 10, "{most} KiB for {MANY} events");
    let bodies = bodies(&site.stack).await;
    assert_eq!(bodies.len(), MANY);
    // What the user stored is sent as it is.
    assert!(bodies[0].contains(&format!(r#""x":{}"#, worst(8 * 1024))) && bodies[0].contains(r#""n":1.50"#));
    let event: Value = serde_json::from_str(&bodies[0]).unwrap();
    assert_eq!((&event["type"], &event["data"]["user"]["id"]), (&json!("user.updated"), &json!("u1")));
    site.stack.teardown().await;
}

/// An event that is too long for a body is left out; those behind it are sent.
#[tokio::test]
async fn an_event_that_is_too_long_holds_up_no_other() {
    let site = site().await;
    hooked(&site.stack, site.a_id).await;
    let (state, workspace) = (&site.stack.app.state, site.stack.owner.workspace_id);
    relay_workspace(state, workspace).await.unwrap();
    // Longer than a body, and longer than what is read at all.
    for long in [66_000, 200_000] {
        wait(&site.stack, site.a_id, 1, &json!({ "id": "long", "name": "x".repeat(long) }).to_string()).await;
    }
    wait(&site.stack, site.a_id, 1, r#"{"id":"u1"}"#).await;
    assert_eq!(relay_workspace(state, workspace).await.unwrap(), 3);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.outbox").await, 0);
    let bodies = bodies(&site.stack).await;
    assert!(bodies.len() == 1 && bodies[0].contains(r#""data":{"user":{"id":"u1"}}"#), "{} bodies", bodies.len());
    site.stack.teardown().await;
}
