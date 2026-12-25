//! Whether each Workspace DB answers, and since when (`src/reach.rs`): found out without anybody
//! signing in, written down when it changes, and said by the sign-in settings, the installation
//! page and the status page.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::stack::Stack;
use http::StatusCode;
use oxarium_backend::enduser::relay;
use oxarium_backend::{reach, status};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::Instant;

/// What is written down of the stack's Workspace DB: why it does not answer (nothing: it does), and
/// since when that is so.
async fn noted(stack: &Stack) -> Option<(Option<String>, OffsetDateTime)> {
    sqlx::query_as("SELECT reason, since FROM database_reach WHERE database_id = $1")
        .bind(stack.db_id)
        .fetch_optional(&stack.app.db)
        .await
        .unwrap()
}

/// Waits until that says `reason`; since when.
async fn until(stack: &Stack, reason: Option<&str>) -> OffsetDateTime {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let now = noted(stack).await;
        match &now {
            Some((why, since)) if why.as_deref() == reason => return *since,
            _ if Instant::now() > end => panic!("wanted {reason:?}, it says {now:?}"),
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

/// One sweep of the outbox relay, which goes to every awake Workspace DB with sign-in.
async fn sweep(stack: &Stack, reason: Option<&str>) -> OffsetDateTime {
    let (stop, stopped) = watch::channel(false);
    let task = relay::spawn(&stack.app.state, stopped);
    let since = until(stack, reason).await;
    stop.send(true).unwrap();
    task.await.unwrap();
    since
}

/// `UPDATE {what}` in the control plane's database, as time or another part of it would.
async fn set(stack: &Stack, what: &str) {
    sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE {what}"))).execute(&stack.app.db).await.unwrap();
}

/// From now on the router answers the platform so (nothing: it serves). The open connections end,
/// and this side has seen it.
async fn refuse(stack: &Stack, sqlstate: Option<&'static str>) {
    stack.router.refuse(sqlstate);
    tokio::time::sleep(Duration::from_millis(200)).await;
}

/// The last try was long ago: tried again.
async fn again(stack: &Stack) {
    set(stack, "database_reach SET checked_at = now() - interval '1 minute'").await;
    reach::again(&stack.app.state).await;
}

async fn settings(stack: &Stack) -> Value {
    let path = format!("/v1/workspaces/{}/auth", stack.owner.workspace_id);
    let r = stack.app.get(&path, &stack.owner.auth).await;
    r.assert(StatusCode::OK, "");
    r.body
}

fn at(v: &Value) -> OffsetDateTime {
    OffsetDateTime::parse(v.as_str().unwrap(), &time::format_description::well_known::Rfc3339).unwrap()
}

/// The fault that a restored server had: its database router did not know the platform's role, so
/// nobody signed in, and every page said that all was well.
#[tokio::test]
async fn sign_in_that_does_not_work_is_known_and_said() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let viewer = app.add_member(&owner.auth, owner.workspace_id, "viewer@example.test", "viewer").await;
    let installation = async || {
        let r = app.get("/v1/instance/sign-in", &owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body
    };
    let reading = async || {
        let mut conn = app.db.acquire().await.unwrap();
        status::check(&mut conn, "auth").await.unwrap()
    };

    // Requests that get their connection write nothing.
    for _ in 0..3 {
        app.state.wsdb.acquire(&app.state, &stack.db_ref).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(noted(&stack).await, None, "nobody has said a word yet");

    // It answers: known after a sweep, and nothing to say.
    sweep(&stack, None).await;
    assert_eq!(settings(&stack).await["unavailable"], Value::Null);
    assert_eq!(installation().await, json!({ "workspaces": 1, "unavailable": [] }));
    assert_eq!(reading().await, "operational");
    status::check_all(&app.state).await.unwrap();

    // The router refuses the platform's role. The next sweep finds it out; nobody signed in.
    refuse(&stack, Some("28000")).await;
    let since = sweep(&stack, Some("refused")).await;
    let said = settings(&stack).await;
    assert_eq!((&said["state"], &said["unavailable"]["reason"]), (&json!("ready"), &json!("refused")), "{said}");
    assert_eq!(at(&said["unavailable"]["since"]), since);
    let page = installation().await;
    assert_eq!((&page["workspaces"], page["unavailable"].as_array().unwrap().len()), (&json!(1), 1), "{page}");
    let named = &page["unavailable"][0];
    assert_eq!((&named["workspace_id"], &named["workspace_name"]), (&json!(owner.workspace_id), &json!("Acme")));
    assert_eq!((&named["reason"], at(&named["since"])), (&json!("refused"), since));
    app.get("/v1/instance/sign-in", &viewer.auth).await.assert(StatusCode::NOT_FOUND, "not_found");

    // The public page says it after two readings, and since when, and names nobody.
    assert_eq!(reading().await, "outage", "the one workspace there is");
    assert!(!status::check_all(&app.state).await.unwrap(), "one reading is not enough");
    assert!(status::check_all(&app.state).await.unwrap());
    let doc = status::document(&app.state).await.unwrap();
    let component = |name: &str| doc["components"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();
    assert_eq!(component("auth")["status"], "outage", "{doc}");
    assert!(at(&component("auth")["since"]) >= since);
    assert_eq!(component("api")["since"], Value::Null);
    let (text, workspace) = (doc.to_string(), owner.workspace_id.to_string());
    for private in [workspace.as_str(), "Acme", stack.db_ref.as_str()] {
        assert!(!text.contains(private), "the public page holds {private}");
    }

    // Still silent, for whatever reason: since when stays.
    refuse(&stack, Some("57P03")).await;
    again(&stack).await;
    assert_eq!(noted(&stack).await.unwrap().1, since);

    // Asleep meanwhile: it is tried all the same, for only a try that works says that it is over.
    set(&stack, "instances SET state = 'sleeping' WHERE id IN (SELECT instance_id FROM databases)").await;
    refuse(&stack, None).await;
    let before = stack.router.connections.load(Ordering::SeqCst);
    reach::again(&app.state).await;
    assert_eq!(stack.router.connections.load(Ordering::SeqCst), before, "tried a moment ago");
    again(&stack).await;
    assert!(until(&stack, None).await > since);
    assert_eq!(settings(&stack).await["unavailable"], Value::Null);
    assert_eq!(installation().await["unavailable"], json!([]));
    assert_eq!(reading().await, "operational");
    stack.teardown().await;
}

/// This process's own connections all in use say nothing about the database.
#[tokio::test]
async fn a_full_pool_is_not_a_silent_database() {
    let stack = Stack::start_with(|env| {
        env.insert("WORKSPACE_DB_POOL_SIZE".to_owned(), "1".to_owned());
    })
    .await;
    let state = &stack.app.state;
    let held = state.wsdb.acquire(state, &stack.db_ref).await.unwrap();
    let Err(refused) = state.wsdb.acquire(state, &stack.db_ref).await else { panic!("a pool of one gave two") };
    assert!(refused.to_string().contains("no connection of this workspace"), "{refused}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(noted(&stack).await, None);
    drop(held);
    stack.teardown().await;
}
