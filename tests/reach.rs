//! Whether each Workspace DB answers, and since when (`src/reach.rs`): found out without anybody
//! signing in, written down when it changes, and said by the sign-in settings, the installation
//! page, the status page and an alert. One that hangs keeps neither the relay, which finds it out,
//! nor the minute pass.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::OWNER_EMAIL;
use common::router::pg_role;
use common::stack::Stack;
use http::StatusCode;
use oxarium_backend::alerts::{self, Audience};
use oxarium_backend::enduser::relay;
use oxarium_backend::webhooks::outbox::BATCH;
use oxarium_backend::{jobs, reach, status};
use serde_json::{Value, json};
use sqlx::Connection;
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::time::Instant;
use two_projects::captured_logs;
use uuid::Uuid;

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

/// This process forgets what it wrote, as it does of a database without connections: the next
/// change is written at once.
async fn forget(stack: &Stack) {
    let state = &stack.app.state;
    assert!(state.wsdb.acquire(state, &stack.db_ref).await.is_err(), "nothing is left to go back to the pool");
    state.wsdb.prune();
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

/// One message when nobody could sign in for 5 minutes, one when somebody can again; none because
/// the database is being moved or restored, and then the time starts anew.
#[tokio::test]
async fn an_alert_says_since_when_end_users_cannot_sign_in() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let fired = async || {
        let changes = alerts::pass(&app.state).await.unwrap();
        changes.iter().map(|c| c.fired).collect::<Vec<bool>>()
    };
    let alert = async || -> (String, String, OffsetDateTime) {
        sqlx::query_as("SELECT status, summary, started_at FROM alerts WHERE rule = 'sign_in_unavailable'")
            .fetch_one(&app.db)
            .await
            .unwrap()
    };
    const MOVED: &str = "databases SET op = 'move', op_started_at = now(), status = 'moving' WHERE kind = 'workspace'";
    const QUEUED: &str =
        "databases SET maintenance = '{\"kind\": \"move\", \"reason\": \"node_lost\"}' WHERE kind = 'workspace'";
    const BACK: &str = "databases SET op = NULL, op_started_at = NULL, status = 'ready', maintenance = NULL \
                        WHERE kind = 'workspace'";
    let rules = app.get(&format!("/v1/workspaces/{}/alert-rules", owner.workspace_id), &owner.auth).await;
    let rule = rules.body["data"].as_array().unwrap().iter().find(|r| r["rule"] == "sign_in_unavailable").unwrap();
    assert_eq!((&rule["enabled"], &rule["locked"]), (&json!(true), &json!(false)));

    refuse(&stack, Some("57P03")).await;
    sweep(&stack, Some("database")).await;
    set(&stack, "database_reach SET since = now() - interval '4 minutes'").await;
    assert!(fired().await.is_empty(), "4 minutes");

    // Moved meanwhile, or in the queue of a server that was lost: not meant, whatever the time says; and
    // it is forgotten.
    for away in [MOVED, QUEUED] {
        set(&stack, "database_reach SET since = now() - interval '6 minutes'").await;
        set(&stack, away).await;
        assert!(fired().await.is_empty(), "{away}");
        assert_eq!(settings(&stack).await["unavailable"], Value::Null, "{away}");
        again(&stack).await;
        assert_eq!(noted(&stack).await, None, "{away}");
        set(&stack, BACK).await;

        // It does not answer afterwards either: the time starts anew.
        forget(&stack).await;
        let since = sweep(&stack, Some("database")).await;
        assert!(OffsetDateTime::now_utc() - since < time::Duration::minutes(1));
    }
    set(&stack, "database_reach SET since = now() - interval '6 minutes'").await;
    let since = noted(&stack).await.unwrap().1;
    assert_eq!(fired().await, [true]);
    let (state, summary, started_at) = alert().await;
    assert_eq!((state.as_str(), started_at), ("firing", since), "since it does not answer, not since the pass");
    assert_eq!(summary, "End users of Acme cannot sign in: its database does not answer");
    assert!(fired().await.is_empty(), "one message");

    // Somebody restores it: nobody can sign in yet, so that is not over.
    set(&stack, MOVED).await;
    again(&stack).await;
    assert!(fired().await.is_empty(), "nothing is over");
    let (state, summary, _) = alert().await;
    assert_eq!((state.as_str(), summary.ends_with("its database is being restored or moved")), ("firing", true));
    set(&stack, BACK).await;
    assert!(fired().await.is_empty(), "back, and nobody has reached it");

    refuse(&stack, None).await;
    sweep(&stack, None).await;
    assert_eq!(fired().await, [false]);
    assert_eq!(alert().await.0, "resolved");
    stack.teardown().await;
}

/// A database that failed fires two rules. Everybody hears of the fault once, by the rule that
/// fires first and that their channel wants, and the console shows both.
#[tokio::test]
async fn one_fault_is_one_message() {
    let stack = Stack::start_with(|env| {
        env.insert("MAIL_CAPTURE".to_owned(), "on".to_owned());
    })
    .await;
    let (app, ws) = (&stack.app, stack.owner.workspace_id);
    // The owner hears of everything, two others of one rule each.
    for channel in [
        json!({ "type": "email" }),
        json!({ "type": "email", "addresses": ["sign-in@example.test"], "rules": ["sign_in_unavailable"] }),
        json!({ "type": "email", "addresses": ["databases@example.test"], "rules": ["database_failed"] }),
    ] {
        let r = app.post(&format!("/v1/workspaces/{ws}/alert-channels"), &stack.owner.auth, channel).await;
        r.assert(StatusCode::CREATED, "");
    }
    set(&stack, "alert_channel_addresses SET confirmed_at = now()").await;
    set(&stack, "alert_channels SET status = 'active'").await;
    // One pass, and who got which message by it: owner, sign-in, databases.
    let pass = async || {
        let subjects = |to: &str| -> Vec<String> {
            let mail = app.state.mailer.captured();
            mail.into_iter()
                .filter(|m| m.to == to)
                .filter_map(|m| Some(m.subject.strip_prefix("[Oxarium] ")?.to_owned()))
                .collect()
        };
        let all = || [OWNER_EMAIL, "sign-in@example.test", "databases@example.test"].map(subjects);
        let before = all().map(|mails| mails.len());
        let changes = alerts::pass(&app.state).await.unwrap();
        alerts::notify(&app.state, &changes).await;
        let mut now = all();
        for (mails, before) in now.iter_mut().zip(before) {
            mails.drain(..before);
        }
        now.map(|mails| mails.join(" | "))
    };
    let firing = async || {
        let r = app.get(&format!("/v1/workspaces/{ws}/alerts?status=firing"), &stack.owner.auth).await;
        let mut rules: Vec<String> =
            r.body["data"].as_array().unwrap().iter().map(|a| a["rule"].as_str().unwrap().to_owned()).collect();
        rules.sort();
        rules.join(" ")
    };
    const FAILED: &str = "databases SET status = 'failed', status_message = 'node_down' WHERE kind = 'workspace'";
    const READY: &str = "databases SET status = 'ready', status_message = NULL WHERE kind = 'workspace'";
    let long_ago = "alerts SET resolved_at = now() - interval '1 hour' WHERE status = 'resolved'";
    let failed = format!("Firing: Database {}, where the end users of Acme sign in, failed (node_down)", stack.db_ref);

    // It fails, which is known at once.
    refuse(&stack, Some("57P03")).await;
    set(&stack, FAILED).await;
    assert_eq!(pass().await, [failed.as_str(), "", failed.as_str()]);
    // The relay passes over it, so it is tried here, though nothing was noted of it before.
    reach::again(&app.state).await;
    until(&stack, Some("database")).await;
    set(&stack, "database_reach SET since = now() - interval '6 minutes'").await;
    let silent = "Firing: End users of Acme cannot sign in: its database has failed";
    assert_eq!(pass().await, ["", silent, ""], "whoever heard of it hears nothing twice");
    assert_eq!(firing().await, "database_failed sign_in_unavailable");

    // It runs again and does not answer: that is told to those who only know that it runs.
    set(&stack, READY).await;
    let runs = failed.replace("Firing", "Resolved");
    assert_eq!(pass().await, [runs.as_str(), "", runs.as_str()]);
    assert_eq!(pass().await, ["", "", ""], "the two do not end in the same moment");
    set(&stack, long_ago).await;
    let silent = "Firing: End users of Acme cannot sign in: its database does not answer";
    assert_eq!(pass().await, [silent, "", ""]);
    refuse(&stack, None).await;
    again(&stack).await;
    until(&stack, None).await;
    let over = silent.replace("Firing", "Resolved");
    assert_eq!(pass().await, [over.as_str(), over.as_str(), ""]);

    // The other way around: silent first, and then it is known to have failed.
    set(&stack, long_ago).await;
    refuse(&stack, Some("57P03")).await;
    forget(&stack).await;
    sweep(&stack, Some("database")).await;
    set(&stack, "database_reach SET since = now() - interval '6 minutes'").await;
    assert_eq!(pass().await, [silent, silent, ""]);
    set(&stack, FAILED).await;
    assert_eq!(pass().await, ["", "", failed.as_str()]);

    // An alert about its backups from days ago told nobody that it does not answer.
    set(
        &stack,
        "alerts SET status = 'resolved', resolved_at = now() - interval '1 hour' WHERE rule = 'sign_in_unavailable'",
    )
    .await;
    set(&stack, "alerts SET started_at = now() - interval '2 days', covered_by = NULL WHERE status = 'firing'").await;
    let changes = alerts::pass(&app.state).await.unwrap();
    assert_eq!(changes.iter().map(|c| (c.fired, c.to)).collect::<Vec<_>>(), [(true, Audience::Everyone)]);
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

/// A sweep stays at one workspace for a limited time. Events that are left then wait for the next
/// sweep, which is no failure. A database that hangs in the middle of a statement keeps it for that
/// time and nobody after that: with one connection for all of them, the next visit has it at once.
/// The connection that was cut is closed: it does not go back to the pool, not even when its answer
/// comes after all.
#[tokio::test]
async fn a_sweep_stays_at_one_workspace_for_a_limited_time() {
    let stack = Stack::start_with(|env| {
        for bound in ["WORKSPACE_DB_POOL_SIZE", "WORKSPACE_DB_MAX_CONNECTIONS"] {
            env.insert(bound.to_owned(), "1".to_owned());
        }
    })
    .await;
    let (state, workspace) = (&stack.app.state, stack.owner.workspace_id);
    let visit = |purge: bool, moving: u64, stay: u64| {
        relay::visit(state, workspace, purge, Duration::from_secs(moving), Duration::from_secs(stay))
    };
    let mut other = stack.admin().await;

    // One event more than fits into a batch, and no time for a second one.
    let events = "INSERT INTO auth_private.outbox (id, type, user_id, payload) \
                  SELECT gen_random_uuid(), 'user.updated', gen_random_uuid(), '{}'::jsonb \
                    FROM generate_series(0, $1::bigint)";
    sqlx::query(events).bind(BATCH).execute(&mut other).await.unwrap();
    assert_eq!(visit(false, 0, 30).await.unwrap(), BATCH as usize);
    assert_eq!(visit(true, 30, 30).await.unwrap(), 1, "the next visit goes on with the rest");

    // Another session holds a table that the visit deletes from.
    assert_eq!(state.wsdb.idle_connections(), 1);
    let opened = || stack.router.connections.load(Ordering::SeqCst);
    let (opened_before, settled_before) = (opened(), state.wsdb.settled());
    sqlx::raw_sql("BEGIN; LOCK TABLE auth_private.codes").execute(&mut other).await.unwrap();
    let hangs =
        "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))";
    let begun = Instant::now();
    let (left, ()) = tokio::join!(visit(true, 1, 2), async {
        while !sqlx::query_scalar::<_, bool>(hangs).fetch_one(&mut other).await.unwrap() {
            assert!(begun.elapsed() < Duration::from_secs(10), "the visit never came to that statement");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let stayed = begun.elapsed();
    // The database itself would give up after 5 s.
    assert!(left.is_err() && stayed < Duration::from_secs(4), "it stayed for {stayed:?}");

    // The statement still hangs there; nobody waits for it.
    let begun = Instant::now();
    visit(false, 30, 30).await.unwrap();
    let next = begun.elapsed();
    sqlx::raw_sql("ROLLBACK").execute(&mut other).await.unwrap();
    let role = pg_role(&stack.db_ref, "platform");
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let sessions = sqlx::query_scalar::<_, i64>("SELECT count(*) FROM pg_stat_activity WHERE usename = $1");
        let sessions = sessions.bind(&role).fetch_one(&mut other).await.unwrap();
        if sessions == 1 {
            break;
        }
        assert!(Instant::now() < end, "{sessions} sessions: the one that was cut goes on");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (new, back) = (opened() - opened_before, state.wsdb.settled() - settled_before);
    assert_eq!(
        (next < Duration::from_secs(2), new, back, state.wsdb.idle_connections()),
        (true, 1, 0, 1),
        "the next one waited {next:?}; connections opened, given back after the cut, in the pool"
    );
    other.close().await.ok();
    stack.teardown().await;
}

/// The warnings in the log after its first `from` bytes that name `id`.
fn warnings(logs: &Mutex<Vec<u8>>, from: usize, id: Uuid) -> Vec<Value> {
    let (logs, id) = (logs.lock().unwrap(), id.to_string());
    let lines = std::str::from_utf8(&logs[from..]).unwrap().lines().filter(|line| line.contains(&id));
    lines.map(|line| serde_json::from_str::<Value>(line).unwrap()).filter(|line| line["level"] == "WARN").collect()
}

/// A Workspace DB that hangs ends what a step of the minute pass does there. One line in the log says
/// so, the rest of the pass leaves that workspace alone, and the steps after it run. The connection
/// that was cut is closed.
#[tokio::test]
async fn the_minute_pass_goes_on_without_a_database_that_hangs() {
    let logs = captured_logs();
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let count = async |sql: &'static str| sqlx::query_scalar::<_, i64>(sql).fetch_one(&app.db).await.unwrap();

    // Two steps go to this database: a deleted project's accounts end, and the users are counted.
    sqlx::query("INSERT INTO auth_project_ends (project_id, workspace_id) VALUES (gen_random_uuid(), $1)")
        .bind(owner.workspace_id)
        .execute(&app.db)
        .await
        .unwrap();
    // The last step of all: another workspace, whose time is over, goes.
    let over = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Over" })).await.id_at("/id");
    let due = "status = 'pending_deletion', status_before_deletion = 'active', purge_at = now() - interval '1 second'";
    set(&stack, &format!("workspaces SET {due} WHERE id = '{over}'")).await;

    // The platform waits there for a lock, and nothing on that side ends it.
    let mut other = stack.admin().await;
    let role = pg_role(&stack.db_ref, "platform");
    let endless = format!("ALTER ROLE {role} SET lock_timeout = 0; ALTER ROLE {role} SET statement_timeout = 0");
    sqlx::raw_sql(sqlx::AssertSqlSafe(endless)).execute(&mut other).await.unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE auth.consents").execute(&mut other).await.unwrap();

    let (from, settled) = (logs.lock().unwrap().len(), app.state.wsdb.settled());
    let pass = jobs::run_within(&app.state, Duration::from_secs(1));
    tokio::time::timeout(Duration::from_secs(30), pass).await.expect("the pass hangs with that database");
    assert_eq!(count("SELECT count(*) FROM workspaces WHERE status = 'pending_deletion'").await, 0, "the last step");
    let told = warnings(&logs, from, owner.workspace_id);
    let steps: Vec<&Value> = told.iter().map(|line| &line["fields"]["step"]).collect();
    assert_eq!(steps, ["deleted project's accounts"], "{told:?}");
    assert_eq!(app.state.wsdb.idle_connections(), 0, "the connection that was cut");

    // It answers again: the next pass does what is left.
    assert_eq!(count("SELECT count(*) FROM auth_project_ends").await, 1);
    sqlx::raw_sql("ROLLBACK").execute(&mut other).await.unwrap();
    jobs::run_once(&app.state).await;
    assert_eq!(count("SELECT count(*) FROM auth_project_ends").await, 0);
    assert_eq!(app.state.wsdb.settled(), settled, "nobody read the answer that was cut");
    other.close().await.ok();
    stack.teardown().await;
}
