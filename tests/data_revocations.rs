//! The Data API's revocations (fleet-protocol.md "`GET /agent/v1/data/revocations`"): entries only
//! for projects with the API on, one per project of a workspace, accounts closed, the NOTIFY for the
//! long-poll, and what is pruned.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::TestApp;
use http::StatusCode;
use oxarium_backend::domain::{EnvironmentKind, Pool};
use oxarium_backend::fleet::{listener, scheduler};
use oxarium_backend::repo::data_api::DataApiRow;
use oxarium_backend::service::data_revocations::{self as revocations, Scope};
use oxarium_backend::service::{data_snapshot, data_workload};
use serde_json::json;
use sqlx::postgres::PgListener;
use uuid::Uuid;

async fn switch(app: &TestApp, project_id: Uuid, enabled: bool) {
    let mut conn = app.owner_db.acquire().await.unwrap();
    let row = DataApiRow { enabled, server_bypasses_rls: Some(false), ..DataApiRow::defaults(project_id) };
    oxarium_backend::repo::data_api::put(&mut conn, &row).await.unwrap();
}

/// (project, session_ids, sub, env, before <= created_at) of every entry, oldest first.
async fn entries(app: &TestApp) -> Vec<(Uuid, Option<Vec<Uuid>>, Option<Uuid>, Option<String>, bool)> {
    sqlx::query_as("SELECT project_id, session_ids, sub, env, before <= created_at FROM data_revocations ORDER BY seq")
        .fetch_all(&app.owner_db)
        .await
        .unwrap()
}

#[tokio::test]
async fn entries_only_where_the_data_api_is_on() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (on, _) = app.create_project(&owner.auth, owner.workspace_id, "On").await;
    let (off, _) = app.create_project(&owner.auth, owner.workspace_id, "Off").await;
    let (also_on, _) = app.create_project(&owner.auth, owner.workspace_id, "Also on").await;
    switch(&app, on, true).await;
    switch(&app, off, false).await;
    switch(&app, also_on, true).await;
    revocations::refresh(&app.state).await;
    assert!(app.state.data_on.may_have(Scope::Project(on)));
    assert!(!app.state.data_on.may_have(Scope::Project(off)), "known without a query: off");
    assert!(app.state.data_on.may_have(Scope::Workspace(owner.workspace_id)));
    assert!(!app.state.data_on.may_have(Scope::Workspace(Uuid::now_v7())));

    let mut listener = PgListener::connect_with(&app.owner_db).await.unwrap();
    listener.listen(revocations::REVOCATIONS_CHANNEL).await.unwrap();

    let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
    revocations::sessions_ended(&app.state, Scope::Project(off), None, &[a]).await;
    assert!(entries(&app).await.is_empty(), "a project with the API off gets nothing");
    revocations::sessions_ended(&app.state, Scope::Project(on), None, &[]).await;
    assert!(entries(&app).await.is_empty(), "no sessions, no entry");

    revocations::sessions_ended(&app.state, Scope::Project(on), Some(EnvironmentKind::Preview), &[a, b]).await;
    let got = entries(&app).await;
    assert_eq!(got, vec![(on, Some(vec![a, b]), None, Some("preview".to_owned()), true)]);
    let note = tokio::time::timeout(std::time::Duration::from_secs(5), listener.recv()).await.unwrap().unwrap();
    assert!(note.payload().parse::<i64>().is_ok(), "the long-poll learns the newest seq: {}", note.payload());

    // A session of the whole workspace: one entry in each project with the API on.
    revocations::sessions_ended(&app.state, Scope::Workspace(owner.workspace_id), None, &[b]).await;
    let got = entries(&app).await;
    assert!(got[1..].iter().all(|e| e.3.is_none()), "production's tokens and the previews': {got:?}");
    let mut workspace: Vec<Uuid> = got[1..].iter().map(|e| e.0).collect();
    workspace.sort();
    let mut expected = vec![on, also_on];
    expected.sort();
    assert_eq!(workspace, expected);

    let sub = Uuid::now_v7();
    revocations::account_closed(&app.state, on, sub).await;
    revocations::account_closed(&app.state, off, sub).await;
    let got = entries(&app).await;
    assert_eq!(got.len(), 4);
    assert_eq!(got[3], (on, None, Some(sub), None, true));

    // A stale cache that says off writes nothing (the setting's NOTIFY reads it again at once);
    // a cache that is not known yet asks the database, which says off.
    switch(&app, on, false).await;
    revocations::sessions_ended(&app.state, Scope::Project(on), None, &[a]).await;
    assert_eq!(entries(&app).await.len(), 4, "the statement checks the setting itself");
    revocations::refresh(&app.state).await;
    assert!(!app.state.data_on.may_have(Scope::Project(on)));

    // Nothing is pruned before the longest token lifetime and a minute; then everything.
    assert_eq!(revocations::prune(&app.state).await.unwrap(), 0);
    sqlx::query("UPDATE data_revocations SET created_at = now() - make_interval(secs => $1)")
        .bind((revocations::KEEP_S + 1) as f64)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(revocations::prune(&app.state).await.unwrap(), 4);
}

#[tokio::test]
async fn an_entry_needs_a_kind_and_a_before() {
    let app = TestApp::spawn().await;
    let project = Uuid::now_v7();
    for (sessions, sub) in [(None, None), (Some(vec![]), None), (Some(vec![Uuid::now_v7()]), Some(Uuid::now_v7()))] {
        let refused = sqlx::query(
            "INSERT INTO data_revocations (project_id, session_ids, sub, before) VALUES ($1, $2, $3, now())",
        )
        .bind(project)
        .bind(sessions.clone())
        .bind(sub)
        .execute(&app.owner_db)
        .await;
        assert!(refused.is_err(), "{sessions:?} {sub:?}");
    }
    let refused = sqlx::query("INSERT INTO data_revocations (project_id, sub) VALUES ($1, $2)")
        .bind(project)
        .bind(Uuid::now_v7())
        .execute(&app.owner_db)
        .await;
    assert!(refused.is_err(), "before is always there");
    let refused = sqlx::query("INSERT INTO data_revocations (project_id, sub, env, before) VALUES ($1, $2, $3, now())")
        .bind(project)
        .bind(Uuid::now_v7())
        .bind("staging")
        .execute(&app.owner_db)
        .await;
    assert!(refused.is_err(), "production, preview or none");
}

#[tokio::test]
async fn an_entry_says_which_kind_of_address_it_is_for() {
    let app = TestApp::spawn().await;
    let project = Uuid::now_v7();
    for env in [None, Some("production"), Some("preview")] {
        sqlx::query("INSERT INTO data_revocations (project_id, sub, env, before) VALUES ($1, $2, $3, now())")
            .bind(project)
            .bind(Uuid::now_v7())
            .bind(env)
            .execute(&app.owner_db)
            .await
            .unwrap();
    }
    let answer = revocations::long_poll(&app.state, None, std::time::Duration::ZERO, None).await.unwrap().unwrap();
    let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    let envs: Vec<_> = answer["entries"].as_array().unwrap().iter().map(|e| e.get("env").cloned()).collect();
    assert_eq!(envs, [None, Some(json!("production")), Some(json!("preview"))], "absent: both");
}

#[tokio::test]
async fn no_data_listener_no_switching_on() {
    let app = TestApp::spawn_with(|env| {
        env.remove("DATA_ADDR");
    })
    .await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let path = format!("/v1/projects/{project}/data-api");
    app.patch(&path, &owner.auth, json!({ "enabled": true, "server_bypasses_rls": false }))
        .await
        .assert(StatusCode::CONFLICT, "data_api_not_ready");
    app.patch(&path, &owner.auth, json!({ "enabled": false })).await.assert(StatusCode::OK, "");
}

#[tokio::test]
async fn a_late_entry_keeps_its_time_and_many_sessions_take_several_rows() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    switch(&app, project, true).await;
    revocations::refresh(&app.state).await;

    // 2,500 sessions: rows of 1,000, 1,000 and 500, in their order, each with whose tokens it refuses.
    let ids: Vec<Uuid> = (0..2500).map(|_| Uuid::now_v7()).collect();
    revocations::sessions_ended(&app.state, Scope::Project(project), Some(EnvironmentKind::Preview), &ids).await;
    let rows = entries(&app).await;
    let sessions: Vec<Vec<Uuid>> = rows.iter().map(|(_, ids, ..)| ids.clone().unwrap()).collect();
    assert_eq!(sessions.iter().map(Vec::len).collect::<Vec<_>>(), vec![1000, 1000, 500]);
    assert_eq!(sessions.concat(), ids);
    assert!(rows.iter().all(|(.., env, _)| env.as_deref() == Some("preview")), "every row of them");
    sqlx::query("DELETE FROM data_revocations").execute(&app.owner_db).await.unwrap();

    // The table is held for 2.5 s: the first try gives up after 1 s, a retry writes the entry later,
    // with the time of the ban, not its own.
    let mut lock = app.owner_db.begin().await.unwrap();
    sqlx::query("LOCK TABLE data_revocations IN ACCESS EXCLUSIVE MODE").execute(&mut *lock).await.unwrap();
    let sub = Uuid::now_v7();
    let asked = time::OffsetDateTime::now_utc();
    revocations::account_closed(&app.state, project, sub).await;
    let waited = time::OffsetDateTime::now_utc() - asked;
    assert!(waited < time::Duration::milliseconds(1500), "the caller waits 1 s at most: {waited}");
    tokio::time::sleep(
        std::time::Duration::from_millis(2500) - waited.unsigned_abs().min(std::time::Duration::from_millis(2500)),
    )
    .await;
    lock.commit().await.unwrap();
    let mut found = None;
    for _ in 0..100 {
        let row: (i64, i64, Option<time::OffsetDateTime>, Option<f64>) = sqlx::query_as(
            "SELECT count(*), count(DISTINCT before), min(before), \
                    extract(epoch FROM max(created_at) - min(before))::float8 \
             FROM data_revocations WHERE sub = $1",
        )
        .bind(sub)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
        if row.0 > 0 && row.3.is_some_and(|late| late >= 1.2) {
            found = Some(row);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (_, distinct, before, _) = found.unwrap_or_else(|| panic!("no retried entry"));
    assert_eq!(distinct, 1, "a first try that commits after all carries the same time");
    let before = before.unwrap();
    assert!((before - asked).abs() < time::Duration::milliseconds(50), "{before} vs {asked}");
}

#[tokio::test]
async fn switching_on_is_known_here_before_the_answer() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    revocations::refresh(&app.state).await;
    assert!(!app.state.data_on.may_have(Scope::Project(project)));
    let generation = || async {
        sqlx::query_scalar::<_, i64>("SELECT data_generation FROM fleet_state").fetch_one(&app.owner_db).await.unwrap()
    };
    let at_first = generation().await;
    let path = format!("/v1/projects/{project}/data-api");
    app.patch(&path, &owner.auth, json!({ "enabled": true, "server_bypasses_rls": false }))
        .await
        .assert(StatusCode::OK, "");
    assert!(app.state.data_on.may_have(Scope::Project(project)), "read again before the answer");
    assert!(generation().await > at_first, "oxa-data hears of it after that");
}

/// The LISTEN connection is cut, and before it is back a session ends and the setting changes: no
/// notification reaches this replica, and the long-polls it holds answer all the same once it listens again.
#[tokio::test]
async fn held_long_polls_hear_what_was_written_while_nothing_listened() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let path = format!("/v1/projects/{project}/data-api");
    app.patch(&path, &owner.auth, json!({ "enabled": true, "server_bypasses_rls": false }))
        .await
        .assert(StatusCode::OK, "");
    revocations::sessions_ended(&app.state, Scope::Project(project), None, &[Uuid::now_v7()]).await;
    let _fleet = app.start_fleet().await;
    let listening = || async {
        sqlx::query_scalar::<_, i32>(
            "SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND state = 'idle' \
               AND query LIKE 'LISTEN %oxarium_data_revocations%'",
        )
        .fetch_optional(&app.owner_db)
        .await
        .unwrap()
    };
    let mut pid = None;
    for _ in 0..200 {
        pid = listening().await;
        if pid.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let pid = pid.expect("a LISTEN connection");
    // What it asked for when it came up is read.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let (seq, generation): (i64, i64) =
        sqlx::query_as("SELECT (SELECT max(seq) FROM data_revocations), data_generation FROM fleet_state")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    let held = Duration::from_secs(30);
    let state = app.state.clone();
    let ended = tokio::spawn(async move { revocations::long_poll(&state, Some(seq), held, None).await });
    let state = app.state.clone();
    let served = tokio::spawn(async move { data_snapshot::long_poll(&state, generation, held, None).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!ended.is_finished() && !served.is_finished(), "nothing is newer yet: both are held");

    // In one transaction, without the notifications that a listener would have had: the triggers' own are
    // sent with this commit, when nobody listens.
    let session = Uuid::now_v7();
    let mut tx = app.owner_db.begin().await.unwrap();
    let cut: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)").bind(pid).fetch_one(&mut *tx).await.unwrap();
    assert!(cut);
    let at = std::time::Instant::now();
    sqlx::query("INSERT INTO data_revocations (project_id, session_ids, before) VALUES ($1, $2, now())")
        .bind(project)
        .bind(vec![session])
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE project_data_api SET max_rows = 77 WHERE project_id = $1")
        .bind(project)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let ended = tokio::time::timeout(Duration::from_secs(2), ended).await;
    let answer = ended.expect("the revocations' poll answers").unwrap().unwrap().expect("something newer");
    let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(answer["entries"][0]["session_ids"], json!([session]), "{answer}");
    let served = tokio::time::timeout(Duration::from_secs(2).saturating_sub(at.elapsed()), served).await;
    assert!(served.expect("the snapshot's poll answers").unwrap().unwrap().is_some());
}

/// The workload `data` (fleet-protocol.md "Data API service"): there while a project has the API on,
/// behind its egress list, and gone 10 minutes after the last one.
#[tokio::test]
async fn the_data_workload_lives_while_a_project_has_the_api_on() {
    let app = TestApp::spawn_with(|env| {
        env.insert("DATA_IMAGE".to_owned(), "registry.example/oxa-data:0.1.0".to_owned());
        env.insert("DATA_ADDR".to_owned(), "10.90.0.1:18444".to_owned());
    })
    .await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "On").await;
    let spec = || async {
        sqlx::query_scalar::<_, serde_json::Value>("SELECT spec FROM system_workloads WHERE name = 'data'")
            .fetch_optional(&app.owner_db)
            .await
            .unwrap()
    };
    data_workload::ensure(&app.state).await.unwrap();
    assert!(spec().await.is_none(), "no project with the API on, no workload");

    switch(&app, project, true).await;
    data_workload::ensure(&app.state).await.unwrap();
    let s = spec().await.expect("the workload");
    assert_eq!(s["identity"], "data");
    assert_eq!(s["egress_to"], json!([{ "address": "10.90.0.1", "port": 18444 }]), "{s}");
    assert_eq!(s["env"]["OXARIUM_DATA_CONTROL_PLANE"], "10.90.0.1:18444");
    assert!(s.get("network").is_none(), "bridge, the default: {s}");
    // Room for sockets comes with the first project that has realtime on, and goes with the last.
    for (realtime, mib) in [(true, 96), (false, 64)] {
        sqlx::query("UPDATE project_data_api SET realtime = $1").bind(realtime).execute(&app.owner_db).await.unwrap();
        data_workload::ensure(&app.state).await.unwrap();
        let s = spec().await.expect("the workload");
        assert_eq!(s["resources"]["memory_bytes"], mib << 20, "{s}");
        assert_eq!(s["env"]["OXARIUM_DATA_MEMORY_BYTES"], (mib << 20).to_string());
    }

    switch(&app, project, false).await;
    data_workload::ensure(&app.state).await.unwrap();
    assert!(spec().await.is_some(), "kept for 10 minutes");
    sqlx::query("UPDATE fleet_state SET data_unused_since = now() - interval '11 minutes'")
        .execute(&app.owner_db)
        .await
        .unwrap();
    data_workload::ensure(&app.state).await.unwrap();
    assert!(spec().await.is_none(), "gone 10 minutes after the last project");
}

/// The scheduler and the workload's upkeep at the same moment: whoever changes an instance takes the fleet's
/// one row last, when it commits, and so does the upkeep, so neither waits for the other in a circle.
#[tokio::test]
async fn the_data_workload_goes_while_its_instance_changes() {
    let app = TestApp::spawn_with(|env| {
        env.insert("DATA_IMAGE".to_owned(), "registry.example/oxa-data:0.1.0".to_owned());
        env.insert("DATA_ADDR".to_owned(), "10.90.0.1:18444".to_owned());
    })
    .await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "On").await;
    switch(&app, project, true).await;
    data_workload::ensure(&app.state).await.unwrap();
    let fleet = app.start_fleet().await;
    let edge = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await;
    // The simulated agent's own version is older than the list of addresses it has to open.
    sqlx::query("UPDATE nodes SET agent_version = '0.5.0'").execute(&app.owner_db).await.unwrap();
    assert!(!scheduler::run_pass(&app.state, true).await.unwrap().skipped);
    let instances = || async {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT i.id FROM instances i JOIN system_workloads w ON w.id = i.workload_id WHERE w.name = 'data'",
        )
        .fetch_all(&app.owner_db)
        .await
        .unwrap()
    };
    let placed = instances().await;
    assert_eq!(placed.len(), 1, "one instance of it");
    let holds = edge.desired(0, 0).await;
    holds.assert(200, "");
    assert_eq!(holds.body["instances"][0]["id"], json!(placed[0]), "{}", holds.text);
    let since = holds.body["generation"].as_i64().unwrap();

    // No project uses it any more, for eleven minutes: the upkeep takes it away.
    switch(&app, project, false).await;
    sqlx::query("UPDATE fleet_state SET data_unused_since = now() - interval '11 minutes'")
        .execute(&app.owner_db)
        .await
        .unwrap();
    // A change of the instance's state that has not committed yet …
    let mut change = app.owner_db.begin().await.unwrap();
    sqlx::query("UPDATE instances SET state = 'running' WHERE id = $1 AND state <> 'running'")
        .bind(placed[0])
        .execute(&mut *change)
        .await
        .unwrap();
    let state = app.state.clone();
    let upkeep = tokio::spawn(async move { data_workload::ensure(&state).await });
    let mut waits = false;
    for _ in 0..200 {
        waits = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database() \
               AND wait_event_type = 'Lock' AND query LIKE 'DELETE FROM system_workloads%')",
        )
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
        if waits {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(waits, "the upkeep waits for the instance's row");
    // … and commits: its triggers move the generation of the routes then.
    change.commit().await.expect("the change commits");
    upkeep.await.unwrap().expect("the upkeep goes on after it");
    assert!(instances().await.is_empty(), "the workload is gone with its instance");
    // The node's agent hears of it: it stops the instance now, and not when something else changes.
    let now = edge.desired(since, 0).await;
    now.assert(200, "");
    assert_eq!(now.body["instances"], json!([]), "{}", now.text);
    let marked: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT data_unused_since FROM fleet_state").fetch_one(&app.owner_db).await.unwrap();
    assert!(marked.is_none(), "nothing is left to take away");
}

/// `DATA_ADDR=:port` is the overlay address of the node on this machine, not the first node's: a
/// restored server is a new node beside the record of the lost one, and its service must not go on
/// asking the lost one's address.
#[tokio::test]
async fn the_data_listener_is_on_this_servers_own_node() {
    let app = TestApp::spawn_with(|env| {
        env.insert("DATA_IMAGE".to_owned(), "registry.example/oxa-data:0.1.0".to_owned());
        env.insert("DATA_ADDR".to_owned(), ":18446".to_owned());
    })
    .await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "On").await;
    switch(&app, project, true).await;
    // The lost server, a node on another machine, and this one (all of 127/8 is on this machine).
    let nodes = [(1, "127.0.0.31", "removed"), (2, "192.0.2.2", "ready"), (3, "127.0.0.33", "ready")];
    for (index, address, status) in nodes {
        sqlx::query(
            "INSERT INTO nodes (id, hostname, pool, status, cpu_millis, memory_bytes, disk_bytes, advertise_address, \
             wg_public_key, wg_listen_port, ipam_index, overlay_address, instance_subnet) \
             VALUES ($1, 'server-' || $2::int, 'system', $3, 2000, 2147483648, 42949672960, '192.0.2.' || $2::int, \
             'key' || $2::int, 51820, $2, $4, '10.96.' || $2::int || '.0/24')",
        )
        .bind(Uuid::now_v7())
        .bind(index)
        .bind(status)
        .bind(address)
        .execute(&app.owner_db)
        .await
        .unwrap();
    }
    // What the backup brought back.
    let lost = data_workload::spec("registry.example/oxa-data:0.1.0", "127.0.0.31:18446".parse().unwrap(), &[], false);
    oxarium_backend::repo::workloads::insert(&app.owner_db, Uuid::now_v7(), "data", Pool::Edge, 1, &lost)
        .await
        .unwrap();
    let told = || async {
        let spec: serde_json::Value = sqlx::query_scalar("SELECT spec FROM system_workloads WHERE name = 'data'")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
        (spec["env"]["OXARIUM_DATA_CONTROL_PLANE"].clone(), spec["egress_to"].clone())
    };
    data_workload::ensure(&app.state).await.unwrap();
    assert_eq!(told().await.0, "127.0.0.31:18446", "nothing better is known before the listener has an address");

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(listener::serve_data_when_bound(
        app.state.config.fleet.data_addr.unwrap(),
        app.state.clone(),
        async move {
            let _ = stopped.await;
        },
    ));
    let here = (json!("127.0.0.33:18446"), json!([{ "address": "127.0.0.33", "port": 18446 }]));
    let begun = std::time::Instant::now();
    while told().await != here {
        assert!(begun.elapsed() < std::time::Duration::from_secs(20), "{:?}", told().await);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::net::TcpStream::connect("127.0.0.33:18446").await.expect("the listener is where the instances ask");
    assert!(tokio::net::TcpStream::connect("127.0.0.31:18446").await.is_err(), "and nowhere else");
    drop(stop);
    tokio::time::timeout(std::time::Duration::from_secs(20), serving).await.unwrap().unwrap();
}

/// `seq` is in commit order (fleet-protocol.md): a statement that commits later never has a lower
/// number than one already answered. Here A holds the lock before B asks, B waits for it, A takes its
/// number and commits while a poll waits: both arrive, A before B, each once.
#[tokio::test]
async fn entries_are_numbered_in_commit_order() {
    let app = TestApp::spawn().await;
    // The LISTEN fan-out wakes the poll.
    let _fleet = app.start_fleet().await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "On").await;
    switch(&app, project, true).await;
    revocations::refresh(&app.state).await;
    let (a, b) = (Uuid::now_v7(), Uuid::now_v7());

    let mut held = app.owner_db.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(revocations::SEQ_LOCK).execute(&mut *held).await.unwrap();
    let state = app.state.clone();
    let writer =
        tokio::spawn(async move { revocations::sessions_ended(&state, Scope::Project(project), None, &[b]).await });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(entries(&app).await.is_empty(), "B waits for the lock");
    // A takes its number only now, after B asked for one.
    sqlx::query(
        "WITH written AS (INSERT INTO data_revocations (project_id, session_ids, before) \
           VALUES ($1, ARRAY[$2]::uuid[], now()) RETURNING seq) \
         SELECT pg_notify($3, max(seq)::text) FROM written",
    )
    .bind(project)
    .bind(a)
    .bind(revocations::REVOCATIONS_CHANNEL)
    .execute(&mut *held)
    .await
    .unwrap();
    let state = app.state.clone();
    let poll = tokio::spawn(async move {
        revocations::long_poll(&state, Some(0), std::time::Duration::from_secs(5), None).await.unwrap()
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    held.commit().await.unwrap();
    writer.await.unwrap();

    let mut seen: Vec<Uuid> = Vec::new();
    let mut since = 0;
    let mut next = Some(poll.await.unwrap().expect("an answer"));
    while seen.len() < 2 {
        let body = match next.take() {
            Some(body) => body,
            None => revocations::long_poll(&app.state, Some(since), std::time::Duration::from_secs(5), None)
                .await
                .unwrap()
                .expect("the second entry within the wait"),
        };
        let answer: serde_json::Value = serde_json::from_slice(&body).unwrap();
        since = answer["seq"].as_i64().unwrap();
        for entry in answer["entries"].as_array().unwrap() {
            seen.push(entry["session_ids"][0].as_str().unwrap().parse().unwrap());
        }
    }
    assert_eq!(seen, vec![a, b], "in commit order, each once");
    let numbers: Vec<i64> =
        sqlx::query_scalar("SELECT seq FROM data_revocations ORDER BY seq").fetch_all(&app.owner_db).await.unwrap();
    assert_eq!(numbers.len(), 2);
    let a_seq: i64 = sqlx::query_scalar("SELECT seq FROM data_revocations WHERE session_ids = ARRAY[$1]::uuid[]")
        .bind(a)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(a_seq, numbers[0], "B drew its number after A's lock went");
}
