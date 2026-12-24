//! The Data API's revocations (fleet-protocol.md "`GET /agent/v1/data/revocations`"): entries only
//! for projects with the API on, one per project of a workspace, accounts closed, the NOTIFY for the
//! long-poll, and what is pruned.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::TestApp;
use http::StatusCode;
use oxarium_backend::repo::data_api::DataApiRow;
use oxarium_backend::service::data_revocations::{self as revocations, Scope};
use oxarium_backend::service::data_workload;
use serde_json::json;
use sqlx::postgres::PgListener;
use uuid::Uuid;

async fn switch(app: &TestApp, project_id: Uuid, enabled: bool) {
    let mut conn = app.owner_db.acquire().await.unwrap();
    let row = DataApiRow { enabled, server_bypasses_rls: Some(false), ..DataApiRow::defaults(project_id) };
    oxarium_backend::repo::data_api::put(&mut conn, &row).await.unwrap();
}

/// (project, session_ids, sub, before <= created_at) of every entry, oldest first.
async fn entries(app: &TestApp) -> Vec<(Uuid, Option<Vec<Uuid>>, Option<Uuid>, bool)> {
    sqlx::query_as("SELECT project_id, session_ids, sub, before <= created_at FROM data_revocations ORDER BY seq")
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
    revocations::sessions_ended(&app.state, Scope::Project(off), &[a]).await;
    assert!(entries(&app).await.is_empty(), "a project with the API off gets nothing");
    revocations::sessions_ended(&app.state, Scope::Project(on), &[]).await;
    assert!(entries(&app).await.is_empty(), "no sessions, no entry");

    revocations::sessions_ended(&app.state, Scope::Project(on), &[a, b]).await;
    let got = entries(&app).await;
    assert_eq!(got, vec![(on, Some(vec![a, b]), None, true)]);
    let note = tokio::time::timeout(std::time::Duration::from_secs(5), listener.recv()).await.unwrap().unwrap();
    assert!(note.payload().parse::<i64>().is_ok(), "the long-poll learns the newest seq: {}", note.payload());

    // A session of the whole workspace: one entry in each project with the API on.
    revocations::sessions_ended(&app.state, Scope::Workspace(owner.workspace_id), &[b]).await;
    let mut workspace: Vec<Uuid> = entries(&app).await[1..].iter().map(|e| e.0).collect();
    workspace.sort();
    let mut expected = vec![on, also_on];
    expected.sort();
    assert_eq!(workspace, expected);

    let sub = Uuid::now_v7();
    revocations::account_closed(&app.state, on, sub).await;
    revocations::account_closed(&app.state, off, sub).await;
    let got = entries(&app).await;
    assert_eq!(got.len(), 4);
    assert_eq!(got[3], (on, None, Some(sub), true));

    // A stale cache that says off writes nothing (the setting's NOTIFY reads it again at once);
    // a cache that is not known yet asks the database, which says off.
    switch(&app, on, false).await;
    revocations::sessions_ended(&app.state, Scope::Project(on), &[a]).await;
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

    // 2,500 sessions: rows of 1,000, 1,000 and 500, in their order.
    let ids: Vec<Uuid> = (0..2500).map(|_| Uuid::now_v7()).collect();
    revocations::sessions_ended(&app.state, Scope::Project(project), &ids).await;
    let rows: Vec<Vec<Uuid>> = sqlx::query_scalar("SELECT session_ids FROM data_revocations ORDER BY seq")
        .fetch_all(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(rows.iter().map(Vec::len).collect::<Vec<_>>(), vec![1000, 1000, 500]);
    assert_eq!(rows.concat(), ids);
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
