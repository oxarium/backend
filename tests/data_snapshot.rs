//! `GET /agent/v1/data/projects`: the generation moves with what the snapshot is made of, in the
//! transaction of the change, and the long-poll answers a newer one only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::TestApp;
use oxarium_backend::service::data_snapshot;
use serde_json::Value;
use std::time::Duration;

async fn generation(app: &TestApp) -> i64 {
    sqlx::query_scalar("SELECT data_generation FROM fleet_state").fetch_one(&app.owner_db).await.unwrap()
}

#[tokio::test]
async fn the_generation_follows_what_the_snapshot_is_made_of() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;

    let at_first = generation(&app).await;
    sqlx::query("UPDATE projects SET suspended_at = now() WHERE id = $1")
        .bind(project)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let suspended = generation(&app).await;
    assert!(suspended > at_first, "a suspension moves it");
    // A report that leaves the Data API state as it was moves nothing.
    sqlx::query("UPDATE instances SET postgres = postgres").execute(&app.owner_db).await.unwrap();
    sqlx::query("UPDATE projects SET name = 'Shop 2' WHERE id = $1")
        .bind(project)
        .execute(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(generation(&app).await, suspended, "a column the snapshot does not hold moves nothing");
    // The minute's clean-ups that find nothing move nothing.
    sqlx::query("DELETE FROM auth_secret_keys WHERE expires_at IS NOT NULL AND expires_at < now()")
        .execute(&app.owner_db)
        .await
        .unwrap();
    sqlx::query("DELETE FROM auth_project_signing_keys WHERE false").execute(&app.owner_db).await.unwrap();
    assert_eq!(generation(&app).await, suspended, "nothing deleted, nothing moved");
    // Several changes in one transaction: one bump, at its commit.
    let (other, _) = app.create_project(&owner.auth, owner.workspace_id, "Other").await;
    let mut tx = app.owner_db.begin().await.unwrap();
    sqlx::query("UPDATE projects SET suspended_at = now() WHERE id = ANY($1)")
        .bind(vec![project, other])
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(generation(&app).await, suspended, "not before the commit");
    tx.commit().await.unwrap();
    assert_eq!(generation(&app).await, suspended + 1, "one bump for the transaction");
    sqlx::query("UPDATE projects SET suspended_at = NULL WHERE id = $1")
        .bind(other)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let suspended = generation(&app).await;

    // Without `since`: the snapshot of now, with nothing on.
    let body = data_snapshot::long_poll(&app.state, 0, Duration::ZERO, None).await.unwrap().expect("a snapshot");
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["generation"], suspended, "{body}");
    assert_eq!(body["databases"], Value::Array(Vec::new()), "{body}");
    assert!(body["db_routers"].is_array(), "{body}");

    // Nothing newer: no answer within the wait; a change answers (here the long-poll reads it at its
    // start; between replicas the NOTIFY wakes it).
    let held = data_snapshot::long_poll(&app.state, suspended, Duration::from_millis(300), None).await.unwrap();
    assert!(held.is_none());
    sqlx::query("UPDATE projects SET suspended_at = NULL WHERE id = $1")
        .bind(project)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let body =
        data_snapshot::long_poll(&app.state, suspended, Duration::from_secs(5), None).await.unwrap().expect("newer");
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert!(body["generation"].as_i64().unwrap() > suspended, "{body}");
}
