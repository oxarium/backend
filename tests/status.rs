//! OB-03 status page: the public document and page, the two-reading rule,
//! daily history, operators' incidents, publication to the status bucket.

mod common;

use axum::body::Body;
use common::TestApp;
use common::s3::{BUCKET, FakeS3};
use http::{Request, StatusCode};
use oxarium_backend::status;
use serde_json::{Value, json};

#[tokio::test]
async fn status_document_incidents_and_publication() {
    let s3 = FakeS3::start().await;
    let endpoint = s3.endpoint.clone();
    let app = TestApp::spawn_with(|env| {
        for (k, v) in [
            ("BACKUP_S3_ENDPOINT", endpoint),
            ("BACKUP_S3_BUCKET", "oxarium-backups-other".to_owned()),
            ("BACKUP_S3_ACCESS_KEY_ID", "test-access-key".to_owned()),
            ("BACKUP_S3_SECRET_ACCESS_KEY", "test-secret-key-0123456789".to_owned()),
            ("STATUS_S3_BUCKET", BUCKET.to_owned()),
            ("STATUS_S3_PREFIX", "status-page".to_owned()),
        ] {
            env.insert(k.to_owned(), v);
        }
    })
    .await;
    let owner = app.setup_owner().await;
    let viewer = app.add_member(&owner.auth, owner.workspace_id, "viewer@example.test", "viewer").await;
    let public = |path: &str| {
        let app = &app;
        let path = path.to_owned();
        async move { app.send(Request::get(path).body(Body::empty()).unwrap()).await }
    };

    // No authentication; this installation has neither databases, compute
    // nor sign-in: the API and payments/webhooks only.
    let r = public("/v1/status").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let names: Vec<&str> =
        r.body["components"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["api", "payments"]);
    assert_eq!((&r.body["status"], &r.body["incidents"]), (&json!("operational"), &json!([])));
    let history = r.body["components"][0]["history"].as_array().unwrap();
    assert_eq!(history.len(), 90);
    assert_eq!(history[89]["status"], "unknown", "no reading yet");

    // Every component's reading runs against the schema, offered here or not.
    let mut conn = app.db.acquire().await.unwrap();
    for name in status::COMPONENTS {
        let reading = status::check(&mut conn, name).await;
        assert!(reading.is_ok(), "{name}: {reading:?}");
    }
    drop(conn);

    // First readings publish at once; a change needs two agreeing readings.
    assert!(status::check_all(&app.state).await.unwrap());
    assert!(!status::check_all(&app.state).await.unwrap());
    sqlx::query("UPDATE status_components SET status = 'degraded' WHERE name = 'payments'")
        .execute(&app.db)
        .await
        .unwrap();
    assert!(!status::check_all(&app.state).await.unwrap(), "one reading is not enough");
    let doc = status::document(&app.state).await.unwrap();
    let payments = &doc["components"][1];
    assert_eq!((&doc["status"], &payments["status"]), (&json!("degraded"), &json!("degraded")));
    assert!(status::check_all(&app.state).await.unwrap(), "the second reading changes it");
    let doc = status::document(&app.state).await.unwrap();
    assert_eq!(doc["status"], "operational");
    let today = doc["components"][1]["history"][89].clone();
    assert_eq!(today["status"], "degraded", "a day keeps its worst status: {today}");
    assert_eq!(doc["components"][0]["history"][89]["status"], "operational");

    // Incidents: operators only, validated, closed by `resolved`.
    let path = "/v1/admin/status/incidents";
    let body = json!({ "title": "Slow builds", "components": ["builds", "api"], "status": "investigating",
                       "message": "Builds wait longer than usual." });
    // Like every /v1/admin route: 404 to anyone but an operator.
    app.post(path, &viewer.auth, body.clone()).await.assert(StatusCode::NOT_FOUND, "not_found");
    let bad = app.post(path, &owner.auth, json!({ "title": "", "components": ["nope"], "status": "fixed" })).await;
    bad.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    for field in ["title", "components[0]", "status", "message"] {
        assert!(bad.text.contains(&format!("\"{field}\"")), "{field}: {}", bad.text);
    }
    let r = app.post(path, &owner.auth, body).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.body["id"].as_str().unwrap().to_owned();
    assert_eq!((&r.body["status"], &r.body["resolved_at"]), (&json!("investigating"), &Value::Null));
    assert_eq!(r.body["updates"].as_array().unwrap().len(), 1);
    let open = public("/v1/status").await;
    assert_eq!(open.body["incidents"][0]["id"], id.as_str(), "an incident shows at once");

    let updates = format!("{path}/{id}/updates");
    let r = app.post(&updates, &owner.auth, json!({ "status": "monitoring", "message": "A fix is out." })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["updates"].as_array().unwrap().len(), 2);
    let r = app.post(&updates, &owner.auth, json!({ "status": "resolved", "message": "Back to normal." })).await;
    assert!(r.body["resolved_at"].is_string(), "{}", r.body);
    app.post(&updates, &owner.auth, json!({ "status": "monitoring", "message": "Again?" }))
        .await
        .assert(StatusCode::CONFLICT, "conflict");
    let missing = format!("{path}/{}/updates", uuid::Uuid::now_v7());
    app.post(&missing, &owner.auth, json!({ "status": "monitoring", "message": "x" }))
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(public("/v1/status").await.body["incidents"], json!([]), "only open incidents");

    // The page and its document on the control plane (self-host).
    let page = public("/status").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text.contains("status.json") && page.text.contains("Status Oxarium"));
    assert!(!page.text.contains("http://") && !page.text.contains("https://"), "no external assets");
    assert_eq!(public("/status.json").await.body["components"][0]["name"], "api");

    // Publication to the status bucket, under its prefix.
    assert!(status::publish_once(&app.state).await.unwrap());
    let bodies = s3.bodies.lock().unwrap().clone();
    let doc: Value = serde_json::from_slice(&bodies["status-page/status.json"]).unwrap();
    assert_eq!(doc["components"].as_array().unwrap().len(), 2);
    assert!(String::from_utf8_lossy(&bodies["status-page/index.html"]).contains("<!doctype html>"));
}
