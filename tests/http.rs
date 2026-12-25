//! Protocol-level behaviour: problem+json, request ids, headers, limits,
//! pagination, projects, workspaces, audit filters.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use common::*;
use http::header::{CONTENT_TYPE, ORIGIN};
use http::{Method, Request, StatusCode};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn health_meta_and_headers() {
    let app = TestApp::spawn().await;
    let r = app.get("/healthz", &Auth::None).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.text, "ok");
    app.get("/readyz", &Auth::None).await.assert(StatusCode::OK, "");
    let meta = app.get("/v1/meta", &Auth::None).await;
    meta.assert(StatusCode::OK, "");
    assert!(meta.body["version"].is_string());
    assert_eq!(meta.body["console_url"], ORIGIN_OK, "where the CLI sends a person who has to approve something");

    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
    ] {
        assert_eq!(meta.headers[name], value, "{name}");
    }
    assert!(meta.headers["content-security-policy"].to_str().unwrap().contains("default-src 'none'"));
    // HSTS only with secure cookies.
    assert!(!meta.headers.contains_key("strict-transport-security"));
    let id = meta.headers["x-request-id"].to_str().unwrap();
    assert!(id.len() >= 16);

    // A sane incoming request id is propagated; garbage is replaced.
    let r =
        app.send(Request::get("/healthz").header("x-request-id", "trace-abc-123").body(Body::empty()).unwrap()).await;
    assert_eq!(r.headers["x-request-id"], "trace-abc-123");
    let r = app.send(Request::get("/healthz").header("x-request-id", "x").body(Body::empty()).unwrap()).await;
    assert_ne!(r.headers["x-request-id"], "x");
}

#[tokio::test]
async fn errors_are_problem_json() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;

    let r = app.get("/v1/nope", &Auth::None).await;
    r.assert(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(r.headers[CONTENT_TYPE], "application/problem+json");
    assert_eq!(r.body["status"], 404);
    assert_eq!(r.body["type"], "about:blank");
    assert_eq!(r.body["request_id"], r.headers["x-request-id"].to_str().unwrap());

    // Wrong method.
    let r = app.call(Method::PUT, "/v1/meta", &owner.auth, Some(json!({}))).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(r.headers[CONTENT_TYPE], "application/problem+json");
    // Non-UUID ids cannot exist.
    app.get("/v1/projects/not-a-uuid", &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");

    let path = format!("/v1/workspaces/{}/projects", owner.workspace_id);
    let Auth::Cookie(cookie) = &owner.auth else { unreachable!() };
    let send = |content_type: &'static str, body: Vec<u8>| {
        Request::post(path.as_str())
            .header("cookie", format!("sid={cookie}"))
            .header(ORIGIN, ORIGIN_OK)
            .header(CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap()
    };
    app.send(send("application/json", b"{not json".to_vec())).await.assert(StatusCode::BAD_REQUEST, "bad_request");
    let r = app.send(send("application/json", br#"{"name": 12}"#.to_vec())).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0]["field"], "name");
    let r = app.send(send("application/json", br#"{}"#.to_vec())).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(r.body["errors"][0], json!({ "field": "name", "code": "required" }));
    // Too large (64 KiB limit).
    let big = format!(r#"{{"name":"{}"}}"#, "a".repeat(70 * 1024));
    app.send(send("application/json", big.into_bytes()))
        .await
        .assert(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
}

#[tokio::test]
async fn projects_and_pagination() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let mut created = Vec::new();
    for i in 0..7 {
        created.push(app.create_project(&owner.auth, ws, &format!("Service {i}")).await.0);
    }
    let r = app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "service 0" })).await;
    r.assert(StatusCode::CONFLICT, "name_taken");
    app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "!!!" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Walk the list 3 at a time, newest first.
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            Some(c) => format!("/v1/workspaces/{ws}/projects?limit=3&cursor={c}"),
            None => format!("/v1/workspaces/{ws}/projects?limit=3"),
        };
        let page = app.get(&path, &owner.auth).await;
        page.assert(StatusCode::OK, "");
        let data = page.body["data"].as_array().unwrap();
        assert!(data.len() <= 3);
        seen.extend(data.iter().map(|p| p["id"].as_str().unwrap().parse::<uuid::Uuid>().unwrap()));
        match page.body["next_cursor"].as_str() {
            Some(c) => cursor = Some(c.to_owned()),
            None => break,
        }
    }
    created.reverse();
    assert_eq!(seen, created);

    for bad in ["limit=0", "limit=101", "limit=abc", "cursor=%%%", "cursor=AAAA"] {
        app.get(&format!("/v1/workspaces/{ws}/projects?{bad}"), &owner.auth)
            .await
            .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    let default = app.get(&format!("/v1/workspaces/{ws}/projects"), &owner.auth).await;
    assert_eq!(default.body["data"].as_array().unwrap().len(), 7);
    assert!(default.body["next_cursor"].is_null());

    // Rename re-derives the slug; summary counts.
    let p = created[0];
    let renamed = app.patch(&format!("/v1/projects/{p}"), &owner.auth, json!({ "name": "Billing API" })).await;
    renamed.assert(StatusCode::OK, "");
    assert_eq!(renamed.body["slug"], "billing-api");
    app.patch(&format!("/v1/projects/{p}"), &owner.auth, json!({ "name": "Service 1" }))
        .await
        .assert(StatusCode::CONFLICT, "name_taken");
    let summary = app.get(&format!("/v1/workspaces/{ws}/summary"), &owner.auth).await;
    let b = &summary.body;
    assert_eq!(
        (&b["projects"], &b["members"], &b["pending_approvals"], &b["active_tokens"]),
        (&json!(7), &json!(1), &json!(0), &json!(0))
    );
    // WS-06 parts: this instance has no auth, billing or compute feature.
    assert_eq!(
        (&b["range"], &b["firing_alerts"], &b["users"], &b["revenue"], &b["traffic"], &b["as_of"]),
        (&json!("30d"), &json!(0), &json!(null), &json!(null), &json!(null), &json!(null)),
        "{b}"
    );
    assert_eq!(b["by_project"].as_array().map(Vec::len), Some(7));
}

#[tokio::test]
async fn workspaces_and_audit_filters() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let created = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Side Project" })).await;
    created.assert(StatusCode::CREATED, "");
    assert_eq!(created.body["role"], "owner");
    let ws2 = created.id_at("/id");
    let list = app.get("/v1/workspaces", &owner.auth).await;
    assert_eq!(list.body["data"].as_array().unwrap().len(), 2);
    let me = app.get("/v1/me", &owner.auth).await;
    assert_eq!(me.body["workspaces"].as_array().unwrap().len(), 2);
    app.patch("/v1/me", &owner.auth, json!({ "name": "Olivia O." })).await.assert(StatusCode::OK, "");
    assert_eq!(app.get("/v1/me", &owner.auth).await.body["account"]["name"], "Olivia O.");

    let ws = owner.workspace_id;
    let (project, _) = app.create_project(&owner.auth, ws, "Audited").await;
    app.create_project(&owner.auth, ws2, "Elsewhere").await;
    let (_, token) = app.create_token(&owner.auth, ws, &["audit:read", "projects:write"], None).await;
    app.post(&format!("/v1/workspaces/{ws}/projects"), &token, json!({ "name": "From CI" }))
        .await
        .assert(StatusCode::CREATED, "");
    // Failed login for a member shows up in their workspaces.
    app.login(OWNER_EMAIL, "definitely wrong").await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let all = app.get(&format!("/v1/workspaces/{ws}/audit"), &owner.auth).await;
    all.assert(StatusCode::OK, "");
    let actions: Vec<&str> =
        all.body["data"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for expected in
        ["workspace.created", "project.created", "token.created", "token.used_first", "account.login_failed"]
    {
        assert!(actions.contains(&expected), "missing {expected} in {actions:?}");
    }
    // Other workspaces' project events are not included.
    assert!(!all.text.contains("Elsewhere"));
    let event = all.body["data"].as_array().unwrap().iter().find(|e| e["action"] == "project.created").unwrap();
    assert_eq!(event["ip"], "127.0.0.1");
    assert_eq!(event["actor"]["type"], "token");

    let by_prefix = app.get(&format!("/v1/workspaces/{ws}/audit?action=project."), &owner.auth).await;
    assert!(
        by_prefix.body["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["action"].as_str().unwrap().starts_with("project."))
    );
    let by_actor = app.get(&format!("/v1/workspaces/{ws}/audit?actor_type=token"), &owner.auth).await;
    let token_actions: Vec<&str> =
        by_actor.body["data"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(token_actions, vec!["project.created", "token.used_first"]);
    let by_project = app.get(&format!("/v1/workspaces/{ws}/audit?project_id={project}"), &owner.auth).await;
    assert_eq!(by_project.body["data"].as_array().unwrap().len(), 1);
    // `%` and `_` in the prefix are literal.
    let wildcard = app.get(&format!("/v1/workspaces/{ws}/audit?action=%25"), &owner.auth).await;
    assert!(wildcard.body["data"].as_array().unwrap().is_empty());
    for bad in ["actor_type=robot", "project_id=nope", &format!("action={}", "a".repeat(65))] {
        app.get(&format!("/v1/workspaces/{ws}/audit?{bad}"), &owner.auth)
            .await
            .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    let paged = app.get(&format!("/v1/workspaces/{ws}/audit?limit=2"), &owner.auth).await;
    assert_eq!(paged.body["data"].as_array().unwrap().len(), 2);
    assert!(paged.body["next_cursor"].is_string());

    // The audit log is append-only at the database level.
    let update = sqlx::query("UPDATE audit_events SET action = 'tampered'").execute(&app.db).await;
    assert!(update.is_err());
    let delete = sqlx::query("DELETE FROM audit_events").execute(&app.db).await;
    assert!(delete.is_err());
    let truncate = sqlx::query("TRUNCATE audit_events").execute(&app.db).await;
    assert!(truncate.is_err());
}

#[tokio::test]
async fn serves_the_dashboard_with_spa_fallback() {
    let dir = std::env::temp_dir().join(format!("oxarium-spa-{}", uuid::Uuid::now_v7().simple()));
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("index.html"), "<!doctype html><title>dash</title>").unwrap();
    std::fs::write(dir.join("assets/app-3f2a.js"), "console.log(1)").unwrap();
    let dashboard = dir.to_str().unwrap().to_owned();
    let app = TestApp::spawn_with(|env| {
        env.insert("DASHBOARD_DIR".into(), dashboard);
    })
    .await;

    for path in ["/", "/projects/123", "/invite/abc"] {
        let r = app.get(path, &Auth::None).await;
        r.assert(StatusCode::OK, "");
        assert!(r.text.contains("<title>dash</title>"), "{path}");
        assert_eq!(r.headers["cache-control"], "no-cache");
        let csp = r.headers["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("default-src 'self'") && csp.contains("frame-ancestors 'none'"));
    }
    let asset = app.get("/assets/app-3f2a.js", &Auth::None).await;
    asset.assert(StatusCode::OK, "");
    assert_eq!(asset.headers["cache-control"], "public, max-age=31536000, immutable");
    // Missing files are 404, not index.html.
    app.get("/assets/missing.js", &Auth::None).await.assert(StatusCode::NOT_FOUND, "");
    app.get("/favicon.ico", &Auth::None).await.assert(StatusCode::NOT_FOUND, "");
    // API paths never fall through to the dashboard.
    let api = app.get("/v1/unknown", &Auth::None).await;
    api.assert(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(api.headers["content-type"], "application/problem+json");
    assert_eq!(api.headers["cache-control"], "no-store");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn overload_is_shed_with_503_overloaded_instead_of_queueing() {
    let app = TestApp::spawn_with(|env| {
        // The audited write below is a node cordon (cloud mode).
        common::cloud(env);
        env.insert("API_MAX_IN_FLIGHT".into(), "1".into());
        env.insert("DB_MAX_CONNECTIONS".into(), "1".into());
    })
    .await;
    let owner = app.setup_owner().await;
    let retry_after = |r: &Resp| -> u64 {
        r.headers.get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).unwrap_or(0)
    };
    // Postgres "stalls": the pool's only connection is busy.
    let held = app.db.acquire().await.unwrap();
    let stuck = app.get("/v1/admin/nodes", &owner.auth);
    let others = async {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while app.state.api_in_flight.in_flight() == 0 {
            assert!(std::time::Instant::now() < deadline, "the first request never started");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        // The cap is full: answered at once, not queued behind the stall.
        let started = std::time::Instant::now();
        let shed = app.get("/v1/admin/nodes", &owner.auth).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        // Probes and static paths are not capped.
        let health = app.get("/healthz", &Auth::None).await;
        (shed, health)
    };
    let (stuck, (shed, health)) = tokio::join!(stuck, others);
    shed.assert(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
    assert!((2..=6).contains(&retry_after(&shed)), "{:?}", shed.headers);
    health.assert(StatusCode::OK, "");
    // The admitted request gave up waiting for a connection: retryable 503,
    // not a 500.
    stuck.assert(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
    assert!(retry_after(&stuck) >= 2);
    assert_eq!(app.state.api_in_flight.in_flight(), 0);
    // A write that got no connection recorded nothing, so it committed
    // nothing: retryable 503 too. (One that had recorded its change stays
    // 500: unit test in http::inflight.)
    let id = uuid::Uuid::now_v7();
    let write = app.post_empty(&format!("/v1/admin/nodes/{id}/cordon"), &owner.auth).await;
    write.assert(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
    assert!(retry_after(&write) >= 2);

    drop(held);
    app.get("/v1/admin/nodes", &owner.auth).await.assert(StatusCode::OK, "");
}

/// Rolling back one release: the older binary starts on a schema a newer
/// one already migrated (migrations are expand-only).
#[tokio::test]
async fn startup_accepts_migrations_of_a_newer_release() {
    let app = TestApp::spawn().await;
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (99999999, 'from a newer release', true, '\\x00', 1)",
    )
    .execute(&app.owner_db)
    .await
    .unwrap();
    let mut config = app.state.config.clone();
    config.migration_database_url = None;
    // The schema owner's own pool, as a release without MIGRATION_DATABASE_URL has it.
    let owner = oxarium_backend::pool::Db::connect_with(
        app.owner_db.connect_options().as_ref().clone(),
        oxarium_backend::pool::Settings::new(2, std::time::Duration::from_secs(1800)),
    )
    .await
    .unwrap();
    oxarium_backend::prepare_database(&config, &owner, std::time::Duration::from_secs(5)).await.unwrap();
    owner.close().await;
}

/// A write whose audit event never reached the database (the pool timed out
/// on the audit insert itself) recorded nothing: retryable `503 overloaded`,
/// not `500` (under load, console queries otherwise failed with 500s). One whose
/// audit event was written stays `500` when a later step times out: it may
/// have committed.
#[tokio::test]
async fn a_write_is_500_only_once_its_audit_event_reached_the_database() {
    use oxarium_backend::error::AppError;
    use oxarium_backend::repo::audit;
    use oxarium_backend::service::AuditCtx;
    use tower::ServiceExt;

    let app = TestApp::spawn_with(|env| {
        env.insert("DB_MAX_CONNECTIONS".into(), "1".into());
    })
    .await;
    let (s1, s2) = (app.state.clone(), app.state.clone());
    let router = axum::Router::new()
        .route(
            "/audit-first",
            axum::routing::post(move || async move {
                let ctx = AuditCtx::system();
                audit::insert(&s1.db, &ctx.event(None, "test.audit_first")).await?;
                Ok::<_, AppError>(StatusCode::NO_CONTENT)
            }),
        )
        .route(
            "/audit-then-starved",
            axum::routing::post(move || async move {
                let ctx = AuditCtx::system();
                let mut conn = s2.db.acquire().await?;
                audit::insert(&mut *conn, &ctx.event(None, "test.audit_then_starved")).await?;
                // The pool's only connection is still ours: the next step starves.
                let _second = s2.db.acquire().await?;
                Ok::<_, AppError>(StatusCode::NO_CONTENT)
            }),
        )
        .layer(axum::middleware::from_fn(oxarium_backend::http::inflight::shed_pool_timeouts));
    let post = |path: &'static str| {
        let router = router.clone();
        async move { router.oneshot(Request::post(path).body(Body::empty()).unwrap()).await.unwrap() }
    };
    let written = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_events WHERE action LIKE 'test.audit_%'")
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };

    // Postgres "stalls": the pool's only connection is busy.
    let held = app.db.acquire().await.unwrap();
    let r = post("/audit-first").await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    let retry: u64 = r.headers()["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((2..=6).contains(&retry), "{retry}");
    drop(held);
    assert_eq!(written().await, 0, "nothing was written: the retry is safe");

    let r = post("/audit-then-starved").await;
    assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR, "the audit event was written: may have committed");
    assert!(r.headers().get("retry-after").is_none());
    assert_eq!(written().await, 1);
}

// ------------------------------------------------------------ a write runs to its end

/// `work`, dropped once it was polled `polls` times: as the server drops a request whose client
/// goes away.
async fn cut_off<F: Future>(work: F, mut polls: usize) -> Option<F::Output> {
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|cx| {
        if polls == 0 {
            return std::task::Poll::Ready(None);
        }
        polls -= 1;
        work.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Waits (5 s at most) until `done`.
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
}

/// Creating a project cut off at every poll: afterwards all of its writes are there (the project,
/// its environments, its audit event) or none.
#[tokio::test]
async fn a_project_cut_off_anywhere_is_made_whole_or_not_at_all() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let path = format!("/v1/workspaces/{}/projects", owner.workspace_id);
    let mut polls = 0;
    loop {
        polls += 1;
        assert!(polls < 2_000, "the request never ended");
        let name = format!("Cut {polls}");
        let whole = cut_off(app.post(&path, &owner.auth, json!({ "name": name })), polls).await.is_some();
        until("the cut write ended", || app.state.api_in_flight.in_flight() == 0).await;
        let (projects, environments, events): (i64, i64, i64) = sqlx::query_as(
            "SELECT count(DISTINCT p.id), count(DISTINCT e.id), \
                    (SELECT count(*) FROM audit_events a WHERE a.action = 'project.created' AND a.resource_name = $1) \
               FROM projects p LEFT JOIN environments e ON e.project_id = p.id WHERE p.name = $1",
        )
        .bind(&name)
        .fetch_one(&app.db)
        .await
        .unwrap();
        match projects {
            0 => assert_eq!((environments, events), (0, 0), "after {polls} polls"),
            1 => assert!(environments >= 1 && events == 1, "after {polls} polls: {environments} {events}"),
            n => panic!("{n} projects after {polls} polls"),
        }
        sqlx::query("DELETE FROM projects WHERE name = $1").bind(&name).execute(&app.db).await.unwrap();
        if whole {
            break;
        }
    }
    assert!(polls > 1, "no request was cut");
}

/// With one place in flight, a slow write whose client left keeps the place until its work ends,
/// and the work ends: other requests are turned away meanwhile.
#[tokio::test]
async fn a_slow_write_whose_client_left_keeps_its_place_until_it_ends() {
    let app = TestApp::spawn_with(|env| {
        env.insert("API_MAX_IN_FLIGHT".into(), "1".into());
    })
    .await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Slow").await;
    // The project's row is locked: its rename waits for it.
    let mut lock = app.db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM projects WHERE id = $1 FOR UPDATE").bind(project).execute(&mut *lock).await.unwrap();
    let path = format!("/v1/projects/{project}");
    {
        let rename = app.call(Method::PATCH, &path, &owner.auth, Some(json!({ "name": "Renamed" })));
        let mut rename = std::pin::pin!(rename);
        let started = std::time::Instant::now();
        while app.state.api_in_flight.in_flight() == 0 {
            assert!(started.elapsed() < std::time::Duration::from_secs(5), "the rename never started");
            let ended = tokio::time::timeout(std::time::Duration::from_millis(5), rename.as_mut()).await;
            assert!(ended.is_err(), "the rename waits for the lock");
        }
        // Let it reach the lock, then its client goes away.
        let _ = tokio::time::timeout(std::time::Duration::from_millis(100), rename.as_mut()).await;
    }
    assert_eq!(app.state.api_in_flight.in_flight(), 1, "the work goes on with its place");
    app.get(&path, &owner.auth).await.assert(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
    lock.rollback().await.unwrap();
    until("the rename ended", || app.state.api_in_flight.in_flight() == 0).await;
    let r = app.get(&path, &owner.auth).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["name"], "Renamed", "the write ran to its end");
}

/// A write whose body never ends gives its place back once the request's limit has passed, also
/// while its client keeps the body open.
#[tokio::test]
async fn a_write_whose_body_never_ends_gives_its_place_back() {
    let app = TestApp::spawn_with(|env| {
        env.insert("REQUEST_TIMEOUT_SECS".into(), "1".into());
    })
    .await;
    let owner = app.setup_owner().await;
    let path = format!("/v1/workspaces/{}/projects", owner.workspace_id);
    let mut req = common::build(Method::POST, &path, &owner.auth, Some(json!({})));
    req.headers_mut().remove(http::header::CONTENT_LENGTH);
    // One byte, then nothing, and the stream stays open.
    let first = futures_util::stream::iter([Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"{"))]);
    let open = futures_util::StreamExt::chain(first, futures_util::stream::pending());
    *req.body_mut() = Body::from_stream(open);
    let started = std::time::Instant::now();
    let r = app.send(req).await;
    // The answer's limit and the body's end at the same moment: either answers.
    assert!(r.status == StatusCode::SERVICE_UNAVAILABLE || r.status.is_client_error(), "{} {}", r.status, r.text);
    until("the place came back", || app.state.api_in_flight.in_flight() == 0).await;
    assert!(started.elapsed() < std::time::Duration::from_secs(4), "{:?}", started.elapsed());
}

/// One answer of a connection that stays open: its head and its body, as long as the head says.
async fn one_answer(stream: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut read = Vec::new();
    loop {
        let text = String::from_utf8_lossy(&read).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let head = head.to_ascii_lowercase();
            let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).unwrap_or("0");
            if body.len() >= length.trim().parse::<usize>().unwrap() {
                return text;
            }
        }
        assert!(stream.read_buf(&mut read).await.unwrap() > 0, "closed after {text:?}");
    }
}

/// A server that stops answers what is on its way to it on the connections it has, and says with
/// each answer that the connection ends: a proxy in front of it loses no request.
#[tokio::test]
async fn a_server_that_stops_answers_what_is_on_its_way() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let app = TestApp::spawn().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(oxarium_backend::server::serve(listener, app.router.clone(), async {
        let _ = stopped.await;
    }));
    let request = format!("GET /healthz HTTP/1.1\r\nhost: {addr}\r\n\r\n");
    // Two idle connections, as a proxy keeps them.
    let mut kept = Vec::new();
    for _ in 0..2 {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let answer = one_answer(&mut stream).await.to_ascii_lowercase();
        assert!(answer.starts_with("http/1.1 200") && !answer.contains("connection: close"), "{answer}");
        kept.push(stream);
    }
    assert!(stop.send(()).is_ok());
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    // The first of them is used, and somebody new comes.
    let fresh = tokio::net::TcpStream::connect(addr).await.unwrap();
    for mut stream in [kept.remove(0), fresh] {
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        let answer = answer.to_ascii_lowercase();
        assert!(answer.starts_with("http/1.1 200") && answer.contains("connection: close"), "{answer}");
    }
    // The other one was not used: it just ends.
    let mut rest = String::new();
    kept.remove(0).read_to_string(&mut rest).await.unwrap();
    assert_eq!(rest, "");
    assert!(tokio::time::timeout(std::time::Duration::from_secs(5), server).await.is_ok(), "and the server ends");
}

/// Somebody who connected a moment before the end has their request on the way: it is answered,
/// although the server takes no new connection any more.
#[tokio::test]
async fn a_connection_without_a_request_yet_may_bring_it_while_the_server_stops() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let app = TestApp::spawn().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(oxarium_backend::server::serve(listener, app.router.clone(), async {
        let _ = stopped.await;
    }));
    let mut early = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut silent = tokio::net::TcpStream::connect(addr).await.unwrap();
    assert!(stop.send(()).is_ok());
    let closed = async {
        while tokio::net::TcpStream::connect(addr).await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    assert!(tokio::time::timeout(std::time::Duration::from_secs(5), closed).await.is_ok(), "the listener closes");
    early.write_all(format!("GET /healthz HTTP/1.1\r\nhost: {addr}\r\n\r\n").as_bytes()).await.unwrap();
    let mut answer = String::new();
    early.read_to_string(&mut answer).await.unwrap();
    let answer = answer.to_ascii_lowercase();
    assert!(answer.starts_with("http/1.1 200") && answer.contains("connection: close"), "{answer}");
    // Whoever says nothing holds nobody up for long.
    let mut rest = String::new();
    silent.read_to_string(&mut rest).await.unwrap();
    assert_eq!(rest, "");
    assert!(tokio::time::timeout(std::time::Duration::from_secs(5), server).await.is_ok(), "and the server ends");
}

/// The graceful end waits for a write whose client left: it is in no connection any more.
#[tokio::test]
async fn the_end_waits_for_a_write_whose_client_left() {
    use tokio::io::AsyncWriteExt;
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let Auth::Cookie(cookie) = owner.auth.clone() else { panic!("a cookie") };
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Ending").await;
    let mut lock = app.db.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM projects WHERE id = $1 FOR UPDATE").bind(project).execute(&mut *lock).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(oxarium_backend::server::serve(listener, app.router.clone(), async {
        let _ = stopped.await;
    }));
    let body = r#"{"name":"Ended"}"#;
    let request = format!(
        "PATCH /v1/projects/{project} HTTP/1.1\r\nhost: {addr}\r\ncookie: sid={cookie}\r\norigin: {ORIGIN_OK}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    until("the rename started", || app.state.api_in_flight.in_flight() == 1).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    drop(client);
    assert!(stop.send(()).is_ok());
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!server.is_finished(), "the end waits for the write");
    lock.rollback().await.unwrap();
    assert!(tokio::time::timeout(std::time::Duration::from_secs(5), server).await.is_ok(), "ends once it ended");
    let r = app.get(&format!("/v1/projects/{project}"), &owner.auth).await;
    assert_eq!(r.body["name"], "Ended", "{}", r.text);
}

/// Links to files of the storage on this server, which only its own machines reach: the console
/// passes a file on to whoever holds its link. A bucket elsewhere gives its own links.
#[tokio::test]
async fn files_of_the_storage_on_this_server_come_through_the_console() {
    use oxarium_backend::config::BackupStorage;
    use oxarium_backend::db::s3::S3Client;
    use oxarium_backend::files::{AT_ONCE, Links};
    use oxarium_backend::objects::{keys, server};
    const CONSOLE: &str = "localhost:5180";
    const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);

    let data = std::env::temp_dir().join(format!("oxa-files-{}", Uuid::now_v7().simple()));
    std::fs::create_dir(&data).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let root = "5a".repeat(32);
    let settings = server::Settings {
        data: data.clone(),
        bucket: keys::BUCKET.to_owned(),
        root: keys::Root::from_hex(&root).unwrap(),
        idle_exit: None,
        // The test machine's disk may be small.
        tuning: server::Tuning { limits: Some(server::Limits { reserve: 0, cap: u64::MAX }), ..Default::default() },
    };
    std::thread::spawn(move || server::run(settings, vec![listener]));
    let app = TestApp::spawn_with(|env| {
        env.retain(|name, _| !name.starts_with("BACKUP_S3_"));
        env.insert("STORAGE_LOCAL_ENDPOINT".to_owned(), endpoint);
        env.insert("STORAGE_ROOT_SECRET".to_owned(), root);
        env.insert("OXARIUM_EDITION".to_owned(), "self_host".to_owned());
    })
    .await;
    let here = app.state.config.databases.backup.clone().unwrap();
    let id = Uuid::now_v7();
    let (dump, wal) = (format!("dumps/{id}/{id}.dump"), format!("databases/{id}/wal_005/000000010000000000000001.lz4"));
    let bytes = "0123456789abcdef".repeat(200_000);
    let storage = S3Client::new(&here, app.state.fleet.provider.clone()).unwrap();
    for key in [&dump, &wal] {
        storage.put(key, bytes.clone().into()).await.unwrap();
    }

    let links = Links::of(&app.state).await.unwrap().unwrap();
    let link = links.to(&dump, "shop.dump", HOUR);
    let file = app.open_link(&link).await;
    let head = app.ask_for_file(Method::HEAD, CONSOLE, &link).await;
    assert!(file.text == bytes && head.text.is_empty(), "{} and {} bytes", file.text.len(), head.text.len());
    for answer in [file, head] {
        assert_eq!(answer.status, StatusCode::OK);
        for (name, value) in [
            ("content-type", "application/octet-stream"),
            ("content-length", "3200000"),
            ("content-disposition", "attachment; filename=\"shop.dump\""),
            ("cache-control", "private, no-store"),
            ("x-content-type-options", "nosniff"),
        ] {
            assert_eq!(answer.headers[name], value, "{name}");
        }
    }

    // What opens nothing gets the same answer, whatever is wrong with it.
    let gone = links.to(&format!("dumps/{id}/{}.dump", Uuid::now_v7()), "shop.dump", HOUR);
    let mut answers = Vec::new();
    for (what, host, url) in [
        ("changed", CONSOLE, link.replace("/files/A", "/files/B")),
        ("cut", CONSOLE, link[..link.len() - 1].to_owned()),
        ("no text", CONSOLE, format!("{ORIGIN_OK}/v1/files/%ff")),
        ("over", CONSOLE, links.to(&dump, "shop.dump", std::time::Duration::ZERO)),
        ("not for people", CONSOLE, links.to(&wal, "shop.dump", HOUR)),
        ("gone", CONSOLE, gone),
        ("another host", "shop.apps.example.com", link.clone()),
    ] {
        assert_ne!((host, &url), (CONSOLE, &link), "{what}");
        assert_eq!(app.ask_for_file(Method::HEAD, host, &url).await.status, StatusCode::NOT_FOUND, "{what}");
        let mut answer = app.ask_for_file(Method::GET, host, &url).await;
        assert_eq!((answer.status, answer.code()), (StatusCode::NOT_FOUND, "not_found"), "{what}");
        answer.body["request_id"].take();
        answers.push(answer.body);
    }
    answers.dedup();
    assert_eq!(answers.len(), 1, "{answers:?}");

    // So many at a time; asking what a link leads to is not one of them.
    let all = app.state.files.clone().acquire_many_owned(AT_ONCE as u32).await.unwrap();
    let busy = app.open_link(&link).await;
    busy.assert(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
    assert!(busy.headers.contains_key("retry-after"));
    assert_eq!(app.ask_for_file(Method::HEAD, CONSOLE, &link).await.status, StatusCode::OK);
    drop(all);
    assert_eq!(app.open_link(&link).await.status, StatusCode::OK);

    // A bucket took over: a link that was mailed before still finds its file on this server.
    let with_bucket = async |endpoint: &str| {
        let mut config = app.state.config.clone();
        config.databases.backup = Some(BackupStorage { endpoint: endpoint.to_owned(), ..here.clone() });
        let passwords = oxarium_backend::password::PasswordService::with_params(4, 64, 1, 1).await.unwrap();
        let state = oxarium_backend::state::AppState::new(config, app.db.clone(), passwords).await.unwrap();
        TestApp { router: oxarium_backend::http::router(state.clone()), state, ..app.clone() }
    };
    let bucket = common::s3::FakeS3::start().await;
    let moved = with_bucket(&bucket.endpoint).await;
    assert!(moved.open_link(&link).await.text == bytes);
    assert!(bucket.requests.lock().unwrap().iter().any(|r| r.contains(&dump)), "asked first");
    let elsewhere = with_bucket("https://1.1.1.1").await;
    let link = Links::of(&elsewhere.state).await.unwrap().unwrap().to(&dump, "shop.dump", HOUR);
    assert!(link.starts_with("https://1.1.1.1/") && link.contains("X-Amz-Signature="), "{link}");
    std::fs::remove_dir_all(&data).unwrap();
}
