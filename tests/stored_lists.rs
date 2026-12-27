//! JSON that an app or its users have stored is read as the text it is. As values it takes many times that, and a page
//! of it, or a batch, holds the values of a hundred rows and more at once.
//!
//! Each test has a process of its own, whose memory is the measure (`common/memory.rs`). What it took stands in the
//! log of a run that is green, too.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use axum::Router;
use axum::body::{Body, Bytes};
use common::stack::Stack;
use common::{Auth, TestApp, build, memory};
use http::{Method, Request, StatusCode};
use oxarium_backend::billing::jobs;
use oxarium_backend::enduser::runtime;
use oxarium_backend::http::extract::PeerAddr;
use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;
use sqlx::PgConnection;
use tower::ServiceExt;
use uuid::Uuid;

/// The server's allocator (`main.rs`).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// The longest JSON that an attribute takes, and the longest metadata of a payment.
const ATTRIBUTE_MAX: usize = 8 << 10;
const METADATA_MAX: usize = 2 << 10;

/// JSON of `length` bytes at the most, of the kind that takes the most as values: an object for each seven bytes.
fn dense(length: usize) -> String {
    format!("[{}]", vec![r#"{"":0}"#; (length - 1) / 7].join(","))
}

/// The answer to a request, as it is.
async fn ask(router: Router, request: Request<Body>) -> Bytes {
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    axum::body::to_bytes(response.into_body(), 16 << 20).await.unwrap()
}

/// The answer to the console.
async fn console(app: &TestApp, path: &str, auth: &Auth) -> Bytes {
    let mut request = build(Method::GET, path, auth, None);
    request.extensions_mut().insert(PeerAddr(app.peer));
    ask(app.router.clone(), request).await
}

/// What a page of `length` bytes took, held to a part of what its values take.
fn check(what: &str, length: usize, took: u64, as_values: u64) {
    println!("{what}, {} KiB long: {took} KiB, as values {as_values} KiB", length >> 10);
    assert!(took * 4 <= as_values, "{what}: {took} KiB, as values {as_values} KiB");
}

struct Shop {
    stack: Stack,
    project: Uuid,
    environment: Uuid,
    /// The project's address, where its backend calls the server API.
    host: String,
    key: String,
}

impl Shop {
    async fn open() -> Self {
        // An address that needs no lookup; nothing is sent to it here.
        let stack = Stack::start_with(|env| {
            env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), "shop.example.test:443".to_owned());
        })
        .await;
        let (app, owner) = (&stack.app, &stack.owner);
        let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
        let r = app.post_empty(&format!("/v1/environments/{environment}/auth/secret-key/rotate"), &owner.auth).await;
        r.assert(StatusCode::OK, "");
        let key = r.body["secret_key"].as_str().unwrap().to_owned();
        let host = stack.api_host_of(project).await;
        Self { stack, project, environment, host, key }
    }

    /// As the project's backend asks.
    async fn server(&self, path: &str) -> Bytes {
        let request = Request::get(path).header("host", &self.host);
        let request = request.header("authorization", format!("Bearer {}", self.key));
        ask(runtime::router(self.stack.app.state.clone()), request.body(Body::empty()).unwrap()).await
    }
}

/// So many attributes, of 50 for the workspace and 50 for the project at the most.
async fn define(admin: &mut PgConnection, project: Uuid, many: i32, default: Option<String>) {
    sqlx::query(
        "INSERT INTO auth.attributes (id, name, type, scope, project_id, default_value) \
         SELECT uuidv7(), 'a' || n, 'json', CASE WHEN n > 50 THEN 'project' ELSE 'workspace' END, \
                CASE WHEN n > 50 THEN $1::uuid END, $2::jsonb FROM generate_series(1, $3) AS n",
    )
    .bind(project)
    .bind(default)
    .bind(many)
    .execute(admin)
    .await
    .unwrap();
}

#[tokio::test]
async fn users_and_definitions_are_listed_as_text() {
    if !memory::alone("users_and_definitions_are_listed_as_text") {
        return;
    }
    let shop = Shop::open().await;
    let people = shop.stack.users(101).await;
    shop.stack.join(shop.project, &people).await;
    let notes = Uuid::now_v7();
    let mut admin = shop.stack.admin().await;
    sqlx::query(
        "INSERT INTO auth.attributes (id, name, type, scope, project_id, writable_by) \
         VALUES ($1, 'notes', 'json', 'project', $2, 'user')",
    )
    .bind(notes)
    .bind(shop.project)
    .execute(&mut admin)
    .await
    .unwrap();
    // What each of them may write without an account on the console.
    sqlx::query(
        "INSERT INTO auth.user_attributes (user_id, attribute_id, project_id, value) \
         SELECT person, $2, $3, $4::jsonb FROM unnest($1::uuid[]) AS person",
    )
    .bind(&people)
    .bind(notes)
    .bind(shop.project)
    .bind(dense(ATTRIBUTE_MAX))
    .execute(&mut admin)
    .await
    .unwrap();

    // What the first request leaves for good is there before.
    shop.server("/v1/users?limit=1").await;
    let (answer, took) = memory::most(shop.server("/v1/users?limit=100")).await;
    let (page, as_values) = memory::most(async { serde_json::from_slice::<Value>(&answer).unwrap() }).await;
    check("a page of users", answer.len(), took, as_values);
    let listed = page["data"].as_array().unwrap();
    assert_eq!(listed.len(), 100);
    let written: Value = serde_json::from_str(&dense(ATTRIBUTE_MAX)).unwrap();
    assert!(listed.iter().all(|user| user["attributes"]["notes"] == written), "what was written is answered");
    // The page after it begins behind the last one of this.
    let next = format!("/v1/users?limit=100&cursor={}", page["next_cursor"].as_str().unwrap());
    let rest: Value = serde_json::from_slice(&shop.server(&next).await).unwrap();
    let rest = rest["data"].as_array().unwrap();
    assert!(rest.len() == 1 && listed.iter().all(|user| user["id"] != rest[0]["id"]));
    drop(page);

    // As many definitions as a workspace and a project may have, each with the longest default.
    let auth = shop.stack.owner.auth.clone();
    let path = format!("/v1/projects/{}/attributes", shop.project);
    console(&shop.stack.app, &path, &auth).await;
    define(&mut admin, shop.project, 99, Some(dense(ATTRIBUTE_MAX))).await;
    let (answer, took) = memory::most(console(&shop.stack.app, &path, &auth)).await;
    let (list, as_values) = memory::most(async { serde_json::from_slice::<Value>(&answer).unwrap() }).await;
    check("a project's attributes", answer.len(), took, as_values);
    assert_eq!(list["data"].as_array().unwrap().len(), 100);
    shop.stack.teardown().await;
}

/// A user may have a hundred attributes, 800 KiB as they were written.
#[tokio::test]
async fn a_page_of_users_ends_early_when_they_are_long() {
    #[derive(Deserialize)]
    struct User {
        id: Uuid,
    }
    #[derive(Deserialize)]
    struct Page {
        data: Vec<User>,
        next_cursor: Option<String>,
    }
    let shop = Shop::open().await;
    let mut people = shop.stack.users(12).await;
    shop.stack.join(shop.project, &people).await;
    let mut admin = shop.stack.admin().await;
    define(&mut admin, shop.project, 100, None).await;
    sqlx::query(
        "INSERT INTO auth.user_attributes (user_id, attribute_id, project_id, value) \
         SELECT person, a.id, a.project_id, $2::jsonb FROM unnest($1::uuid[]) AS person CROSS JOIN auth.attributes a",
    )
    .bind(&people)
    .bind(dense(ATTRIBUTE_MAX))
    .execute(&mut admin)
    .await
    .unwrap();

    let (mut listed, mut next, mut pages) = (Vec::new(), String::new(), 0);
    loop {
        let answer = shop.server(&format!("/v1/users?limit=100{next}")).await;
        let page: Page = serde_json::from_slice(&answer).unwrap();
        println!("a page of {} users: {} KiB", page.data.len(), answer.len() >> 10);
        assert!(!page.data.is_empty() && answer.len() < (4 << 20) + 1024);
        listed.extend(page.data.iter().map(|user| user.id));
        pages += 1;
        let Some(cursor) = page.next_cursor else { break };
        next = format!("&cursor={cursor}");
    }
    assert!(pages >= 3, "{pages}");
    // They have all joined at once: by id then, the highest first.
    people.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(listed, people, "each of them once");
    shop.stack.teardown().await;
}

#[tokio::test]
async fn payments_are_read_with_their_metadata_as_text() {
    if !memory::alone("payments_are_read_with_their_metadata_as_text") {
        return;
    }
    let shop = Shop::open().await;
    let (state, workspace) = (&shop.stack.app.state, shop.stack.owner.workspace_id);
    shop.stack.hook(shop.environment, "https://shop.example.test/hook").await;
    let metadata = format!(r#"{{"cart":{}}}"#, dense(METADATA_MAX - r#"{"cart":}"#.len()));
    let mut admin = shop.stack.admin().await;
    let add = |count: i32| {
        sqlx::query(
            "INSERT INTO billing.payments (id, project_id, environment_id, reference, mode, amount, currency, \
                                           product_id, product_key, product_name, kind, price_version, metadata, \
                                           expires_at) \
             SELECT uuidv7(), $1, $2, 'SHOP-' || $4 || '-' || n, 'test', 1000, 'IDR', uuidv7(), 'pro', 'Pro', \
                    'one_time', 1, $3::jsonb, now() - interval '1 minute' FROM generate_series(1, $4) AS n",
        )
        .bind(shop.project)
        .bind(shop.environment)
        .bind(metadata.clone())
        .bind(count)
    };
    // One goes all the way first, for what that leaves for good.
    add(1).execute(&mut admin).await.unwrap();
    shop.server("/v1/payments?limit=1").await;
    jobs::reconcile_workspace(state, workspace).await.unwrap();
    assert_eq!(jobs::relay_outbox(state, workspace).await.unwrap(), 1);

    add(200).execute(&mut admin).await.unwrap();
    let (one, many) = (serde_json::from_str::<Value>(&metadata).unwrap(), 200);
    let (kept, as_values) = memory::most(async { vec![one; many] }).await;
    let (answer, took) = memory::most(shop.server("/v1/payments?limit=100")).await;
    check("a page of payments", answer.len(), took, as_values / 2);
    let page: Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(page["data"].as_array().unwrap().len(), 100);
    // They are past their time: closed, each with an event that carries the metadata.
    let ((), took) = memory::most(async { jobs::reconcile_workspace(state, workspace).await.unwrap() }).await;
    check("200 payments that expire", many * metadata.len(), took, as_values);
    let (moved, took) = memory::most(async { jobs::relay_outbox(state, workspace).await.unwrap() }).await;
    check("200 events of payments", many * metadata.len(), took, as_values);
    assert_eq!(moved, many);
    let whole: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM webhook_events \
          WHERE type = 'payment.expired' AND body::jsonb #> '{data,payment,metadata}' = $1::jsonb",
    )
    .bind(&metadata)
    .fetch_one(&shop.stack.app.db)
    .await
    .unwrap();
    assert_eq!(whole, 201, "each event has the metadata that was stored");
    drop(kept);
    shop.stack.teardown().await;
}

/// An import's report names what its source has, and a page is not to hold a hundred long ones.
#[tokio::test]
async fn a_page_of_imports_ends_early_when_their_reports_are_long() {
    if !memory::alone("a_page_of_imports_ends_early_when_their_reports_are_long") {
        return;
    }
    #[derive(Deserialize)]
    struct Import<'a> {
        id: Uuid,
        #[serde(borrow)]
        report: &'a RawValue,
    }
    #[derive(Deserialize)]
    struct Page<'a> {
        #[serde(borrow)]
        data: Vec<Import<'a>>,
        next_cursor: Option<&'a str>,
    }
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let path = format!("/v1/projects/{project}/imports?limit=100");
    let mut kept: Vec<Uuid> = (0..8).map(|_| Uuid::now_v7()).collect();
    kept.sort_unstable_by(|a, b| b.cmp(a));
    let add = |report: String| {
        sqlx::query(
            "INSERT INTO imports (id, workspace_id, project_id, sources, state, report, created_by_type, \
                                  created_by_name) \
             SELECT id, $2, $3, '{supabase}', 'failed', $4::jsonb, 'system', 'test' FROM unnest($1::uuid[]) AS id",
        )
        .bind(kept.clone())
        .bind(owner.workspace_id)
        .bind(project)
        .bind(report)
    };
    add("{}".to_owned()).execute(&app.owner_db).await.unwrap();
    let short = console(&app, &path, &owner.auth).await;
    let page: Page = serde_json::from_slice(&short).unwrap();
    assert!(page.data.len() == 8 && page.next_cursor.is_none(), "short reports are all on one page");
    sqlx::query("DELETE FROM imports").execute(&app.owner_db).await.unwrap();

    // Four of them are more than a page is to hold.
    add(format!(r#"{{"database":{{"failed":{}}}}}"#, dense(1 << 20))).execute(&app.owner_db).await.unwrap();
    let (mut listed, mut next) = (Vec::new(), String::new());
    loop {
        let (answer, took) = memory::most(console(&app, &format!("{path}{next}"), &owner.auth)).await;
        println!("a page of imports, {} KiB long: {took} KiB", answer.len() >> 10);
        assert!(took <= 64 << 10, "{took} KiB");
        let page: Page = serde_json::from_slice(&answer).unwrap();
        assert!(page.data.len() <= 3 && page.data.iter().all(|import| import.report.get().len() > 1 << 20));
        listed.extend(page.data.iter().map(|import| import.id));
        let Some(cursor) = page.next_cursor else { break };
        next = format!("&cursor={cursor}");
    }
    assert_eq!(listed, kept, "each of them once, the newest first");
}
