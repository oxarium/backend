//! The page of one user is answered as the text that is stored. A user may have a hundred attributes that hold 8 KiB of
//! any JSON each, and as values they take a hundred times that.
//!
//! The test has a process of its own, whose memory is the measure (`common/memory.rs`). What each page took stands in
//! the log of a run that is green, too.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use axum::body::{Body, Bytes};
use common::stack::api_host;
use common::{build, memory};
use http::{Method, Request, StatusCode};
use oxarium_backend::enduser::runtime;
use oxarium_backend::http::extract::PeerAddr;
use serde_json::{Value, json};
use tower::ServiceExt;
use two_projects::{Site, site};
use uuid::Uuid;

/// The server's allocator (`main.rs`).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// JSON as long as an attribute may be, of the kind that takes the most as values: an object for each seven bytes.
fn worst() -> String {
    format!("[{}0]", r#"{"":0},"#.repeat((8 * 1024 - 3) / 7))
}

/// Who asks: the user with a token, the project's backend with its key, or the owner at the console.
enum By {
    User(String),
    Server,
    Console,
}

struct Page {
    by: By,
    method: Method,
    path: String,
    body: Option<Value>,
}

impl Page {
    /// The answer, as it is.
    async fn ask(&self, site: &Site) -> Bytes {
        let app = &site.stack.app;
        let (router, mut request) = match &self.by {
            By::User(token) => (runtime::router(app.state.clone()), self.with(site, token)),
            By::Server => (runtime::router(app.state.clone()), self.with(site, &site.a_secret)),
            By::Console => {
                let owner = &site.stack.owner.auth;
                (app.router.clone(), build(self.method.clone(), &self.path, owner, self.body.clone()))
            }
        };
        request.extensions_mut().insert(PeerAddr(app.peer));
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let answer = axum::body::to_bytes(response.into_body(), 4 << 20).await.unwrap();
        let start = &answer[..answer.len().min(1_000)];
        assert_eq!(status, StatusCode::OK, "{} {}: {}", self.method, self.path, String::from_utf8_lossy(start));
        answer
    }

    /// The request to the project's own address.
    fn with(&self, site: &Site, token: &str) -> Request<Body> {
        Request::builder()
            .method(&self.method)
            .uri(&self.path)
            .header("host", api_host(&site.a))
            .header("apikey", &site.a)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(self.body.as_ref().map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap()
    }
}

#[tokio::test]
async fn the_page_of_one_user_stays_text() {
    if !memory::alone("the_page_of_one_user_stays_text") {
        return;
    }
    let site = site().await;
    let signed = site.sign_in(&site.a, "").await;
    assert_eq!(signed.status, StatusCode::OK, "{}", signed.text);
    let token = signed.body["access_token"].as_str().unwrap();
    let mut admin = site.stack.admin().await;
    let person: Uuid = sqlx::query_scalar("SELECT user_id FROM auth.consents WHERE project_id = $1")
        .bind(site.a_id)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    // As many definitions as a workspace and a project may have.
    sqlx::query(
        "INSERT INTO auth.attributes (id, name, type, scope, project_id, writable_by) \
         SELECT uuidv7(), 'a' || n, 'json', CASE WHEN n > 50 THEN 'project' ELSE 'workspace' END, \
                CASE WHEN n > 50 THEN $1::uuid END, 'user' FROM generate_series(1, 100) AS n",
    )
    .bind(site.a_id)
    .execute(&mut admin)
    .await
    .unwrap();

    let account = signed.body["user"]["id"].as_str().unwrap();
    let (project, workspace) = (site.a_id, site.stack.owner.workspace_id);
    let of_account = format!("/v1/projects/{project}/users/{account}");
    let of_person = format!("/v1/workspaces/{workspace}/users/{person}");
    let user = || By::User(token.to_owned());
    let get = |by, path: String| Page { by, method: Method::GET, path, body: None };
    let write = |by, path: String, body| Page { by, method: Method::PATCH, path, body: Some(body) };
    let pages = [
        get(user(), "/v1/me".to_owned()),
        get(By::Server, format!("/v1/users/{account}")),
        get(By::Console, of_account.clone()),
        get(By::Console, format!("{of_account}/export")),
        get(By::Console, format!("{of_person}?project_id={project}")),
        get(By::Console, format!("{of_person}/export")),
        write(user(), "/v1/me/attributes".to_owned(), json!({ "attributes": { "a51": [1] } })),
        write(By::Server, format!("/v1/users/{account}/attributes"), json!({ "attributes": { "a52": [1] } })),
        write(By::Console, format!("{of_account}/attributes"), json!({ "a53": [1] })),
        write(By::Console, format!("{of_person}/attributes?project_id={project}"), json!({ "a54": [1] })),
    ];
    // What a first request leaves for good is there before.
    for page in &pages {
        page.ask(&site).await;
    }
    sqlx::query(
        "INSERT INTO auth.user_attributes (user_id, attribute_id, project_id, value) \
         SELECT $1, id, project_id, CASE name WHEN 'a1' THEN '{\"n\": 1.50}' ELSE $2::jsonb END FROM auth.attributes \
         ON CONFLICT (user_id, attribute_id) DO UPDATE SET value = EXCLUDED.value",
    )
    .bind(person)
    .bind(worst())
    .execute(&mut admin)
    .await
    .unwrap();

    let mut taken = Vec::new();
    let mut longest = Bytes::new();
    for page in &pages {
        let (answer, took) = memory::most(page.ask(&site)).await;
        let text = std::str::from_utf8(&answer).unwrap();
        assert!(text.contains(r#""n": 1.50"#), "{}: a number stays as it was written", page.path);
        taken.push((format!("{} {}", page.method, page.path), answer.len() >> 10, took));
        if answer.len() > longest.len() {
            longest = answer;
        }
    }
    let (values, as_values) = memory::most(async { serde_json::from_slice::<Value>(&longest).unwrap() }).await;
    assert!(longest.len() > 800 << 10 && values.is_object());
    println!("{} KiB as values: {as_values} KiB", longest.len() >> 10);
    for (page, length, took) in &taken {
        println!("{page}, {length} KiB long: {took} KiB");
    }
    let much: Vec<_> = taken.iter().filter(|(_, _, took)| took * 4 > as_values).collect();
    assert!(much.is_empty(), "as values {as_values} KiB: {much:?}");
    site.stack.teardown().await;
}
