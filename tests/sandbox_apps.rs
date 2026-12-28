//! What a project's own code may do with sandboxes (contract sandboxes.md "From an app"): at the project's address, with
//! its secret key.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "common/sandboxes.rs"]
mod sandboxes;
#[path = "common/streams.rs"]
mod streams;

use std::time::Duration;

use axum::body::Body;
use common::server::DATABASES;
use common::{Auth, Resp, TestApp, build, never_comes};
use data_encoding::BASE64;
use http::header::{ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_ORIGIN, HOST, ORIGIN, RETRY_AFTER};
use http::{Method, Request, StatusCode};
use oxarium_backend::enduser;
use sandboxes::Site;
use serde_json::{Value, json};
use streams::{PROTOCOL, Person, Said, Server, asks, ended, listen, soon};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use uuid::Uuid;

const APPS_DOMAIN: &str = "apps.example.test";
/// What a server has that can have sign-in.
const SIGN_IN: [(&str, &str); 4] = [
    ("AUTH_DOMAIN", "auth.example.test"),
    ("AUTH_UPSTREAMS", "10.90.0.7:8081"),
    ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none"),
    ("MAIL_FROM", "Oxarium <login@example.test>"),
];
const RUNS: &str = "instance.exec";
const FILE: &str = "sandbox.file";
/// The bytes of a file, on a server's stream.
const BYTES: u8 = 4;

/// A project whose workspace has no sign-in, and its address.
async fn site() -> (Site, String) {
    let s = Site::with(&[&DATABASES[..], &SIGN_IN[..]].concat()).await;
    let host = host_of(&s, s.project).await;
    (s, host)
}

async fn host_of(s: &Site, project: Uuid) -> String {
    let label = "SELECT ref FROM projects WHERE id = $1";
    let label: String = sqlx::query_scalar(label).bind(project).fetch_one(&s.server.app.owner_db).await.unwrap();
    format!("{label}.{APPS_DOMAIN}")
}

fn owner(s: &Site) -> &Auth {
    &s.server.owner.auth
}

async fn signs_in(s: &Site, enabled: bool) {
    let settings = format!("/v1/workspaces/{}/auth", s.server.owner.workspace_id);
    let to = if enabled { json!({ "enabled": true, "slug": "kopi" }) } else { json!({ "enabled": false }) };
    s.server.app.put(&settings, owner(s), to).await.assert(StatusCode::OK, "");
}

/// The service that a request to `host` goes to.
async fn leads_to(s: &Site, host: &str) -> Option<Value> {
    s.server.router.snapshot().await.service_for(host).cloned()
}

/// A project's own code, with the secret key of one of its environments.
struct Code {
    /// The console's other listener, which serves the projects' addresses.
    app: TestApp,
    host: String,
    /// Where the address of its environment starts at that host.
    below: &'static str,
    key: String,
}

impl Code {
    /// The one in production, of a project whose code may have sandboxes.
    async fn of(s: &Site, host: &str) -> Self {
        s.sets(owner(s), "people_and_app").await.assert(StatusCode::OK, "");
        let router = enduser::runtime::router(s.server.app.state.clone());
        let app = TestApp { router, ..s.server.app.clone() };
        Self { app, host: host.to_owned(), below: "", key: key_of(s, s.prod).await }
    }

    /// Somebody else who calls the same listener.
    fn with(&self, host: &str, below: &'static str, key: &str) -> Self {
        Self { app: self.app.clone(), host: host.to_owned(), below, key: key.to_owned() }
    }

    fn asks(&self, method: Method, path: &str, body: Option<Value>) -> Request<Body> {
        let mut asked = build(method, &format!("{}{path}", self.below), &Auth::Bearer(self.key.clone()), body);
        asked.headers_mut().insert(HOST, self.host.parse().unwrap());
        asked
    }

    async fn calls(&self, method: Method, path: &str, body: Option<Value>) -> Resp {
        self.app.send(self.asks(method, path, body)).await
    }

    /// A call that goes on while the server of a sandbox says something.
    fn goes(&self, asked: Request<Body>) -> JoinHandle<Resp> {
        let app = self.app.clone();
        tokio::spawn(async move { app.send(asked).await })
    }

    /// One that waits for its server.
    async fn made(&self, s: &Site, mut body: Value) -> Value {
        (body["image"], body["wait_s"]) = (json!(s.image()), json!(0));
        let r = self.calls(Method::POST, "/v1/sandboxes", Some(body)).await;
        r.assert(StatusCode::CREATED, "");
        assert_eq!(r.body["state"], "starting", "{}", r.text);
        r.body
    }

    /// The ids of those that it finds.
    async fn finds(&self, query: &str) -> Vec<Value> {
        let r = self.calls(Method::GET, &format!("/v1/sandboxes{query}"), None).await;
        r.assert(StatusCode::OK, "");
        r.body["data"].as_array().unwrap().iter().map(|s| s["id"].clone()).collect()
    }
}

/// A new secret key of an environment.
async fn key_of(s: &Site, environment: Uuid) -> String {
    let path = format!("/v1/environments/{environment}/auth/secret-key/rotate");
    let made = s.server.app.post_empty(&path, owner(s)).await;
    made.assert(StatusCode::OK, "");
    made.body["secret_key"].as_str().unwrap().to_owned()
}

fn at(id: &Value, what: &str) -> String {
    format!("/v1/sandboxes/{}{what}", id.as_str().unwrap())
}

fn small() -> Value {
    json!({ "memory_mb": 128 })
}

fn done(exit_code: Option<i32>) -> Value {
    json!({ "ended": { "exit_code": exit_code, "problem": null, "truncated": false, "disk_full": false,
                       "files_truncated": false } })
}

// ------------------------------------------------------------------ the address

#[tokio::test]
async fn the_address_of_a_project_is_there_as_soon_as_its_code_may_have_sandboxes() {
    let (s, host) = site().await;
    let before = s.server.router.snapshot().await.generation();
    assert_eq!(leads_to(&s, &host).await, None);

    s.sets(owner(&s), "people_and_app").await.assert(StatusCode::OK, "");
    let routes = s.server.router.snapshot().await;
    assert!(routes.generation() > before);
    let calls = routes.service_for(&host).unwrap();
    assert_eq!(calls["platform"], "auth");
    assert_eq!(
        (&calls["upstreams"][0]["address"], &calls["upstreams"][0]["port"]),
        (&json!("10.90.0.7"), &json!(8081))
    );
    // A whole file goes through it, and somebody waits for a sandbox to run.
    let limits = &calls["limits"];
    assert_eq!((&limits["max_body_bytes"], &limits["response_head_timeout_s"]), (&json!(101 << 20), &json!(80)));

    // Whoever signs in there gets to the same place, and everybody else's address stays as it was.
    signs_in(&s, true).await;
    assert_eq!(leads_to(&s, &host).await.unwrap()["id"], calls["id"]);
    let sign_in = leads_to(&s, "kopi.auth.example.test").await.unwrap();
    assert!(sign_in["platform"] == "auth" && sign_in["id"] != calls["id"], "{sign_in}");
    s.sets(owner(&s), "people").await.assert(StatusCode::OK, "");
    assert_eq!(leads_to(&s, &host).await.unwrap(), sign_in);

    // Without the one and the other it is gone.
    signs_in(&s, false).await;
    assert_eq!(leads_to(&s, &host).await, None);
}

// ------------------------------------------------------------------ whose they are

#[tokio::test]
async fn code_sees_the_sandboxes_that_code_has_made_and_no_other() {
    let (s, host) = site().await;
    let code = Code::of(&s, &host).await;
    let staging = code.with(&host, "/preview/staging", &key_of(&s, s.staging).await);
    let body = json!({ "memory_mb": 128, "labels": { "user": "42" } });
    let mine = code.made(&s, body.clone()).await;
    assert_eq!((&mine["environment_id"], &mine["labels"]), (&json!(s.prod), &body["labels"]));
    assert_eq!(mine["created_by"], json!({ "type": "app", "id": null, "name": "Shop" }));
    let of_staging = staging.made(&s, small()).await;
    assert_eq!(of_staging["environment_id"], json!(s.staging));
    let of_somebody = s.made(owner(&s), s.prod, body).await;
    let runs = [&mine, &of_staging, &of_somebody].map(|one| Site::word(&one["id"], "running", &json!({})));
    s.says(&runs).await;

    assert_eq!(code.finds("").await, [mine["id"].clone()]);
    assert_eq!(code.finds("?label=user:42&state=running").await, [mine["id"].clone()]);
    assert_eq!(code.finds("?label=user:43").await, Vec::<Value>::new());
    assert_eq!(staging.finds("").await, [of_staging["id"].clone()]);
    let path = |what: &str| at(&mine["id"], what);
    let one = code.calls(Method::GET, &path(""), None).await;
    one.assert(StatusCode::OK, "");
    assert_eq!((&one.body["id"], &one.body["state"]), (&mine["id"], &json!("running")));
    code.calls(Method::POST, &path("/extend"), Some(json!({ "timeout_s": 3600 }))).await.assert(StatusCode::OK, "");
    // It may have an address for a port, but this server has no certificate for one.
    let port = code.calls(Method::POST, &path("/ports"), Some(json!({ "port": 80 }))).await;
    port.assert(StatusCode::CONFLICT, "no_address");

    // The others are not there for it, whatever it wants of them.
    let nobodys = json!(Uuid::now_v7());
    for id in [&of_staging["id"], &of_somebody["id"], &nobodys] {
        let command = json!({ "command": ["true"] });
        for (method, what, body) in [
            (Method::GET, "", None),
            (Method::DELETE, "", None),
            (Method::POST, "/extend", Some(json!({ "timeout_s": 600 }))),
            (Method::POST, "/ports", Some(json!({ "port": 80 }))),
            (Method::POST, "/commands", Some(command)),
            (Method::GET, "/files?path=a", None),
            (Method::PUT, "/files?path=a", None),
            (Method::DELETE, "/files?path=a", None),
        ] {
            code.calls(method, &at(id, what), body).await.assert(StatusCode::NOT_FOUND, "not_found");
        }
        let run = json!({ "sandbox_id": id, "command": ["true"] });
        code.calls(Method::POST, "/v1/sandboxes/run", Some(run)).await.assert(StatusCode::NOT_FOUND, "not_found");
    }
    assert!(s.orders().await.is_empty());

    // People see both, and may do with it what they may do with one of somebody else.
    assert_eq!(s.list(owner(&s), s.prod, "").await.0, [of_somebody["id"].clone(), mine["id"].clone()]);
    s.extend(owner(&s), &mine["id"], 7200).await.assert(StatusCode::OK, "");
    assert_eq!(s.audited("sandbox.entered").await[0]["resource"]["id"], mine["id"]);

    // It ends its own. There are too many of these for the audit log.
    code.calls(Method::DELETE, &path(""), None).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(s.ended_as(&mine["id"]).await, "ended");
    let made: Vec<_> = s.audited("sandbox.created").await.iter().map(|e| e["resource"]["id"].clone()).collect();
    assert_eq!((made, s.audited("sandbox.ended").await.len()), (vec![of_somebody["id"].clone()], 0));
}

// ------------------------------------------------------------------ the key

#[tokio::test]
async fn a_key_opens_nothing_but_its_own_address() {
    let (s, host) = site().await;
    let (app, ws) = (&s.server.app, s.server.owner.workspace_id);
    let code = Code::of(&s, &host).await;
    let (blog, blog_prod) = app.create_project(owner(&s), ws, "Blog").await;
    let switch = format!("/v1/projects/{blog}/deploy-settings");
    app.patch(&switch, owner(&s), json!({ "sandboxes": "people_and_app" })).await.assert(StatusCode::OK, "");
    let of_staging = key_of(&s, s.staging).await;
    let (blog_host, of_blog) = (host_of(&s, blog).await, key_of(&s, blog_prod).await);
    for (host, below, key) in
        [(&host, "", &code.key), (&host, "/preview/staging", &of_staging), (&blog_host, "", &of_blog)]
    {
        assert_eq!(code.with(host, below, key).finds("").await, Vec::<Value>::new());
    }

    // Everything else is the same as no key at all.
    let nobodys =
        format!("{}{}", &code.key[..code.key.len() - 4], if code.key.ends_with("0000") { "1111" } else { "0000" });
    let (_, token) = app.create_token(owner(&s), ws, &["sandboxes:run"], None).await;
    let Auth::Bearer(token) = token else { panic!("a token") };
    let mut said = Vec::new();
    for (below, key) in [
        ("/preview/staging", &code.key),
        ("", &of_staging),
        ("/preview/nothing", &of_staging),
        ("/preview/nothing", &code.key),
        ("", &of_blog),
        ("", &nobodys),
        ("", &token),
        ("", &String::new()),
    ] {
        let r = code.with(&host, below, key).calls(Method::GET, "/v1/sandboxes", None).await;
        r.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
        said.push([r.body["title"].clone(), r.body["detail"].clone()]);
    }
    assert!(said.iter().all(|words| *words == said[0]), "{said:?}");
    // Who asks comes before what they send: nobody waits for the body of a stranger.
    for path in ["/v1/sandboxes", "/v1/sandboxes/run"] {
        let mut asked = code.with(&host, "", &nobodys).asks(Method::POST, path, None);
        *asked.body_mut() = never_comes();
        soon(code.app.send(asked)).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    }

    // The workspace has no sign-in, so nothing else is there. The console's own calls never are.
    for path in ["/v1/me", "/v1/users", "/auth/v1/user", "/v1/sandboxesx", "/v1/sandboxes/a/b/c"] {
        code.calls(Method::GET, path, None).await.assert(StatusCode::NOT_FOUND, "not_found");
    }
    let of_console = format!("/v1/environments/{}/sandboxes", s.prod);
    code.calls(Method::GET, &of_console, None).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.get("/v1/sandboxes", &Auth::Bearer(code.key.clone())).await.assert(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn a_page_in_a_browser_opens_nothing_with_it() {
    let (s, host) = site().await;
    let code = Code::of(&s, &host).await;
    let own = format!("https://{host}");
    let sends = async |method: Method, of: &[(&'static str, &str)]| {
        let mut asked = code.asks(method, "/v1/sandboxes", None);
        for (name, value) in of {
            asked.headers_mut().insert(*name, value.parse().unwrap());
        }
        let r = code.app.send(asked).await;
        // It reads why.
        assert_eq!(r.headers[ACCESS_CONTROL_ALLOW_ORIGIN], "*", "{}", r.text);
        r
    };
    let may = sends(Method::OPTIONS, &[("origin", "https://shop.example")]).await;
    may.assert(StatusCode::NO_CONTENT, "");
    assert!(may.headers[ACCESS_CONTROL_ALLOW_HEADERS].to_str().unwrap().contains("authorization"));
    for of in [
        &[("origin", "https://shop.example")][..],
        &[("sec-fetch-site", "cross-site")],
        &[("origin", own.as_str()), ("sec-fetch-site", "same-origin")],
    ] {
        sends(Method::GET, of).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    // Whoever has it in a page has given it away, and the admins hear of it once.
    let mut heard = Vec::new();
    for _ in 0..500 {
        heard = s.audited("auth.key_in_browser").await;
        if !heard.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(heard.len(), 1, "{heard:?}");
    assert_eq!(heard[0]["metadata"]["environment_id"], json!(s.prod), "{heard:?}");

    // Some programs say that they come from the address that they call.
    sends(Method::GET, &[("origin", own.as_str())]).await.assert(StatusCode::OK, "");
}

#[tokio::test]
async fn an_admin_decides_whether_code_may() {
    let (s, host) = site().await;
    let code = Code::of(&s, &host).await;
    let mine = code.made(&s, small()).await["id"].clone();
    s.runs(&mine).await;
    for (switch, why) in [("people", "own code may not"), ("off", "switched off")] {
        s.sets(owner(&s), switch).await.assert(StatusCode::OK, "");
        // At once, and before anything of what it sends has come.
        let mut asked = code.asks(Method::POST, "/v1/sandboxes", None);
        *asked.body_mut() = never_comes();
        for r in [soon(code.app.send(asked)).await, code.calls(Method::GET, &at(&mine, ""), None).await] {
            r.assert(StatusCode::FORBIDDEN, "forbidden");
            assert!(r.body["detail"].as_str().unwrap().contains(why), "{}", r.text);
        }
        assert_eq!(s.ended_as(&mine).await, "switched_off");
    }
    s.sets(owner(&s), "people_and_app").await.assert(StatusCode::OK, "");
    assert_eq!(code.finds("?state=ended").await, [mine]);
    // An environment or a project that the platform has suspended has none.
    for table in ["environments", "projects"] {
        let suspends = format!("UPDATE {table} SET suspended_at = now()");
        sqlx::query(sqlx::AssertSqlSafe(suspends)).execute(&s.server.app.owner_db).await.unwrap();
        code.calls(Method::GET, "/v1/sandboxes", None).await.assert(StatusCode::CONFLICT, "project_suspended");
        let goes_on = format!("UPDATE {table} SET suspended_at = NULL");
        sqlx::query(sqlx::AssertSqlSafe(goes_on)).execute(&s.server.app.owner_db).await.unwrap();
    }
    assert_eq!(code.finds("?state=running").await, Vec::<Value>::new());
}

// ------------------------------------------------------------------ what it does in them

#[tokio::test]
async fn code_runs_commands_and_has_files_and_terminals() {
    let (s, host) = site().await;
    let code = Code::of(&s, &host).await;
    // One call, from a file to what a program says of it.
    let body = json!({
        "command": ["python", "main.py"], "files": { "main.py": "print(1)" }, "image": s.image(), "memory_mb": 128,
    });
    let answer = code.goes(code.asks(Method::POST, "/v1/sandboxes/run", Some(body)));
    let order = s.order(RUNS).await;
    let mut server = Server::joins(&s.server.node, &order).await;
    let id = order["params"]["instance_id"].clone();
    s.runs(&id).await;
    assert_eq!(server.told().await, json!({ "file": { "path": "main.py", "bytes": 8 } }));
    assert_eq!(server.hears().await, Some((BYTES, b"print(1)".to_vec())));
    assert_eq!(server.hears().await, Some((BYTES, vec![])));
    assert_eq!(server.told().await, json!({ "go": true }));
    server.word(json!({ "started": {} })).await;
    server.says(1, b"1\n").await;
    server.word(done(Some(0))).await;
    let r = soon(answer).await.unwrap();
    r.assert(StatusCode::OK, "");
    assert_eq!((&r.body["exit_code"], &r.body["stdout"]), (&json!(0), &json!("1\n")), "{}", r.text);
    s.is_gone(&id, "ended").await;

    // One that lives on: a command, a file, a terminal.
    let id = code.made(&s, small()).await["id"].clone();
    s.runs(&id).await;
    let command = json!({ "command": ["make"], "env": { "MODE": "test" } });
    let answer = code.goes(code.asks(Method::POST, &at(&id, "/commands"), Some(command)));
    let printed = json!({ "exit_code": 2, "stdout": BASE64.encode(b"no rule"), "stderr": "", "truncated": false });
    let order = s.does(RUNS, "succeeded", None, printed).await;
    assert_eq!((&order["params"]["instance_id"], &order["params"]["env"]), (&id, &json!({ "MODE": "test" })));
    let r = soon(answer).await.unwrap();
    r.assert(StatusCode::CREATED, "");
    assert_eq!((&r.body["exit_code"], &r.body["stdout"]), (&json!(2), &json!("no rule")));
    let again = format!("/commands/{}", order["id"].as_str().unwrap());
    assert_eq!(code.calls(Method::GET, &at(&id, &again), None).await.body, r.body);

    let mut asked = code.asks(Method::PUT, &at(&id, "/files?path=out/a"), None);
    *asked.body_mut() = Body::from(vec![7; 100_000]);
    let answer = code.goes(asked);
    let mut server = Server::joins(&s.server.node, &s.order(FILE).await).await;
    assert_eq!(server.told().await, json!({ "file": { "path": "out/a", "bytes": 100_000 } }));
    let mut came = 0;
    while let Some((BYTES, some)) = server.hears().await {
        if some.is_empty() {
            break;
        }
        came += some.len();
    }
    assert_eq!(came, 100_000);
    server.word(done(None)).await;
    soon(answer).await.unwrap().assert(StatusCode::NO_CONTENT, "");

    let mut asked =
        asks(listen(&code.app).await, &at(&id, "/terminal"), &Auth::Bearer(code.key.clone()), None, Some(PROTOCOL));
    asked.headers_mut().insert(HOST, host.parse().unwrap());
    // As the libraries of some languages do.
    asked.headers_mut().insert(ORIGIN, format!("https://{host}").parse().unwrap());
    let (ws, answer) = connect_async(asked).await.unwrap();
    let request_id = answer.headers()["x-request-id"].to_str().unwrap().to_owned();
    let mut person = Person { ws, request_id };
    person.says(json!({ "start": { "command": ["bash"] } })).await;
    let mut server = Server::joins(&s.server.node, &s.order(RUNS).await).await;
    server.word(json!({ "started": {} })).await;
    assert_eq!(person.hears().await, Said::Word(json!({ "started": { "instance_id": id } })));
    person.types(0, b"exit\r").await;
    assert_eq!(server.hears().await, Some((0, b"exit\r".to_vec())));
    server.word(json!({ "ended": { "exit_code": 0, "problem": null } })).await;
    assert_eq!(person.ends().await, ended(Some(0), None));
    // Nothing of all this is in the audit log.
    let audited = "SELECT count(*) FROM audit_events WHERE action LIKE 'sandbox.%'";
    assert_eq!(s.count(audited).await, 0);
}

// ------------------------------------------------------------------ how much of it at once

#[tokio::test]
async fn an_app_has_more_files_on_their_way_than_a_person_and_not_all_there_can_be() {
    let (s, host) = site().await;
    let code = Code::of(&s, &host).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(code.made(&s, small()).await["id"].clone());
    }
    s.says(&ids.iter().map(|id| Site::word(id, "running", &json!({}))).collect::<Vec<_>>()).await;
    // Eight in one sandbox at most. Their server does not come for them.
    let mut under_way = Vec::new();
    for id in ids[..2].iter().flat_map(|id| [id; 8]) {
        under_way.push(code.goes(code.asks(Method::GET, &at(id, "/files?path=a"), None)));
    }
    let open = "SELECT count(*) FROM service_commands WHERE ended_at IS NULL";
    soon(async {
        while s.count(open).await < 16 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let file = at(&ids[2], "/files?path=a");
    let r = code.calls(Method::GET, &file, None).await;
    r.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(r.body["detail"].as_str().unwrap().contains("At most 16"), "{}", r.text);
    // People have their own.
    let (app, asked) = (s.server.app.clone(), build(Method::GET, &file, owner(&s), None));
    let answer = tokio::spawn(async move { app.send(asked).await });
    soon(async {
        while s.count(open).await < 17 {
            assert!(!answer.is_finished(), "it was refused");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
}

/// Programs that send their head and nothing more, as many as are worked on at once.
#[tokio::test]
async fn nobody_who_signs_in_waits_for_the_calls_of_an_app() {
    let (s, host) = site().await;
    let code = Code::of(&s, &host).await;
    signs_in(&s, true).await;
    let listener = listen(&code.app).await;
    let head = format!(
        "POST /v1/sandboxes HTTP/1.1\r\nhost: {host}\r\nauthorization: Bearer {}\r\n\
         content-type: application/json\r\ncontent-length: 9\r\n\r\n",
        code.key
    );
    let waits = async || {
        let mut one = TcpStream::connect(listener).await.unwrap();
        one.write_all(head.as_bytes()).await.unwrap();
        one
    };
    let mut all = Vec::new();
    for _ in 0..256 {
        all.push(waits().await);
    }
    let refused = soon(async {
        loop {
            let r = code.calls(Method::GET, "/v1/sandboxes", None).await;
            if r.status != StatusCode::OK {
                break r;
            }
            // It may have come before the last of them and had its place: that one was refused, and here is another.
            all.push(waits().await);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    refused.assert(StatusCode::SERVICE_UNAVAILABLE, "overloaded");
    assert!(refused.headers.contains_key(RETRY_AFTER) && refused.headers.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN));
    // What people need to sign in at this address is there as before, and so is the console.
    code.calls(Method::GET, "/auth/v1/.well-known/jwks.json", None).await.assert(StatusCode::OK, "");
    assert!(s.list(owner(&s), s.prod, "").await.0.is_empty());
    drop(all);
    soon(async {
        while code.calls(Method::GET, "/v1/sandboxes", None).await.status != StatusCode::OK {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}
