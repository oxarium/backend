//! OB-02, more ways to be told (insights.md "Alerts"): Discord, Slack and signed webhooks, the
//! queue that stands before them, news that is no fault, and the rules for cron jobs and disks.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::response::Response;
use common::{Auth, OWNER_EMAIL, TestApp, User, never_comes};
use data_encoding::BASE64;
use http::{HeaderMap, StatusCode};
use oxarium_backend::alerts::{self, queue};
use oxarium_backend::crypto::derive;
use serde_json::{Value, json};
use uuid::Uuid;

/// What stands in every address here: found anywhere else, it has leaked.
const TOKEN: &str = "s3cr3tT0k3n";

struct Got {
    path: String,
    headers: HeaderMap,
    body: String,
}

/// A status, and `Retry-After` unless it is empty.
type Answer = (u16, &'static str);

/// Somebody's chat server. It keeps what it gets and takes everything, unless it is told to answer
/// otherwise: by the first part of the path, the status and `Retry-After` of its next answers.
#[derive(Clone, Default)]
struct Receiver {
    got: Arc<Mutex<Vec<Got>>>,
    answers: Arc<Mutex<HashMap<String, Vec<Answer>>>>,
}

async fn receive(State(receiver): State<Receiver>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = to_bytes(body, 1 << 20).await.unwrap();
    let path = parts.uri.to_string();
    let place = path.split('/').nth(1).unwrap_or_default().to_owned();
    receiver.got.lock().unwrap().push(Got {
        path,
        headers: parts.headers,
        body: String::from_utf8(body.to_vec()).unwrap(),
    });
    match place.as_str() {
        "silent" => std::future::pending().await,
        "endless" => return Response::new(never_comes()),
        _ => {}
    }
    let mut answers = receiver.answers.lock().unwrap();
    let next = answers.get_mut(&place).filter(|a| !a.is_empty()).map(|a| a.remove(0));
    let (status, after) = next.unwrap_or((204, ""));
    let mut answer = Response::builder().status(status);
    if !after.is_empty() {
        answer = answer.header("retry-after", after);
    }
    if status == 302 {
        answer = answer.header("location", "/elsewhere");
    }
    answer.body(Body::empty()).unwrap()
}

impl Receiver {
    async fn start() -> (Self, String) {
        let receiver = Self::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let app = Router::new().fallback(receive).with_state(receiver.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        (receiver, host)
    }

    fn will_answer(&self, place: &str, answers: &[Answer]) {
        self.answers.lock().unwrap().insert(place.to_owned(), answers.to_vec());
    }

    /// What has come to `place` since the last time.
    fn take(&self, place: &str) -> Vec<Got> {
        let mut got = self.got.lock().unwrap();
        let (here, others) = got.drain(..).partition(|g: &Got| g.path.split('/').nth(1) == Some(place));
        *got = others;
        here
    }

    fn bodies(&self, place: &str) -> Vec<Value> {
        self.take(place).iter().map(|g| serde_json::from_str(&g.body).unwrap()).collect()
    }

    /// The first lines of what Slack got.
    fn lines(&self, place: &str) -> Vec<String> {
        let first = |v: &Value| v["text"].as_str().unwrap().lines().next().unwrap().to_owned();
        self.bodies(place).iter().map(first).collect()
    }
}

struct Stage {
    app: TestApp,
    owner: User,
    receiver: Receiver,
    host: String,
    project: Uuid,
    production: Uuid,
}

impl Stage {
    async fn new(project: &str) -> Self {
        let (receiver, host) = Receiver::start().await;
        let app = TestApp::spawn_with(|env| {
            for (k, v) in [
                ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none"),
                ("MAIL_FROM", "Oxarium <alerts@example.test>"),
                ("MAIL_CAPTURE", "on"),
                ("APPS_DOMAIN", "apps.example.test"),
                ("OUTBOUND_ALLOW_HOSTS", host.as_str()),
            ] {
                env.insert(k.to_owned(), v.to_owned());
            }
        })
        .await;
        let owner = app.setup_owner().await;
        let (project, production) = app.create_project(&owner.auth, owner.workspace_id, project).await;
        Self { app, owner, receiver, host, project, production }
    }

    fn channels(&self) -> String {
        format!("/v1/workspaces/{}/alert-channels", self.owner.workspace_id)
    }

    fn url(&self, place: &str) -> String {
        format!("http://{}/{place}/{TOKEN}", self.host)
    }

    /// A channel of `kind` whose address begins with `place`, as the API answers it.
    async fn channel(&self, kind: &str, place: &str, more: Value) -> Value {
        let mut body = json!({ "type": kind, "url": self.url(place) });
        for (k, v) in more.as_object().into_iter().flatten() {
            body[k] = v.clone();
        }
        let r = self.app.post(&self.channels(), &self.owner.auth, body).await;
        r.assert(StatusCode::CREATED, "");
        r.body
    }

    /// The channel as it is now.
    async fn now(&self, channel: &Value) -> Value {
        let r = self.app.get(&self.channels(), &self.owner.auth).await;
        r.body["data"].as_array().unwrap().iter().find(|c| c["id"] == channel["id"]).unwrap().clone()
    }

    async fn sql(&self, sql: &'static str) {
        sqlx::raw_sql(sql).execute(&self.app.owner_db).await.unwrap();
    }

    /// A deployment that has just ended; `more`: `git`, `trigger`, `source_kind`, `source`, `age_s`.
    async fn deployment(&self, environment: Uuid, number: i32, status: &str, more: Value) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO deployments (id, number, workspace_id, project_id, environment_id, status, source_type, git, \
                                      trigger, source_kind, source_deployment_id, created_by_type, created_by_name, \
                                      created_at, finished_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'git', $7, $8, $9, $10, 'token', 'claude', \
                     now() - make_interval(secs => $11 + 48), now() - make_interval(secs => $11))",
        )
        .bind(id)
        .bind(number)
        .bind(self.owner.workspace_id)
        .bind(self.project)
        .bind(environment)
        .bind(status)
        .bind(more.get("git"))
        .bind(more["trigger"].as_str().unwrap_or("api"))
        .bind(more["source_kind"].as_str())
        .bind(more["source"].as_str().map(|s| s.parse::<Uuid>().unwrap()))
        .bind(more["age_s"].as_f64().unwrap_or(0.0))
        .execute(&self.app.owner_db)
        .await
        .unwrap();
        id
    }

    async fn service(&self, name: &str, kind: &str, public: bool) -> (Uuid, Uuid) {
        let (service, runtime) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO services (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, $4, $5)")
            .bind(service)
            .bind(self.project)
            .bind(self.owner.workspace_id)
            .bind(name)
            .bind(kind)
            .execute(&self.app.owner_db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes, public) \
             VALUES ($1, $2, $3, $4, 250, 268435456, $5)",
        )
        .bind(runtime)
        .bind(service)
        .bind(self.production)
        .bind(self.project)
        .bind(public)
        .execute(&self.app.owner_db)
        .await
        .unwrap();
        (service, runtime)
    }

    /// `n` ledgers that do not add up: as many alerts.
    async fn broken_ledgers(&self, n: i32) {
        sqlx::query(
            "INSERT INTO ledgers (id, workspace_id, name, unit, integrity_status, integrity_checked_at) \
             SELECT uuidv7(), $1, 'l' || right(replace(uuidv7()::text, '-', ''), 20), 'cr', 'failed', now() \
             FROM generate_series(1, $2)",
        )
        .bind(self.owner.workspace_id)
        .bind(n)
        .execute(&self.app.owner_db)
        .await
        .unwrap();
    }

    /// One pass, and every message that may be sent is sent.
    async fn tell(&self) {
        alerts::pass(&self.app.state).await.unwrap();
        queue::send_waiting(&self.app.state).await.unwrap();
    }

    async fn waiting(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM alert_messages").fetch_one(&self.app.owner_db).await.unwrap()
    }
}

/// Whether `got` is signed with `secret`, as Standard Webhooks has it.
fn signed(got: &Got, secret: &str) -> bool {
    let header = |name: &str| got.headers[name].to_str().unwrap();
    let key = BASE64.decode(secret.strip_prefix("whsec_").unwrap().as_bytes()).unwrap();
    let text = format!("{}.{}.{}", header("webhook-id"), header("webhook-timestamp"), got.body);
    header("webhook-signature") == format!("v1,{}", BASE64.encode(&derive(&key, text.as_bytes())))
}

/// Whoever deploys something for the first time is asked what of it is to run, and for the values that it needs.
#[tokio::test]
async fn a_first_deployment_that_only_asks_alerts_nobody() {
    let stage = Stage::new("Shop").await;
    stage.channel("slack", "slack", json!({})).await;
    let first = stage.deployment(stage.production, 1, "failed", json!({})).await;
    let says = async |message: &str, choice: Value, needs: Value| {
        let of = |value: Value| (!value.is_null()).then_some(value);
        sqlx::query("UPDATE deployments SET status_message = $2, choice = $3, needs = $4 WHERE id = $1")
            .bind(first)
            .bind(message)
            .bind(of(choice))
            .bind(of(needs))
            .execute(&stage.app.owner_db)
            .await
            .unwrap();
        stage.tell().await;
        stage.receiver.lines("slack")
    };
    let nobody: [&str; 0] = [];
    let needs = json!({ "variables": [{ "key": "SHOP", "example": "" }] });
    assert_eq!(says("detection_failed", json!({ "apps": [] }), Value::Null).await, nobody);
    assert_eq!(says("config_invalid", Value::Null, needs.clone()).await, nobody);

    // A build that has ended with an error is one, whatever its example of a `.env` lists.
    let fired = ["🔴 Firing: Deployment #1 of Shop failed"];
    assert_eq!(says("build_failed", Value::Null, needs.clone()).await, fired);
    assert_eq!(says("config_invalid", Value::Null, needs).await, ["✅ Resolved: Deployment #1 of Shop failed"]);
}

/// What somebody pushes later is not live then, and the version before goes on.
#[tokio::test]
async fn a_later_deployment_that_only_asks_is_an_alert() {
    let stage = Stage::new("Shop").await;
    stage.channel("slack", "slack", json!({})).await;
    let live = stage.deployment(stage.production, 1, "ready", json!({})).await;
    sqlx::query("UPDATE environments SET active_deployment_id = $2 WHERE id = $1")
        .bind(stage.production)
        .bind(live)
        .execute(&stage.app.owner_db)
        .await
        .unwrap();
    let next = stage.deployment(stage.production, 2, "failed", json!({})).await;
    sqlx::query("UPDATE deployments SET status_message = 'detection_failed', choice = '{}' WHERE id = $1")
        .bind(next)
        .execute(&stage.app.owner_db)
        .await
        .unwrap();
    stage.tell().await;
    assert_eq!(stage.receiver.lines("slack"), ["🔴 Firing: Deployment #2 of Shop failed"]);
}

#[tokio::test]
async fn every_type_of_channel_gets_its_own_words() {
    let stage = Stage::new("@everyone").await;
    let slack = stage.channel("slack", "slack", json!({})).await;
    let discord = stage.channel("discord", "api/webhooks/77", json!({ "deployments": true })).await;
    let webhook = stage.channel("webhook", "hook", json!({ "name": "Pager", "deployments": true })).await;
    let shown = |c: &Value| (c["name"].clone(), c["status"].clone(), c["deployments"].clone(), c["last_error"].clone());
    assert_eq!(shown(&slack), (json!("Slack"), json!("active"), json!(false), Value::Null));
    assert_eq!(shown(&discord), (json!("Discord"), json!("active"), json!(true), Value::Null));
    assert_eq!(shown(&webhook), (json!("Pager"), json!("active"), json!(true), Value::Null));
    assert_eq!(slack["url_hint"], json!(format!("{}/…{}", stage.host, &TOKEN[TOKEN.len() - 4..])));
    let secret = webhook["secret"].as_str().unwrap().to_owned();
    assert!(slack.get("secret").is_none() && discord.get("secret").is_none());

    let failed = stage.deployment(stage.production, 1, "failed", json!({})).await;
    stage.tell().await;
    let text = stage.receiver.bodies("slack")[0]["text"].as_str().unwrap().to_owned();
    let start = "🔴 Firing: Deployment #1 of @\u{200b}everyone failed\n\
                 Workspace: Acme · Project: @\u{200b}everyone\nSince ";
    assert!(text.starts_with(start) && text.ends_with(" UTC\nhttp://localhost:5180/w/acme/alerts"), "{text}");

    let discord = stage.receiver.bodies("api").remove(0);
    assert_eq!((&discord["username"], &discord["allowed_mentions"]), (&json!("Oxarium"), &json!({ "parse": [] })));
    let embed = &discord["embeds"][0];
    assert_eq!(
        (&embed["title"], &embed["url"], &embed["color"]),
        (
            &json!(r"Firing: Deployment #1 of \@everyone failed"),
            &json!("http://localhost:5180/w/acme/alerts"),
            &json!(0xd9_2d20)
        )
    );
    assert_eq!(embed["fields"][1], json!({ "name": "Project", "value": r"\@everyone", "inline": true }));

    let got = stage.receiver.take("hook").remove(0);
    assert!(signed(&got, &secret));
    assert_eq!(got.headers["content-type"], "application/json");
    let body: Value = serde_json::from_str(&got.body).unwrap();
    assert_eq!(body["id"], got.headers["webhook-id"].to_str().unwrap());
    assert_eq!((&body["type"], &body["text"]), (&json!("alert.firing"), &json!("Deployment #1 of @everyone failed")));
    assert_eq!(body["workspace"], json!({ "id": stage.owner.workspace_id, "slug": "acme", "name": "Acme" }));
    assert_eq!(body["project"], json!({ "id": stage.project, "name": "@everyone" }));
    assert_eq!(body["environment"], json!({ "id": stage.production, "name": "production" }));
    assert_eq!(
        (&body["alert"]["rule"], &body["alert"]["target"]),
        (&json!("deploy_failed"), &json!({ "type": "deployment", "id": failed, "name": "@everyone #1" }))
    );
    assert_eq!(
        (&body["alert"]["resolved_at"], &body["deployment"], &body["approval"], &body["missed"]),
        (&Value::Null, &Value::Null, &Value::Null, &json!(0))
    );

    // The next one goes live and ends the alert: whoever wants deployments hears that alone.
    let git =
        json!({ "sha": "0123abc", "branch": "main", "author": "sari", "message": "Faster checkout\n\nLong story" });
    let (service, _) = stage.service("web", "web", true).await;
    let live = stage.deployment(stage.production, 2, "ready", json!({ "git": git, "trigger": "github_push" })).await;
    sqlx::query(
        "INSERT INTO deployment_services (deployment_id, service_id, service_name, kind) VALUES ($1, $2, 'web', 'web')",
    )
    .bind(live)
    .bind(service)
    .execute(&stage.app.owner_db)
    .await
    .unwrap();
    stage.tell().await;
    assert_eq!(stage.receiver.lines("slack"), ["✅ Resolved: Deployment #1 of @\u{200b}everyone failed"]);
    let [body] = &stage.receiver.bodies("hook")[..] else { panic!("one message") };
    assert_eq!((&body["type"], &body["alert"]), (&json!("deployment.live"), &Value::Null));
    assert_eq!(body["text"], "Deployment #2 of @everyone is live");
    let address = body["deployment"]["address"].as_str().unwrap().to_owned();
    assert!(address.starts_with("https://web-") && address.contains(".apps.example.test"), "{address}");
    assert_eq!(
        body["deployment"],
        json!({ "id": live, "number": 2, "kind": "deploy", "services": ["web"], "started_by": "sari", "took_s": 48,
                "commit": { "sha": "0123abc", "branch": "main", "message": "Faster checkout" }, "address": address })
    );
    let page = format!("/p/{}/env/production/compute/deployments", stage.project);
    assert_eq!(body["url"], format!("http://localhost:5180/w/acme{page}"));
    let [discord] = &stage.receiver.bodies("api")[..] else { panic!("one message") };
    assert_eq!(discord["embeds"][0]["title"], r"Deployment #2 of \@everyone is live");
    assert_eq!(stage.waiting().await, 0);
    stage.tell().await;
    assert!(stage.receiver.got.lock().unwrap().is_empty(), "everything is told once");
}

/// A server that never answers holds up neither the pass nor another channel.
#[tokio::test]
async fn a_silent_server_holds_up_nobody() {
    let stage = Stage::new("Storefront").await;
    stage.channel("slack", "silent", json!({})).await;
    stage.channel("slack", "quick", json!({})).await;
    stage.channel("webhook", "endless", json!({})).await;
    let worker = tokio::spawn(queue::run(stage.app.state.clone()));
    let begun = Instant::now();
    for n in 1..=3 {
        stage.broken_ledgers(1).await;
        alerts::pass(&stage.app.state).await.unwrap();
        // An answer that begins and never ends has said all that counts.
        for place in ["quick", "endless"] {
            while stage.receiver.take(place).is_empty() {
                assert!(begun.elapsed() < Duration::from_secs(9), "{place} waits for the silent one at {n}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
    assert_eq!(stage.receiver.take("silent").len(), 1, "one after the other");
    // What the others got is noted a moment later.
    while stage.waiting().await > 3 {
        assert!(begun.elapsed() < Duration::from_secs(9), "{} still wait", stage.waiting().await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(stage.waiting().await, 3);
    worker.abort();
}

#[tokio::test]
async fn an_answer_decides_what_becomes_of_a_message() {
    let stage = Stage::new("Storefront").await;
    let error = |c: &Value| (c["status"].clone(), c["last_error"]["code"].clone(), c["last_error"]["status"].clone());
    let fine = (json!("active"), Value::Null, Value::Null);

    // Too much at once: again after a moment, under the same id.
    let busy = stage.channel("webhook", "busy", json!({})).await;
    stage.receiver.will_answer("busy", &[(429, "0.05"), (503, "0.05")]);
    stage.broken_ledgers(1).await;
    stage.tell().await;
    for _ in 0..2 {
        assert_eq!(error(&stage.now(&busy).await), fine, "no failure yet");
        tokio::time::sleep(Duration::from_millis(80)).await;
        queue::send_waiting(&stage.app.state).await.unwrap();
    }
    let got = stage.receiver.take("busy");
    assert_eq!(got.len(), 3);
    assert!(got.iter().all(|g| g.headers["webhook-id"] == got[0].headers["webhook-id"] && g.body == got[0].body));
    assert_eq!((error(&stage.now(&busy).await), stage.waiting().await), (fine.clone(), 0));

    // Three times nothing: it is lost, and the next one says so.
    stage.receiver.will_answer("busy", &[(500, "0"), (500, "0"), (500, "0")]);
    stage.broken_ledgers(1).await;
    stage.tell().await;
    assert_eq!(error(&stage.now(&busy).await), (json!("active"), json!("busy"), json!(500)));
    assert_eq!((stage.receiver.take("busy").len(), stage.waiting().await), (3, 0));
    for missed in [1, 0] {
        stage.broken_ledgers(1).await;
        stage.tell().await;
        assert_eq!(stage.receiver.bodies("busy")[0]["missed"], missed);
        assert_eq!(error(&stage.now(&busy).await), fine);
    }

    // Three that are refused, and the channel does not work. A redirect is not followed.
    let refused = stage.channel("slack", "refused", json!({})).await;
    stage.receiver.will_answer("refused", &[(302, ""), (400, ""), (404, "")]);
    for (answer, status, code) in [(302, "active", "refused"), (400, "active", "refused"), (404, "failing", "gone")] {
        stage.broken_ledgers(1).await;
        stage.tell().await;
        assert_eq!(error(&stage.now(&refused).await), (json!(status), json!(code), json!(answer)));
    }
    assert!(stage.receiver.take("elsewhere").is_empty());
    // One try for each message as long as that is so, until one arrives.
    stage.receiver.will_answer("refused", &[(503, "0")]);
    stage.broken_ledgers(1).await;
    stage.tell().await;
    assert_eq!(error(&stage.now(&refused).await), (json!("failing"), json!("busy"), json!(503)));
    assert_eq!(stage.receiver.take("refused").len(), 4);
    let test = format!("/v1/alert-channels/{}/test", refused["id"].as_str().unwrap());
    let r = stage.app.post_empty(&test, &stage.owner.auth).await;
    assert_eq!(r.body, json!({ "delivered": true, "error": null }));
    assert_eq!(error(&stage.now(&refused).await), fine);
    assert_eq!(stage.receiver.lines("refused").len(), 1);
    stage.broken_ledgers(1).await;
    stage.tell().await;
    let text = stage.receiver.bodies("refused")[0]["text"].as_str().unwrap().to_owned();
    assert!(text.contains("\n4 earlier messages are missing\n"), "a test does not say it: {text}");

    // Discord's webhook was removed there, which is said at once; another address begins anew.
    let gone = stage.channel("discord", "api/webhooks/77", json!({})).await;
    stage.receiver.will_answer("api", &[(404, "")]);
    let one = format!("/v1/alert-channels/{}", gone["id"].as_str().unwrap());
    let r = stage.app.post_empty(&format!("{one}/test"), &stage.owner.auth).await;
    assert_eq!(r.body["delivered"], false, "{}", r.text);
    assert_eq!(error(&stage.now(&gone).await), (json!("failing"), json!("gone"), json!(404)));
    let r = stage.app.patch(&one, &stage.owner.auth, json!({ "url": stage.url("api/webhooks/78") })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(error(&r.body), fine);
}

/// Many at once are one message for people, and one after the other for a program. More than fit
/// into the queue are counted.
#[tokio::test]
async fn many_at_once() {
    let stage = Stage::new("Storefront").await;
    stage.channel("slack", "slack", json!({})).await;
    stage.channel("webhook", "hook", json!({})).await;
    stage.app.post(&stage.channels(), &stage.owner.auth, json!({ "type": "email" })).await.ok();
    stage.broken_ledgers(60).await;
    stage.tell().await;
    let [slack] = &stage.receiver.bodies("slack")[..] else { panic!("one message") };
    let lines: Vec<&str> = slack["text"].as_str().unwrap().lines().collect();
    assert_eq!((lines[0], lines.len()), ("Acme: 60 alerts fired", 13));
    assert_eq!(lines[11..], ["and 50 more", "http://localhost:5180/w/acme/alerts"]);
    let bodies = stage.receiver.bodies("hook");
    let missed: Vec<&Value> = bodies.iter().map(|b| &b["missed"]).collect();
    assert_eq!((bodies.len(), missed[0], missed[1]), (50, &json!(10), &json!(0)));
    let mail = stage.app.state.mailer.captured();
    let subjects: Vec<&str> = mail.iter().filter(|m| m.to == OWNER_EMAIL).map(|m| m.subject.as_str()).collect();
    assert_eq!(subjects.last(), Some(&"[Oxarium] Acme: 60 alerts fired"));

    // Turned off, and what waits is dropped.
    let off = stage.channel("slack", "later", json!({})).await;
    stage.broken_ledgers(1).await;
    alerts::pass(&stage.app.state).await.unwrap();
    let one = format!("/v1/alert-channels/{}", off["id"].as_str().unwrap());
    stage.app.patch(&one, &stage.owner.auth, json!({ "enabled": false })).await.assert(StatusCode::OK, "");
    queue::send_waiting(&stage.app.state).await.unwrap();
    assert!(stage.receiver.take("later").is_empty());
    assert_eq!((stage.receiver.take("slack").len(), stage.waiting().await), (1, 0));
}

/// The address and the key are secrets: neither stands in an answer, an audit event or a row.
#[tokio::test]
async fn an_address_is_shown_nowhere() {
    let stage = Stage::new("Storefront").await;
    let (app, auth) = (&stage.app, &stage.owner.auth);
    let mut said = Vec::new();
    let webhook = stage.channel("webhook", "hook", json!({})).await;
    let first = webhook["secret"].as_str().unwrap().to_owned();
    said.push(json!({ "url_hint": webhook["url_hint"], "name": webhook["name"] }).to_string());
    said.push(stage.channel("slack", "slack", json!({})).await.to_string());
    let one = format!("/v1/alert-channels/{}", webhook["id"].as_str().unwrap());
    said.push(app.patch(&one, auth, json!({ "url": stage.url("other"), "approvals": true })).await.text);
    stage.receiver.will_answer("other", &[(403, "")]);
    said.push(app.post_empty(&format!("{one}/test"), auth).await.text);
    said.push(app.get(&stage.channels(), auth).await.text);

    // Another key: the old one ends at once.
    let r = app.post_empty(&format!("{one}/secret"), auth).await;
    r.assert(StatusCode::OK, "");
    let second = r.body["secret"].as_str().unwrap().to_owned();
    app.post_empty(&format!("{one}/test"), auth).await.ok();
    let got = stage.receiver.take("other");
    assert!(signed(&got[0], &first) && !signed(&got[0], &second));
    assert!(signed(&got[1], &second) && !signed(&got[1], &first));

    for table in ["alert_channels", "alert_messages", "audit_events"] {
        let rows =
            sqlx::AssertSqlSafe(format!("SELECT coalesce(string_agg(to_jsonb(t)::text, ' '), '') FROM {table} t"));
        said.push(sqlx::query_scalar(rows).fetch_one(&app.owner_db).await.unwrap());
    }
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM alert_channels WHERE position(convert_to($1, 'UTF8') IN url_sealed) > 0",
    )
    .bind(TOKEN)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(open, 0);
    for text in &said {
        for hidden in [TOKEN, &first["whsec_".len()..], &second["whsec_".len()..]] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }
    }
    let actions: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, metadata FROM audit_events WHERE action LIKE 'alert_channel.%' AND resource_id = $1 ORDER BY id",
    )
    .bind(webhook["id"].as_str().unwrap())
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    let names: Vec<&str> = actions.iter().map(|(a, _)| a.as_str()).collect();
    assert_eq!(names, ["alert_channel.created", "alert_channel.updated", "alert_channel.secret_rotated"]);
    assert_eq!((&actions[0].1["type"], &actions[0].1["host"]), (&json!("webhook"), &json!("127.0.0.1")));
    assert_eq!(actions[1].1["host"], "127.0.0.1");

    // People who may not change alerts, and programs, get to none of it.
    let viewer = app.add_member(auth, stage.owner.workspace_id, "viewer@example.test", "viewer").await;
    let (_, token) = app.create_token(auth, stage.owner.workspace_id, &["projects:read"], None).await;
    for other in [&viewer.auth, &token] {
        app.post_empty(&format!("{one}/secret"), other).await.assert(StatusCode::FORBIDDEN, "forbidden");
        let body = json!({ "type": "slack", "url": stage.url("slack") });
        app.post(&stage.channels(), other, body).await.assert(StatusCode::FORBIDDEN, "forbidden");
    }
    app.post_empty(&format!("{one}/secret"), &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");
    let slack = stage.channel("slack", "slack", json!({})).await;
    let secret = format!("/v1/alert-channels/{}/secret", slack["id"].as_str().unwrap());
    app.post_empty(&secret, auth).await.assert(StatusCode::CONFLICT, "conflict");
}

#[tokio::test]
async fn only_public_addresses_are_taken() {
    let stage = Stage::new("Storefront").await;
    let (app, auth) = (&stage.app, &stage.owner.auth);
    let discord = "https://discord.com/api/webhooks/77/token";
    for (body, field, code) in [
        (json!({ "type": "slack" }), "url", "required"),
        (json!({ "type": "slack", "url": null }), "url", "required"),
        (json!({ "type": "webhook", "url": 5 }), "url", "invalid_format"),
        (json!({ "type": "webhook", "url": "http://example.com/hook" }), "url", "invalid_format"),
        (json!({ "type": "webhook", "url": "https://10.0.0.1/hook" }), "url", "private_address"),
        (json!({ "type": "webhook", "url": "https://[::1]/hook" }), "url", "private_address"),
        (json!({ "type": "webhook", "url": "https://169.254.169.254/latest" }), "url", "private_address"),
        (json!({ "type": "discord", "url": "https://10.0.0.1/api/webhooks/77/token" }), "url", "invalid_format"),
        (json!({ "type": "email", "url": discord }), "url", "not_allowed"),
        (
            json!({ "type": "slack", "url": stage.url("slack"), "addresses": ["a@example.test"] }),
            "addresses",
            "not_allowed",
        ),
        (json!({ "type": "slack", "url": stage.url("slack"), "approvals": "yes" }), "approvals", "invalid_format"),
    ] {
        let r = app.post(&stage.channels(), auth, body.clone()).await;
        r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
        let error = &r.body["errors"][0];
        assert_eq!((&error["field"], &error["code"]), (&json!(field), &json!(code)), "{body}: {}", r.text);
    }
    let slack = stage.channel("slack", "slack", json!({})).await;
    let one = format!("/v1/alert-channels/{}", slack["id"].as_str().unwrap());
    let r = app.patch(&one, auth, json!({ "url": "https://192.168.1.1/hook" })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    assert_eq!(stage.now(&slack).await["url_hint"], slack["url_hint"]);
}

/// News is for those who asked for it, once, and not of what is long over.
#[tokio::test]
async fn news_is_told_once() {
    let stage = Stage::new("Storefront").await;
    let other = stage.app.create_project(&stage.owner.auth, stage.owner.workspace_id, "Blog").await.0;
    let news = json!({ "rules": [], "deployments": true, "approvals": true });
    stage.channel("slack", "news", news.clone()).await;
    stage.channel("slack", "faults", json!({})).await;
    let mut elsewhere = news;
    elsewhere["project_ids"] = json!([other]);
    stage.channel("slack", "blog", elsewhere).await;
    let preview = stage.app.create_environment(&stage.owner.auth, stage.project, "pr-7").await;

    let first = stage.deployment(stage.production, 1, "ready", json!({})).await;
    stage.deployment(stage.production, 2, "ready", json!({ "source_kind": "restart", "source": first })).await;
    stage.deployment(preview, 7, "ready", json!({})).await;
    let tried = stage.deployment(preview, 8, "ready", json!({})).await;
    stage.deployment(stage.production, 3, "ready", json!({ "source_kind": "promote", "source": tried })).await;
    stage.deployment(stage.production, 4, "ready", json!({ "source_kind": "rollback", "source": first })).await;
    stage.deployment(stage.production, 5, "building", json!({})).await;
    stage.deployment(stage.production, 6, "ready", json!({ "age_s": 4_000 })).await;
    stage.tell().await;
    assert_eq!(
        stage.receiver.lines("news"),
        [
            "🟢 Deployment #1 of Storefront is live",
            "🟢 Deployment #3 of Storefront is live, promoted from pr-7",
            "🟢 Storefront went back to deployment #1",
        ]
    );
    // It took longer than the pass: told when it is live.
    stage.sql("UPDATE deployments SET status = 'ready', finished_at = now() WHERE status = 'building'").await;
    stage.tell().await;
    assert_eq!(stage.receiver.lines("news"), ["🟢 Deployment #5 of Storefront is live"]);

    // An agent asks for something in production.
    let scopes = ["projects:read", "variables:read", "variables:write"];
    let (_, agent) = stage.app.create_token(&stage.owner.auth, stage.owner.workspace_id, &scopes, None).await;
    let variable = format!("/v1/environments/{}/variables/API_KEY", stage.production);
    let r = stage.app.put(&variable, &agent, json!({ "value": "hidden-value" })).await;
    r.assert(StatusCode::ACCEPTED, "");
    stage.tell().await;
    let [asked] = &stage.receiver.bodies("news")[..] else { panic!("one message") };
    let text = asked["text"].as_str().unwrap();
    assert!(text.starts_with("🟡 ci asks to set the variable API_KEY in Storefront\n"), "{text}");
    assert!(text.contains("\nUntil: ") && text.ends_with("\nhttp://localhost:5180/w/acme/approvals"), "{text}");
    assert!(!text.contains("hidden-value"));
    stage.tell().await;
    assert!(stage.receiver.take("news").is_empty() && stage.receiver.take("blog").is_empty());
    assert!(stage.receiver.take("faults").is_empty(), "nobody asked there");
}

#[tokio::test]
async fn a_failed_cron_job_is_an_alert() {
    let stage = Stage::new("Storefront").await;
    stage.channel("slack", "slack", json!({})).await;
    let (_, runtime) = stage.service("nightly", "cron", false).await;
    // `ago`: minutes since it ended.
    let run = async |ago: i32, state: &str, exit_code: Option<i32>, started: bool| {
        sqlx::query(
            "INSERT INTO cron_runs (id, runtime_id, scheduled_for, started_at, finished_at, state, exit_code) \
             VALUES (uuidv7(), $1, now() - make_interval(mins => $2), \
                     CASE WHEN $3 THEN now() - make_interval(mins => $2) END, now() - make_interval(mins => $2), $4, $5)",
        )
        .bind(runtime)
        .bind(ago)
        .bind(started)
        .bind(state)
        .bind(exit_code)
        .execute(&stage.app.owner_db)
        .await
        .unwrap();
    };
    let fired = async || {
        stage.tell().await;
        stage.receiver.lines("slack")
    };
    let nothing: [&str; 0] = [];

    run(3_000, "failed", Some(1), true).await;
    assert_eq!(fired().await, nothing, "it was so before anybody watched");
    run(300, "failed", Some(3), true).await;
    assert_eq!(fired().await, ["🔴 Firing: The cron job nightly failed with exit code 3"]);
    run(240, "timeout", None, true).await;
    assert_eq!(fired().await, nothing, "still broken");
    let summary = async || -> String {
        sqlx::query_scalar("SELECT summary FROM alerts WHERE rule = 'cron_failed'")
            .fetch_one(&stage.app.owner_db)
            .await
            .unwrap()
    };
    assert_eq!(summary().await, "The cron job nightly ran out of time");
    run(180, "failed", None, false).await;
    fired().await;
    assert_eq!(summary().await, "The cron job nightly did not start");

    // The next one succeeds, and stays so for a while.
    run(120, "succeeded", Some(0), true).await;
    run(60, "skipped_overlap", None, false).await;
    assert_eq!(fired().await, nothing);
    stage.sql("UPDATE alerts SET clear_since = now() - interval '11 minutes'").await;
    assert_eq!(fired().await, ["✅ Resolved: The cron job nightly did not start"]);
}

/// The people who run a server hear that its disk fills up before its databases stop.
#[tokio::test]
async fn a_full_disk_is_an_alert_for_those_who_run_the_server() {
    let stage = Stage::new("Storefront").await;
    stage.channel("slack", "slack", json!({})).await;
    sqlx::query(
        "INSERT INTO nodes (id, hostname, pool, status, health, cpu_millis, memory_bytes, disk_bytes, \
                            advertise_address, wg_public_key, wg_listen_port, ipam_index, overlay_address, \
                            instance_subnet) \
         VALUES (uuidv7(), 'home', 'system', 'ready', 'healthy', 2000, 2147483648, 107374182400, '192.0.2.1', 'key', \
                 51820, 1, '10.90.0.1', '10.91.1.0/24')",
    )
    .execute(&stage.app.owner_db)
    .await
    .unwrap();
    let full = async |percent: i64| {
        sqlx::query("UPDATE nodes SET usage = jsonb_build_object('disk_bytes_used', $1, 'disk_bytes_available', $2)")
            .bind(percent << 30)
            .bind((100 - percent) << 30)
            .execute(&stage.app.owner_db)
            .await
            .unwrap();
        stage.tell().await;
        stage.receiver.lines("slack")
    };
    let nothing: [&str; 0] = [];
    assert_eq!(full(84).await, nothing);
    assert_eq!(full(86).await, ["🔴 Firing: The disk of the server home is 86% full, 14 GB left"]);
    assert_eq!(full(83).await, nothing, "not much better");
    stage.sql("UPDATE alerts SET clear_since = now() - interval '11 minutes' WHERE clear_since IS NOT NULL").await;
    assert_eq!(full(83).await, nothing);
    assert_eq!(full(70).await, nothing);
    stage.sql("UPDATE alerts SET clear_since = now() - interval '11 minutes' WHERE clear_since IS NOT NULL").await;
    assert_eq!(full(70).await, ["✅ Resolved: The disk of the server home is 83% full, 17 GB left"]);

    // Somebody else's workspace has no servers.
    let rules = async |workspace: Uuid, auth: &Auth| -> Vec<String> {
        let r = stage.app.get(&format!("/v1/workspaces/{workspace}/alert-rules"), auth).await;
        r.body["data"].as_array().unwrap().iter().map(|r| r["rule"].as_str().unwrap().to_owned()).collect()
    };
    let ours = rules(stage.owner.workspace_id, &stage.owner.auth).await;
    assert!(ours.contains(&"server_disk_low".to_owned()), "{ours:?}");
    stage.sql("DELETE FROM operators").await;
    let theirs = rules(stage.owner.workspace_id, &stage.owner.auth).await;
    assert_eq!(theirs.len(), ours.len() - 1);
    assert!(!theirs.contains(&"server_disk_low".to_owned()));
}
