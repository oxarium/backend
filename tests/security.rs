//! Security regressions from a security review:
//! every `/v1/admin/*` route of the router table is the operators' alone, a manual transfer
//! can't be both rejected and paid, and concurrent proof uploads store no orphans.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use common::stack::{HOST, Stack};
use common::{Auth, Resp, TestApp};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

/// The router table as written: `(method, path)` of every `/v1/admin` route.
fn admin_routes() -> Vec<(Method, String)> {
    let source = include_str!("../src/http/mod.rs");
    let mut routes = Vec::new();
    let mut rest = source;
    while let Some(start) = rest.find("\"/v1/admin") {
        let after = &rest[start + 1..];
        let end = after.find('"').unwrap();
        let path = &after[..end];
        let tail = &after[end..];
        let scope = &tail[..tail.find(".route(").unwrap_or(tail.len()).min(400)];
        for (name, method) in [
            ("get(", Method::GET),
            ("post(", Method::POST),
            ("put(", Method::PUT),
            ("patch(", Method::PATCH),
            ("delete(", Method::DELETE),
        ] {
            let called = scope.match_indices(name).any(|(i, _)| {
                i == 0 || !scope.as_bytes()[i - 1].is_ascii_alphanumeric() && scope.as_bytes()[i - 1] != b'_'
            });
            if called {
                routes.push((method, path.to_owned()));
            }
        }
        rest = &after[end..];
    }
    routes
}

/// A concrete path: every `{param}` gets a value of its kind.
fn concrete(path: &str) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let close = rest[open..].find('}').unwrap() + open;
        out.push_str(if &rest[open + 1..close] == "plan" { "pro" } else { "0190a000-0000-7000-8000-000000000001" });
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

#[tokio::test]
async fn every_admin_route_is_for_operators_only() {
    // Both editions. Cloud mode mounts every admin route; self-host answers 404 to the cloud-only
    // ones (cloud_mode.rs), and a 404 refuses too.
    for cloud in [true, false] {
        let app = if cloud { TestApp::spawn_cloud().await } else { TestApp::spawn().await };
        let owner = app.setup_owner().await; // the first account is the instance's operator
        let member = app.add_member(&owner.auth, owner.workspace_id, "admin@example.com", "admin").await;
        let (_, member_token) = app.create_token(&member.auth, owner.workspace_id, &["projects:read"], None).await;
        let routes = admin_routes();
        assert!(routes.len() >= 50, "the router table was not read: {routes:?}");

        let mut wrong = Vec::new();
        for (method, path) in &routes {
            let uri = concrete(path);
            let body = (*method != Method::GET && *method != Method::DELETE).then(|| json!({}));
            for (who, auth, status, code) in [
                ("nobody", &Auth::None, StatusCode::UNAUTHORIZED, "unauthenticated"),
                ("a workspace admin", &member.auth, StatusCode::NOT_FOUND, "not_found"),
                ("a workspace admin's token", &member_token, StatusCode::NOT_FOUND, "not_found"),
            ] {
                let r = app.call(method.clone(), &uri, auth, body.clone()).await;
                // A cross-site check that refuses first is a refusal too.
                let refused_early = r.status == StatusCode::FORBIDDEN && r.code() == "csrf_rejected";
                let not_mounted = !cloud && r.status == StatusCode::NOT_FOUND && r.code() == "not_found";
                if (r.status != status || r.code() != code) && !refused_early && !not_mounted {
                    wrong.push(format!("{method} {path} as {who}: {} {}", r.status, r.text));
                }
            }
        }
        let edition = if cloud { "cloud" } else { "self-host" };
        assert!(wrong.is_empty(), "{edition}: {} of {} checks:\n{}", wrong.len(), routes.len() * 3, wrong.join("\n"));
    }
}

/// A shop with a live manual-transfer connection and a one-time product.
struct Shop {
    stack: Stack,
    project: Uuid,
    key: String,
}

impl Shop {
    async fn open() -> Self {
        let stack = Stack::start_with(|vars| {
            vars.insert("MAIL_CAPTURE".to_owned(), "on".to_owned());
        })
        .await;
        let (app, owner) = (&stack.app, &stack.owner);
        let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Acme Shop").await;
        let r = app.post_empty(&format!("/v1/environments/{environment}/auth/secret-key/rotate"), &owner.auth).await;
        r.assert(StatusCode::OK, "");
        let key = r.body["secret_key"].as_str().unwrap().to_owned();
        let bank = json!({ "methods": ["manual_transfer"],
            "bank": { "name": "BCA", "account_number": "1234567890", "account_holder": "PT Acme" } });
        app.put(&format!("/v1/projects/{project}/billing/connections/manual/live"), &owner.auth, bank)
            .await
            .assert(StatusCode::OK, "");
        let product = json!({ "key": "course", "name": "Course", "kind": "one_time", "amount": 250_000, "entitlement": "course" });
        let r = app.post(&format!("/v1/projects/{project}/products"), &owner.auth, product).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        Self { stack, project, key }
    }

    async fn send(&self, req: Request<Body>) -> Resp {
        let router = oxarium_backend::enduser::runtime::router(self.stack.app.state.clone());
        let response = router.oneshot(req).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Resp { status, headers, body, text }
    }

    /// A pending manual transfer: `(payment id, checkout page path)`.
    async fn transfer(&self, key: &str) -> (String, String) {
        let user = self.stack.account(self.project, &format!("{key}@example.com")).await;
        let req = Request::post("/v1/checkouts")
            .header("host", self.stack.api_host_of(self.project).await)
            .header("authorization", format!("Bearer {}", self.key))
            .header("idempotency-key", format!("security-{key}-0001"))
            .header("content-type", "application/json")
            .body(Body::from(json!({ "product": "course", "user_id": user }).to_string()))
            .unwrap();
        let r = self.send(req).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        let id = r.body["payment"]["id"].as_str().unwrap().to_owned();
        let path = r.body["checkout_url"].as_str().unwrap()[format!("https://{HOST}").len()..].to_owned();
        let req = Request::post(format!("{path}/method"))
            .header("host", HOST)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from("method=manual_transfer"))
            .unwrap();
        assert_eq!(self.send(req).await.status, StatusCode::SEE_OTHER);
        (id, path)
    }

    async fn upload(&self, path: &str) -> StatusCode {
        let boundary = "----oxariumsecurityboundary";
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"proof\"; filename=\"p.png\"\r\n\
             Content-Type: image/png\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(b"\x89PNG\r\n\x1a\n-not-really-a-picture-");
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let req = Request::post(format!("{path}/proof"))
            .header("host", HOST)
            .header("content-type", format!("multipart/form-data; boundary={boundary}"))
            .body(Body::from(body))
            .unwrap();
        self.send(req).await.status
    }

    async fn status(&self, id: &str) -> Value {
        let r =
            self.stack.app.get(&format!("/v1/projects/{}/payments/{id}", self.project), &self.stack.owner.auth).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body["status"].clone()
    }
}

// A rejection that lands first leaves the payment `failed`; the racing
// approval must not mark it paid (a reviewed settle takes only `awaiting_review`).
#[tokio::test]
async fn an_approval_racing_a_rejection_never_pays_a_rejected_transfer() {
    let shop = Shop::open().await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    for round in 0..4 {
        let (id, path) = shop.transfer(&format!("race{round}")).await;
        assert_eq!(shop.upload(&path).await, StatusCode::SEE_OTHER);
        let review = format!("/v1/projects/{}/payments/{id}/review", shop.project);
        let (approved, rejected) = tokio::join!(
            app.post(&review, &owner.auth, json!({ "decision": "approve" })),
            app.post(&review, &owner.auth, json!({ "decision": "reject", "note": "no transfer arrived" })),
        );
        let answers = (approved.status, rejected.status);
        let status = shop.status(&id).await;
        assert!(
            answers == (StatusCode::OK, StatusCode::CONFLICT) && status == "paid"
                || answers == (StatusCode::CONFLICT, StatusCode::OK) && status == "failed",
            "round {round}: one decision wins and the payment shows it; approve {}, reject {}, status {status}",
            approved.status,
            rejected.status
        );
    }
    shop.stack.teardown().await;
}

// An upload whose proof add_proof refuses deletes its stored object.
#[tokio::test]
async fn concurrent_proof_uploads_store_no_orphans() {
    let shop = Shop::open().await;
    let (id, path) = shop.transfer("uploads").await;
    let answers = futures_util::future::join_all((0..8).map(|_| shop.upload(&path))).await;
    let stored = shop.stack.s3.objects.lock().unwrap().iter().filter(|k| k.contains("/proofs/")).count();
    let mut db = shop.stack.admin().await;
    let recorded: i32 =
        sqlx::query_scalar("SELECT jsonb_array_length(proofs) FROM billing.payments WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&mut db)
            .await
            .unwrap();
    let recorded = usize::try_from(recorded).unwrap();
    let taken = answers.iter().filter(|s| **s == StatusCode::SEE_OTHER).count();
    assert!(recorded <= 3, "at most 3 proofs: {recorded}");
    assert_eq!(
        stored, recorded,
        "an object for every recorded proof and no other ({taken} answers taken: {answers:?})"
    );
    shop.stack.teardown().await;
}

#[test]
fn return_to_stays_on_the_console() {
    use oxarium_backend::service::console_signin::{RETURN_TO_MAX, sanitize_return_to};
    for hostile in [
        "https://evil.example/",
        "//evil.example",
        "/\\evil.example",
        "\\\\evil.example",
        "/\t/evil.example",
        "/\r\nSet-Cookie: x=1",
        "javascript:alert(1)",
        "evil.example",
        "",
    ] {
        assert_eq!(sanitize_return_to(Some(hostile)), "/", "{hostile:?}");
    }
    assert_eq!(sanitize_return_to(Some(&format!("/{}", "a".repeat(RETURN_TO_MAX)))), "/", "too long");
    assert_eq!(sanitize_return_to(None), "/");
    for kept in ["/", "/workspaces/new?x=1", "/projects/p#settings", "/%2F%2Fevil.example"] {
        assert_eq!(sanitize_return_to(Some(kept)), kept, "a console path is kept");
    }
}
