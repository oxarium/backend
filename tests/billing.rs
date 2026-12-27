//! Billing (iteration 6, `contract-it6/billing.md`): checkout to receipt
//! through the three providers' simulators and by manual transfer,
//! notifications (signatures, replays), refunds, subscriptions,
//! entitlements, reconciliation and the summaries. No real provider is
//! ever called: `BILLING_*_URL` point at `common::providers`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use common::providers::{self, Hook, Providers};
use common::stack::{HOST, Stack};
use common::{Auth, Resp};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

struct Shop {
    stack: Stack,
    providers: Providers,
    project: Uuid,
    environment: Uuid,
    /// The project's address, where its backend calls the server API.
    host: String,
    key: String,
}

/// A request to `host`, of whoever has `key`.
fn request_at(host: &str, method: Method, path: &str, key: Option<&str>) -> http::request::Builder {
    let mut req = Request::builder().method(method).uri(path).header("host", host);
    if let Some(key) = key {
        req = req.header("authorization", format!("Bearer {key}"));
    }
    req
}

impl Shop {
    async fn open() -> Self {
        Self::open_with(&[]).await
    }

    async fn open_with(extra: &[(&str, &str)]) -> Self {
        let providers = Providers::start().await;
        let env = providers.env();
        let stack = Stack::start_with(|vars| {
            for (k, v) in env {
                vars.insert(k.to_owned(), v);
            }
            vars.insert("MAIL_CAPTURE".to_owned(), "on".to_owned());
            for (k, v) in extra {
                vars.insert((*k).to_owned(), (*v).to_owned());
            }
        })
        .await;
        let (project, environment) =
            stack.app.create_project(&stack.owner.auth, stack.owner.workspace_id, "Acme Shop").await;
        let r = stack
            .app
            .post_empty(&format!("/v1/environments/{environment}/auth/secret-key/rotate"), &stack.owner.auth)
            .await;
        r.assert(StatusCode::OK, "");
        let key = r.body["secret_key"].as_str().unwrap().to_owned();
        stack.hook(environment, &format!("{}/hook", providers.url)).await;
        let host = stack.api_host_of(project).await;
        Self { stack, providers, project, environment, host, key }
    }

    /// A request to the auth runtime's listener.
    async fn send(&self, req: Request<Body>) -> Resp {
        let router = oxarium_backend::enduser::runtime::router(self.stack.app.state.clone());
        let response = router.oneshot(req).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024).await.unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Resp { status, headers, body, text }
    }

    /// A request to the pages, or to the server API, which is at the project's address.
    fn request(&self, method: Method, path: &str, key: Option<&str>) -> http::request::Builder {
        let server_api = path.starts_with("/v1/") || path.starts_with("/preview/");
        request_at(if server_api { &self.host } else { HOST }, method, path, key)
    }

    /// The server API, as the project's backend calls it.
    async fn api(&self, method: Method, path: &str, body: Option<Value>, idempotency: Option<&str>) -> Resp {
        let mut req = self.request(method, path, Some(&self.key));
        if let Some(key) = idempotency {
            req = req.header("idempotency-key", key);
        }
        let body = match body {
            Some(value) => {
                req = req.header("content-type", "application/json");
                Body::from(value.to_string())
            }
            None => Body::empty(),
        };
        self.send(req.body(body).unwrap()).await
    }

    async fn page(&self, path: &str) -> Resp {
        self.send(self.request(Method::GET, path, None).body(Body::empty()).unwrap()).await
    }

    async fn form(&self, path: &str, body: &str) -> Resp {
        let req = self.request(Method::POST, path, None).header("content-type", "application/x-www-form-urlencoded");
        self.send(req.body(Body::from(body.to_owned())).unwrap()).await
    }

    async fn hook(&self, connection: &str, hook: &Hook) -> Resp {
        let mut req = self.request(Method::POST, &format!("/webhooks/{connection}"), None);
        for (name, value) in &hook.headers {
            req = req.header(*name, value);
        }
        self.send(req.body(Body::from(hook.body.clone())).unwrap()).await
    }

    /// Connects a provider for the project; the connection's id.
    async fn connect(&self, provider: &str, mode: &str, body: Value) -> String {
        let path = format!("/v1/projects/{}/billing/connections/{provider}/{mode}", self.project);
        let r = self.stack.app.put(&path, &self.stack.owner.auth, body).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body["id"].as_str().unwrap().to_owned()
    }

    async fn product(&self, body: Value) -> Value {
        let r =
            self.stack.app.post(&format!("/v1/projects/{}/products", self.project), &self.stack.owner.auth, body).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.body
    }

    /// A checkout; the response body and the path of its page.
    async fn checkout(&self, body: Value, key: &str) -> (Value, String) {
        let r = self.api(Method::POST, "/v1/checkouts", Some(body), Some(key)).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        let url = r.body["checkout_url"].as_str().unwrap();
        let prefix = format!("https://{HOST}");
        assert!(url.starts_with(&prefix), "{url}");
        let path = url[prefix.len()..].to_owned();
        (r.body, path)
    }

    async fn payment(&self, id: &str) -> Value {
        let r = self.api(Method::GET, &format!("/v1/payments/{id}"), None, None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body
    }

    /// A person with an account in the shop's project.
    async fn account(&self, email: &str) -> Uuid {
        self.stack.account(self.project, email).await
    }

    async fn count(&self, sql: &str) -> i64 {
        self.stack.scalar(sql).await
    }

    async fn exec(&self, sql: &str) {
        use sqlx::Connection;
        let mut admin = self.stack.admin().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).execute(&mut admin).await.unwrap();
        admin.close().await.ok();
    }

    /// Enables test payments in the production environment.
    async fn allow_test(&self) {
        let path = format!("/v1/projects/{}/billing/settings", self.project);
        let r = self.stack.app.patch(&path, &self.stack.owner.auth, json!({ "allow_test_in_production": true })).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }

    async fn close(self) {
        self.stack.teardown().await;
    }
}

fn midtrans() -> Value {
    json!({ "methods": ["qris", "virtual_account", "ewallet"], "credentials": { "server_key": providers::MIDTRANS_KEY } })
}

/// A gateway's notice settles only a payment of its currency: a Rp2.000 record never pays a
/// US$20.00 payment of 2 000 cents.
#[tokio::test]
async fn a_rupiah_notice_never_settles_a_dollar_payment() {
    let shop = Shop::open().await;
    let alice = shop.account("alice@example.com").await;
    let connection = shop.connect("midtrans", "test", midtrans()).await;
    shop.allow_test().await;
    shop.product(json!({ "key": "tiny", "name": "Tiny", "kind": "one_time", "amount": 2_000 })).await;
    let (created, path) = shop.checkout(json!({ "product": "tiny", "user_id": alice }), "order-s4").await;
    let id = created["payment"]["id"].as_str().unwrap().to_owned();
    let reference = created["payment"]["reference"].as_str().unwrap().to_owned();
    assert_eq!(shop.form(&format!("{path}/method"), "method=qris").await.status, StatusCode::SEE_OTHER);
    // The same amount in cents (only a forged or mistaken record could look like this).
    shop.exec(&format!("UPDATE billing.payments SET currency = 'USD' WHERE id = '{id}'")).await;
    let paid = shop.providers.pay(&reference);
    shop.hook(&connection, &paid).await.assert(StatusCode::OK, "");
    assert_eq!(shop.payment(&id).await["status"], "pending");
    shop.close().await;
}

#[tokio::test]
async fn midtrans_qris_from_checkout_to_refund() {
    let shop = Shop::open().await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    let alice = shop.account("alice@example.com").await;
    shop.product(json!({ "key": "pro", "name": "Pro <plan>", "kind": "one_time", "amount": 150_000,
                         "entitlement": "pro", "access_days": 30 }))
        .await;
    let body = json!({ "product": "pro", "user_id": alice, "success_url": "https://shop.example.com/thanks",
                       "metadata": { "order": 7 } });

    // No key, a wrong key, another host: nothing.
    let r = shop.send(shop.request(Method::POST, "/v1/checkouts", None).body(Body::empty()).unwrap()).await;
    r.assert(StatusCode::UNAUTHORIZED, "");
    // The last character changed, never to itself.
    let last = if shop.key.ends_with('x') { 'y' } else { 'x' };
    let wrong = format!("{}{last}", &shop.key[..shop.key.len() - 1]);
    let req = shop.request(Method::GET, "/v1/payments", Some(&wrong)).body(Body::empty()).unwrap();
    shop.send(req).await.assert(StatusCode::UNAUTHORIZED, "");

    // Production takes live payments only, until the project allows test ones.
    let connection = shop.connect("midtrans", "test", midtrans()).await;
    shop.api(Method::POST, "/v1/checkouts", Some(body.clone()), Some("order-0007"))
        .await
        .assert(StatusCode::CONFLICT, "no_payment_connection");
    shop.allow_test().await;

    shop.api(Method::POST, "/v1/checkouts", Some(json!({ "product": "nope", "user_id": alice })), Some("order-0000"))
        .await
        .assert(StatusCode::NOT_FOUND, "");
    shop.api(
        Method::POST,
        "/v1/checkouts",
        Some(json!({ "product": "pro", "user_id": alice, "amount": 5 })),
        Some("order-0000"),
    )
    .await
    .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    shop.api(
        Method::POST,
        "/v1/checkouts",
        Some(json!({ "product": "pro", "user_id": Uuid::now_v7() })),
        Some("order-0000"),
    )
    .await
    .assert(StatusCode::UNPROCESSABLE_ENTITY, "");

    let (created, path) = shop.checkout(body.clone(), "order-0007").await;
    let id = created["payment"]["id"].as_str().unwrap().to_owned();
    let reference = created["payment"]["reference"].as_str().unwrap().to_owned();
    assert_eq!(created["payment"]["status"], "pending");
    assert_eq!(created["payment"]["mode"], "test");
    assert_eq!(created["payment"]["amount"], 150_000);
    assert!(reference.ends_with("-000001"), "{reference}");
    // The same key and request: the same payment. Another request: refused.
    let again = shop.api(Method::POST, "/v1/checkouts", Some(body.clone()), Some("order-0007")).await;
    assert_eq!(
        (again.status, &again.body["payment"]["id"]),
        (StatusCode::OK, &created["payment"]["id"]),
        "{}",
        again.text
    );
    let mut other = body.clone();
    other["metadata"] = json!({ "order": 8 });
    shop.api(Method::POST, "/v1/checkouts", Some(other), Some("order-0007"))
        .await
        .assert(StatusCode::CONFLICT, "idempotency_key_reused");
    assert_eq!(shop.count("SELECT count(*) FROM billing.payments").await, 1);

    // The page: escaped text, a strict policy, the methods of the connection.
    let page = shop.page(&path).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert!(page.text.contains("Pro &lt;plan&gt;") && !page.text.contains("<plan>"), "{}", page.text);
    assert!(page.text.contains("Rp 150.000") && page.text.contains("Pay with QRIS"), "{}", page.text);
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.starts_with("default-src 'none'; style-src 'sha256-") && !csp.contains("unsafe"), "{csp}");
    assert!(!page.text.contains("<script"));
    let missing = shop.page("/pay/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert!(missing.text.contains("This link is not valid"), "{}", missing.text);
    assert_eq!(shop.form(&format!("{path}/method"), "method=card").await.status, StatusCode::CONFLICT);

    // The provider does not answer once: a temporary 503 with Retry-After
    // (never a refusal), shown on the page, and the choice is open again.
    shop.providers.fail_next(1);
    let refused = shop.form(&format!("{path}/method"), "method=qris").await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE, "{}", refused.text);
    assert!(refused.headers.contains_key("retry-after"), "{:?}", refused.headers);
    assert!(refused.text.contains("role=\"alert\"") && refused.text.contains("Pay with QRIS"), "{}", refused.text);

    let chosen = shop.form(&format!("{path}/method"), "method=qris").await;
    assert_eq!(chosen.status, StatusCode::SEE_OTHER, "{}", chosen.text);
    assert_eq!(chosen.headers["location"], path.as_str());
    let page = shop.page(&path).await;
    assert!(page.text.contains("<svg") && page.text.contains("Scan to pay"), "{}", page.text);
    assert_eq!(page.headers["refresh"], "5");
    // A second choice changes nothing.
    shop.form(&format!("{path}/method"), "method=virtual_account&channel=bca").await;
    let payment = shop.payment(&id).await;
    assert_eq!((&payment["method"], &payment["provider"]), (&json!("qris"), &json!("midtrans")), "{payment}");
    assert_eq!(shop.providers.txn(&reference).amount, 150_000);
    assert_eq!(shop.providers.count("POST /v2/charge"), 2);

    // A notification that says "paid" before the payer paid: the provider's
    // own answer decides, and it says pending.
    let mut forged = shop.providers.pay(&reference);
    shop.providers.expire(&reference);
    let forged_body: Value = serde_json::from_str(&forged.body).unwrap();
    assert_eq!(forged_body["transaction_status"], "settlement");
    shop.providers.inner.lock().unwrap().txns.iter_mut().for_each(|t| t.status = "pending");
    shop.hook(&connection, &forged).await.assert(StatusCode::OK, "");
    assert_eq!(shop.payment(&id).await["status"], "pending");
    // A bad signature is answered 200 and does nothing (not even a lookup).
    let lookups = shop.providers.count("GET /v2/");
    forged.body = forged.body.replace("\"signature_key\":\"", "\"signature_key\":\"0");
    shop.hook(&connection, &forged).await.assert(StatusCode::OK, "");
    assert_eq!(shop.providers.count("GET /v2/"), lookups);
    shop.hook(&Uuid::now_v7().to_string(), &forged).await.assert(StatusCode::OK, "");

    // Paid: once, however often the provider says so.
    let paid = shop.providers.pay(&reference);
    for _ in 0..3 {
        shop.hook(&connection, &paid).await.assert(StatusCode::OK, "");
    }
    let payment = shop.payment(&id).await;
    assert_eq!(payment["status"], "paid", "{payment}");
    let receipt = payment["receipt_number"].as_str().unwrap().to_owned();
    assert!(receipt.contains("/000001"), "{receipt}");
    assert_eq!(shop.count("SELECT count(*) FROM billing.receipts").await, 1);
    assert_eq!(shop.stack.events("payment.paid").await, 1);
    assert_eq!(shop.count("SELECT count(*) FROM billing.mail_queue WHERE kind = 'receipt'").await, 1);
    // The receipt email leaves (the relay after the change sends it), once.
    let ws = shop.stack.owner.workspace_id;
    let state = &shop.stack.app.state;
    let mut sent = 0;
    for _ in 0..50 {
        sent =
            shop.count("SELECT count(*) FROM billing.mail_queue WHERE kind = 'receipt' AND sent_at IS NOT NULL").await;
        if sent == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(sent, 1, "the receipt email was sent");
    assert_eq!(oxarium_backend::billing::jobs::send_mail(state, ws).await.unwrap(), 0, "and only once");
    let mails: Vec<_> = state.mailer.captured().into_iter().filter(|m| m.to == "alice@example.com").collect();
    assert_eq!(mails.len(), 1, "{:?}", mails.iter().map(|m| &m.subject).collect::<Vec<_>>());
    assert!(mails[0].text.contains(&reference), "{}", mails[0].text);
    assert!(mails[0].text.contains("/receipts/"), "{}", mails[0].text);
    assert_eq!(shop.count("SELECT count(*) FROM billing.entitlements").await, 1);
    let r = shop.api(Method::GET, &format!("/v1/users/{alice}/entitlements"), None, None).await;
    assert_eq!(r.body["data"][0]["entitlement"], "pro", "{}", r.text);
    assert_eq!(r.body["data"][0]["source"], "payment");
    assert!(r.body["data"][0]["expires_at"].is_string());
    let page = shop.page(&path).await;
    assert!(page.text.contains("Payment received") && page.text.contains("https://shop.example.com/thanks"));
    assert!(page.headers.get("refresh").is_none());
    let status = shop.page(&format!("{path}/status")).await;
    assert_eq!(status.body, json!({ "status": "paid", "redirect": "https://shop.example.com/thanks" }));

    // The dashboard: list, detail with the timeline, the receipt, numbers.
    let base = format!("/v1/projects/{}", shop.project);
    let list = app.get(&format!("{base}/payments?status=paid&search={}", &reference[..4]), &owner.auth).await;
    assert_eq!(list.body["data"].as_array().unwrap().len(), 1, "{}", list.text);
    let detail = app.get(&format!("{base}/payments/{id}"), &owner.auth).await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
    assert_eq!(detail.body["metadata"], json!({ "order": 7 }));
    assert_eq!(detail.body["checkout_url"], Value::Null);
    let statuses: Vec<&str> =
        detail.body["events"].as_array().unwrap().iter().filter_map(|e| e["status"].as_str()).collect();
    assert_eq!((statuses.first(), statuses.last()), (Some(&"pending"), Some(&"paid")), "{statuses:?}");
    let receipt_url = detail.body["receipt_url"].as_str().unwrap();
    let page = shop.page(&receipt_url[format!("https://{HOST}").len()..]).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.text.contains(&receipt) && page.text.contains("Rp 150.000") && page.text.contains("alice"),
        "{}",
        page.text
    );
    // A checkout token does not open a receipt.
    assert_eq!(shop.page(&path.replace("/pay/", "/receipts/")).await.status, StatusCode::NOT_FOUND);
    let summary = app.get(&format!("{base}/billing?environment_id={}", shop.environment), &owner.auth).await;
    assert_eq!(summary.status, StatusCode::OK, "{}", summary.text);
    assert_eq!(summary.body["mode"], "test");
    assert_eq!(summary.body["revenue"], json!({ "today": 150_000, "last_30d": 150_000, "previous_30d": 0 }));
    assert_eq!(summary.body["payments"]["paid_30d"], 1);
    assert_eq!(summary.body["daily"].as_array().unwrap().len(), 30);
    assert_eq!(summary.body["daily"][29], 150_000);
    assert_eq!(summary.body["connections"][0]["provider"], "midtrans");
    assert!(!summary.text.contains(providers::MIDTRANS_KEY));

    // A partial refund at the provider: a credit note, access stays.
    let refund = shop.providers.refund(&reference, 50_000);
    shop.hook(&connection, &refund).await.assert(StatusCode::OK, "");
    shop.hook(&connection, &refund).await.assert(StatusCode::OK, "");
    let payment = shop.payment(&id).await;
    assert_eq!((&payment["status"], &payment["refunded_amount"]), (&json!("partially_refunded"), &json!(50_000)));
    assert_eq!(shop.count("SELECT count(*) FROM billing.refunds").await, 1);
    assert_eq!(shop.count("SELECT count(*) FROM billing.entitlements WHERE revoked_at IS NULL").await, 1);
    // The rest: refunded, and the access it bought ends.
    let refund = shop.providers.refund(&reference, 100_000);
    shop.hook(&connection, &refund).await.assert(StatusCode::OK, "");
    let payment = shop.payment(&id).await;
    assert_eq!((&payment["status"], &payment["refunded_amount"]), (&json!("refunded"), &json!(150_000)));
    assert_eq!(shop.count("SELECT count(*) FROM billing.receipts WHERE kind = 'credit_note'").await, 2);
    assert_eq!(shop.stack.events("payment.refunded").await, 2);
    let r = shop.api(Method::GET, &format!("/v1/users/{alice}/entitlements"), None, None).await;
    assert_eq!(r.body["data"], json!([]));
    let summary = app.get(&format!("{base}/billing"), &owner.auth).await;
    assert_eq!(summary.body["revenue"]["today"], 0, "{}", summary.text);
    let workspace = app.get(&format!("/v1/workspaces/{}/billing", owner.workspace_id), &owner.auth).await;
    assert_eq!(workspace.status, StatusCode::OK, "{}", workspace.text);
    // Test payments are not the workspace's revenue.
    assert_eq!(workspace.body["by_currency"], json!([]));
    assert_eq!(workspace.body["by_project"][0]["name"], "Acme Shop");
    shop.close().await;
}

#[tokio::test]
async fn xendit_virtual_account_tops_up_a_ledger() {
    let shop = Shop::open().await;
    let (app, owner, ws) = (&shop.stack.app, &shop.stack.owner, shop.stack.owner.workspace_id);
    shop.allow_test().await;
    let bob = shop.account("bob@example.com").await;
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, json!({ "name": "credits", "unit": "credit" }))
        .await
        .assert(StatusCode::CREATED, "");
    shop.product(json!({ "key": "credits", "name": "Credits", "kind": "top_up",
                         "top_up": { "ledger": "credits", "rate": 0.01, "min_amount": 10_000, "max_amount": 1_000_000 } }))
        .await;
    let connection = shop
        .connect(
            "xendit",
            "test",
            json!({ "methods": ["virtual_account", "qris"],
            "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": providers::XENDIT_TOKEN } }),
        )
        .await;

    // A top-up needs a user and an amount in range.
    shop.api(
        Method::POST,
        "/v1/checkouts",
        Some(json!({ "product": "credits", "customer": { "email": "g@example.com" }, "amount": 50_000 })),
        Some("topup-0000"),
    )
    .await
    .assert(StatusCode::UNPROCESSABLE_ENTITY, "user_required");
    for bad in [json!(9_999), json!(1_000_001), Value::Null] {
        shop.api(
            Method::POST,
            "/v1/checkouts",
            Some(json!({ "product": "credits", "user_id": bob, "amount": bad })),
            Some("topup-0000"),
        )
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    }
    let (created, path) =
        shop.checkout(json!({ "product": "credits", "user_id": bob, "amount": 50_000 }), "topup-0001").await;
    let id = created["payment"]["id"].as_str().unwrap().to_owned();
    let reference = created["payment"]["reference"].as_str().unwrap().to_owned();
    let page = shop.page(&path).await;
    assert!(page.text.contains("<option value=\"bca\">BCA</option>"), "{}", page.text);
    assert_eq!(
        shop.form(&format!("{path}/method"), "method=virtual_account&channel=bni").await.status,
        StatusCode::SEE_OTHER
    );
    let page = shop.page(&path).await;
    assert!(page.text.contains("Transfer to this virtual account") && page.text.contains("BNI"), "{}", page.text);

    // The callback token is checked; the same notification many times at
    // once credits the balance once.
    let paid = shop.providers.pay(&reference);
    let mut wrong = Hook { headers: paid.headers.clone(), body: paid.body.clone() };
    wrong.headers[1].1 = "not-the-token".to_owned();
    shop.hook(&connection, &wrong).await.assert(StatusCode::OK, "");
    assert_eq!(shop.payment(&id).await["status"], "pending");
    let sends = (0..6).map(|_| shop.hook(&connection, &paid));
    for r in futures_util::future::join_all(sends).await {
        r.assert(StatusCode::OK, "");
    }
    assert_eq!(shop.payment(&id).await["status"], "paid");
    assert_eq!(shop.count("SELECT count(*) FROM ledger.entries").await, 1);
    assert_eq!(shop.count("SELECT balance FROM ledger.accounts").await, 500);
    assert_eq!(shop.count("SELECT count(*) FROM billing.receipts").await, 1);
    let balances = shop.api(Method::GET, &format!("/v1/users/{bob}/balances"), None, None).await;
    assert_eq!(balances.body["data"][0]["balance"], 500, "{}", balances.text);

    // The project's backend spends: idempotent, never below zero.
    let debit = json!({ "user_id": bob, "amount": 120, "reason": "render" });
    let first = shop.api(Method::POST, "/v1/ledgers/credits/debit", Some(debit.clone()), Some("job-000001")).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    assert_eq!(first.body["balance_after"], 380);
    let again = shop.api(Method::POST, "/v1/ledgers/credits/debit", Some(debit.clone()), Some("job-000001")).await;
    assert_eq!((again.body["id"].clone(), again.body["balance_after"].clone()), (first.body["id"].clone(), json!(380)));
    shop.api(Method::POST, "/v1/ledgers/credits/debit", Some(debit.clone()), None)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    let r = shop
        .api(
            Method::POST,
            "/v1/ledgers/credits/debit",
            Some(json!({ "user_id": bob, "amount": 381, "reason": "x" })),
            Some("job-000002"),
        )
        .await;
    r.assert(StatusCode::CONFLICT, "insufficient_balance");
    assert_eq!(r.body["balance"], 380, "{}", r.text);
    // Only payments and admins add value to a workspace ledger.
    shop.api(
        Method::POST,
        "/v1/ledgers/credits/credit",
        Some(json!({ "user_id": bob, "amount": 5, "reason": "x" })),
        Some("job-000003"),
    )
    .await
    .assert(StatusCode::FORBIDDEN, "");
    shop.api(Method::POST, "/v1/ledgers/nope/debit", Some(debit), Some("job-000004"))
        .await
        .assert(StatusCode::NOT_FOUND, "");
    let entries = shop.api(Method::GET, &format!("/v1/ledgers/credits/entries?user_id={bob}"), None, None).await;
    assert_eq!(entries.body["data"].as_array().unwrap().len(), 2, "{}", entries.text);

    // Half is refunded at the provider: half of the credit is taken back.
    let refund = shop.providers.refund(&reference, 25_000);
    shop.hook(&connection, &refund).await.assert(StatusCode::OK, "");
    shop.hook(&connection, &refund).await.assert(StatusCode::OK, "");
    assert_eq!(shop.payment(&id).await["status"], "partially_refunded");
    assert_eq!(shop.count("SELECT balance FROM ledger.accounts").await, 130);
    // The rest: the balance goes below zero rather than keeping refunded credit.
    let refund = shop.providers.refund(&reference, 25_000);
    shop.hook(&connection, &refund).await.assert(StatusCode::OK, "");
    assert_eq!(shop.payment(&id).await["status"], "refunded");
    assert_eq!(shop.count("SELECT balance FROM ledger.accounts").await, -120);

    // The events reach the webhook queue of the environment's endpoints,
    // once each, and leave the Workspace DB.
    shop.stack.events("%").await;
    assert_eq!(oxarium_backend::billing::jobs::relay_outbox(&app.state, ws).await.unwrap(), 0);
    assert_eq!(shop.count("SELECT count(*) FROM billing.outbox").await, 0);
    let queued: Vec<(String, i64)> = sqlx::query_as(
        "SELECT type, count(*) FROM webhook_events WHERE environment_id = $1 GROUP BY type ORDER BY type",
    )
    .bind(shop.environment)
    .fetch_all(&app.db)
    .await
    .unwrap();
    let of = |name: &str| queued.iter().find(|(t, _)| t == name).map_or(0, |(_, n)| *n);
    assert_eq!((of("payment.paid"), of("payment.refunded")), (1, 2), "{queued:?}");
    // The top-up and the claw-backs, but not the project's own debit.
    assert_eq!((of("ledger.credited"), of("ledger.debited")), (1, 2), "{queued:?}");
    let body: String = sqlx::query_scalar("SELECT body FROM webhook_events WHERE type = 'payment.paid'")
        .fetch_one(&app.db)
        .await
        .unwrap();
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["data"]["payment"]["reference"], reference.as_str(), "{body}");
    assert_eq!(body["data"]["payment"]["amount"], 50_000);
    // The payment's detail lists the deliveries of its own events.
    let r = app.get(&format!("/v1/projects/{}/payments/{id}", shop.project), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    let deliveries = r.body["deliveries"].as_array().unwrap();
    // payment.pending, payment.paid and two payment.refunded.
    assert_eq!(deliveries.len(), 4, "{}", r.text);
    assert!(deliveries.iter().all(|d| d["event"].as_str().unwrap().starts_with("payment.")), "{}", r.text);
    assert_eq!(
        shop.count("SELECT (SELECT COALESCE(sum(CASE WHEN direction = 'credit' THEN amount ELSE -amount END), 0) FROM ledger.entries)::bigint").await,
        -120
    );
    shop.close().await;
}

#[tokio::test]
async fn stripe_subscription_renews_reminds_and_ends() {
    let shop = Shop::open().await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    shop.allow_test().await;
    let carol = shop.account("carol@example.com").await;
    let product = shop
        .product(json!({ "key": "team", "name": "Team", "kind": "subscription", "amount": 99_000,
                         "interval": "month", "entitlement": "team", "grace_days": 3 }))
        .await;
    // The webhook endpoint is registered through Stripe's API.
    let connection = shop
        .connect("stripe", "test", json!({ "methods": ["card"], "credentials": { "api_key": providers::STRIPE_KEY } }))
        .await;
    assert_eq!(shop.providers.inner.lock().unwrap().stripe_endpoints.len(), 1);
    shop.api(
        Method::POST,
        "/v1/checkouts",
        Some(json!({ "product": "team", "customer": { "email": "g@example.com" } })),
        Some("sub-00000"),
    )
    .await
    .assert(StatusCode::UNPROCESSABLE_ENTITY, "user_required");

    let pay = async |key: &str| -> String {
        let (created, path) = shop.checkout(json!({ "product": "team", "user_id": carol }), key).await;
        let reference = created["payment"]["reference"].as_str().unwrap().to_owned();
        assert_eq!(shop.form(&format!("{path}/method"), "method=card").await.status, StatusCode::SEE_OTHER);
        let page = shop.page(&path).await;
        assert!(page.text.contains("Continue to pay"), "{}", page.text);
        // Stripe counts rupiah in hundredths: the adapter converts.
        assert_eq!(shop.providers.txn(&reference).amount, 9_900_000);
        let paid = shop.providers.pay(&reference);
        shop.hook(&connection, &paid).await.assert(StatusCode::OK, "");
        assert_eq!(shop.payment(created["payment"]["id"].as_str().unwrap()).await["status"], "paid");
        reference
    };
    pay("sub-00001").await;
    let subs = shop.api(Method::GET, &format!("/v1/users/{carol}/subscriptions"), None, None).await;
    let sub = &subs.body["data"][0];
    assert_eq!(
        (&sub["status"], &sub["renewals"], &sub["amount"]),
        (&json!("active"), &json!(0), &json!(99_000)),
        "{}",
        subs.text
    );
    assert_eq!(sub["customer_email"], "carol@example.com");
    assert_eq!(sub["product_id"], product["id"]);
    let sub_id = sub["id"].as_str().unwrap().to_owned();
    let days =
        "SELECT round(extract(epoch FROM current_period_end - now()) / 86400)::bigint FROM billing.subscriptions";
    let first = shop.count(days).await;
    assert!((28..=31).contains(&first), "{first}");

    // An old or wrongly signed Stripe event does nothing.
    let stale = providers::stripe_hook(
        providers::STRIPE_SECRET,
        time::OffsetDateTime::now_utc().unix_timestamp() - 600,
        "{}".to_owned(),
    );
    shop.hook(&connection, &stale).await.assert(StatusCode::OK, "");

    // Paying again extends the same subscription from its end.
    pay("sub-00002").await;
    assert_eq!(shop.count("SELECT count(*) FROM billing.subscriptions").await, 1);
    assert_eq!(shop.count("SELECT renewals::bigint FROM billing.subscriptions").await, 1);
    let second = shop.count(days).await;
    assert!((57..=62).contains(&second), "{second}");
    assert_eq!(shop.stack.events("subscription.renewed").await, 1);
    let r = shop.api(Method::GET, &format!("/v1/users/{carol}/entitlements"), None, None).await;
    assert_eq!(
        (&r.body["data"][0]["entitlement"], &r.body["data"][0]["source"]),
        (&json!("team"), &json!("subscription")),
        "{}",
        r.text
    );

    // Reminders seven days and one day before the end, each once.
    let state = &app.state;
    let ws = owner.workspace_id;
    shop.exec("UPDATE billing.subscriptions SET current_period_end = now() + interval '6 days'").await;
    for _ in 0..2 {
        oxarium_backend::billing::jobs::subscriptions_of(state, ws).await.unwrap();
    }
    assert_eq!(shop.count("SELECT count(*) FROM billing.mail_queue WHERE kind = 'renewal_reminder'").await, 1);
    assert_eq!(shop.stack.events("subscription.ending").await, 1);
    shop.exec("UPDATE billing.subscriptions SET current_period_end = now() + interval '20 hours'").await;
    for _ in 0..2 {
        oxarium_backend::billing::jobs::subscriptions_of(state, ws).await.unwrap();
    }
    assert_eq!(shop.count("SELECT count(*) FROM billing.mail_queue WHERE kind = 'renewal_reminder'").await, 2);
    assert_eq!(
        shop.count("SELECT count(*) FROM billing.mail_queue WHERE kind = 'renewal_reminder' AND sent_at IS NULL").await,
        0,
        "the reminders were sent"
    );
    // Mail that could not leave for 3 days is dropped, not sent late.
    shop.exec(
        "INSERT INTO billing.mail_queue (id, project_id, kind, recipient, subject, body_text) \
         SELECT gen_random_uuid(), project_id, 'receipt', 'late@example.com', 'late', 'late' FROM billing.subscriptions LIMIT 1; \
         UPDATE billing.mail_queue SET created_at = now() - interval '4 days' WHERE recipient = 'late@example.com'",
    )
    .await;
    oxarium_backend::billing::jobs::send_mail(state, ws).await.unwrap();
    assert_eq!(shop.count("SELECT count(*) FROM billing.mail_queue WHERE recipient = 'late@example.com'").await, 0);
    assert!(!state.mailer.captured().iter().any(|m| m.to == "late@example.com"));
    // The reminder carries the current price and a renewal link: GET makes
    // nothing, the button's POST makes one payment, the same on every click.
    let reminder = state
        .mailer
        .captured()
        .into_iter()
        .rev()
        .find(|m| m.subject.contains("subscription ends on"))
        .expect("a reminder was sent");
    assert!(reminder.text.contains("(the current price)"), "{}", reminder.text);
    let renew = format!(
        "/renew/{}",
        reminder.text.split("/renew/").nth(1).unwrap().split_whitespace().next().unwrap().trim_end_matches('.')
    );
    let payments_before = shop.count("SELECT count(*) FROM billing.payments").await;
    let page = shop.send(shop.request(Method::GET, &renew, None).body(Body::empty()).unwrap()).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text.contains("Continue to payment"), "{}", page.text);
    assert_eq!(shop.count("SELECT count(*) FROM billing.payments").await, payments_before, "a GET creates nothing");
    let mut locations = Vec::new();
    for _ in 0..2 {
        let r = shop.send(shop.request(Method::POST, &renew, None).body(Body::empty()).unwrap()).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
        locations.push(r.headers["location"].to_str().unwrap().to_owned());
    }
    assert!(locations[0].starts_with("/pay/"), "{locations:?}");
    assert_eq!(locations[0], locations[1], "one payment per period");
    assert_eq!(shop.count("SELECT count(*) FROM billing.payments").await, payments_before + 1);
    let forged = shop
        .send(
            shop.request(Method::GET, "/renew/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", None)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(forged.status, StatusCode::NOT_FOUND);
    let list = app.get(&format!("/v1/projects/{}/subscriptions?status=ending", shop.project), &owner.auth).await;
    assert_eq!(list.body["data"].as_array().unwrap().len(), 1, "{}", list.text);
    assert!(list.body["data"][0]["reminder_sent_at"].is_string());

    // Past the end, access lasts through the grace period, then ends.
    shop.exec(
        "UPDATE billing.subscriptions SET current_period_end = now() - interval '2 days'; \
               UPDATE billing.entitlements SET expires_at = now() + interval '1 day'",
    )
    .await;
    oxarium_backend::billing::jobs::subscriptions_of(state, ws).await.unwrap();
    assert_eq!(shop.count("SELECT count(*) FROM billing.subscriptions WHERE status = 'ending'").await, 1);
    shop.exec(
        "UPDATE billing.subscriptions SET current_period_end = now() - interval '4 days'; \
               UPDATE billing.entitlements SET expires_at = now() - interval '1 day'",
    )
    .await;
    oxarium_backend::billing::jobs::subscriptions_of(state, ws).await.unwrap();
    assert_eq!(shop.count("SELECT count(*) FROM billing.subscriptions WHERE status = 'expired'").await, 1);
    assert_eq!(shop.stack.events("subscription.expired").await, 1);
    let r = shop.api(Method::GET, &format!("/v1/users/{carol}/entitlements"), None, None).await;
    assert_eq!(r.body["data"], json!([]));
    let cancel = format!("/v1/projects/{}/subscriptions/{sub_id}/cancel", shop.project);
    app.post_empty(&cancel, &owner.auth).await.assert(StatusCode::CONFLICT, "");

    // Paying after the end starts a new period from now; then cancel.
    pay("sub-00003").await;
    let third = shop.count(days).await;
    assert!((28..=31).contains(&third), "{third}");
    let canceled = app.post_empty(&cancel, &owner.auth).await;
    assert_eq!(canceled.status, StatusCode::OK, "{}", canceled.text);
    assert_eq!(canceled.body["status"], "canceled");
    assert!(canceled.body["canceled_at"].is_string());
    // Access stays until the paid period ends.
    let r = shop.api(Method::GET, &format!("/v1/users/{carol}/entitlements"), None, None).await;
    assert_eq!(r.body["data"][0]["entitlement"], "team", "{}", r.text);
    app.post_empty(&format!("/v1/projects/{}/subscriptions/{}/cancel", shop.project, Uuid::now_v7()), &owner.auth)
        .await
        .assert(StatusCode::NOT_FOUND, "");
    shop.close().await;
}

fn multipart(name: &str, content_type: &str, bytes: &[u8]) -> (String, Vec<u8>) {
    let boundary = "----oxariumtestboundary";
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"proof\"; filename=\"{name}\"\r\nContent-Type: {content_type}\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// Mail is claimed before it leaves, so that it leaves at most once. A claim whose answer nobody got is
/// none: the mail leaves with the next pass.
#[tokio::test]
async fn mail_leaves_after_a_claim_that_was_cut() {
    let shop = Shop::open().await;
    let (state, ws) = (&shop.stack.app.state, shop.stack.owner.workspace_id);
    let send = || oxarium_backend::billing::jobs::send_mail(state, ws);
    // The claim waits for a lock that another session has.
    shop.exec(
        "INSERT INTO billing.mail_queue (id, project_id, kind, recipient, subject, body_text) \
         VALUES (gen_random_uuid(), gen_random_uuid(), 'receipt', 'ana@example.com', 'Paid', 'Paid'); \
         CREATE FUNCTION billing.held() RETURNS trigger LANGUAGE plpgsql AS \
             'BEGIN PERFORM pg_advisory_xact_lock(1); RETURN NEW; END'; \
         CREATE TRIGGER held BEFORE UPDATE ON billing.mail_queue FOR EACH ROW EXECUTE FUNCTION billing.held()",
    )
    .await;
    let mut other = shop.stack.admin().await;
    sqlx::raw_sql("SELECT pg_advisory_lock(1)").execute(&mut other).await.unwrap();
    let waits = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted \
                    AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
    let claiming = async {
        while shop.count(waits).await == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        sent = send() => panic!("nothing held the claim: {sent:?}"),
        () = claiming => {}
    }
    sqlx::raw_sql("SELECT pg_advisory_unlock(1)").execute(&mut other).await.unwrap();

    let mut sent = 0;
    for _ in 0..100 {
        sent = send().await.unwrap();
        if sent > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let mails = state.mailer.captured().into_iter().filter(|m| m.to == "ana@example.com").count();
    assert_eq!((sent, mails), (1, 1), "sent by a later pass, and captured");
    shop.close().await;
}

#[tokio::test]
async fn manual_transfer_is_reviewed_by_an_admin() {
    let shop = Shop::open().await;
    let (app, owner, ws) = (&shop.stack.app, &shop.stack.owner, shop.stack.owner.workspace_id);
    let dave = shop.account("dave@example.com").await;
    shop.product(
        json!({ "key": "course", "name": "Course", "kind": "one_time", "amount": 250_000, "entitlement": "course" }),
    )
    .await;
    // A manual connection is live: the seller's own bank account.
    shop.connect(
        "manual",
        "live",
        json!({ "methods": ["manual_transfer"],
        "bank": { "name": "BCA", "account_number": "1234567890", "account_holder": "PT Acme" } }),
    )
    .await;
    let upload = async |path: &str, content_type: &str, bytes: &[u8]| -> Resp {
        let (form_type, body) = multipart("proof.png", content_type, bytes);
        let req = shop.request(Method::POST, &format!("{path}/proof"), None).header("content-type", form_type);
        shop.send(req.body(Body::from(body)).unwrap()).await
    };
    let png = b"\x89PNG\r\n\x1a\n-not-really-a-picture-";
    let base = format!("/v1/projects/{}", shop.project);
    let developer = app.add_member(&owner.auth, ws, "dev@example.com", "developer").await;
    let viewer = app.add_member(&owner.auth, ws, "viewer@example.com", "viewer").await;
    let (_, token) = app.create_token(&owner.auth, ws, &["billing:read", "billing:write"], None).await;

    let start = async |key: &str| -> (String, String, i64) {
        let (created, path) = shop.checkout(json!({ "product": "course", "user_id": dave }), key).await;
        assert_eq!(created["payment"]["mode"], "live");
        assert_eq!(shop.form(&format!("{path}/method"), "method=manual_transfer").await.status, StatusCode::SEE_OTHER);
        let id = created["payment"]["id"].as_str().unwrap().to_owned();
        let code = shop.payment(&id).await["unique_code"].as_i64().unwrap();
        assert!((1..=999).contains(&code));
        (id, path, code)
    };
    let (id, path, code) = start("order-0001").await;
    let page = shop.page(&path).await;
    let total = 250_000 + code;
    let shown = format!("{}.{:03}", total / 1000, total % 1000);
    assert!(
        page.text.contains(&shown) && page.text.contains("1234567890") && page.text.contains("PT Acme"),
        "{shown} {}",
        page.text
    );

    // Only real JPEG, PNG or PDF content is taken, whatever the form claims.
    let refused = upload(&path, "image/png", b"<html><script>alert(1)</script>").await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
    assert!(refused.text.contains("Upload a JPEG, PNG or PDF file."), "{}", refused.text);
    assert_eq!(shop.payment(&id).await["status"], "pending");
    let big = [png.as_slice(), &vec![0u8; 5 * 1024 * 1024]].concat();
    assert_ne!(upload(&path, "image/png", &big).await.status, StatusCode::SEE_OTHER);
    assert_eq!(upload(&path, "text/html", png).await.status, StatusCode::SEE_OTHER);
    let payment = shop.payment(&id).await;
    assert_eq!((&payment["status"], &payment["has_proof"]), (&json!("awaiting_review"), &json!(true)), "{payment}");
    // The seller hears of the payment and of the transfer to review (e2e B7).
    assert_eq!(shop.stack.events("payment.pending").await, 1);
    assert_eq!(shop.stack.events("payment.awaiting_review").await, 1);
    let page = shop.page(&path).await;
    assert!(page.text.contains("Waiting for confirmation"), "{}", page.text);
    let stored: Vec<String> =
        shop.stack.s3.objects.lock().unwrap().iter().filter(|k| k.contains("/proofs/")).cloned().collect();
    assert_eq!(stored.len(), 1, "{stored:?}");
    assert!(stored[0].contains(&format!("billing/{ws}/proofs/{id}/")) && stored[0].ends_with(".png"), "{stored:?}");

    // The proof is streamed by the API to those who may see payments.
    let proof = app.get(&format!("{base}/payments/{id}/proof"), &owner.auth).await;
    assert_eq!(proof.status, StatusCode::OK, "{}", proof.text);
    assert_eq!(proof.headers["content-type"], "image/png");
    assert_eq!(proof.headers["content-disposition"], "attachment");
    assert_eq!(proof.headers["x-content-type-options"], "nosniff");
    assert_eq!(proof.headers["cache-control"], "private, no-store");
    assert_eq!(proof.headers["content-security-policy"], "sandbox");
    assert!(proof.text.contains("PNG"));
    app.get(&format!("{base}/payments/{id}/proof"), &viewer.auth).await.assert(StatusCode::FORBIDDEN, "");
    app.get(&format!("{base}/payments"), &viewer.auth).await.assert(StatusCode::FORBIDDEN, "");
    assert_eq!(app.get(&format!("{base}/billing"), &viewer.auth).await.status, StatusCode::OK);
    assert_eq!(app.get(&format!("{base}/payments/{id}"), &developer.auth).await.status, StatusCode::OK);
    assert_eq!(app.get(&format!("{base}/payments/{id}"), &token).await.status, StatusCode::OK);

    // Review: admins only, never tokens; once.
    let review = format!("{base}/payments/{id}/review");
    app.post(&review, &developer.auth, json!({ "decision": "approve" })).await.assert(StatusCode::FORBIDDEN, "");
    app.post(&review, &token, json!({ "decision": "approve" })).await.assert(StatusCode::FORBIDDEN, "");
    app.post(&review, &owner.auth, json!({ "decision": "maybe" })).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    let approved =
        app.post(&review, &owner.auth, json!({ "decision": "approve", "note": "seen in the statement" })).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
    assert_eq!(approved.body["status"], "paid");
    app.post(&review, &owner.auth, json!({ "decision": "approve" })).await.assert(StatusCode::CONFLICT, "conflict");
    let detail = app.get(&format!("{base}/payments/{id}"), &owner.auth).await;
    assert_eq!(detail.body["review"]["decision"], "approve", "{}", detail.text);
    assert_eq!(detail.body["review"]["note"], "seen in the statement");
    assert!(detail.body["review"]["by"].is_string());
    let r = shop.api(Method::GET, &format!("/v1/users/{dave}/entitlements"), None, None).await;
    assert_eq!(r.body["data"][0]["expires_at"], Value::Null, "{}", r.text);
    assert_eq!(shop.count("SELECT count(*) FROM billing.mail_queue WHERE kind = 'receipt'").await, 1);
    let workspace = app.get(&format!("/v1/workspaces/{ws}/billing"), &owner.auth).await;
    assert_eq!(workspace.body["by_currency"][0]["revenue"]["today"], 250_000, "{}", workspace.text);

    // A refund made outside the platform is recorded once per key.
    let mark = async |key: Option<&str>, auth: &Auth, body: Value| -> Resp {
        let mut req = common::build(Method::POST, &format!("{base}/payments/{id}/mark-refunded"), auth, Some(body));
        if let Some(key) = key {
            req.headers_mut().insert("idempotency-key", key.parse().unwrap());
        }
        app.send(req).await
    };
    let body = json!({ "amount": 100_000, "reason": "goodwill" });
    mark(None, &owner.auth, body.clone()).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    mark(Some("refund-0001"), &developer.auth, body.clone()).await.assert(StatusCode::FORBIDDEN, "");
    mark(Some("refund-0001"), &owner.auth, json!({ "amount": 250_001, "reason": "x" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    let done = mark(Some("refund-0001"), &owner.auth, body.clone()).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text);
    assert_eq!((&done.body["status"], &done.body["refunded_amount"]), (&json!("partially_refunded"), &json!(100_000)));
    let again = mark(Some("refund-0001"), &owner.auth, body.clone()).await;
    assert_eq!(again.body["refunded_amount"], 100_000, "{}", again.text);
    mark(Some("refund-0001"), &owner.auth, json!({ "amount": 5, "reason": "x" }))
        .await
        .assert(StatusCode::CONFLICT, "idempotency_key_reused");
    assert_eq!(shop.count("SELECT count(*) FROM billing.refunds").await, 1);
    mark(Some("refund-0002"), &owner.auth, json!({ "amount": 150_001, "reason": "x" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    let done = mark(Some("refund-0002"), &owner.auth, json!({ "amount": 150_000, "reason": "rest" })).await;
    assert_eq!(done.body["status"], "refunded", "{}", done.text);
    let r = shop.api(Method::GET, &format!("/v1/users/{dave}/entitlements"), None, None).await;
    assert_eq!(r.body["data"], json!([]));

    // A rejected transfer fails; one that nobody reviews expires.
    let (second, path, _) = start("order-0002").await;
    assert_eq!(upload(&path, "application/pdf", b"%PDF-1.7 proof").await.status, StatusCode::SEE_OTHER);
    let rejected =
        app.post(&format!("{base}/payments/{second}/review"), &owner.auth, json!({ "decision": "reject" })).await;
    assert_eq!(rejected.body["status"], "failed", "{}", rejected.text);
    let (third, path, _) = start("order-0003").await;
    assert_eq!(upload(&path, "image/jpeg", &[0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3]).await.status, StatusCode::SEE_OTHER);
    shop.exec("UPDATE billing.payments SET expires_at = now() - interval '1 minute' WHERE status = 'awaiting_review'")
        .await;
    oxarium_backend::billing::jobs::reconcile_workspace(&app.state, ws).await.unwrap();
    assert_eq!(shop.payment(&third).await["status"], "expired");
    assert_eq!(shop.stack.events("payment.expired").await, 1);

    // Entitlements by hand: admins, with a reason.
    let path = format!("{base}/users/{dave}/entitlements");
    app.post(&path, &developer.auth, json!({ "entitlement": "beta", "action": "grant", "reason": "tester" }))
        .await
        .assert(StatusCode::FORBIDDEN, "");
    // A token's grant waits for a human (approval `billing.entitlement`; tests/money_approvals.rs).
    let held = app.post(&path, &token, json!({ "entitlement": "beta", "action": "grant", "reason": "tester" })).await;
    held.assert(StatusCode::ACCEPTED, "");
    assert_eq!(held.body["action"], "billing.entitlement");
    app.post(&path, &owner.auth, json!({ "entitlement": "beta", "action": "grant" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "");
    let granted =
        app.post(&path, &owner.auth, json!({ "entitlement": "beta", "action": "grant", "reason": "tester" })).await;
    assert_eq!(granted.status, StatusCode::OK, "{}", granted.text);
    assert_eq!(
        granted.body["data"],
        json!([{ "entitlement": "beta", "expires_at": null, "source": "manual", "source_id": null }])
    );
    assert_eq!(app.get(&path, &developer.auth).await.body["data"].as_array().unwrap().len(), 1);
    let revoked =
        app.post(&path, &owner.auth, json!({ "entitlement": "beta", "action": "revoke", "reason": "done" })).await;
    assert_eq!(revoked.body["data"], json!([]), "{}", revoked.text);
    app.post(
        &format!("{base}/users/{}/entitlements", Uuid::now_v7()),
        &owner.auth,
        json!({ "entitlement": "beta", "action": "grant", "reason": "x" }),
    )
    .await
    .assert(StatusCode::NOT_FOUND, "");
    shop.close().await;
}

#[tokio::test]
async fn reconciliation_finds_what_notifications_missed() {
    let shop = Shop::open().await;
    let (app, ws) = (&shop.stack.app, shop.stack.owner.workspace_id);
    shop.allow_test().await;
    let erin = shop.account("erin@example.com").await;
    shop.product(json!({ "key": "ebook", "name": "E-book", "kind": "one_time", "amount": 40_000 })).await;
    shop.connect("midtrans", "test", midtrans()).await;
    let start = async |key: &str, method: &str| -> (String, String) {
        let (created, path) = shop.checkout(json!({ "product": "ebook", "user_id": erin }), key).await;
        if !method.is_empty() {
            assert_eq!(shop.form(&format!("{path}/method"), method).await.status, StatusCode::SEE_OTHER);
        }
        (
            created["payment"]["id"].as_str().unwrap().to_owned(),
            created["payment"]["reference"].as_str().unwrap().to_owned(),
        )
    };
    let (paid, paid_ref) = start("order-0001", "method=qris").await;
    let (failed, failed_ref) = start("order-0002", "method=virtual_account&channel=bca").await;
    let (waiting, _) = start("order-0003", "method=ewallet&channel=gopay").await;
    let (lapsed, _) = start("order-0004", "").await;
    let (wrong, wrong_ref) = start("order-0005", "method=qris").await;
    // A guest pays too (one-time products only).
    let (guest, _) = shop
        .checkout(
            json!({ "product": "ebook", "customer": { "email": "Guest@Example.com", "name": "Guest" } }),
            "order-0006",
        )
        .await;
    assert_eq!(guest["payment"]["customer_email"], "guest@example.com");

    // The notifications never arrive.
    shop.providers.pay(&paid_ref);
    shop.providers.fail(&failed_ref);
    shop.providers.pay(&wrong_ref);
    shop.providers
        .inner
        .lock()
        .unwrap()
        .txns
        .iter_mut()
        .filter(|t| t.reference == wrong_ref)
        .for_each(|t| t.amount = 1);
    shop.exec(&format!("UPDATE billing.payments SET expires_at = now() - interval '1 minute' WHERE id = '{lapsed}'"))
        .await;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM billing_workspaces WHERE open_until > now()")
            .fetch_one(&app.db)
            .await
            .unwrap(),
        1
    );
    oxarium_backend::billing::jobs::reconcile(&app.state).await.unwrap();
    assert_eq!(shop.payment(&paid).await["status"], "paid");
    assert_eq!(shop.payment(&failed).await["status"], "failed");
    assert_eq!(shop.payment(&waiting).await["status"], "pending");
    assert_eq!(shop.payment(&lapsed).await["status"], "expired");
    // The provider reports another amount than ours: never marked paid.
    assert_eq!(shop.payment(&wrong).await["status"], "pending");
    assert_eq!(shop.count("SELECT count(*) FROM billing.receipts").await, 1);
    // Claimed for five minutes: a second pass right away asks nobody.
    let lookups = shop.providers.count("GET /v2/");
    oxarium_backend::billing::jobs::reconcile(&app.state).await.unwrap();
    assert_eq!(shop.providers.count("GET /v2/"), lookups);

    // A payment that is paid after it expired here is still taken.
    shop.exec(&format!(
        "UPDATE billing.payments SET expires_at = now() - interval '1 minute', checked_at = NULL WHERE id = '{waiting}'"
    ))
    .await;
    oxarium_backend::billing::jobs::reconcile_workspace(&app.state, ws).await.unwrap();
    assert_eq!(shop.payment(&waiting).await["status"], "expired");

    // The provider is down: its payments wait, nothing breaks.
    shop.exec("UPDATE billing.payments SET checked_at = NULL").await;
    shop.providers.fail_next(10);
    oxarium_backend::billing::jobs::reconcile_workspace(&app.state, ws).await.unwrap();
    assert_eq!(shop.payment(&wrong).await["status"], "pending");
    shop.providers.fail_next(0);

    // Metering copies the day's volume to the control plane, idempotently.
    for _ in 0..2 {
        sqlx::query("UPDATE billing_workspaces SET metered_at = NULL").execute(&app.owner_db).await.unwrap();
        oxarium_backend::billing::jobs::meter(&app.state).await.unwrap();
    }
    let (amount, count): (i64, i64) = sqlx::query_as(
        "SELECT sum(paid_amount)::bigint, sum(paid_count)::bigint FROM billing_volume_daily WHERE mode = 'test'",
    )
    .fetch_one(&app.db)
    .await
    .unwrap();
    assert_eq!((amount, count), (40_000, 1));

    // At most ten open payments per user and project.
    for n in 0..8 {
        shop.checkout(json!({ "product": "ebook", "user_id": erin }), &format!("more-{n:05}")).await;
    }
    assert_eq!(shop.count("SELECT count(*) FROM billing.payments WHERE status = 'pending' AND user_id IS NOT NULL AND expires_at > now()").await, 9);
    shop.checkout(json!({ "product": "ebook", "user_id": erin }), "more-00008").await;
    shop.api(Method::POST, "/v1/checkouts", Some(json!({ "product": "ebook", "user_id": erin })), Some("more-00009"))
        .await
        .assert(StatusCode::CONFLICT, "conflict");

    // The nightly check: entries and balances agree.
    oxarium_backend::billing::jobs::integrity(&app.state).await.unwrap();
    shop.close().await;
}

/// Order 31 B1: two workspaces share one merchant account, and their
/// references collide (unique only per Workspace DB). Workspace B's paid
/// transactions sit at the provider under workspace A's reference.
/// Recovery by reference must not attach them, and a stored transaction
/// whose own record is not this payment never marks it paid.
#[tokio::test]
async fn a_foreign_transaction_under_our_reference_never_pays_us() {
    use std::sync::atomic::Ordering::Relaxed;
    let shop = Shop::open().await;
    let (app, ws) = (&shop.stack.app, shop.stack.owner.workspace_id);
    shop.allow_test().await;
    let erin = shop.account("erin@example.com").await;
    shop.product(json!({ "key": "ebook", "name": "E-book", "kind": "one_time", "amount": 40_000 })).await;
    let xendit = shop
        .connect(
            "xendit",
            "test",
            json!({ "methods": ["qris"],
                "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": providers::XENDIT_TOKEN } }),
        )
        .await;
    let start = async |key: &str| -> (String, String, String) {
        let (created, path) = shop.checkout(json!({ "product": "ebook", "user_id": erin }), key).await;
        let id = created["payment"]["id"].as_str().unwrap().to_owned();
        (id, created["payment"]["reference"].as_str().unwrap().to_owned(), format!("{path}/method"))
    };
    let reconcile = async |id: &str| {
        shop.exec(&format!(
            "UPDATE billing.payments SET updated_at = now() - interval '3 minutes', checked_at = NULL WHERE id = '{id}'"
        ))
        .await;
        oxarium_backend::billing::jobs::reconcile_workspace(&app.state, ws).await.unwrap();
    };
    // Workspace B's transaction: paid, under `reference`, at the same account.
    let plant = |reference: &str, amount: i64, age: time::Duration| -> String {
        let mut txn = shop.providers.txns().into_iter().find(|t| t.provider == "xendit").expect("a xendit txn");
        txn.reference = reference.to_owned();
        txn.id = format!("pr-{}", uuid::Uuid::now_v7());
        txn.payment_id = Some(format!("py-{}", uuid::Uuid::now_v7()));
        txn.amount = amount;
        txn.status = "paid";
        txn.created = time::OffsetDateTime::now_utc() - age;
        shop.providers.inner.lock().unwrap().txns.push(txn.clone());
        txn.id
    };

    // Recovery: our transaction's id was lost; B's paid ones carry our
    // reference, one for another amount, one for ours but older than our
    // payment. Neither is attached, and ours is unpaid: still pending.
    let failing = &app.state.billing.failing_transaction_writes;
    failing.store(usize::MAX, Relaxed);
    let (lost, lost_ref, method) = start("foreign-0001").await;
    assert_eq!(shop.form(&method, "method=qris").await.status, StatusCode::SERVICE_UNAVAILABLE);
    plant(&lost_ref, 99_000, time::Duration::ZERO);
    plant(&lost_ref, 40_000, time::Duration::hours(1));
    reconcile(&lost).await;
    let payment = shop.payment(&lost).await;
    assert_eq!(payment["status"], "pending", "{payment}");
    // B2: the recovered transaction keeps the payer's instructions (the QR).
    let instructions: String = {
        let mut admin = shop.stack.admin().await;
        sqlx::query_scalar("SELECT instructions::text FROM billing.payments WHERE id = $1::uuid")
            .bind(&lost)
            .fetch_one(&mut admin)
            .await
            .unwrap()
    };
    assert!(instructions.contains("qr_string"), "{instructions}");
    // Our own transaction is found once the payer pays it.
    shop.providers.pay(&lost_ref);
    reconcile(&lost).await;
    let payment = shop.payment(&lost).await;
    assert_eq!(payment["status"], "paid", "{payment}");
    failing.store(0, Relaxed);

    // A stored transaction whose own record is another payment's (another
    // reference), same amount and paid: not marked paid, a note says why.
    let (stored, _, method) = start("foreign-0002").await;
    assert_eq!(shop.form(&method, "method=qris").await.status, StatusCode::SEE_OTHER);
    let foreign = plant("OTHER-000001", 40_000, time::Duration::ZERO);
    shop.exec(&format!("UPDATE billing.payments SET provider_ref = '{foreign}' WHERE id = '{stored}'")).await;
    reconcile(&stored).await;
    let payment = shop.payment(&stored).await;
    assert_eq!(payment["status"], "pending", "{payment}");
    assert_eq!(payment["provider_ref"], foreign.as_str(), "{payment}");
    let notes: String = {
        let mut admin = shop.stack.admin().await;
        sqlx::query_scalar(
            "SELECT coalesce(string_agg(detail, ' | '), '') FROM billing.payment_events WHERE payment_id = $1::uuid",
        )
        .bind(&stored)
        .fetch_one(&mut admin)
        .await
        .unwrap()
    };
    assert!(notes.contains("is for OTHER-000001") && notes.contains("not marked paid"), "{notes}");

    // B3: forged notifications at a real connection never spend its
    // allowance; the provider's own still applies after 150 of them.
    let (third, third_ref, method) = start("foreign-0003").await;
    assert_eq!(shop.form(&method, "method=qris").await.status, StatusCode::SEE_OTHER);
    let paid = shop.providers.pay(&third_ref);
    let mut forged = paid.clone();
    for (name, value) in &mut forged.headers {
        if *name == "x-callback-token" {
            *value = "forged".to_owned();
        }
    }
    for i in 0..150 {
        let r = shop.hook(&xendit, &forged).await;
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "forged {i}");
    }
    // A stranger at the same provider points it at made-up connection ids: they come from the provider's own
    // address, which is then refused for made-up ids only; the real connection still answers there.
    for _ in 0..32 {
        shop.hook(&uuid::Uuid::now_v7().to_string(), &forged).await;
    }
    let r = shop.hook(&uuid::Uuid::now_v7().to_string(), &forged).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "made-up ids are refused now: {}", r.text);
    // New credentials apply at once: the cached connection is taken out.
    const RENEWED: &str = "a-renewed-callback-token-01";
    let again = shop
        .connect(
            "xendit",
            "test",
            json!({ "methods": ["qris"],
                "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": RENEWED } }),
        )
        .await;
    assert_eq!(again, xendit);
    let mut renewed = paid.clone();
    for (name, value) in &mut renewed.headers {
        if *name == "x-callback-token" {
            *value = RENEWED.to_owned();
        }
    }
    shop.hook(&xendit, &renewed).await.assert(StatusCode::OK, "");
    assert_eq!(shop.payment(&third).await["status"], "paid");

    // Order 33: a payment's QR (a provider fetch each time) is limited per
    // payment, and the pay pages per address.
    let (_, _, method) = start("foreign-0004").await;
    let page = method.trim_end_matches("/method").to_owned();
    for i in 0..10 {
        let r = shop.send(shop.request(Method::GET, &format!("{page}/qr"), None).body(Body::empty()).unwrap()).await;
        assert_ne!(r.status, StatusCode::TOO_MANY_REQUESTS, "qr {i}");
    }
    let r = shop.send(shop.request(Method::GET, &format!("{page}/qr"), None).body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    let mut limited = None;
    for i in 0..130 {
        let r =
            shop.send(shop.request(Method::GET, &format!("{page}/status"), None).body(Body::empty()).unwrap()).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            assert!(r.headers.contains_key("retry-after"));
            limited = Some(i);
            break;
        }
    }
    assert!(limited.is_some_and(|i| i >= 60), "pay pages limited per address: {limited:?}");
    shop.close().await;
}

/// #17 (order 28): the provider opened the transaction but its id was not
/// stored. Retries store it; when every write is lost (the replica died),
/// reconciliation finds it at the provider by our reference. Either way the
/// payment ends `paid` with one event, and the pay page answers `503`.
#[tokio::test]
async fn a_lost_transaction_write_still_ends_paid_once() {
    use std::sync::atomic::Ordering::Relaxed;
    let shop = Shop::open().await;
    let (app, ws) = (&shop.stack.app, shop.stack.owner.workspace_id);
    shop.allow_test().await;
    let erin = shop.account("erin@example.com").await;
    shop.product(json!({ "key": "ebook", "name": "E-book", "kind": "one_time", "amount": 40_000 })).await;
    let xendit = shop
        .connect(
            "xendit",
            "test",
            json!({ "methods": ["qris"],
                    "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": providers::XENDIT_TOKEN } }),
        )
        .await;
    shop.connect("stripe", "test", json!({ "methods": ["card"], "credentials": { "api_key": providers::STRIPE_KEY } }))
        .await;
    shop.connect(
        "midtrans",
        "test",
        json!({ "methods": ["ewallet"], "credentials": { "server_key": providers::MIDTRANS_KEY } }),
    )
    .await;
    let start = async |key: &str| -> (String, String, String) {
        let (created, path) = shop.checkout(json!({ "product": "ebook", "user_id": erin }), key).await;
        let id = created["payment"]["id"].as_str().unwrap().to_owned();
        (id, created["payment"]["reference"].as_str().unwrap().to_owned(), format!("{path}/method"))
    };
    let failing = &app.state.billing.failing_transaction_writes;
    let reconcile = async |id: &str| {
        shop.exec(&format!("UPDATE billing.payments SET updated_at = now() - interval '3 minutes' WHERE id = '{id}'"))
            .await;
        oxarium_backend::billing::jobs::reconcile_workspace(&app.state, ws).await.unwrap();
    };

    // Two writes fail: the request's own retries store the transaction.
    let (retried, retried_ref, method) = start("lost-0001").await;
    failing.store(2, Relaxed);
    assert_eq!(shop.form(&method, "method=qris").await.status, StatusCode::SEE_OTHER);
    assert_eq!(failing.load(Relaxed), 0);
    let paid = shop.providers.pay(&retried_ref);
    shop.hook(&xendit, &paid).await.assert(StatusCode::OK, "");
    assert_eq!(shop.payment(&retried).await["status"], "paid");

    // Every write fails: a temporary 503 with Retry-After, never a refusal,
    // and choosing again opens no second transaction.
    failing.store(usize::MAX, Relaxed);
    let (lost, lost_ref, method) = start("lost-0002").await;
    for _ in 0..2 {
        let r = shop.form(&method, "method=qris").await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text);
        assert!(r.headers.contains_key("retry-after") && r.headers.contains_key("refresh"), "{:?}", r.headers);
    }
    assert_eq!(shop.providers.txns().iter().filter(|t| t.reference == lost_ref).count(), 1);
    // The payer pays; the notification cannot match a payment yet.
    let paid = shop.providers.pay(&lost_ref);
    shop.hook(&xendit, &paid).await.assert(StatusCode::OK, "");
    assert_eq!(shop.payment(&lost).await["status"], "pending");
    // Reconciliation finds it by reference (the writes still fail: only
    // reconciliation can store it), and the notification sent again
    // changes nothing.
    reconcile(&lost).await;
    let payment = shop.payment(&lost).await;
    assert_eq!(payment["status"], "paid", "{payment}");
    assert_eq!(shop.providers.count("GET /v3/payment_requests?reference_id="), 1);
    shop.hook(&xendit, &paid).await.assert(StatusCode::OK, "");

    // Stripe (intent search, then its session) and Midtrans (the order id).
    for (key, form) in [("lost-0003", "method=card"), ("lost-0004", "method=ewallet&channel=gopay")] {
        let (id, reference, method) = start(key).await;
        assert_eq!(shop.form(&method, form).await.status, StatusCode::SERVICE_UNAVAILABLE);
        shop.providers.pay(&reference);
        reconcile(&id).await;
        let payment = shop.payment(&id).await;
        assert_eq!(payment["status"], "paid", "{key}: {payment}");
    }
    failing.store(0, Relaxed);

    // Chosen, but nothing was opened at the provider, and no writer is left
    // (15 min): the choice is given back; past its time it expires.
    let (none, _, _) = start("lost-0005").await;
    let (gone, _, _) = start("lost-0006").await;
    shop.exec(&format!(
        "UPDATE billing.payments SET method = 'qris', provider = 'xendit', connection_id = '{xendit}', \
                updated_at = now() - interval '20 minutes' WHERE id IN ('{none}', '{gone}')"
    ))
    .await;
    shop.exec(&format!("UPDATE billing.payments SET expires_at = now() - interval '1 minute' WHERE id = '{gone}'"))
        .await;
    oxarium_backend::billing::jobs::reconcile_workspace(&app.state, ws).await.unwrap();
    let payment = shop.payment(&none).await;
    assert_eq!((payment["status"].as_str(), &payment["method"]), (Some("pending"), &Value::Null), "{payment}");
    assert_eq!(shop.payment(&gone).await["status"], "expired");

    // One receipt and one event per paid payment.
    assert_eq!(shop.count("SELECT count(*) FROM billing.receipts").await, 4);
    assert_eq!(shop.stack.events("payment.paid").await, 4);
    shop.close().await;
}

fn percentile(sorted: &[std::time::Duration], p: f64) -> std::time::Duration {
    sorted[((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len()) - 1]
}

/// Latency of payment creation and of ledger debits with up to 32 requests
/// in flight, inside the per-project rate limits (the brief's measurement). Not a test of correctness:
/// `cargo test --release --test billing measure -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, run by hand"]
async fn measure_checkout_and_debit_latency() {
    use futures_util::StreamExt;
    let shop = Shop::open().await;
    let (app, owner, ws) = (&shop.stack.app, &shop.stack.owner, shop.stack.owner.workspace_id);
    shop.allow_test().await;
    shop.connect("midtrans", "test", midtrans()).await;
    shop.product(json!({ "key": "ebook", "name": "E-book", "kind": "one_time", "amount": 40_000 })).await;
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, json!({ "name": "credits", "unit": "credit" }))
        .await
        .assert(StatusCode::CREATED, "");
    let users = shop.stack.users(50).await;
    shop.stack.join(shop.project, &users).await;
    for (i, user) in users.iter().enumerate() {
        let path = format!("/v1/workspaces/{ws}/ledgers/credits/adjust");
        let body = json!({ "user_id": user, "direction": "credit", "amount": 1_000_000, "reason": "seed" });
        let mut req = common::build(Method::POST, &path, &owner.auth, Some(body));
        req.headers_mut().insert("idempotency-key", format!("seed-{i:05}").parse().unwrap());
        app.send(req).await.assert(StatusCode::OK, "");
    }

    let run =
        async |name: &str, total: usize, pace: std::time::Duration, call: &dyn Fn(usize) -> (String, Value, String)| {
            let started = std::time::Instant::now();
            let mut times: Vec<std::time::Duration> = futures_util::stream::iter(0..total)
                .map(|i| {
                    let (path, body, key) = call(i);
                    let shop = &shop;
                    async move {
                        // Started no faster than the project's rate limit allows.
                        tokio::time::sleep_until((started + pace * i as u32).into()).await;
                        let at = std::time::Instant::now();
                        let r = shop.api(Method::POST, &path, Some(body), Some(&key)).await;
                        assert!(r.status.is_success(), "{}", r.text);
                        at.elapsed()
                    }
                })
                .buffer_unordered(32)
                .collect()
                .await;
            let wall = started.elapsed();
            times.sort();
            println!(
                "{name}: n={total}, at most 32 in flight, p50={:?} p99={:?} max={:?} throughput={:.0}/s",
                percentile(&times, 0.50),
                percentile(&times, 0.99),
                times[times.len() - 1],
                total as f64 / wall.as_secs_f64()
            );
        };
    // 600 checkouts a minute and 100 ledger operations a second per project.
    run("payment creation (POST /v1/checkouts)", 500, std::time::Duration::ZERO, &|i| {
        let body = json!({ "product": "ebook", "customer": { "email": format!("g{i}@example.com") } });
        ("/v1/checkouts".to_owned(), body, format!("order-{i:06}"))
    })
    .await;
    run("ledger debit (POST /v1/ledgers/credits/debit)", 2000, std::time::Duration::from_millis(12), &|i| {
        let body = json!({ "user_id": users[i % users.len()], "amount": 1, "reason": "measure" });
        ("/v1/ledgers/credits/debit".to_owned(), body, format!("debit-{i:06}"))
    })
    .await;
    assert_eq!(shop.count("SELECT count(*) FROM billing.payments").await, 500);
    assert_eq!(shop.count("SELECT sum(balance)::bigint FROM ledger.accounts").await, 50 * 1_000_000 - 2000);
    shop.close().await;
}

/// Prepaid plans (platform-billing.md "Prepaid plans"): the shop's own project collects the
/// platform's payments (dogfood). A paid workspace waits for its first payment, a double
/// click makes one payment, a second paid payment becomes credit, and an unpaid one is
/// deleted after 72 h.
#[tokio::test]
async fn a_paid_plan_is_paid_first_once_and_expires_unpaid() {
    use oxarium_backend::platform::prepaid;
    let shop = Shop::open_with(&[("PLATFORM_BILLING", "on"), ("PLATFORM_BILLING_PROJECT", "kopi/acme-shop")]).await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    shop.connect("midtrans", "test", midtrans()).await;
    shop.allow_test().await;

    // The picker: free and pro, pro per workspace.
    let plans = app.get("/v1/plans", &owner.auth).await;
    assert_eq!(plans.status, StatusCode::OK, "{}", plans.text);
    assert_eq!(plans.body["enabled"], true);
    let names: Vec<&str> = plans.body["data"].as_array().unwrap().iter().map(|p| p["plan"].as_str().unwrap()).collect();
    assert_eq!(names, ["free", "pro"], "team is hidden, enterprise is the operators'");
    assert_eq!(
        (&plans.body["data"][1]["price_idr"], &plans.body["data"][1]["price_per"]),
        (&json!(60_000), &json!("workspace"))
    );

    // The plan is required; enterprise is refused, team is not offered.
    let create = |body: Value| async move { app.post("/v1/workspaces", &owner.auth, body).await };
    create(json!({ "name": "No plan" })).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    create(json!({ "name": "Big", "plan": "enterprise" })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    create(json!({ "name": "Team", "plan": "team" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let free = create(json!({ "name": "Free one", "plan": "free" })).await;
    assert_eq!((free.status, &free.body["status"]), (StatusCode::CREATED, &json!("active")), "{}", free.text);
    assert!(free.body.get("checkout").is_none(), "{}", free.text);

    // A paid plan: pending, with the first period's checkout on the shop's own host.
    let paid = create(json!({ "name": "Paid one", "plan": "pro" })).await;
    assert_eq!(paid.status, StatusCode::CREATED, "{}", paid.text);
    if !paid.body["checkout"].is_object() {
        let why = app
            .post_empty(&format!("/v1/workspaces/{}/plan/checkout", paid.body["id"].as_str().unwrap()), &owner.auth)
            .await;
        panic!("no first checkout: {} / {}", paid.text, why.text);
    }
    assert_eq!(paid.body["status"], "pending_payment");
    let checkout = &paid.body["checkout"];
    assert_eq!(
        (&checkout["purpose"], &checkout["amount_idr"], &checkout["plan"]),
        (&json!("creation"), &json!(60_000), &json!("pro"))
    );
    let url = checkout["checkout_url"].as_str().unwrap();
    assert!(url.starts_with(&format!("https://{HOST}/pay/")), "{url}");
    let ws: Uuid = paid.body["id"].as_str().unwrap().parse().unwrap();

    // It holds nothing until paid.
    let project = app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "Web" })).await;
    project.assert(StatusCode::CONFLICT, "payment_required");
    let invite = json!({ "email": "dev@example.com", "role": "developer" });
    app.post(&format!("/v1/workspaces/{ws}/invitations"), &owner.auth, invite)
        .await
        .assert(StatusCode::CONFLICT, "payment_required");

    // Pay again from the list: the same checkout, one payment, however often asked.
    let pay = format!("/v1/workspaces/{ws}/plan/checkout");
    for _ in 0..3 {
        let again = app.post_empty(&pay, &owner.auth).await;
        assert_eq!((again.status, again.body["checkout_url"].as_str()), (StatusCode::OK, Some(url)), "{}", again.text);
    }
    let count = |sql: &'static str| async move {
        sqlx::query_scalar::<_, i64>(sql).bind(ws).fetch_one(&app.owner_db).await.unwrap()
    };
    assert_eq!(count("SELECT count(*) FROM platform_payments WHERE workspace_id = $1").await, 1);
    let plan = app.get(&format!("/v1/workspaces/{ws}/plan"), &owner.auth).await;
    assert_eq!(
        (&plan.body["status"], &plan.body["due"]["purpose"]),
        (&json!("pending_payment"), &json!("creation")),
        "{}",
        plan.text
    );
    assert_eq!(plan.body["due"]["checkout"]["checkout_url"].as_str(), Some(url));

    // Paid: active on pro at once, the period a month from today, nothing due.
    let payment_of = |ws: Uuid| async move {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT payment_id FROM platform_payments WHERE workspace_id = $1 ORDER BY created_at",
        )
        .bind(ws)
        .fetch_all(&app.owner_db)
        .await
        .unwrap()
    };
    let mark_paid =
        |id: Uuid| format!("UPDATE billing.payments SET status = 'paid', paid_at = now() WHERE id = '{id}'");
    shop.exec(&mark_paid(payment_of(ws).await[0])).await;
    let plan = app.get(&format!("/v1/workspaces/{ws}/plan"), &owner.auth).await;
    assert_eq!(
        (&plan.body["status"], &plan.body["plan"]["plan"], &plan.body["due"]),
        (&json!("active"), &json!("pro"), &Value::Null),
        "{}",
        plan.text
    );
    let end = time::OffsetDateTime::parse(
        plan.body["period_end"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert_eq!(
        end,
        prepaid::add_month(
            time::OffsetDateTime::parse(
                plan.body["period_start"].as_str().unwrap(),
                &time::format_description::well_known::Rfc3339
            )
            .unwrap()
        )
    );
    app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "Web" }))
        .await
        .assert(StatusCode::CREATED, "");
    app.post_empty(&pay, &owner.auth).await.assert(StatusCode::CONFLICT, "conflict");

    // Paid twice (an expired checkout paid late, and its replacement): applied once, the
    // other is credit.
    let twice = create(json!({ "name": "Twice", "plan": "pro" })).await;
    let ws2: Uuid = twice.body["id"].as_str().unwrap().parse().unwrap();
    sqlx::query("UPDATE platform_payments SET expires_at = now() - interval '1 minute' WHERE workspace_id = $1")
        .bind(ws2)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let second = app.post_empty(&format!("/v1/workspaces/{ws2}/plan/checkout"), &owner.auth).await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.text);
    assert_ne!(second.body["checkout_url"], twice.body["checkout"]["checkout_url"], "the expired one is replaced");
    let both = payment_of(ws2).await;
    assert_eq!(both.len(), 2);
    for id in &both {
        shop.exec(&mark_paid(*id)).await;
    }
    let plan = app.get(&format!("/v1/workspaces/{ws2}/plan"), &owner.auth).await;
    assert_eq!((&plan.body["status"], &plan.body["credit_idr"]), (&json!("active"), &json!(60_000)), "{}", plan.text);
    let statuses: Vec<String> =
        sqlx::query_scalar("SELECT status FROM platform_payments WHERE workspace_id = $1 ORDER BY status")
            .bind(ws2)
            .fetch_all(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(statuses, ["applied", "credited"]);
    prepaid::tick(&app.state).await.unwrap();
    let audits = |ws: Uuid, action: &'static str| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_events WHERE workspace_id = $1 AND action = $2")
            .bind(ws)
            .bind(action)
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };
    assert_eq!(
        (audits(ws2, "workspace.paid").await, audits(ws2, "workspace.credit_added").await),
        (1, 1),
        "never twice"
    );

    // Unpaid after 72 h: deleted, with an audit event; a paid one is never touched.
    let late = create(json!({ "name": "Late", "plan": "pro" })).await;
    let ws3: Uuid = late.body["id"].as_str().unwrap().parse().unwrap();
    let now = time::OffsetDateTime::now_utc();
    assert_eq!(prepaid::expire_pending(&app.state, now).await.unwrap(), 0, "not yet");
    assert_eq!(
        prepaid::expire_pending(&app.state, now + prepaid::PENDING_FOR + time::Duration::seconds(1)).await.unwrap(),
        1
    );
    app.get(&format!("/v1/workspaces/{ws3}"), &owner.auth).await.assert(StatusCode::NOT_FOUND, "");
    assert_eq!(audits(ws3, "workspace.expired_unpaid").await, 1);
    for kept in [ws, ws2] {
        app.get(&format!("/v1/workspaces/{kept}"), &owner.auth).await.assert(StatusCode::OK, "");
    }
    shop.close().await;
}

/// Prepaid renewals (platform-billing.md "Prepaid plans"): reminders 7 days and 1 day before
/// the end, 3 days of grace, then suspension; paying resumes it with a new month, and paying
/// on time continues from the current end.
#[tokio::test]
async fn a_renewal_is_reminded_then_graced_then_suspended() {
    use oxarium_backend::platform::prepaid;
    use time::{Duration, OffsetDateTime};
    let shop = Shop::open_with(&[("PLATFORM_BILLING", "on"), ("PLATFORM_BILLING_PROJECT", "kopi/acme-shop")]).await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    shop.connect("midtrans", "test", midtrans()).await;
    shop.allow_test().await;
    let rfc =
        |v: &Value| OffsetDateTime::parse(v.as_str().unwrap(), &time::format_description::well_known::Rfc3339).unwrap();

    let ws = paid_workspace(&shop, "Renews").await;
    let plan_path = format!("/v1/workspaces/{ws}/plan");

    // The period ends in 6 days: the renewal is due and reminded once.
    let end = OffsetDateTime::now_utc() + Duration::days(6);
    sqlx::query("UPDATE workspaces SET period_start = $2 - interval '1 month', period_end = $2 WHERE id = $1")
        .bind(ws)
        .bind(end)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let plan = app.get(&plan_path, &owner.auth).await;
    assert_eq!(
        (&plan.body["due"]["purpose"], &plan.body["due"]["amount_idr"]),
        (&json!("renewal"), &json!(60_000)),
        "{}",
        plan.text
    );
    let now = OffsetDateTime::now_utc();
    let subjects = || {
        app.state
            .mailer
            .captured()
            .into_iter()
            .map(|m| m.subject)
            .filter(|s| s.contains("Renews") && !s.starts_with("Invoice"))
            .collect::<Vec<_>>()
    };
    assert_eq!(prepaid::advance_periods(&app.state, now).await.unwrap(), 1);
    assert_eq!(prepaid::advance_periods(&app.state, now).await.unwrap(), 0, "once per step");
    assert_eq!(prepaid::advance_periods(&app.state, end - Duration::hours(12)).await.unwrap(), 1, "the day before");
    let mails = subjects();
    assert_eq!(mails.len(), 2, "{mails:?}");
    assert!(mails.iter().all(|s| s.contains("renews on")), "{mails:?}");

    // Unpaid at the end: grace, everything still works.
    assert_eq!(prepaid::advance_periods(&app.state, end + Duration::hours(1)).await.unwrap(), 1);
    assert_eq!(app.get(&plan_path, &owner.auth).await.body["status"], "grace");
    app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "Still" }))
        .await
        .assert(StatusCode::CREATED, "");

    // Three days later: suspended, nothing new starts.
    assert_eq!(prepaid::advance_periods(&app.state, end + prepaid::GRACE + Duration::hours(1)).await.unwrap(), 1);
    assert_eq!(app.get(&plan_path, &owner.auth).await.body["status"], "suspended");
    // The overview reads it from the summary (rehearsal N1).
    let summary = app.get(&format!("/v1/workspaces/{ws}/summary"), &owner.auth).await;
    assert_eq!(summary.body["status"], "suspended", "{}", summary.text);
    // Operators hear of it through the notice outbox, once.
    let notices: i64 = sqlx::query_scalar("SELECT count(*) FROM operator_notices WHERE kind = 'workspace_suspended'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(notices, 1);
    app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "New" }))
        .await
        .assert(StatusCode::CONFLICT, "payment_required");
    let mails = subjects();
    assert!(mails.iter().any(|s| s.contains("overdue")) && mails.iter().any(|s| s.contains("suspended")), "{mails:?}");

    // Paying resumes it with a month from today, and the notices start over.
    pay_platform(&shop, ws).await;
    let plan = app.get(&plan_path, &owner.auth).await;
    assert_eq!((&plan.body["status"], &plan.body["due"]), (&json!("active"), &Value::Null), "{}", plan.text);
    let start = rfc(&plan.body["period_start"]);
    // Time is simulated only for the job: "the day paid" is the real now, not the old end.
    assert!(
        (OffsetDateTime::now_utc() - start).abs() < Duration::minutes(1),
        "a suspended workspace starts a new month on the day paid"
    );
    assert_ne!(start.unix_timestamp(), end.unix_timestamp(), "not continued from the old end");
    assert_eq!(rfc(&plan.body["period_end"]), prepaid::add_month(start));
    let count = |action: &'static str| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_events WHERE workspace_id = $1 AND action = $2")
            .bind(ws)
            .bind(action)
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };
    assert_eq!(
        (
            count("workspace.payment_due").await,
            count("workspace.grace").await,
            count("workspace.suspended").await,
            count("workspace.resumed").await
        ),
        (2, 1, 1, 1)
    );
    app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "New" }))
        .await
        .assert(StatusCode::CREATED, "");

    // On time: the next month continues from the current end.
    let ws2 = paid_workspace(&shop, "On time").await;
    let end2 = OffsetDateTime::now_utc() + Duration::days(3);
    sqlx::query("UPDATE workspaces SET period_end = $2 WHERE id = $1")
        .bind(ws2)
        .bind(end2)
        .execute(&app.owner_db)
        .await
        .unwrap();
    pay_platform(&shop, ws2).await;
    let plan = app.get(&format!("/v1/workspaces/{ws2}/plan"), &owner.auth).await;
    assert_eq!(rfc(&plan.body["period_start"]).unix_timestamp(), end2.unix_timestamp(), "{}", plan.text);
    assert_eq!(rfc(&plan.body["period_end"]).unix_timestamp(), prepaid::add_month(end2).unix_timestamp());
    shop.close().await;
}

/// Upgrades are paid first, downgrades wait for the period end, enterprise is never renewed
/// (platform-billing.md "Prepaid plans").
#[tokio::test]
async fn a_plan_change_is_paid_first_or_waits_for_the_period_end() {
    use oxarium_backend::platform::prepaid;
    use time::{Duration, OffsetDateTime};
    let shop = Shop::open_with(&[("PLATFORM_BILLING", "on"), ("PLATFORM_BILLING_PROJECT", "kopi/acme-shop")]).await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    shop.connect("midtrans", "test", midtrans()).await;
    shop.allow_test().await;
    let rfc =
        |v: &Value| OffsetDateTime::parse(v.as_str().unwrap(), &time::format_description::well_known::Rfc3339).unwrap();

    // Free → pro: 202, still free and running until the first month is paid.
    let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Grows", "plan": "free" })).await;
    let ws: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    let path = format!("/v1/workspaces/{ws}/plan");
    let up = app.post(&path, &owner.auth, json!({ "plan": "pro" })).await;
    assert_eq!(up.status, StatusCode::ACCEPTED, "{}", up.text);
    assert_eq!((&up.body["plan"]["plan"], &up.body["status"]), (&json!("free"), &json!("active")));
    assert_eq!((&up.body["due"]["purpose"], &up.body["due"]["amount_idr"]), (&json!("upgrade"), &json!(60_000)));
    assert!(up.body["due"]["checkout"]["checkout_url"].is_string(), "{}", up.text);
    app.post(&format!("/v1/workspaces/{ws}/projects"), &owner.auth, json!({ "name": "Web" }))
        .await
        .assert(StatusCode::CREATED, "");
    // Choosing free again withdraws it.
    let back = app.post(&path, &owner.auth, json!({ "plan": "free" })).await;
    assert_eq!((back.status, &back.body["due"]), (StatusCode::OK, &Value::Null), "{}", back.text);
    // Asked again and paid: pro now, with a month from today.
    assert_eq!(app.post(&path, &owner.auth, json!({ "plan": "pro" })).await.status, StatusCode::ACCEPTED);
    pay_platform(&shop, ws).await;
    let plan = app.get(&path, &owner.auth).await;
    assert_eq!((&plan.body["plan"]["plan"], &plan.body["due"]), (&json!("pro"), &Value::Null), "{}", plan.text);
    let end = rfc(&plan.body["period_end"]);
    assert_eq!(end, prepaid::add_month(rfc(&plan.body["period_start"])));

    // Pro → free: at the period end, not before; no renewal is due for it.
    let down = app.post(&path, &owner.auth, json!({ "plan": "free" })).await;
    assert_eq!((down.status, &down.body["plan"]["plan"]), (StatusCode::OK, &json!("pro")), "{}", down.text);
    assert_eq!((&down.body["pending"]["plan"], rfc(&down.body["pending"]["at"])), (&json!("free"), end));
    assert_eq!(prepaid::advance_periods(&app.state, end - Duration::days(6)).await.unwrap(), 0, "no reminder for free");
    assert_eq!(prepaid::advance_periods(&app.state, end + Duration::minutes(1)).await.unwrap(), 1);
    let plan = app.get(&path, &owner.auth).await;
    assert_eq!(
        (&plan.body["period_end"], &plan.body["status"], &plan.body["due"]),
        (&Value::Null, &json!("active"), &Value::Null)
    );

    // Enterprise (operators): no paid period, nothing due, never renewed or suspended.
    let ws2 = paid_workspace(&shop, "Big").await;
    let ent = app.post(&format!("/v1/admin/workspaces/{ws2}/plan"), &owner.auth, json!({ "plan": "enterprise" })).await;
    assert_eq!(ent.status, StatusCode::OK, "{}", ent.text);
    assert_eq!((&ent.body["period_end"], &ent.body["due"]), (&Value::Null, &Value::Null), "{}", ent.text);
    let later = OffsetDateTime::now_utc() + Duration::days(90);
    prepaid::advance_periods(&app.state, later).await.unwrap();
    assert_eq!(app.get(&format!("/v1/workspaces/{ws2}/plan"), &owner.auth).await.body["status"], "active");
    shop.close().await;
}

/// A size above the included one is paid first, prorated, then applied; renewals include it
/// (platform-billing.md "Compute add-ons").
#[tokio::test]
async fn a_compute_add_on_is_paid_first_then_renewed_with_the_plan() {
    use oxarium_backend::platform::prepaid;
    use time::{Duration, OffsetDateTime};
    let shop = Shop::open_with(&[("PLATFORM_BILLING", "on"), ("PLATFORM_BILLING_PROJECT", "kopi/acme-shop")]).await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    shop.connect("midtrans", "test", midtrans()).await;
    shop.allow_test().await;
    let ws = paid_workspace(&shop, "Sized").await;
    let path = format!("/v1/workspaces/{ws}/plan");
    // A service on micro (included) asking for large (an add-on), as the size PATCH leaves it.
    let (project, prod) = app.create_project(&owner.auth, ws, "Web").await;
    let (service, runtime) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query("INSERT INTO services (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, 'web', 'web')")
        .bind(service)
        .bind(project)
        .bind(ws)
        .execute(&app.owner_db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes, size, size_pending) \
         VALUES ($1, $2, $3, $4, 1000, 1073741824, 'micro', 'large')",
    )
    .bind(runtime)
    .bind(service)
    .bind(prod)
    .bind(project)
    .execute(&app.owner_db)
    .await
    .unwrap();
    let large = 200_000; // the default catalog's IDR price for large (platform-billing.md "Currencies")

    // Due: the add-on for the whole period left (the period started just now).
    let plan = app.get(&path, &owner.auth).await;
    assert_eq!(
        (&plan.body["due"]["purpose"], &plan.body["due"]["amount_idr"]),
        (&json!("add_on"), &json!(large)),
        "{}",
        plan.text
    );
    assert_eq!(plan.body["due"]["plan"], Value::Null);
    pay_platform(&shop, ws).await;
    let plan = app.get(&path, &owner.auth).await;
    assert_eq!(
        (&plan.body["due"], &plan.body["status"], &plan.body["plan"]["plan"]),
        (&Value::Null, &json!("active"), &json!("pro")),
        "{}",
        plan.text
    );
    let row: (Option<String>, Option<String>, i32, i64) =
        sqlx::query_as("SELECT size, size_pending, cpu_millis, memory_bytes FROM service_runtimes WHERE id = $1")
            .bind(runtime)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(row, (Some("large".into()), None, 4000, 8 << 30), "applied on payment");
    let paid: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE action = 'workspace.paid' AND metadata->>'purpose' = 'add_on'",
    )
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(paid["sizes"][0]["size"], "large", "{paid}");

    // The renewal is the plan plus the add-on in use.
    let end = OffsetDateTime::parse(
        plan.body["period_end"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert_eq!(prepaid::advance_periods(&app.state, end - Duration::days(6)).await.unwrap(), 1);
    let due: i64 = sqlx::query_scalar(
        "SELECT (metadata->>'amount')::bigint FROM audit_events WHERE action = 'workspace.payment_due' AND workspace_id = $1",
    )
    .bind(ws)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(due, 60_000 + large);
    shop.close().await;
}

/// A workspace pays in IDR or USD, chosen at creation and fixed once paid; operators can
/// still change it (platform-billing.md "Currencies").
#[tokio::test]
async fn a_workspace_pays_in_its_own_currency() {
    use common::build;
    let shop = Shop::open_with(&[
        ("PLATFORM_BILLING", "on"),
        ("PLATFORM_BILLING_PROJECT", "kopi/acme-shop"),
        ("PLATFORM_BILLING_PROJECT_USD", "kopi/usd-billing"),
    ])
    .await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    shop.connect("midtrans", "test", midtrans()).await;
    shop.allow_test().await;
    // The price book: Pro in both currencies (minor units).
    let plans = app.get("/v1/plans", &owner.auth).await;
    let pro = plans.body["data"].as_array().unwrap().iter().find(|p| p["plan"] == "pro").unwrap().clone();
    assert_eq!((&pro["prices"], &pro["price_idr"]), (&json!({ "IDR": 60_000, "USD": 2_000 }), &json!(60_000)), "{pro}");
    let create = async |body: Value, language: &str| -> Resp {
        let mut req = build(Method::POST, "/v1/workspaces", &owner.auth, Some(body));
        req.headers_mut().insert(http::header::ACCEPT_LANGUAGE, language.parse().unwrap());
        app.send(req).await
    };

    // The default follows Accept-Language; an explicit one wins; an unknown one is refused.
    let id = create(json!({ "name": "Toko", "plan": "free" }), "id-ID,id;q=0.9,en;q=0.8").await;
    assert_eq!((id.status, &id.body["currency"]), (StatusCode::CREATED, &json!("IDR")), "{}", id.text);
    // Two Free workspaces per account (kopi is one): make room for the next.
    let gone = format!("/v1/workspaces/{}", id.body["id"].as_str().unwrap());
    let r = app.call(Method::DELETE, &gone, &owner.auth, Some(json!({ "confirm_name": "Toko" }))).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text);
    let en = create(json!({ "name": "Shop", "plan": "free" }), "en-US,en;q=0.9").await;
    assert_eq!(en.body["currency"], "USD", "{}", en.text);
    create(json!({ "name": "Euro", "plan": "free", "currency": "EUR" }), "en")
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    // Before any payment the owner may switch it.
    let ws_en = en.body["id"].as_str().unwrap().to_owned();
    let r = app.patch(&format!("/v1/workspaces/{ws_en}"), &owner.auth, json!({ "currency": "IDR" })).await;
    assert_eq!(
        (r.status, &r.body["currency"], &r.body["name"]),
        (StatusCode::OK, &json!("IDR"), &json!("Shop")),
        "{}",
        r.text
    );

    // The USD billing project is named but does not exist yet: the workspace waits for its
    // payment without a checkout (the owner pays later from the workspaces list).
    let r = create(json!({ "name": "Early", "plan": "pro", "currency": "USD" }), "en").await;
    assert_eq!(
        (r.status, &r.body["status"], &r.body["checkout"]),
        (StatusCode::CREATED, &json!("pending_payment"), &Value::Null),
        "{}",
        r.text
    );
    // The USD billing project: manual transfers, reviewed by an operator.
    let kopi = owner.workspace_id;
    let (usd_project, _) = app.create_project(&owner.auth, kopi, "USD billing").await;
    let base = format!("/v1/projects/{usd_project}/billing");
    let r = app
        .patch(&format!("{base}/settings"), &owner.auth, json!({ "currency": "USD", "allow_test_in_production": true }))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let bank = json!({ "methods": ["manual_transfer"], "bank": { "name": "Wise", "account_number": "12345678", "account_holder": "Oxarium" } });
    assert_eq!(app.put(&format!("{base}/connections/manual/test"), &owner.auth, bank).await.status, StatusCode::OK);

    // A USD Pro workspace: US$20.00 first, no amount_idr.
    let r = create(json!({ "name": "Dollar", "plan": "pro", "currency": "USD" }), "en").await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let checkout = &r.body["checkout"];
    assert_eq!(
        (&checkout["amount"], &checkout["currency"], &checkout["amount_idr"]),
        (&json!(2_000), &json!("USD"), &Value::Null),
        "{checkout}"
    );
    let ws: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    pay_platform(&shop, ws).await;
    let plan = app.get(&format!("/v1/workspaces/{ws}/plan"), &owner.auth).await;
    assert_eq!((&plan.body["status"], &plan.body["currency"]), (&json!("active"), &json!("USD")), "{}", plan.text);
    assert_eq!((&plan.body["plan"]["price"], &plan.body["plan"]["currency"]), (&json!(2_000), &json!("USD")));
    assert_eq!((&plan.body["credit"], &plan.body["credit_idr"]), (&json!(0), &Value::Null));
    let paid_in: String = sqlx::query_scalar("SELECT currency FROM platform_payments WHERE workspace_id = $1")
        .bind(ws)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(paid_in, "USD");

    // Paid: fixed for the owner; operators may change it (audited), from the next payment.
    let r = app.patch(&format!("/v1/workspaces/{ws}"), &owner.auth, json!({ "currency": "IDR" })).await;
    r.assert(StatusCode::CONFLICT, "conflict");
    let r = app.post(&format!("/v1/admin/workspaces/{ws}/currency"), &owner.auth, json!({ "currency": "IDR" })).await;
    assert_eq!(
        (r.status, &r.body["currency"], &r.body["plan"]["price"]),
        (StatusCode::OK, &json!("IDR"), &json!(60_000)),
        "{}",
        r.text
    );
    let changed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'workspace.currency_changed'")
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(changed, 2, "the owner's switch and the operator's");
    shop.close().await;
}

/// Operators approve or reject a manual platform transfer; approving settles it exactly like a
/// provider's paid notice (admin.md "Reviewing manual payments").
#[tokio::test]
async fn an_operator_reviews_a_manual_platform_transfer() {
    let shop = Shop::open_with(&[("PLATFORM_BILLING", "on"), ("PLATFORM_BILLING_PROJECT", "kopi/acme-shop")]).await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    let bank = json!({ "methods": ["manual_transfer"], "bank": { "name": "BCA", "account_number": "1234567890", "account_holder": "PT Oxarium" } });
    shop.connect("manual", "test", bank).await;
    shop.allow_test().await;
    let png = b"\x89PNG\r\n\x1a\n-not-really-a-picture-";
    // A pending Pro workspace whose owner chose the transfer and uploaded a proof.
    let transfer = async |name: &str| -> (Uuid, Uuid) {
        let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": name, "plan": "pro" })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        let ws: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
        let url = r.body["checkout"]["checkout_url"].as_str().unwrap();
        let path = url[format!("https://{HOST}").len()..].to_owned();
        // The payer pays the platform (PLATFORM_LEGAL_NAME), not the billing project (rehearsal B2).
        let page = shop.send(shop.request(Method::GET, &path, None).body(Body::empty()).unwrap()).await;
        assert!(page.text.contains("Pay Oxarium") && !page.text.contains("Acme Shop"), "{}", page.text);
        assert_eq!(shop.form(&format!("{path}/method"), "method=manual_transfer").await.status, StatusCode::SEE_OTHER);
        let (form_type, body) = multipart("proof.png", "image/png", png);
        let req = shop.request(Method::POST, &format!("{path}/proof"), None).header("content-type", form_type);
        assert_eq!(shop.send(req.body(Body::from(body)).unwrap()).await.status, StatusCode::SEE_OTHER);
        let (id, review): (Uuid, bool) =
            sqlx::query_as("SELECT payment_id, review_at IS NOT NULL FROM platform_payments WHERE workspace_id = $1")
                .bind(ws)
                .fetch_one(&app.owner_db)
                .await
                .unwrap();
        assert!(review, "the proof puts it in the review queue");
        (ws, id)
    };
    let review = |id: Uuid| format!("/v1/admin/platform-payments/{id}/review");
    let status =
        async |ws: Uuid| app.get(&format!("/v1/workspaces/{ws}/plan"), &owner.auth).await.body["status"].clone();

    // Approved: paid and applied at once, like a provider's notice; never twice.
    let (ws, id) = transfer("Approved").await;
    // A customer's bank document: the operator's billing project shows it to its admins only.
    let proof = format!("/v1/projects/{}/payments/{id}/proof", shop.project);
    let developer = app.add_member(&owner.auth, owner.workspace_id, "ops-dev@example.com", "developer").await;
    app.get(&proof, &developer.auth).await.assert(StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(app.get(&proof, &owner.auth).await.status, StatusCode::OK);
    // A member, not an operator: the admin route is not there for them.
    let member = app.add_member(&owner.auth, owner.workspace_id, "dev@example.com", "admin").await;
    app.post(&review(id), &member.auth, json!({ "decision": "approve" }))
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    app.post(&review(id), &owner.auth, json!({ "decision": "maybe" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.post(&review(id), &owner.auth, json!({ "decision": "reject" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.post(&review(id), &owner.auth, json!({ "decision": "approve", "reason": "seen in BCA" })).await;
    assert_eq!(
        (r.status, &r.body["status"], &r.body["duplicate"]),
        (StatusCode::OK, &json!("paid"), &json!(false)),
        "{}",
        r.text
    );
    assert_eq!(status(ws).await, "active");
    // Its invoice mail is the receipt: the billing project queues none (rehearsal N2).
    assert_eq!(shop.count("SELECT count(*) FROM billing.mail_queue WHERE kind = 'receipt'").await, 0);
    app.post(&review(id), &owner.auth, json!({ "decision": "approve" })).await.assert(StatusCode::CONFLICT, "conflict");
    let audits: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, metadata FROM audit_events WHERE action LIKE 'admin.platform_payment.%' ORDER BY id",
    )
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(
        (&audits[0].0, &audits[0].1["amount"], &audits[0].1["currency"]),
        (&"admin.platform_payment.approved".to_owned(), &json!(60_000), &json!("IDR"))
    );
    let left: bool = sqlx::query_scalar("SELECT review_at IS NULL FROM platform_payments WHERE payment_id = $1")
        .bind(id)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert!(left, "out of the queue");

    // Rejected: the payment expires, the workspace still waits, the owners hear why.
    let (ws, id) = transfer("Rejected").await;
    let r = app.post(&review(id), &owner.auth, json!({ "decision": "reject", "reason": "No transfer arrived" })).await;
    assert_eq!((r.status, &r.body["status"]), (StatusCode::OK, &json!("expired")), "{}", r.text);
    assert_eq!(status(ws).await, "pending_payment");
    let mail =
        app.state.mailer.captured().into_iter().rev().find(|m| m.subject.contains("not accepted")).expect("a mail");
    assert_eq!(mail.to, common::OWNER_EMAIL);
    assert!(mail.text.contains("No transfer arrived") && mail.text.contains("Rp 60.000"), "{}", mail.text);

    // The workspace's currency changed meanwhile: approved, but credited for operators, not applied.
    let (ws, id) = transfer("Switched").await;
    let r = app.post(&format!("/v1/admin/workspaces/{ws}/currency"), &owner.auth, json!({ "currency": "USD" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = app.post(&review(id), &owner.auth, json!({ "decision": "approve" })).await;
    assert_eq!(
        (r.status, &r.body["status"], &r.body["duplicate"]),
        (StatusCode::OK, &json!("paid"), &json!(true)),
        "{}",
        r.text
    );
    assert_eq!(status(ws).await, "pending_payment");
    let reason: String = sqlx::query_scalar(
        "SELECT metadata->>'reason' FROM audit_events WHERE action = 'workspace.credit_added' AND workspace_id = $1",
    )
    .bind(ws)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(reason, "other_currency");
    shop.close().await;
}

/// Every paid platform payment is a numbered invoice in its currency, printable and mailed
/// (platform-billing.md "Prepaid plans").
#[tokio::test]
async fn every_prepaid_payment_is_invoiced_in_its_currency() {
    let shop = Shop::open_with(&[
        ("PLATFORM_BILLING", "on"),
        ("PLATFORM_BILLING_PROJECT", "kopi/acme-shop"),
        ("PLATFORM_BILLING_PROJECT_USD", "kopi/usd-billing"),
        ("PLATFORM_LEGAL_NAME", "PT Oxarium Cloud"),
        ("PLATFORM_LEGAL_ADDRESS", "Jl. Sudirman 1\nJakarta"),
        ("PLATFORM_TAX_ID", "01.234.567.8-901.000"),
    ])
    .await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    shop.connect("midtrans", "test", midtrans()).await;
    shop.allow_test().await;
    let (usd_project, _) = app.create_project(&owner.auth, owner.workspace_id, "USD billing").await;
    let base = format!("/v1/projects/{usd_project}/billing");
    let r = app
        .patch(&format!("{base}/settings"), &owner.auth, json!({ "currency": "USD", "allow_test_in_production": true }))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let bank = json!({ "methods": ["manual_transfer"], "bank": { "name": "Wise", "account_number": "12345678", "account_holder": "Oxarium" } });
    assert_eq!(app.put(&format!("{base}/connections/manual/test"), &owner.auth, bank).await.status, StatusCode::OK);
    let create = async |name: &str, currency: &str| -> Uuid {
        let r =
            app.post("/v1/workspaces", &owner.auth, json!({ "name": name, "plan": "pro", "currency": currency })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.body["id"].as_str().unwrap().parse().unwrap()
    };
    let invoices = async |ws: Uuid| -> Vec<Value> {
        let r = app.get(&format!("/v1/workspaces/{ws}/invoices"), &owner.auth).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body["data"].as_array().unwrap().clone()
    };

    // The customer's details come from the workspace, set before paying.
    let rupiah = create("Rupiah", "IDR").await;
    let details = format!("/v1/workspaces/{rupiah}/invoice-details");
    assert_eq!(app.get(&details, &owner.auth).await.body, json!({ "name": null, "address": null, "tax_id": null }));
    app.put(&details, &owner.auth, json!({ "name": "x".repeat(201) }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let set = json!({ "name": "PT Toko Maju", "address": "Jl. Braga 2\nBandung", "tax_id": "99.888.777.6-555.000" });
    let r = app.put(&details, &owner.auth, set.clone()).await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &set), "{}", r.text);
    pay_platform(&shop, rupiah).await;
    assert_eq!(app.get(&format!("/v1/workspaces/{rupiah}/plan"), &owner.auth).await.body["status"], "active");
    let list = invoices(rupiah).await;
    assert_eq!(list.len(), 1, "{list:?}");
    let idr = &list[0];
    let number = idr["number"].as_str().unwrap().to_owned();
    assert!(number.starts_with("OXA-") && number.len() == "OXA-2026-12-000001".len(), "{number}");
    assert_eq!(
        (&idr["status"], &idr["currency"], &idr["total"], &idr["total_idr"]),
        (&json!("paid"), &json!("IDR"), &json!(60_000), &json!(60_000)),
        "{idr}"
    );
    assert!(idr["payment_id"].is_string(), "{idr}");
    assert_eq!(
        (&idr["customer"]["name"], &idr["customer"]["tax_id"]),
        (&json!("PT Toko Maju"), &json!("99.888.777.6-555.000"))
    );
    assert_eq!(
        (&idr["seller"]["name"], &idr["seller"]["address"]),
        (&json!("PT Oxarium Cloud"), &json!("Jl. Sudirman 1\nJakarta"))
    );
    assert_eq!((&idr["lines"][0]["kind"], &idr["lines"][0]["amount"]), (&json!("plan"), &json!(60_000)), "{idr}");
    assert!(idr["lines"][0]["description"].as_str().unwrap().starts_with("Pro plan, "), "{idr}");

    // The printable page, and the same page mailed to the owners.
    let print = format!("/v1/platform-invoices/{}/print", idr["id"].as_str().unwrap());
    let page = app.get(&print, &owner.auth).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert!(page.headers["content-type"].to_str().unwrap().starts_with("text/html"));
    assert_eq!(page.headers["content-security-policy"], "default-src 'none'; style-src 'unsafe-inline'");
    for part in [number.as_str(), "Rp 60.000", "PT Toko Maju", "Bandung", "PT Oxarium Cloud", "01.234.567.8-901.000"] {
        assert!(page.text.contains(part), "{part}: {}", page.text);
    }
    let developer = app.add_member(&owner.auth, rupiah, "inv-dev@example.com", "developer").await;
    app.get(&print, &developer.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.put(&details, &developer.auth, json!({})).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let mail = app.state.mailer.captured().into_iter().find(|m| m.subject.contains(&number)).expect("the invoice mail");
    assert_eq!(mail.to, common::OWNER_EMAIL);
    assert!(mail.html.contains("Rp 60.000") && mail.subject.contains("PT Toko Maju"), "{}", mail.subject);
    // Asked again, nothing is invoiced twice.
    app.get(&format!("/v1/workspaces/{rupiah}/plan"), &owner.auth).await;
    assert_eq!(invoices(rupiah).await.len(), 1);

    // A USD workspace: US cents, no IDR copy, the workspace's name as the customer, the next number.
    let dollar = create("Dollar", "USD").await;
    pay_platform(&shop, dollar).await;
    assert_eq!(app.get(&format!("/v1/workspaces/{dollar}/plan"), &owner.auth).await.body["status"], "active");
    let list = invoices(dollar).await;
    assert_eq!(list.len(), 1, "{list:?}");
    let usd = &list[0];
    assert_eq!(
        (&usd["currency"], &usd["total"], &usd["total_idr"], &usd["lines"][0]["amount_idr"]),
        (&json!("USD"), &json!(2_000), &Value::Null, &Value::Null),
        "{usd}"
    );
    assert_eq!(usd["customer"], json!({ "name": "Dollar", "address": null, "tax_id": null }));
    let next = format!("{}{:06}", &number[..number.len() - 6], number[number.len() - 6..].parse::<u32>().unwrap() + 1);
    assert_eq!(usd["number"], json!(next));
    let page = app.get(&format!("/v1/platform-invoices/{}/print", usd["id"].as_str().unwrap()), &owner.auth).await;
    assert!(page.text.contains("US$ 20.00") && page.text.contains("Total (USD)"), "{}", page.text);
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'platform.invoice_issued'")
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(issued, 2);
    shop.close().await;
}

/// The platform's own Midtrans and Xendit keys come from the environment: they become the
/// billing project's connections, and a Pro checkout is paid through the gateway
/// (platform-billing.md "Gateways").
#[tokio::test]
async fn the_platform_takes_gateway_payments_with_keys_from_the_environment() {
    use oxarium_backend::platform::prepaid;
    let shop = Shop::open_with(&[
        ("PLATFORM_BILLING", "on"),
        ("PLATFORM_BILLING_PROJECT", "kopi/acme-shop"),
        ("MIDTRANS_SERVER_KEY", providers::MIDTRANS_KEY),
        ("XENDIT_SECRET_KEY", providers::XENDIT_KEY),
        ("XENDIT_CALLBACK_TOKEN", providers::XENDIT_TOKEN),
    ])
    .await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    shop.allow_test().await;
    let list = format!("/v1/projects/{}/billing/connections", shop.project);
    let connections = async || -> Vec<Value> {
        let r = app.get(&list, &owner.auth).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body["data"].as_array().unwrap().clone()
    };
    assert!(connections().await.is_empty(), "nothing before the job runs");
    let created = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'billing.connection_created'")
            .fetch_one(&app.owner_db)
            .await
            .unwrap()
    };

    // The minute job connects both, checked with the providers, then leaves them alone.
    prepaid::tick(&app.state).await.unwrap();
    let mut made: Vec<(String, String, String)> = connections()
        .await
        .iter()
        .map(|c| {
            (
                c["provider"].as_str().unwrap().to_owned(),
                c["mode"].as_str().unwrap().to_owned(),
                c["status"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    made.sort();
    assert_eq!(
        made,
        [("midtrans".into(), "test".into(), "connected".into()), ("xendit".into(), "test".into(), "connected".into())]
    );
    assert!(connections().await.iter().all(|c| c.get("credentials").is_none()), "keys never shown");
    prepaid::tick(&app.state).await.unwrap();
    assert_eq!(created().await, 2, "once");

    // A Pro workspace pays by QRIS through whichever gateway serves it first.
    let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Gateway", "plan": "pro" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let ws: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    let url = r.body["checkout"]["checkout_url"].as_str().unwrap();
    let path = url[format!("https://{HOST}").len()..].to_owned();
    let page = shop.page(&path).await;
    assert!(page.text.contains("Pay with QRIS") && page.text.contains("Rp 60.000"), "{}", page.text);
    assert_eq!(shop.form(&format!("{path}/method"), "method=qris").await.status, StatusCode::SEE_OTHER);
    let id: Uuid = sqlx::query_scalar("SELECT payment_id FROM platform_payments WHERE workspace_id = $1")
        .bind(ws)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    let reference = shop.payment(&id.to_string()).await["reference"].as_str().unwrap().to_owned();
    let provider = shop.providers.txn(&reference).provider;
    let connection = connections()
        .await
        .iter()
        .find(|c| c["provider"] == provider)
        .map(|c| c["id"].as_str().unwrap().to_owned())
        .unwrap();
    let paid = shop.providers.pay(&reference);
    shop.hook(&connection, &paid).await.assert(StatusCode::OK, "");
    // The same notice again changes nothing.
    shop.hook(&connection, &paid).await.assert(StatusCode::OK, "");
    let plan = app.get(&format!("/v1/workspaces/{ws}/plan"), &owner.auth).await;
    assert_eq!(plan.body["status"], "active", "{}", plan.text);
    let applied: i64 =
        sqlx::query_scalar("SELECT count(*) FROM platform_payments WHERE workspace_id = $1 AND status = 'applied'")
            .bind(ws)
            .fetch_one(&app.owner_db)
            .await
            .unwrap();
    assert_eq!(applied, 1);
    shop.close().await;
}

/// A pro workspace with its first month paid.
async fn paid_workspace(shop: &Shop, name: &str) -> Uuid {
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    let r = app.post("/v1/workspaces", &owner.auth, json!({ "name": name, "plan": "pro" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let ws: Uuid = r.body["id"].as_str().unwrap().parse().unwrap();
    pay_platform(shop, ws).await;
    let plan = app.get(&format!("/v1/workspaces/{ws}/plan"), &owner.auth).await;
    assert_eq!(plan.body["status"], "active", "{}", plan.text);
    ws
}

/// Pays what the workspace owes now: its checkout, marked paid in the platform project.
async fn pay_platform(shop: &Shop, ws: Uuid) {
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    let r = app.post_empty(&format!("/v1/workspaces/{ws}/plan/checkout"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let id: Uuid = sqlx::query_scalar(
        "SELECT payment_id FROM platform_payments WHERE workspace_id = $1 AND status = 'open' ORDER BY created_at DESC LIMIT 1",
    )
    .bind(ws)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    shop.exec(&format!("UPDATE billing.payments SET status = 'paid', paid_at = now() WHERE id = '{id}'")).await;
}

/// A fake `oxa-analytics` shard on a Unix socket: every ingested line (insights.md "Payments
/// become events").
fn analytics_shard(
    path: &std::path::Path,
) -> (std::sync::Arc<std::sync::Mutex<Vec<Value>>>, tokio::task::JoinHandle<()>) {
    let stored = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let keep = stored.clone();
    let ingest = move |body: axum::body::Bytes| {
        let keep = keep.clone();
        async move {
            for line in body.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                keep.lock().unwrap().push(serde_json::from_slice::<Value>(line).unwrap());
            }
            StatusCode::ACCEPTED
        }
    };
    let router = axum::Router::new().route("/internal/v1/ingest", axum::routing::post(ingest));
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (stored, task)
}

/// A live payment is a `purchase` of its end user in analytics v2, and its refund a negative
/// `refund` (insights.md "Payments become events").
#[tokio::test]
async fn live_payments_and_refunds_become_analytics_events() {
    let dir = std::env::temp_dir().join(format!("oxa-money-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("analytics.sock");
    let shard_url = format!("unix:{}", socket.display());
    let shop = Shop::open_with(&[
        ("APPS_DOMAIN", "apps.example.test"),
        ("HTTP_ROUTER_IMAGE", "registry.example/oxarium-http-router:0.4.0"),
        ("ANALYTICS_V2", "on"),
        ("ANALYTICS_V2_SHARD", &shard_url),
    ])
    .await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    let r = app
        .patch(&format!("/v1/projects/{}/analytics/settings", shop.project), &owner.auth, json!({ "enabled": true }))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (stored, server) = analytics_shard(&socket);
    let worker = oxarium_backend::analytics::spawn_worker(&app.state);
    let dave = shop.account("dave@example.com").await;
    shop.product(json!({ "key": "course", "name": "Course", "kind": "one_time", "amount": 250_000 })).await;
    let bank = json!({ "methods": ["manual_transfer"], "bank": { "name": "BCA", "account_number": "1234567890", "account_holder": "PT Acme" } });
    shop.connect("manual", "live", bank).await;
    let (created, path) = shop.checkout(json!({ "product": "course", "user_id": dave }), "order-a1").await;
    let id = created["payment"]["id"].as_str().unwrap().to_owned();
    assert_eq!(shop.form(&format!("{path}/method"), "method=manual_transfer").await.status, StatusCode::SEE_OTHER);
    let (form_type, body) = multipart("proof.png", "image/png", b"\x89PNG\r\n\x1a\n-not-really-a-picture-");
    let req = shop.request(Method::POST, &format!("{path}/proof"), None).header("content-type", form_type);
    assert_eq!(shop.send(req.body(Body::from(body)).unwrap()).await.status, StatusCode::SEE_OTHER);
    let base = format!("/v1/projects/{}/payments/{id}", shop.project);
    let paid = app.post(&format!("{base}/review"), &owner.auth, json!({ "decision": "approve" })).await;
    assert_eq!(paid.status, StatusCode::OK, "{}", paid.text);
    let amount = shop.payment(&id).await["amount"].as_i64().unwrap();
    let mut req = common::build(
        Method::POST,
        &format!("{base}/mark-refunded"),
        &owner.auth,
        Some(json!({ "amount": 100_000, "reason": "goodwill" })),
    );
    req.headers_mut().insert("idempotency-key", "refund-a1".parse().unwrap());
    assert_eq!(app.send(req).await.status, StatusCode::OK);

    let seen = |name: &str| stored.lock().unwrap().iter().find(|e| e["name"] == name).cloned();
    for _ in 0..100 {
        if seen("refund").is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let purchase = seen("purchase").expect("a purchase event");
    assert_eq!(
        (
            &purchase["environment_id"],
            &purchase["source"],
            &purchase["user_id"],
            &purchase["revenue_minor"],
            &purchase["currency"]
        ),
        (&json!(shop.environment), &json!("server"), &json!(dave.to_string()), &json!(amount), &json!("IDR")),
        "{purchase}"
    );
    assert_eq!(
        (&purchase["props"]["product"], &purchase["props"]["method"]),
        (&json!("course"), &json!("manual_transfer"))
    );
    let refund = seen("refund").expect("a refund event");
    assert_eq!(refund["revenue_minor"], json!(-100_000), "{refund}");
    worker.abort();
    server.abort();
    shop.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// An answer without the id of the request it answered.
fn without_request_id(mut body: Value) -> Value {
    if let Some(object) = body.as_object_mut() {
        object.remove("request_id");
    }
    body
}

/// A project names its own accounts, and sees no others (billing.md): an app knows its user by the
/// account's id, which here is not the person's, and that id is the only one in its answers and
/// webhooks. Another project's key, with that id or with the person's, gets on every route that takes
/// a user the answer of an id that does not exist, writes nothing, and hears of no entry.
#[tokio::test]
async fn a_project_names_its_own_accounts_and_reaches_no_others() {
    let shop = Shop::open().await;
    let (app, owner, ws) = (&shop.stack.app, &shop.stack.owner, shop.stack.owner.workspace_id);
    shop.allow_test().await;
    // Projects may credit this ledger, so a credit reaches the user check.
    let body = json!({ "name": "credits", "unit": "credit", "credit_by": "projects" });
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, body).await.assert(StatusCode::CREATED, "");
    shop.product(json!({ "key": "credits", "name": "Credits", "kind": "top_up",
                         "top_up": { "ledger": "credits", "rate": 0.01, "min_amount": 10_000, "max_amount": 1_000_000 } }))
        .await;
    let connection = shop
        .connect(
            "xendit",
            "test",
            json!({ "methods": ["virtual_account", "qris"],
            "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": providers::XENDIT_TOKEN } }),
        )
        .await;
    // The person, with an account in the shop whose id is its own.
    let person = shop.account("vera@example.com").await;
    let sub = Uuid::now_v7();
    shop.exec(&format!("UPDATE auth.consents SET subject = '{sub}' WHERE user_id = '{person}'")).await;

    // The walk, with the account's id only.
    let (created, path) =
        shop.checkout(json!({ "product": "credits", "user_id": sub, "amount": 50_000 }), "walk-0001").await;
    assert_eq!(created["payment"]["user_id"], json!(sub), "{created}");
    let id = created["payment"]["id"].as_str().unwrap().to_owned();
    let reference = created["payment"]["reference"].as_str().unwrap().to_owned();
    assert_eq!(
        shop.form(&format!("{path}/method"), "method=virtual_account&channel=bni").await.status,
        StatusCode::SEE_OTHER
    );
    shop.hook(&connection, &shop.providers.pay(&reference)).await.assert(StatusCode::OK, "");
    let payment = shop.payment(&id).await;
    assert_eq!((&payment["status"], &payment["user_id"]), (&json!("paid"), &json!(sub)), "{payment}");
    let debit = json!({ "user_id": sub, "amount": 20, "reason": "render", "reference": "job-1" });
    let r = shop.api(Method::POST, "/v1/ledgers/credits/debit", Some(debit), Some("walk-0002")).await;
    assert_eq!((r.status, &r.body["user_id"], &r.body["balance_after"]), (StatusCode::OK, &json!(sub), &json!(480)));
    let credit = json!({ "user_id": sub, "amount": 5, "reason": "bonus" });
    let r = shop.api(Method::POST, "/v1/ledgers/credits/credit", Some(credit), Some("walk-0003")).await;
    assert_eq!((r.status, &r.body["balance_after"]), (StatusCode::OK, &json!(485)), "{}", r.text);
    let mut answers = vec![created.to_string(), payment.to_string()];
    for path in [
        format!("/v1/users/{sub}/balances"),
        format!("/v1/ledgers/credits/entries?user_id={sub}"),
        "/v1/ledgers/credits/entries".to_owned(),
        format!("/v1/payments?user_id={sub}"),
        format!("/v1/users/{sub}/entitlements"),
        format!("/v1/users/{sub}/subscriptions"),
    ] {
        let r = shop.api(Method::GET, &path, None, None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
        answers.push(r.text);
    }
    assert_eq!(serde_json::from_str::<Value>(&answers[2]).unwrap()["data"][0]["balance"], 485, "{}", answers[2]);
    let entries: Value = serde_json::from_str(&answers[3]).unwrap();
    assert_eq!(entries["data"].as_array().unwrap().len(), 3, "{entries}");
    assert!(entries["data"].as_array().unwrap().iter().all(|e| e["user_id"] == json!(sub)), "{entries}");
    assert_eq!(serde_json::from_str::<Value>(&answers[5]).unwrap()["data"][0]["user_id"], json!(sub));
    shop.stack.events("%").await;
    let bodies: Vec<String> = sqlx::query_scalar("SELECT body FROM webhook_events WHERE environment_id = $1")
        .bind(shop.environment)
        .fetch_all(&app.db)
        .await
        .unwrap();
    assert!(bodies.iter().any(|b| b.contains("payment.paid") && b.contains(&sub.to_string())), "{bodies:?}");
    answers.extend(bodies);
    for answer in &answers {
        assert!(!answer.contains(&person.to_string()), "the person's id is in an answer: {answer}");
    }

    // Another project of the workspace, with its own key and a webhook endpoint.
    let (other, other_env) = app.create_project(&owner.auth, ws, "Other").await;
    let r = app.post_empty(&format!("/v1/environments/{other_env}/auth/secret-key/rotate"), &owner.auth).await;
    let other_key = r.body["secret_key"].as_str().unwrap().to_owned();
    let other_host = shop.stack.api_host_of(other).await;
    shop.stack.hook(other_env, &format!("{}/hook", shop.providers.url)).await;
    let other_path = format!("/v1/projects/{other}/products");
    let product = json!({ "key": "credits", "name": "Credits", "kind": "top_up",
                          "top_up": { "ledger": "credits", "rate": 0.01, "min_amount": 10_000, "max_amount": 1_000_000 } });
    app.post(&other_path, &owner.auth, product).await.assert(StatusCode::CREATED, "");
    // It takes payments too, so that its checkout gets as far as the user.
    let settings = json!({ "allow_test_in_production": true });
    let r = app.patch(&format!("/v1/projects/{other}/billing/settings"), &owner.auth, settings).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let xendit = json!({ "methods": ["virtual_account"],
                         "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": providers::XENDIT_TOKEN } });
    let r = app.put(&format!("/v1/projects/{other}/billing/connections/xendit/test"), &owner.auth, xendit).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let ask = |method: Method, path: String, body: Option<Value>, key: &'static str| {
        let mut req = request_at(&other_host, method, &path, Some(&other_key)).header("idempotency-key", key);
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let req = req.body(body.map_or_else(Body::empty, |b| Body::from(b.to_string()))).unwrap();
        shop.send(req)
    };
    // Every route of the server API that takes a user; the test fails when a route is added and not
    // sorted here.
    let takes_user = [
        "/v1/checkouts",
        "/v1/payments",
        "/v1/users/{user_id}/entitlements",
        "/v1/users/{user_id}/subscriptions",
        "/v1/users/{user_id}/balances",
        "/v1/ledgers/{ledger}/credit",
        "/v1/ledgers/{ledger}/debit",
        "/v1/ledgers/{ledger}/entries",
    ];
    let takes_none = [
        "/v1/payments/{payment_id}",
        "/webhooks/{connection_id}",
        "/pay/{token}",
        "/pay/{token}/method",
        "/pay/{token}/status",
        "/pay/{token}/qr",
        "/pay/{token}/proof",
        "/receipts/{token}",
        "/renew/{token}",
    ];
    let source = include_str!("../src/billing/runtime.rs");
    let routes: Vec<&str> =
        source.split(".route(\"").skip(1).filter_map(|rest| rest.split('"').next()).collect::<Vec<_>>();
    for route in &routes {
        assert!(takes_user.contains(route) || takes_none.contains(route), "sort {route} into the lists of this test");
    }
    let (entries_before, payments_before) = (
        shop.count("SELECT count(*) FROM ledger.entries").await,
        shop.count("SELECT count(*) FROM billing.payments").await,
    );
    let unknown = Uuid::now_v7();
    let calls = |who: Uuid| {
        vec![
            (
                Method::POST,
                "/v1/checkouts".to_owned(),
                Some(json!({ "product": "credits", "user_id": who, "amount": 50_000 })),
            ),
            (Method::GET, format!("/v1/payments?user_id={who}"), None),
            (Method::GET, format!("/v1/users/{who}/entitlements"), None),
            (Method::GET, format!("/v1/users/{who}/subscriptions"), None),
            (Method::GET, format!("/v1/users/{who}/balances"), None),
            (
                Method::POST,
                "/v1/ledgers/credits/credit".to_owned(),
                Some(json!({ "user_id": who, "amount": 1, "reason": "x" })),
            ),
            (
                Method::POST,
                "/v1/ledgers/credits/debit".to_owned(),
                Some(json!({ "user_id": who, "amount": 1, "reason": "x" })),
            ),
            (Method::GET, format!("/v1/ledgers/credits/entries?user_id={who}"), None),
        ]
    };
    assert_eq!(calls(unknown).len(), takes_user.len());
    let mut expected = Vec::new();
    for (method, path, body) in calls(unknown) {
        let r = ask(method, path.clone(), body, "other-0001").await;
        expected.push((r.status, without_request_id(r.body)));
    }
    for who in [sub, person] {
        for (i, (method, path, body)) in calls(who).into_iter().enumerate() {
            let r = ask(method, path.clone(), body, "other-0001").await;
            let got = (r.status, without_request_id(r.body.clone()));
            assert_eq!(got, expected[i], "{path} with {who}: {}", r.text);
        }
    }
    // All of the workspace's entries: none of them is the other project's account's.
    let r = ask(Method::GET, "/v1/ledgers/credits/entries".to_owned(), None, "other-0001").await;
    assert_eq!((r.status, &r.body["data"]), (StatusCode::OK, &json!([])), "{}", r.text);
    assert_eq!(shop.count("SELECT count(*) FROM ledger.entries").await, entries_before);
    assert_eq!(shop.count("SELECT count(*) FROM billing.payments").await, payments_before);
    // The person's own id is not an id at the shop either.
    let r = shop.api(Method::GET, &format!("/v1/users/{person}/balances"), None, None).await;
    assert_eq!((r.status, &r.body["data"]), (StatusCode::OK, &json!([])), "{}", r.text);
    // A new entry of the person's is told to the shop only, without the reason of another party.
    let adjust = json!({ "user_id": person, "direction": "credit", "amount": 7, "reason": "goodwill" });
    let mut req =
        common::build(Method::POST, &format!("/v1/workspaces/{ws}/ledgers/credits/adjust"), &owner.auth, Some(adjust));
    req.headers_mut().insert("idempotency-key", "adjust-0001".parse().unwrap());
    let r = app.send(req).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    shop.stack.events("%").await;
    let told = |env: Uuid| {
        sqlx::query_scalar::<_, String>(
            "SELECT body FROM webhook_events WHERE environment_id = $1 AND type LIKE 'ledger.%'",
        )
        .bind(env)
        .fetch_all(&app.db)
    };
    assert!(told(other_env).await.unwrap().is_empty(), "no ledger event at a project without the account");
    let shop_told = told(shop.environment).await.unwrap();
    let last: Value = serde_json::from_str(shop_told.iter().find(|b| b.contains("\"amount\":7")).unwrap()).unwrap();
    let entry = &last["data"]["entry"];
    assert_eq!(
        (&entry["user_id"], &entry["reason"], &entry["actor"]),
        (&json!(sub), &Value::Null, &Value::Null),
        "{last}"
    );
    assert!(last["data"].get("origin_project_id").is_none(), "{last}");
    shop.close().await;
}

/// A preview's secret key sees only the accounts that signed in at a preview (auth.md "The
/// project's API host"): with an account of production, every route of the server API that takes a
/// user answers as for an id that does not exist, and writes nothing. Once the account has signed in
/// at a preview, the same key reads it; the routes that write (attributes, balances, a top-up) are
/// `403 not_in_preview` for every account and change no row.
#[tokio::test]
async fn a_preview_key_sees_only_the_accounts_that_signed_in_at_a_preview() {
    let shop = Shop::open().await;
    let (app, owner, ws) = (&shop.stack.app, &shop.stack.owner, shop.stack.owner.workspace_id);
    shop.allow_test().await;
    let body = json!({ "name": "credits", "unit": "credit", "credit_by": "projects" });
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, body).await.assert(StatusCode::CREATED, "");
    shop.product(json!({ "key": "credits", "name": "Credits", "kind": "top_up",
                         "top_up": { "ledger": "credits", "rate": 0.01, "min_amount": 10_000, "max_amount": 1_000_000 } }))
        .await;
    // An account of production, with a balance, an id of its own and a live session.
    let person = shop.account("vera@example.com").await;
    let sub = Uuid::now_v7();
    let session = Uuid::now_v7();
    shop.exec(&format!(
        "UPDATE auth.consents SET subject = '{sub}' WHERE user_id = '{person}';
         INSERT INTO auth_private.sessions (id, user_id, token_hash, expires_at)
              VALUES ('{session}', '{person}', '\\x01', now() + interval '1 hour')"
    ))
    .await;
    let credit = json!({ "user_id": sub, "amount": 5, "reason": "bonus" });
    let r = shop.api(Method::POST, "/v1/ledgers/credits/credit", Some(credit), Some("prod-0001")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    // A preview of the same project, with its own key.
    let r =
        app.post(&format!("/v1/projects/{}/environments", shop.project), &owner.auth, json!({ "name": "pr-7" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let preview = r.id_at("/id");
    let r = app.post_empty(&format!("/v1/environments/{preview}/auth/secret-key/rotate"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    let preview_key = r.body["secret_key"].as_str().unwrap().to_owned();
    let ask = |method: Method, path: String, body: Option<Value>| {
        let path = format!("/preview/pr-7{path}");
        let mut req = shop.request(method, &path, Some(&preview_key)).header("idempotency-key", "preview-0001");
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let req = req.body(body.map_or_else(Body::empty, |b| Body::from(b.to_string()))).unwrap();
        shop.send(req)
    };

    // Every route of both server APIs: reading a user, writing what production reads, or taking no
    // user. The test fails when a route is added and not sorted here.
    let writes = [
        "/v1/checkouts",
        "/v1/ledgers/{ledger}/credit",
        "/v1/ledgers/{ledger}/debit",
        "/v1/users/{user_id}/attributes",
    ];
    let reads = [
        "/v1/payments",
        "/v1/users/{user_id}/entitlements",
        "/v1/users/{user_id}/subscriptions",
        "/v1/users/{user_id}/balances",
        "/v1/ledgers/{ledger}/entries",
        "/v1/users",
        "/v1/users/{user_id}",
        "/v1/sessions/verify",
    ];
    let takes_none = [
        "/v1/payments/{payment_id}",
        "/webhooks/{connection_id}",
        "/pay/{token}",
        "/pay/{token}/method",
        "/pay/{token}/status",
        "/pay/{token}/qr",
        "/pay/{token}/proof",
        "/receipts/{token}",
        "/renew/{token}",
        // An access token's own user, not a key's. A preview's token writing attributes:
        // `signin.rs` `a_preview_token_writes_no_attribute`.
        "/v1/me",
        "/v1/me/attributes",
    ];
    let sources = [include_str!("../src/billing/runtime.rs"), include_str!("../src/enduser/api.rs")];
    for source in sources {
        for route in source.split(".route(\"").skip(1).filter_map(|rest| rest.split('"').next()) {
            assert!(
                writes.contains(&route) || reads.contains(&route) || takes_none.contains(&route),
                "sort {route} into the lists of this test"
            );
        }
    }
    let calls = |who: Uuid, session: Uuid| {
        vec![
            (
                Method::POST,
                "/v1/checkouts".to_owned(),
                Some(json!({ "product": "credits", "user_id": who, "amount": 50_000 })),
            ),
            (Method::GET, format!("/v1/payments?user_id={who}"), None),
            (Method::GET, format!("/v1/users/{who}/entitlements"), None),
            (Method::GET, format!("/v1/users/{who}/subscriptions"), None),
            (Method::GET, format!("/v1/users/{who}/balances"), None),
            (
                Method::POST,
                "/v1/ledgers/credits/credit".to_owned(),
                Some(json!({ "user_id": who, "amount": 1, "reason": "x" })),
            ),
            (
                Method::POST,
                "/v1/ledgers/credits/debit".to_owned(),
                Some(json!({ "user_id": who, "amount": 1, "reason": "x" })),
            ),
            (Method::GET, format!("/v1/ledgers/credits/entries?user_id={who}"), None),
            (Method::GET, "/v1/users?email=vera%40example.com".to_owned(), None),
            (Method::GET, format!("/v1/users/{who}"), None),
            (Method::PATCH, format!("/v1/users/{who}/attributes"), Some(json!({ "attributes": {} }))),
            (Method::POST, "/v1/sessions/verify".to_owned(), Some(json!({ "session_id": session }))),
        ]
    };
    assert_eq!(calls(sub, session).len(), writes.len() + reads.len());
    let (entries_before, payments_before) = (
        shop.count("SELECT count(*) FROM ledger.entries").await,
        shop.count("SELECT count(*) FROM billing.payments").await,
    );
    // The answers for an account and a session that do not exist (the list by email: nobody).
    let mut expected = Vec::new();
    for (method, path, body) in calls(Uuid::now_v7(), Uuid::now_v7()) {
        let r = ask(method, path, body).await;
        expected.push((r.status, without_request_id(r.body)));
    }
    for who in [sub, person] {
        for (i, (method, path, body)) in calls(who, session).into_iter().enumerate() {
            let r = ask(method, path.clone(), body).await;
            assert_eq!((r.status, without_request_id(r.body.clone())), expected[i], "{path} with {who}: {}", r.text);
        }
    }
    let r = ask(Method::GET, "/v1/ledgers/credits/entries".to_owned(), None).await;
    assert_eq!((r.status, &r.body["data"]), (StatusCode::OK, &json!([])), "{}", r.text);
    let r = ask(Method::GET, "/v1/users".to_owned(), None).await;
    assert_eq!((r.status, &r.body["data"]), (StatusCode::OK, &json!([])), "{}", r.text);
    assert_eq!(shop.count("SELECT count(*) FROM ledger.entries").await, entries_before);
    assert_eq!(shop.count("SELECT count(*) FROM billing.payments").await, payments_before);
    // Production's key still sees it.
    let r = shop.api(Method::GET, &format!("/v1/users/{sub}"), None, None).await;
    assert_eq!((r.status, &r.body["id"]), (StatusCode::OK, &json!(sub)), "{}", r.text);

    // Signed in at a preview: now the preview's key sees it too.
    shop.exec(&format!("UPDATE auth.consents SET preview_seen_at = now() WHERE user_id = '{person}'")).await;
    let r = ask(Method::GET, format!("/v1/users/{sub}"), None).await;
    assert_eq!((r.status, &r.body["id"]), (StatusCode::OK, &json!(sub)), "{}", r.text);
    let r = ask(Method::POST, "/v1/sessions/verify".to_owned(), Some(json!({ "session_id": session }))).await;
    assert_eq!((r.status, &r.body["user_id"]), (StatusCode::OK, &json!(sub)), "{}", r.text);
    // The previews' entries: production's are not among them.
    let r = ask(Method::GET, "/v1/ledgers/credits/entries".to_owned(), None).await;
    assert_eq!(r.body["data"].as_array().map(Vec::len), Some(0), "{}", r.text);
    // Attributes stay closed to the preview's key, for this account too, and change nothing (its
    // balances are its own: `a_preview_has_balances_of_its_own`).
    let attributes_before = shop.count("SELECT count(*) FROM auth.user_attributes").await;
    for (method, path, body) in
        [(Method::PATCH, format!("/v1/users/{sub}/attributes"), json!({ "attributes": { "plan": "pro" } }))]
    {
        let r = ask(method, path.clone(), Some(body)).await;
        assert_eq!(
            (r.status, &r.body["code"]),
            (StatusCode::FORBIDDEN, &json!("not_in_preview")),
            "{path}: {}",
            r.text
        );
    }
    assert_eq!(shop.count("SELECT count(*) FROM ledger.entries").await, entries_before);
    assert_eq!(shop.count("SELECT count(*) FROM billing.payments").await, payments_before);
    assert_eq!(shop.count("SELECT count(*) FROM auth.user_attributes").await, attributes_before);
    shop.stack.teardown().await;
}

/// billing.md "previews have balances of their own": a preview's key tops up, credits and debits a
/// balance all the project's previews share. Production's balance and entries stay as they were to
/// the byte, another project's preview sees nothing of it, a payment confirmed after its preview was
/// deleted moves no real balance, and the integrity check stays clean.
#[tokio::test]
async fn a_preview_has_balances_of_its_own() {
    use sqlx::Connection;
    let shop = Shop::open().await;
    let (app, owner, ws) = (&shop.stack.app, &shop.stack.owner, shop.stack.owner.workspace_id);
    let body = json!({ "name": "credits", "unit": "credit", "credit_by": "projects" });
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, body).await.assert(StatusCode::CREATED, "");
    shop.product(json!({ "key": "credits", "name": "Credits", "kind": "top_up",
                         "top_up": { "ledger": "credits", "rate": 0.01, "min_amount": 10_000, "max_amount": 1_000_000 } }))
        .await;
    let connection = shop
        .connect(
            "xendit",
            "test",
            json!({ "methods": ["virtual_account", "qris"],
            "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": providers::XENDIT_TOKEN } }),
        )
        .await;
    // Production: an account with a real balance of 5.
    let person = shop.account("vera@example.com").await;
    let credit = json!({ "user_id": person, "amount": 5, "reason": "bonus" });
    let r = shop.api(Method::POST, "/v1/ledgers/credits/credit", Some(credit), Some("prod-0001")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let real = || async {
        let mut admin = shop.stack.admin().await;
        let text: String = sqlx::query_scalar(
            "SELECT (SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.user_id), '[]') FROM ledger.accounts a)::text \
             || (SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY e.id), '[]') FROM ledger.entries e)::text",
        )
        .fetch_one(&mut admin)
        .await
        .unwrap();
        admin.close().await.ok();
        text
    };
    let before = real().await;

    // A preview of the project, with its own key; the account signed in there.
    struct Server {
        host: String,
        below: String,
        key: String,
    }
    let stack = &shop.stack;
    let preview_of = |project: Uuid, name: &'static str| async move {
        let r = app.post(&format!("/v1/projects/{project}/environments"), &owner.auth, json!({ "name": name })).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        let env = r.id_at("/id");
        let r = app.post_empty(&format!("/v1/environments/{env}/auth/secret-key/rotate"), &owner.auth).await;
        r.assert(StatusCode::OK, "");
        let key = r.body["secret_key"].as_str().unwrap().to_owned();
        (env, Server { host: stack.api_host_of(project).await, below: format!("/preview/{name}"), key })
    };
    let (preview, pr_7) = preview_of(shop.project, "pr-7").await;
    shop.exec(&format!("UPDATE auth.consents SET preview_seen_at = now() WHERE user_id = '{person}'")).await;
    let ask = |server: &Server, method: Method, path: String, body: Option<Value>, idempotency: &'static str| {
        let path = format!("{}{path}", server.below);
        let mut req = request_at(&server.host, method, &path, Some(&server.key)).header("idempotency-key", idempotency);
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let req = req.body(body.map_or_else(Body::empty, |b| Body::from(b.to_string()))).unwrap();
        shop.send(req)
    };
    let top_up = |idempotency: &'static str| {
        let body = json!({ "product": "credits", "user_id": person, "amount": 50_000 });
        ask(&pr_7, Method::POST, "/v1/checkouts".to_owned(), Some(body), idempotency)
    };
    let (s, connection) = (&shop, connection.as_str());
    let pay = move |created: Value| async move {
        let url = created["checkout_url"].as_str().unwrap().to_owned();
        let path = url[format!("https://{HOST}").len()..].to_owned();
        let form = s.form(&format!("{path}/method"), "method=virtual_account&channel=bni").await;
        assert_eq!(form.status, StatusCode::SEE_OTHER, "{}", form.text);
        let reference = created["payment"]["reference"].as_str().unwrap();
        s.hook(connection, &s.providers.pay(reference)).await.assert(StatusCode::OK, "");
        created["payment"]["id"].as_str().unwrap().to_owned()
    };

    // A top-up with a test payment, then credit, a debit under the floor, a replay, a reused key.
    let r = top_up("preview-topup-1").await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.body["payment"]["mode"], "test", "{}", r.text);
    let paid = pay(r.body.clone()).await;
    let is_paid = |id: &str| format!("SELECT count(*) FROM billing.payments WHERE id = '{id}' AND status = 'paid'");
    assert_eq!(shop.count(&is_paid(&paid)).await, 1, "the preview's top-up is paid");
    // A test payment's receipt counts in its own series, not the real receipts'.
    let numbered =
        format!("SELECT count(*) FROM billing.payments WHERE id = '{paid}' AND receipt_number LIKE '%/TEST/%'");
    assert_eq!(shop.count(&numbered).await, 1);
    assert_eq!(shop.count("SELECT count(*) FROM billing.counters WHERE name LIKE 'receipt:%'").await, 0);
    let balance = "SELECT balance FROM ledger.preview_accounts WHERE ledger = 'credits'";
    assert_eq!(shop.count(balance).await, 500);
    let credit = json!({ "user_id": person, "amount": 5, "reason": "bonus" });
    let r = ask(&pr_7, Method::POST, "/v1/ledgers/credits/credit".into(), Some(credit), "preview-0001").await;
    assert_eq!((r.status, &r.body["balance_after"]), (StatusCode::OK, &json!(505)), "{}", r.text);
    let too_much = json!({ "user_id": person, "amount": 600, "reason": "render" });
    let r = ask(&pr_7, Method::POST, "/v1/ledgers/credits/debit".into(), Some(too_much), "preview-0002").await;
    r.assert(StatusCode::CONFLICT, "insufficient_balance");
    let debit = json!({ "user_id": person, "amount": 20, "reason": "render" });
    let first = ask(&pr_7, Method::POST, "/v1/ledgers/credits/debit".into(), Some(debit.clone()), "preview-0003").await;
    assert_eq!((first.status, &first.body["balance_after"]), (StatusCode::OK, &json!(485)), "{}", first.text);
    let again = ask(&pr_7, Method::POST, "/v1/ledgers/credits/debit".into(), Some(debit), "preview-0003").await;
    assert_eq!((again.status, &again.body["id"]), (StatusCode::OK, &first.body["id"]), "a replay: {}", again.text);
    let other = json!({ "user_id": person, "amount": 21, "reason": "render" });
    let r = ask(&pr_7, Method::POST, "/v1/ledgers/credits/debit".into(), Some(other), "preview-0003").await;
    r.assert(StatusCode::CONFLICT, "idempotency_key_reused");
    assert_eq!(shop.count(balance).await, 485);
    // A debit costs a preview what it costs production: one round trip, one commit (the fewest of
    // three, as in `auth_cost.rs`).
    assert_eq!(real().await, before, "production's balances and entries, after the preview's moves");
    let state = &app.state;
    let production = Server { host: shop.host.clone(), below: String::new(), key: shop.key.clone() };
    let mut cost = [(u64::MAX, u64::MAX); 2];
    for i in 0..3 {
        for (which, server) in [&production, &pr_7].into_iter().enumerate() {
            let debit = json!({ "user_id": person, "amount": 1, "reason": "cost" });
            let idempotency: &'static str =
                ["cost-0-0", "cost-0-1", "cost-1-0", "cost-1-1", "cost-2-0", "cost-2-1"][i * 2 + which];
            let before = state.wsdb.counts();
            let r = ask(server, Method::POST, "/v1/ledgers/credits/debit".into(), Some(debit), idempotency).await;
            let after = state.wsdb.counts();
            assert_eq!(r.status, StatusCode::OK, "{}", r.text);
            cost[which] = (cost[which].0.min(after.0 - before.0), cost[which].1.min(after.1 - before.1));
        }
    }
    // One round trip each. (The commit counter counts by command tag, and a debit is one SELECT whose
    // writes are in its CTEs: it reads 0 here although the debit commits.)
    assert_eq!(cost.map(|c| c.0), [1, 1], "a debit's round trips: production, preview");
    // From here production changes no more.
    let before = real().await;
    let r = ask(&pr_7, Method::GET, format!("/v1/users/{person}/balances"), None, "preview-0004").await;
    assert_eq!(r.body["data"][0]["balance"], 482, "{}", r.text);
    let r = ask(&pr_7, Method::GET, "/v1/ledgers/credits/entries".into(), None, "preview-0005").await;
    assert_eq!(r.body["data"].as_array().map(Vec::len), Some(6), "top-up, credit, four debits: {}", r.text);

    // Production: the same to the byte, and its key reads its own balance.
    assert_eq!(real().await, before, "production's balances and entries");
    let r = shop.api(Method::GET, &format!("/v1/users/{person}/balances"), None, None).await;
    assert_eq!(r.body["data"][0]["balance"], 2, "5 less the three debits of the cost: {}", r.text);

    // Another project's preview, on the same workspace ledger: nothing.
    let (other_project, _) = app.create_project(&owner.auth, ws, "Other").await;
    shop.stack.join(other_project, &[person]).await;
    shop.exec(&format!(
        "UPDATE auth.consents SET preview_seen_at = now() WHERE user_id = '{person}' AND project_id = '{other_project}'"
    ))
    .await;
    let (_, pr_1) = preview_of(other_project, "pr-1").await;
    let r = ask(&pr_1, Method::GET, format!("/v1/users/{person}/balances"), None, "other-0001").await;
    assert_eq!((r.status, &r.body["data"]), (StatusCode::OK, &json!([])), "{}", r.text);
    let r = ask(&pr_1, Method::GET, "/v1/ledgers/credits/entries".into(), None, "other-0002").await;
    assert_eq!((r.status, &r.body["data"]), (StatusCode::OK, &json!([])), "{}", r.text);

    // A top-up paid after its preview was deleted moves no real balance.
    let r = top_up("preview-topup-2").await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let url = r.body["checkout_url"].as_str().unwrap().to_owned();
    let path = url[format!("https://{HOST}").len()..].to_owned();
    let form = shop.form(&format!("{path}/method"), "method=virtual_account&channel=bni").await;
    assert_eq!(form.status, StatusCode::SEE_OTHER, "{}", form.text);
    app.delete(&format!("/v1/environments/{preview}"), &owner.auth).await.assert(StatusCode::NO_CONTENT, "");
    let reference = r.body["payment"]["reference"].as_str().unwrap();
    shop.hook(connection, &shop.providers.pay(reference)).await.assert(StatusCode::OK, "");
    let late = r.body["payment"]["id"].as_str().unwrap();
    assert_eq!(shop.count(&is_paid(late)).await, 1, "the late top-up is paid");
    assert_eq!(real().await, before, "production's balances and entries after the late payment");

    let mut conn = oxarium_backend::billing::connect(&app.state, ws).await.unwrap();
    assert_eq!(
        oxarium_backend::billing::ledger::integrity_failures(&mut conn, true).await.unwrap(),
        Vec::<String>::new()
    );
    drop(conn);
    // The project has no preview left: the next purge pass takes its previews' balances.
    let mut conn = oxarium_backend::billing::connect(&app.state, ws).await.unwrap();
    let keep = oxarium_backend::repo::billing::projects_with_previews(&app.db, ws).await.unwrap();
    assert!(!keep.contains(&shop.project), "{keep:?}");
    oxarium_backend::billing::ledger::drop_preview_balances(&mut conn, &keep).await.unwrap();
    drop(conn);
    assert_eq!(shop.count("SELECT count(*) FROM ledger.preview_accounts").await, 0);
    assert_eq!(shop.count("SELECT count(*) FROM ledger.preview_entries").await, 0);
    assert_eq!(real().await, before);
    shop.close().await;
}

/// A live payment of a project that was deleted meanwhile is real money (a test payment of it is the
/// previews' only by its environment): a live connection never reaches the simulated provider, so
/// the decision is checked where it is made.
#[tokio::test]
async fn a_live_payment_confirmed_after_its_project_went_is_real_money() {
    use oxarium_backend::billing::{ledger::Money, model::Mode};
    let shop = Shop::open().await;
    let (app, owner) = (&shop.stack.app, &shop.stack.owner);
    let (project, production) = (shop.project, shop.environment);
    let r =
        app.delete_json(&format!("/v1/projects/{project}"), &owner.auth, json!({ "confirm_name": "Acme Shop" })).await;
    assert!(r.status.is_success(), "{}", r.text);
    let money = |mode| oxarium_backend::repo::billing::money_of_payment(&app.db, project, production, mode);
    assert_eq!(money(Mode::Live).await.unwrap(), Money::Real, "a live payment is real money");
    // A test payment of a project that has no production any more is never real.
    assert_ne!(money(Mode::Test).await.unwrap(), Money::Real);
    shop.close().await;
}

/// docs/auth-parity.md "How ending is stored": an account's payment, and the entries of the project's
/// own ledger, move to the ending's key, and the project's server API names the account's id for them;
/// its entitlement and the project's own balance go; its shared balance stays with the person.
#[tokio::test]
async fn an_ended_account_leaves_its_payments_under_a_key() {
    let shop = Shop::open().await;
    let (app, owner, ws) = (&shop.stack.app, &shop.stack.owner, shop.stack.owner.workspace_id);
    shop.allow_test().await;
    let body = json!({ "name": "credits", "unit": "credit", "credit_by": "projects" });
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, body).await.assert(StatusCode::CREATED, "");
    let body = json!({ "name": "gems", "unit": "gem", "scope": "project", "project_id": shop.project,
                       "credit_by": "projects" });
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, body).await.assert(StatusCode::CREATED, "");
    shop.product(json!({ "key": "course", "name": "Course", "kind": "one_time", "amount": 250_000,
                         "entitlement": "course" }))
        .await;
    let connection = shop
        .connect(
            "xendit",
            "test",
            json!({ "methods": ["virtual_account", "qris"],
            "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": providers::XENDIT_TOKEN } }),
        )
        .await;
    let person = shop.account("vera@example.com").await;
    let account = Uuid::now_v7();
    shop.exec(&format!("UPDATE auth.consents SET subject = '{account}' WHERE user_id = '{person}'")).await;
    let (created, path) = shop.checkout(json!({ "product": "course", "user_id": account }), "end-0001").await;
    let id = created["payment"]["id"].as_str().unwrap().to_owned();
    let reference = created["payment"]["reference"].as_str().unwrap().to_owned();
    let form = shop.form(&format!("{path}/method"), "method=virtual_account&channel=bni").await;
    assert_eq!(form.status, StatusCode::SEE_OTHER, "{}", form.text);
    shop.hook(&connection, &shop.providers.pay(&reference)).await.assert(StatusCode::OK, "");
    for (i, ledger) in ["credits", "gems"].into_iter().enumerate() {
        let credit = json!({ "user_id": account, "amount": 5, "reason": "bonus" });
        let path = format!("/v1/ledgers/{ledger}/credit");
        let r = shop.api(Method::POST, &path, Some(credit), Some(&format!("end-credit-{i}"))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }
    assert_eq!(shop.count("SELECT count(*) FROM billing.entitlements").await, 1);

    // The ending, as the account's own ending writes it: its key first, then billing's statements,
    // then the account goes.
    let key = Uuid::now_v7();
    shop.exec(&format!(
        "INSERT INTO auth_private.ended_accounts (key, project_id, account_id) VALUES ('{key}', '{}', '{account}')",
        shop.project
    ))
    .await;
    let ended = oxarium_backend::billing::end_accounts(shop.project, &[person], &[key]);
    let statements: Vec<_> =
        ended.iter().map(|(sql, params)| oxarium_backend::wsdb::statement(sql, params.clone())).collect();
    let mut conn = oxarium_backend::billing::connect(&app.state, ws).await.unwrap();
    conn.run(&statements).await.unwrap();
    drop(conn);
    shop.exec(&format!("DELETE FROM auth.consents WHERE user_id = '{person}'")).await;

    let under_key = format!("SELECT count(*) FROM billing.payments WHERE id = '{id}' AND user_id = '{key}'");
    assert_eq!(shop.count(&under_key).await, 1, "the payment stays for the books, under the key");
    assert_eq!(shop.count("SELECT count(*) FROM billing.entitlements").await, 0);
    let gems = format!("SELECT count(*) FROM ledger.entries WHERE ledger = 'gems' AND user_id = '{key}'");
    assert_eq!(shop.count(&gems).await, 2, "the credit and its write-off, under the key");
    assert_eq!(shop.count("SELECT count(*) FROM ledger.accounts WHERE ledger = 'gems'").await, 0);
    let shared = format!("SELECT balance FROM ledger.accounts WHERE ledger = 'credits' AND user_id = '{person}'");
    assert_eq!(shop.count(&shared).await, 5, "a shared balance stays with the person");
    // The project's server API names the account that ended.
    let payment = shop.payment(&id).await;
    assert_eq!(payment["user_id"], json!(account), "{payment}");
    let r = shop.api(Method::GET, "/v1/ledgers/gems/entries", None, None).await;
    let entries = r.body["data"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{}", r.text);
    assert!(entries.iter().all(|e| e["user_id"] == json!(account)), "{}", r.text);
    for answer in [payment.to_string(), r.text.clone()] {
        assert!(!answer.contains(&key.to_string()), "the key is never shown: {answer}");
    }
    let mut conn = oxarium_backend::billing::connect(&app.state, ws).await.unwrap();
    assert_eq!(
        oxarium_backend::billing::ledger::integrity_failures(&mut conn, true).await.unwrap(),
        Vec::<String>::new()
    );
    drop(conn);
    // A change of an entry other than this one is still refused.
    let mut admin = shop.stack.admin().await;
    let refused = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE ledger.entries SET amount = amount + 1 WHERE user_id = '{key}'"
    )))
    .execute(&mut admin)
    .await;
    assert!(refused.is_err(), "entries stay append-only");
    drop(admin);
    shop.close().await;
}

/// A paid test top-up of 50,000 (500 credits) for `user` of the shop's project; the payment's id.
async fn paid_top_up(shop: &Shop, connection: &str, product: &str, user: Uuid, key: &str) -> String {
    let (created, path) = shop.checkout(json!({ "product": product, "user_id": user, "amount": 50_000 }), key).await;
    let form = shop.form(&format!("{path}/method"), "method=virtual_account&channel=bni").await;
    assert_eq!(form.status, StatusCode::SEE_OTHER, "{}", form.text);
    let reference = created["payment"]["reference"].as_str().unwrap();
    shop.hook(connection, &shop.providers.pay(reference)).await.assert(StatusCode::OK, "");
    created["payment"]["id"].as_str().unwrap().to_owned()
}

/// A full refund of the payment, as the console records one.
async fn refund_all(shop: &Shop, id: &str) {
    use oxarium_backend::billing::{ledger::Money, payments};
    let cause = payments::Cause { source: "admin", detail: None, review: None, payment_ref: None };
    let mut conn =
        oxarium_backend::billing::connect(&shop.stack.app.state, shop.stack.owner.workspace_id).await.unwrap();
    let id = Uuid::parse_str(id).unwrap();
    let done = payments::refund(&mut conn, id, 50_000, &cause, None, None, Money::Real).await.unwrap();
    assert!(done.is_some(), "refunded");
}

/// billing.md "Refunds": the refund of a top-up of a shared ledger takes the credit back from the user
/// its own entry credited while they exist (a shared balance stays with the person when the account
/// leaves or ends), else from the payment's user (after joining the holder is gone). Of a project's
/// own ledger of an ended account nothing can be taken back, and the history says so.
#[tokio::test]
async fn a_refund_takes_the_credit_back_from_whoever_holds_it() {
    use oxarium_backend::enduser::member::{self, Ended, Left};
    let shop = Shop::open().await;
    let (app, owner, ws) = (&shop.stack.app, &shop.stack.owner, shop.stack.owner.workspace_id);
    shop.allow_test().await;
    let body = json!({ "name": "credits", "unit": "credit", "credit_by": "projects" });
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, body).await.assert(StatusCode::CREATED, "");
    let body = json!({ "name": "gems", "unit": "gem", "scope": "project", "project_id": shop.project,
                       "credit_by": "projects" });
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, body).await.assert(StatusCode::CREATED, "");
    for ledger in ["credits", "gems"] {
        shop.product(json!({ "key": ledger, "name": ledger, "kind": "top_up",
                             "top_up": { "ledger": ledger, "rate": 0.01, "min_amount": 10_000, "max_amount": 1_000_000 } }))
            .await;
    }
    let connection = shop
        .connect(
            "xendit",
            "test",
            json!({ "methods": ["virtual_account", "qris"],
            "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": providers::XENDIT_TOKEN } }),
        )
        .await;
    let balance = |ledger: &str, user: Uuid| {
        format!(
            "SELECT coalesce((SELECT balance FROM ledger.accounts WHERE ledger = '{ledger}' AND user_id = '{user}'), -1)"
        )
    };
    let project = shop.project;

    // Leaving: the payment goes with the account to its holder, the shared balance stays.
    let ana = shop.account("ana@example.com").await;
    let paid = paid_top_up(&shop, &connection, "credits", ana, "leave-0001").await;
    let mut conn = oxarium_backend::billing::connect(&app.state, ws).await.unwrap();
    let left = member::leave(&mut conn, project, ana).await.unwrap();
    drop(conn);
    let Left::Holder(holder) = left else { panic!("a holder: {left:?}") };
    let moved = format!("SELECT count(*) FROM billing.payments WHERE id = '{paid}' AND user_id = '{holder}'");
    assert_eq!(shop.count(&moved).await, 1, "the payment went with the account");
    assert_eq!(shop.count(&balance("credits", ana)).await, 500);
    refund_all(&shop, &paid).await;
    assert_eq!(shop.count(&balance("credits", ana)).await, 0, "taken back from the person after leaving");
    assert_eq!(shop.count(&balance("credits", holder)).await, -1, "the holder is never debited");

    // Ending: the payments are under the ending's key, the shared balance stays with the person.
    let ben = shop.account("ben@example.com").await;
    let paid = paid_top_up(&shop, &connection, "credits", ben, "end-0001").await;
    let gems = paid_top_up(&shop, &connection, "gems", ben, "end-0002").await;
    let mut conn = oxarium_backend::billing::connect(&app.state, ws).await.unwrap();
    assert_eq!(member::end_account(&mut conn, project, ben).await.unwrap(), Ended::Ended);
    drop(conn);
    assert_eq!(shop.count(&balance("credits", ben)).await, 500);
    refund_all(&shop, &paid).await;
    assert_eq!(shop.count(&balance("credits", ben)).await, 0, "taken back from the person after ending");
    // The project's own balance was written off with the account: nothing to take back, said so.
    refund_all(&shop, &gems).await;
    let said = format!(
        "SELECT count(*) FROM billing.payment_events WHERE payment_id = '{gems}' \
          AND detail LIKE '%no credit was taken back: the user or the ledger no longer exists'"
    );
    assert_eq!(shop.count(&said).await, 1);

    // Joining: the holder's balance and payment go to the person, the holder is gone.
    let holder = shop.account("holder@example.com").await;
    let paid = paid_top_up(&shop, &connection, "credits", holder, "join-0001").await;
    let cara = shop.stack.user("cara@example.com").await;
    let mut conn = oxarium_backend::billing::connect(&app.state, ws).await.unwrap();
    member::join(&mut conn, project, holder, cara, true).await.unwrap();
    drop(conn);
    assert_eq!(shop.count(&format!("SELECT count(*) FROM auth.users WHERE id = '{holder}'")).await, 0);
    assert_eq!(shop.count(&balance("credits", cara)).await, 500);
    refund_all(&shop, &paid).await;
    assert_eq!(shop.count(&balance("credits", cara)).await, 0, "taken back from the person after joining");

    let mut conn = oxarium_backend::billing::connect(&app.state, ws).await.unwrap();
    assert_eq!(
        oxarium_backend::billing::ledger::integrity_failures(&mut conn, true).await.unwrap(),
        Vec::<String>::new()
    );
    drop(conn);
    shop.close().await;
}

/// billing.md "A payment confirmed after its account ended": it grants nothing, and the history says
/// why.
#[tokio::test]
async fn a_payment_confirmed_after_its_account_ended_grants_nothing() {
    use oxarium_backend::enduser::member::{self, Ended};
    let shop = Shop::open().await;
    shop.allow_test().await;
    for (key, kind) in [("course", "one_time"), ("pro", "subscription")] {
        let mut product = json!({ "key": key, "name": key, "kind": kind, "amount": 250_000, "entitlement": key });
        if kind == "one_time" {
            product["access_days"] = json!(30);
        } else {
            product["interval"] = json!("month");
        }
        shop.product(product).await;
    }
    let connection = shop
        .connect(
            "xendit",
            "test",
            json!({ "methods": ["virtual_account", "qris"],
            "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": providers::XENDIT_TOKEN } }),
        )
        .await;
    let dana = shop.account("dana@example.com").await;
    let mut open = Vec::new();
    for (i, product) in ["course", "pro"].into_iter().enumerate() {
        let (created, path) =
            shop.checkout(json!({ "product": product, "user_id": dana }), &format!("late-payment-{i}")).await;
        let form = shop.form(&format!("{path}/method"), "method=virtual_account&channel=bni").await;
        assert_eq!(form.status, StatusCode::SEE_OTHER, "{}", form.text);
        let id = created["payment"]["id"].as_str().unwrap().to_owned();
        open.push((id, created["payment"]["reference"].as_str().unwrap().to_owned()));
    }
    let mut conn =
        oxarium_backend::billing::connect(&shop.stack.app.state, shop.stack.owner.workspace_id).await.unwrap();
    assert_eq!(member::end_account(&mut conn, shop.project, dana).await.unwrap(), Ended::Ended);
    drop(conn);
    let outbox = "SELECT count(*) FROM billing.outbox WHERE type LIKE 'subscription.%'";
    let before = shop.count(outbox).await;

    for (id, reference) in &open {
        shop.hook(&connection, &shop.providers.pay(reference)).await.assert(StatusCode::OK, "");
        let paid = format!(
            "SELECT count(*) FROM billing.payments p JOIN auth_private.ended_accounts ea ON ea.key = p.user_id \
              WHERE p.id = '{id}' AND p.status = 'paid' AND ea.account_id = '{dana}'"
        );
        assert_eq!(shop.count(&paid).await, 1, "paid, under the ending's key");
        let said = format!(
            "SELECT count(*) FROM billing.payment_events WHERE payment_id = '{id}' \
              AND detail = 'paid, but nothing was granted: the account no longer exists'"
        );
        assert_eq!(shop.count(&said).await, 1);
    }
    assert_eq!(shop.count("SELECT count(*) FROM billing.entitlements").await, 0);
    assert_eq!(shop.count("SELECT count(*) FROM billing.subscriptions").await, 0, "no subscription of nobody");
    assert_eq!(shop.count(outbox).await, before, "no subscription event to the project");
    shop.close().await;
}

/// One account's entries and subscriptions are read by their indexes: the account's ids are found
/// first (the person's, or an ended account's key), never by a coalesce over the joins.
#[tokio::test]
async fn one_accounts_entries_and_subscriptions_are_read_by_their_index() {
    use sqlx::{Connection, Row};
    let shop = Shop::open().await;
    let (app, owner, ws) = (&shop.stack.app, &shop.stack.owner, shop.stack.owner.workspace_id);
    let body = json!({ "name": "credits", "unit": "credit", "credit_by": "projects" });
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, body).await.assert(StatusCode::CREATED, "");
    let user = shop.account("vera@example.com").await;
    let (project, env) = (shop.project, shop.environment);
    // 20,000 rows of other users in each, so that reading by any other index would cost.
    shop.exec(&format!(
        "INSERT INTO billing.subscriptions (id, project_id, environment_id, user_id, product_id, interval, \
                                            entitlement, current_period_end) \
         SELECT gen_random_uuid(), '{project}', '{env}', gen_random_uuid(), gen_random_uuid(), 'month', 'x', now() \
           FROM generate_series(1, 20000); \
         INSERT INTO ledger.entries (id, ledger, user_id, direction, amount, balance_after, idempotency_key, \
                                     request_hash, reason, actor) \
         SELECT gen_random_uuid(), 'credits', gen_random_uuid(), 'credit', 1, 1, 'plan-' || g, '\\x00', 'x', 'test' \
           FROM generate_series(1, 20000) g; \
         ANALYZE billing.subscriptions; ANALYZE ledger.entries"
    ))
    .await;
    let entries =
        oxarium_backend::billing::ledger::entries_of_project_sql(oxarium_backend::billing::ledger::Money::Real);
    let subscriptions = oxarium_backend::billing::access::subscriptions_named_sql();
    let checks = [
        (
            "entries",
            entries,
            format!("EXECUTE q('credits', '{project}', '{user}', NULL, 100)"),
            "entries_ledger_user_idx",
        ),
        (
            "subscriptions",
            subscriptions,
            format!("EXECUTE q('{project}', NULL, NULL, '{user}', NULL, 100)"),
            "subscriptions_user_idx",
        ),
    ];
    for (name, sql, execute, index) in checks {
        let mut admin = shop.stack.admin().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET enable_seqscan = off; PREPARE q AS {sql}")))
            .execute(&mut admin)
            .await
            .unwrap();
        let plan: Vec<String> = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("EXPLAIN {execute}")))
            .fetch_all(&mut admin)
            .await
            .unwrap()
            .iter()
            .map(|row| row.get::<String, _>(0))
            .collect();
        admin.close().await.ok();
        assert!(plan.join("\n").contains(index), "{name}: {}", plan.join("\n"));
    }
    shop.close().await;
}

/// billing.md "One answer for the wait": a provider's notification that arrives while an update
/// applies the Workspace DB's migrations waits for them and is answered after them, not refused.
#[tokio::test]
async fn a_notification_waits_for_a_pending_migration() {
    let shop = Shop::open().await;
    shop.allow_test().await;
    shop.product(json!({ "key": "course", "name": "Course", "kind": "one_time", "amount": 250_000,
                         "entitlement": "course" }))
        .await;
    let connection = shop
        .connect(
            "xendit",
            "test",
            json!({ "methods": ["virtual_account", "qris"],
            "credentials": { "secret_key": providers::XENDIT_KEY, "callback_token": providers::XENDIT_TOKEN } }),
        )
        .await;
    let person = shop.account("vera@example.com").await;
    let (created, path) = shop.checkout(json!({ "product": "course", "user_id": person }), "wait-0001").await;
    let form = shop.form(&format!("{path}/method"), "method=virtual_account&channel=bni").await;
    assert_eq!(form.status, StatusCode::SEE_OTHER, "{}", form.text);
    let (id, reference) =
        (created["payment"]["id"].as_str().unwrap(), created["payment"]["reference"].as_str().unwrap());
    // A second one, for a migration that takes longer than the wait.
    let (later, path) = shop.checkout(json!({ "product": "course", "user_id": person }), "wait-0002").await;
    let form = shop.form(&format!("{path}/method"), "method=virtual_account&channel=bni").await;
    assert_eq!(form.status, StatusCode::SEE_OTHER, "{}", form.text);
    let late = later["payment"]["reference"].as_str().unwrap();

    let state = shop.stack.app.state.clone();
    let last = oxarium_backend::db::migrations::ENDED_ACCOUNTS;
    let rename = "UPDATE database_system_migrations SET name = $2 WHERE name = $1";
    let pending = format!("{last}.pending");
    sqlx::query(rename).bind(last).bind(&pending).execute(&state.db).await.unwrap();
    state.billing.refs.remove(&shop.stack.owner.workspace_id);
    let db = state.db.clone();
    let restore = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        sqlx::query(rename).bind(pending).bind(last).execute(&db).await.unwrap();
    });
    let started = std::time::Instant::now();
    shop.hook(&connection, &shop.providers.pay(reference)).await.assert(StatusCode::OK, "");
    assert!(started.elapsed() >= std::time::Duration::from_millis(1000), "answered after the migration");
    restore.await.unwrap();
    let paid = format!("SELECT count(*) FROM billing.payments WHERE id = '{id}' AND status = 'paid'");
    assert_eq!(shop.count(&paid).await, 1);

    // Longer than the wait: the provider is told to send it again (503, Retry-After), never refused.
    let pending = format!("{last}.pending");
    sqlx::query(rename).bind(last).bind(&pending).execute(&state.db).await.unwrap();
    state.billing.refs.remove(&shop.stack.owner.workspace_id);
    let r = shop.hook(&connection, &shop.providers.pay(late)).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text);
    assert!(r.headers.contains_key(http::header::RETRY_AFTER), "{:?}", r.headers);
    sqlx::query(rename).bind(&pending).bind(last).execute(&state.db).await.unwrap();
    shop.close().await;
}

/// Measures (not a check): which statements of the server API turn to a generic plan on one
/// connection (`GET /v1/users/{id}`, balances, entitlements, a debit).
#[tokio::test]
#[ignore = "a measurement; run with --ignored --nocapture"]
async fn server_api_plans() {
    let shop = Shop::open().await;
    let (app, owner, ws) = (&shop.stack.app, &shop.stack.owner, shop.stack.owner.workspace_id);
    app.post(&format!("/v1/workspaces/{ws}/ledgers"), &owner.auth, json!({ "name": "credits", "unit": "credit" }))
        .await
        .assert(StatusCode::CREATED, "");
    let bob = shop.account("bob@example.com").await;
    for i in 0..8 {
        for path in
            [format!("/v1/users/{bob}"), format!("/v1/users/{bob}/balances"), format!("/v1/users/{bob}/entitlements")]
        {
            let r = shop.api(Method::GET, &path, None, None).await;
            assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
        }
        let debit = json!({ "user_id": bob, "amount": 1, "reason": "render" });
        let key = format!("job-{i:06}");
        let r = shop.api(Method::POST, "/v1/ledgers/credits/debit", Some(debit), Some(&key)).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    }
    let mut conn = oxarium_backend::enduser::connect(&shop.stack.app.state, ws).await.unwrap();
    let plans: Value = conn
        .query_one(
            "SELECT coalesce(jsonb_agg(jsonb_build_object('generic', generic_plans, 'custom', custom_plans, \
                    'bytes', length(statement), 'sql', left(regexp_replace(statement, '\\s+', ' ', 'g'), 100)) \
                    ORDER BY generic_plans + custom_plans DESC), '[]') FROM pg_prepared_statements",
            vec![],
        )
        .await
        .unwrap();
    for plan in plans.as_array().unwrap() {
        println!("generic {:>3} custom {:>3} {:>6} B  {}", plan["generic"], plan["custom"], plan["bytes"], plan["sql"]);
    }
    shop.stack.teardown().await;
}
