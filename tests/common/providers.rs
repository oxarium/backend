//! Simulators of the payment providers' APIs, written from their public
//! documentation (`briefs/reports/claude3-providers-notes.md`): Midtrans
//! Core API, Xendit Payments API v3 and Stripe Checkout Sessions, on one
//! plain-HTTP listener on 127.0.0.1 (their paths do not overlap). No real
//! provider is ever contacted by a test.
//!
//! The simulator is strict where the adapters could be wrong: credentials,
//! required fields, id formats, amount formats, expiry bounds. Tests drive
//! the other side with `pay`, `refund`, `expire`, and get the notification
//! the provider would send (body and headers) to post to the app.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use uuid::Uuid;

pub const MIDTRANS_KEY: &str = "SB-Mid-server-simulated-0001";
pub const XENDIT_KEY: &str = "xnd_development_simulated0001";
pub const XENDIT_TOKEN: &str = "xendit-callback-token-simulated";
pub const STRIPE_KEY: &str = "rk_test_simulated0001";
/// What `POST /v1/webhook_endpoints` hands out.
pub const STRIPE_SECRET: &str = "whsec_simulated0001";

#[derive(Clone, Debug)]
pub struct Txn {
    pub provider: &'static str,
    /// Our reference (order_id, reference_id, client_reference_id).
    pub reference: String,
    /// The provider's id (order id for Midtrans, `pr-…`, `cs_test_…`).
    pub id: String,
    /// `py-…` / `pi_…`, once there is one.
    pub payment_id: Option<String>,
    /// In the unit the provider was given (Stripe: hundredths for IDR).
    pub amount: i64,
    pub currency: String,
    pub kind: String,
    pub status: &'static str,
    pub refunds: Vec<(String, i64)>,
    pub request: Value,
    /// When the provider created it.
    pub created: time::OffsetDateTime,
}

#[derive(Default)]
pub struct Inner {
    pub txns: Vec<Txn>,
    /// Every request: "METHOD path".
    pub requests: Vec<String>,
    /// The next n requests answer 503.
    pub fail_next: usize,
    /// Webhook endpoints registered at Stripe.
    pub stripe_endpoints: Vec<(String, Vec<String>)>,
    events: u64,
}

#[derive(Clone)]
pub struct Providers {
    pub inner: Arc<Mutex<Inner>>,
    pub url: String,
    /// `127.0.0.1:port`, for `OUTBOUND_ALLOW_HOSTS`.
    pub host: String,
}

/// A notification as the provider would send it.
#[derive(Clone, Debug)]
pub struct Hook {
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
}

impl Providers {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let me = Self { inner: Arc::default(), url: format!("http://{host}"), host };
        let app = Router::new()
            .route("/v2/charge", post(midtrans_charge))
            .route("/v2/{id}/status", get(midtrans_status))
            .route("/balance", get(xendit_balance))
            .route("/v3/payment_requests", post(xendit_create).get(xendit_list))
            .route("/v3/payment_requests/{id}", get(xendit_get))
            .route("/v3/refunds", get(xendit_refunds))
            .route("/v1/balance", get(stripe_balance))
            .route("/v1/checkout/sessions", post(stripe_create).get(stripe_list))
            .route("/v1/payment_intents/search", get(stripe_search))
            .route("/v1/checkout/sessions/{id}", get(stripe_get))
            .route("/v1/webhook_endpoints", post(stripe_endpoint))
            .with_state(me.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        me
    }

    /// The environment that points the app at the simulators.
    pub fn env(&self) -> Vec<(&'static str, String)> {
        vec![
            ("BILLING_MIDTRANS_URL", self.url.clone()),
            ("BILLING_XENDIT_URL", self.url.clone()),
            ("BILLING_STRIPE_URL", self.url.clone()),
            ("OUTBOUND_ALLOW_HOSTS", self.host.clone()),
        ]
    }

    pub fn requests(&self) -> Vec<String> {
        self.inner.lock().unwrap().requests.clone()
    }

    pub fn count(&self, prefix: &str) -> usize {
        self.inner.lock().unwrap().requests.iter().filter(|r| r.starts_with(prefix)).count()
    }

    pub fn fail_next(&self, n: usize) {
        self.inner.lock().unwrap().fail_next = n;
    }

    pub fn txn(&self, reference: &str) -> Txn {
        let inner = self.inner.lock().unwrap();
        inner.txns.iter().find(|t| t.reference == reference).cloned().unwrap_or_else(|| panic!("no txn {reference}"))
    }

    pub fn txns(&self) -> Vec<Txn> {
        self.inner.lock().unwrap().txns.clone()
    }

    fn change(&self, reference: &str, f: impl FnOnce(&mut Txn)) -> Txn {
        let mut inner = self.inner.lock().unwrap();
        let txn = inner.txns.iter_mut().find(|t| t.reference == reference).unwrap_or_else(|| panic!("no txn"));
        f(txn);
        txn.clone()
    }

    fn event_id(&self) -> u64 {
        let mut inner = self.inner.lock().unwrap();
        inner.events += 1;
        inner.events
    }

    /// The payer pays: the provider's state changes and this is what it
    /// would notify.
    pub fn pay(&self, reference: &str) -> Hook {
        let txn = self.change(reference, |t| {
            t.status = "paid";
            if t.payment_id.is_none() {
                t.payment_id = Some(match t.provider {
                    "xendit" => format!("py-{}", Uuid::now_v7()),
                    _ => format!("pi_{}", Uuid::now_v7().simple()),
                });
            }
        });
        self.hook(&txn, "paid")
    }

    pub fn expire(&self, reference: &str) -> Hook {
        let txn = self.change(reference, |t| t.status = "expired");
        self.hook(&txn, "expired")
    }

    pub fn fail(&self, reference: &str) -> Hook {
        let txn = self.change(reference, |t| t.status = "failed");
        self.hook(&txn, "failed")
    }

    /// A refund made in the provider's dashboard, in our units.
    pub fn refund(&self, reference: &str, amount: i64) -> Hook {
        let txn = self.change(reference, |t| {
            let per = if t.provider == "stripe" && t.currency.eq_ignore_ascii_case("idr") { 100 } else { 1 };
            t.refunds.push((format!("rfd-{}", Uuid::now_v7()), amount * per));
        });
        self.hook(&txn, "refunded")
    }

    /// The notification for the transaction's current state.
    pub fn hook(&self, txn: &Txn, what: &str) -> Hook {
        match txn.provider {
            "midtrans" => {
                let body = midtrans_state(txn);
                Hook { headers: vec![("content-type", "application/json".to_owned())], body: body.to_string() }
            }
            "xendit" => {
                let body = if what == "refunded" {
                    let (id, amount) = txn.refunds.last().cloned().unwrap();
                    json!({ "event": "refund.succeeded", "business_id": "biz", "api_version": "v3",
                            "data": { "refund_id": id, "payment_id": txn.payment_id, "reference_id": "refund-ref",
                                      "amount": amount, "currency": txn.currency, "status": "SUCCEEDED" } })
                } else {
                    let event = match what {
                        "paid" => "payment.capture",
                        "expired" => "payment_request.expiry",
                        _ => "payment.failure",
                    };
                    json!({ "event": event, "business_id": "biz",
                            "data": { "payment_id": txn.payment_id, "payment_request_id": txn.id,
                                      "reference_id": txn.reference, "status": xendit_status(txn),
                                      "request_amount": txn.amount, "currency": txn.currency } })
                };
                Hook {
                    headers: vec![
                        ("content-type", "application/json".to_owned()),
                        ("x-callback-token", XENDIT_TOKEN.to_owned()),
                    ],
                    body: body.to_string(),
                }
            }
            _ => {
                let (kind, object) = match what {
                    "refunded" => (
                        "charge.refunded",
                        json!({ "id": "ch_sim", "object": "charge", "payment_intent": txn.payment_id,
                                "amount_refunded": txn.refunds.iter().map(|r| r.1).sum::<i64>() }),
                    ),
                    "expired" => ("checkout.session.expired", stripe_session(txn, false)),
                    "failed" => ("checkout.session.async_payment_failed", stripe_session(txn, false)),
                    _ => ("checkout.session.completed", stripe_session(txn, false)),
                };
                let body = json!({ "id": format!("evt_{}", self.event_id()), "object": "event", "type": kind,
                                   "data": { "object": object } })
                .to_string();
                stripe_hook(STRIPE_SECRET, time::OffsetDateTime::now_utc().unix_timestamp(), body)
            }
        }
    }
}

/// A Stripe notification signed with `secret` at `at`.
pub fn stripe_hook(secret: &str, at: i64, body: String) -> Hook {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{at}.{body}").as_bytes());
    let signature = data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes());
    Hook {
        headers: vec![
            ("content-type", "application/json".to_owned()),
            ("stripe-signature", format!("t={at},v1={signature}")),
        ],
        body,
    }
}

fn reply(status: u16, body: Value) -> Response {
    (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
}

fn basic_user(headers: &HeaderMap) -> Option<String> {
    let value = headers.get("authorization")?.to_str().ok()?.strip_prefix("Basic ")?;
    let decoded = String::from_utf8(data_encoding::BASE64.decode(value.as_bytes()).ok()?).ok()?;
    decoded.strip_suffix(':').map(str::to_owned)
}

impl Providers {
    /// Records the request; `Some(response)` when it must fail now.
    fn enter(&self, line: String) -> Option<Response> {
        let mut inner = self.inner.lock().unwrap();
        inner.requests.push(line);
        if inner.fail_next > 0 {
            inner.fail_next -= 1;
            return Some((StatusCode::SERVICE_UNAVAILABLE, "upstream unavailable").into_response());
        }
        None
    }
}

// ---------------------------------------------------------------- midtrans

fn midtrans_auth(headers: &HeaderMap) -> Result<(), Response> {
    if basic_user(headers).as_deref() == Some(MIDTRANS_KEY) {
        Ok(())
    } else {
        Err(reply(
            401,
            json!({ "status_code": "401",
                    "status_message": "Transaction cannot be authorized with the current client/server key." }),
        ))
    }
}

fn midtrans_state(txn: &Txn) -> Value {
    let refunded: i64 = txn.refunds.iter().map(|r| r.1).sum();
    let status = match txn.status {
        "paid" if refunded >= txn.amount => "refund",
        "paid" if refunded > 0 => "partial_refund",
        "paid" => "settlement",
        "expired" => "expire",
        "failed" => "deny",
        _ => "pending",
    };
    let code = match status {
        "pending" => "201",
        "expire" => "407",
        "deny" => "202",
        _ => "200",
    };
    let gross = format!("{}.00", txn.amount);
    let mut hasher = Sha512::new();
    hasher.update(format!("{}{code}{gross}{MIDTRANS_KEY}", txn.reference).as_bytes());
    let mut body = json!({
        "status_code": code, "status_message": "Success, transaction is found", "transaction_id": Uuid::now_v7(),
        "order_id": txn.reference, "gross_amount": gross, "currency": "IDR", "payment_type": txn.kind,
        "transaction_time": wib(txn.created),
        "transaction_status": status, "fraud_status": "accept", "merchant_id": "G000000000",
        "signature_key": data_encoding::HEXLOWER.encode(&hasher.finalize()),
    });
    if refunded > 0 {
        body["refund_amount"] = json!(format!("{refunded}.00"));
        body["refunds"] = txn
            .refunds
            .iter()
            .map(|(key, amount)| json!({ "refund_key": key, "refund_amount": format!("{amount}.00") }))
            .collect();
    }
    body
}

async fn midtrans_charge(State(sim): State<Providers>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(fail) = sim.enter("POST /v2/charge".to_owned()) {
        return fail;
    }
    if let Err(denied) = midtrans_auth(&headers) {
        return denied;
    }
    let bad = |message: &str| reply(200, json!({ "status_code": "400", "status_message": message }));
    let Ok(req) = serde_json::from_slice::<Value>(&body) else { return bad("Invalid JSON") };
    let order_id = req["transaction_details"]["order_id"].as_str().unwrap_or("");
    let order_ok = (1..=50).contains(&order_id.len())
        && order_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'~' | b'.'));
    // "Do not add decimal": a JSON integer.
    let Some(amount) = req["transaction_details"]["gross_amount"].as_i64().filter(|a| *a > 0) else {
        return bad("transaction_details.gross_amount is required and must be a whole number");
    };
    if !order_ok {
        return bad("transaction_details.order_id is not valid");
    }
    let expiry = &req["custom_expiry"];
    let order_time = expiry["order_time"].as_str().unwrap_or("");
    let time_ok = order_time.len() == 25 && order_time.ends_with(" +0700") && order_time.as_bytes()[10] == b' ';
    if !expiry.is_null() && (!time_ok || expiry["expiry_duration"].as_i64().is_none_or(|d| d < 1)) {
        return bad("custom_expiry is not valid");
    }
    let kind = req["payment_type"].as_str().unwrap_or("").to_owned();
    let mut answer = json!({
        "status_code": "201", "status_message": "Success", "transaction_id": Uuid::now_v7(), "order_id": order_id,
        "gross_amount": format!("{amount}.00"), "currency": "IDR", "payment_type": kind,
        "transaction_status": "pending", "fraud_status": "accept",
    });
    match kind.as_str() {
        "qris" => {
            if !matches!(req["qris"]["acquirer"].as_str(), Some("gopay" | "airpay shopee")) {
                return bad("qris.acquirer is not valid");
            }
            answer["qr_string"] = json!(format!("00020101021226620014COM.GO-JEK.WWW{order_id}6304ABCD"));
            answer["actions"] = json!([{ "name": "generate-qr-code", "method": "GET",
                "url": format!("https://api.sandbox.midtrans.com/v2/qris/{order_id}/qr-code") }]);
        }
        "bank_transfer" => {
            let bank = req["bank_transfer"]["bank"].as_str().unwrap_or("");
            if !matches!(bank, "bca" | "bni" | "bri") {
                return bad("bank_transfer.bank is not valid");
            }
            answer["va_numbers"] =
                json!([{ "bank": bank, "va_number": format!("8127{:011}", amount % 100_000_000_000) }]);
        }
        "permata" => {
            answer["payment_type"] = json!("bank_transfer");
            answer["permata_va_number"] = json!(format!("8562{:012}", amount % 1_000_000_000_000));
        }
        "gopay" => {
            answer["actions"] = json!([
                { "name": "generate-qr-code", "method": "GET", "url": format!("https://api.sandbox.midtrans.com/v2/gopay/{order_id}/qr-code") },
                { "name": "deeplink-redirect", "method": "GET", "url": format!("https://simulator.sandbox.midtrans.com/gopay/partner/app/payment-pin?id={order_id}") },
            ]);
        }
        _ => return bad("payment_type is not supported"),
    }
    let mut inner = sim.inner.lock().unwrap();
    if inner.txns.iter().any(|t| t.provider == "midtrans" && t.reference == order_id) {
        return reply(
            200,
            json!({ "status_code": "406", "status_message": "The request could not be completed due to a conflict with the current state of the target resource, please try again" }),
        );
    }
    inner.txns.push(Txn {
        created: time::OffsetDateTime::now_utc(),
        provider: "midtrans",
        reference: order_id.to_owned(),
        id: order_id.to_owned(),
        payment_id: None,
        amount,
        currency: "IDR".to_owned(),
        kind,
        status: "pending",
        refunds: Vec::new(),
        request: req.clone(),
    });
    reply(200, answer)
}

async fn midtrans_status(State(sim): State<Providers>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    if let Some(fail) = sim.enter(format!("GET /v2/{id}/status")) {
        return fail;
    }
    if let Err(denied) = midtrans_auth(&headers) {
        return denied;
    }
    let inner = sim.inner.lock().unwrap();
    match inner.txns.iter().find(|t| t.provider == "midtrans" && t.reference == id) {
        Some(txn) => reply(200, midtrans_state(txn)),
        None => reply(404, json!({ "status_code": "404", "status_message": "Transaction doesn't exist." })),
    }
}

// ------------------------------------------------------------------ xendit

fn xendit_auth(headers: &HeaderMap, versioned: bool) -> Result<(), Response> {
    if basic_user(headers).as_deref() != Some(XENDIT_KEY) {
        return Err(reply(401, json!({ "error_code": "INVALID_API_KEY", "message": "API key is not valid." })));
    }
    if versioned && headers.get("api-version").and_then(|v| v.to_str().ok()) != Some("2024-11-11") {
        return Err(reply(400, json!({ "error_code": "API_VALIDATION_ERROR", "message": "api-version is required" })));
    }
    Ok(())
}

fn xendit_status(txn: &Txn) -> &'static str {
    match txn.status {
        "paid" => "SUCCEEDED",
        "expired" => "EXPIRED",
        "failed" => "FAILED",
        _ if txn.kind.ends_with("_VIRTUAL_ACCOUNT") || txn.kind == "QRIS" => "ACCEPTING_PAYMENTS",
        _ => "REQUIRES_ACTION",
    }
}

fn xendit_view(txn: &Txn) -> Value {
    let actions = if txn.kind == "QRIS" {
        json!([{ "type": "PRESENT_TO_CUSTOMER", "descriptor": "QR_STRING", "value": format!("00020101021226XENDIT{}6304ABCD", txn.reference) }])
    } else if txn.kind.ends_with("_VIRTUAL_ACCOUNT") {
        json!([{ "type": "PRESENT_TO_CUSTOMER", "descriptor": "VIRTUAL_ACCOUNT_NUMBER", "value": format!("9088{:012}", txn.amount) }])
    } else {
        json!([{ "type": "REDIRECT_CUSTOMER", "descriptor": "WEB_URL", "value": format!("https://redirect.xendit.test/{}", txn.id) },
               { "type": "REDIRECT_CUSTOMER", "descriptor": "DEEPLINK_URL", "value": format!("wallet://pay/{}", txn.id) }])
    };
    json!({
        "payment_request_id": txn.id, "reference_id": txn.reference, "type": "PAY", "country": "ID",
        "currency": txn.currency, "request_amount": txn.amount, "channel_code": txn.kind,
        "created": txn.created.format(&time::format_description::well_known::Rfc3339).unwrap(),
        "status": xendit_status(txn), "actions": actions, "latest_payment_id": txn.payment_id,
    })
}

async fn xendit_balance(State(sim): State<Providers>, headers: HeaderMap) -> Response {
    if let Some(fail) = sim.enter("GET /balance".to_owned()) {
        return fail;
    }
    match xendit_auth(&headers, false) {
        Ok(()) => reply(200, json!({ "balance": 0 })),
        Err(denied) => denied,
    }
}

async fn xendit_create(State(sim): State<Providers>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(fail) = sim.enter("POST /v3/payment_requests".to_owned()) {
        return fail;
    }
    if let Err(denied) = xendit_auth(&headers, true) {
        return denied;
    }
    let bad = |message: &str| reply(400, json!({ "error_code": "API_VALIDATION_ERROR", "message": message }));
    let Ok(req) = serde_json::from_slice::<Value>(&body) else { return bad("invalid JSON") };
    let reference = req["reference_id"].as_str().unwrap_or("");
    let channel = req["channel_code"].as_str().unwrap_or("").to_owned();
    let Some(amount) = req["request_amount"].as_i64().filter(|a| *a > 0) else {
        return bad("request_amount is required");
    };
    if !(1..=255).contains(&reference.len())
        || req["type"] != "PAY"
        || req["country"] != "ID"
        || req["currency"] != "IDR"
    {
        return bad("reference_id, type, country and currency are required");
    }
    let props = &req["channel_properties"];
    let (min, max) = match channel.as_str() {
        "QRIS" => (1, 10_000_000),
        "BCA_VIRTUAL_ACCOUNT" => (10_000, 50_000_000),
        "BNI_VIRTUAL_ACCOUNT" | "BRI_VIRTUAL_ACCOUNT" => (1, 50_000_000_000),
        "PERMATA_VIRTUAL_ACCOUNT" => (1, 9_999_999_999),
        "DANA" => (100, 20_000_000),
        "SHOPEEPAY" => (1, 20_000_000),
        "OVO" => return bad("channel_properties.account_mobile_number is required"),
        _ => return bad("channel_code is not supported"),
    };
    if !(min..=max).contains(&amount) {
        return bad(&format!("request_amount must be between {min} and {max}"));
    }
    if channel.ends_with("_VIRTUAL_ACCOUNT") && props["display_name"].as_str().is_none_or(str::is_empty) {
        return bad("channel_properties.display_name is required");
    }
    if matches!(channel.as_str(), "DANA" | "SHOPEEPAY")
        && !props["success_return_url"].as_str().is_some_and(|u| u.starts_with("https://"))
    {
        return bad("channel_properties.success_return_url is required");
    }
    let parses = |at: &str| time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339).is_ok();
    if props["expires_at"].as_str().is_some_and(|at| !parses(at)) {
        return bad("channel_properties.expires_at is not a timestamp");
    }
    let txn = Txn {
        created: time::OffsetDateTime::now_utc(),
        provider: "xendit",
        reference: reference.to_owned(),
        id: format!("pr-{}", Uuid::now_v7()),
        payment_id: None,
        amount,
        currency: "IDR".to_owned(),
        kind: channel,
        status: "pending",
        refunds: Vec::new(),
        request: req.clone(),
    };
    let view = xendit_view(&txn);
    sim.inner.lock().unwrap().txns.push(txn);
    reply(201, view)
}

async fn xendit_get(State(sim): State<Providers>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    if let Some(fail) = sim.enter(format!("GET /v3/payment_requests/{id}")) {
        return fail;
    }
    if let Err(denied) = xendit_auth(&headers, true) {
        return denied;
    }
    let inner = sim.inner.lock().unwrap();
    match inner.txns.iter().find(|t| t.provider == "xendit" && t.id == id) {
        Some(txn) => reply(200, xendit_view(txn)),
        None => reply(404, json!({ "error_code": "DATA_NOT_FOUND", "message": "Payment request not found" })),
    }
}

/// `?reference_id=`: the payment requests of one reference, under `data`.
async fn xendit_list(
    State(sim): State<Providers>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let reference = query.get("reference_id").cloned().unwrap_or_default();
    if let Some(fail) = sim.enter(format!("GET /v3/payment_requests?reference_id={reference}")) {
        return fail;
    }
    if let Err(denied) = xendit_auth(&headers, true) {
        return denied;
    }
    let inner = sim.inner.lock().unwrap();
    let data: Vec<Value> =
        inner.txns.iter().filter(|t| t.provider == "xendit" && t.reference == reference).map(xendit_view).collect();
    reply(200, json!({ "data": data, "has_more": false }))
}

async fn xendit_refunds(
    State(sim): State<Providers>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let payment_id = query.get("payment_id").cloned().unwrap_or_default();
    if let Some(fail) = sim.enter(format!("GET /v3/refunds?payment_id={payment_id}")) {
        return fail;
    }
    if let Err(denied) = xendit_auth(&headers, true) {
        return denied;
    }
    let inner = sim.inner.lock().unwrap();
    let refunds: Vec<Value> = inner
        .txns
        .iter()
        .filter(|t| t.provider == "xendit" && t.payment_id.as_deref() == Some(payment_id.as_str()))
        .flat_map(|t| t.refunds.iter())
        .map(|(id, amount)| json!({ "refund_id": id, "payment_id": payment_id, "status": "SUCCEEDED", "amount": amount, "currency": "IDR" }))
        .collect();
    reply(200, Value::Array(refunds))
}

// ------------------------------------------------------------------ stripe

fn stripe_auth(headers: &HeaderMap) -> Result<(), Response> {
    let given = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    if given == Some(STRIPE_KEY) {
        Ok(())
    } else {
        Err(reply(
            401,
            json!({ "error": { "type": "invalid_request_error", "message": "Invalid API Key provided: rk_test_****" } }),
        ))
    }
}

fn stripe_error(message: &str) -> Response {
    reply(400, json!({ "error": { "type": "invalid_request_error", "message": message } }))
}

fn stripe_session(txn: &Txn, expanded: bool) -> Value {
    let (status, payment_status) = match txn.status {
        "paid" => ("complete", "paid"),
        "expired" => ("expired", "unpaid"),
        _ => ("open", "unpaid"),
    };
    let refunded: i64 = txn.refunds.iter().map(|r| r.1).sum();
    let intent = match (&txn.payment_id, expanded) {
        (Some(id), true) => json!({ "id": id, "object": "payment_intent",
            "status": if txn.status == "paid" { "succeeded" } else { "requires_payment_method" },
            "latest_charge": { "id": "ch_sim", "amount": txn.amount, "amount_refunded": refunded, "refunded": refunded >= txn.amount } }),
        (Some(id), false) => json!(id),
        (None, _) => Value::Null,
    };
    json!({
        "id": txn.id, "object": "checkout.session", "mode": "payment", "status": status,
        "payment_status": payment_status, "amount_total": txn.amount, "currency": txn.currency.to_lowercase(),
        "client_reference_id": txn.reference, "payment_intent": intent, "livemode": false,
        "url": if status == "open" { json!(format!("https://checkout.stripe.test/c/pay/{}", txn.id)) } else { Value::Null },
    })
}

async fn stripe_balance(State(sim): State<Providers>, headers: HeaderMap) -> Response {
    if let Some(fail) = sim.enter("GET /v1/balance".to_owned()) {
        return fail;
    }
    match stripe_auth(&headers) {
        Ok(()) => reply(200, json!({ "object": "balance", "available": [], "livemode": false })),
        Err(denied) => denied,
    }
}

fn form_of(headers: &HeaderMap, body: &Bytes) -> Result<Vec<(String, String)>, Response> {
    if headers.get("content-type").and_then(|v| v.to_str().ok()) != Some("application/x-www-form-urlencoded") {
        return Err(stripe_error("Invalid request: the body must be form-encoded"));
    }
    Ok(url::form_urlencoded::parse(body).into_owned().collect())
}

async fn stripe_create(State(sim): State<Providers>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(fail) = sim.enter("POST /v1/checkout/sessions".to_owned()) {
        return fail;
    }
    if let Err(denied) = stripe_auth(&headers) {
        return denied;
    }
    let form = match form_of(&headers, &body) {
        Ok(form) => form,
        Err(bad) => return bad,
    };
    let get = |key: &str| form.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
    if get("mode") != Some("payment") {
        return stripe_error("Missing required param: mode.");
    }
    let Some(success_url) = get("success_url").filter(|u| u.starts_with("https://")) else {
        return stripe_error("Missing required param: success_url.");
    };
    let _ = success_url;
    let Some(amount) =
        get("line_items[0][price_data][unit_amount]").and_then(|a| a.parse::<i64>().ok()).filter(|a| *a > 0)
    else {
        return stripe_error("Missing required param: line_items[0][price_data][unit_amount].");
    };
    let currency = get("line_items[0][price_data][currency]").unwrap_or("");
    if currency != "idr"
        || get("line_items[0][quantity]") != Some("1")
        || get("line_items[0][price_data][product_data][name]").is_none_or(str::is_empty)
    {
        return stripe_error("Invalid line_items.");
    }
    // IDR is a two-decimal currency at Stripe: amounts end in 00.
    if amount % 100 != 0 {
        return stripe_error("Invalid integer: IDR amounts must be in hundredths of whole rupiah");
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if let Some(expires_at) = get("expires_at") {
        let ok = expires_at.parse::<i64>().is_ok_and(|at| (now + 30 * 60..=now + 24 * 3600).contains(&at));
        if !ok {
            return stripe_error(
                "The `expires_at` timestamp must be between 30 minutes and 24 hours from Checkout Session creation.",
            );
        }
    }
    let reference = get("client_reference_id").unwrap_or("").to_owned();
    if reference.is_empty() || reference.len() > 200 {
        return stripe_error("Invalid client_reference_id");
    }
    let mut inner = sim.inner.lock().unwrap();
    // Idempotency-Key: the first answer again.
    if let Some(existing) = inner.txns.iter().find(|t| t.provider == "stripe" && t.reference == reference) {
        return reply(200, stripe_session(existing, false));
    }
    let txn = Txn {
        created: time::OffsetDateTime::now_utc(),
        provider: "stripe",
        reference,
        id: format!("cs_test_{}", Uuid::now_v7().simple()),
        payment_id: None,
        amount,
        currency: "IDR".to_owned(),
        kind: "card".to_owned(),
        status: "pending",
        refunds: Vec::new(),
        request: json!(form.iter().cloned().collect::<BTreeMap<String, String>>()),
    };
    let view = stripe_session(&txn, false);
    inner.txns.push(txn);
    reply(200, view)
}

/// `?query=metadata['reference']:'<ref>'`: the intents of paid sessions.
async fn stripe_search(
    State(sim): State<Providers>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let q = query.get("query").cloned().unwrap_or_default();
    if let Some(fail) = sim.enter(format!("GET /v1/payment_intents/search?query={q}")) {
        return fail;
    }
    if let Err(denied) = stripe_auth(&headers) {
        return denied;
    }
    let Some(reference) = q.strip_prefix("metadata['reference']:'").and_then(|r| r.strip_suffix('\'')) else {
        return stripe_error("Invalid search query");
    };
    let inner = sim.inner.lock().unwrap();
    let data: Vec<Value> = inner
        .txns
        .iter()
        .filter(|t| t.provider == "stripe" && t.reference == reference)
        .filter_map(|t| {
            t.payment_id.as_ref().map(|id| {
                json!({ "id": id, "object": "payment_intent", "metadata": { "reference": t.reference },
                            "amount": t.amount, "currency": t.currency.to_lowercase(),
                            "created": t.created.unix_timestamp() })
            })
        })
        .collect();
    reply(200, json!({ "object": "search_result", "data": data, "has_more": false }))
}

/// `?payment_intent=`: the session of that intent.
async fn stripe_list(
    State(sim): State<Providers>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let intent = query.get("payment_intent").cloned().unwrap_or_default();
    if let Some(fail) = sim.enter(format!("GET /v1/checkout/sessions?payment_intent={intent}")) {
        return fail;
    }
    if let Err(denied) = stripe_auth(&headers) {
        return denied;
    }
    let inner = sim.inner.lock().unwrap();
    let data: Vec<Value> = inner
        .txns
        .iter()
        .filter(|t| t.provider == "stripe" && t.payment_id.as_deref() == Some(intent.as_str()))
        .map(|t| stripe_session(t, false))
        .collect();
    reply(200, json!({ "object": "list", "data": data, "has_more": false }))
}

async fn stripe_get(
    State(sim): State<Providers>,
    Path(id): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
) -> Response {
    if let Some(fail) = sim.enter(format!("GET /v1/checkout/sessions/{id}")) {
        return fail;
    }
    if let Err(denied) = stripe_auth(&headers) {
        return denied;
    }
    let expanded = query.iter().any(|(k, v)| k == "expand[]" && v == "payment_intent.latest_charge");
    let inner = sim.inner.lock().unwrap();
    match inner.txns.iter().find(|t| t.provider == "stripe" && t.id == id) {
        Some(txn) => reply(200, stripe_session(txn, expanded)),
        None => reply(
            404,
            json!({ "error": { "type": "invalid_request_error", "message": format!("No such checkout.session: {id}") } }),
        ),
    }
}

async fn stripe_endpoint(State(sim): State<Providers>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(fail) = sim.enter("POST /v1/webhook_endpoints".to_owned()) {
        return fail;
    }
    if let Err(denied) = stripe_auth(&headers) {
        return denied;
    }
    let form = match form_of(&headers, &body) {
        Ok(form) => form,
        Err(bad) => return bad,
    };
    let url = form.iter().find(|(k, _)| k == "url").map(|(_, v)| v.clone()).unwrap_or_default();
    let events: Vec<String> = form.iter().filter(|(k, _)| k == "enabled_events[]").map(|(_, v)| v.clone()).collect();
    if !url.starts_with("https://") || events.is_empty() {
        return stripe_error("Missing required param: url or enabled_events.");
    }
    sim.inner.lock().unwrap().stripe_endpoints.push((url.clone(), events.clone()));
    reply(
        200,
        json!({ "id": "we_sim", "object": "webhook_endpoint", "url": url, "enabled_events": events, "secret": STRIPE_SECRET, "status": "enabled" }),
    )
}

/// Midtrans' `transaction_time`: Jakarta time, no offset.
fn wib(at: time::OffsetDateTime) -> String {
    let t = at.to_offset(time::UtcOffset::from_hms(7, 0, 0).unwrap());
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}
