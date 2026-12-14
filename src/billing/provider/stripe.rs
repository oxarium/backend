//! Stripe Checkout Sessions (cards on Stripe's page), notifications signed
//! with `Stripe-Signature` (`briefs/reports/claude3-providers-notes.md` §3).

use hmac::{Hmac, KeyInit, Mac};
use http::HeaderMap;
use serde_json::Value;
use sha2::Sha256;
use time::OffsetDateTime;

use super::{
    BoxFuture, Credentials, Ctx, Found, Instructions, NewTransaction, Notification, NotificationError, Provider,
    ProviderError, RemoteState, RemoteStatus, Target, Transaction, Wanted, base, brief, call, ct_eq,
};
use crate::billing::model::{Method, ProviderKind};
use crate::outbound::Request;

pub struct Stripe;

const API: &str = "https://api.stripe.com";
/// A notification older or newer than this is refused (Stripe's default).
const TOLERANCE_SECS: i64 = 300;
/// The events the registered endpoint asks for.
pub const EVENTS: [&str; 6] = [
    "checkout.session.completed",
    "checkout.session.async_payment_succeeded",
    "checkout.session.async_payment_failed",
    "checkout.session.expired",
    "charge.refunded",
    "refund.updated",
];

/// Stripe counts IDR in hundredths; the platform counts whole rupiah.
/// Other currencies are passed as they are.
fn factor(currency: &str) -> i64 {
    if currency.eq_ignore_ascii_case("idr") { 100 } else { 1 }
}

fn url(ctx: &Ctx<'_>, path: &str) -> String {
    format!("{}{path}", base(ctx.mode, ctx.state.config.billing.stripe_url.as_deref(), API, API))
}

fn bearer(ctx: &Ctx<'_>) -> String {
    format!("Bearer {}", ctx.credentials.get("api_key"))
}

fn failure(reply: &super::Reply) -> ProviderError {
    let text = reply.json["error"]["message"].as_str().unwrap_or("");
    let text = if text.is_empty() { format!("Stripe answered {}", reply.status) } else { brief(text) };
    match reply.status {
        401 | 403 => ProviderError::Auth(text),
        _ => ProviderError::Rejected(text),
    }
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut out = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        out.append_pair(key, value);
    }
    out.finish()
}

fn session_form(new: &NewTransaction<'_>) -> Result<String, ProviderError> {
    if new.method != Method::Card {
        return Err(ProviderError::Rejected("Stripe serves cards here".to_owned()));
    }
    let unit_amount = new
        .amount
        .checked_mul(factor(new.currency))
        .ok_or_else(|| ProviderError::Rejected("the amount is too large for Stripe".to_owned()))?
        .to_string();
    // Stripe accepts 30 minutes to 24 hours from now.
    let now = new.now.unix_timestamp();
    let expires_at = new.expires_at.unix_timestamp().clamp(now + 31 * 60, now + 24 * 3600 - 60).to_string();
    let currency = new.currency.to_ascii_lowercase();
    Ok(form(&[
        ("mode", "payment"),
        ("client_reference_id", new.reference),
        ("success_url", new.return_url),
        ("cancel_url", new.return_url),
        ("expires_at", &expires_at),
        ("line_items[0][quantity]", "1"),
        ("line_items[0][price_data][currency]", &currency),
        ("line_items[0][price_data][unit_amount]", &unit_amount),
        ("line_items[0][price_data][product_data][name]", new.description),
        ("payment_intent_data[metadata][reference]", new.reference),
        ("metadata[reference]", new.reference),
    ]))
}

fn remote_state(json: &Value) -> Option<RemoteState> {
    let status = match (json["status"].as_str()?, json["payment_status"].as_str().unwrap_or("")) {
        ("complete", "paid" | "no_payment_required") => RemoteStatus::Paid,
        // Completed is not paid: an asynchronous method may still fail.
        ("complete" | "open", _) => RemoteStatus::Pending,
        ("expired", _) => RemoteStatus::Expired,
        _ => return None,
    };
    let per = factor(json["currency"].as_str().unwrap_or(""));
    let intent = &json["payment_intent"];
    let payment_ref = intent["id"].as_str().or_else(|| intent.as_str()).map(str::to_owned);
    let status = match intent["status"].as_str() {
        Some("canceled") if status == RemoteStatus::Pending => RemoteStatus::Failed,
        _ => status,
    };
    Some(RemoteState {
        status,
        amount: json["amount_total"].as_i64().map(|a| a / per),
        refunded: intent["latest_charge"]["amount_refunded"].as_i64().unwrap_or(0) / per,
        payment_ref,
        currency: json["currency"].as_str().map(str::to_owned),
        reference: json["client_reference_id"].as_str().map(str::to_owned),
    })
}

fn is_id(id: &str) -> bool {
    (1..=120).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Registers our notification URL at Stripe and returns the signing
/// secret (`whsec_…`), for a connection saved without one.
pub async fn register_webhook(ctx: &Ctx<'_>, notification_url: &str) -> Result<String, ProviderError> {
    let mut pairs = vec![("url", notification_url), ("description", "Oxarium payments")];
    pairs.extend(EVENTS.iter().map(|event| ("enabled_events[]", *event)));
    let url = url(ctx, "/v1/webhook_endpoints");
    let post =
        Request::post(&url, "application/x-www-form-urlencoded", form(&pairs)).header("authorization", bearer(ctx));
    let reply = call(ctx.state, post).await?;
    if reply.status != 200 {
        return Err(failure(&reply));
    }
    reply.json["secret"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| ProviderError::Unavailable("Stripe did not return the signing secret".to_owned()))
}

impl Provider for Stripe {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Stripe
    }

    /// `webhook_secret` may be left out: [`register_webhook`] gets it.
    fn required_credentials(&self) -> &'static [&'static str] {
        &["api_key"]
    }

    fn check<'a>(&'a self, ctx: &'a Ctx<'a>) -> BoxFuture<'a, Result<(), ProviderError>> {
        Box::pin(async move {
            let url = url(ctx, "/v1/balance");
            let reply = call(ctx.state, Request::get(&url).header("authorization", bearer(ctx))).await?;
            if reply.status == 200 { Ok(()) } else { Err(failure(&reply)) }
        })
    }

    fn create<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        new: &'a NewTransaction<'a>,
    ) -> BoxFuture<'a, Result<Transaction, ProviderError>> {
        Box::pin(async move {
            let body = session_form(new)?;
            let url = url(ctx, "/v1/checkout/sessions");
            let post = Request::post(&url, "application/x-www-form-urlencoded", body)
                .header("authorization", bearer(ctx))
                .header("idempotency-key", new.reference.to_owned());
            let reply = call(ctx.state, post).await?;
            if reply.status != 200 {
                return Err(failure(&reply));
            }
            let id = reply.json["id"].as_str().filter(|id| is_id(id));
            let page = reply.json["url"].as_str().filter(|u| u.starts_with("https://") || u.starts_with("http://"));
            match (id, page) {
                (Some(id), Some(page)) => Ok(Transaction {
                    provider_ref: id.to_owned(),
                    instructions: Instructions { redirect_url: Some(page.to_owned()), ..Default::default() },
                }),
                _ => Err(ProviderError::Unavailable("Stripe answered without a checkout page".to_owned())),
            }
        })
    }

    fn lookup<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        _reference: &'a str,
        provider_ref: &'a str,
    ) -> BoxFuture<'a, Result<RemoteState, ProviderError>> {
        Box::pin(async move {
            if !is_id(provider_ref) {
                return Err(ProviderError::Rejected("not a Stripe checkout session".to_owned()));
            }
            let url =
                url(ctx, &format!("/v1/checkout/sessions/{provider_ref}?expand%5B%5D=payment_intent.latest_charge"));
            let reply = call(ctx.state, Request::get(&url).header("authorization", bearer(ctx))).await?;
            if reply.status != 200 {
                return Err(failure(&reply));
            }
            remote_state(&reply.json)
                .ok_or_else(|| ProviderError::Unavailable("Stripe answered with an unknown status".to_owned()))
        })
    }

    /// Sessions cannot be listed by `client_reference_id`: the payment
    /// intent is searched by `metadata['reference']` (searchable within a
    /// minute), then its session listed. An intent exists once the payer
    /// paid, so `None` means nothing was paid. Only intents that are ours
    /// (`Wanted::matches`: amount, currency, `created`) count.
    fn find<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        wanted: &'a Wanted<'a>,
    ) -> BoxFuture<'a, Result<Option<Found>, ProviderError>> {
        Box::pin(async move {
            let reference = wanted.reference;
            if !reference.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return Ok(None);
            }
            let query = form(&[("query", &format!("metadata['reference']:'{reference}'"))]);
            let reply = call(
                ctx.state,
                Request::get(&url(ctx, &format!("/v1/payment_intents/search?{query}")))
                    .header("authorization", bearer(ctx)),
            )
            .await?;
            if reply.status != 200 {
                return Err(failure(&reply));
            }
            let intents: Vec<&str> = reply.json["data"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .filter(|i| i["metadata"]["reference"] == reference)
                .filter(|i| {
                    let currency = i["currency"].as_str();
                    let per = factor(currency.unwrap_or(""));
                    wanted.matches(
                        i["amount"].as_i64().map(|a| a / per),
                        currency,
                        i["created"].as_i64().and_then(|at| OffsetDateTime::from_unix_timestamp(at).ok()),
                    )
                })
                .filter_map(|i| i["id"].as_str().filter(|id| is_id(id)))
                .collect();
            for intent in intents {
                let path = format!("/v1/checkout/sessions?payment_intent={intent}&limit=1");
                let reply =
                    call(ctx.state, Request::get(&url(ctx, &path)).header("authorization", bearer(ctx))).await?;
                if reply.status != 200 {
                    return Err(failure(&reply));
                }
                let session = reply.json["data"].as_array().and_then(|d| d.first());
                if let Some(id) = session.and_then(|s| s["id"].as_str()).filter(|id| is_id(id)) {
                    let page = session.and_then(|s| s["url"].as_str()).map(str::to_owned);
                    let instructions = Instructions { redirect_url: page, ..Default::default() };
                    return Ok(Some(Found { provider_ref: id.to_owned(), instructions }));
                }
            }
            Ok(None)
        })
    }

    /// `Stripe-Signature: t=<unix>,v1=<hex>[,v1=…]`: HMAC-SHA-256 of
    /// `t.body` with the endpoint's secret, within five minutes.
    fn verify(
        &self,
        credentials: &Credentials,
        headers: &HeaderMap,
        body: &[u8],
        now: OffsetDateTime,
    ) -> Result<Notification, NotificationError> {
        let secret = credentials.get("webhook_secret");
        let header = headers.get("stripe-signature").and_then(|v| v.to_str().ok()).unwrap_or("");
        if secret.is_empty() || header.len() > 2000 {
            return Err(NotificationError::Unverified);
        }
        let mut timestamp = None;
        let mut signatures = Vec::new();
        for part in header.split(',') {
            match part.trim().split_once('=') {
                Some(("t", value)) => timestamp = Some(value),
                Some(("v1", value)) => signatures.push(value),
                _ => {}
            }
        }
        let timestamp = timestamp.ok_or(NotificationError::Unverified)?;
        let at: i64 = timestamp.parse().map_err(|_| NotificationError::Unverified)?;
        let mut mac =
            <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).map_err(|_| NotificationError::Unverified)?;
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(body);
        let expected = mac.finalize().into_bytes();
        // Every candidate is compared, whatever the first one says.
        let mut matched = false;
        for candidate in signatures.iter().take(8) {
            if let Ok(given) = data_encoding::HEXLOWER_PERMISSIVE.decode(candidate.as_bytes()) {
                matched |= ct_eq(&expected, &given);
            }
        }
        if !matched || (now.unix_timestamp() - at).abs() > TOLERANCE_SECS {
            return Err(NotificationError::Unverified);
        }
        let json: Value = serde_json::from_slice(body).map_err(|_| NotificationError::Malformed)?;
        let (id, kind) = (json["id"].as_str().unwrap_or(""), json["type"].as_str().unwrap_or(""));
        if !is_id(id) || kind.is_empty() {
            return Err(NotificationError::Malformed);
        }
        let object = &json["data"]["object"];
        let named = |name: &str| object[name].as_str().filter(|id| is_id(id)).map(str::to_owned);
        let target = if kind.starts_with("checkout.session.") {
            named("id").map(Target::ProviderRef).ok_or(NotificationError::Malformed)?
        } else if kind.starts_with("charge.") || kind.starts_with("refund.") {
            named("payment_intent").map_or(Target::None, Target::PaymentRef)
        } else {
            Target::None
        };
        Ok(Notification { event_key: id.to_owned(), target })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::macros::datetime;

    const SECRET: &str = "whsec_test_secret";

    fn creds() -> Credentials {
        Credentials(
            [("api_key".to_owned(), "rk_test_x".to_owned()), ("webhook_secret".to_owned(), SECRET.to_owned())].into(),
        )
    }

    fn sign(secret: &str, at: i64, body: &str) -> String {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap_or_else(|_| unreachable!());
        mac.update(format!("{at}.{body}").as_bytes());
        data_encoding::HEXLOWER.encode(&mac.finalize().into_bytes())
    }

    fn headers(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Ok(value) = value.parse() {
            h.insert("stripe-signature", value);
        }
        h
    }

    #[test]
    fn session_forms() {
        let now = datetime!(2026-12-13 10:00 UTC);
        let mut new = NewTransaction {
            reference: "OX-3",
            amount: 150_000,
            currency: "IDR",
            method: Method::Card,
            channel: None,
            description: "Pro & more",
            expires_at: now + time::Duration::minutes(10),
            return_url: "https://biome.auth.example.test/pay/t?x=1",
            now,
        };
        let body = session_form(&new).unwrap_or_default();
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
        let get = |k: &str| pairs.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        assert_eq!(get("line_items[0][price_data][unit_amount]"), Some("15000000"));
        assert_eq!(get("line_items[0][price_data][currency]"), Some("idr"));
        assert_eq!(get("line_items[0][price_data][product_data][name]"), Some("Pro & more"));
        assert_eq!(get("client_reference_id"), Some("OX-3"));
        assert_eq!(get("success_url"), Some("https://biome.auth.example.test/pay/t?x=1"));
        // Ten minutes is below Stripe's minimum: 31 minutes.
        assert_eq!(get("expires_at"), Some((now.unix_timestamp() + 31 * 60).to_string().as_str()));
        new.amount = i64::MAX / 2;
        assert!(session_form(&new).is_err());
        new.method = Method::Qris;
        assert!(session_form(&new).is_err());
    }

    #[test]
    fn sessions_are_read() {
        let state = |v: Value| remote_state(&v).map(|s| (s.status, s.amount, s.refunded, s.payment_ref));
        assert_eq!(
            state(
                json!({ "status": "complete", "payment_status": "paid", "currency": "idr", "amount_total": 15_000_000,
                          "payment_intent": { "id": "pi_1", "latest_charge": { "amount_refunded": 5_000_000 } } })
            ),
            Some((RemoteStatus::Paid, Some(150_000), 50_000, Some("pi_1".to_owned())))
        );
        assert_eq!(
            state(
                json!({ "status": "complete", "payment_status": "unpaid", "currency": "idr", "payment_intent": "pi_2" })
            ),
            Some((RemoteStatus::Pending, None, 0, Some("pi_2".to_owned())))
        );
        assert_eq!(
            state(json!({ "status": "open", "payment_status": "unpaid" })).map(|s| s.0),
            Some(RemoteStatus::Pending)
        );
        assert_eq!(state(json!({ "status": "expired" })).map(|s| s.0), Some(RemoteStatus::Expired));
        assert_eq!(
            state(json!({ "status": "open", "payment_intent": { "id": "pi_3", "status": "canceled" } })).map(|s| s.0),
            Some(RemoteStatus::Failed)
        );
        assert_eq!(state(json!({ "status": "?" })), None);
        assert_eq!(
            state(json!({ "status": "complete", "payment_status": "paid", "currency": "usd", "amount_total": 500 }))
                .and_then(|s| s.1),
            Some(500)
        );
    }

    #[test]
    fn notifications_need_the_signature() {
        let now = datetime!(2026-12-13 10:00 UTC);
        let at = now.unix_timestamp();
        let body = json!({ "id": "evt_1", "type": "checkout.session.completed",
                           "data": { "object": { "id": "cs_test_1", "payment_status": "paid" } } })
        .to_string();
        let good = sign(SECRET, at, &body);
        let ok = Notification { event_key: "evt_1".to_owned(), target: Target::ProviderRef("cs_test_1".to_owned()) };
        assert_eq!(
            Stripe.verify(&creds(), &headers(&format!("t={at},v1={good}")), body.as_bytes(), now),
            Ok(ok.clone())
        );
        // A rotated secret: one of several v1 matches; v0 and unknown entries are ignored.
        let other = sign("whsec_old", at, &body);
        assert_eq!(
            Stripe.verify(&creds(), &headers(&format!("t={at},v1={other},v1={good},v0=abc,x=y")), body.as_bytes(), now),
            Ok(ok)
        );
        let unverified = |header: String, body: &str, now: OffsetDateTime| {
            assert_eq!(
                Stripe.verify(&creds(), &headers(&header), body.as_bytes(), now),
                Err(NotificationError::Unverified),
                "{header}"
            );
        };
        unverified(format!("t={at},v1={other}"), &body, now);
        unverified(format!("t={at},v0={good}"), &body, now);
        unverified(format!("v1={good}"), &body, now);
        unverified(format!("t={},v1={good}", at + 1), &body, now);
        unverified(String::new(), &body, now);
        // The body changed after signing.
        unverified(format!("t={at},v1={good}"), &body.replace("cs_test_1", "cs_test_2"), now);
        // Replayed after the tolerance, or from the future.
        unverified(format!("t={at},v1={good}"), &body, now + time::Duration::seconds(301));
        unverified(format!("t={at},v1={good}"), &body, now - time::Duration::seconds(301));
        assert!(
            Stripe
                .verify(
                    &creds(),
                    &headers(&format!("t={at},v1={good}")),
                    body.as_bytes(),
                    now + time::Duration::seconds(299)
                )
                .is_ok()
        );
        // No secret stored: nothing verifies.
        let unsigned = sign("", at, &body);
        assert_eq!(
            Stripe.verify(&Credentials::default(), &headers(&format!("t={at},v1={unsigned}")), body.as_bytes(), now),
            Err(NotificationError::Unverified)
        );

        let refund = json!({ "id": "evt_2", "type": "charge.refunded", "data": { "object": { "id": "ch_1", "payment_intent": "pi_1" } } }).to_string();
        let sig = sign(SECRET, at, &refund);
        assert_eq!(
            Stripe.verify(&creds(), &headers(&format!("t={at},v1={sig}")), refund.as_bytes(), now).map(|n| n.target),
            Ok(Target::PaymentRef("pi_1".to_owned()))
        );
        let other = json!({ "id": "evt_3", "type": "customer.created", "data": { "object": {} } }).to_string();
        let sig = sign(SECRET, at, &other);
        assert_eq!(
            Stripe.verify(&creds(), &headers(&format!("t={at},v1={sig}")), other.as_bytes(), now).map(|n| n.target),
            Ok(Target::None)
        );
        let sig = sign(SECRET, at, "{}");
        assert_eq!(
            Stripe.verify(&creds(), &headers(&format!("t={at},v1={sig}")), b"{}", now),
            Err(NotificationError::Malformed)
        );
    }
}
