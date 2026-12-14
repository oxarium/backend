//! Xendit Payments API v3: `POST /v3/payment_requests`, lookups, refunds
//! by `GET /v3/refunds`, notifications checked by the static
//! `x-callback-token` (`briefs/reports/claude3-providers-notes.md` §2).

use http::HeaderMap;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{
    BoxFuture, Credentials, Ctx, Found, Instructions, NewTransaction, Notification, NotificationError, Provider,
    ProviderError, RemoteState, RemoteStatus, Target, Transaction, Wanted, base, basic, brief, call, ct_eq,
    whole_amount,
};
use crate::billing::model::{Method, ProviderKind};
use crate::outbound::Request;

pub struct Xendit;

const API: &str = "https://api.xendit.co";
const API_VERSION: &str = "2024-11-11";
pub const BANKS: [&str; 4] = ["bca", "bni", "bri", "permata"];
/// OVO needs the payer's phone number, which a checkout does not have.
pub const WALLETS: [&str; 2] = ["dana", "shopeepay"];

fn url(ctx: &Ctx<'_>, path: &str) -> String {
    format!("{}{path}", base(ctx.mode, ctx.state.config.billing.xendit_url.as_deref(), API, API))
}

fn request<'a>(ctx: &Ctx<'_>, request: Request<'a>) -> Request<'a> {
    request.header("authorization", basic(ctx.credentials.get("secret_key"))).header("api-version", API_VERSION)
}

fn failure(reply: &super::Reply) -> ProviderError {
    let text = reply.json["message"].as_str().or_else(|| reply.json["error_code"].as_str()).unwrap_or("");
    let text = if text.is_empty() { format!("Xendit answered {}", reply.status) } else { brief(text) };
    match reply.status {
        401 | 403 => ProviderError::Auth(text),
        _ => ProviderError::Rejected(text),
    }
}

fn request_body(new: &NewTransaction<'_>) -> Result<Value, ProviderError> {
    let expires_at = new.expires_at.format(&Rfc3339).unwrap_or_default();
    let (channel_code, properties) = match new.method {
        Method::Qris => ("QRIS".to_owned(), json!({ "expires_at": expires_at })),
        Method::VirtualAccount => {
            let bank = new.channel.filter(|c| BANKS.contains(c)).unwrap_or(BANKS[0]);
            let name: String =
                new.description.chars().filter(|c| c.is_ascii_alphanumeric() || *c == ' ').take(50).collect();
            (
                format!("{}_VIRTUAL_ACCOUNT", bank.to_ascii_uppercase()),
                json!({ "expires_at": expires_at, "display_name": if name.trim().is_empty() { "Payment" } else { name.trim() } }),
            )
        }
        Method::Ewallet => {
            let wallet = new.channel.filter(|c| WALLETS.contains(c)).unwrap_or(WALLETS[0]);
            (
                wallet.to_ascii_uppercase(),
                json!({ "success_return_url": new.return_url, "failure_return_url": new.return_url }),
            )
        }
        Method::Card | Method::ManualTransfer => {
            return Err(ProviderError::Rejected("Xendit does not serve this method here".to_owned()));
        }
    };
    Ok(json!({
        "reference_id": new.reference,
        "type": "PAY",
        "country": "ID",
        "currency": new.currency,
        "request_amount": new.amount,
        "channel_code": channel_code,
        "channel_properties": properties,
        "description": new.description,
    }))
}

fn instructions(json: &Value, method: Method, channel_code: &str) -> Instructions {
    let mut out = Instructions::default();
    for action in json["actions"].as_array().map(Vec::as_slice).unwrap_or_default() {
        let value = action["value"].as_str().map(str::to_owned);
        match action["descriptor"].as_str().unwrap_or("") {
            "QR_STRING" => out.qr_string = value,
            "VIRTUAL_ACCOUNT_NUMBER" => out.account_number = value,
            "WEB_URL" => out.redirect_url = value,
            "DEEPLINK_URL" => out.deeplink_url = value,
            _ => {}
        }
    }
    if method == Method::VirtualAccount && out.account_number.is_some() {
        out.bank = channel_code.strip_suffix("_VIRTUAL_ACCOUNT").map(str::to_ascii_lowercase);
    }
    out
}

fn status(json: &Value) -> Option<RemoteStatus> {
    Some(match json["status"].as_str()? {
        "SUCCEEDED" => RemoteStatus::Paid,
        "REQUIRES_ACTION" | "ACCEPTING_PAYMENTS" | "PENDING" | "AUTHORIZED" => RemoteStatus::Pending,
        "FAILED" | "CANCELED" => RemoteStatus::Failed,
        "EXPIRED" => RemoteStatus::Expired,
        _ => return None,
    })
}

/// The sum of the refunds that succeeded (a list, or a list under `data`).
fn refunded(json: &Value) -> i64 {
    let list = json.as_array().or_else(|| json["data"].as_array());
    list.map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|r| r["status"] == "SUCCEEDED")
        .filter_map(|r| whole_amount(&r["amount"]))
        .fold(0i64, i64::saturating_add)
}

/// Ids go into a URL path: only what Xendit's ids are made of.
fn is_id(id: &str) -> bool {
    (1..=80).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Provider for Xendit {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Xendit
    }

    fn required_credentials(&self) -> &'static [&'static str] {
        &["secret_key", "callback_token"]
    }

    fn check<'a>(&'a self, ctx: &'a Ctx<'a>) -> BoxFuture<'a, Result<(), ProviderError>> {
        Box::pin(async move {
            let url = url(ctx, "/balance");
            let reply = call(ctx.state, request(ctx, Request::get(&url))).await?;
            if reply.status == 200 { Ok(()) } else { Err(failure(&reply)) }
        })
    }

    fn create<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        new: &'a NewTransaction<'a>,
    ) -> BoxFuture<'a, Result<Transaction, ProviderError>> {
        Box::pin(async move {
            let body = request_body(new)?;
            let channel_code = body["channel_code"].as_str().unwrap_or("").to_owned();
            let url = url(ctx, "/v3/payment_requests");
            let post = Request::post(&url, "application/json", body.to_string())
                .header("idempotency-key", new.reference.to_owned());
            let reply = call(ctx.state, request(ctx, post)).await?;
            if !matches!(reply.status, 200 | 201) {
                return Err(failure(&reply));
            }
            let provider_ref = reply.json["payment_request_id"].as_str().filter(|id| is_id(id));
            let instructions = instructions(&reply.json, new.method, &channel_code);
            match provider_ref {
                Some(id) if instructions != Instructions::default() => {
                    Ok(Transaction { provider_ref: id.to_owned(), instructions })
                }
                _ => Err(ProviderError::Unavailable("Xendit answered without payment instructions".to_owned())),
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
                return Err(ProviderError::Rejected("not a Xendit payment request".to_owned()));
            }
            let url = url(ctx, &format!("/v3/payment_requests/{provider_ref}"));
            let reply = call(ctx.state, request(ctx, Request::get(&url))).await?;
            if reply.status != 200 {
                return Err(failure(&reply));
            }
            let status = status(&reply.json)
                .ok_or_else(|| ProviderError::Unavailable("Xendit answered with an unknown status".to_owned()))?;
            let payment_ref = reply.json["latest_payment_id"].as_str().filter(|id| is_id(id)).map(str::to_owned);
            let text = |name: &str| reply.json[name].as_str().map(str::to_owned);
            let mut state = RemoteState {
                status,
                amount: whole_amount(&reply.json["request_amount"]),
                refunded: 0,
                payment_ref,
                currency: text("currency"),
                reference: text("reference_id"),
            };
            // The payment has no refund fields: its refunds are a list.
            if let (RemoteStatus::Paid, Some(payment_id)) = (status, state.payment_ref.as_deref()) {
                let url = self::url(ctx, &format!("/v3/refunds?payment_id={payment_id}"));
                let reply = call(ctx.state, request(ctx, Request::get(&url))).await?;
                if reply.status != 200 {
                    return Err(failure(&reply));
                }
                state.refunded = refunded(&reply.json);
            }
            Ok(state)
        })
    }

    /// `GET /v3/payment_requests?reference_id=`: a list, bare or under
    /// `data`; of the requests that are ours (`Wanted::matches`), a paid
    /// one first (the idempotency key makes one per reference, but never
    /// trust that).
    fn find<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        wanted: &'a Wanted<'a>,
    ) -> BoxFuture<'a, Result<Option<Found>, ProviderError>> {
        Box::pin(async move {
            let reference = wanted.reference;
            if !is_id(reference) {
                return Ok(None);
            }
            let url = url(ctx, &format!("/v3/payment_requests?reference_id={reference}"));
            let reply = call(ctx.state, request(ctx, Request::get(&url))).await?;
            if reply.status != 200 {
                return Err(failure(&reply));
            }
            let list = reply.json.as_array().or_else(|| reply.json["data"].as_array()).ok_or_else(|| {
                ProviderError::Unavailable("Xendit answered without a list of payment requests".to_owned())
            })?;
            let ours = |r: &&Value| {
                r["reference_id"] == reference
                    && wanted.matches(
                        whole_amount(&r["request_amount"]),
                        r["currency"].as_str(),
                        r["created"].as_str().and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok()),
                    )
            };
            let found = |r: &Value| {
                let provider_ref = r["payment_request_id"].as_str().filter(|id| is_id(id))?.to_owned();
                let instructions = wanted
                    .method
                    .map(|m| instructions(r, m, r["channel_code"].as_str().unwrap_or("")))
                    .unwrap_or_default();
                Some(Found { provider_ref, instructions })
            };
            let paid = list.iter().filter(ours).find(|r| status(r) == Some(RemoteStatus::Paid));
            Ok(paid.and_then(found).or_else(|| list.iter().filter(ours).find_map(found)))
        })
    }

    /// A shared token, not a signature: the body is only trusted to say
    /// which transaction to look up.
    fn verify(
        &self,
        credentials: &Credentials,
        headers: &HeaderMap,
        body: &[u8],
        _now: OffsetDateTime,
    ) -> Result<Notification, NotificationError> {
        let expected = credentials.get("callback_token");
        let given = headers.get("x-callback-token").map(|v| v.as_bytes()).unwrap_or_default();
        if expected.is_empty() || !ct_eq(expected.as_bytes(), given) {
            return Err(NotificationError::Unverified);
        }
        let json: Value = serde_json::from_slice(body).map_err(|_| NotificationError::Malformed)?;
        let event = json["event"].as_str().ok_or(NotificationError::Malformed)?;
        let data = &json["data"];
        let id = |name: &str| data[name].as_str().filter(|id| is_id(id));
        let (unique, target) = if event.starts_with("refund.") {
            (id("refund_id"), id("payment_id").map(|p| Target::PaymentRef(p.to_owned())))
        } else if event.starts_with("payment.") || event.starts_with("payment_request.") {
            (
                id("payment_id").or(id("payment_request_id")),
                id("payment_request_id").map(|p| Target::ProviderRef(p.to_owned())),
            )
        } else {
            (None, Some(Target::None))
        };
        let target = target.ok_or(NotificationError::Malformed)?;
        let event_key = brief(&format!("{event}:{}:{}", unique.unwrap_or(""), data["status"].as_str().unwrap_or("")));
        Ok(Notification { event_key, target })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn creds() -> Credentials {
        Credentials(
            [
                ("secret_key".to_owned(), "xnd_development_x".to_owned()),
                ("callback_token".to_owned(), "tok-123".to_owned()),
            ]
            .into(),
        )
    }

    fn headers(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Ok(value) = token.parse() {
            h.insert("x-callback-token", value);
        }
        h
    }

    #[test]
    fn request_bodies() {
        let now = datetime!(2026-12-13 10:00 UTC);
        let mut new = NewTransaction {
            reference: "OX-2",
            amount: 25_000,
            currency: "IDR",
            method: Method::Qris,
            channel: None,
            description: "Pro plan (1 month)",
            expires_at: now + time::Duration::hours(1),
            return_url: "https://biome.auth.example.test/pay/t",
            now,
        };
        let body = request_body(&new).unwrap_or_default();
        assert_eq!(
            (&body["channel_code"], &body["request_amount"], &body["type"], &body["reference_id"]),
            (&json!("QRIS"), &json!(25_000), &json!("PAY"), &json!("OX-2"))
        );
        assert_eq!(body["channel_properties"]["expires_at"], "2026-12-13T11:00:00Z");
        new.method = Method::VirtualAccount;
        new.channel = Some("bri");
        let body = request_body(&new).unwrap_or_default();
        assert_eq!(body["channel_code"], "BRI_VIRTUAL_ACCOUNT");
        assert_eq!(body["channel_properties"]["display_name"], "Pro plan 1 month");
        new.method = Method::Ewallet;
        new.channel = Some("ovo");
        let body = request_body(&new).unwrap_or_default();
        assert_eq!(body["channel_code"], "DANA");
        assert_eq!(body["channel_properties"]["success_return_url"], "https://biome.auth.example.test/pay/t");
        new.method = Method::Card;
        assert!(request_body(&new).is_err());
    }

    #[test]
    fn answers_are_read() {
        let va = json!({ "actions": [{ "type": "PRESENT_TO_CUSTOMER", "descriptor": "VIRTUAL_ACCOUNT_NUMBER", "value": "1234" }] });
        let i = instructions(&va, Method::VirtualAccount, "BNI_VIRTUAL_ACCOUNT");
        assert_eq!((i.bank.as_deref(), i.account_number.as_deref()), (Some("bni"), Some("1234")));
        let wallet = json!({ "actions": [{ "descriptor": "WEB_URL", "value": "https://w" }, { "descriptor": "DEEPLINK_URL", "value": "app://w" }] });
        let i = instructions(&wallet, Method::Ewallet, "DANA");
        assert_eq!(
            (i.redirect_url.as_deref(), i.deeplink_url.as_deref(), i.bank),
            (Some("https://w"), Some("app://w"), None)
        );
        assert_eq!(status(&json!({ "status": "SUCCEEDED" })), Some(RemoteStatus::Paid));
        assert_eq!(status(&json!({ "status": "ACCEPTING_PAYMENTS" })), Some(RemoteStatus::Pending));
        assert_eq!(status(&json!({ "status": "CANCELED" })), Some(RemoteStatus::Failed));
        assert_eq!(status(&json!({ "status": "EXPIRED" })), Some(RemoteStatus::Expired));
        assert_eq!(status(&json!({ "status": "?" })), None);
        let list = json!([{ "status": "SUCCEEDED", "amount": 1000 }, { "status": "FAILED", "amount": 5 }, { "status": "SUCCEEDED", "amount": 250.0 }]);
        assert_eq!(refunded(&list), 1250);
        assert_eq!(refunded(&json!({ "data": [{ "status": "SUCCEEDED", "amount": 7 }] })), 7);
        assert_eq!(refunded(&json!({})), 0);
        assert!(is_id("pr-90392f42-d98a-49ef-a7f3-abcezas123") && !is_id("a/b") && !is_id("") && !is_id("a?b=c"));
    }

    #[test]
    fn notifications_need_the_token() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let paid = json!({ "event": "payment.capture", "data": { "payment_id": "py-1", "payment_request_id": "pr-1", "status": "SUCCEEDED" } }).to_string();
        assert_eq!(
            Xendit.verify(&creds(), &headers("tok-123"), paid.as_bytes(), now),
            Ok(Notification {
                event_key: "payment.capture:py-1:SUCCEEDED".to_owned(),
                target: Target::ProviderRef("pr-1".to_owned())
            })
        );
        for bad in ["tok-124", "", "tok-1234", "TOK-123"] {
            assert_eq!(
                Xendit.verify(&creds(), &headers(bad), paid.as_bytes(), now),
                Err(NotificationError::Unverified)
            );
        }
        assert_eq!(
            Xendit.verify(&creds(), &HeaderMap::new(), paid.as_bytes(), now),
            Err(NotificationError::Unverified)
        );
        // No token configured: an empty header does not match it.
        assert_eq!(
            Xendit.verify(&Credentials::default(), &headers(""), paid.as_bytes(), now),
            Err(NotificationError::Unverified)
        );
        let refund = json!({ "event": "refund.succeeded", "data": { "refund_id": "rfd-1", "payment_id": "py-1", "status": "SUCCEEDED" } }).to_string();
        assert_eq!(
            Xendit.verify(&creds(), &headers("tok-123"), refund.as_bytes(), now).map(|n| n.target),
            Ok(Target::PaymentRef("py-1".to_owned()))
        );
        let other = json!({ "event": "payment_token.activation", "data": {} }).to_string();
        assert_eq!(
            Xendit.verify(&creds(), &headers("tok-123"), other.as_bytes(), now).map(|n| n.target),
            Ok(Target::None)
        );
        assert_eq!(Xendit.verify(&creds(), &headers("tok-123"), b"{", now), Err(NotificationError::Malformed));
        let nameless = json!({ "event": "payment.capture", "data": { "payment_request_id": "../x" } }).to_string();
        assert_eq!(
            Xendit.verify(&creds(), &headers("tok-123"), nameless.as_bytes(), now),
            Err(NotificationError::Malformed)
        );
    }
}
