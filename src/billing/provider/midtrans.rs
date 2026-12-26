//! Midtrans Core API: `POST /v2/charge`, `GET /v2/{order_id}/status`,
//! notifications signed with `signature_key`
//! (https://docs.midtrans.com/).

use http::HeaderMap;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use time::{OffsetDateTime, UtcOffset};

use super::{
    BoxFuture, Credentials, Ctx, Found, Instructions, NewTransaction, Notification, NotificationError, Provider,
    ProviderError, RemoteState, RemoteStatus, Target, Transaction, Wanted, base, basic, brief, call, ct_eq,
    whole_amount,
};
use crate::billing::model::{Method, ProviderKind};
use crate::outbound::Request;

pub struct Midtrans;

/// What is read of a notice, as it stands there. Its signature is one of its fields, so it is read before anybody knows
/// who sent it: nothing is made of the rest.
#[derive(Deserialize)]
struct Notice<'a> {
    #[serde(borrow, default)]
    order_id: Option<&'a RawValue>,
    #[serde(borrow, default)]
    status_code: Option<&'a RawValue>,
    #[serde(borrow, default)]
    gross_amount: Option<&'a RawValue>,
    #[serde(borrow, default)]
    signature_key: Option<&'a RawValue>,
    #[serde(borrow, default)]
    transaction_status: Option<&'a RawValue>,
    #[serde(borrow, default)]
    refund_amount: Option<&'a RawValue>,
    #[serde(borrow, default)]
    refunds: Option<&'a RawValue>,
}

/// A text of a notice; empty when there is something else, or nothing.
fn text(field: Option<&RawValue>) -> String {
    field.and_then(|field| serde_json::from_str(field.get()).ok()).unwrap_or_default()
}

const TEST: &str = "https://api.sandbox.midtrans.com";
const LIVE: &str = "https://api.midtrans.com";
pub const BANKS: [&str; 4] = ["bca", "bni", "bri", "permata"];

fn url(ctx: &Ctx<'_>, path: &str) -> String {
    format!("{}{path}", base(ctx.mode, ctx.state.config.billing.midtrans_url.as_deref(), TEST, LIVE))
}

fn message(json: &Value, status: u16) -> String {
    let text = json["status_message"].as_str().or_else(|| json["message"].as_str()).unwrap_or("");
    if text.is_empty() { format!("Midtrans answered {status}") } else { brief(text) }
}

/// Midtrans answers 200/201 over HTTP and puts the real status in the body.
fn status_code(json: &Value, http: u16) -> u16 {
    json["status_code"].as_str().and_then(|s| s.parse().ok()).unwrap_or(http)
}

/// `transaction_time`: `YYYY-MM-DD HH:MM:SS`, Jakarta time (UTC+7).
fn transaction_time(text: &str) -> Option<OffsetDateTime> {
    let format = time::format_description::parse_borrowed::<2>("[year]-[month]-[day] [hour]:[minute]:[second]").ok()?;
    let at = time::PrimitiveDateTime::parse(text, &format).ok()?;
    Some(at.assume_offset(UtcOffset::from_hms(7, 0, 0).ok()?))
}

/// `YYYY-MM-DD HH:MM:SS +0700`.
fn order_time(now: OffsetDateTime) -> String {
    let wib = now.to_offset(UtcOffset::from_hms(7, 0, 0).unwrap_or(UtcOffset::UTC));
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} +0700",
        wib.year(),
        u8::from(wib.month()),
        wib.day(),
        wib.hour(),
        wib.minute(),
        wib.second()
    )
}

fn charge_body(new: &NewTransaction<'_>) -> Result<Value, ProviderError> {
    let minutes = ((new.expires_at - new.now).whole_seconds().max(60) + 59) / 60;
    let mut body = json!({
        "transaction_details": { "order_id": new.reference, "gross_amount": new.amount },
        "custom_expiry": { "order_time": order_time(new.now), "expiry_duration": minutes, "unit": "minute" },
    });
    match new.method {
        Method::Qris => {
            body["payment_type"] = json!("qris");
            body["qris"] = json!({ "acquirer": "gopay" });
        }
        Method::VirtualAccount => {
            let bank = new.channel.filter(|c| BANKS.contains(c)).unwrap_or(BANKS[0]);
            if bank == "permata" {
                body["payment_type"] = json!("permata");
            } else {
                body["payment_type"] = json!("bank_transfer");
                body["bank_transfer"] = json!({ "bank": bank });
            }
        }
        Method::Ewallet => {
            body["payment_type"] = json!("gopay");
            body["gopay"] = json!({ "enable_callback": true, "callback_url": new.return_url });
        }
        Method::Card | Method::ManualTransfer => {
            return Err(ProviderError::Rejected("Midtrans does not serve this method here".to_owned()));
        }
    }
    Ok(body)
}

fn action<'a>(json: &'a Value, name: &str) -> Option<&'a str> {
    json["actions"].as_array()?.iter().find(|a| a["name"] == name)?["url"].as_str()
}

fn instructions(json: &Value, method: Method) -> Instructions {
    let text = |v: &Value| v.as_str().map(str::to_owned);
    match method {
        Method::Qris => Instructions {
            qr_string: text(&json["qr_string"]),
            qr_url: action(json, "generate-qr-code").map(str::to_owned),
            ..Default::default()
        },
        Method::VirtualAccount => match text(&json["permata_va_number"]) {
            Some(number) => {
                Instructions { bank: Some("permata".to_owned()), account_number: Some(number), ..Default::default() }
            }
            None => Instructions {
                bank: text(&json["va_numbers"][0]["bank"]),
                account_number: text(&json["va_numbers"][0]["va_number"]),
                ..Default::default()
            },
        },
        _ => Instructions {
            qr_url: action(json, "generate-qr-code").map(str::to_owned),
            deeplink_url: action(json, "deeplink-redirect").map(str::to_owned),
            ..Default::default()
        },
    }
}

fn remote_state(json: &Value) -> Option<RemoteState> {
    let status = match json["transaction_status"].as_str()? {
        // A captured card under fraud review is not money yet.
        "settlement" | "capture" if json["fraud_status"].as_str().is_none_or(|f| f == "accept") => RemoteStatus::Paid,
        // Refunded money was paid first: the refund is told by `refunded`.
        "refund" | "partial_refund" => RemoteStatus::Paid,
        "settlement" | "capture" | "pending" | "authorize" => RemoteStatus::Pending,
        "deny" | "cancel" | "failure" => RemoteStatus::Failed,
        "expire" => RemoteStatus::Expired,
        _ => return None,
    };
    let amount = whole_amount(&json["gross_amount"]);
    let refunded = match json["transaction_status"].as_str() {
        Some("refund") => whole_amount(&json["refund_amount"]).or(amount).unwrap_or(0),
        _ => whole_amount(&json["refund_amount"]).unwrap_or(0),
    };
    let text = |name: &str| json[name].as_str().map(str::to_owned);
    Some(RemoteState {
        status,
        amount,
        refunded,
        payment_ref: None,
        currency: text("currency"),
        reference: text("order_id"),
    })
}

impl Provider for Midtrans {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Midtrans
    }

    fn required_credentials(&self) -> &'static [&'static str] {
        &["server_key"]
    }

    /// No dedicated endpoint: the status of an order that cannot exist is
    /// `404` with a good key and `401` with a bad one.
    fn check<'a>(&'a self, ctx: &'a Ctx<'a>) -> BoxFuture<'a, Result<(), ProviderError>> {
        Box::pin(async move {
            let url = url(ctx, "/v2/oxarium-connection-check/status");
            let reply =
                call(ctx.state, Request::get(&url).header("authorization", basic(ctx.credentials.get("server_key"))))
                    .await?;
            match status_code(&reply.json, reply.status) {
                404 | 200 | 201 => Ok(()),
                401 | 403 => Err(ProviderError::Auth(message(&reply.json, reply.status))),
                other => Err(ProviderError::Unavailable(message(&reply.json, other))),
            }
        })
    }

    fn create<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        new: &'a NewTransaction<'a>,
    ) -> BoxFuture<'a, Result<Transaction, ProviderError>> {
        Box::pin(async move {
            let body = charge_body(new)?;
            let url = url(ctx, "/v2/charge");
            let request = Request::post(&url, "application/json", body.to_string())
                .header("authorization", basic(ctx.credentials.get("server_key")))
                // A retry of ours within Midtrans's window gets the first answer.
                .header("idempotency-key", new.reference.to_owned());
            let reply = call(ctx.state, request).await?;
            match status_code(&reply.json, reply.status) {
                200 | 201 => {}
                401 | 403 => return Err(ProviderError::Auth(message(&reply.json, reply.status))),
                other => return Err(ProviderError::Rejected(message(&reply.json, other))),
            }
            let instructions = instructions(&reply.json, new.method);
            if instructions == Instructions::default() {
                return Err(ProviderError::Unavailable("Midtrans answered without payment instructions".to_owned()));
            }
            Ok(Transaction { provider_ref: new.reference.to_owned(), instructions })
        })
    }

    fn lookup<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        reference: &'a str,
        _provider_ref: &'a str,
    ) -> BoxFuture<'a, Result<RemoteState, ProviderError>> {
        Box::pin(async move {
            let url = url(ctx, &format!("/v2/{reference}/status"));
            let reply =
                call(ctx.state, Request::get(&url).header("authorization", basic(ctx.credentials.get("server_key"))))
                    .await?;
            match status_code(&reply.json, reply.status) {
                401 | 403 => Err(ProviderError::Auth(message(&reply.json, reply.status))),
                // Never charged (our request did not arrive): still ours to expire.
                404 => Ok(RemoteState {
                    status: RemoteStatus::Pending,
                    amount: None,
                    refunded: 0,
                    payment_ref: None,
                    currency: None,
                    reference: None,
                }),
                _ => remote_state(&reply.json)
                    .ok_or_else(|| ProviderError::Unavailable("Midtrans answered with an unknown status".to_owned())),
            }
        })
    }

    /// The order id is our reference: the transaction exists unless the
    /// status answers 404, and is ours only if `Wanted::matches` (another
    /// workspace on the same merchant account may own the order id).
    fn find<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        wanted: &'a Wanted<'a>,
    ) -> BoxFuture<'a, Result<Option<Found>, ProviderError>> {
        Box::pin(async move {
            let reference = wanted.reference;
            let url = url(ctx, &format!("/v2/{reference}/status"));
            let reply =
                call(ctx.state, Request::get(&url).header("authorization", basic(ctx.credentials.get("server_key"))))
                    .await?;
            match status_code(&reply.json, reply.status) {
                401 | 403 => Err(ProviderError::Auth(message(&reply.json, reply.status))),
                404 => Ok(None),
                200..=299 => {
                    let json = &reply.json;
                    let created = json["transaction_time"].as_str().and_then(transaction_time);
                    let ours = json["order_id"] == reference
                        && wanted.matches(whole_amount(&json["gross_amount"]), json["currency"].as_str(), created);
                    Ok(ours.then(|| Found {
                        provider_ref: reference.to_owned(),
                        instructions: wanted.method.map(|m| instructions(json, m)).unwrap_or_default(),
                    }))
                }
                _ => Err(ProviderError::Unavailable(message(&reply.json, reply.status))),
            }
        })
    }

    /// `signature_key = SHA512(order_id + status_code + gross_amount + ServerKey)`,
    /// the values as written in the body.
    fn verify(
        &self,
        credentials: &Credentials,
        _headers: &HeaderMap,
        body: &[u8],
        _now: OffsetDateTime,
    ) -> Result<Notification, NotificationError> {
        let notice: Notice<'_> = serde_json::from_slice(body).map_err(|_| NotificationError::Unverified)?;
        let order_id = text(notice.order_id);
        let server_key = credentials.get("server_key");
        if server_key.is_empty() {
            return Err(NotificationError::Unverified);
        }
        let mut hasher = Sha512::new();
        for part in [order_id.as_str(), &text(notice.status_code), &text(notice.gross_amount), server_key] {
            hasher.update(part.as_bytes());
        }
        let expected = hasher.finalize();
        let given = data_encoding::HEXLOWER_PERMISSIVE
            .decode(text(notice.signature_key).as_bytes())
            .map_err(|_| NotificationError::Unverified)?;
        if !ct_eq(&expected, &given) {
            return Err(NotificationError::Unverified);
        }
        if order_id.is_empty() {
            return Err(NotificationError::Malformed);
        }
        // No event id: order + status + what tells two refund notices apart.
        let event_key = brief(&format!(
            "{order_id}:{}:{}:{}",
            text(notice.transaction_status),
            text(notice.refund_amount),
            // Entries without a size: their number is all there is.
            notice
                .refunds
                .and_then(|list| serde_json::from_str::<Vec<IgnoredAny>>(list.get()).ok())
                .map_or(0, |l| l.len())
        ));
        Ok(Notification { event_key, target: Target::Reference(order_id) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn creds() -> Credentials {
        Credentials([("server_key".to_owned(), "SB-Mid-server-test".to_owned())].into())
    }

    fn signed(order: &str, code: &str, amount: &str, key: &str) -> String {
        let mut h = Sha512::new();
        h.update(format!("{order}{code}{amount}{key}").as_bytes());
        data_encoding::HEXLOWER.encode(&h.finalize())
    }

    #[test]
    fn charge_bodies() {
        let now = datetime!(2026-12-13 18:30:05 UTC);
        let mut new = NewTransaction {
            reference: "OX-1",
            amount: 150_000,
            currency: "IDR",
            method: Method::Qris,
            channel: None,
            description: "Pro",
            expires_at: now + time::Duration::minutes(30),
            return_url: "https://kopi.auth.example.test/pay/t",
            now,
        };
        let body = charge_body(&new).unwrap_or_default();
        assert_eq!(body["payment_type"], "qris");
        assert_eq!(body["transaction_details"], json!({ "order_id": "OX-1", "gross_amount": 150_000 }));
        assert_eq!(
            body["custom_expiry"],
            json!({ "order_time": "2026-12-14 01:30:05 +0700", "expiry_duration": 30, "unit": "minute" })
        );
        new.method = Method::VirtualAccount;
        new.channel = Some("bni");
        assert_eq!(charge_body(&new).unwrap_or_default()["bank_transfer"], json!({ "bank": "bni" }));
        new.channel = Some("permata");
        assert_eq!(charge_body(&new).unwrap_or_default()["payment_type"], "permata");
        new.channel = Some("nope");
        assert_eq!(charge_body(&new).unwrap_or_default()["bank_transfer"], json!({ "bank": "bca" }));
        new.method = Method::Card;
        assert!(charge_body(&new).is_err());
    }

    #[test]
    fn answers_are_read() {
        let va = json!({ "status_code": "201", "va_numbers": [{ "bank": "bca", "va_number": "812785002530231" }] });
        let i = instructions(&va, Method::VirtualAccount);
        assert_eq!((i.bank.as_deref(), i.account_number.as_deref()), (Some("bca"), Some("812785002530231")));
        let permata = json!({ "permata_va_number": "8562000087926752" });
        assert_eq!(instructions(&permata, Method::VirtualAccount).bank.as_deref(), Some("permata"));
        let qris = json!({ "qr_string": "000201", "actions": [{ "name": "generate-qr-code", "url": "https://q" }] });
        let i = instructions(&qris, Method::Qris);
        assert_eq!((i.qr_string.as_deref(), i.qr_url.as_deref()), (Some("000201"), Some("https://q")));

        let state = |v: Value| remote_state(&v).map(|s| (s.status, s.amount, s.refunded));
        assert_eq!(
            state(json!({ "transaction_status": "settlement", "gross_amount": "44000.00" })),
            Some((RemoteStatus::Paid, Some(44000), 0))
        );
        assert_eq!(
            state(json!({ "transaction_status": "capture", "fraud_status": "challenge", "gross_amount": "1.00" })),
            Some((RemoteStatus::Pending, Some(1), 0))
        );
        assert_eq!(
            state(
                json!({ "transaction_status": "partial_refund", "gross_amount": "100.00", "refund_amount": "40.00" })
            ),
            Some((RemoteStatus::Paid, Some(100), 40))
        );
        assert_eq!(
            state(json!({ "transaction_status": "refund", "gross_amount": "100.00" })),
            Some((RemoteStatus::Paid, Some(100), 100))
        );
        assert_eq!(state(json!({ "transaction_status": "expire" })), Some((RemoteStatus::Expired, None, 0)));
        assert_eq!(state(json!({ "transaction_status": "deny" })), Some((RemoteStatus::Failed, None, 0)));
        assert_eq!(state(json!({ "transaction_status": "???" })), None);
    }

    #[test]
    fn notifications_need_the_signature() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let body = |sig: &str| {
            json!({ "order_id": "OX-1", "status_code": "200", "gross_amount": "150000.00",
                    "transaction_status": "settlement", "signature_key": sig })
            .to_string()
        };
        let good = signed("OX-1", "200", "150000.00", "SB-Mid-server-test");
        let n = Midtrans.verify(&creds(), &HeaderMap::new(), body(&good).as_bytes(), now);
        assert_eq!(
            n,
            Ok(Notification {
                event_key: "OX-1:settlement::0".to_owned(),
                target: Target::Reference("OX-1".to_owned())
            })
        );
        // Upper-case hex is the same signature.
        assert!(Midtrans.verify(&creds(), &HeaderMap::new(), body(&good.to_uppercase()).as_bytes(), now).is_ok());
        for bad in [
            signed("OX-1", "200", "150000.00", "other-key"),
            signed("OX-2", "200", "150000.00", "SB-Mid-server-test"),
            String::new(),
            "zz".to_owned(),
        ] {
            assert_eq!(
                Midtrans.verify(&creds(), &HeaderMap::new(), body(&bad).as_bytes(), now),
                Err(NotificationError::Unverified)
            );
        }
        assert_eq!(Midtrans.verify(&creds(), &HeaderMap::new(), b"not json", now), Err(NotificationError::Unverified));
        // A connection without a key verifies nothing.
        let empty_sig = signed("OX-1", "200", "150000.00", "");
        assert_eq!(
            Midtrans.verify(&Credentials::default(), &HeaderMap::new(), body(&empty_sig).as_bytes(), now),
            Err(NotificationError::Unverified)
        );
    }
}
