//! Payment providers behind one trait (billing.md "Payment connections").
//!
//! An adapter turns our request into the provider's API call and the
//! provider's answers into [`Transaction`], [`RemoteState`] and
//! [`Notification`]. It never decides that a payment is paid from a
//! notification alone: a verified notification only names the transaction,
//! [`Provider::lookup`] with the connection's credentials is the truth.
//!
//! Amounts are integer minor units of the payment's currency as the
//! platform counts them (IDR: whole rupiah). What a provider wants instead
//! is the adapter's business.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use http::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

use crate::billing::model::{Method, Mode, ProviderKind};
use crate::outbound::{self, FetchError};
use crate::state::AppState;

pub mod midtrans;
pub mod stripe;
pub mod xendit;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A connection's sealed credentials, by the names of the contract
/// (`server_key`; `secret_key`, `callback_token`; `api_key`,
/// `webhook_secret`). Never logged: `Debug` prints the names only.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Credentials(pub BTreeMap<String, String>);

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl Credentials {
    pub fn get(&self, name: &str) -> &str {
        self.0.get(name).map_or("", String::as_str)
    }
}

/// What every call needs: where the provider is and who we are to it.
pub struct Ctx<'a> {
    pub state: &'a AppState,
    pub mode: Mode,
    pub credentials: &'a Credentials,
}

#[derive(Debug)]
pub enum ProviderError {
    /// The provider refused the credentials.
    Auth(String),
    /// The provider refused the request (its message, shortened).
    Rejected(String),
    /// No answer, or one we do not understand: try again later.
    Unavailable(String),
}

impl ProviderError {
    pub fn message(&self) -> &str {
        match self {
            Self::Auth(m) | Self::Rejected(m) | Self::Unavailable(m) => m,
        }
    }
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl From<FetchError> for ProviderError {
    fn from(err: FetchError) -> Self {
        Self::Unavailable(match err {
            FetchError::Timeout => "the provider did not answer in time".to_owned(),
            FetchError::Blocked | FetchError::Url(_) => "the provider's address is not allowed".to_owned(),
            _ => "the provider could not be reached".to_owned(),
        })
    }
}

/// A payment to open at the provider.
#[derive(Clone, Debug)]
pub struct NewTransaction<'a> {
    /// Our payment reference: unique for ever, `[A-Za-z0-9-]`, ≤ 40 bytes.
    pub reference: &'a str,
    pub amount: i64,
    pub currency: &'a str,
    pub method: Method,
    /// The bank of a virtual account (`bca`, `bni`, `bri`, `permata`) or
    /// the wallet (`gopay`, `ovo`, `dana`, `shopeepay`); the adapter's
    /// first when absent or unknown to it.
    pub channel: Option<&'a str>,
    /// One line the payer sees at the provider.
    pub description: &'a str,
    pub expires_at: OffsetDateTime,
    /// Where the provider sends the payer back (our checkout page).
    pub return_url: &'a str,
    pub now: OffsetDateTime,
}

/// What the payer needs. Stored with the payment and shown on our page.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instructions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_string: Option<String>,
    /// An image of the QR at the provider, when it gives no string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bank: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_number: Option<String>,
    /// Whose account a manual transfer goes to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_holder: Option<String>,
    /// The provider's page (cards, wallets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deeplink_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    /// The id [`Provider::lookup`] takes.
    pub provider_ref: String,
    pub instructions: Instructions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteStatus {
    Pending,
    Paid,
    Failed,
    Expired,
}

/// The provider's answer about one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteState {
    pub status: RemoteStatus,
    /// What was paid, in our units (compared with the payment's amount).
    pub amount: Option<i64>,
    /// Refunded so far, in total.
    pub refunded: i64,
    /// The id refund notifications carry, when it is not `provider_ref`.
    pub payment_ref: Option<String>,
    /// The transaction's currency, when the provider's record has one.
    pub currency: Option<String>,
    /// Our reference as the provider's record carries it, when it does.
    pub reference: Option<String>,
}

/// What `find` looks for: our transaction, not merely one with our
/// reference. References are unique only within one Workspace DB, and a
/// merchant account can serve several workspaces (billing.md
/// "Reconciliation").
#[derive(Clone, Copy, Debug)]
pub struct Wanted<'a> {
    pub reference: &'a str,
    pub amount: i64,
    pub currency: &'a str,
    /// When the payment was created: the provider's transaction is newer.
    pub not_before: OffsetDateTime,
    /// The method chosen: how the payer's instructions are read.
    pub method: Option<Method>,
}

/// What `find` found: the transaction and the payer's instructions as the
/// provider's record gives them (billing.md "Reconciliation").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub provider_ref: String,
    pub instructions: Instructions,
}

impl Wanted<'_> {
    /// A candidate is ours only with our amount and currency, created no
    /// earlier than the payment (a minute of clock skew allowed). A
    /// candidate missing any of these is not ours.
    pub fn matches(&self, amount: Option<i64>, currency: Option<&str>, created: Option<OffsetDateTime>) -> bool {
        amount == Some(self.amount)
            && currency.is_some_and(|c| c.eq_ignore_ascii_case(self.currency))
            && created.is_some_and(|at| at >= self.not_before - time::Duration::minutes(1))
    }
}

/// A verified notification: which transaction to look up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    /// Stored once per connection (deduplication), ≤ 300 bytes.
    pub event_key: String,
    pub target: Target,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// Our reference.
    Reference(String),
    /// `provider_ref` of the payment.
    ProviderRef(String),
    /// `provider_payment_ref` of the payment (refunds).
    PaymentRef(String),
    /// Verified, about nothing we track (answered 200, nothing done).
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationError {
    /// Signature or token missing or wrong: `401`, nothing stored.
    Unverified,
    /// Verified but unreadable: `400`.
    Malformed,
}

pub trait Provider: Send + Sync {
    fn kind(&self) -> ProviderKind;

    /// The credential names this provider needs (validation of `PUT`).
    fn required_credentials(&self) -> &'static [&'static str];

    /// One harmless call that proves the credentials (BL-01).
    fn check<'a>(&'a self, ctx: &'a Ctx<'a>) -> BoxFuture<'a, Result<(), ProviderError>>;

    fn create<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        new: &'a NewTransaction<'a>,
    ) -> BoxFuture<'a, Result<Transaction, ProviderError>>;

    /// `reference`: ours; `provider_ref`: what `create` returned.
    fn lookup<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        reference: &'a str,
        provider_ref: &'a str,
    ) -> BoxFuture<'a, Result<RemoteState, ProviderError>>;

    /// The `provider_ref` of the transaction `create` opened for
    /// `wanted`, found at the provider when it was not stored (billing.md
    /// "Reconciliation"). Only candidates `wanted.matches`. `Ok(None)`: the
    /// provider has no such transaction.
    fn find<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        wanted: &'a Wanted<'a>,
    ) -> BoxFuture<'a, Result<Option<Found>, ProviderError>>;

    /// Checks a notification's signature or token (constant time) and
    /// reads which transaction it is about. No network, no state.
    fn verify(
        &self,
        credentials: &Credentials,
        headers: &HeaderMap,
        body: &[u8],
        now: OffsetDateTime,
    ) -> Result<Notification, NotificationError>;
}

pub fn provider(kind: ProviderKind) -> Option<&'static dyn Provider> {
    match kind {
        ProviderKind::Midtrans => Some(&midtrans::Midtrans),
        ProviderKind::Xendit => Some(&xendit::Xendit),
        ProviderKind::Stripe => Some(&stripe::Stripe),
        ProviderKind::Manual => None,
    }
}

// ------------------------------------------------------------- shared

const TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// The provider's base URL: the instance's stand-in for `test`, never for
/// `live` (config: `BILLING_*_URL`).
pub(crate) fn base<'a>(mode: Mode, stand_in: Option<&'a str>, test: &'a str, live: &'a str) -> &'a str {
    match mode {
        Mode::Live => live,
        Mode::Test => stand_in.unwrap_or(test),
    }
}

pub(crate) fn basic(user: &str) -> String {
    format!("Basic {}", data_encoding::BASE64.encode(format!("{user}:").as_bytes()))
}

/// A provider's own words, safe to store and show: one line, ≤ 200 chars.
pub(crate) fn brief(text: &str) -> String {
    let line: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(200).collect();
    line.trim().to_owned()
}

pub(crate) struct Reply {
    pub status: u16,
    pub json: Value,
}

/// One request; the answer's JSON (Null when it is not JSON).
pub(crate) async fn call(state: &AppState, request: outbound::Request<'_>) -> Result<Reply, ProviderError> {
    let mut request = request.header("accept", "application/json");
    request.timeout = TIMEOUT;
    request.max_bytes = 256 * 1024;
    let response = outbound::fetch(state, request).await?;
    let status = response.status.as_u16();
    if status >= 500 {
        return Err(ProviderError::Unavailable(format!("the provider answered {status}")));
    }
    Ok(Reply { status, json: response.json().unwrap_or(Value::Null) })
}

/// A decimal amount as providers write it (`"44000.00"`, `10000`, `10000.5`)
/// in whole units; `None` for anything else or a fraction that is not zero.
pub(crate) fn whole_amount(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => {
            n.as_i64().or_else(|| n.as_f64().filter(|f| f.fract() == 0.0 && f.abs() < 9e15).map(|f| f as i64))
        }
        Value::String(s) => {
            let (whole, fraction) = s.split_once('.').unwrap_or((s, ""));
            (fraction.bytes().all(|b| b == b'0') && !whole.is_empty()).then(|| whole.parse().ok()).flatten()
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn amounts_and_helpers() {
        assert_eq!(whole_amount(&json!("44000.00")), Some(44000));
        assert_eq!(whole_amount(&json!("44000")), Some(44000));
        assert_eq!(whole_amount(&json!(10000)), Some(10000));
        assert_eq!(whole_amount(&json!(10000.0)), Some(10000));
        assert_eq!(whole_amount(&json!(10000.5)), None);
        assert_eq!(whole_amount(&json!("10.50")), None);
        assert_eq!(whole_amount(&json!("")), None);
        assert_eq!(whole_amount(&json!(null)), None);
        assert_eq!(basic("key"), "Basic a2V5Og==");
        assert_eq!(base(Mode::Live, Some("http://sim"), "t", "l"), "l");
        assert_eq!(base(Mode::Test, Some("http://sim"), "t", "l"), "http://sim");
        assert_eq!(base(Mode::Test, None, "t", "l"), "t");
        assert!(ct_eq(b"abc", b"abc") && !ct_eq(b"abc", b"abd") && !ct_eq(b"abc", b"ab"));
        let creds = Credentials([("server_key".to_owned(), "SB-secret".to_owned())].into());
        assert!(!format!("{creds:?}").contains("SB-secret"));
        assert_eq!(brief("a\nb"), "a b");
    }
}
