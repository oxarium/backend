//! State the sign-in host keeps in the browser instead of in a table:
//!
//! - the **flow**: the validated authorization request (client, redirect
//!   URI, PKCE challenge, `state`, `nonce`, scopes …), carried through the
//!   pages as a parameter and protected by a MAC;
//! - the **pre-session** cookie `__Host-oxa_pre`: a random value that ties
//!   form posts (CSRF token = MAC of it) and email codes (they work only in
//!   the browser that asked for them) to one browser;
//! - the **SSO session** cookie `__Host-oxa_sso` (auth.md "Hosts"): an
//!   opaque token whose SHA-256 is the row key in `auth_private.sessions`;
//! - the **verified-email ticket** between a code and "set a password".
//!
//! Every MAC uses the instance's runtime key (an instance secret sealed with
//! `ENCRYPTION_KEY`) and is bound to the workspace and to its purpose, so a
//! value of one workspace or purpose is worthless in another.

use data_encoding::BASE64URL_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use http::HeaderValue;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::{Aad, random_array, sha256};
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::state::AppState;

pub const PRE_COOKIE: &str = "__Host-oxa_pre";
pub const SSO_COOKIE: &str = "__Host-oxa_sso";
/// The browser's device cookie (auth.md "Email": "new device"); opaque,
/// stored hashed per user.
pub const DEVICE_COOKIE: &str = "__Host-oxa_dev";
/// Browsers cap a cookie's life at 400 days.
pub const DEVICE_MAX_AGE: i64 = 400 * 86_400;
/// The state of a Google sign-in while the user is at Google.
pub const GOOGLE_COOKIE: &str = "__Host-oxa_g";
/// A flow older than this starts over at the app.
pub const FLOW_TTL_S: i64 = 3600;
/// Between a verified code and the new password.
pub const TICKET_TTL_S: i64 = 900;
/// The pre-session cookie lives a day.
const PRE_MAX_AGE: i64 = 86_400;
/// The SSO session: 30 days, sliding (auth.md "Tokens").
pub const SSO_MAX_AGE: i64 = 30 * 86_400;
/// Largest encoded flow accepted.
pub const FLOW_MAX: usize = 4096;
const MAC_LEN: usize = 16;
const RUNTIME_KEY: &str = "auth_runtime_key";

/// The instance's runtime key, created on first use.
pub async fn runtime_key(state: &AppState) -> AppResult<[u8; 32]> {
    state
        .enduser
        .runtime_key
        .get_or_try_init(|| async {
            let aad = || Aad::InstanceSecret { name: RUNTIME_KEY };
            if repo::registry::secret(&state.db, RUNTIME_KEY).await?.is_none() {
                let sealed = state.keyring.seal(&random_array::<32>()?, aad())?;
                repo::registry::init_secret(&state.db, RUNTIME_KEY, &sealed).await?;
            }
            let (key_id, blob) = repo::registry::secret(&state.db, RUNTIME_KEY)
                .await?
                .ok_or_else(|| AppError::internal("the auth runtime key vanished"))?;
            <[u8; 32]>::try_from(state.keyring.open(&key_id, &blob, aad())?.as_slice()).map_err(AppError::internal)
        })
        .await
        .copied()
}

/// The MACs of one workspace.
#[derive(Clone)]
pub struct Macs {
    key: [u8; 32],
    workspace_id: Uuid,
}

impl Macs {
    pub fn new(key: [u8; 32], workspace_id: Uuid) -> Self {
        Self { key, workspace_id }
    }

    pub(super) fn mac(&self, purpose: &[u8], parts: &[&[u8]]) -> [u8; MAC_LEN] {
        let mut out = [0u8; MAC_LEN];
        out.copy_from_slice(&self.full_mac(purpose, parts)[..MAC_LEN]);
        out
    }

    fn full_mac(&self, purpose: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut out = [0u8; 32];
        // HMAC accepts keys of any length.
        if let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key) {
            mac.update(purpose);
            mac.update(self.workspace_id.as_bytes());
            for part in parts {
                mac.update(&(part.len() as u64).to_be_bytes());
                mac.update(part);
            }
            out.copy_from_slice(&mac.finalize().into_bytes());
        }
        out
    }

    /// The hash of a kept ban (docs/auth-parity.md "A ban outlives what its
    /// user deletes"), hex: of the project (`None`: the workspace's ban)
    /// and the address in lower case, under the instance's key, which is
    /// not in the Workspace DB, with a purpose of its own, so that no other
    /// MAC of the runtime is one.
    pub fn kept_ban(&self, project: Option<Uuid>, address: &str) -> String {
        let project = project.map(|p| p.into_bytes().to_vec()).unwrap_or_default();
        let address = address.trim().to_lowercase();
        data_encoding::HEXLOWER.encode(&self.full_mac(b"kept_ban", &[&project, address.as_bytes()]))
    }

    /// What a refresh token of another server is found by in `project` ([`super::moved`]), hex: a MAC of `known`, the
    /// SHA-256 of a random one or the session that a signed one names. The first has 60 bits only, too few for a hash
    /// that anybody can compute.
    pub fn moved_token(&self, project: Uuid, known: &[u8]) -> String {
        data_encoding::HEXLOWER.encode(&self.full_mac(b"moved_token", &[project.as_bytes(), known]))
    }

    /// The id that a session of another server gets in `project` where another project of the workspace has its own: a
    /// source may be imported into two.
    pub fn moved_session(&self, project: Uuid, session: Uuid) -> Uuid {
        let mac = self.full_mac(b"moved_session", &[project.as_bytes(), session.as_bytes()]);
        let mut id = [0; 16];
        id.copy_from_slice(&mac[..16]);
        uuid::Builder::from_random_bytes(id).into_uuid()
    }

    /// `payload.mac`, both base64url.
    fn seal(&self, purpose: &[u8], bound: &[u8], payload: &[u8]) -> String {
        let mut out = BASE64URL_NOPAD.encode(payload);
        out.push('.');
        out.push_str(&BASE64URL_NOPAD.encode(&self.mac(purpose, &[bound, payload])));
        out
    }

    fn open(&self, purpose: &[u8], bound: &[u8], value: &str) -> Option<Vec<u8>> {
        if value.len() > FLOW_MAX {
            return None;
        }
        let (payload, mac) = value.split_once('.')?;
        let payload = BASE64URL_NOPAD.decode(payload.as_bytes()).ok()?;
        let mac = BASE64URL_NOPAD.decode(mac.as_bytes()).ok()?;
        let expected = self.mac(purpose, &[bound, &payload]);
        bool::from(expected.ct_eq(mac.as_slice())).then_some(payload)
    }

    /// The CSRF token of a pre-session.
    pub fn csrf(&self, pre: &str) -> String {
        BASE64URL_NOPAD.encode(&self.mac(b"csrf/v1/", &[pre.as_bytes()]))
    }

    pub fn csrf_valid(&self, pre: &str, token: &str) -> bool {
        let expected = self.csrf(pre);
        expected.len() == token.len() && bool::from(expected.as_bytes().ct_eq(token.as_bytes()))
    }

    /// HMAC of a one-time email code, bound to its row (a leaked table does
    /// not give the 6 digits away to a dictionary).
    pub fn code_hash(&self, code_id: Uuid, code: &str) -> [u8; MAC_LEN] {
        self.mac(b"email-code/v1/", &[code_id.as_bytes(), code.as_bytes()])
    }

    pub fn flow(&self, flow: &Flow) -> String {
        let payload = serde_json::to_vec(flow).unwrap_or_default();
        self.seal(b"flow/v1/", b"", &payload)
    }

    /// A flow of this workspace that has not expired.
    pub fn open_flow(&self, value: &str, now: OffsetDateTime) -> Option<Flow> {
        let flow: Flow = serde_json::from_slice(&self.open(b"flow/v1/", b"", value)?).ok()?;
        (now.unix_timestamp() - flow.issued_at < FLOW_TTL_S).then_some(flow)
    }

    /// Any JSON value MAC'd for `purpose` and bound to the pre-session
    /// (expiry is the caller's: put a time in the value).
    pub fn seal_json<V: Serialize>(&self, purpose: &[u8], pre: &str, value: &V) -> String {
        self.seal(purpose, pre.as_bytes(), &serde_json::to_vec(value).unwrap_or_default())
    }

    pub fn open_json<V: serde::de::DeserializeOwned>(&self, purpose: &[u8], pre: &str, value: &str) -> Option<V> {
        serde_json::from_slice(&self.open(purpose, pre.as_bytes(), value)?).ok()
    }

    pub fn ticket(&self, pre: &str, ticket: &Ticket) -> String {
        let payload = serde_json::to_vec(ticket).unwrap_or_default();
        self.seal(b"verified/v1/", pre.as_bytes(), &payload)
    }

    pub fn open_ticket(&self, pre: &str, value: &str, now: OffsetDateTime) -> Option<Ticket> {
        let ticket: Ticket = serde_json::from_slice(&self.open(b"verified/v1/", pre.as_bytes(), value)?).ok()?;
        (now.unix_timestamp() - ticket.issued_at < TICKET_TTL_S).then_some(ticket)
    }
}

/// A validated authorization request.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Flow {
    #[serde(rename = "c")]
    pub client_id: String,
    #[serde(rename = "r")]
    pub redirect_uri: String,
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(rename = "n", default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(rename = "pk")]
    pub code_challenge: String,
    /// Space-separated, normalised.
    #[serde(rename = "sc")]
    pub scope: String,
    /// `production` or `preview`: the environment of the redirect URI.
    #[serde(rename = "e")]
    pub env: String,
    /// The issuer that answers this flow: the project's, of that environment.
    #[serde(rename = "i")]
    pub issuer: String,
    /// The preview at whose address the code is redeemed.
    #[serde(rename = "p", default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<Uuid>,
    /// `prompt=login` or `max_age` asked for a fresh sign-in.
    #[serde(rename = "f", default)]
    pub fresh: bool,
    #[serde(rename = "lh", default, skip_serializing_if = "Option::is_none")]
    pub login_hint: Option<String>,
    #[serde(rename = "l", default, skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    #[serde(rename = "t")]
    pub issued_at: i64,
}

impl Flow {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope.split(' ').any(|s| s == scope)
    }
}

/// What the browser proved with an email code.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ticket {
    #[serde(rename = "m")]
    pub email: String,
    /// `signup` or `reset`.
    #[serde(rename = "i")]
    pub intent: String,
    #[serde(rename = "t")]
    pub issued_at: i64,
}

/// 256 random bits, base64url (43 characters).
pub fn new_token() -> AppResult<String> {
    Ok(BASE64URL_NOPAD.encode(&random_array::<32>()?))
}

/// Whether `value` has the shape of [`new_token`].
pub fn is_token(value: &str) -> bool {
    value.len() == 43 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// SHA-256 of a token, hex (how tables store and look up tokens).
pub fn token_hash(value: &str) -> String {
    data_encoding::HEXLOWER.encode(&sha256(value.as_bytes()))
}

/// [`token_hash`] of a refresh token or an authorization code, bound to the
/// preview environment it is made for: it is known at that one's address
/// only. Production's are bound to none.
pub fn bound_hash(preview: Option<Uuid>, value: &str) -> String {
    match preview {
        Some(environment) => token_hash(&format!("preview:{environment}:{value}")),
        None => token_hash(value),
    }
}

fn cookie(name: &str, value: &str, max_age: i64) -> Option<HeaderValue> {
    // Host-only, every path, never to scripts; the runtime is always behind
    // the HTTP router's TLS, so `Secure` (and the `__Host-` prefix) hold.
    HeaderValue::from_str(&format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}")).ok()
}

pub fn pre_cookie(value: &str) -> Option<HeaderValue> {
    cookie(PRE_COOKIE, value, PRE_MAX_AGE)
}

pub fn sso_cookie(value: &str) -> Option<HeaderValue> {
    cookie(SSO_COOKIE, value, SSO_MAX_AGE)
}

pub fn device_cookie(value: &str) -> Option<HeaderValue> {
    cookie(DEVICE_COOKIE, value, DEVICE_MAX_AGE)
}

pub fn google_cookie(value: &str, max_age: i64) -> Option<HeaderValue> {
    cookie(GOOGLE_COOKIE, value, max_age)
}

pub fn clear_sso_cookie() -> Option<HeaderValue> {
    cookie(SSO_COOKIE, "", 0)
}

/// A cookie of the request, when it has the shape of our tokens.
pub fn token_cookie(headers: &http::HeaderMap, name: &str) -> Option<String> {
    crate::http::extract::session_cookie(headers, name).filter(|v| is_token(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow() -> Flow {
        Flow {
            client_id: "abcdefghij".into(),
            redirect_uri: "https://app.example.test/auth/callback".into(),
            state: Some("xyz".into()),
            nonce: None,
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            scope: "openid email".into(),
            env: "production".into(),
            issuer: "https://abcdefghij.apps.example.test/auth/v1".into(),
            preview: None,
            fresh: false,
            login_hint: None,
            locale: None,
            issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        }
    }

    #[test]
    fn flows_are_bound_to_the_workspace_and_expire() {
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let macs = Macs::new([7; 32], a);
        let sealed = macs.flow(&flow());
        let now = OffsetDateTime::now_utc();
        assert_eq!(macs.open_flow(&sealed, now), Some(flow()));
        assert_eq!(Macs::new([7; 32], b).open_flow(&sealed, now), None, "another workspace");
        assert_eq!(Macs::new([8; 32], a).open_flow(&sealed, now), None, "another key");
        let (payload, mac) = sealed.split_once('.').unwrap_or_default();
        let mut tampered = flow();
        tampered.redirect_uri = "https://evil.example/cb".into();
        let forged = format!("{}.{mac}", BASE64URL_NOPAD.encode(&serde_json::to_vec(&tampered).unwrap_or_default()));
        assert_eq!(macs.open_flow(&forged, now), None);
        assert_eq!(macs.open_flow(&format!("{payload}."), now), None);
        assert_eq!(macs.open_flow(&sealed, now + time::Duration::seconds(FLOW_TTL_S)), None, "expired");
        // One that began at `/authorize`, before 0.2.0: nobody would redeem its code.
        let mut old = serde_json::to_value(flow()).unwrap_or_default();
        let named = old.as_object_mut().and_then(|flow| flow.remove("i"));
        assert!(named.is_some());
        let old = macs.seal(b"flow/v1/", b"", &serde_json::to_vec(&old).unwrap_or_default());
        assert_eq!(macs.open_flow(&old, now), None, "without its issuer");
    }

    #[test]
    fn csrf_tokens_and_tickets_are_bound_to_the_pre_session() {
        let macs = Macs::new([1; 32], Uuid::now_v7());
        let token = macs.csrf("pre-a");
        assert!(macs.csrf_valid("pre-a", &token));
        assert!(!macs.csrf_valid("pre-b", &token));
        assert!(!macs.csrf_valid("pre-a", ""));
        let now = OffsetDateTime::now_utc();
        let ticket =
            Ticket { email: "ana@example.test".into(), intent: "reset".into(), issued_at: now.unix_timestamp() };
        let sealed = macs.ticket("pre-a", &ticket);
        assert_eq!(macs.open_ticket("pre-a", &sealed, now), Some(ticket));
        assert_eq!(macs.open_ticket("pre-b", &sealed, now), None);
        assert_ne!(macs.code_hash(Uuid::nil(), "123456"), macs.code_hash(Uuid::max(), "123456"));
    }

    #[test]
    fn tokens() {
        let Ok(token) = new_token() else { panic!("token") };
        assert!(is_token(&token));
        assert!(!is_token("short"));
        assert!(!is_token(&format!("{}=", &token[..42])));
        assert_eq!(token_hash("x").len(), 64);
    }
}
