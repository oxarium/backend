//! Google sign-in (auth.md "Sign-in methods", `[D 4]`): the OIDC code flow
//! with PKCE (S256) and a `nonce` against the workspace's own Google
//! client. The client secret is sealed in the control-plane database and
//! opened only to call the token endpoint; it is never logged.
//!
//! - `POST /signin/google` starts: state, nonce and verifier go into a
//!   cookie MAC'd and bound to the pre-session; the browser goes to
//!   Google's authorization endpoint.
//! - `GET /signin/google/callback` checks the state, redeems the code and
//!   validates the ID token: signature (RS256, Google's JWKS, cached),
//!   `iss`, `aud`, `exp`, `nonce`.
//! - A known Google identity signs in. An unknown email creates the user
//!   when sign-up is open. An email that already has an account is linked
//!   only after that account's password or an email code (`/signin/google/
//!   link…`); an unverified Google email never links.
//!
//! Google's endpoints come from its discovery document, under
//! `AUTH_GOOGLE_ISSUER` (default `https://accounts.google.com`; tests point
//! it at a stub), fetched through [`crate::outbound`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

use crate::crypto::{Aad, sha256};
use crate::outbound::{self, Request};
use crate::state::AppState;

/// Google's issuer.
pub const DEFAULT_ISSUER: &str = "https://accounts.google.com";
/// Discovery and keys are fetched again after this long.
const CACHE_TTL: Duration = Duration::from_secs(3600);
/// An unknown `kid` refreshes the keys at most this often.
const REFRESH_MIN: Duration = Duration::from_secs(60);
/// Clock skew allowed on `exp` and `iat`.
const SKEW_S: i64 = 60;
/// The state cookie lives this long (the user is at Google meanwhile).
pub const STATE_TTL_S: i64 = 600;
const ID_TOKEN_MAX: usize = 16 * 1024;

#[derive(Debug)]
pub enum GoogleError {
    /// Google could not be reached or answered something unusable.
    Unavailable(String),
    /// The ID token or the code was not accepted.
    Rejected(&'static str),
}

impl std::fmt::Display for GoogleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(why) => write!(f, "google unavailable: {why}"),
            Self::Rejected(why) => write!(f, "google sign-in rejected: {why}"),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Provider {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Clone, Debug, Deserialize)]
struct Jwk {
    #[serde(default)]
    kid: String,
    #[serde(default)]
    kty: String,
    #[serde(default)]
    n: String,
    #[serde(default)]
    e: String,
}

/// An RSA public key: modulus and exponent, big-endian.
type RsaKey = (Vec<u8>, Vec<u8>);

struct Entry {
    provider: Arc<Provider>,
    keys: Arc<HashMap<String, RsaKey>>,
    fetched: Instant,
}

/// Per issuer (one in production; tests run several stubs).
fn cache() -> &'static Mutex<HashMap<String, Arc<Entry>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<Entry>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached(issuer: &str) -> Option<Arc<Entry>> {
    cache().lock().ok()?.get(issuer).cloned()
}

fn unavailable(e: impl std::fmt::Display) -> GoogleError {
    GoogleError::Unavailable(e.to_string())
}

async fn fetch_json(state: &AppState, url: &str) -> Result<Value, GoogleError> {
    let response = outbound::fetch(state, Request::get(url)).await.map_err(unavailable)?;
    if !response.status.is_success() {
        return Err(unavailable(format_args!("{url} answered {}", response.status)));
    }
    response.json().ok_or_else(|| unavailable(format_args!("{url}: not JSON")))
}

async fn load(state: &AppState, issuer: &str) -> Result<Arc<Entry>, GoogleError> {
    let discovery =
        fetch_json(state, &format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'))).await?;
    let provider: Provider = serde_json::from_value(discovery).map_err(unavailable)?;
    if provider.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err(unavailable("the discovery document names another issuer"));
    }
    let jwks = fetch_json(state, &provider.jwks_uri).await?;
    let list: Vec<Jwk> =
        serde_json::from_value(jwks.get("keys").cloned().unwrap_or(Value::Null)).map_err(unavailable)?;
    let keys = list
        .into_iter()
        .filter(|k| k.kty == "RSA" && !k.kid.is_empty())
        .filter_map(|k| {
            let n = BASE64URL_NOPAD.decode(k.n.trim_end_matches('=').as_bytes()).ok()?;
            let e = BASE64URL_NOPAD.decode(k.e.trim_end_matches('=').as_bytes()).ok()?;
            Some((k.kid, (n, e)))
        })
        .take(32)
        .collect();
    let entry = Arc::new(Entry { provider: Arc::new(provider), keys: Arc::new(keys), fetched: Instant::now() });
    if let Ok(mut map) = cache().lock() {
        map.insert(issuer.to_owned(), entry.clone());
    }
    Ok(entry)
}

/// Discovery and keys of `issuer`, from the cache while fresh.
async fn entry(state: &AppState, issuer: &str) -> Result<Arc<Entry>, GoogleError> {
    match cached(issuer) {
        Some(e) if e.fetched.elapsed() < CACHE_TTL => Ok(e),
        _ => load(state, issuer).await,
    }
}

pub async fn provider(state: &AppState) -> Result<Arc<Provider>, GoogleError> {
    Ok(entry(state, issuer(state)).await?.provider.clone())
}

/// `AUTH_GOOGLE_ISSUER`, else Google.
pub fn issuer(state: &AppState) -> &str {
    state.config.auth.google_issuer.as_deref().unwrap_or(DEFAULT_ISSUER)
}

/// The workspace's client secret, opened from its seal.
pub fn client_secret(state: &AppState, tenant: &super::Tenant) -> Option<String> {
    let s = &tenant.settings;
    let (key_id, sealed) = (s.google_secret_key_id.as_ref()?, s.google_secret_sealed.as_ref()?);
    let aad = Aad::AuthSecret { workspace_id: tenant.workspace_id, name: "google_client_secret" };
    match state.keyring.open(key_id, sealed, aad) {
        Ok(bytes) => String::from_utf8(bytes).ok(),
        Err(err) => {
            tracing::error!(workspace = %tenant.workspace_id, error = %err, "google client secret cannot be opened");
            None
        }
    }
}

/// The S256 challenge of a PKCE verifier.
pub fn challenge(verifier: &str) -> String {
    BASE64URL_NOPAD.encode(&sha256(verifier.as_bytes()))
}

/// What the browser carries to Google and back (the state cookie).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pending {
    #[serde(rename = "s")]
    pub state: String,
    #[serde(rename = "n")]
    pub nonce: String,
    #[serde(rename = "v")]
    pub verifier: String,
    /// The sealed authorization flow, empty on the bare sign-in page.
    #[serde(rename = "f", default)]
    pub flow: String,
    #[serde(rename = "t")]
    pub issued_at: i64,
}

/// The person Google vouches for.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Person {
    #[serde(rename = "sub")]
    pub subject: String,
    #[serde(rename = "m")]
    pub email: String,
    #[serde(rename = "v")]
    pub email_verified: bool,
    #[serde(rename = "nm", default)]
    pub name: Option<String>,
    #[serde(rename = "p", default)]
    pub picture: Option<String>,
    /// The Google Workspace domain of the account (`hd`), if any.
    #[serde(rename = "hd", default)]
    pub hd: Option<String>,
    /// The sealed authorization flow.
    #[serde(rename = "f", default)]
    pub flow: String,
    #[serde(rename = "t")]
    pub issued_at: i64,
}

/// Redeems `code` and validates the ID token it brings.
pub async fn redeem(
    state: &AppState,
    client_id: &str,
    secret: &str,
    redirect_uri: &str,
    code: &str,
    pending: &Pending,
) -> Result<Person, GoogleError> {
    let issuer = issuer(state).to_owned();
    let entry = entry(state, &issuer).await?;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("client_id", client_id)
        .append_pair("client_secret", secret)
        .append_pair("code_verifier", &pending.verifier)
        .finish();
    let request = Request::post(&entry.provider.token_endpoint, "application/x-www-form-urlencoded", body)
        .header("accept", "application/json");
    let response = outbound::fetch(state, request).await.map_err(unavailable)?;
    if response.status.is_client_error() {
        return Err(GoogleError::Rejected("code"));
    }
    if !response.status.is_success() {
        return Err(unavailable(format_args!("token endpoint answered {}", response.status)));
    }
    let id_token = response
        .json()
        .and_then(|v| v.get("id_token").and_then(Value::as_str).map(str::to_owned))
        .ok_or(GoogleError::Rejected("no id_token"))?;
    let claims = verified_claims(state, &issuer, entry, &id_token).await?;
    person(&claims, &issuer, client_id, &pending.nonce, OffsetDateTime::now_utc().unix_timestamp())
}

/// The claims of a correctly signed ID token (keys refreshed once for an
/// unknown `kid`).
async fn verified_claims(state: &AppState, issuer: &str, entry: Arc<Entry>, token: &str) -> Result<Value, GoogleError> {
    if token.len() > ID_TOKEN_MAX {
        return Err(GoogleError::Rejected("id_token too large"));
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(GoogleError::Rejected("id_token shape"));
    };
    let decode = |s: &str| BASE64URL_NOPAD.decode(s.as_bytes()).map_err(|_| GoogleError::Rejected("id_token encoding"));
    let header: Value =
        serde_json::from_slice(&decode(header)?).map_err(|_| GoogleError::Rejected("id_token header"))?;
    if header.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(GoogleError::Rejected("id_token alg"));
    }
    let kid = header.get("kid").and_then(Value::as_str).unwrap_or("");
    let key = match entry.keys.get(kid) {
        Some(key) => key.clone(),
        None if entry.fetched.elapsed() >= REFRESH_MIN => {
            let fresh = load(state, issuer).await?;
            fresh.keys.get(kid).cloned().ok_or(GoogleError::Rejected("id_token kid"))?
        }
        None => return Err(GoogleError::Rejected("id_token kid")),
    };
    let signed = &token[..token.len() - signature.len() - 1];
    RsaPublicKeyComponents { n: &key.0, e: &key.1 }
        .verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &decode(signature)?)
        .map_err(|_| GoogleError::Rejected("id_token signature"))?;
    serde_json::from_slice(&decode(payload)?).map_err(|_| GoogleError::Rejected("id_token payload"))
}

/// Checks the claims of a signed ID token: `iss`, `aud` (and `azp` with
/// several audiences), `exp`, `iat`, `nonce`, and reads the person.
///
/// See [`authoritative`] for when its address counts as proven.
fn person(claims: &Value, issuer: &str, client_id: &str, nonce: &str, now: i64) -> Result<Person, GoogleError> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let iss = text("iss").unwrap_or("");
    // Google writes both forms of its issuer.
    let bare = issuer.trim_start_matches("https://");
    if iss != issuer && !(issuer == DEFAULT_ISSUER && iss == bare) {
        return Err(GoogleError::Rejected("iss"));
    }
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => aud == client_id,
        Some(Value::Array(list)) => {
            list.iter().any(|a| a.as_str() == Some(client_id)) && (list.len() == 1 || text("azp") == Some(client_id))
        }
        _ => false,
    };
    if !audience_ok {
        return Err(GoogleError::Rejected("aud"));
    }
    let number = |name: &str| claims.get(name).and_then(Value::as_i64);
    if number("exp").is_none_or(|exp| exp + SKEW_S <= now) {
        return Err(GoogleError::Rejected("exp"));
    }
    if number("iat").is_some_and(|iat| iat > now + SKEW_S) {
        return Err(GoogleError::Rejected("iat"));
    }
    let got = text("nonce").unwrap_or("");
    if nonce.is_empty() || got.len() != nonce.len() || !bool::from(got.as_bytes().ct_eq(nonce.as_bytes())) {
        return Err(GoogleError::Rejected("nonce"));
    }
    let subject = text("sub").filter(|s| (1..=255).contains(&s.len())).ok_or(GoogleError::Rejected("sub"))?;
    let email = text("email").and_then(super::web::email).ok_or(GoogleError::Rejected("email"))?;
    let email_verified = match claims.get("email_verified") {
        Some(Value::Bool(v)) => *v,
        Some(Value::String(v)) => v == "true",
        _ => false,
    };
    let short = |name: &str, max: usize| {
        text(name).map(str::trim).filter(|v| !v.is_empty() && v.len() <= max && !v.chars().any(char::is_control))
    };
    Ok(Person {
        subject: subject.to_owned(),
        email,
        email_verified,
        name: short("name", 200).map(str::to_owned),
        picture: short("picture", 2048).filter(|p| p.starts_with("https://")).map(str::to_owned),
        hd: short("hd", 253).map(str::to_ascii_lowercase),
        flow: String::new(),
        issued_at: now,
    })
}

/// Whether Google is authoritative for `email` (docs/auth-parity.md
/// section 5): it says the address is verified, and it is Google's own
/// (`gmail.com`, `googlemail.com`) or of the account's Workspace domain
/// (`hd`). Only then is Google proof of the address; otherwise a code
/// proves it first.
pub fn authoritative(email_verified: bool, hd: Option<&str>, email: &str) -> bool {
    let Some((_, domain)) = email.rsplit_once('@') else { return false };
    let domain = domain.to_ascii_lowercase();
    email_verified
        && (domain == "gmail.com"
            || domain == "googlemail.com"
            || hd.is_some_and(|hd| hd.eq_ignore_ascii_case(&domain)))
}

impl Person {
    /// [`authoritative`] for this person's claims.
    pub fn authoritative(&self) -> bool {
        authoritative(self.email_verified, self.hd.as_deref(), &self.email)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn google_is_authoritative_for_its_own_and_the_hd_domain_only() {
        use super::authoritative;
        assert!(authoritative(true, None, "ana@gmail.com"));
        assert!(authoritative(true, None, "ana@googlemail.com"));
        assert!(authoritative(true, Some("shop.example"), "ana@Shop.Example"));
        assert!(!authoritative(false, None, "ana@gmail.com"), "not verified");
        assert!(!authoritative(true, None, "ana@shop.example"), "no hd");
        assert!(!authoritative(true, Some("other.example"), "ana@shop.example"), "another hd");
    }

    use serde_json::json;

    use super::*;

    #[test]
    fn id_token_claims_are_checked() {
        let now = 1_800_000_000;
        let good = json!({
            "iss": "https://accounts.google.com", "aud": "cid", "exp": now + 300, "iat": now,
            "nonce": "n-1", "sub": "1234", "email": "Ana@Example.test", "email_verified": true, "name": "Ana",
        });
        let p = person(&good, DEFAULT_ISSUER, "cid", "n-1", now).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((p.subject.as_str(), p.email.as_str(), p.email_verified), ("1234", "ana@example.test", true));
        let mut bare = good.clone();
        bare["iss"] = json!("accounts.google.com");
        assert!(person(&bare, DEFAULT_ISSUER, "cid", "n-1", now).is_ok());
        assert!(person(&bare, "http://127.0.0.1:9", "cid", "n-1", now).is_err(), "a stub has one form");
        for (field, value) in [
            ("iss", json!("https://evil.example")),
            ("aud", json!("other")),
            ("aud", json!(["cid", "other"])),
            ("exp", json!(now - 120)),
            ("iat", json!(now + 600)),
            ("nonce", json!("n-2")),
            ("sub", json!("")),
            ("email", json!("not an email")),
        ] {
            let mut bad = good.clone();
            bad[field] = value.clone();
            assert!(person(&bad, DEFAULT_ISSUER, "cid", "n-1", now).is_err(), "{field}: {value}");
        }
        let mut azp = good.clone();
        azp["aud"] = json!(["cid", "other"]);
        azp["azp"] = json!("cid");
        assert!(person(&azp, DEFAULT_ISSUER, "cid", "n-1", now).is_ok());
        let mut unverified = good;
        unverified["email_verified"] = json!("false");
        assert!(
            !person(&unverified, DEFAULT_ISSUER, "cid", "n-1", now).unwrap_or_else(|e| panic!("{e}")).email_verified
        );
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
