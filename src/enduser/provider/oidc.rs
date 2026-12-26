//! OpenID Connect: an issuer's discovery document and keys (cached an hour;
//! an unknown `kid` refetches at most once a minute), and the checks of an
//! ID token: a signature from the allow-list (`RS256`, `ES256`, `EdDSA`;
//! never `none` or HMAC), `iss` exact, `aud`, `exp` and `iat` within 60 s,
//! `nonce` in constant time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use ring::signature::{ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use ring::signature::{UnparsedPublicKey, VerificationAlgorithm};
use serde::Deserialize;
use serde_json::Value;
use subtle::ConstantTimeEq;

use super::{Error, fetch_json};
use crate::enduser::keys::Header;
use crate::state::AppState;

/// Discovery and keys are fetched again after this long.
const CACHE_TTL: Duration = Duration::from_secs(3600);
/// An unknown `kid` refreshes the keys at most this often.
const REFRESH_MIN: Duration = Duration::from_secs(60);
/// Clock skew allowed on `exp` and `iat`.
pub const SKEW_S: i64 = 60;
const ID_TOKEN_MAX: usize = 16 * 1024;
/// Keys kept of one issuer.
const KEYS_MAX: usize = 32;
/// Issuers kept in the cache; the oldest goes first.
const ISSUERS_MAX: usize = 256;
/// The longest address in a discovery document.
const URL_MAX: usize = 2048;
/// The longest key, with its name: an RSA key of 8192 bits has 1366 characters.
const KEY_MAX: usize = 4096;
/// Microsoft's multi-tenant issuer names the tenant of each token.
const TENANT_TEMPLATE: &str = "{tenantid}";

#[derive(Clone, Debug, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

impl Discovery {
    fn addresses(&self) -> [&str; 4] {
        [&self.issuer, &self.authorization_endpoint, &self.token_endpoint, &self.jwks_uri]
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Jwk {
    kid: String,
    kty: String,
    crv: String,
    n: String,
    e: String,
    x: String,
    y: String,
    #[serde(rename = "use")]
    usage: Option<String>,
}

/// A public key of an issuer, by its kind: each verifies one algorithm.
enum Key {
    /// Modulus and exponent, big-endian.
    Rsa(Vec<u8>, Vec<u8>),
    /// An uncompressed P-256 point.
    P256(Vec<u8>),
    Ed25519(Vec<u8>),
}

fn base64url(s: &str) -> Option<Vec<u8>> {
    BASE64URL_NOPAD.decode(s.trim_end_matches('=').as_bytes()).ok()
}

impl Key {
    fn of(jwk: &Jwk) -> Option<Self> {
        if jwk.kid.is_empty() || jwk.usage.as_deref().is_some_and(|u| u != "sig") {
            return None;
        }
        if jwk.kid.len() + jwk.n.len() + jwk.e.len() > KEY_MAX {
            return None;
        }
        match (jwk.kty.as_str(), jwk.crv.as_str()) {
            ("RSA", _) => Some(Self::Rsa(base64url(&jwk.n)?, base64url(&jwk.e)?)),
            ("EC", "P-256") => {
                let (x, y) = (base64url(&jwk.x)?, base64url(&jwk.y)?);
                if x.len() != 32 || y.len() != 32 {
                    return None;
                }
                let mut point = Vec::with_capacity(65);
                point.push(4);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                Some(Self::P256(point))
            }
            ("OKP", "Ed25519") => base64url(&jwk.x).filter(|x| x.len() == 32).map(Self::Ed25519),
            _ => None,
        }
    }

    /// Whether `signature` over `signed` is this key's with `alg`; an
    /// algorithm that is not this key's is never accepted.
    fn verifies(&self, alg: &str, signed: &[u8], signature: &[u8]) -> bool {
        let unparsed = |algorithm: &'static dyn VerificationAlgorithm, key: &[u8]| {
            UnparsedPublicKey::new(algorithm, key).verify(signed, signature).is_ok()
        };
        match (self, alg) {
            (Self::Rsa(n, e), "RS256") => {
                RsaPublicKeyComponents { n, e }.verify(&RSA_PKCS1_2048_8192_SHA256, signed, signature).is_ok()
            }
            (Self::P256(point), "ES256") => unparsed(&ECDSA_P256_SHA256_FIXED, point),
            (Self::Ed25519(key), "EdDSA") => unparsed(&ED25519, key),
            _ => false,
        }
    }
}

pub struct Entry {
    pub discovery: Discovery,
    keys: HashMap<String, Key>,
    fetched: Instant,
}

/// Per issuer.
fn cache() -> &'static Mutex<HashMap<String, Arc<Entry>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<Entry>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached(issuer: &str) -> Option<Arc<Entry>> {
    cache().lock().ok()?.get(issuer).cloned()
}

/// Whether the discovery document's issuer is the one asked for: exactly,
/// or Microsoft's multi-tenant template under the same origin.
fn same_issuer(asked: &str, named: &str) -> bool {
    let (asked, named) = (asked.trim_end_matches('/'), named.trim_end_matches('/'));
    asked == named || (named.contains(TENANT_TEMPLATE) && origin(asked) == origin(named))
}

fn origin(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split('/').next().unwrap_or("");
    &url[..url.len() - rest.len() + host.len()]
}

async fn load(state: &AppState, issuer: &str) -> Result<Arc<Entry>, Error> {
    let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
    let discovery: Discovery = serde_json::from_value(fetch_json(state, &url).await?).map_err(Error::unavailable)?;
    if !same_issuer(issuer, &discovery.issuer) {
        return Err(Error::unavailable("the discovery document names another issuer"));
    }
    if discovery.addresses().iter().any(|url| url.len() > URL_MAX) {
        return Err(Error::unavailable("an address in the discovery document is too long"));
    }
    let mut jwks = fetch_json(state, &discovery.jwks_uri).await?;
    let list = jwks.get_mut("keys").map(Value::take).unwrap_or(Value::Null);
    let list: Vec<Jwk> = serde_json::from_value(list).map_err(Error::unavailable)?;
    let keys = list.iter().filter_map(|jwk| Some((jwk.kid.clone(), Key::of(jwk)?))).take(KEYS_MAX).collect();
    let entry = Arc::new(Entry { discovery, keys, fetched: Instant::now() });
    if let Ok(mut map) = cache().lock() {
        if map.len() >= ISSUERS_MAX
            && let Some(oldest) = map.iter().min_by_key(|(_, e)| e.fetched).map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(issuer.to_owned(), entry.clone());
    }
    Ok(entry)
}

/// Discovery and keys of `issuer`, from the cache while fresh.
pub async fn entry(state: &AppState, issuer: &str) -> Result<Arc<Entry>, Error> {
    match cached(issuer) {
        Some(e) if e.fetched.elapsed() < CACHE_TTL => Ok(e),
        _ => load(state, issuer).await,
    }
}

/// The claims of a correctly signed ID token (keys refreshed once for an
/// unknown `kid`).
pub async fn verified_claims(state: &AppState, issuer: &str, entry: Arc<Entry>, token: &str) -> Result<Value, Error> {
    if token.len() > ID_TOKEN_MAX {
        return Err(Error::Rejected("id_token too large"));
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Rejected("id_token shape"));
    };
    let decode = |s: &str| BASE64URL_NOPAD.decode(s.as_bytes()).map_err(|_| Error::Rejected("id_token encoding"));
    let header: Header = serde_json::from_slice(&decode(header)?).map_err(|_| Error::Rejected("id_token header"))?;
    let (alg, kid) = (header.alg.as_str(), header.kid.as_str());
    if !matches!(alg, "RS256" | "ES256" | "EdDSA") {
        return Err(Error::Rejected("id_token alg"));
    }
    let signed = &token[..token.len() - signature.len() - 1];
    let signature = decode(signature)?;
    let verified = match entry.keys.get(kid) {
        Some(key) => key.verifies(alg, signed.as_bytes(), &signature),
        None if entry.fetched.elapsed() >= REFRESH_MIN => {
            let fresh = load(state, issuer).await?;
            fresh.keys.get(kid).ok_or(Error::Rejected("id_token kid"))?.verifies(alg, signed.as_bytes(), &signature)
        }
        None => return Err(Error::Rejected("id_token kid")),
    };
    if !verified {
        return Err(Error::Rejected("id_token signature"));
    }
    serde_json::from_slice(&decode(payload)?).map_err(|_| Error::Rejected("id_token payload"))
}

/// What an ID token's claims are checked against.
pub struct Expected<'a> {
    /// The discovery document's issuer (Microsoft's may hold `{tenantid}`).
    pub issuer: &'a str,
    /// Another form of the issuer the provider writes (Google: without
    /// `https://`).
    pub also: Option<&'a str>,
    pub client_id: &'a str,
    /// Other audiences taken by this call only: an app's own client ids
    /// (`signInWithIdToken`); none at our callback, where `aud` is always
    /// our own client.
    pub extra: &'a [String],
    /// The nonce the token must carry; `None` when the caller checks it
    /// (`signInWithIdToken`, whose nonce the app chose).
    pub nonce: Option<&'a str>,
}

/// Checks the claims of a signed ID token: `iss`, `aud` (and `azp` with
/// several audiences), `exp`, `iat`, `nonce`.
pub fn check(claims: &Value, expected: &Expected<'_>, now: i64) -> Result<(), Error> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    let iss = text("iss").unwrap_or("");
    let issuer = expected.issuer.trim_end_matches('/');
    let issuer_ok = if issuer.contains(TENANT_TEMPLATE) {
        // The token's own tenant, put into the template.
        text("tid")
            .filter(|tid| (1..=64).contains(&tid.len()) && tid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            .is_some_and(|tid| iss == issuer.replace(TENANT_TEMPLATE, tid))
    } else {
        iss.trim_end_matches('/') == issuer || expected.also.is_some_and(|also| iss == also)
    };
    if !issuer_ok {
        return Err(Error::Rejected("iss"));
    }
    let audience_ok = |client_id: &str| match claims.get("aud") {
        Some(Value::String(aud)) => aud == client_id,
        Some(Value::Array(list)) => {
            list.iter().any(|a| a.as_str() == Some(client_id)) && (list.len() == 1 || text("azp") == Some(client_id))
        }
        _ => false,
    };
    if !std::iter::once(expected.client_id).chain(expected.extra.iter().map(String::as_str)).any(audience_ok) {
        return Err(Error::Rejected("aud"));
    }
    let number = |name: &str| claims.get(name).and_then(Value::as_i64);
    if number("exp").is_none_or(|exp| exp + SKEW_S <= now) {
        return Err(Error::Rejected("exp"));
    }
    if number("iat").is_some_and(|iat| iat > now + SKEW_S) {
        return Err(Error::Rejected("iat"));
    }
    if let Some(nonce) = expected.nonce {
        let got = text("nonce").unwrap_or("");
        if nonce.is_empty() || got.len() != nonce.len() || !bool::from(got.as_bytes().ct_eq(nonce.as_bytes())) {
            return Err(Error::Rejected("nonce"));
        }
    }
    Ok(())
}

/// Whether `access_token` is the one the signed `token` was issued with:
/// its `at_hash` is the left half of the access token's hash under the
/// algorithm's digest (SHA-256 for `RS256` and `ES256`, SHA-512 for
/// `EdDSA`). `false` without `at_hash`: the caller decides what that means.
pub fn at_hash_fits(token: &str, claims: &Value, access_token: &str) -> bool {
    let Some(at_hash) = claims.get("at_hash").and_then(Value::as_str) else { return false };
    let header = token
        .split('.')
        .next()
        .and_then(|h| BASE64URL_NOPAD.decode(h.as_bytes()).ok())
        .and_then(|h| serde_json::from_slice::<Value>(&h).ok());
    let digest = match header.as_ref().and_then(|h| h.get("alg")).and_then(Value::as_str) {
        Some("RS256" | "ES256") => ring::digest::digest(&ring::digest::SHA256, access_token.as_bytes()),
        Some("EdDSA") => ring::digest::digest(&ring::digest::SHA512, access_token.as_bytes()),
        _ => return false,
    };
    let half = &digest.as_ref()[..digest.as_ref().len() / 2];
    let expected = BASE64URL_NOPAD.encode(half);
    expected.len() == at_hash.len() && bool::from(expected.as_bytes().ct_eq(at_hash.as_bytes()))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn expected<'a>(issuer: &'a str) -> Expected<'a> {
        Expected { issuer, also: None, client_id: "cid", extra: &[], nonce: Some("n-1") }
    }

    #[test]
    fn id_token_claims_are_checked() {
        let now = 1_800_000_000;
        let good = json!({ "iss": "https://id.example", "aud": "cid", "exp": now + 300, "iat": now, "nonce": "n-1" });
        assert!(check(&good, &expected("https://id.example"), now).is_ok());
        assert!(check(&good, &expected("https://id.example/"), now).is_ok());
        for (field, value) in [
            ("iss", json!("https://evil.example")),
            ("aud", json!("other")),
            ("aud", json!(["cid", "other"])),
            ("exp", json!(now - 120)),
            ("iat", json!(now + 600)),
            ("nonce", json!("n-2")),
        ] {
            let mut bad = good.clone();
            bad[field] = value.clone();
            assert!(check(&bad, &expected("https://id.example"), now).is_err(), "{field}: {value}");
        }
        let mut azp = good.clone();
        azp["aud"] = json!(["cid", "other"]);
        azp["azp"] = json!("cid");
        assert!(check(&azp, &expected("https://id.example"), now).is_ok());
        let bare = Expected { also: Some("id.example"), ..expected("https://id.example") };
        let mut short = good;
        short["iss"] = json!("id.example");
        assert!(check(&short, &bare, now).is_ok());
        assert!(check(&short, &expected("https://id.example"), now).is_err(), "one form only");
    }

    #[test]
    fn an_apps_own_client_ids_count_only_where_they_are_given() {
        let now = 1_800_000_000;
        let ios = vec!["ios-cid".to_owned()];
        let token = json!({ "iss": "https://id.example", "aud": "ios-cid", "exp": now + 300, "iat": now });
        assert!(check(&token, &expected("https://id.example"), now).is_err(), "our callback: our client only");
        let app = Expected { extra: &ios, nonce: None, ..expected("https://id.example") };
        assert!(check(&token, &app, now).is_ok());
        let mut two = token.clone();
        two["aud"] = json!(["ios-cid", "other"]);
        assert!(check(&two, &app, now).is_err(), "several audiences need azp");
        two["azp"] = json!("ios-cid");
        assert!(check(&two, &app, now).is_ok());
        let mut other = token;
        other["aud"] = json!("android-cid");
        assert!(check(&other, &app, now).is_err());
    }

    #[test]
    fn a_multi_tenant_issuer_takes_the_token_s_own_tenant() {
        let now = 1_800_000_000;
        let template = "https://login.microsoftonline.com/{tenantid}/v2.0";
        let (exp, nonce) = (now + 300, "n-1");
        let token = |iss: &str, tid: &str| {
            let mut claims = json!({ "aud": "cid", "exp": exp, "iat": now, "nonce": nonce });
            claims["iss"] = json!(iss);
            claims["tid"] = json!(tid);
            claims
        };
        let t = "9188040d-6c67-4c5b-b112-36a304b66dad";
        let iss = format!("https://login.microsoftonline.com/{t}/v2.0");
        assert!(check(&token(&iss, t), &expected(template), now).is_ok());
        assert!(check(&token(&iss, "another-tenant"), &expected(template), now).is_err());
        assert!(check(&token(template, "{tenantid}"), &expected(template), now).is_err());
        assert!(same_issuer("https://login.microsoftonline.com/common/v2.0", template));
        assert!(!same_issuer("https://evil.example/common/v2.0", template));
        assert!(!same_issuer("https://id.example", "https://other.example"));
    }

    #[test]
    fn a_key_verifies_its_own_algorithm_only() {
        use ring::rand::SystemRandom;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
        let rng = SystemRandom::new();
        let Ok(pkcs8) = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng) else { panic!("p256") };
        let Ok(pair) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng) else {
            panic!("p256 pair")
        };
        let point = pair.public_key().as_ref().to_vec();
        let jwk = Jwk {
            kid: "k1".into(),
            kty: "EC".into(),
            crv: "P-256".into(),
            x: BASE64URL_NOPAD.encode(&point[1..33]),
            y: BASE64URL_NOPAD.encode(&point[33..]),
            ..Jwk::default()
        };
        let Some(key) = Key::of(&jwk) else { panic!("an EC key") };
        let Ok(signature) = pair.sign(&rng, b"signed") else { panic!("sign") };
        assert!(key.verifies("ES256", b"signed", signature.as_ref()));
        assert!(!key.verifies("RS256", b"signed", signature.as_ref()), "another algorithm");
        assert!(!key.verifies("ES256", b"other", signature.as_ref()));
        let Ok(pkcs8) = Ed25519KeyPair::generate_pkcs8(&rng) else { panic!("ed25519") };
        let Ok(ed) = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()) else { panic!("ed25519 pair") };
        let jwk = Jwk {
            kid: "k2".into(),
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: BASE64URL_NOPAD.encode(ed.public_key().as_ref()),
            ..Jwk::default()
        };
        let Some(key) = Key::of(&jwk) else { panic!("an OKP key") };
        assert!(key.verifies("EdDSA", b"signed", ed.sign(b"signed").as_ref()));
        assert!(!key.verifies("ES256", b"signed", ed.sign(b"signed").as_ref()));
        let encryption = Jwk { usage: Some("enc".into()), ..jwk };
        assert!(Key::of(&encryption).is_none(), "an encryption key never verifies");
    }

    #[test]
    fn a_key_of_an_unusual_length_is_not_kept() {
        let rsa = |kid: usize, n: usize| Jwk {
            kid: "k".repeat(kid),
            kty: "RSA".to_owned(),
            n: "A".repeat(n),
            e: "AQAB".to_owned(),
            ..Jwk::default()
        };
        assert!(Key::of(&rsa(64, 1_366)).is_some(), "8192 bits");
        assert!(Key::of(&rsa(64, 8_192)).is_none());
        assert!(Key::of(&rsa(8_192, 1_366)).is_none());
    }
}
