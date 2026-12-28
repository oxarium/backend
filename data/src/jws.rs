//! The check of a project's access token (compact JWS, ES256), in a file of its own so that the
//! backend can include the same code by path: nothing here but `ring`, `data-encoding`, `serde` and
//! `serde_json` (with `raw_value`).
//!
//! **The key decides the algorithm, never the token's header.** The key is found by the `kid` among
//! one project's keys only, and it is checked only as a P-256 key: a token that names another `alg`
//! is refused before any key is looked at, so a public key can never serve as an HMAC secret.

use std::borrow::Cow;

use data_encoding::BASE64URL_NOPAD;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;

/// The longest token looked at.
pub const MAX_JWT_LEN: usize = 8192;

/// The claims of a verified token: those that are looked at, and the payload itself. Nothing is built of the
/// others, which a user can fill (`user_metadata`): as values they would take many times their text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Claims {
    /// The payload as it was signed, a JSON object: what SQL reads.
    pub json: String,
    pub iss: Option<String>,
    pub aud: Option<String>,
    pub sub: Option<String>,
    pub session_id: Option<String>,
    pub exp: Option<i64>,
    pub iat: Option<i64>,
}

#[derive(Deserialize)]
struct Header<'a> {
    #[serde(borrow)]
    alg: Cow<'a, str>,
    #[serde(borrow)]
    kid: Cow<'a, str>,
}

/// The claims that are looked at, each as its text; one that is there twice refuses the token.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Read<'a> {
    #[serde(borrow)]
    iss: Option<&'a RawValue>,
    #[serde(borrow)]
    aud: Option<&'a RawValue>,
    #[serde(borrow)]
    sub: Option<&'a RawValue>,
    #[serde(borrow)]
    session_id: Option<&'a RawValue>,
    #[serde(borrow)]
    exp: Option<&'a RawValue>,
    #[serde(borrow)]
    iat: Option<&'a RawValue>,
}

impl Claims {
    /// From a payload; `None` when it is no JSON object. A claim of another type than it should have counts
    /// as one that is not there.
    pub fn read(json: String) -> Option<Self> {
        fn as_type<T: DeserializeOwned>(claim: Option<&RawValue>) -> Option<T> {
            serde_json::from_str(claim?.get()).ok()
        }
        let read: Read<'_> = object(&json)?;
        let claims = Self {
            json: String::new(),
            iss: as_type(read.iss),
            aud: as_type(read.aud),
            sub: as_type(read.sub),
            session_id: as_type(read.session_id),
            exp: as_type(read.exp),
            iat: as_type(read.iat),
        };
        Some(Self { json, ..claims })
    }
}

/// A JSON object's fields. An array is none: it would be read as the list of them.
fn object<'a, T: Deserialize<'a>>(json: &'a str) -> Option<T> {
    json.trim_start().starts_with('{').then(|| serde_json::from_str(json).ok()).flatten()
}

/// A P-256 public key from a JWK's `x` and `y` (base64url): the uncompressed point.
pub fn p256_point(x: &str, y: &str) -> Option<Vec<u8>> {
    let x = BASE64URL_NOPAD.decode(x.as_bytes()).ok()?;
    let y = BASE64URL_NOPAD.decode(y.as_bytes()).ok()?;
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut point = Vec::with_capacity(65);
    point.push(4);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    Some(point)
}

/// Checks a compact JWS: `alg` ES256, the `kid` found by `key`, the signature valid. Returns the
/// claims; `iss`, `aud` and `exp` are the caller's to check ([`claims_valid`]).
pub fn verify<'k>(token: &str, key: impl FnOnce(&str) -> Option<&'k [u8]>) -> Option<Claims> {
    if token.len() > MAX_JWT_LEN {
        return None;
    }
    let (signed, signature) = token.rsplit_once('.')?;
    let (header, payload) = signed.split_once('.')?;
    let header = String::from_utf8(BASE64URL_NOPAD.decode(header.as_bytes()).ok()?).ok()?;
    let header: Header<'_> = object(&header)?;
    if header.alg != "ES256" {
        return None;
    }
    let point = key(&header.kid)?;
    let signature = BASE64URL_NOPAD.decode(signature.as_bytes()).ok()?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point).verify(signed.as_bytes(), &signature).ok()?;
    Claims::read(String::from_utf8(BASE64URL_NOPAD.decode(payload.as_bytes()).ok()?).ok()?)
}

/// The claims of a token that [`verify`] has taken, as they were written.
pub fn payload(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    String::from_utf8(BASE64URL_NOPAD.decode(payload.as_bytes()).ok()?).ok()
}

/// `iss`, `aud` and `exp` of verified claims, at `now` (Unix seconds).
pub fn claims_valid(claims: &Claims, issuer: &str, audience: Option<&str>, now: i64, check_exp: bool) -> bool {
    if claims.iss.as_deref() != Some(issuer) {
        return false;
    }
    if audience.is_some_and(|aud| claims.aud.as_deref() != Some(aud)) {
        return false;
    }
    !check_exp || claims.exp.is_some_and(|exp| exp > now)
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use data_encoding::BASE64URL_NOPAD;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::{Value, json};

    use super::{Claims, claims_valid, p256_point, verify};

    /// A key pair and a signer for tests: `(public point, sign(header, claims))`.
    pub(crate) fn key() -> (Vec<u8>, impl Fn(&Value, &Value) -> String) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let public = pair.public_key().as_ref().to_vec();
        let sign = move |header: &Value, claims: &Value| {
            let signed = format!(
                "{}.{}",
                BASE64URL_NOPAD.encode(header.to_string().as_bytes()),
                BASE64URL_NOPAD.encode(claims.to_string().as_bytes())
            );
            let sig = pair.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
            format!("{signed}.{}", BASE64URL_NOPAD.encode(sig.as_ref()))
        };
        (public, sign)
    }

    #[test]
    fn es256_by_kid_and_nothing_else() {
        let (public, sign) = key();
        let header = json!({"alg": "ES256", "kid": "k1"});
        let claims = json!({"iss": "https://p.example/auth/v1", "aud": "authenticated", "exp": 2000, "sub": "u"});
        let token = sign(&header, &claims);
        let lookup = |kid: &str| (kid == "k1").then_some(public.as_slice());
        let read = verify(&token, lookup).unwrap();
        assert_eq!(read.json, claims.to_string(), "as it was signed");
        assert_eq!((read.sub.as_deref(), read.exp, read.iat), (Some("u"), Some(2000), None));
        let claims_of = read;
        assert!(verify(&token, |_| None).is_none(), "an unknown kid");
        let hs = sign(&json!({"alg": "HS256", "kid": "k1"}), &claims);
        assert!(verify(&hs, lookup).is_none(), "the header does not choose the algorithm");
        let none = sign(&json!({"alg": "none", "kid": "k1"}), &claims);
        assert!(verify(&none, lookup).is_none());
        let mut forged = token.clone();
        forged.replace_range(token.len() - 4.., "AAAA");
        assert!(verify(&forged, lookup).is_none(), "a changed signature");
        assert!(verify(&"a".repeat(9000), lookup).is_none());
        let valid = |iss: &str, aud: &str, now: i64| claims_valid(&claims_of, iss, Some(aud), now, true);
        assert!(valid("https://p.example/auth/v1", "authenticated", 1999));
        assert!(!valid("https://p.example/auth/v1", "authenticated", 2000), "expired");
        assert!(!valid("https://q.example/auth/v1", "authenticated", 1), "issuer");
        assert!(!valid("https://p.example/auth/v1", "other", 1), "audience");
        for (header, payload) in [
            (json!(["ES256", "k1"]), claims.clone()),
            (json!({"alg": "ES256"}), claims.clone()),
            (header.clone(), json!(["https://p.example/auth/v1", "authenticated", "u", "s", 2000, 1])),
            (header.clone(), json!("text")),
        ] {
            assert!(verify(&sign(&header, &payload), lookup).is_none(), "{header} {payload}");
        }
    }

    #[test]
    fn a_claim_of_another_type_is_not_there_and_none_is_there_twice() {
        let read = |json: &str| Claims::read(json.to_owned());
        let odd = read(r#" {"iss":7,"aud":["authenticated"],"exp":2000.5,"iat":"1","sub":null,"session_id":{}}"#);
        let odd = odd.unwrap();
        assert_eq!(Claims { json: String::new(), ..odd }, Claims::default());
        let c = read(r#"{"user_metadata":{"iss":"x","n":[1,1,1]},"iss":"a\u0062","exp":-5}"#).unwrap();
        assert_eq!((c.iss.as_deref(), c.exp), (Some("ab"), Some(-5)), "only the outer ones count");
        assert!(read(r#"{"sub":"a","sub":"b"}"#).is_none(), "SQL could read the other one");
        assert!(read(r#"{"sub":"a","s\u0075b":"b"}"#).is_none());
        assert!(read(r#"{"sub":"a"} x"#).is_none());
    }

    #[test]
    fn a_jwk_point() {
        let (public, _) = key();
        let x = BASE64URL_NOPAD.encode(&public[1..33]);
        let y = BASE64URL_NOPAD.encode(&public[33..]);
        assert_eq!(p256_point(&x, &y), Some(public));
        assert!(p256_point(&x, "AAAA").is_none());
    }
}
