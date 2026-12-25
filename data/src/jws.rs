//! The check of a project's access token (compact JWS, ES256), in a file of its own so that the
//! backend can include the same code by path: nothing here but `ring`, `data-encoding` and
//! `serde_json`.
//!
//! **The key decides the algorithm, never the token's header.** The key is found by the `kid` among
//! one project's keys only, and it is checked only as a P-256 key: a token that names another `alg`
//! is refused before any key is looked at, so a public key can never serve as an HMAC secret.

use data_encoding::BASE64URL_NOPAD;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde_json::Value;

/// The longest token looked at.
pub const MAX_JWT_LEN: usize = 8192;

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
/// claims (a JSON object); `iss`, `aud` and `exp` are the caller's to check ([`claims_valid`]).
pub fn verify<'k>(token: &str, key: impl FnOnce(&str) -> Option<&'k [u8]>) -> Option<Value> {
    if token.len() > MAX_JWT_LEN {
        return None;
    }
    let (signed, signature) = token.rsplit_once('.')?;
    let (header, payload) = signed.split_once('.')?;
    let header: Value = serde_json::from_slice(&BASE64URL_NOPAD.decode(header.as_bytes()).ok()?).ok()?;
    if header.get("alg").and_then(Value::as_str) != Some("ES256") {
        return None;
    }
    let point = key(header.get("kid").and_then(Value::as_str)?)?;
    let signature = BASE64URL_NOPAD.decode(signature.as_bytes()).ok()?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point).verify(signed.as_bytes(), &signature).ok()?;
    let claims: Value = serde_json::from_slice(&BASE64URL_NOPAD.decode(payload.as_bytes()).ok()?).ok()?;
    claims.is_object().then_some(claims)
}

/// `iss`, `aud` and `exp` of verified claims, at `now` (Unix seconds).
pub fn claims_valid(claims: &Value, issuer: &str, audience: Option<&str>, now: i64, check_exp: bool) -> bool {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    if text("iss") != Some(issuer) {
        return false;
    }
    if audience.is_some_and(|aud| text("aud") != Some(aud)) {
        return false;
    }
    !check_exp || claims.get("exp").and_then(Value::as_i64).is_some_and(|exp| exp > now)
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use data_encoding::BASE64URL_NOPAD;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use serde_json::{Value, json};

    use super::{claims_valid, p256_point, verify};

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
        assert_eq!(verify(&token, lookup), Some(claims.clone()));
        assert!(verify(&token, |_| None).is_none(), "an unknown kid");
        let hs = sign(&json!({"alg": "HS256", "kid": "k1"}), &claims);
        assert!(verify(&hs, lookup).is_none(), "the header does not choose the algorithm");
        let none = sign(&json!({"alg": "none", "kid": "k1"}), &claims);
        assert!(verify(&none, lookup).is_none());
        let mut forged = token.clone();
        forged.replace_range(token.len() - 4.., "AAAA");
        assert!(verify(&forged, lookup).is_none(), "a changed signature");
        assert!(verify(&"a".repeat(9000), lookup).is_none());
        assert!(claims_valid(&claims, "https://p.example/auth/v1", Some("authenticated"), 1999, true));
        assert!(!claims_valid(&claims, "https://p.example/auth/v1", Some("authenticated"), 2000, true), "expired");
        assert!(!claims_valid(&claims, "https://q.example/auth/v1", Some("authenticated"), 1, true), "issuer");
        assert!(!claims_valid(&claims, "https://p.example/auth/v1", Some("other"), 1, true), "audience");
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
