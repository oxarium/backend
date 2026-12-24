//! Apple's client authentication: instead of a stored secret, an ES256 JWT
//! signed per request with the workspace's key (team id, key id, the private
//! key Apple issued), valid 5 minutes.

use data_encoding::{BASE64, BASE64URL_NOPAD};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use serde_json::json;

/// How long the client secret is valid.
const LIFETIME_S: i64 = 300;

/// The DER of a PEM `PRIVATE KEY` (PKCS#8), or `None`.
fn pkcs8_der(pem: &str) -> Option<Vec<u8>> {
    let body =
        pem.trim().strip_prefix("-----BEGIN PRIVATE KEY-----")?.trim_end().strip_suffix("-----END PRIVATE KEY-----")?;
    let base64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    BASE64.decode(base64.as_bytes()).ok()
}

/// The client secret for Apple's token endpoint: `iss` the team, `sub` the
/// client (the Services ID), `aud` Apple's issuer, `kid` the key's id.
/// `None` when the key does not parse as a P-256 PKCS#8 key.
pub fn client_secret(
    team_id: &str,
    key_id: &str,
    client_id: &str,
    audience: &str,
    private_key_pem: &str,
    now: i64,
) -> Option<String> {
    let der = pkcs8_der(private_key_pem)?;
    let rng = SystemRandom::new();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng).ok()?;
    let header = json!({ "alg": "ES256", "kid": key_id });
    let claims = json!({ "iss": team_id, "iat": now, "exp": now + LIFETIME_S, "aud": audience, "sub": client_id });
    let mut token = BASE64URL_NOPAD.encode(header.to_string().as_bytes());
    token.push('.');
    token.push_str(&BASE64URL_NOPAD.encode(claims.to_string().as_bytes()));
    let signature = pair.sign(&rng, token.as_bytes()).ok()?;
    token.push('.');
    token.push_str(&BASE64URL_NOPAD.encode(signature.as_ref()));
    Some(token)
}

#[cfg(test)]
mod tests {
    use ring::signature::{ECDSA_P256_SHA256_FIXED, KeyPair, UnparsedPublicKey};
    use serde_json::Value;

    use super::*;

    #[test]
    fn the_client_secret_is_signed_with_apple_s_key() {
        let rng = SystemRandom::new();
        let Ok(pkcs8) = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng) else { panic!("key") };
        let Ok(pair) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng) else {
            panic!("pair")
        };
        let encoded = BASE64.encode(pkcs8.as_ref());
        let lines: Vec<&str> = encoded.as_bytes().chunks(64).filter_map(|c| std::str::from_utf8(c).ok()).collect();
        let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", lines.join("\n"));
        let now = 1_800_000_000;
        let Some(secret) =
            client_secret("TEAM123456", "KEY1234567", "com.shop.web", "https://appleid.apple.com", &pem, now)
        else {
            panic!("a secret")
        };
        let (signed, signature) = secret.rsplit_once('.').unwrap_or_default();
        let signature = BASE64URL_NOPAD.decode(signature.as_bytes()).unwrap_or_default();
        let public = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pair.public_key().as_ref());
        assert!(public.verify(signed.as_bytes(), &signature).is_ok());
        let part = |i: usize| -> Value {
            let raw = signed.split('.').nth(i).unwrap_or_default();
            serde_json::from_slice(&BASE64URL_NOPAD.decode(raw.as_bytes()).unwrap_or_default()).unwrap_or_default()
        };
        assert_eq!(part(0), json!({ "alg": "ES256", "kid": "KEY1234567" }));
        assert_eq!(part(1)["exp"], json!(now + 300));
        assert_eq!((&part(1)["iss"], &part(1)["sub"]), (&json!("TEAM123456"), &json!("com.shop.web")));
        assert!(client_secret("T", "K", "c", "a", "not a key", now).is_none());
    }
}
