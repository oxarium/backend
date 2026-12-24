//! Who calls (`docs/data-api.md` section 1): the role comes from the credential that was verified,
//! never from a claim, header or parameter.
//!
//! - the publishable key alone: `anon`;
//! - a key (publishable or secret) and an access token of this address: `authenticated`; the token
//!   decides, also next to a secret key;
//! - a secret key of this environment, in `apikey` or `Authorization`: `service_role`.
//!
//! An expired, foreign or malformed token, a secret key that is not this environment's, or no key
//! at all is `401`, and never falls back to `anon`. A secret key in a request from a browser
//! (`Origin` or `Sec-Fetch-Site` present) is `401` too, and the caller reports it.

use data_encoding::HEXLOWER;
use ring::digest::{SHA256, digest};
use serde_json::Value;

use crate::snapshot::Served;

/// The audience of a project's access tokens.
pub const AUDIENCE: &str = "authenticated";
/// What every secret key starts with.
pub const SECRET_PREFIX: &str = "oxs_";

#[derive(Debug, Clone, PartialEq)]
pub enum Caller {
    Anon,
    /// A signed-in user (also an anonymous one): the verified claims.
    User {
        claims: Value,
    },
    Service,
}

impl Caller {
    pub fn role(&self) -> &'static str {
        match self {
            Self::Anon => "anon",
            Self::User { .. } => "authenticated",
            Self::Service => "service_role",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// `401`, the same answer for every reason.
    Unauthorized,
    /// `401`, and this environment's secret key came from a browser: tell its admins (the SHA-256
    /// of the key, lower-case hex).
    SecretFromBrowser { sha256: String },
}

/// What the request presented.
#[derive(Debug, Clone, Copy, Default)]
pub struct Presented<'a> {
    pub apikey: Option<&'a str>,
    /// The `Authorization` header as it came.
    pub authorization: Option<&'a str>,
    /// `Origin` or `Sec-Fetch-Site` was present.
    pub from_browser: bool,
}

/// The token's session and when it was issued, for the revocations.
pub fn session_of(claims: &Value) -> (Option<&str>, Option<i64>) {
    (claims.get("session_id").and_then(Value::as_str), claims.get("iat").and_then(Value::as_i64))
}

fn bearer(authorization: &str) -> Option<&str> {
    let (scheme, value) = authorization.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| value.trim())
}

/// Equal in time that does not depend on where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether `key` is a secret key of this environment that has not expired at `now_rfc3339`
/// (RFC 3339 strings of the same form compare in time order). Returns its hash.
fn secret_of(served: &Served, key: &str, now_rfc3339: &str) -> Option<String> {
    let hash = HEXLOWER.encode(digest(&SHA256, key.as_bytes()).as_ref());
    let mut found = false;
    for k in &served.db.secret_keys {
        let live = k.expires_at.as_deref().is_none_or(|at| at > now_rfc3339);
        // Every key is compared: the time says nothing about which one matched.
        found |= same(k.sha256.as_bytes(), hash.as_bytes()) && live;
    }
    found.then_some(hash)
}

/// The caller of a request to `served`, at `now` (Unix seconds and the same instant in RFC 3339).
/// `revoked(session_id, iat)` says whether the token's session ended after it was issued.
pub fn resolve(
    served: &Served,
    presented: &Presented<'_>,
    now: i64,
    now_rfc3339: &str,
    revoked: impl FnOnce(Option<&str>, Option<i64>) -> bool,
) -> Result<Caller, Refused> {
    let token = match presented.authorization {
        Some(a) => Some(bearer(a).ok_or(Refused::Unauthorized)?),
        None => None,
    };
    // A secret key, wherever it is.
    let mut secret = false;
    for key in [presented.apikey, token].into_iter().flatten().filter(|k| k.starts_with(SECRET_PREFIX)) {
        let Some(sha256) = secret_of(served, key, now_rfc3339) else { return Err(Refused::Unauthorized) };
        if presented.from_browser {
            return Err(Refused::SecretFromBrowser { sha256 });
        }
        secret = true;
    }
    let publishable = presented.apikey == Some(served.db.publishable_key.as_str());
    if !secret && !publishable {
        return Err(Refused::Unauthorized);
    }
    // The token decides, next to either key.
    match token {
        Some(t) if !t.starts_with(SECRET_PREFIX) && t != served.db.publishable_key => {
            let claims = crate::jws::verify(t, |kid| served.key(kid)).ok_or(Refused::Unauthorized)?;
            if !crate::jws::claims_valid(&claims, &served.db.issuer, Some(AUDIENCE), now, true) {
                return Err(Refused::Unauthorized);
            }
            let (session, iat) = session_of(&claims);
            if revoked(session, iat) {
                return Err(Refused::Unauthorized);
            }
            Ok(Caller::User { claims })
        }
        _ if secret => Ok(Caller::Service),
        _ => Ok(Caller::Anon),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
    use ring::digest::{SHA256, digest};
    use serde_json::json;

    use super::{Caller, Presented, Refused, resolve};
    use crate::snapshot::{Database, Jwk, SecretKey, Served, Settings};

    const ISS: &str = "https://p4k9.apps.example.com/auth/v1";
    const NOW: i64 = 1_800_000_000;
    const NOW_TEXT: &str = "2027-01-15T08:00:00Z";

    fn served(public: &[u8]) -> Served {
        let hash = |k: &str| HEXLOWER.encode(digest(&SHA256, k.as_bytes()).as_ref());
        let db = Database {
            db_ref: "k3x9p2m7q4r8tz".to_owned(),
            project_id: "p".to_owned(),
            environment_id: "e".to_owned(),
            host: "p4k9.apps.example.com".to_owned(),
            path: String::new(),
            issuer: ISS.to_owned(),
            publishable_key: "p4k9".to_owned(),
            secret_keys: vec![
                SecretKey { sha256: hash("oxs_live"), expires_at: None },
                SecretKey { sha256: hash("oxs_old"), expires_at: Some("2027-01-15T07:00:00Z".to_owned()) },
            ],
            jwks: vec![Jwk {
                kid: "k1".to_owned(),
                kty: "EC".to_owned(),
                crv: "P-256".to_owned(),
                x: BASE64URL_NOPAD.encode(&public[1..33]),
                y: BASE64URL_NOPAD.encode(&public[33..]),
            }],
            settings: Settings { schemas: vec!["public".to_owned()], max_rows: 1000, anon_exact_count: true },
            memory_bytes: 1 << 28,
        };
        Served { keys: vec![("k1".to_owned(), public.to_vec())], db }
    }

    fn call(s: &Served, apikey: Option<&str>, auth: Option<&str>, browser: bool) -> Result<Caller, Refused> {
        let p = Presented { apikey, authorization: auth, from_browser: browser };
        resolve(s, &p, NOW, NOW_TEXT, |session, _| session == Some("ended"))
    }

    #[test]
    fn the_credential_decides_the_role() {
        let (public, sign) = crate::jws::tests::key();
        let s = served(&public);
        let h = json!({"alg": "ES256", "kid": "k1"});
        let good =
            sign(&h, &json!({"iss": ISS, "aud": "authenticated", "exp": NOW + 60, "sub": "u", "role": "service_role"}));
        let bearer = format!("Bearer {good}");
        assert_eq!(call(&s, Some("p4k9"), None, true), Ok(Caller::Anon));
        assert_eq!(call(&s, Some("p4k9"), Some("Bearer p4k9"), true), Ok(Caller::Anon));
        let user = call(&s, Some("p4k9"), Some(&bearer), true).unwrap();
        assert_eq!(user.role(), "authenticated", "a role claim is ignored");
        assert_eq!(
            call(&s, Some("oxs_live"), Some(&bearer), false).unwrap().role(),
            "authenticated",
            "the token decides"
        );
        assert_eq!(call(&s, Some("oxs_live"), None, false), Ok(Caller::Service));
        assert_eq!(call(&s, None, Some("Bearer oxs_live"), false), Ok(Caller::Service));
        assert_eq!(call(&s, Some("p4k9"), Some("bearer oxs_live"), false), Ok(Caller::Service));
    }

    #[test]
    fn every_refusal_is_401_and_never_anon() {
        let (public, sign) = crate::jws::tests::key();
        let s = served(&public);
        let h = json!({"alg": "ES256", "kid": "k1"});
        let claims = |iss: &str, aud: &str, exp: i64, session: &str| {
            format!("Bearer {}", sign(&h, &json!({"iss": iss, "aud": aud, "exp": exp, "session_id": session})))
        };
        let no = Err(Refused::Unauthorized);
        assert_eq!(call(&s, None, None, false), no, "no key");
        assert_eq!(call(&s, Some("other"), None, false), no, "a foreign publishable key");
        assert_eq!(call(&s, Some("p4k9"), Some(&claims(ISS, "authenticated", NOW, "s")), false), no, "expired");
        let preview = "https://p4k9.apps.example.com/preview/feat/auth/v1";
        assert_eq!(call(&s, Some("p4k9"), Some(&claims(preview, "authenticated", NOW + 9, "s")), false), no, "issuer");
        assert_eq!(call(&s, Some("p4k9"), Some(&claims(ISS, "x", NOW + 9, "s")), false), no, "audience");
        assert_eq!(call(&s, Some("p4k9"), Some(&claims(ISS, "authenticated", NOW + 9, "ended")), false), no, "revoked");
        assert_eq!(call(&s, Some("p4k9"), Some("Bearer garbage"), false), no, "malformed");
        assert_eq!(call(&s, Some("p4k9"), Some("Basic abc"), false), no, "another scheme");
        assert_eq!(call(&s, Some("oxs_wrong"), None, false), no, "not this environment's key");
        assert_eq!(call(&s, Some("oxs_old"), None, false), no, "an expired secret key");
        let (other, other_sign) = crate::jws::tests::key();
        let _ = other;
        let foreign =
            format!("Bearer {}", other_sign(&h, &json!({"iss": ISS, "aud": "authenticated", "exp": NOW + 9})));
        assert_eq!(call(&s, Some("p4k9"), Some(&foreign), false), no, "signed by another project's key");
        match call(&s, Some("oxs_live"), None, true) {
            Err(Refused::SecretFromBrowser { sha256 }) => assert_eq!(sha256.len(), 64),
            other => panic!("{other:?}"),
        }
        assert_eq!(call(&s, Some("oxs_wrong"), None, true), no, "a wrong key from a browser is not reported");
    }
}
