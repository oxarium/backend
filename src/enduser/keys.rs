//! Token signing keys of a workspace (auth.md "Tokens"): ECDSA P-256, the
//! private half sealed with `ENCRYPTION_KEY`, `kid` = first 16 hex characters
//! of the key's SHA-256 JWK thumbprint (RFC 7638), rotated every 90 days with
//! the previous key kept in the JWKS for 24 h. Also the compact JWS (ES256)
//! signer and verifier: the only token format of the auth runtime.

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::crypto::{Aad, Keyring, sha256};
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::enduser::SigningKeyRow;
use crate::state::AppState;

/// A key signs for this long, then a new one takes over.
pub const ROTATE_AFTER: Duration = Duration::days(90);
/// A rotated key stays in the JWKS for this long.
pub const OVERLAP: Duration = Duration::hours(24);
/// Upper bound of a compact JWS the runtime looks at.
pub const MAX_JWT_LEN: usize = 8 * 1024;
/// An ES256 signature in a JWS: two numbers of 32 bytes.
const SIGNATURE_LEN: usize = 64;

/// A generated key pair: PKCS#8 private half, uncompressed public point.
pub struct NewKey {
    pub kid: String,
    pub public_key: Vec<u8>,
    pub pkcs8: Vec<u8>,
}

fn coordinates(public_key: &[u8]) -> Option<(&[u8], &[u8])> {
    match public_key {
        [0x04, rest @ ..] if rest.len() == 64 => Some(rest.split_at(32)),
        _ => None,
    }
}

/// `kid` of an uncompressed P-256 public key.
pub fn kid_of(public_key: &[u8]) -> Option<String> {
    let (x, y) = coordinates(public_key)?;
    // RFC 7638: the required members in lexicographic order, no whitespace.
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        BASE64URL_NOPAD.encode(x),
        BASE64URL_NOPAD.encode(y)
    );
    Some(HEXLOWER.encode(&sha256(canonical.as_bytes()))[..16].to_owned())
}

pub fn generate() -> AppResult<NewKey> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| AppError::internal("signing key generation failed"))?;
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .map_err(|_| AppError::internal("generated signing key does not parse"))?;
    let public_key = pair.public_key().as_ref().to_vec();
    let kid = kid_of(&public_key).ok_or_else(|| AppError::internal("unexpected public key form"))?;
    Ok(NewKey { kid, public_key, pkcs8: pkcs8.as_ref().to_vec() })
}

/// The JWK of a public key (`use: sig`, `alg: ES256`).
pub fn jwk(kid: &str, public_key: &[u8]) -> Option<Value> {
    let (x, y) = coordinates(public_key)?;
    Some(json!({
        "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
        "x": BASE64URL_NOPAD.encode(x), "y": BASE64URL_NOPAD.encode(y),
    }))
}

/// The key that signs now.
pub struct Signer {
    pub kid: String,
    /// The first part of each of its tokens, with the dot.
    header: String,
    pair: EcdsaKeyPair,
}

impl Signer {
    pub fn from_pkcs8(kid: String, pkcs8: &[u8]) -> AppResult<Self> {
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &SystemRandom::new())
            .map_err(|_| AppError::internal("stored signing key does not parse"))?;
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": kid }).to_string();
        Ok(Self { header: BASE64URL_NOPAD.encode(header.as_bytes()) + ".", kid, pair })
    }

    /// A compact JWS over `claims`.
    pub fn sign(&self, claims: &impl Serialize) -> AppResult<String> {
        self.sign_json(&serde_json::to_vec(claims).map_err(AppError::internal)?)
    }

    /// A compact JWS over claims that are JSON text already.
    pub fn sign_json(&self, claims: &[u8]) -> AppResult<String> {
        let mut token = String::with_capacity(self.token_len(claims.len()));
        token.push_str(&self.header);
        BASE64URL_NOPAD.encode_append(claims, &mut token);
        let signature = self
            .pair
            .sign(&SystemRandom::new(), token.as_bytes())
            .map_err(|_| AppError::internal("token signing failed"))?;
        token.push('.');
        BASE64URL_NOPAD.encode_append(signature.as_ref(), &mut token);
        Ok(token)
    }

    /// How long the token over `claims` bytes of JSON is.
    pub fn token_len(&self, claims: usize) -> usize {
        self.header.len() + BASE64URL_NOPAD.encode_len(claims) + 1 + BASE64URL_NOPAD.encode_len(SIGNATURE_LEN)
    }
}

/// The keys of one workspace as the runtime uses them: the signer and every
/// key still in the JWKS.
pub struct KeySet {
    pub signer: Signer,
    /// `(kid, uncompressed public key)`, the current key first.
    pub public: Vec<(String, Vec<u8>)>,
}

impl KeySet {
    pub fn jwks(&self) -> Value {
        let keys: Vec<Value> = self.public.iter().filter_map(|(kid, key)| jwk(kid, key)).collect();
        json!({ "keys": keys })
    }

    /// Checks a compact JWS: `alg` must be ES256, `kid` one of ours, the
    /// signature valid. Returns the claims; `exp`, `iss` and `aud` are the
    /// caller's to check ([`Claims`]).
    pub fn verify(&self, token: &str) -> Option<Value> {
        if token.len() > MAX_JWT_LEN {
            return None;
        }
        let (signed, signature) = token.rsplit_once('.')?;
        let (header, payload) = signed.split_once('.')?;
        let header: Value = serde_json::from_slice(&BASE64URL_NOPAD.decode(header.as_bytes()).ok()?).ok()?;
        if header.get("alg").and_then(Value::as_str) != Some("ES256") {
            return None;
        }
        let kid = header.get("kid").and_then(Value::as_str)?;
        let (_, key) = self.public.iter().find(|(k, _)| k == kid)?;
        let signature = BASE64URL_NOPAD.decode(signature.as_bytes()).ok()?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, key).verify(signed.as_bytes(), &signature).ok()?;
        serde_json::from_slice(&BASE64URL_NOPAD.decode(payload.as_bytes()).ok()?).ok()
    }
}

/// What a compact JWS's header says about its signature. Whatever else it
/// says is passed over: anybody may have written it.
#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Header {
    pub alg: String,
    pub kid: String,
}

/// What a compact JWS says that nobody has checked yet, as [`Header`].
#[derive(Deserialize)]
pub struct Unverified {
    pub iss: String,
    pub aud: String,
    pub scope: Option<String>,
    pub env: Option<String>,
    pub sid: Option<String>,
}

/// The claims of a compact JWS that nobody has checked yet: good for
/// choosing whose keys check it, and for nothing else.
pub fn unverified(token: &str) -> Option<Unverified> {
    if token.len() > MAX_JWT_LEN {
        return None;
    }
    let payload = token.split('.').nth(1)?;
    serde_json::from_slice(&BASE64URL_NOPAD.decode(payload.as_bytes()).ok()?).ok()
}

/// The preview that an issuer has the shape of: `<name>` in
/// `https://<API host>/preview/<name>/auth/v1`.
pub fn preview_named(issuer: &str) -> Option<&str> {
    let (_, name) = issuer.strip_suffix("/auth/v1")?.rsplit_once("/preview/")?;
    (!name.contains('/')).then_some(name)
}

/// `iss`, `aud` and `exp` checks on verified claims.
pub fn claims_valid(
    claims: &Value,
    issuer: impl FnOnce(&str) -> bool,
    audience: Option<&str>,
    now: OffsetDateTime,
    check_exp: bool,
) -> bool {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    if !text("iss").is_some_and(issuer) {
        return false;
    }
    if audience.is_some_and(|aud| text("aud") != Some(aud)) {
        return false;
    }
    !check_exp || claims.get("exp").and_then(Value::as_i64).is_some_and(|exp| exp > now.unix_timestamp())
}

fn seal(keyring: &Keyring, workspace_id: Uuid, key: &NewKey) -> AppResult<crate::crypto::Sealed> {
    keyring.seal(&key.pkcs8, Aad::AuthSigningKey { workspace_id, kid: &key.kid })
}

/// Makes sure the workspace has a current signing key (inside the caller's
/// transaction, with the workspace row locked).
pub async fn ensure(conn: &mut PgConnection, keyring: &Keyring, workspace_id: Uuid) -> AppResult<()> {
    if repo::enduser::current_signing_key(&mut *conn, workspace_id).await?.is_some() {
        return Ok(());
    }
    let key = generate()?;
    let sealed = seal(keyring, workspace_id, &key)?;
    repo::enduser::insert_signing_key(&mut *conn, Uuid::now_v7(), workspace_id, &key.kid, &key.public_key, &sealed)
        .await?;
    Ok(())
}

/// Loads the workspace's keys: the current one (opened) and those rotated
/// less than 24 h ago.
pub async fn load(state: &AppState, workspace_id: Uuid) -> AppResult<KeySet> {
    let rows = repo::enduser::signing_keys(&state.db, workspace_id, OffsetDateTime::now_utc() - OVERLAP).await?;
    let current = rows
        .iter()
        .find(|row| row.rotated_at.is_none())
        .ok_or_else(|| AppError::internal(format_args!("workspace {workspace_id} has no signing key")))?;
    let aad = Aad::AuthSigningKey { workspace_id, kid: &current.kid };
    key_set(&state.keyring, current, aad, &rows)
}

/// Whose keys a token of the project is signed with (auth.md "The project's
/// API host"): production's, or the one key of all its previews.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum KeyKind {
    Production,
    Preview,
}

impl KeyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyKind::Production => "production",
            KeyKind::Preview => "preview",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "production" => Some(KeyKind::Production),
            "preview" => Some(KeyKind::Preview),
            _ => None,
        }
    }
}

/// A new key is in the JWKS this long before it signs (auth.md "Signing
/// keys"): apps cache the JWKS, our SDK refetches an unknown `kid` at most
/// once a minute.
pub const PUBLIC_BEFORE_SIGNING: Duration = Duration::hours(1);

/// Loads a project's keys of `kind`: the signer is the newest key whose
/// `signs_from` has come, and every key is public. A project without keys
/// gets its first, signing at once (`INSERT … ON CONFLICT DO NOTHING`, then
/// read again, so every replica signs with the same one). A row copied from
/// another project, or changed to the other kind, does not open: the
/// project, the kid and the kind are its associated data.
pub async fn load_project(state: &AppState, project_id: Uuid, kind: KeyKind) -> AppResult<KeySet> {
    let mut rows = repo::enduser::project_signing_keys(&state.db, project_id, kind.as_str()).await?;
    if rows.is_empty() {
        add_project_key(state, project_id, kind, 1, OffsetDateTime::now_utc()).await?;
        rows = repo::enduser::project_signing_keys(&state.db, project_id, kind.as_str()).await?;
    }
    let now = OffsetDateTime::now_utc();
    // When no key's time has come (this replica's clock is behind the one
    // that made the first key), the oldest signs: nobody has replaced it.
    let current = rows
        .iter()
        .find(|row| row.signs_from <= now)
        .or_else(|| rows.last())
        .ok_or_else(|| AppError::internal(format_args!("project {project_id} has no {} key", kind.as_str())))?;
    let aad = Aad::AuthProjectSigningKey { project_id, kid: &current.kid, preview: kind == KeyKind::Preview };
    let pkcs8 = state.keyring.open(&current.private_key_id, &current.private_sealed, aad)?;
    let signer = Signer::from_pkcs8(current.kid.clone(), &pkcs8)?;
    let public = rows.iter().map(|row| (row.kid.clone(), row.public_key.clone())).collect();
    Ok(KeySet { signer, public })
}

/// Adds the key of `generation`, signing from `signs_from`; another replica
/// may have added it first, which is the same.
async fn add_project_key(
    state: &AppState,
    project_id: Uuid,
    kind: KeyKind,
    generation: i32,
    signs_from: OffsetDateTime,
) -> AppResult<bool> {
    let key = generate()?;
    let aad = Aad::AuthProjectSigningKey { project_id, kid: &key.kid, preview: kind == KeyKind::Preview };
    let sealed = state.keyring.seal(&key.pkcs8, aad)?;
    let added = repo::enduser::insert_project_signing_key(
        &state.db,
        project_id,
        kind.as_str(),
        generation,
        &key.kid,
        &key.public_key,
        &sealed,
        signs_from,
    )
    .await?;
    Ok(added)
}

/// The key set of `rows` whose current key is `current`, opened with `aad`.
fn key_set(keyring: &Keyring, current: &SigningKeyRow, aad: Aad<'_>, rows: &[SigningKeyRow]) -> AppResult<KeySet> {
    let pkcs8 = keyring.open(&current.private_key_id, &current.private_sealed, aad)?;
    let signer = Signer::from_pkcs8(current.kid.clone(), &pkcs8)?;
    let mut public: Vec<(String, Vec<u8>)> = vec![(current.kid.clone(), current.public_key.clone())];
    public.extend(rows.iter().filter(|row| row.rotated_at.is_some()).map(|r| (r.kid.clone(), r.public_key.clone())));
    Ok(KeySet { signer, public })
}

/// Rotates the keys older than 90 days (from [`crate::jobs`]; every replica
/// may run it: the row lock and the partial unique index keep one current
/// key) and forgets keys past their overlap.
pub async fn rotate_due(state: &AppState) -> AppResult<u64> {
    let now = OffsetDateTime::now_utc();
    let due = repo::enduser::signing_keys_due(&state.db, now - ROTATE_AFTER, 50).await?;
    let mut rotated = 0;
    for (workspace_id, key_id) in due {
        let mut tx = state.db.begin().await?;
        if !repo::enduser::retire_signing_key(&mut tx, key_id).await? {
            continue;
        }
        let key = generate()?;
        let sealed = seal(&state.keyring, workspace_id, &key)?;
        repo::enduser::insert_signing_key(&mut *tx, Uuid::now_v7(), workspace_id, &key.kid, &key.public_key, &sealed)
            .await?;
        repo::audit::insert(
            &mut *tx,
            &crate::service::AuditCtx::system()
                .event(Some(workspace_id), "auth.signing_key_rotated")
                .meta(json!({ "kid": key.kid })),
        )
        .await?;
        tx.commit().await?;
        state.enduser.forget_workspace(workspace_id);
        rotated += 1;
    }
    repo::enduser::delete_retired_signing_keys(&state.db, now - OVERLAP - Duration::hours(1)).await?;
    // Projects' keys: the next generation is public at once and signs an
    // hour later, so nothing has to be forgotten from a cache.
    let due = repo::enduser::project_signing_keys_due(&state.db, now - ROTATE_AFTER, 50).await?;
    for (project_id, kind, generation) in due {
        let Some(kind) = KeyKind::parse(&kind) else { continue };
        if add_project_key(state, project_id, kind, generation + 1, now + PUBLIC_BEFORE_SIGNING).await? {
            rotated += 1;
        }
    }
    repo::enduser::delete_retired_project_signing_keys(&state.db, now - OVERLAP - Duration::hours(1)).await?;
    Ok(rotated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_that_nobody_checked_names_its_issuer_and_its_client() {
        let token = |claims: &Value| format!("e30.{}.c2ln", BASE64URL_NOPAD.encode(claims.to_string().as_bytes()));
        let said = unverified(&token(&json!({ "iss": "https://a", "aud": "shop", "sid": "1", "other": [{ "": 0 }] })));
        let said = said.map(|said| (said.iss, said.aud, said.sid, said.scope, said.env));
        assert_eq!(said, Some(("https://a".into(), "shop".into(), Some("1".into()), None, None)));
        for claims in [json!({ "iss": "https://a" }), json!({ "iss": "https://a", "aud": ["shop"] }), json!("shop")] {
            assert!(unverified(&token(&claims)).is_none(), "{claims}");
        }
        let header = |text| serde_json::from_str::<Header>(text).ok().map(|header| (header.alg, header.kid));
        assert_eq!(header(r#"{"typ":"JWT","alg":"ES256","other":[{"":0}]}"#), Some(("ES256".into(), String::new())));
        assert_eq!(header(r#"{"alg":["ES256"]}"#), None);
    }

    fn set(keys: &[&NewKey]) -> KeySet {
        let Ok(signer) = Signer::from_pkcs8(keys[0].kid.clone(), &keys[0].pkcs8) else { panic!("signer") };
        KeySet { signer, public: keys.iter().map(|k| (k.kid.clone(), k.public_key.clone())).collect() }
    }

    #[test]
    fn kid_is_the_thumbprint_prefix() {
        // RFC 7638 has no P-256 vector; this one is computed independently
        // from the canonical form for a fixed point.
        let mut point = vec![0x04];
        point.extend_from_slice(&[1u8; 32]);
        point.extend_from_slice(&[2u8; 32]);
        let x = BASE64URL_NOPAD.encode(&[1u8; 32]);
        let y = BASE64URL_NOPAD.encode(&[2u8; 32]);
        let canonical = format!("{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{x}\",\"y\":\"{y}\"}}");
        let expected = &HEXLOWER.encode(&sha256(canonical.as_bytes()))[..16];
        assert_eq!(kid_of(&point).as_deref(), Some(expected));
        assert_eq!(kid_of(&point[1..]), None);
        let Ok(key) = generate() else { panic!("generate") };
        assert_eq!(key.kid.len(), 16);
        assert_eq!(key.public_key.len(), 65);
        let Some(jwk) = jwk(&key.kid, &key.public_key) else { panic!("jwk") };
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["alg"], "ES256");
        assert!(jwk.get("d").is_none(), "no private member");
    }

    #[test]
    fn sign_and_verify() {
        let (Ok(a), Ok(b)) = (generate(), generate()) else { panic!("generate") };
        let keys = set(&[&a]);
        let Ok(token) =
            keys.signer.sign(&json!({ "iss": "https://x.auth.test", "aud": "c1", "exp": 4_000_000_000i64 }))
        else {
            panic!("sign")
        };
        let Some(claims) = keys.verify(&token) else { panic!("verify") };
        assert_eq!(token.len(), keys.signer.token_len(claims.to_string().len()));
        let now = OffsetDateTime::now_utc();
        assert!(claims_valid(&claims, |i| i == "https://x.auth.test", Some("c1"), now, true));
        assert!(!claims_valid(&claims, |i| i == "https://y.auth.test", Some("c1"), now, true));
        assert!(!claims_valid(&claims, |i| i == "https://x.auth.test", Some("c2"), now, true));
        // Another workspace's key set does not accept it, also not under the same kid.
        assert!(set(&[&b]).verify(&token).is_none());
        let forged = KeySet {
            signer: match Signer::from_pkcs8(a.kid.clone(), &b.pkcs8) {
                Ok(s) => s,
                Err(_) => panic!("signer"),
            },
            public: vec![(a.kid.clone(), b.public_key.clone())],
        };
        assert!(forged.verify(&token).is_none());
        // A rotated key still verifies while it is listed.
        assert!(set(&[&b, &a]).verify(&token).is_some());
        // Tampered payload, `alg: none`, HS256 with the public key as secret.
        let parts: Vec<&str> = token.split('.').collect();
        let other =
            BASE64URL_NOPAD.encode(br#"{"iss":"https://x.auth.test","aud":"c1","exp":4000000000,"sub":"admin"}"#);
        assert!(keys.verify(&format!("{}.{}.{}", parts[0], other, parts[2])).is_none());
        let none = BASE64URL_NOPAD.encode(format!(r#"{{"alg":"none","kid":"{}"}}"#, a.kid).as_bytes());
        assert!(keys.verify(&format!("{none}.{}.", parts[1])).is_none());
        let hs = BASE64URL_NOPAD.encode(format!(r#"{{"alg":"HS256","kid":"{}"}}"#, a.kid).as_bytes());
        assert!(keys.verify(&format!("{hs}.{}.{}", parts[1], parts[2])).is_none());
        assert!(keys.verify("a.b").is_none());
        assert!(keys.verify(&"a".repeat(MAX_JWT_LEN + 1)).is_none());
        // Expired.
        let Ok(old) = keys.signer.sign(&json!({ "iss": "i", "exp": 1 })) else { panic!("sign") };
        let Some(claims) = keys.verify(&old) else { panic!("verify") };
        assert!(!claims_valid(&claims, |i| i == "i", None, now, true));
        assert!(claims_valid(&claims, |i| i == "i", None, now, false));
    }
}
