//! SCRAM-SHA-256 (RFC 5802 / RFC 7677) for database credentials.
//!
//! The control plane generates every password (32 random bytes, base62) and
//! derives from it, once:
//! - the verifier Postgres stores (`SCRAM-SHA-256$<iter>:<salt>$<StoredKey>:<ServerKey>`),
//!   accepted verbatim by `ALTER ROLE … PASSWORD '<verifier>'`;
//! - the ClientKey, which routers use to log in upstream without the password
//!   (ClientProof = ClientKey XOR HMAC(H(ClientKey), AuthMessage)).
//!
//! Passwords are ASCII (base62), for which SASLprep is the identity.

use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::crypto::{new_db_password, random_array};
use crate::error::AppResult;

pub const ITERATIONS: u32 = 4096;
pub const SALT_LEN: usize = 16;

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length.
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable_hmac());
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

#[cold]
fn unreachable_hmac() -> HmacSha256 {
    // `new_from_slice` never fails for HMAC; keep a defined value anyway.
    <HmacSha256 as KeyInit>::new(&Default::default())
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// PBKDF2-HMAC-SHA-256 with one 32-byte output block (= SaltedPassword).
pub fn salted_password(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut u = hmac(password, &[salt, &1u32.to_be_bytes()]);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac(password, &[&u]);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= b;
        }
    }
    out
}

/// The key material Postgres and routers need for one password.
#[derive(Clone, PartialEq, Eq)]
pub struct ScramKeys {
    pub iterations: u32,
    pub salt: Vec<u8>,
    pub client_key: [u8; 32],
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
}

impl std::fmt::Debug for ScramKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScramKeys").field("iterations", &self.iterations).finish_non_exhaustive()
    }
}

impl ScramKeys {
    pub fn derive(password: &str, salt: &[u8], iterations: u32) -> Self {
        let salted = salted_password(password.as_bytes(), salt, iterations);
        let client_key = hmac(&salted, &[b"Client Key"]);
        let stored_key = sha256(&client_key);
        let server_key = hmac(&salted, &[b"Server Key"]);
        Self { iterations, salt: salt.to_vec(), client_key, stored_key, server_key }
    }

    /// Postgres' stored form (`pg_authid.rolpassword`).
    pub fn verifier(&self) -> String {
        verifier(self.iterations, &self.salt, &self.stored_key, &self.server_key)
    }
}

pub fn verifier(iterations: u32, salt: &[u8], stored_key: &[u8], server_key: &[u8]) -> String {
    format!(
        "SCRAM-SHA-256${iterations}:{}${}:{}",
        BASE64.encode(salt),
        BASE64.encode(stored_key),
        BASE64.encode(server_key)
    )
}

/// A new password with its keys (random 16-byte salt, 4096 iterations).
pub struct NewCredential {
    pub password: String,
    pub keys: ScramKeys,
}

impl std::fmt::Debug for NewCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NewCredential(<redacted>)")
    }
}

pub fn new_credential() -> AppResult<NewCredential> {
    let password = new_db_password()?;
    let salt = random_array::<SALT_LEN>()?;
    let keys = ScramKeys::derive(&password, &salt, ITERATIONS);
    Ok(NewCredential { password, keys })
}

/// A new password with the salt and iterations of the current one: during a rotation one SCRAM
/// exchange checks both (database.md "A rotation does not interrupt the app"). The passwords are
/// random, so a shared salt gives a guess at the verifiers nothing.
pub fn new_credential_with(salt: &[u8], iterations: u32) -> AppResult<NewCredential> {
    let password = new_db_password()?;
    let keys = ScramKeys::derive(&password, salt, iterations);
    Ok(NewCredential { password, keys })
}

/// What a SCRAM client proves knowledge of.
pub enum ClientSecret<'a> {
    Password(&'a str),
    /// Routers (and the test fake router) log in with the ClientKey only.
    ClientKey(&'a [u8; 32]),
}

/// Client side of one SCRAM-SHA-256 exchange (no channel binding: `n,,`).
pub struct ScramClient {
    nonce: String,
    client_first_bare: String,
    server_signature: Option<[u8; 32]>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ScramError(pub &'static str);

impl ScramClient {
    pub fn new() -> AppResult<Self> {
        let nonce = BASE64.encode(&random_array::<18>()?);
        // Postgres ignores the SCRAM user name (it uses the startup user).
        let client_first_bare = format!("n=,r={nonce}");
        Ok(Self { nonce, client_first_bare, server_signature: None })
    }

    /// `client-first-message` (SASLInitialResponse data).
    pub fn client_first(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    /// Answers `server-first-message` with `client-final-message`.
    pub fn client_final(&mut self, server_first: &str, secret: &ClientSecret<'_>) -> Result<String, ScramError> {
        let mut nonce = None;
        let mut salt = None;
        let mut iterations = None;
        for attr in server_first.split(',') {
            match attr.split_once('=') {
                Some(("r", v)) => nonce = Some(v),
                Some(("s", v)) => salt = BASE64.decode(v.as_bytes()).ok(),
                Some(("i", v)) => iterations = v.parse::<u32>().ok(),
                _ => {}
            }
        }
        let (Some(nonce), Some(salt), Some(iterations)) = (nonce, salt, iterations) else {
            return Err(ScramError("malformed server-first-message"));
        };
        if !nonce.starts_with(&self.nonce) || nonce.len() <= self.nonce.len() {
            return Err(ScramError("server nonce does not extend the client nonce"));
        }
        if !(1..=1_000_000).contains(&iterations) {
            return Err(ScramError("unreasonable iteration count"));
        }
        let without_proof = format!("c=biws,r={nonce}");
        let auth_message = format!("{},{server_first},{without_proof}", self.client_first_bare);
        let (client_key, server_key) = match secret {
            ClientSecret::Password(password) => {
                let keys = ScramKeys::derive(password, &salt, iterations);
                (keys.client_key, Some(keys.server_key))
            }
            ClientSecret::ClientKey(key) => (**key, None),
        };
        let stored_key = sha256(&client_key);
        let signature = hmac(&stored_key, &[auth_message.as_bytes()]);
        let mut proof = client_key;
        for (p, s) in proof.iter_mut().zip(signature.iter()) {
            *p ^= s;
        }
        self.server_signature = server_key.map(|k| hmac(&k, &[auth_message.as_bytes()]));
        Ok(format!("{without_proof},p={}", BASE64.encode(&proof)))
    }

    /// Checks `server-final-message` when the server key is known (password
    /// logins); ClientKey logins cannot verify the server this way.
    pub fn verify_server(&self, server_final: &str) -> Result<(), ScramError> {
        if let Some(err) = server_final.strip_prefix("e=") {
            let _ = err;
            return Err(ScramError("server rejected the authentication"));
        }
        let Some(expected) = self.server_signature else { return Ok(()) };
        let given = server_final
            .strip_prefix("v=")
            .and_then(|v| BASE64.decode(v.as_bytes()).ok())
            .ok_or(ScramError("malformed server-final-message"))?;
        if crate::crypto::ct_eq_secret(&given, &expected) {
            Ok(())
        } else {
            Err(ScramError("server signature mismatch"))
        }
    }
}

/// `(iterations, salt, stored_key, server_key)` of a verifier.
pub type VerifierParts = (u32, Vec<u8>, Vec<u8>, Vec<u8>);

/// Splits a Postgres SCRAM verifier into its parts.
pub fn parse_verifier(text: &str) -> Option<VerifierParts> {
    let rest = text.strip_prefix("SCRAM-SHA-256$")?;
    let (iter_salt, keys) = rest.split_once('$')?;
    let (iterations, salt) = iter_salt.split_once(':')?;
    let (stored, server) = keys.split_once(':')?;
    Some((
        iterations.parse().ok()?,
        BASE64.decode(salt.as_bytes()).ok()?,
        BASE64.decode(stored.as_bytes()).ok()?,
        BASE64.decode(server.as_bytes()).ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7677 section 3 test vector (user "user", password "pencil").
    #[test]
    fn rfc7677_vector() {
        let salt = BASE64.decode(b"W22ZaJ0SNY7soEsUEjb6gQ==").unwrap_or_default();
        let keys = ScramKeys::derive("pencil", &salt, 4096);
        let client_first_bare = "n=user,r=rOprNGfwEbeRWgbNEkqO";
        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let without_proof = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
        let auth = format!("{client_first_bare},{server_first},{without_proof}");
        let signature = hmac(&keys.stored_key, &[auth.as_bytes()]);
        let proof: Vec<u8> = keys.client_key.iter().zip(signature.iter()).map(|(a, b)| a ^ b).collect();
        assert_eq!(BASE64.encode(&proof), "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
        let server_signature = hmac(&keys.server_key, &[auth.as_bytes()]);
        assert_eq!(BASE64.encode(&server_signature), "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");
    }

    #[test]
    fn verifier_round_trip_and_client_key_proofs_match() {
        let cred = new_credential().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cred.password.len(), 43);
        let parsed = parse_verifier(&cred.keys.verifier()).unwrap_or_default();
        assert_eq!(parsed.0, ITERATIONS);
        assert_eq!(parsed.1.len(), SALT_LEN);
        assert_eq!(parsed.2, cred.keys.stored_key);
        assert_eq!(parsed.3, cred.keys.server_key);

        // A ClientKey login produces the same proof as a password login.
        let server_first = |c: &ScramClient| format!("r={}srv,s={},i=4096", c.nonce, BASE64.encode(&cred.keys.salt));
        let mut a = ScramClient::new().unwrap_or_else(|e| panic!("{e}"));
        let mut b = ScramClient {
            nonce: a.nonce.clone(),
            client_first_bare: a.client_first_bare.clone(),
            server_signature: None,
        };
        let first = server_first(&a);
        let with_password = a.client_final(&first, &ClientSecret::Password(&cred.password));
        let with_key = b.client_final(&first, &ClientSecret::ClientKey(&cred.keys.client_key));
        assert_eq!(with_password, with_key);
        assert!(b.client_final("r=other,s=AAAA,i=4096", &ClientSecret::ClientKey(&cred.keys.client_key)).is_err());
    }
}
