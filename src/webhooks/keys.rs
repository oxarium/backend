//! Ed25519 signing keys of webhooks, two per project (auth.md "Keys"): one
//! for production's events and one for all its previews (`preview`), each
//! rotated alone. Private half sealed with `ENCRYPTION_KEY` (its kind in the
//! associated data), the previous key listed for 24 h after a rotation.
//! `ring` signs (already in the tree).

use data_encoding::{BASE64, HEXLOWER};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Aad;
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::webhooks::SigningKeyRow;
use crate::state::AppState;

/// A rotated key stays listed (and valid for receivers) this long.
pub const ROTATION_OVERLAP: time::Duration = time::Duration::hours(24);

/// `X-Signature-Key`: `whk_` + the first 16 hex of SHA-256(public key).
pub fn key_id(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    format!("whk_{}", &HEXLOWER.encode(&digest)[..16])
}

/// The API's and the well-known document's view of a key.
#[derive(Debug, Serialize)]
pub struct PublicKey {
    pub key_id: String,
    /// The raw 32-byte key, base64.
    pub public_key: String,
    #[serde(with = "crate::domain::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "crate::domain::rfc3339::option")]
    pub retires_at: Option<OffsetDateTime>,
}

impl PublicKey {
    pub fn of(row: &SigningKeyRow) -> Self {
        Self {
            key_id: row.key_id.clone(),
            public_key: BASE64.encode(&row.public_key),
            created_at: row.created_at,
            retires_at: row.retires_at,
        }
    }
}

/// Generates and stores a new current key of one kind for the project.
async fn create(conn: &mut PgConnection, state: &AppState, project_id: Uuid, preview: bool) -> AppResult<()> {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| AppError::internal("ed25519 key generation"))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| AppError::internal("ed25519 key"))?;
    let public = pair.public_key().as_ref().to_vec();
    let kid = key_id(&public);
    let sealed = state.keyring.seal(pkcs8.as_ref(), Aad::WebhookSigningKey { project_id, key_id: &kid, preview })?;
    repo::webhooks::insert_key(conn, Uuid::now_v7(), project_id, &kid, &public, &sealed, preview).await?;
    Ok(())
}

/// Makes sure the project has a current key of the kind (its first endpoint
/// of that kind, or the first event signed).
pub async fn ensure(conn: &mut PgConnection, state: &AppState, project_id: Uuid, preview: bool) -> AppResult<()> {
    if repo::webhooks::current_key(&mut *conn, project_id, preview).await?.is_none() {
        create(conn, state, project_id, preview).await?;
    }
    Ok(())
}

/// A new current key of one kind; the previous one is listed for 24 h more.
/// The other kind's key is left alone.
pub async fn rotate(conn: &mut PgConnection, state: &AppState, project_id: Uuid, preview: bool) -> AppResult<()> {
    let retires = OffsetDateTime::now_utc() + ROTATION_OVERLAP;
    repo::webhooks::retire_keys(&mut *conn, project_id, preview, retires).await?;
    create(conn, state, project_id, preview).await
}

/// A loaded private key.
pub struct Signer {
    pub key_id: String,
    pair: Ed25519KeyPair,
}

impl Signer {
    pub fn open(state: &AppState, row: &SigningKeyRow) -> AppResult<Self> {
        let pkcs8 = state.keyring.open(
            &row.sealed_key_id,
            &row.sealed_private,
            Aad::WebhookSigningKey { project_id: row.project_id, key_id: &row.key_id, preview: row.preview },
        )?;
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| AppError::internal("ed25519 key"))?;
        Ok(Self { key_id: row.key_id.clone(), pair })
    }

    /// `X-Signature`: base64 Ed25519 over `<timestamp>.<raw body>`.
    pub fn sign(&self, timestamp: i64, body: &[u8]) -> String {
        let mut message = Vec::with_capacity(body.len() + 21);
        message.extend_from_slice(timestamp.to_string().as_bytes());
        message.push(b'.');
        message.extend_from_slice(body);
        BASE64.encode(self.pair.sign(&message).as_ref())
    }
}

/// The signer of the project's current key of one kind: production's, or
/// the previews' (created when missing, so at a preview's first event).
pub async fn current_signer(state: &AppState, project_id: Uuid, preview: bool) -> AppResult<Signer> {
    if let Some(row) = repo::webhooks::current_key(&state.db, project_id, preview).await? {
        return Signer::open(state, &row);
    }
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, project_id).await?.ok_or_else(AppError::not_found)?;
    ensure(&mut tx, state, project_id, preview).await?;
    tx.commit().await?;
    let row = repo::webhooks::current_key(&state.db, project_id, preview).await?.ok_or_else(AppError::not_found)?;
    Signer::open(state, &row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ED25519, UnparsedPublicKey};

    #[test]
    fn signature_verifies_over_timestamp_and_body() {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap_or_else(|_| panic!("keygen"));
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap_or_else(|_| panic!("key"));
        let public = pair.public_key().as_ref().to_vec();
        let signer = Signer { key_id: key_id(&public), pair };
        assert!(signer.key_id.starts_with("whk_") && signer.key_id.len() == 20);
        let sig = BASE64.decode(signer.sign(1_700_000_000, b"{\"a\":1}").as_bytes()).unwrap_or_default();
        let key = UnparsedPublicKey::new(&ED25519, &public);
        assert!(key.verify(b"1700000000.{\"a\":1}", &sig).is_ok());
        assert!(key.verify(b"1700000001.{\"a\":1}", &sig).is_err(), "the timestamp is signed");
    }
}
