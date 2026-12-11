//! Argon2id password hashing (OWASP parameters m=19456 KiB, t=2, p=1).
//!
//! Each hash needs ~19 MiB, so hashing runs on the blocking pool behind a
//! small semaphore: concurrent logins queue instead of exhausting memory.

use std::sync::Arc;

use argon2::password_hash::phc::PasswordHash;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use tokio::sync::Semaphore;

use crate::crypto::random_array;
use crate::error::{AppError, AppResult};

const M_COST_KIB: u32 = 19_456;
const T_COST: u32 = 2;
const P_COST: u32 = 1;

pub struct PasswordService {
    permits: Arc<Semaphore>,
    params: Params,
    /// Hash of a random password, verified when the account does not exist so
    /// that unknown emails take as long as wrong passwords.
    dummy_hash: Arc<str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verification {
    pub valid: bool,
    pub needs_rehash: bool,
}

fn hasher(params: Params) -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn hash_blocking(params: Params, password: &[u8], salt: &[u8; 16]) -> AppResult<String> {
    hasher(params)
        .hash_password_with_salt(password, salt)
        .map(|hash| hash.to_string())
        .map_err(|e| AppError::internal(format_args!("argon2 hash: {e}")))
}

fn verify_blocking(params: Params, password: &[u8], stored: &str) -> AppResult<Verification> {
    let parsed = PasswordHash::new(stored).map_err(|e| AppError::internal(format_args!("stored hash: {e}")))?;
    let valid = hasher(params.clone()).verify_password(password, &parsed).is_ok();
    let needs_rehash = valid && !matches_params(&parsed, &params);
    Ok(Verification { valid, needs_rehash })
}

fn matches_params(hash: &PasswordHash, params: &Params) -> bool {
    let get = |name: &str| hash.params.get_decimal(name);
    hash.algorithm.as_str() == "argon2id"
        && get("m") == Some(params.m_cost())
        && get("t") == Some(params.t_cost())
        && get("p") == Some(params.p_cost())
}

impl PasswordService {
    pub async fn new(concurrency: usize) -> AppResult<Self> {
        Self::with_params(concurrency, M_COST_KIB, T_COST, P_COST).await
    }

    /// Lower-cost parameters are only used by the test-suite to keep it fast.
    pub async fn with_params(concurrency: usize, m_cost: u32, t_cost: u32, p_cost: u32) -> AppResult<Self> {
        let params = Params::new(m_cost, t_cost, p_cost, None)
            .map_err(|e| AppError::internal(format_args!("argon2 params: {e}")))?;
        let random_password = random_array::<32>()?;
        let salt = random_array::<16>()?;
        let p = params.clone();
        let dummy = tokio::task::spawn_blocking(move || hash_blocking(p, &random_password, &salt))
            .await
            .map_err(|e| AppError::internal(format_args!("argon2 task: {e}")))??;
        Ok(Self { permits: Arc::new(Semaphore::new(concurrency)), params, dummy_hash: dummy.into() })
    }

    pub async fn hash(&self, password: String) -> AppResult<String> {
        let permit = self.permits.clone().acquire_owned().await.map_err(AppError::internal)?;
        let salt = random_array::<16>()?;
        let params = self.params.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hash_blocking(params, password.as_bytes(), &salt)
        })
        .await
        .map_err(|e| AppError::internal(format_args!("argon2 task: {e}")))?
    }

    /// Verifies `password` against `stored`; with `None` a dummy hash is
    /// verified and the result is always invalid.
    pub async fn verify(&self, password: String, stored: Option<String>) -> AppResult<Verification> {
        let permit = self.permits.clone().acquire_owned().await.map_err(AppError::internal)?;
        let params = self.params.clone();
        let dummy = self.dummy_hash.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            match stored {
                Some(hash) => verify_blocking(params, password.as_bytes(), &hash),
                None => {
                    verify_blocking(params, password.as_bytes(), &dummy)?;
                    Ok(Verification { valid: false, needs_rehash: false })
                }
            }
        })
        .await
        .map_err(|e| AppError::internal(format_args!("argon2 task: {e}")))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hash_and_verify() {
        let Ok(service) = PasswordService::with_params(1, 64, 1, 1).await else { panic!("init") };
        let Ok(hash) = service.hash("correct horse".into()).await else { panic!("hash") };
        assert!(hash.starts_with("$argon2id$v=19$m=64,t=1,p=1$"));
        let ok = service.verify("correct horse".into(), Some(hash.clone())).await.ok();
        assert_eq!(ok, Some(Verification { valid: true, needs_rehash: false }));
        let bad = service.verify("wrong".into(), Some(hash)).await.ok();
        assert_eq!(bad.map(|v| v.valid), Some(false));
        let missing = service.verify("x".into(), None).await.ok();
        assert_eq!(missing.map(|v| v.valid), Some(false));
    }

    #[tokio::test]
    async fn production_params_are_owasp() {
        let Ok(service) = PasswordService::new(1).await else { panic!("init") };
        let Ok(hash) = service.hash("pw-for-params".into()).await else { panic!("hash") };
        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{hash}");
        // A hash made with weaker parameters is flagged for upgrade.
        let Ok(weak) = PasswordService::with_params(1, 64, 1, 1).await else { panic!("init") };
        let Ok(old) = weak.hash("pw".into()).await else { panic!("hash") };
        let v = service.verify("pw".into(), Some(old)).await.ok();
        assert_eq!(v, Some(Verification { valid: true, needs_rehash: true }));
    }
}
