//! Argon2id password hashing with OWASP's low-memory parameters
//! (m=7168 KiB, t=5, p=1). Hashes made with other parameters, such as the
//! earlier m=19456 KiB, t=2, still verify and are flagged for rehash.
//!
//! Stored bcrypt hashes (`$2a$`, `$2b$`, `$2y$`, imported from Supabase,
//! migration.md) are verified too and always flagged for rehash, so the
//! first successful sign-in replaces them with Argon2id.
//!
//! Each hash needs ~7 MiB, so hashing runs on the blocking pool behind a
//! small semaphore (`PASSWORD_HASH_CONCURRENCY`, default one per core up to 4) with a short
//! queue of `QUEUE_PER_PERMIT` waiters per permit. When the queue is full
//! the request fails at once with `503 overloaded` and `Retry-After`, so a
//! login burst can neither grow memory nor pile up unbounded waiters.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use argon2::password_hash::phc::PasswordHash;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::crypto::random_array;
use crate::error::{AppError, AppResult};

const M_COST_KIB: u32 = 7_168;
const T_COST: u32 = 5;
const P_COST: u32 = 1;
/// Requests allowed to wait for each hashing permit before new ones are
/// refused.
pub const QUEUE_PER_PERMIT: usize = 16;

pub struct PasswordService {
    permits: Arc<Semaphore>,
    /// Requests holding or waiting for a permit, capped at `limit`.
    queued: Arc<AtomicUsize>,
    limit: usize,
    params: Params,
    /// Hash of a random password, verified when the account does not exist so
    /// that unknown emails take as long as wrong passwords.
    dummy_hash: Arc<str>,
    /// Hashes made or verified since start (tests, metrics).
    done: Arc<AtomicUsize>,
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

/// Bcrypt costs accepted from imports: 2^4–2^14 rounds. A higher cost
/// would let one stored hash pin a hashing thread for minutes.
pub const BCRYPT_COSTS: std::ops::RangeInclusive<u32> = 4..=14;

/// Whether `hash` is a bcrypt hash this service verifies (format and cost).
pub fn is_bcrypt(hash: &str) -> bool {
    let bytes = hash.as_bytes();
    bytes.len() == 60
        && matches!(&bytes[..4], b"$2a$" | b"$2b$" | b"$2y$")
        && bytes[6] == b'$'
        && std::str::from_utf8(&bytes[4..6])
            .ok()
            .and_then(|c| c.parse::<u32>().ok())
            .is_some_and(|c| BCRYPT_COSTS.contains(&c))
        && bytes[7..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'/')
}

fn verify_blocking(params: Params, password: &[u8], stored: &str) -> AppResult<Verification> {
    if stored.starts_with("$2") {
        if !is_bcrypt(stored) {
            return Err(AppError::internal("stored bcrypt hash out of range"));
        }
        // Constant-time comparison inside `bcrypt::verify` (subtle).
        let valid = bcrypt::verify(password, stored).unwrap_or(false);
        return Ok(Verification { valid, needs_rehash: valid });
    }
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

/// The `password_hash` of an account that has no password (a console
/// account made by a GitHub, Google or email-link sign-in): no password
/// verifies against it, exactly like a wrong one.
pub const NO_PASSWORD: &str = "!no-password";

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
        Ok(Self {
            permits: Arc::new(Semaphore::new(concurrency)),
            queued: Arc::new(AtomicUsize::new(0)),
            limit: concurrency * (1 + QUEUE_PER_PERMIT),
            params,
            dummy_hash: dummy.into(),
            done: Arc::default(),
        })
    }

    /// Takes a place in the bounded queue, then waits for a permit. A full
    /// queue answers `503 overloaded` without waiting.
    async fn admit(&self) -> AppResult<Admitted> {
        let ahead = self.queued.fetch_add(1, Ordering::AcqRel);
        let slot = Slot(self.queued.clone());
        if ahead >= self.limit {
            return Err(AppError::overloaded());
        }
        let permit = self.permits.clone().acquire_owned().await.map_err(AppError::internal)?;
        Ok(Admitted { _permit: permit, _slot: slot })
    }

    /// Takes one hashing slot until the returned permit is dropped, so a
    /// test can line requests up behind it without timing them.
    #[doc(hidden)]
    pub async fn hold_slot(&self) -> AppResult<OwnedSemaphorePermit> {
        self.permits.clone().acquire_owned().await.map_err(AppError::internal)
    }

    /// Requests waiting for or holding a hashing slot through the queue
    /// (not [`Self::hold_slot`]).
    #[doc(hidden)]
    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }

    /// Hashes made or verified since start.
    pub fn hashes(&self) -> usize {
        self.done.load(Ordering::Relaxed)
    }

    pub async fn hash(&self, password: String) -> AppResult<String> {
        // Seconds of CPU: a background pass gives its turn back first (`turns.rs`).
        crate::turns::outside();
        let permit = self.admit().await?;
        self.done.fetch_add(1, Ordering::Relaxed);
        let salt = random_array::<16>()?;
        let params = self.params.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hash_blocking(params, password.as_bytes(), &salt)
        })
        .await
        .map_err(|e| AppError::internal(format_args!("argon2 task: {e}")))?
    }

    /// Verifies `password` against `stored`; with `None` (or [`NO_PASSWORD`])
    /// a dummy hash is verified and the result is always invalid.
    pub async fn verify(&self, password: String, stored: Option<String>) -> AppResult<Verification> {
        let stored = stored.filter(|hash| hash != NO_PASSWORD);
        crate::turns::outside();
        let permit = self.admit().await?;
        self.done.fetch_add(1, Ordering::Relaxed);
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

/// A place in the queue, given back on drop (also when the request is
/// cancelled while waiting).
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A permit and its queue place, held until the blocking hash finishes.
struct Admitted {
    _permit: OwnedSemaphorePermit,
    _slot: Slot,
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
        let none = service.verify(NO_PASSWORD.into(), Some(NO_PASSWORD.into())).await.ok();
        assert_eq!(none, Some(Verification { valid: false, needs_rehash: false }));
    }

    #[tokio::test]
    async fn bcrypt_hashes_verify_and_need_a_rehash() {
        let Ok(service) = PasswordService::with_params(1, 64, 1, 1).await else { panic!("init") };
        // `$2a$` as Supabase (GoTrue) writes them, and the `$2b$`/`$2y$` spellings.
        let Ok(hash) = bcrypt::hash("old supabase password", 4) else { panic!("bcrypt") };
        assert!(hash.starts_with("$2b$04$"), "{hash}");
        for prefix in ["$2a$", "$2b$", "$2y$"] {
            let stored = format!("{prefix}{}", &hash[4..]);
            assert!(is_bcrypt(&stored));
            let ok = service.verify("old supabase password".into(), Some(stored.clone())).await.ok();
            assert_eq!(ok, Some(Verification { valid: true, needs_rehash: true }), "{prefix}");
            let bad = service.verify("wrong".into(), Some(stored)).await.ok();
            assert_eq!(bad, Some(Verification { valid: false, needs_rehash: false }));
        }
        // Costs outside 4–14 and malformed hashes are refused before hashing.
        let slow = format!("$2a$15${}", &hash[7..]);
        assert!(!is_bcrypt(&slow));
        assert!(service.verify("x".into(), Some(slow)).await.is_err());
        assert!(!is_bcrypt("$2a$10$short"));
        assert!(!is_bcrypt(&format!("$2x${}", &hash[4..])));
    }

    #[tokio::test]
    async fn production_params_are_owasp() {
        let Ok(service) = PasswordService::new(1).await else { panic!("init") };
        let Ok(hash) = service.hash("pw-for-params".into()).await else { panic!("hash") };
        assert!(hash.starts_with("$argon2id$v=19$m=7168,t=5,p=1$"), "{hash}");
        // A hash made with weaker parameters is flagged for upgrade.
        let Ok(weak) = PasswordService::with_params(1, 64, 1, 1).await else { panic!("init") };
        let Ok(old) = weak.hash("pw".into()).await else { panic!("hash") };
        let v = service.verify("pw".into(), Some(old)).await.ok();
        assert_eq!(v, Some(Verification { valid: true, needs_rehash: true }));
    }

    #[tokio::test]
    async fn earlier_owasp_hashes_verify_and_are_upgraded() {
        let Ok(service) = PasswordService::new(1).await else { panic!("init") };
        let Ok(old) = PasswordService::with_params(1, 19_456, 2, 1).await else { panic!("init") };
        let Ok(hash) = old.hash("pw".into()).await else { panic!("hash") };
        let v = service.verify("pw".into(), Some(hash)).await.ok();
        assert_eq!(v, Some(Verification { valid: true, needs_rehash: true }));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_full_queue_is_refused_with_503() {
        let Ok(service) = PasswordService::with_params(1, 64, 1, 1).await else { panic!("init") };
        let service = Arc::new(service);
        // Hold the permit and fill every queue place.
        let Ok(held) = service.admit().await else { panic!("admit") };
        let mut waiting = Vec::new();
        for _ in 0..QUEUE_PER_PERMIT {
            let s = service.clone();
            waiting.push(tokio::spawn(async move { s.hash("pw".into()).await.is_ok() }));
        }
        while service.queued.load(Ordering::Acquire) < service.limit {
            tokio::task::yield_now().await;
        }
        let Err(err) = service.hash("pw".into()).await else { panic!("a full queue must refuse") };
        assert_eq!(err.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        drop(held);
        for w in waiting {
            assert!(w.await.unwrap_or(false), "queued requests finish once the permit is free");
        }
        assert_eq!(service.queued.load(Ordering::Acquire), 0);
        assert!(service.hash("pw".into()).await.is_ok());
    }
}
