//! Argon2id password hashing with OWASP's low-memory parameters
//! (m=7168 KiB, t=5, p=1). Hashes made with other parameters, such as the
//! earlier m=19456 KiB, t=2, still verify and are flagged for rehash.
//!
//! Stored bcrypt hashes (`$2a$`, `$2b$`, `$2y$`, imported from Supabase,
//! migration.md) are verified too and always flagged for rehash, so the
//! first successful sign-in replaces them with Argon2id.
//!
//! Each hash needs ~7 MiB (`password/memory.rs`), so hashing runs on the blocking pool behind a
//! small semaphore (`PASSWORD_HASH_CONCURRENCY`, default one per core up to 4) with a short
//! queue of `QUEUE_PER_PERMIT` waiters per permit. When the queue is full
//! the request fails at once with `503 overloaded` and `Retry-After`, so a
//! login burst can neither grow memory nor pile up unbounded waiters.
//!
//! - A stored hash that needs more than [`ALONE_KIB`] (an imported Argon2id
//!   may ask for up to 64 MiB) is verified alone, with every slot held, so the
//!   slots together never need more than one such hash.
//! - Sign-ins go first: a hash for an admin call ([`PasswordService::hash_behind`])
//!   takes a slot only while no sign-in waits for one, and a project holds
//!   one at most.

mod memory;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use argon2::password_hash::phc::{Output, ParamsString, PasswordHash, Salt};
use argon2::{Algorithm, Argon2, Block, Params, PasswordVerifier, Version};
use subtle::ConstantTimeEq;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use self::memory::Memory;
use crate::crypto::random_array;
use crate::error::{AppError, AppResult};

const M_COST_KIB: u32 = 7_168;
const T_COST: u32 = 5;
const P_COST: u32 = 1;
/// Requests allowed to wait for each hashing permit before new ones are
/// refused.
pub const QUEUE_PER_PERMIT: usize = 16;
/// A stored hash that needs more memory than this (KiB) is verified alone.
pub const ALONE_KIB: u32 = 19 * 1024;
/// How long a hash behind the sign-ins waits for a slot before `503`.
const BEHIND_WAIT: Duration = Duration::from_secs(30);
/// How often a hash behind the sign-ins looks again.
const BEHIND_POLL: Duration = Duration::from_millis(5);

pub struct PasswordService {
    permits: Arc<Semaphore>,
    /// Requests holding or waiting for a permit, capped at `limit`.
    queued: Arc<AtomicUsize>,
    limit: usize,
    /// The slots: a hash verified alone takes all of them.
    concurrency: u32,
    /// Sign-ins waiting for a slot (not holding one yet).
    waiting: Arc<AtomicUsize>,
    /// The one place per project of the hashes behind the sign-ins.
    behind: Arc<Mutex<HashMap<Uuid, Arc<Semaphore>>>>,
    params: Params,
    /// Hash of a random password, verified when the account does not exist so
    /// that unknown emails take as long as wrong passwords.
    dummy_hash: Arc<str>,
    /// Hashes made or verified since start (tests, metrics).
    done: Arc<AtomicUsize>,
    memory: Arc<Memory>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verification {
    pub valid: bool,
    pub needs_rehash: bool,
}

fn hasher(params: Params) -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// The hash itself, in `memory` when there is some (its content does not matter), else in memory of its own.
fn derive(
    params: &Params,
    password: &[u8],
    salt: &[u8],
    memory: Option<&mut [Block]>,
) -> argon2::Result<[u8; Params::DEFAULT_OUTPUT_LEN]> {
    let mut out = [0; Params::DEFAULT_OUTPUT_LEN];
    let hasher = hasher(params.clone());
    match memory {
        Some(memory) => hasher.hash_password_into_with_memory(password, salt, &mut out, memory)?,
        None => hasher.hash_password_into(password, salt, &mut out)?,
    }
    Ok(out)
}

fn hash_blocking(params: &Params, password: &[u8], salt: &[u8; 16], memory: Option<&mut [Block]>) -> AppResult<String> {
    let failed = |e: &dyn std::fmt::Display| AppError::internal(format_args!("argon2 hash: {e}"));
    let out = derive(params, password, salt, memory).map_err(|e| failed(&e))?;
    let hash = PasswordHash {
        algorithm: Algorithm::Argon2id.ident(),
        version: Some(Version::V0x13.into()),
        params: ParamsString::try_from(params).map_err(|e| failed(&e))?,
        salt: Some(Salt::new(salt).map_err(|e| failed(&e))?),
        hash: Some(Output::new(&out).map_err(|e| failed(&e))?),
    };
    Ok(hash.to_string())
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

fn verify_blocking(
    params: &Params,
    password: &[u8],
    stored: &str,
    memory: Option<&mut [Block]>,
) -> AppResult<Verification> {
    if stored.starts_with("$2") {
        if !is_bcrypt(stored) {
            return Err(AppError::internal("stored bcrypt hash out of range"));
        }
        // Constant-time comparison inside `bcrypt::verify` (subtle).
        let valid = bcrypt::verify(password, stored).unwrap_or(false);
        return Ok(Verification { valid, needs_rehash: valid });
    }
    let parsed = PasswordHash::new(stored).map_err(|e| AppError::internal(format_args!("stored hash: {e}")))?;
    let current = matches_params(&parsed, params);
    let valid = match (&parsed.salt, &parsed.hash) {
        (Some(salt), Some(expected)) if current && is_ours(&parsed) => derive(params, password, salt, memory)
            .is_ok_and(|out| bool::from(out.as_slice().ct_eq(expected.as_bytes()))),
        _ => hasher(params.clone()).verify_password(password, &parsed).is_ok(),
    };
    Ok(Verification { valid, needs_rehash: valid && !current })
}

fn matches_params(hash: &PasswordHash, params: &Params) -> bool {
    let get = |name: &str| hash.params.get_decimal(name);
    hash.algorithm.as_str() == "argon2id"
        && get("m") == Some(params.m_cost())
        && get("t") == Some(params.t_cost())
        && get("p") == Some(params.p_cost())
}

/// Whether nothing but m, t and p went into `hash`, in the version and length [`hash_blocking`] writes: an
/// imported hash may name a key or more data, and then the library verifies it.
fn is_ours(hash: &PasswordHash) -> bool {
    hash.version == Some(Version::V0x13.into())
        && hash.params.iter().count() == 3
        && hash.hash.as_ref().is_some_and(|hash| hash.len() == Params::DEFAULT_OUTPUT_LEN)
}

/// Whether `stored` is an Argon2 hash that needs more than [`ALONE_KIB`].
fn needs_alone(stored: &str) -> bool {
    !stored.starts_with("$2")
        && PasswordHash::new(stored).is_ok_and(|h| h.params.get_decimal("m").is_some_and(|m| m > ALONE_KIB))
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
        let dummy = tokio::task::spawn_blocking(move || hash_blocking(&p, &random_password, &salt, None))
            .await
            .map_err(|e| AppError::internal(format_args!("argon2 task: {e}")))??;
        Ok(Self {
            permits: Arc::new(Semaphore::new(concurrency)),
            queued: Arc::new(AtomicUsize::new(0)),
            limit: concurrency * (1 + QUEUE_PER_PERMIT),
            concurrency: u32::try_from(concurrency).unwrap_or(u32::MAX),
            waiting: Arc::default(),
            behind: Arc::default(),
            params,
            dummy_hash: dummy.into(),
            done: Arc::default(),
            memory: Arc::default(),
        })
    }

    /// Takes a place in the bounded queue, then waits for a permit. A full
    /// queue answers `503 overloaded` without waiting.
    async fn admit(&self) -> AppResult<Admitted> {
        self.admit_many(1).await
    }

    /// [`Self::admit`] for `slots` slots at once (a hash verified alone).
    async fn admit_many(&self, slots: u32) -> AppResult<Admitted> {
        let ahead = self.queued.fetch_add(1, Ordering::AcqRel);
        let slot = Slot(self.queued.clone());
        if ahead >= self.limit {
            return Err(AppError::overloaded());
        }
        self.waiting.fetch_add(1, Ordering::AcqRel);
        let waiting = Slot(self.waiting.clone());
        let permit = self.permits.clone().acquire_many_owned(slots).await.map_err(AppError::internal)?;
        drop(waiting);
        Ok(Admitted { _permit: permit, _slot: slot, _project: None })
    }

    /// A slot for a hash of an admin call of `project`: only while no
    /// sign-in waits for one, and one per project at a time. `503
    /// overloaded` after [`BEHIND_WAIT`].
    async fn admit_behind(&self, project: Uuid) -> AppResult<Admitted> {
        let place = {
            let mut behind = self.behind.lock().unwrap_or_else(PoisonError::into_inner);
            behind.retain(|_, place| Arc::strong_count(place) > 1);
            behind.entry(project).or_insert_with(|| Arc::new(Semaphore::new(1))).clone()
        };
        let until = Instant::now() + BEHIND_WAIT;
        let project_permit = tokio::time::timeout_at(tokio::time::Instant::from_std(until), place.acquire_owned())
            .await
            .map_err(|_| AppError::overloaded())?
            .map_err(AppError::internal)?;
        loop {
            if self.waiting.load(Ordering::Acquire) == 0
                && let Ok(permit) = self.permits.clone().try_acquire_owned()
            {
                self.queued.fetch_add(1, Ordering::AcqRel);
                let slot = Slot(self.queued.clone());
                return Ok(Admitted { _permit: permit, _slot: slot, _project: Some(project_permit) });
            }
            if Instant::now() >= until {
                return Err(AppError::overloaded());
            }
            tokio::time::sleep(BEHIND_POLL).await;
        }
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
        self.blocking(permit, move |params, memory| hash_blocking(params, password.as_bytes(), &salt, memory)).await
    }

    /// [`Self::hash`] for an admin call of `project`, behind the sign-ins
    /// ([`Self::admit_behind`]).
    pub async fn hash_behind(&self, password: String, project: Uuid) -> AppResult<String> {
        crate::turns::outside();
        let permit = self.admit_behind(project).await?;
        self.done.fetch_add(1, Ordering::Relaxed);
        let salt = random_array::<16>()?;
        self.blocking(permit, move |params, memory| hash_blocking(params, password.as_bytes(), &salt, memory)).await
    }

    /// Runs `work`, one hash, on the blocking pool with memory for it.
    async fn blocking<T: Send + 'static>(
        &self,
        permit: Admitted,
        work: impl FnOnce(&Params, Option<&mut [Block]>) -> AppResult<T> + Send + 'static,
    ) -> AppResult<T> {
        let (params, memory) = (self.params.clone(), self.memory.clone());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut blocks = memory.take(params.block_count());
            let done = work(&params, blocks.as_deref_mut());
            memory.give_back(blocks);
            done
        })
        .await
        .map_err(|e| AppError::internal(format_args!("argon2 task: {e}")))?
    }

    /// Verifies `password` against `stored`; with `None` (or [`NO_PASSWORD`])
    /// a dummy hash is verified and the result is always invalid.
    pub async fn verify(&self, password: String, stored: Option<String>) -> AppResult<Verification> {
        let stored = stored.filter(|hash| hash != NO_PASSWORD);
        crate::turns::outside();
        let alone = stored.as_deref().is_some_and(needs_alone);
        let permit = if alone { self.admit_many(self.concurrency).await? } else { self.admit().await? };
        self.done.fetch_add(1, Ordering::Relaxed);
        let dummy = self.dummy_hash.clone();
        self.blocking(permit, move |params, memory| match stored {
            Some(hash) => verify_blocking(params, password.as_bytes(), &hash, memory),
            None => {
                verify_blocking(params, password.as_bytes(), &dummy, memory)?;
                Ok(Verification { valid: false, needs_rehash: false })
            }
        })
        .await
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
    /// The project's place of a hash behind the sign-ins.
    _project: Option<OwnedSemaphorePermit>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_of_more_than_19_mib_is_verified_alone() {
        let argon = |m: u32| {
            format!("$argon2id$v=19$m={m},t=3,p=4$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG9XS9wMjOF1Q")
        };
        assert!(needs_alone(&argon(65_536)));
        assert!(needs_alone(&argon(ALONE_KIB + 1)));
        assert!(!needs_alone(&argon(ALONE_KIB)));
        assert!(!needs_alone(&argon(M_COST_KIB)));
        assert!(!needs_alone("$2b$10$abcdefghijklmnopqrstuuJ0WGX6.0nYFKkV2uCFpdeVyf0T5jvTm"));
    }

    #[tokio::test]
    async fn a_hash_behind_the_sign_ins_waits_while_one_waits() {
        let service = Arc::new(PasswordService::with_params(1, 64, 1, 1).await.unwrap());
        let held = service.hold_slot().await.unwrap();
        let s = service.clone();
        let sign_in = tokio::spawn(async move { s.hash("first".into()).await.map(|_| Instant::now()) });
        while service.waiting.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
        let s = service.clone();
        let behind =
            tokio::spawn(async move { s.hash_behind("second".into(), Uuid::nil()).await.map(|_| Instant::now()) });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!behind.is_finished(), "no slot while the sign-in waits");
        drop(held);
        let (sign_in, behind) = (sign_in.await.unwrap().unwrap(), behind.await.unwrap().unwrap());
        assert!(sign_in <= behind, "the sign-in went first");
        assert_eq!(service.waiting.load(Ordering::Acquire), 0);
        assert_eq!(service.queued(), 0);
    }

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

    /// Memory that another hash left gives the library's own hash, for every password and salt.
    #[test]
    fn kept_memory_changes_no_hash() {
        use argon2::PasswordHasher;

        for (m, t, p) in [(64, 1, 1), (64, 3, 2), (M_COST_KIB, T_COST, P_COST)] {
            let Ok(params) = Params::new(m, t, p, None) else { panic!("params") };
            let mut memory = vec![Block::new(); params.block_count()];
            for (password, salt) in [("", [0; 16]), ("correct horse", [7; 16]), ("p\u{e4}ssword \u{1f511}", [255; 16])]
            {
                let Ok(theirs) = hasher(params.clone()).hash_password_with_salt(password.as_bytes(), &salt) else {
                    panic!("hash")
                };
                let ours = hash_blocking(&params, password.as_bytes(), &salt, Some(&mut memory)).ok();
                assert_eq!(ours, Some(theirs.to_string()));
                let ours = hash_blocking(&params, password.as_bytes(), &salt, None).ok();
                assert_eq!(ours, Some(theirs.to_string()));
                let stored = theirs.to_string();
                for (given, valid) in [(password, true), ("wrong", false)] {
                    let found = verify_blocking(&params, given.as_bytes(), &stored, Some(&mut memory)).ok();
                    assert_eq!(found, Some(Verification { valid, needs_rehash: false }));
                }
            }
        }
    }

    /// A hash that names more than m, t and p, or another length, is the library's to verify.
    #[tokio::test]
    async fn hashes_of_another_form_verify() {
        use argon2::password_hash::CustomizedPasswordHasher;

        let Ok(service) = PasswordService::with_params(1, 64, 1, 1).await else { panic!("init") };
        let small = || {
            let mut params = argon2::ParamsBuilder::new();
            params.m_cost(64).t_cost(1).p_cost(1);
            params
        };
        let (mut with_data, mut longer, earlier) = (small(), small(), small());
        with_data.data(argon2::AssociatedData::new(b"their data").unwrap_or_default());
        longer.output_len(48);
        for (builder, version) in [(with_data, 0x13), (longer, 0x13), (earlier, 0x10)] {
            let Ok(params) = builder.build() else { panic!("params") };
            let hash =
                Argon2::default().hash_password_customized(b"pw", &[3; 16], Some("argon2id"), Some(version), params);
            let Ok(hash) = hash.map(|h| h.to_string()) else { panic!("hash") };
            let ok = service.verify("pw".into(), Some(hash.clone())).await.ok();
            assert_eq!(ok.map(|v| v.valid), Some(true), "{hash}");
            let bad = service.verify("wrong".into(), Some(hash)).await.ok();
            assert_eq!(bad.map(|v| v.valid), Some(false));
        }
    }

    #[tokio::test]
    async fn memory_waits_only_while_hashes_follow_each_other() {
        let Ok(service) = PasswordService::with_params(2, 64, 1, 1).await else { panic!("init") };
        let hash = async || assert!(service.hash("pw".into()).await.is_ok());
        hash().await;
        assert_eq!(service.memory.waiting(), 0, "a hash that comes alone leaves nothing");
        hash().await;
        assert_eq!(service.memory.waiting(), 1);
        hash().await;
        assert_eq!(service.memory.waiting(), 1, "the next one took what was there");
        tokio::join!(hash(), hash());
        assert!((1..=2).contains(&service.memory.waiting()), "one for each that ran at once");
        let since = std::time::Instant::now();
        while service.memory.waiting() > 0 {
            assert!(since.elapsed() < memory::KEPT * 10, "it goes back to the system");
            tokio::time::sleep(memory::KEPT / 10).await;
        }
        assert!(since.elapsed() > memory::KEPT / 2, "but it waits first");
        hash().await;
        assert_eq!(service.memory.waiting(), 0);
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
