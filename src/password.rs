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
//!   may ask for up to 64 MiB) is verified alone: one such verification at a
//!   time in the whole process, in one slot, so the ordinary ones go on in the
//!   others and memory stays at one such hash beside the ordinary ones. It
//!   takes its slot only in a quiet moment, when no ordinary verification
//!   waits and none came or ended within [`ALONE_QUIET`], one at a time per
//!   project;
//!   after one, the project's next waits [`ALONE_SPACING`] times as long as
//!   it took, and none waits longer than [`ALONE_WAIT`]: then `503
//!   overloaded`. Fifty wrong passwords against such accounts cost their
//!   project a queue and the others nothing.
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
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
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
/// How long a verification alone ([`ALONE_KIB`]) waits for its turn before
/// `503`.
pub const ALONE_WAIT: Duration = Duration::from_secs(5);
/// After a verification alone, its project's next waits this many times as
/// long as it took.
pub const ALONE_SPACING: u32 = 3;
/// A verification alone starts only when no ordinary one came or ended
/// within this: between the sign-ins of a client that signs in one after
/// another the slots are free for a moment, and one that started there
/// would hold up the next by its whole length.
pub const ALONE_QUIET: Duration = Duration::from_millis(50);

pub struct PasswordService {
    permits: Arc<Semaphore>,
    /// Requests holding or waiting for a permit, capped at `limit`.
    queued: Arc<AtomicUsize>,
    limit: usize,
    /// One verification alone ([`ALONE_KIB`]) at a time in the process.
    costly: Arc<Semaphore>,
    /// Sign-ins waiting for a slot (not holding one yet).
    waiting: Arc<AtomicUsize>,
    /// The one place per project of the hashes behind the sign-ins.
    behind: Arc<Mutex<HashMap<Uuid, Arc<Semaphore>>>>,
    /// The turns of the verifications alone, per project (`None`: outside
    /// any project, the console's).
    alone: Arc<Mutex<HashMap<Option<Uuid>, Arc<AloneTurn>>>>,
    /// Woken when a slot is given back or a sign-in stops waiting: what
    /// waits for free slots ([`Self::free_slots`]) looks again.
    wake: Arc<Notify>,
    /// When a verification last came or ended ([`ALONE_QUIET`]).
    stirred: Arc<Mutex<Instant>>,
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

/// Argon2id of a hash that comes from elsewhere: the most memory (KiB), passes and lanes.
const IMPORTED_M_MAX: u32 = 65_536;
const IMPORTED_T_MAX: u32 = 10;
const IMPORTED_P_MAX: u32 = 4;
/// Its memory times passes (KiB): the work of one verification, at most that of m=64 MiB, t=4.
const IMPORTED_MT_MAX: u32 = 262_144;

/// Whether a hash that was made elsewhere may be stored: bcrypt of cost 4–14, or Argon2id within
/// [`IMPORTED_M_MAX`], [`IMPORTED_T_MAX`], [`IMPORTED_P_MAX`] and [`IMPORTED_MT_MAX`]. Its cost is read
/// here, before anything is hashed or stored: one that asks for 4 GiB would take the server down at that
/// user's sign-in.
pub fn is_importable(hash: &str) -> bool {
    if is_bcrypt(hash) {
        return true;
    }
    let Ok(parsed) = PasswordHash::new(hash) else { return false };
    let get = |name: &str| parsed.params.get_decimal(name);
    parsed.algorithm.as_str() == "argon2id"
        && parsed.version == Some(19)
        && parsed.salt.is_some()
        && parsed.hash.as_ref().is_some_and(|h| (16..=64).contains(&h.len()))
        && get("m").is_some_and(|m| (8..=IMPORTED_M_MAX).contains(&m))
        && get("t").is_some_and(|t| (1..=IMPORTED_T_MAX).contains(&t))
        && get("p").is_some_and(|p| (1..=IMPORTED_P_MAX).contains(&p))
        && get("m").zip(get("t")).is_some_and(|(m, t)| m.saturating_mul(t) <= IMPORTED_MT_MAX)
}

/// Whether the hash of a recovery code that was made elsewhere may be stored: Argon2id with at most the memory and work
/// of GoTrue's (m=19 MiB, t=2). A code that somebody types is compared with every one that is left.
pub fn is_importable_code(hash: &str) -> bool {
    let work = |parsed: PasswordHash| {
        let get = |name: &str| parsed.params.get_decimal(name);
        get("m").zip(get("t")).is_some_and(|(m, t)| m <= ALONE_KIB && m * t <= 2 * ALONE_KIB)
    };
    hash.starts_with("$argon2id$") && is_importable(hash) && PasswordHash::new(hash).is_ok_and(work)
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
            costly: Arc::new(Semaphore::new(1)),
            waiting: Arc::default(),
            behind: Arc::default(),
            alone: Arc::default(),
            wake: Arc::default(),
            stirred: Arc::new(Mutex::new(Instant::now())),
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

    /// [`Self::admit`] for `slots` slots at once.
    async fn admit_many(&self, slots: u32) -> AppResult<Admitted> {
        stir(&self.stirred);
        let ahead = self.queued.fetch_add(1, Ordering::AcqRel);
        let slot = Slot(self.queued.clone());
        if ahead >= self.limit {
            return Err(AppError::overloaded());
        }
        self.waiting.fetch_add(1, Ordering::AcqRel);
        let waiting = Waiting(self.waiting.clone(), self.wake.clone());
        let permit = self.permits.clone().acquire_many_owned(slots).await.map_err(AppError::internal)?;
        drop(waiting);
        Ok(self.admitted(permit, Some(slot), None))
    }

    fn admitted(
        &self,
        permit: OwnedSemaphorePermit,
        slot: Option<Slot>,
        project: Option<OwnedSemaphorePermit>,
    ) -> Admitted {
        Admitted {
            permit: Some(permit),
            _slot: slot,
            _project: project,
            wake: self.wake.clone(),
            stirred: self.stirred.clone(),
        }
    }

    /// `slots` slots, taken once no sign-in waits, none came or ended
    /// within `quiet`, and they are free; looks again at each change
    /// ([`Self::wake`]) and when the quiet is long enough, until `until`,
    /// then `503`.
    async fn free_slots(&self, slots: u32, quiet: Duration, until: Instant) -> AppResult<OwnedSemaphorePermit> {
        loop {
            let changed = self.wake.notified();
            tokio::pin!(changed);
            // Registered before the look: a change between the two wakes it.
            changed.as_mut().enable();
            let calm_at = *self.stirred.lock().unwrap_or_else(PoisonError::into_inner) + quiet;
            let now = Instant::now();
            if now >= calm_at
                && self.waiting.load(Ordering::Acquire) == 0
                && let Ok(permit) = self.permits.clone().try_acquire_many_owned(slots)
            {
                return Ok(permit);
            }
            if now >= until {
                return Err(AppError::overloaded());
            }
            let look_again = if calm_at > now { calm_at.min(until) } else { until };
            let _ = tokio::time::timeout_at(tokio::time::Instant::from_std(look_again), changed).await;
        }
    }

    /// The turn of a verification alone for `project`: its place (one at a
    /// time), the wait after the last, the process's one place for such
    /// verifications, then one slot while no ordinary verification waits.
    /// `503 overloaded` if that is not within [`ALONE_WAIT`].
    async fn admit_alone(&self, project: Option<Uuid>) -> AppResult<(Admitted, AlonePlaces, Arc<AloneTurn>)> {
        let until = Instant::now() + ALONE_WAIT;
        let turn = {
            let mut alone = self.alone.lock().unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            alone.retain(|_, turn| Arc::strong_count(turn) > 1 || turn.next().is_some_and(|next| next > now));
            alone.entry(project).or_default().clone()
        };
        let place = tokio::time::timeout_at(tokio::time::Instant::from_std(until), turn.place.clone().acquire_owned())
            .await
            .map_err(|_| AppError::overloaded())?
            .map_err(AppError::internal)?;
        if let Some(next) = turn.next() {
            if next > until {
                return Err(AppError::overloaded());
            }
            tokio::time::sleep_until(tokio::time::Instant::from_std(next)).await;
        }
        let costly =
            tokio::time::timeout_at(tokio::time::Instant::from_std(until), self.costly.clone().acquire_owned())
                .await
                .map_err(|_| AppError::overloaded())?
                .map_err(AppError::internal)?;
        let ahead = self.queued.fetch_add(1, Ordering::AcqRel);
        let slot = Slot(self.queued.clone());
        if ahead >= self.limit {
            return Err(AppError::overloaded());
        }
        let permit = self.free_slots(1, ALONE_QUIET, until).await?;
        Ok((self.admitted(permit, Some(slot), None), AlonePlaces { _project: place, _process: costly }, turn))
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
        let permit = self.free_slots(1, Duration::ZERO, until).await?;
        self.queued.fetch_add(1, Ordering::AcqRel);
        let slot = Slot(self.queued.clone());
        Ok(self.admitted(permit, Some(slot), Some(project_permit)))
    }

    /// Takes one hashing slot until the returned value is dropped, so a
    /// test can line requests up behind it without timing them.
    #[doc(hidden)]
    pub async fn hold_slot(&self) -> AppResult<impl Drop> {
        let permit = self.permits.clone().acquire_owned().await.map_err(AppError::internal)?;
        Ok(self.admitted(permit, None, None))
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
        self.verify_in(None, password, stored).await
    }

    /// [`Self::verify`] for an account of `project`, whose verifications
    /// alone ([`ALONE_KIB`]) wait their turns together.
    pub async fn verify_in(
        &self,
        project: Option<Uuid>,
        password: String,
        stored: Option<String>,
    ) -> AppResult<Verification> {
        let stored = stored.filter(|hash| hash != NO_PASSWORD);
        crate::turns::outside();
        let alone = stored.as_deref().is_some_and(needs_alone);
        let dummy = self.dummy_hash.clone();
        let work = move |params: &Params, memory: Option<&mut [Block]>| match stored {
            Some(hash) => verify_blocking(params, password.as_bytes(), &hash, memory),
            None => {
                verify_blocking(params, password.as_bytes(), &dummy, memory)?;
                Ok(Verification { valid: false, needs_rehash: false })
            }
        };
        if !alone {
            let permit = self.admit().await?;
            self.done.fetch_add(1, Ordering::Relaxed);
            return self.blocking(permit, work).await;
        }
        let (permit, places, turn) = self.admit_alone(project).await?;
        self.done.fetch_add(1, Ordering::Relaxed);
        // Timed and spaced where it runs: a request that goes away does not
        // spare its project the wait.
        self.blocking(permit, move |params, memory| {
            let started = Instant::now();
            let done = work(params, memory);
            turn.ran(started.elapsed());
            drop(places);
            done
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

/// A sign-in waiting for a slot; its end wakes what waits for free slots.
struct Waiting(Arc<AtomicUsize>, Arc<Notify>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
        self.1.notify_waiters();
    }
}

/// A permit and its queue place, held until the blocking hash finishes.
struct Admitted {
    permit: Option<OwnedSemaphorePermit>,
    /// `None`: held by a test, which is nobody in the queue.
    _slot: Option<Slot>,
    /// The project's place of a hash behind the sign-ins.
    _project: Option<OwnedSemaphorePermit>,
    wake: Arc<Notify>,
    stirred: Arc<Mutex<Instant>>,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        // The slot first, then the wake: who wakes finds it free.
        drop(self.permit.take());
        stir(&self.stirred);
        self.wake.notify_waiters();
    }
}

fn stir(stirred: &Mutex<Instant>) {
    *stirred.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
}

/// The places of a verification alone, held until it ends: its project's
/// and the process's.
struct AlonePlaces {
    _project: OwnedSemaphorePermit,
    _process: OwnedSemaphorePermit,
}

/// A project's turn of the verifications alone.
struct AloneTurn {
    /// One at a time.
    place: Arc<Semaphore>,
    /// Not before then, the next.
    next: Mutex<Option<Instant>>,
}

impl Default for AloneTurn {
    fn default() -> Self {
        Self { place: Arc::new(Semaphore::new(1)), next: Mutex::default() }
    }
}

impl AloneTurn {
    fn next(&self) -> Option<Instant> {
        *self.next.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One ran for `took`: the next waits [`ALONE_SPACING`] times that.
    fn ran(&self, took: Duration) {
        let next = Instant::now() + took.saturating_mul(ALONE_SPACING);
        *self.next.lock().unwrap_or_else(PoisonError::into_inner) = Some(next);
    }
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

    #[test]
    fn a_recovery_code_of_an_import_costs_no_more_than_gotrues() {
        let argon = |m: u32, t: u32| {
            format!("$argon2id$v=19$m={m},t={t},p=1$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b+dWRWJTmaaJObG9XS9wMjOF1Q")
        };
        for (m, t) in [(19_456, 2), (7_168, 5), (64, 1)] {
            assert!(is_importable_code(&argon(m, t)), "{m} {t}");
        }
        for (m, t) in [(19_457, 1), (19_456, 3), (65_536, 1), (7_168, 6), (0, 1), (u32::MAX, u32::MAX)] {
            assert!(!is_importable_code(&argon(m, t)), "{m} {t}");
        }
        let bcrypt = "$2b$10$abcdefghijklmnopqrstuuJ0WGX6.0nYFKkV2uCFpdeVyf0T5jvTm";
        assert!(is_importable(bcrypt) && !is_importable_code(bcrypt));
        for no in ["", "abcdefgh", "$argon2id$", "$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ"] {
            assert!(!is_importable_code(no), "{no}");
        }
    }

    #[tokio::test]
    async fn a_hash_behind_the_sign_ins_waits_while_one_waits() {
        let service = Arc::new(PasswordService::with_params(1, 64, 1, 1).await.unwrap());
        let held = service.hold_slot().await.unwrap();
        let s = service.clone();
        let sign_in = tokio::spawn(async move { s.admit().await });
        others_run().await;
        assert_eq!(service.waiting.load(Ordering::Acquire), 1);
        let s = service.clone();
        let behind = tokio::spawn(async move { s.hash_behind("second".into(), Uuid::nil()).await });
        others_run().await;
        drop(held);
        // The sign-in has the one slot now: had the other gone first, its hash would be counted.
        let first = sign_in.await.unwrap().unwrap();
        others_run().await;
        assert_eq!(service.hashes(), 0, "the sign-in went first");
        drop(first);
        behind.await.unwrap().unwrap();
        assert_eq!((service.hashes(), service.queued(), service.waiting.load(Ordering::Acquire)), (1, 0, 0));
    }

    /// An Argon2id hash of "pw" just above [`ALONE_KIB`].
    fn big() -> String {
        let Ok(params) = Params::new(ALONE_KIB + 1, 1, 1, None) else { panic!("params") };
        let Ok(hash) = hash_blocking(&params, b"pw", &[9; 16], None) else { panic!("hash") };
        hash
    }

    #[tokio::test]
    async fn a_verification_alone_waits_for_the_ordinary_ones_and_its_projects_turn() {
        let service = Arc::new(PasswordService::with_params(2, 64, 1, 1).await.unwrap());
        let (big, small) = (big(), service.hash("pw".into()).await.unwrap());
        let (a, b) = (Some(Uuid::now_v7()), Some(Uuid::now_v7()));
        // An ordinary one waits: the one alone comes after it.
        let held = [service.hold_slot().await.unwrap(), service.hold_slot().await.unwrap()];
        let s = service.clone();
        let ordinary = tokio::spawn(async move { s.verify("pw".into(), Some(small)).await.map(|_| Instant::now()) });
        while service.waiting.load(Ordering::Acquire) == 0 {
            tokio::task::yield_now().await;
        }
        let (s, hash) = (service.clone(), big.clone());
        let alone = tokio::spawn(async move { s.verify_in(a, "pw".into(), Some(hash)).await.map(|_| Instant::now()) });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(held);
        let (ordinary, alone) = (ordinary.await.unwrap().unwrap(), alone.await.unwrap().unwrap());
        assert!(ordinary <= alone, "the ordinary one went first");
        // The project's next waits three times as long as the last took; another project does not.
        let next = service.alone.lock().unwrap().get(&a).and_then(|turn| turn.next()).expect("a turn");
        assert!(next > Instant::now());
        let started = Instant::now();
        assert!(service.verify_in(b, "pw".into(), Some(big.clone())).await.unwrap().valid);
        let other = started.elapsed();
        assert!(service.verify_in(a, "pw".into(), Some(big.clone())).await.unwrap().valid);
        assert!(Instant::now() >= next, "after the project's turn");
        assert!(other < started.elapsed());
        // A turn later than the longest wait: 503 at once.
        service.alone.lock().unwrap().get(&a).expect("a turn").ran(ALONE_WAIT);
        let refused = service.verify_in(a, "pw".into(), Some(big)).await;
        assert!(refused.is_err_and(|e| e.status() == http::StatusCode::SERVICE_UNAVAILABLE));
        assert_eq!((service.queued(), service.waiting.load(Ordering::Acquire)), (0, 0));
    }

    /// Runs the other tasks for a while; no time is measured.
    async fn others_run() {
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_verification_alone_takes_one_slot_and_one_runs_at_a_time() {
        let service = Arc::new(PasswordService::with_params(2, 64, 1, 1).await.unwrap());
        let (a, b) = (Some(Uuid::now_v7()), Some(Uuid::now_v7()));
        // Held where it would run: one slot and the process's place.
        let (first, places, _turn) = service.admit_alone(a).await.unwrap();
        assert_eq!(service.permits.available_permits(), 1, "one slot, not all");
        // An ordinary one gets the other slot at once, beside it.
        let s = service.clone();
        let ordinary = tokio::spawn(async move { s.admit().await.map(drop) });
        others_run().await;
        assert!(ordinary.is_finished(), "the ordinary one did not wait");
        ordinary.await.unwrap().unwrap();
        // A second one alone, of another project, does not start before the first has ended.
        let s = service.clone();
        let second =
            tokio::spawn(async move { s.admit_alone(b).await.map(|(permit, places, _)| drop((permit, places))) });
        others_run().await;
        assert!(!second.is_finished(), "one at a time in the process");
        assert_eq!(service.permits.available_permits(), 1, "and it holds no slot meanwhile");
        drop((first, places));
        second.await.unwrap().unwrap();
        assert_eq!((service.queued(), service.permits.available_permits()), (0, 2));
    }

    #[tokio::test]
    async fn with_one_slot_a_verification_alone_holds_up_the_ordinary_ones() {
        let service = Arc::new(PasswordService::with_params(1, 64, 1, 1).await.unwrap());
        let (first, places, _turn) = service.admit_alone(Some(Uuid::now_v7())).await.unwrap();
        let s = service.clone();
        let ordinary = tokio::spawn(async move { s.admit().await.map(drop) });
        others_run().await;
        assert!(!ordinary.is_finished(), "its one slot is taken");
        drop((first, places));
        ordinary.await.unwrap().unwrap();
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
