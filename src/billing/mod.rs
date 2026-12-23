//! Ledger and Billing (iteration 6, `contract/billing.md`): balances and
//! payments of the end users of the apps a workspace hosts.
//!
//! - [`config`]: the operator's switches (`LEDGER`, provider base URLs).
//! - [`schema`]: the `ledger` and `billing` schemas of a Workspace DB.
//! - [`model`]: the words of the contract (providers, methods, statuses).
//! - [`ledger`]: balances: idempotent credit and debit, entries, the
//!   integrity check.
//!
//! The platform orchestrates and never holds money; amounts are whole
//! numbers of the currency's minor unit everywhere (`i64`, never a float).

pub mod access;
pub mod config;
pub mod ending;
pub mod jobs;
pub mod ledger;
pub mod links;
pub mod model;
pub mod pages;
pub mod payments;
pub mod provider;
pub mod runtime;
pub mod schema;

pub use ending::end_accounts;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OnceCell, OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use crate::cache::TtlCache;
use crate::error::{AppError, AppResult};
use crate::ratelimit::Limiter;
use crate::repo::enduser::SecretKeyOwner;
use crate::repo::ledgers::LedgerRow;
use crate::state::AppState;
use crate::wsdb::Conn;

/// `409 billing_not_ready` unless end-user sign-in (and so billing) is
/// available on this instance.
pub fn ensure_ready(state: &AppState) -> AppResult<()> {
    if state.config.billing_enabled() { Ok(()) } else { Err(AppError::billing_not_ready()) }
}

/// `409 ledger_not_enabled` unless the operator turned balances on.
pub fn ensure_ledger(state: &AppState) -> AppResult<()> {
    ensure_ready(state)?;
    if state.config.billing.ledger { Ok(()) } else { Err(AppError::ledger_not_enabled()) }
}

/// Whose money a secret key's ledger calls use: the real ledgers with
/// production's key, the project's previews' with a preview's, once the
/// Workspace DB has their tables. Until then a preview's key is refused as
/// before (`403 not_in_preview`): it must never reach the real balances.
pub async fn money_of(state: &AppState, workspace_id: Uuid, owner: &SecretKeyOwner) -> AppResult<ledger::Money> {
    let money = ledger::Money::of_environment(&owner.environment_kind, owner.project_id, owner.environment_id);
    if money.is_real() {
        return Ok(money);
    }
    let migration = crate::db::migrations::PREVIEW_LEDGERS;
    match crate::repo::enduser::workspace_database(&state.db, workspace_id, migration).await? {
        Some((_, _, true)) => Ok(money),
        _ => Err(AppError::not_in_preview()),
    }
}

/// The ref of the workspace's Workspace DB once the billing schema is in it,
/// up to the last migration billing reads
/// ([`crate::db::migrations::ENDED_ACCOUNTS`]: lists and events name an
/// ended account through `auth_private.ended_accounts`): `409 auth_disabled`
/// without end-user sign-in, `409 database_not_ready` while the database or
/// its migrations are not there yet. While an update applies them, the
/// request first waits for them (`enduser::schema_wait`, up to 10 s).
pub async fn workspace_db_ref(state: &AppState, workspace_id: Uuid) -> AppResult<String> {
    if let Some(cached) = state.billing.refs.get(&workspace_id) {
        return Ok(cached);
    }
    let enabled = crate::repo::enduser::settings(&state.db, workspace_id).await?.is_some_and(|s| s.enabled);
    if !enabled {
        return Err(AppError::auth_disabled());
    }
    let migration = crate::db::migrations::ENDED_ACCOUNTS;
    let mut waited = false;
    loop {
        let epoch = state.billing.refs.epoch();
        match crate::repo::enduser::workspace_database(&state.db, workspace_id, migration).await? {
            Some((db_ref, status, true)) if status == "ready" => {
                state.billing.refs.insert_if_epoch(epoch, workspace_id, db_ref.clone());
                return Ok(db_ref);
            }
            // An update is applying its migrations: wait for them once, as
            // sign-in does, holding no connection (an app's debit, a
            // provider's notification are answered after it, not refused).
            Some((db_ref, status, false)) if status == "ready" && !waited => {
                crate::enduser::wake_for_schema(state, workspace_id, db_ref, "billing");
                waited = true;
                if !state.enduser.schema_waits.wait_for(state, workspace_id, migration).await {
                    return Err(AppError::workspace_db_not_ready(false));
                }
            }
            Some((_, status, _)) => return Err(AppError::workspace_db_not_ready(status == "failed")),
            None => return Err(AppError::workspace_db_not_ready(false)),
        }
    }
}

/// A `platform` connection to the workspace's Workspace DB.
pub async fn connect(state: &AppState, workspace_id: Uuid) -> AppResult<Conn> {
    let db_ref = workspace_db_ref(state, workspace_id).await?;
    Ok(state.wsdb.acquire(state, &db_ref).await?)
}

/// Ledger operations one project may have in flight (billing.md "Limits").
const LEDGER_CONCURRENCY: usize = 50;

/// What this replica caches and limits for billing.
pub struct Billing {
    /// Workspace → ref of its Workspace DB with the billing schema, 30 s.
    pub refs: TtlCache<Uuid, String>,
    /// (workspace, name) → ledger definition (`None`: no such ledger), 5 s.
    pub ledgers: TtlCache<(Uuid, String), Option<Arc<LedgerRow>>>,
    /// SHA-256 of a secret key → its environment (`None`: no such key),
    /// 10 s: a revoked key stops working within that.
    pub secret_keys: TtlCache<[u8; 32], Option<Arc<SecretKeyOwner>>>,
    /// Workspaces whose `billing_workspaces` row was touched lately: one
    /// write per workspace and minute, not one per operation.
    touched: TtlCache<(Uuid, &'static str), ()>,
    /// The key of checkout and receipt links (an instance secret).
    pub link_key: OnceCell<[u8; 32]>,
    /// Checkouts per project: 600 a minute.
    pub checkout_rate: Limiter<Uuid>,
    /// Ledger operations per project: 100 a second.
    pub ledger_rate: Limiter<Uuid>,
    /// Provider notifications per connection, counted once the signature
    /// is verified (a forger cannot spend the real provider's): 100 a second.
    pub notify_rate: Limiter<Uuid>,
    /// Notifications per workspace before the connection is known: bounds
    /// the lookups made for made-up connection ids (200 a second).
    pub notify_workspace_rate: Limiter<Uuid>,
    /// Pay and receipt pages per client address: 120, then 2 a second.
    pub page_rate: Limiter<std::net::IpAddr>,
    /// QR images per payment token (each a provider fetch): 10, then one
    /// per 30 s.
    pub qr_rate: Limiter<String>,
    ledger_slots: Mutex<HashMap<Uuid, Arc<Semaphore>>>,
    /// Provider calls of the timers in flight (at most 8).
    pub provider_calls: Arc<Semaphore>,
    ticks: std::sync::atomic::AtomicU64,
    /// Workspaces with an outbox relay about to run on this replica.
    relaying: Mutex<std::collections::HashSet<Uuid>>,
    /// Fault injection for tests: the next this many writes of a provider
    /// transaction fail as if the Workspace DB did not answer. Always 0
    /// outside tests.
    pub failing_transaction_writes: std::sync::atomic::AtomicUsize,
}

impl Default for Billing {
    fn default() -> Self {
        Self {
            refs: TtlCache::new(Duration::from_secs(30), 10_000),
            ledgers: TtlCache::new(Duration::from_secs(5), 10_000),
            secret_keys: TtlCache::new(Duration::from_secs(10), 10_000),
            touched: TtlCache::new(Duration::from_secs(60), 10_000),
            link_key: OnceCell::new(),
            checkout_rate: Limiter::new(600, Duration::from_millis(100)),
            ledger_rate: Limiter::new(100, Duration::from_millis(10)),
            notify_rate: Limiter::new(100, Duration::from_millis(10)),
            notify_workspace_rate: Limiter::new(200, Duration::from_millis(5)),
            page_rate: Limiter::new(120, Duration::from_millis(500)),
            qr_rate: Limiter::new(10, Duration::from_secs(30)),
            ledger_slots: Mutex::new(HashMap::new()),
            provider_calls: Arc::new(Semaphore::new(8)),
            ticks: std::sync::atomic::AtomicU64::new(0),
            relaying: Mutex::new(std::collections::HashSet::new()),
            failing_transaction_writes: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl Billing {
    /// Takes one injected transaction-write failure, if any is left.
    pub fn take_write_failure(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        let mut left = self.failing_transaction_writes.load(Relaxed);
        while left > 0 {
            match self.failing_transaction_writes.compare_exchange_weak(left, left - 1, Relaxed, Relaxed) {
                Ok(_) => return true,
                Err(now) => left = now,
            }
        }
        false
    }

    pub fn prune(&self) {
        self.refs.purge_expired();
        self.ledgers.purge_expired();
        self.secret_keys.purge_expired();
        self.touched.purge_expired();
        self.checkout_rate.prune();
        self.ledger_rate.prune();
        self.notify_rate.prune();
        self.notify_workspace_rate.prune();
        self.page_rate.prune();
        self.qr_rate.prune();
        self.ledger_slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|_, slots| slots.available_permits() < LEDGER_CONCURRENCY);
    }

    /// The number of this maintenance pass (0, 1, 2, …).
    pub fn tick(&self) -> u64 {
        self.ticks.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// A definition changed on this replica; others follow within 5 s.
    pub fn forget_ledger(&self, workspace_id: Uuid, name: &str) {
        self.ledgers.remove(&(workspace_id, name.to_owned()));
    }

    /// One of the project's 50 places for a ledger operation in flight;
    /// `429` when all are taken.
    pub fn ledger_slot(&self, project_id: Uuid) -> AppResult<OwnedSemaphorePermit> {
        let slots = self
            .ledger_slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(project_id)
            .or_insert_with(|| Arc::new(Semaphore::new(LEDGER_CONCURRENCY)))
            .clone();
        slots.try_acquire_owned().map_err(|_| AppError::rate_limited(1))
    }

    /// Whether the caller is the one to schedule the workspace's outbox
    /// relay (`false`: one is already about to run).
    pub fn relay_claim(&self, workspace_id: Uuid) -> bool {
        self.relaying.lock().unwrap_or_else(PoisonError::into_inner).insert(workspace_id)
    }

    /// The scheduled relay starts: changes from now on schedule a new one.
    pub fn relay_release(&self, workspace_id: Uuid) {
        self.relaying.lock().unwrap_or_else(PoisonError::into_inner).remove(&workspace_id);
    }
}

async fn touch(state: &AppState, workspace_id: Uuid, what: &'static str) {
    let key = (workspace_id, what);
    if state.billing.touched.get(&key).is_some() {
        return;
    }
    let epoch = state.billing.touched.epoch();
    let done = match what {
        "open" => crate::repo::billing::touch_open(&state.db, workspace_id).await,
        "subscriptions" => crate::repo::billing::touch_subscriptions(&state.db, workspace_id).await,
        _ => crate::repo::billing::touch_entries(&state.db, workspace_id).await,
    };
    match done {
        Ok(()) => state.billing.touched.insert_if_epoch(epoch, key, ()),
        Err(err) => tracing::warn!(error = %err, what, "could not note billing activity"),
    }
}

/// Notes that the workspace has ledger entries today (the nightly integrity
/// check visits only those). Best effort, at most once a minute.
pub async fn touch_entries(state: &AppState, workspace_id: Uuid) {
    touch(state, workspace_id, "entries").await;
}

/// Notes that the workspace has open payments (reconciliation visits only
/// those). Best effort, at most once a minute.
pub async fn touch_open(state: &AppState, workspace_id: Uuid) {
    touch(state, workspace_id, "open").await;
}

/// Notes that the workspace has subscriptions (the timer visits only those).
pub async fn touch_subscriptions(state: &AppState, workspace_id: Uuid) {
    touch(state, workspace_id, "subscriptions").await;
}
