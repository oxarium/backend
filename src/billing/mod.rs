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

pub mod config;
pub mod ledger;
pub mod model;
pub mod schema;

use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use crate::cache::TtlCache;
use crate::error::{AppError, AppResult};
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

/// The ref of the workspace's Workspace DB once the billing schema is in it:
/// `409 auth_disabled` without end-user sign-in, `409 billing_not_ready`
/// while the database or its migrations are not there yet.
pub async fn workspace_db_ref(state: &AppState, workspace_id: Uuid) -> AppResult<String> {
    if let Some(cached) = state.billing.refs.get(&workspace_id) {
        return Ok(cached);
    }
    let epoch = state.billing.refs.epoch();
    let enabled = crate::repo::enduser::settings(&state.db, workspace_id).await?.is_some_and(|s| s.enabled);
    if !enabled {
        return Err(AppError::auth_disabled());
    }
    match crate::repo::enduser::workspace_database(&state.db, workspace_id, schema::LATEST).await? {
        Some((db_ref, status, true)) if status == "ready" => {
            state.billing.refs.insert_if_epoch(epoch, workspace_id, db_ref.clone());
            Ok(db_ref)
        }
        _ => Err(AppError::billing_not_ready()),
    }
}

/// A `platform` connection to the workspace's Workspace DB.
pub async fn connect(state: &AppState, workspace_id: Uuid) -> AppResult<Conn> {
    let db_ref = workspace_db_ref(state, workspace_id).await?;
    Ok(state.wsdb.acquire(state, &db_ref).await?)
}

/// What this replica caches for billing.
pub struct Billing {
    /// Workspace → ref of its Workspace DB with the billing schema, 30 s.
    pub refs: TtlCache<Uuid, String>,
    /// (workspace, name) → ledger definition (`None`: no such ledger), 5 s.
    pub ledgers: TtlCache<(Uuid, String), Option<Arc<LedgerRow>>>,
    /// Workspaces whose `billing_workspaces` row was touched lately: one
    /// write per workspace and minute, not one per operation.
    touched: TtlCache<(Uuid, &'static str), ()>,
}

impl Default for Billing {
    fn default() -> Self {
        Self {
            refs: TtlCache::new(Duration::from_secs(30), 10_000),
            ledgers: TtlCache::new(Duration::from_secs(5), 10_000),
            touched: TtlCache::new(Duration::from_secs(60), 10_000),
        }
    }
}

impl Billing {
    pub fn prune(&self) {
        self.refs.purge_expired();
        self.ledgers.purge_expired();
        self.touched.purge_expired();
    }

    /// A definition changed on this replica; others follow within 5 s.
    pub fn forget_ledger(&self, workspace_id: Uuid, name: &str) {
        self.ledgers.remove(&(workspace_id, name.to_owned()));
    }
}

/// Notes that the workspace has ledger entries today (the nightly integrity
/// check visits only those). Best effort, at most once a minute.
pub async fn touch_entries(state: &AppState, workspace_id: Uuid) {
    let key = (workspace_id, "entries");
    if state.billing.touched.get(&key).is_some() {
        return;
    }
    let epoch = state.billing.touched.epoch();
    match crate::repo::billing::touch_entries(&state.db, workspace_id).await {
        Ok(()) => state.billing.touched.insert_if_epoch(epoch, key, ()),
        Err(err) => tracing::warn!(error = %err, "could not note ledger activity"),
    }
}
