//! Limits and brute-force protection of the auth runtime (auth.md "Limits
//! and brute-force protection"). The numbers of that table are the constants
//! here, in one place.
//!
//! In memory per replica (governor, as in iteration 1): page loads, `/token`
//! per client, sign-ups, the per-workspace request rate, emails per
//! workspace. In the Workspace DB (`auth_private.attempts`, `codes`), shared
//! by replicas and restarts: password failures per account and per address,
//! code attempts, emails per address.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::config::AuthConfig;
use crate::error::{AppError, AppResult};
use crate::ratelimit::Limiter;
use crate::state::AppState;

/// Password failures of one account before it is locked.
pub const PASSWORD_FAILURES_PER_USER: i64 = 5;
/// Password failures of one address, across accounts.
pub const PASSWORD_FAILURES_PER_ADDRESS: i64 = 20;
/// The window of both, and how long the lock lasts.
pub const PASSWORD_WINDOW_SECS: i64 = 15 * 60;
/// Wrong guesses a code survives.
pub const CODE_ATTEMPTS: i64 = 5;
pub const CODE_TTL_SECS: i64 = 10 * 60;
/// Code and link emails per address.
pub const EMAIL_INTERVAL_SECS: i64 = 60;
pub const EMAILS_PER_HOUR: i64 = 5;
pub const PAGE_LOADS_PER_MINUTE: u32 = 60;
pub const TOKEN_REQUESTS_PER_MINUTE: u32 = 600;
pub const TOKEN_FAILURES_PER_MINUTE: u32 = 30;
pub const SIGNUPS_PER_HOUR: u32 = 10;
pub const EMAILS_PER_WORKSPACE_MINUTE: u32 = 100;
pub const EMAILS_PER_WORKSPACE_DAY: u32 = 2000;

/// Addresses are counted per /64 for IPv6.
pub fn address_key(ip: IpAddr) -> IpAddr {
    match crate::netutil::canonical(ip) {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

/// Counts events per key in a fixed window; `blocked` asks without counting.
pub struct Window<K> {
    limit: u32,
    period: Duration,
    counts: Mutex<HashMap<K, (Instant, u32)>>,
}

impl<K: Hash + Eq> Window<K> {
    pub fn new(limit: u32, period: Duration) -> Self {
        Self { limit, period, counts: Mutex::new(HashMap::new()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<K, (Instant, u32)>> {
        self.counts.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Seconds left of the block, if `key` reached the limit.
    pub fn blocked(&self, key: &K) -> Option<u64> {
        match self.lock().get(key) {
            Some((since, count)) if *count >= self.limit && since.elapsed() < self.period => {
                Some((self.period - since.elapsed()).as_secs().max(1))
            }
            _ => None,
        }
    }

    /// Counts one event; `true` when this one reached the limit.
    pub fn record(&self, key: K) -> bool {
        let mut counts = self.lock();
        if counts.len() >= 200_000 {
            let period = self.period;
            counts.retain(|_, (since, _)| since.elapsed() < period);
        }
        let entry = counts.entry(key).or_insert((Instant::now(), 0));
        if entry.0.elapsed() >= self.period {
            *entry = (Instant::now(), 0);
        }
        entry.1 += 1;
        entry.1 == self.limit
    }

    pub fn prune(&self) {
        let period = self.period;
        let mut counts = self.lock();
        counts.retain(|_, (since, _)| since.elapsed() < period);
        counts.shrink_to_fit();
    }
}

/// What tripped, for the metrics and the audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Trip {
    PasswordAccount,
    PasswordAddress,
    Code,
    Email,
    PageLoads,
    Token,
    TokenFailures,
    Signups,
    Workspace,
}

impl Trip {
    pub fn as_str(self) -> &'static str {
        match self {
            Trip::PasswordAccount => "password_account",
            Trip::PasswordAddress => "password_address",
            Trip::Code => "code",
            Trip::Email => "email",
            Trip::PageLoads => "page_loads",
            Trip::Token => "token",
            Trip::TokenFailures => "token_failures",
            Trip::Signups => "signups",
            Trip::Workspace => "workspace",
        }
    }
}

pub struct Limits {
    /// All auth requests of a workspace (protects its database).
    pub workspace: Limiter<Uuid>,
    /// `/authorize` and `/signin` page loads per address.
    pub page_loads: Limiter<(Uuid, IpAddr)>,
    /// `/token` and `/revoke` per client.
    pub token_client: Limiter<(Uuid, String)>,
    /// Failed `/token` requests per address.
    pub token_failures: Window<(Uuid, IpAddr)>,
    pub signups: Limiter<(Uuid, IpAddr)>,
    /// Emails through the instance's sender, per workspace.
    pub mail_minute: Limiter<Uuid>,
    pub mail_day: Limiter<Uuid>,
    /// One "was this you?" email per account and day.
    pub lock_notice: Limiter<(Uuid, [u8; 32])>,
    /// Tripped limits per workspace and kind in the current hour.
    trips: Window<(Uuid, Trip)>,
    audit_threshold: u32,
}

impl Limits {
    pub fn new(config: &AuthConfig) -> Self {
        let per_minute = |n: u32| Limiter::new(n, Duration::from_secs(60) / n.max(1));
        let rate = config.workspace_rate_per_second.max(1);
        Self {
            workspace: Limiter::new(rate, Duration::from_secs(1) / rate),
            page_loads: per_minute(PAGE_LOADS_PER_MINUTE),
            token_client: per_minute(TOKEN_REQUESTS_PER_MINUTE),
            token_failures: Window::new(TOKEN_FAILURES_PER_MINUTE, Duration::from_secs(60)),
            signups: Limiter::new(SIGNUPS_PER_HOUR, Duration::from_secs(3600) / SIGNUPS_PER_HOUR),
            mail_minute: per_minute(EMAILS_PER_WORKSPACE_MINUTE),
            mail_day: Limiter::new(EMAILS_PER_WORKSPACE_DAY, Duration::from_secs(86_400) / EMAILS_PER_WORKSPACE_DAY),
            lock_notice: Limiter::new(1, Duration::from_secs(86_400)),
            trips: Window::new(config.limit_audit_threshold, Duration::from_secs(3600)),
            audit_threshold: config.limit_audit_threshold,
        }
    }

    pub fn prune(&self) {
        self.workspace.prune();
        self.page_loads.prune();
        self.token_client.prune();
        self.token_failures.prune();
        self.signups.prune();
        self.mail_minute.prune();
        self.mail_day.prune();
        self.lock_notice.prune();
        self.trips.prune();
    }
}

/// Notes a tripped limit: logged (no address, no account), and raised once
/// as `auth.limit_tripped` in the workspace's audit log when the hour's
/// count reaches the threshold.
pub fn tripped(state: &AppState, workspace_id: Uuid, trip: Trip) {
    tracing::info!(workspace_id = %workspace_id, limit = trip.as_str(), "auth limit tripped");
    if !state.enduser.limits.trips.record((workspace_id, trip)) {
        return;
    }
    let state = state.clone();
    let threshold = state.enduser.limits.audit_threshold;
    tokio::spawn(async move {
        let audit = crate::service::AuditCtx::system();
        let event = audit
            .event(Some(workspace_id), "auth.limit_tripped")
            .meta(serde_json::json!({ "limit": trip.as_str(), "count": threshold, "window_s": 3600 }));
        if let Err(err) = crate::repo::audit::insert(&state.db, &event).await {
            tracing::warn!(error = %err, "auth.limit_tripped could not be audited");
        }
    });
}

/// `429` from a governor limiter, counted as a trip.
pub fn check<K: Hash + Eq + Clone>(
    state: &AppState,
    workspace_id: Uuid,
    limiter: &Limiter<K>,
    key: &K,
    trip: Trip,
) -> AppResult<()> {
    limiter.check(key).inspect_err(|_| tripped(state, workspace_id, trip))
}

/// `429` for `secs`, counted as a trip.
pub fn refuse(state: &AppState, workspace_id: Uuid, trip: Trip, secs: u64) -> AppError {
    tripped(state, workspace_id, trip);
    AppError::rate_limited(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_addresses_are_counted_per_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap_or(IpAddr::from([0, 0, 0, 1]));
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap_or(IpAddr::from([0, 0, 0, 2]));
        assert_eq!(address_key(a), address_key(b));
        assert_ne!(address_key(a), address_key(c));
        let v4: IpAddr = "203.0.113.7".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        assert_eq!(address_key(v4), v4);
        // IPv4 inside IPv6 counts as that IPv4 address.
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().unwrap_or(IpAddr::from([0, 0, 0, 0]));
        assert_eq!(address_key(mapped), v4);
    }

    #[test]
    fn window_blocks_at_the_limit_and_frees_after_the_period() {
        let window: Window<u8> = Window::new(3, Duration::from_millis(40));
        assert!(window.blocked(&1).is_none());
        assert!(!window.record(1));
        assert!(!window.record(1));
        assert!(window.blocked(&1).is_none());
        assert!(window.record(1), "the third event reaches the limit");
        assert!(window.blocked(&1).is_some());
        assert!(window.blocked(&2).is_none());
        std::thread::sleep(Duration::from_millis(60));
        assert!(window.blocked(&1).is_none());
        assert!(!window.record(1));
    }
}
