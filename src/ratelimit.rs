//! Keyed GCRA rate limits for authentication-sensitive endpoints.

use std::hash::Hash;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use governor::clock::{Clock, DefaultClock};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use uuid::Uuid;

use crate::error::{AppError, AppResult};

pub struct Limiter<K: Hash + Eq + Clone> {
    inner: DefaultKeyedRateLimiter<K>,
    clock: DefaultClock,
}

impl<K: Hash + Eq + Clone> Limiter<K> {
    /// `burst` immediate attempts, then one more every `period`.
    pub fn new(burst: u32, period: Duration) -> Self {
        let burst = NonZeroU32::new(burst.max(1)).unwrap_or(NonZeroU32::MIN);
        let quota = Quota::with_period(period).unwrap_or_else(|| Quota::per_second(NonZeroU32::MIN));
        Self { inner: RateLimiter::keyed(quota.allow_burst(burst)), clock: DefaultClock::default() }
    }

    pub fn check(&self, key: &K) -> AppResult<()> {
        self.inner.check_key(key).map_err(|not_until| {
            let wait = not_until.wait_time_from(self.clock.now());
            AppError::rate_limited(wait.as_secs() + u64::from(wait.subsec_nanos() > 0))
        })
    }

    /// `n` attempts at once: all of them or none.
    pub fn check_n(&self, key: &K, n: u32) -> AppResult<()> {
        let Some(n) = NonZeroU32::new(n) else { return Ok(()) };
        match self.inner.check_key_n(key, n) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(not_until)) => {
                let wait = not_until.wait_time_from(self.clock.now());
                Err(AppError::rate_limited(wait.as_secs() + u64::from(wait.subsec_nanos() > 0)))
            }
            // More than the burst: never allowed (callers stay below it).
            Err(_) => Err(AppError::rate_limited(60)),
        }
    }

    pub fn prune(&self) {
        self.inner.retain_recent();
        self.inner.shrink_to_fit();
    }
}

/// Every limiter the API uses, in one place.
pub struct RateLimits {
    /// Login + MFA attempts per client IP.
    pub login_ip: Limiter<IpAddr>,
    /// Login attempts per (hashed, normalised) email.
    pub login_email: Limiter<[u8; 32]>,
    /// MFA code attempts per account (on top of the per-ticket attempt cap).
    pub mfa_account: Limiter<Uuid>,
    /// First-run setup attempts per IP.
    pub setup_ip: Limiter<IpAddr>,
    /// Invitation preview/accept per IP.
    pub invitation_ip: Limiter<IpAddr>,
    /// Password change, TOTP enable/disable per account.
    pub sensitive_account: Limiter<Uuid>,
    /// Imports started per workspace (migration.md: 10 an hour).
    pub import_workspace: Limiter<Uuid>,
    /// Images that one person, or one project for its sandboxes, has looked up at strangers' registries
    /// ([`crate::apps::images`]).
    pub app_images_person: Limiter<Uuid>,
    /// New sandboxes per project (sandboxes.md "Who").
    pub sandboxes_project: Limiter<Uuid>,
    /// Images that a project's sandboxes bring to a server.
    pub sandbox_images_project: Limiter<Uuid>,
    /// Calls into one sandbox, and into all of a project.
    pub sandbox_calls: Limiter<Uuid>,
    pub sandbox_calls_project: Limiter<Uuid>,
    /// Commands and terminals in containers per workspace (exec.md: 30 a minute).
    pub commands_workspace: Limiter<Uuid>,
    /// Queries that wait for a person's yes per workspace: each is kept whole.
    pub held_queries_workspace: Limiter<Uuid>,
    /// Alert messages sent on demand (confirmations, test sends) per
    /// workspace and per account (insights.md "Alerts").
    pub alert_message_workspace: Limiter<Uuid>,
    pub alert_message_account: Limiter<Uuid>,
    /// Redeliver and test sends per webhook endpoint (auth.md "Fairness").
    pub webhook_send_endpoint: Limiter<Uuid>,
    /// Sender domain checks per workspace (two DoH lookups each).
    pub sender_dns_workspace: Limiter<Uuid>,
    /// Deployments that pushes start, per linked repository ([`crate::service::git`]).
    pub git_push_link: Limiter<Uuid>,
    /// `POST /v1/events` per environment's secret key (insights.md "API"),
    /// in the cloud; a self-hosted server has no rate (`None`).
    pub events_key: Option<Limiter<Uuid>>,
    /// Console email links per (hashed) address: 5 an hour (auth.md
    /// "Console accounts in the cloud edition").
    pub email_link_address: Limiter<[u8; 32]>,
    /// Console email links per client IP: 20 an hour.
    pub email_link_ip: Limiter<IpAddr>,
    /// Database passwords revealed per account: 10 at once, then one a minute
    /// (database.md "Revealing a password").
    pub reveal_account: Limiter<Uuid>,
    /// Email-link verify and the OAuth start and callback per client IP: 20 a minute.
    pub console_signin_ip: Limiter<IpAddr>,
}

impl RateLimits {
    /// `cloud`: the rates that count valid calls exist only there.
    pub fn new(cloud: bool) -> Self {
        Self {
            login_ip: Limiter::new(20, Duration::from_secs(6)),
            login_email: Limiter::new(5, Duration::from_secs(30)),
            mfa_account: Limiter::new(5, Duration::from_secs(30)),
            setup_ip: Limiter::new(10, Duration::from_secs(6)),
            invitation_ip: Limiter::new(30, Duration::from_secs(2)),
            sensitive_account: Limiter::new(5, Duration::from_secs(30)),
            import_workspace: Limiter::new(10, Duration::from_secs(360)),
            app_images_person: Limiter::new(crate::apps::images::AT_ONCE, crate::apps::images::ONE_MORE),
            sandboxes_project: Limiter::new(60, Duration::from_secs(1)),
            sandbox_images_project: Limiter::new(20, Duration::from_secs(180)),
            sandbox_calls: Limiter::new(300, Duration::from_millis(200)),
            sandbox_calls_project: Limiter::new(1200, Duration::from_millis(50)),
            commands_workspace: Limiter::new(30, Duration::from_secs(2)),
            held_queries_workspace: Limiter::new(30, Duration::from_secs(2)),
            alert_message_workspace: Limiter::new(20, Duration::from_secs(180)),
            alert_message_account: Limiter::new(30, Duration::from_secs(120)),
            webhook_send_endpoint: Limiter::new(10, Duration::from_secs(6)),
            sender_dns_workspace: Limiter::new(10, Duration::from_secs(6)),
            git_push_link: Limiter::new(crate::service::git::AT_ONCE, crate::service::git::ONE_MORE),
            events_key: cloud.then(|| Limiter::new(1000, Duration::from_millis(10))),
            email_link_address: Limiter::new(5, Duration::from_secs(720)),
            email_link_ip: Limiter::new(20, Duration::from_secs(180)),
            reveal_account: Limiter::new(10, Duration::from_secs(60)),
            console_signin_ip: Limiter::new(20, Duration::from_secs(3)),
        }
    }

    /// Drops state for keys that are back to full capacity (bounded memory).
    pub fn prune(&self) {
        self.login_ip.prune();
        self.login_email.prune();
        self.mfa_account.prune();
        self.setup_ip.prune();
        self.invitation_ip.prune();
        self.sensitive_account.prune();
        self.import_workspace.prune();
        self.app_images_person.prune();
        self.sandboxes_project.prune();
        self.sandbox_images_project.prune();
        self.sandbox_calls.prune();
        self.sandbox_calls_project.prune();
        self.commands_workspace.prune();
        self.held_queries_workspace.prune();
        self.alert_message_workspace.prune();
        self.webhook_send_endpoint.prune();
        self.sender_dns_workspace.prune();
        self.git_push_link.prune();
        self.alert_message_account.prune();
        if let Some(events) = &self.events_key {
            events.prune();
        }
        self.email_link_address.prune();
        self.email_link_ip.prune();
        self.reveal_account.prune();
        self.console_signin_ip.prune();
    }
}

impl Default for RateLimits {
    /// The cloud's.
    fn default() -> Self {
        Self::new(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_limited_with_retry_after() {
        let limiter: Limiter<u8> = Limiter::new(3, Duration::from_secs(10));
        for _ in 0..3 {
            assert!(limiter.check(&1).is_ok());
        }
        let err = limiter.check(&1).err();
        assert_eq!(err.map(|e| e.status().as_u16()), Some(429));
        // Other keys are independent.
        assert!(limiter.check(&2).is_ok());
    }
}
