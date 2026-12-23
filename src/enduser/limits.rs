//! Brute-force protection of the sign-in host (auth.md "Limits and
//! brute-force protection", AU-08). The quick limits are in memory per
//! replica (governor); the password failure counts per user and per address
//! are rows in `auth_private.attempts` so replicas and restarts share them
//! (see [`super::store`]).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use uuid::Uuid;

use crate::cache::TtlCache;
use crate::crypto::sha256;
use crate::ratelimit::Limiter;

/// Password failures per user in [`FAILURE_WINDOW_MIN`] before that user's
/// attempts fail without hashing.
pub const USER_FAILURES: i64 = 5;
/// Password failures per address in the window before `429`.
pub const ADDRESS_FAILURES: i64 = 20;
pub const FAILURE_WINDOW_MIN: i64 = 15;
/// Attempts one code allows.
pub const CODE_ATTEMPTS: i64 = 5;

/// An address as the limits count it: IPv6 per /64.
pub fn address_key(ip: Option<IpAddr>) -> IpAddr {
    match ip {
        Some(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_none() => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        Some(IpAddr::V6(v6)) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        Some(ip) => ip,
        None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

/// The key of a failure row: SHA-256 of the kind, the workspace's view of
/// the subject, never the address or email in clear.
pub fn failure_key(kind: &str, subject: &[u8]) -> String {
    let mut input = Vec::with_capacity(kind.len() + subject.len() + 1);
    input.extend_from_slice(kind.as_bytes());
    input.push(0);
    input.extend_from_slice(subject);
    data_encoding::HEXLOWER.encode(&sha256(&input))
}

pub fn address_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// The in-memory limits of one replica.
pub struct Limits {
    /// `/authorize`, `/signin` page loads and form posts: 60 a minute per address.
    pub pages: Limiter<(Uuid, IpAddr)>,
    /// `/token`, `/revoke` per client: 600 a minute.
    pub token_client: Limiter<(Uuid, String)>,
    /// `/token` failures per address: 30 a minute, then `429` for a minute.
    token_failures: Limiter<IpAddr>,
    token_blocked: TtlCache<IpAddr, ()>,
    /// Sign-ups per address: 10 an hour.
    pub signups: Limiter<IpAddr>,
    /// Anonymous sign-ins per address: 30 an hour.
    pub anonymous: Limiter<IpAddr>,
    /// Every auth request of a workspace: 200 a second (protects its DB).
    pub workspace: Limiter<Uuid>,
    /// Every request to one project's API host: half the workspace's, so an
    /// app under load or attack leaves the others their sign-in.
    pub api_host: Limiter<Uuid>,
    /// Emails per workspace on the instance's sender: 100 a minute, 2 000 a day.
    pub mail_minute: Limiter<Uuid>,
    pub mail_day: Limiter<Uuid>,
    /// Trips per (workspace, limit) in the current clock hour.
    trips: std::sync::Mutex<Trips>,
    /// Password checks in flight per (workspace, user key) on this replica.
    guesses: Arc<Mutex<HashMap<(Uuid, String), i64>>>,
}

/// A password check in flight ([`Limits::guess`]); it leaves when dropped,
/// after its failure is written or its session opened.
pub struct Guess {
    guesses: Arc<Mutex<HashMap<(Uuid, String), i64>>>,
    key: (Uuid, String),
}

impl Drop for Guess {
    fn drop(&mut self) {
        let mut guesses = self.guesses.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = guesses.get_mut(&self.key) {
            *n -= 1;
            if *n <= 0 {
                guesses.remove(&self.key);
            }
        }
    }
}

/// (workspace, limit) → (clock hour, trips in it).
type Trips = std::collections::HashMap<(Uuid, &'static str), (i64, u32)>;

/// The trip of one limit within a clock hour that writes `auth.limit_tripped`.
pub const TRIP_THRESHOLD: u32 = 50;

impl Default for Limits {
    fn default() -> Self {
        Self {
            pages: Limiter::new(60, Duration::from_secs(1)),
            token_client: Limiter::new(600, Duration::from_millis(100)),
            token_failures: Limiter::new(30, Duration::from_secs(2)),
            token_blocked: TtlCache::new(Duration::from_secs(60), 100_000),
            signups: Limiter::new(10, Duration::from_secs(360)),
            anonymous: Limiter::new(30, Duration::from_secs(120)),
            workspace: Limiter::new(200, Duration::from_millis(5)),
            api_host: Limiter::new(100, Duration::from_millis(10)),
            mail_minute: Limiter::new(100, Duration::from_millis(600)),
            mail_day: Limiter::new(2_000, Duration::from_millis(43_200)),
            trips: std::sync::Mutex::default(),
            guesses: Arc::default(),
        }
    }
}

impl Limits {
    /// Counts a trip of `limit` for the workspace: `true` on exactly the
    /// [`TRIP_THRESHOLD`]th of the clock hour (auth.md "Limits").
    /// `owner` is the workspace, or the project of a project's limit.
    pub fn tripped(&self, owner: Uuid, limit: &'static str, hour: i64) -> bool {
        let mut trips = self.trips.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if trips.len() >= 100_000 {
            trips.retain(|_, (h, _)| *h == hour);
        }
        let entry = trips.entry((owner, limit)).or_insert((hour, 0));
        if entry.0 != hour {
            *entry = (hour, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 == TRIP_THRESHOLD
    }

    /// Enters a password check of `user_key` and answers how many of the same
    /// user's checks were in flight here before it. Counted before the
    /// failures are read, so parallel guesses cannot all pass the first
    /// check: the caller refuses without hashing when failures plus those
    /// ahead reach [`USER_FAILURES`]. Not for addresses: many people sign
    /// in from one address at once. Entries exist only while in flight.
    pub fn guess(&self, workspace_id: Uuid, user_key: &str) -> (Guess, i64) {
        let key = (workspace_id, user_key.to_owned());
        let mut guesses = self.guesses.lock().unwrap_or_else(PoisonError::into_inner);
        let n = guesses.entry(key.clone()).or_insert(0);
        let ahead = *n;
        *n += 1;
        (Guess { guesses: self.guesses.clone(), key }, ahead)
    }

    /// Password checks in flight on this replica, all users (tests, metrics).
    pub fn guesses_in_flight(&self) -> i64 {
        self.guesses.lock().unwrap_or_else(PoisonError::into_inner).values().sum()
    }

    /// Whether the address is cooling off after too many `/token` failures.
    pub fn token_blocked(&self, ip: IpAddr) -> bool {
        self.token_blocked.get(&ip).is_some()
    }

    /// Counts a `/token` failure of the address.
    pub fn token_failed(&self, ip: IpAddr) {
        if self.token_failures.check(&ip).is_err() {
            let epoch = self.token_blocked.epoch();
            self.token_blocked.insert_if_epoch(epoch, ip, ());
        }
    }

    pub fn prune(&self) {
        let hour = time::OffsetDateTime::now_utc().unix_timestamp() / 3600;
        self.trips.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|_, (h, _)| *h == hour);
        self.pages.prune();
        self.token_client.prune();
        self.token_failures.prune();
        self.token_blocked.purge_expired();
        self.signups.prune();
        self.anonymous.prune();
        self.workspace.prune();
        self.api_host.prune();
        self.mail_minute.prune();
        self.mail_day.prune();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_counts_per_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(address_key(Some(a)), address_key(Some(b)));
        assert_ne!(address_key(Some(a)), address_key(Some(c)));
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(address_key(Some(mapped)), "192.0.2.1".parse::<IpAddr>().unwrap_or(mapped));
        assert_ne!(failure_key("password_user", b"a"), failure_key("password_address", b"a"));
    }

    #[test]
    fn token_failures_block_the_address() {
        let limits = Limits::default();
        let ip: IpAddr = "192.0.2.7".parse().unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        for _ in 0..30 {
            limits.token_failed(ip);
        }
        assert!(!limits.token_blocked(ip));
        limits.token_failed(ip);
        assert!(limits.token_blocked(ip));
    }

    #[test]
    fn the_fiftieth_trip_of_an_hour_is_raised_once() {
        let limits = Limits::default();
        let ws = Uuid::from_u128(7);
        let raised: Vec<bool> = (0..120).map(|_| limits.tripped(ws, "pages", 10)).collect();
        assert_eq!(raised.iter().filter(|r| **r).count(), 1);
        assert!(raised[TRIP_THRESHOLD as usize - 1]);
        assert!(!limits.tripped(ws, "signups", 10), "per limit");
        let next: Vec<bool> = (0..TRIP_THRESHOLD).map(|_| limits.tripped(ws, "pages", 11)).collect();
        assert_eq!(next.last(), Some(&true), "a new hour counts again");
    }
}
