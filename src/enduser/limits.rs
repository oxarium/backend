//! Brute-force protection of the auth runtime (auth.md "Limits and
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
/// Wrong codes of a second step per account (or person), over all its
/// factors, in [`FAILURE_WINDOW_MIN`] and in a day: then right ones are
/// refused as well. Three of a million codes are right at any moment, so
/// the day's number is what makes guessing hopeless.
pub const STEP_FAILURES: i64 = 5;
pub const STEP_FAILURES_DAY: i64 = 20;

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

/// Requests of one project's API host (or of one workspace on its own
/// host) running or waiting on this replica.
pub const IN_FLIGHT_OWNER: i64 = 1_024;
/// Requests running or waiting on the sign-in listener of this replica.
pub const IN_FLIGHT_LISTENER: i64 = 2_048;

/// The in-memory limits of one replica (auth.md "Limits"). Valid calls are
/// not counted: only failures, sign-ups, page loads per address, and the
/// work in flight.
pub struct Limits {
    /// `/oauth/authorize`, `/signin` page loads and form posts: 600 a minute per address.
    pub pages: Limiter<(Uuid, IpAddr)>,
    /// `/token` failures per address: 30 a minute, then `429` for a minute.
    token_failures: Failures,
    /// Random refresh tokens of another server that open nothing (60 bits, [`super::moved`]): 5,000 in ten minutes per
    /// address, then no other one is looked at for a minute. An app's server may send those of all its users.
    moved_failures: Failures,
    /// Sign-ups per address: 100 an hour.
    pub signups: Limiter<IpAddr>,
    /// Anonymous sign-ins per address: 100 an hour.
    pub anonymous: Limiter<IpAddr>,
    /// Every auth request of a workspace per second (`AUTH_REQUESTS_PER_SECOND`;
    /// `None`: no rate, a self-hosted server's default).
    pub workspace: Option<Limiter<Uuid>>,
    /// Every request to one project's API host: half the workspace's, so an
    /// app under load or attack leaves the others their sign-in.
    pub api_host: Option<Limiter<Uuid>>,
    /// Emails per workspace on the instance's sender (`AUTH_MAILS_PER_MINUTE`,
    /// `AUTH_MAILS_PER_DAY`; `None`: no number).
    mail_minute: Option<Limiter<Uuid>>,
    mail_day: Option<Limiter<Uuid>>,
    /// Requests in flight per owner (project or workspace) and on the listener.
    flights: Arc<Mutex<Flights>>,
    /// Trips per (workspace, limit) in the current clock hour.
    trips: std::sync::Mutex<Trips>,
    /// Password checks in flight per (workspace, user key) on this replica.
    guesses: Arc<Mutex<HashMap<(Uuid, String), i64>>>,
}

/// The failures of each address: a number of them, then a minute in which it waits.
struct Failures {
    counted: Limiter<IpAddr>,
    blocked: TtlCache<IpAddr, ()>,
}

impl Failures {
    /// `most` at once, then one more every `period`.
    fn new(most: u32, period: Duration) -> Self {
        Self { counted: Limiter::new(most, period), blocked: TtlCache::new(Duration::from_secs(60), 100_000) }
    }

    fn blocked(&self, ip: IpAddr) -> bool {
        self.blocked.get(&ip).is_some()
    }

    fn add(&self, ip: IpAddr) {
        if self.counted.check(&ip).is_err() {
            let epoch = self.blocked.epoch();
            self.blocked.insert_if_epoch(epoch, ip, ());
        }
    }

    fn prune(&self) {
        self.counted.prune();
        self.blocked.purge_expired();
    }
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

#[derive(Default)]
struct Flights {
    owners: HashMap<Uuid, i64>,
    listener: i64,
}

/// A request in flight ([`Limits::fly`]); it lands when dropped.
pub struct Flight {
    flights: Arc<Mutex<Flights>>,
    owner: Uuid,
}

impl Drop for Flight {
    fn drop(&mut self) {
        let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
        flights.listener -= 1;
        if let Some(n) = flights.owners.get_mut(&self.owner) {
            *n -= 1;
            if *n <= 0 {
                flights.owners.remove(&self.owner);
            }
        }
    }
}

/// A limiter allowing `n` per `window`, or none for `0`.
fn per(n: u32, window: Duration) -> Option<Limiter<Uuid>> {
    (n > 0).then(|| Limiter::new(n, window / n))
}

/// (workspace, limit) → (clock hour, trips in it).
type Trips = std::collections::HashMap<(Uuid, &'static str), (i64, u32)>;

/// The trip of one limit within a clock hour that writes `auth.limit_tripped`.
pub const TRIP_THRESHOLD: u32 = 50;

impl Default for Limits {
    /// The cloud's numbers.
    fn default() -> Self {
        Self::new(200, 100, 2_000)
    }
}

impl Limits {
    /// `rate`: requests of a workspace per second, its project's API host
    /// half; mails per minute and per day on the instance's sender. `0` is
    /// no number.
    pub fn new(rate: u32, mails_per_minute: u32, mails_per_day: u32) -> Self {
        Self {
            pages: Limiter::new(600, Duration::from_millis(100)),
            token_failures: Failures::new(30, Duration::from_secs(2)),
            moved_failures: Failures::new(5_000, Duration::from_millis(120)),
            signups: Limiter::new(100, Duration::from_secs(36)),
            anonymous: Limiter::new(100, Duration::from_secs(36)),
            workspace: per(rate, Duration::from_secs(1)),
            api_host: per(rate.div_ceil(2), Duration::from_secs(1)),
            mail_minute: per(mails_per_minute, Duration::from_secs(60)),
            mail_day: per(mails_per_day, Duration::from_secs(86_400)),
            trips: std::sync::Mutex::default(),
            guesses: Arc::default(),
            flights: Arc::default(),
        }
    }

    /// The instance's limits as configured (edition defaults).
    pub fn of(config: &crate::config::Config) -> Self {
        let (auth, cloud) = (&config.auth, config.cloud());
        Self::new(auth.requests_per_second(cloud), auth.mails_per_minute(cloud), auth.mails_per_day(cloud))
    }

    /// One more mail of the workspace through the instance's sender: `false`
    /// when the minute's or the day's number is reached.
    pub fn mail(&self, workspace_id: Uuid) -> bool {
        let under = |limiter: &Option<Limiter<Uuid>>| limiter.as_ref().is_none_or(|l| l.check(&workspace_id).is_ok());
        under(&self.mail_minute) && under(&self.mail_day)
    }

    /// Enters a request of `owner` (a project on its API host, else the
    /// workspace): `Err(limit)` when the owner's or the listener's requests
    /// in flight are full. Entries exist only while something is in flight.
    pub fn fly(&self, owner: Uuid) -> Result<Flight, &'static str> {
        let mut flights = self.flights.lock().unwrap_or_else(PoisonError::into_inner);
        if flights.listener >= IN_FLIGHT_LISTENER {
            return Err("in_flight");
        }
        let n = flights.owners.entry(owner).or_insert(0);
        if *n >= IN_FLIGHT_OWNER {
            return Err("in_flight");
        }
        *n += 1;
        flights.listener += 1;
        Ok(Flight { flights: self.flights.clone(), owner })
    }

    /// Requests in flight on this replica (tests, metrics).
    pub fn in_flight(&self) -> i64 {
        self.flights.lock().unwrap_or_else(PoisonError::into_inner).listener
    }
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
        self.token_failures.blocked(ip)
    }

    /// Counts a `/token` failure of the address.
    pub fn token_failed(&self, ip: IpAddr) {
        self.token_failures.add(ip);
    }

    /// Whether the address waits after too many random tokens of another server that opened nothing.
    pub fn moved_blocked(&self, ip: IpAddr) -> bool {
        self.moved_failures.blocked(ip)
    }

    /// Counts a random refresh token of another server that opened nothing.
    pub fn moved_failed(&self, ip: IpAddr) {
        self.moved_failures.add(ip);
    }

    pub fn prune(&self) {
        let hour = time::OffsetDateTime::now_utc().unix_timestamp() / 3600;
        self.trips.lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|_, (h, _)| *h == hour);
        self.pages.prune();
        self.token_failures.prune();
        self.moved_failures.prune();
        self.signups.prune();
        self.anonymous.prune();
        for limiter in [&self.workspace, &self.api_host, &self.mail_minute, &self.mail_day].into_iter().flatten() {
            limiter.prune();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_in_flight_are_bounded_per_owner_and_listener() {
        let limits = Limits::new(0, 0, 0);
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let held: Vec<Flight> = (0..IN_FLIGHT_OWNER).filter_map(|_| limits.fly(a).ok()).collect();
        assert_eq!(held.len() as i64, IN_FLIGHT_OWNER);
        assert_eq!(limits.fly(a).err(), Some("in_flight"), "the project's are full");
        let others: Vec<Flight> = (0..IN_FLIGHT_OWNER).filter_map(|_| limits.fly(b).ok()).collect();
        assert_eq!(others.len() as i64, IN_FLIGHT_LISTENER - IN_FLIGHT_OWNER);
        assert_eq!(limits.fly(Uuid::from_u128(3)).err(), Some("in_flight"), "the listener's are full");
        drop(held);
        assert_eq!(limits.in_flight(), IN_FLIGHT_OWNER);
        assert!(limits.fly(a).is_ok(), "a landed request gives its place back");
        drop(others);
        assert!(limits.flights.lock().map(|f| f.owners.len() <= 1).unwrap_or(false), "no entry stays behind");
    }

    #[test]
    fn zero_is_no_number() {
        let limits = Limits::new(0, 0, 0);
        assert!(limits.workspace.is_none() && limits.api_host.is_none());
        let ws = Uuid::from_u128(9);
        assert!((0..10_000).all(|_| limits.mail(ws)), "no mail limit");
        let cloud = Limits::default();
        assert!((0..100).all(|_| cloud.mail(ws)));
        assert!(!cloud.mail(ws), "the 101st mail of a minute");
    }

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
    fn tokens_of_another_server_have_a_number_of_their_own() {
        let limits = Limits::default();
        let ip: IpAddr = "192.0.2.7".parse().unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        let tried = (1..6_000).find(|_| {
            limits.moved_failed(ip);
            limits.moved_blocked(ip)
        });
        // One comes back every 120 ms while this runs.
        assert!(tried.is_some_and(|n| (5_001..5_900).contains(&n)), "{tried:?}");
        assert!(!limits.token_blocked(ip) && !limits.moved_blocked(IpAddr::V6(Ipv6Addr::LOCALHOST)));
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
