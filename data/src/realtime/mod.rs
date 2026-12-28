//! Realtime (`/realtime/v1`): the channels of `supabase-js`. Browsers send each other messages (broadcast), see who else
//! is there (presence) and hear of changes in the project's tables ([`changes`]), over one WebSocket each. The database
//! sends messages too ([`messages`]), and says who may be in a private channel ([`policies`]).
//!
//! A socket is one task ([`socket`]): it reads what its client says and does it, one after the other, and writes what
//! waits in its [`outbox`]. Everybody in a channel is in a [`room`] of their project. A message to many is made once and
//! put into the outbox of each; nobody waits for a client that is slow, and one that takes nothing loses its socket.
//!
//! What is held for many (messages under way, channels, who is there) is charged to a budget of its own, half of it at
//! most to one project: a flood here takes nothing from `/rest/v1`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use tokio::sync::{Notify, Semaphore};
use tokio::time::Instant;

use self::changes::Changes;
use self::frame::{Close, Frame};
use self::message::Version;
use self::messages::Messages;
use self::outbox::{End, Message, Outbox};
use self::room::{Full, Rooms};
use crate::Receive;
use crate::budget::{Budget, Charge, Room};
use crate::report::Report;
use crate::revocations::Revocations;
use crate::snapshot::{Routes, Served};
use crate::token::Caller;

mod changes;
mod door;
mod frame;
mod message;
mod messages;
mod outbox;
mod policies;
mod reader;
mod room;
mod socket;
mod tables;
mod wanted;

pub(crate) use self::changes::{Database, Failed, Later};
pub(crate) use self::door::answer;

/// How long something waits for room before it is given up.
const WAIT: Duration = Duration::from_secs(2);
/// What one message to one socket takes of a processor, and what is left of it for others: ten thousand a second. So
/// many of them are sent at once.
const DELIVERY: Duration = Duration::from_micros(100);
const DELIVERIES_AHEAD: Duration = Duration::from_secs(1);

/// What there is of everything, for all projects together.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Bytes of messages under way, of channels and of who is there.
    pub bytes: usize,
    /// Open sockets.
    pub sockets: usize,
}

impl Limits {
    pub fn of(receive: Receive) -> Self {
        match receive {
            // An HTTP router with 128 MiB passes on fewer than 700, one with 256 MiB fewer than 1,400.
            Receive::Little => Self { bytes: 8 << 20, sockets: 1000 },
            Receive::Free => Self { bytes: 16 << 20, sockets: 1500 },
        }
    }
}

pub struct Realtime {
    common: Arc<Common>,
    sockets: usize,
    revocations: Arc<RwLock<Revocations>>,
    report: Arc<Report>,
    places: Mutex<Places>,
    /// A socket has ended.
    ended: Notify,
}

/// What all projects share.
struct Common {
    budget: Budget,
    /// What a message to one socket takes, with all processors at work.
    delivery: Duration,
    /// Names what this process gives out, beside the names of the one before it.
    run: String,
    next: AtomicU64,
}

impl Common {
    /// A number that nobody else has.
    fn id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }
}

#[derive(Default)]
struct Places {
    /// By the database's ref, as long as somebody has a socket there or its database is read.
    by_ref: HashMap<String, Arc<Place>>,
    open: usize,
    /// The process stops: nobody comes in any more.
    leaving: bool,
}

/// A project's part, or a preview's.
struct Place {
    db_ref: Box<str>,
    common: Arc<Common>,
    /// What it is served with now; `None`: no longer.
    served: RwLock<Option<Arc<Served>>>,
    /// Its share of the budget.
    share: Arc<Semaphore>,
    rooms: Rooms,
    sockets: Mutex<HashMap<u64, Arc<Wire>>>,
    sent: Mutex<Pace>,
    db: Mutex<Arc<dyn Database>>,
    changes: Changes,
    messages: Messages,
    /// Who asks the policies of its private channels takes turns.
    questions: Semaphore,
}

/// What others know of a socket.
struct Wire {
    id: u64,
    out: Outbox,
    /// Something that it relies on may not hold any more: its key, or somebody's token.
    look: Notify,
    /// Who speaks in its channels, as far as they signed in.
    callers: Mutex<Vec<Arc<Caller>>>,
    address: Option<IpAddr>,
}

impl Wire {
    fn new(realtime: &Realtime, version: Version, address: Option<IpAddr>) -> Self {
        Self {
            id: realtime.common.id(),
            out: Outbox::new(version),
            look: Notify::new(),
            callers: Mutex::default(),
            address,
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Realtime {
    pub fn new(limits: Limits, revocations: Arc<RwLock<Revocations>>, report: Arc<Report>) -> Self {
        let processors = std::thread::available_parallelism().map_or(1, |n| u32::try_from(n.get()).unwrap_or(1));
        let common = Common {
            budget: Budget::new(limits.bytes),
            delivery: DELIVERY / processors,
            run: random(),
            next: AtomicU64::new(1),
        };
        Self {
            common: Arc::new(common),
            sockets: limits.sockets,
            revocations,
            report,
            places: Mutex::default(),
            ended: Notify::new(),
        }
    }

    fn place(&self, served: &Served) -> Option<Arc<Place>> {
        lock(&self.places).by_ref.get(&served.db.db_ref).cloned()
    }

    /// A place for one more socket of `served`; `None`: there is none left for it. One address has at most as many as
    /// are free after it, and one project three times as many: whoever opens all that they get leaves some to others.
    fn admit(self: &Arc<Self>, served: &Arc<Served>, db: &Arc<dyn Database>, wire: &Arc<Wire>) -> Option<Admitted> {
        let mut places = lock(&self.places);
        let free = self.sockets.saturating_sub(places.open);
        if places.leaving || free == 0 {
            return None;
        }
        let place = match places.by_ref.get(&served.db.db_ref) {
            Some(place) => {
                let sockets = lock(&place.sockets);
                let same = |other: &&Arc<Wire>| other.address.is_some() && other.address == wire.address;
                if sockets.len() >= 3 * free || sockets.values().filter(same).count() >= free {
                    return None;
                }
                drop(sockets);
                place.clone()
            }
            None => {
                let place = Arc::new(Place {
                    db_ref: served.db.db_ref.as_str().into(),
                    common: self.common.clone(),
                    served: RwLock::new(Some(served.clone())),
                    share: self.common.budget.project(),
                    rooms: Rooms::default(),
                    sockets: Mutex::default(),
                    sent: Mutex::new(Pace::new()),
                    db: Mutex::new(db.clone()),
                    changes: Changes::default(),
                    messages: Messages::default(),
                    questions: Semaphore::new(policies::AT_ONCE),
                });
                places.by_ref.insert(served.db.db_ref.clone(), place.clone());
                place
            }
        };
        lock(&place.sockets).insert(wire.id, wire.clone());
        places.open += 1;
        Some(Admitted { realtime: self.clone(), place, id: wire.id })
    }

    /// Projects changed: their sockets look whether they may stay. `db`: the database that one is served with now.
    pub fn follow(&self, routes: &Routes, db: impl Fn(&Served) -> Arc<dyn Database>) {
        for (db_ref, place) in &lock(&self.places).by_ref {
            let served = routes.served(db_ref).filter(|served| served.db.settings.realtime);
            if let Some(served) = &served {
                place.moves(db(served));
            }
            *place.served.write().unwrap_or_else(PoisonError::into_inner) = served;
            for wire in lock(&place.sockets).values() {
                wire.look.notify_one();
            }
        }
    }

    /// Sessions of these projects ended: whoever speaks with a token of one of them is told to look.
    pub fn revoked(&self, projects: &HashSet<String>) {
        let revocations = self.revocations.read().unwrap_or_else(PoisonError::into_inner);
        for place in lock(&self.places).by_ref.values() {
            let Some(served) = place.served().filter(|s| projects.contains(&s.db.project_id)) else { continue };
            for wire in lock(&place.sockets).values() {
                if lock(&wire.callers).iter().any(|who| is_revoked(&revocations, &served, who)) {
                    wire.look.notify_one();
                }
            }
        }
    }

    /// Ends every socket, and nobody comes in any more. Done when all of them are gone.
    pub async fn stop(&self) {
        {
            let mut places = lock(&self.places);
            places.leaving = true;
            for place in places.by_ref.values() {
                for wire in lock(&place.sockets).values() {
                    wire.out.end(End::Said(Close::Restarts));
                }
            }
        }
        while self.open() > 0 {
            self.ended.notified().await;
        }
    }

    /// Whether the process stops.
    fn leaving(&self) -> bool {
        lock(&self.places).leaving
    }

    /// Nobody reads the database of `place` any more: it is given up if nobody has a socket there either.
    fn vacates(&self, place: &Arc<Place>) {
        let mut places = lock(&self.places);
        let here = places.by_ref.get(&*place.db_ref).is_some_and(|other| Arc::ptr_eq(other, place));
        if here && place.is_empty() {
            places.by_ref.remove(&*place.db_ref);
        }
    }

    /// Open sockets.
    pub fn open(&self) -> usize {
        lock(&self.places).open
    }

    /// Bytes free in the budget (tests).
    pub fn bytes_free(&self) -> usize {
        self.common.budget.free()
    }
}

/// Whether the session or the account of `who` has ended.
fn is_revoked(revocations: &Revocations, served: &Served, who: &Caller) -> bool {
    let Caller::User { claims } = who else { return false };
    revocations.revoked(&served.db.project_id, !served.db.path.is_empty(), claims)
}

/// The place of a socket: given back when it is dropped.
struct Admitted {
    realtime: Arc<Realtime>,
    place: Arc<Place>,
    id: u64,
}

impl Drop for Admitted {
    fn drop(&mut self) {
        {
            let mut places = lock(&self.realtime.places);
            places.open -= 1;
            lock(&self.place.sockets).remove(&self.id);
            if self.place.is_empty() {
                places.by_ref.remove(&*self.place.db_ref);
            }
        }
        self.realtime.ended.notify_one();
    }
}

impl Place {
    /// Whether nobody has a socket here and nobody reads the database.
    fn is_empty(&self) -> bool {
        lock(&self.sockets).is_empty() && !self.changes.is_read() && !self.messages.is_read()
    }

    fn served(&self) -> Option<Arc<Served>> {
        self.served.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// `n` bytes of the budget, if they are free.
    fn now(&self, n: usize) -> Option<Charge> {
        self.common.budget.now(Some(&self.share), n)
    }

    /// The same, or as soon as they are. Clients that take nothing make room for it.
    async fn soon(&self, n: usize) -> Option<Charge> {
        if let Some(charge) = self.now(n) {
            return Some(charge);
        }
        // Seldom, and every socket would hold room for it.
        Box::pin(async {
            let now = Instant::now();
            for wire in lock(&self.sockets).values().filter(|wire| wire.out.is_slow(now)) {
                wire.out.end(End::Gone);
            }
            self.common.budget.charge(Some(&self.share), n, 0, now + WAIT).await
        })
        .await
    }

    /// Room for what the database answers: `max` bytes at most, and it is given up at `by`.
    fn room(&self, by: Instant, max: usize) -> Room<'_> {
        Room { budget: &self.common.budget, project: &self.share, wait: WAIT, by, max }
    }

    /// A message to many, if there is room for it now.
    fn message(&self, one: Option<Frame>, two: Option<Frame>) -> Option<Arc<Message>> {
        let charge = self.now(Message::weight(&one, &two))?;
        Some(Message::new(one, two, charge))
    }

    /// Waits for the turn of something that goes to `n` sockets.
    async fn pace(&self, n: usize) -> Result<(), Full> {
        let now = Instant::now();
        let takes = self.common.delivery * u32::try_from(n).unwrap_or(u32::MAX);
        let from = lock(&self.sent).take(now, takes, DELIVERIES_AHEAD, WAIT).ok_or(Full::Pace)?;
        if from > now {
            Box::pin(tokio::time::sleep_until(from)).await;
        }
        Ok(())
    }
}

/// So much in a while, and a part of it at once.
struct Pace {
    /// When everything so far would be done, one after the other.
    done: Instant,
}

impl Pace {
    fn new() -> Self {
        Self { done: Instant::now() }
    }

    /// When something may begin that `takes` so long, if it may be `ahead` of the others by so much. `None`: only after
    /// more than `most`, so it does not count either.
    fn take(&mut self, now: Instant, takes: Duration, ahead: Duration, most: Duration) -> Option<Instant> {
        let done = self.done.max(now) + takes;
        let from = done.checked_sub(ahead).map_or(now, |from| from.max(now));
        if from > now + most {
            return None;
        }
        self.done = done;
        Some(from)
    }
}

/// Eight letters that nobody guesses, for what has to be told apart and is no secret.
fn random() -> String {
    let mut bytes = [0; 4];
    // Without randomness the process has no TLS either, and never comes here.
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
    data_encoding::HEXLOWER.encode(&bytes)
}

/// By what somebody is known who has not said it.
fn uuid() -> String {
    let mut bytes = [0; 16];
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
    bytes[6] = bytes[6] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let hex = data_encoding::HEXLOWER.encode(&bytes);
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;

    /// A project that knows no keys.
    pub fn served() -> Arc<Served> {
        let database = json!({ "ref": "db", "project_id": "p", "environment_id": "e", "host": "a.test", "path": "",
            "issuer": "https://a.test/auth/v1", "publishable_key": "pk", "secret_keys": [], "jwks": [],
            "settings": { "schemas": ["public"], "max_rows": 1000, "anon_exact_count": true }, "memory_bytes": 1 });
        let snapshot = json!({ "generation": 1, "db_routers": [], "databases": [database] });
        Routes::new(serde_json::from_value(snapshot).unwrap()).served("db").unwrap()
    }

    pub fn realtime(bytes: usize, sockets: usize) -> Arc<Realtime> {
        Arc::new(Realtime::new(Limits { bytes, sockets }, Arc::default(), Arc::new(Report::new())))
    }

    /// A database that nobody has.
    pub struct Nowhere;

    impl Database for Nowhere {
        fn id(&self) -> usize {
            0
        }

        fn mark(&self) -> u64 {
            0
        }

        fn call<'a>(
            &'a self,
            _: Option<crate::pipeline::Settings<'a>>,
            _: &'static str,
            _: &'static [u32],
            _: &'a [&'a str],
            _: crate::budget::Room<'a>,
        ) -> Later<'a, Result<Option<(bytes::Bytes, Charge)>, Failed>> {
            Box::pin(async { Err(Failed::Away) })
        }

        fn reads<'a>(
            &'a self,
            _: bool,
            _: &'a [crate::pipeline::Read<'a>],
            _: crate::budget::Room<'a>,
            _: Instant,
        ) -> Later<'a, Result<crate::conn::Reads, Failed>> {
            Box::pin(async { Err(Failed::Away) })
        }
    }

    /// A socket of the project that [`served`] is.
    pub fn admitted(realtime: &Arc<Realtime>, wire: &Arc<Wire>) -> Option<Admitted> {
        let db: Arc<dyn Database> = Arc::new(Nowhere);
        realtime.admit(&served(), &db, wire)
    }

    #[tokio::test]
    async fn what_is_too_much_waits_and_what_is_far_too_much_is_refused() {
        let (each, ahead, most) = (Duration::from_millis(10), Duration::from_millis(30), Duration::from_millis(15));
        let mut pace = Pace::new();
        let now = pace.done;
        let mut waits = Vec::new();
        while let Some(from) = pace.take(now, each, ahead, most) {
            waits.push((from - now).as_millis());
        }
        assert_eq!(waits, [0, 0, 0, 10], "three at once, one after its turn");
        // What was refused does not count, and what is over is over.
        assert_eq!(pace.take(now + each, each, ahead, most), Some(now + 2 * each));
        assert_eq!(pace.take(now + 100 * each, each, ahead, most), Some(now + 100 * each));
    }
}
