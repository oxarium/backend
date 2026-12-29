//! `ready` says that the new version answers at its address. A release switches its services in the database, and each
//! HTTP router hears of it some milliseconds later. Who asks for the deployment in between, like an agent that opens the
//! page next, is answered once the routers have the new routes ([`Reached::everywhere`]), or after [`AT_MOST`]. The same
//! for whoever is given an address that is new to them, as that of a sandbox's port ([`Reached::by_all`]).
//!
//! A router that asks for changes since a generation has that generation. Only the control plane that made the switch
//! waits for them: where there are several, the others answer at once.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use uuid::Uuid;

/// Nobody waits longer than this after a switch, also when a router cannot be reached.
const AT_MOST: Duration = Duration::from_secs(1);
/// Nor longer than this for a new address.
const FOR_AN_ADDRESS: Duration = Duration::from_secs(2);
/// A router asks at least once a minute. This one is gone.
const GONE_AFTER: Duration = Duration::from_secs(90);

#[derive(Default)]
pub struct Reached {
    seen: Mutex<Seen>,
    news: Notify,
}

#[derive(Default)]
struct Seen {
    /// The generation of the routes that each router has, and when it said so.
    routers: HashMap<Uuid, (i64, Instant)>,
    /// The deployments that switched within the last moment, with the generation that has their routes: `None` until
    /// there is one.
    switched: HashMap<Uuid, (Option<i64>, Instant)>,
}

impl Reached {
    /// This deployment is `ready` with the next commit.
    pub fn switches(&self, deployment_id: Uuid) {
        let now = Instant::now();
        let mut seen = self.seen();
        seen.switched.retain(|_, (_, at)| now.duration_since(*at) < AT_MOST);
        seen.switched.insert(deployment_id, (None, now));
    }

    /// The routes of `generation` have what these deployments switched.
    pub fn published(&self, deployments: &[Uuid], generation: i64) {
        if deployments.is_empty() {
            return;
        }
        let mut seen = self.seen();
        for id in deployments {
            if let Some((has, _)) = seen.switched.get_mut(id) {
                *has = Some(generation);
            }
        }
        drop(seen);
        self.news.notify_waiters();
    }

    /// The router has the routes of `generation`.
    pub fn has(&self, router: Uuid, generation: i64) {
        let now = Instant::now();
        let mut seen = self.seen();
        seen.routers.retain(|_, (_, said)| now.duration_since(*said) <= GONE_AFTER);
        seen.routers.insert(router, (generation, now));
        drop(seen);
        self.news.notify_waiters();
    }

    /// Waits until every router has what this deployment switched.
    pub async fn everywhere(&self, deployment_id: Uuid) {
        self.wait(|seen| seen.left(deployment_id, Instant::now())).await;
    }

    /// Waits until every router has the routes of `generation`.
    pub async fn by_all(&self, generation: i64) {
        let until = Instant::now() + FOR_AN_ADDRESS;
        self.wait(|seen| seen.until(Some(generation), until, Instant::now())).await;
    }

    async fn wait(&self, left: impl Fn(&Seen) -> Option<Duration>) {
        loop {
            let mut news = std::pin::pin!(self.news.notified());
            // What comes between the look and the wait counts too.
            news.as_mut().enable();
            let Some(left) = left(&self.seen()) else { return };
            if tokio::time::timeout(left, news).await.is_err() {
                return;
            }
        }
    }

    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Seen {
    /// How long to wait for the routers from `now` on, at most. `None`: they have it, or have had their time.
    fn left(&self, deployment_id: Uuid, now: Instant) -> Option<Duration> {
        let (generation, at) = *self.switched.get(&deployment_id)?;
        self.until(generation, at + AT_MOST, now)
    }

    /// The same for the routes of a generation, `None` as long as nobody knows which.
    fn until(&self, generation: Option<i64>, until: Instant, now: Instant) -> Option<Duration> {
        let left = until.checked_duration_since(now).filter(|left| !left.is_zero())?;
        let there = |(has, said): &(i64, Instant)| {
            generation.is_some_and(|wanted| *has >= wanted) || now.duration_since(*said) > GONE_AFTER
        };
        (!self.routers.values().all(there)).then_some(left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEPLOYMENT: Uuid = Uuid::from_u128(1);
    const ROUTER: Uuid = Uuid::from_u128(2);

    #[test]
    fn every_router_has_to_have_it_or_has_had_its_time() {
        let (now, mut seen) = (Instant::now(), Seen::default());
        assert_eq!(seen.left(DEPLOYMENT, now), None, "it has not switched");
        seen.switched.insert(DEPLOYMENT, (None, now));
        assert_eq!(seen.left(DEPLOYMENT, now), None, "there is no router");
        seen.routers.insert(ROUTER, (8, now));
        assert_eq!(seen.left(DEPLOYMENT, now), Some(AT_MOST), "no routes have it yet");

        seen.switched.insert(DEPLOYMENT, (Some(8), now));
        assert_eq!(seen.left(DEPLOYMENT, now), None);
        let other = Uuid::from_u128(3);
        seen.routers.insert(other, (7, now));
        let later = now + Duration::from_millis(400);
        assert_eq!(seen.left(DEPLOYMENT, later), Some(Duration::from_millis(600)));
        assert_eq!(seen.left(DEPLOYMENT, now + AT_MOST), None, "nobody waits longer");
        seen.routers.insert(other, (9, now));
        assert_eq!(seen.left(DEPLOYMENT, later), None);

        seen.routers.insert(other, (7, now));
        let later = now + GONE_AFTER + Duration::from_secs(1);
        seen.switched.insert(DEPLOYMENT, (Some(8), later));
        assert_eq!(seen.left(DEPLOYMENT, later), None, "that router is gone");
    }

    #[tokio::test]
    async fn who_waits_is_answered_as_soon_as_the_router_has_it() {
        let reached = Reached::default();
        reached.has(ROUTER, 7);
        reached.switches(DEPLOYMENT);
        let mut answer = std::pin::pin!(reached.everywhere(DEPLOYMENT));
        let moment = Duration::from_millis(20);
        assert!(tokio::time::timeout(moment, answer.as_mut()).await.is_err(), "the router does not have it");
        reached.published(&[DEPLOYMENT], 8);
        reached.has(ROUTER, 8);
        assert!(tokio::time::timeout(moment, answer).await.is_ok());
    }
}
