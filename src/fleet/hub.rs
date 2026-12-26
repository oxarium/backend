//! Wake-ups for held long-polls. One `watch` channel per node with at least
//! one waiting request holds the newest known generation. Writers publish
//! locally right after commit; every replica also LISTENs on
//! `oxarium_fleet` (payload `id:gen,…` or `*`) and re-reads the generations of
//! its subscribed nodes every few seconds and after a lost LISTEN
//! connection, so a missed notification costs at most that interval.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use sqlx::postgres::PgListener;
use tokio::sync::{Notify, watch};
use uuid::Uuid;

use crate::repo;
use crate::state::AppState;

/// Safety re-check of subscribed nodes (covers lost notifications).
const RESYNC_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub struct Hub {
    watchers: Mutex<HashMap<Uuid, watch::Sender<i64>>>,
}

impl Hub {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, watch::Sender<i64>>> {
        match self.watchers.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Subscribes to a node's generation; also returns how many requests are
    /// already waiting for it.
    pub fn subscribe(&self, node_id: Uuid) -> (watch::Receiver<i64>, usize) {
        let mut map = self.lock();
        let sender = map.entry(node_id).or_insert_with(|| watch::channel(0).0);
        let waiting = sender.receiver_count();
        (sender.subscribe(), waiting)
    }

    /// Records a node's generation; wakes its waiters if it is newer.
    pub fn publish(&self, node_id: Uuid, generation: i64) {
        let map = self.lock();
        if let Some(sender) = map.get(&node_id) {
            sender.send_if_modified(|current| {
                if generation > *current {
                    *current = generation;
                    true
                } else {
                    false
                }
            });
        }
    }

    pub fn publish_all(&self, generations: &[(Uuid, i64)]) {
        for (node_id, generation) in generations {
            self.publish(*node_id, *generation);
        }
    }

    /// Nodes with waiting requests (dropping entries nobody waits on).
    pub fn subscribed(&self) -> Vec<Uuid> {
        let mut map = self.lock();
        map.retain(|_, sender| sender.receiver_count() > 0);
        map.keys().copied().collect()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn parse_payload(payload: &str) -> Vec<(Uuid, i64)> {
    payload
        .split(',')
        .filter_map(|item| {
            let (id, generation) = item.split_once(':')?;
            Some((Uuid::parse_str(id).ok()?, generation.parse().ok()?))
        })
        .collect()
}

/// Re-reads the generations of every subscribed node.
pub async fn resync(state: &AppState) {
    let ids = state.fleet.hub.subscribed();
    if ids.is_empty() {
        return;
    }
    match repo::fleet::generations(&state.db, &ids).await {
        Ok(rows) => state.fleet.hub.publish_all(&rows),
        Err(err) => tracing::warn!(error = %err, "fleet generation resync failed"),
    }
}

/// What the LISTEN loop asks to be read again.
const NODES: u8 = 1;
const DATABASE_ROUTES: u8 = 2;
const HTTP_ROUTES: u8 = 4;
/// Whether the DB routers our own connections go through are still there.
const ROUTERS: u8 = 8;
/// Which projects have the Data API on, and what `oxa-data`'s held long-polls wait for: only on a NOTIFY
/// and after a lost connection, never on the timer (no query while nothing changes).
const DATA_PROJECTS: u8 = 16;
const ALL: u8 = NODES | DATABASE_ROUTES | HTTP_ROUTES | ROUTERS;

/// Re-reads asked for by the LISTEN loop. They wait for a background turn
/// (`turns.rs`), so they run in a task of their own, one at a time: the loop
/// never waits and reads every notification while a long step holds the
/// turn. What is asked while one runs is read again after it (a late
/// generation does no harm: `publish` only ever raises it).
#[derive(Default)]
struct Rereads {
    asked: AtomicU8,
    wake: Notify,
}

impl Rereads {
    fn ask(&self, what: u8) {
        self.asked.fetch_or(what, Ordering::AcqRel);
        self.wake.notify_one();
    }

    async fn run(&self, state: &AppState) {
        loop {
            self.wake.notified().await;
            let what = self.asked.swap(0, Ordering::AcqRel);
            if what == 0 {
                continue;
            }
            let _turn = state.turns.take("LISTEN re-reads").await;
            // First: a replaced router ends within seconds.
            if what & ROUTERS != 0 {
                state.wsdb.follow_routers(state).await;
            }
            if what & NODES != 0 {
                resync(state).await;
            }
            if what & DATABASE_ROUTES != 0 {
                crate::db::routes::resync(state).await;
            }
            if what & HTTP_ROUTES != 0 {
                crate::compute::routes::resync(state).await;
            }
            if what & DATA_PROJECTS != 0 {
                crate::service::data_revocations::refresh(state).await;
                crate::service::data_revocations::catch_up(state).await;
            }
        }
    }
}

/// Aborts the task when the LISTEN loop ends (it is aborted on shutdown).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// LISTEN loop: wakes long-polls and the scheduler for changes made by any
/// replica. Runs until the task is aborted.
pub async fn run_listener(state: AppState) {
    let mut ticker = tokio::time::interval(RESYNC_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Its own connection: from the shared pool it would hold one of the
    // `DB_MAX_CONNECTIONS` for good (the same one Postgres process either way).
    let listen_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .min_connections(0)
        .acquire_timeout(Duration::from_secs(15))
        .connect_lazy_with((*state.db.connect_options()).clone());
    let rereads = std::sync::Arc::new(Rereads::default());
    let _rereading = AbortOnDrop(tokio::spawn({
        let (rereads, state) = (rereads.clone(), state.clone());
        async move { rereads.run(&state).await }
    }));
    loop {
        let mut listener = match PgListener::connect_with(&listen_pool).await {
            Ok(listener) => listener,
            Err(err) => {
                tracing::warn!(error = %err, "cannot open the LISTEN connection; retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let channels = [
            repo::fleet::GENERATION_CHANNEL,
            repo::fleet::SCHEDULER_CHANNEL,
            repo::fleet::ROUTERS_CHANNEL,
            repo::databases::ROUTES_CHANNEL,
            repo::compute::HTTP_ROUTES_CHANNEL,
            repo::webhooks::WEBHOOKS_CHANNEL,
            crate::service::data_revocations::PROJECTS_CHANNEL,
            crate::service::data_revocations::REVOCATIONS_CHANNEL,
            crate::repo::data_api::GENERATION_CHANNEL,
            repo::commands::CHANNEL,
        ];
        if let Err(err) = listener.listen_all(channels).await {
            tracing::warn!(error = %err, "LISTEN failed; retrying");
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        // Anything published while we were not listening.
        rereads.ask(ALL | DATA_PROJECTS);
        state.fleet.kick_scheduler();
        loop {
            tokio::select! {
                received = listener.try_recv() => match received {
                    Ok(Some(notification)) => {
                        if notification.channel() == repo::fleet::SCHEDULER_CHANNEL {
                            state.fleet.kick_scheduler();
                        } else if notification.channel() == repo::fleet::ROUTERS_CHANNEL {
                            rereads.ask(ROUTERS);
                        } else if notification.channel() == repo::webhooks::WEBHOOKS_CHANNEL {
                            state.webhooks.kick();
                        } else if notification.channel() == crate::service::data_revocations::PROJECTS_CHANNEL {
                            rereads.ask(DATA_PROJECTS);
                        } else if notification.channel() == crate::repo::data_api::GENERATION_CHANNEL {
                            if let Ok(generation) = notification.payload().parse::<i64>() {
                                state.data_snapshots.heard(generation);
                            }
                        } else if notification.channel() == crate::service::data_revocations::REVOCATIONS_CHANNEL {
                            // Held revocation long-polls answer (a bad payload wakes nobody: they
                            // still answer at their deadline).
                            if let Ok(seq) = notification.payload().parse::<i64>() {
                                state.data_on.heard(seq);
                            }
                        } else if notification.channel() == repo::commands::CHANNEL {
                            // Whoever waits for one looks by themselves too.
                            if let Ok(id) = Uuid::parse_str(notification.payload()) {
                                state.compute.exec.news(&[id]);
                            }
                        } else if notification.channel() == repo::databases::ROUTES_CHANNEL {
                            match notification.payload().parse::<i64>() {
                                Ok(generation) => state.databases.routes.publish(generation),
                                Err(_) => rereads.ask(DATABASE_ROUTES),
                            }
                        } else if notification.channel() == repo::compute::HTTP_ROUTES_CHANNEL {
                            match notification.payload().parse::<i64>() {
                                Ok(generation) => state.compute.routes.publish(generation),
                                Err(_) => rereads.ask(HTTP_ROUTES),
                            }
                        } else if notification.payload() == "*" {
                            rereads.ask(NODES | ROUTERS);
                        } else {
                            state.fleet.hub.publish_all(&parse_payload(notification.payload()));
                            rereads.ask(ROUTERS);
                        }
                    }
                    Ok(None) => {
                        // Reconnected below, where everything is read again once LISTEN is back
                        // (not sqlx's own reconnect: nothing would say when it is listening again).
                        // Until then a sign-out asks the database whether its project has the
                        // Data API on.
                        tracing::warn!("LISTEN connection lost; reconnecting");
                        state.data_on.forget();
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "LISTEN failed; reconnecting");
                        state.data_on.forget();
                        break;
                    }
                },
                _ = ticker.tick() => rereads.ask(ALL),
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payloads() {
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        assert_eq!(parse_payload(&format!("{a}:3,{b}:7,junk,x:1")), vec![(a, 3), (b, 7)]);
        assert!(parse_payload("*").is_empty());
    }

    #[tokio::test]
    async fn publish_wakes_only_newer() {
        let hub = Hub::default();
        let node = Uuid::now_v7();
        let (mut rx, waiting) = hub.subscribe(node);
        assert_eq!(waiting, 0);
        hub.publish(node, 5);
        assert!(rx.has_changed().unwrap_or(false));
        assert_eq!(*rx.borrow_and_update(), 5);
        hub.publish(node, 4);
        assert!(!rx.has_changed().unwrap_or(true));
        assert_eq!(hub.subscribed(), vec![node]);
        drop(rx);
        assert!(hub.subscribed().is_empty());
    }
}
