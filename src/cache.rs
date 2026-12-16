//! Tiny bounded TTL cache for authentication lookups.
//!
//! Session and token lookups are cached for a few seconds to keep the hot
//! path off the database. Every revocation path removes the affected entries
//! from this instance's cache synchronously, so revocation is immediate here;
//! other instances observe it within the TTL.
//!
//! A revocation racing with a concurrent database lookup could otherwise
//! re-insert a just-revoked entry. Removals bump an epoch, and a lookup only
//! caches its result if no removal happened since it started
//! ([`TtlCache::epoch`] + [`TtlCache::insert_if_epoch`]).

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Inner<K, V> {
    entries: HashMap<K, (Instant, V)>,
    epoch: u64,
}

pub struct TtlCache<K, V> {
    inner: Mutex<Inner<K, V>>,
    /// Keys being loaded by [`TtlCache::get_or_load`]: one load per key, the
    /// other callers wait for it.
    loading: Mutex<HashMap<K, Arc<tokio::sync::Mutex<()>>>>,
    ttl: Duration,
    capacity: usize,
}

impl<K: Eq + Hash, V: Clone> TtlCache<K, V> {
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner { entries: HashMap::new(), epoch: 0 }),
            loading: Mutex::new(HashMap::new()),
            ttl,
            capacity,
        }
    }

    /// The cached value, or `load`'s, cached. Concurrent misses of one key
    /// make one load: when an entry expires under many requests, the
    /// database sees one query instead of one per request (a pool of a few
    /// connections otherwise starves, and the misses never end).
    pub async fn get_or_load<E, F>(&self, key: K, load: impl FnOnce() -> F) -> Result<V, E>
    where
        K: Clone,
        F: std::future::Future<Output = Result<V, E>>,
    {
        if let Some(hit) = self.get(&key) {
            return Ok(hit);
        }
        let gate = self
            .loading
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(key.clone())
            .or_default()
            .clone();
        let gate = Gate { cache: self, key: &key, gate };
        let _turn = gate.gate.lock().await;
        // The caller before this one may have loaded it.
        if let Some(hit) = self.get(&key) {
            return Ok(hit);
        }
        let epoch = self.epoch();
        let loaded = load().await;
        if let Ok(value) = &loaded {
            self.insert_if_epoch(epoch, key.clone(), value.clone());
        }
        loaded
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner<K, V>> {
        // Every critical section is a single map operation, so a panic while
        // holding the lock cannot leave the map inconsistent: recover.
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn get(&self, key: &K) -> Option<V> {
        let mut inner = self.lock();
        match inner.entries.get(key) {
            Some((inserted, value)) if inserted.elapsed() < self.ttl => Some(value.clone()),
            Some(_) => {
                inner.entries.remove(key);
                None
            }
            None => None,
        }
    }

    /// Current removal epoch; take it *before* a database lookup.
    pub fn epoch(&self) -> u64 {
        self.lock().epoch
    }

    /// Caches `value` unless something was removed since `epoch` was read.
    pub fn insert_if_epoch(&self, epoch: u64, key: K, value: V) {
        let mut inner = self.lock();
        if inner.epoch != epoch {
            return;
        }
        if inner.entries.len() >= self.capacity {
            let ttl = self.ttl;
            inner.entries.retain(|_, (inserted, _)| inserted.elapsed() < ttl);
            if inner.entries.len() >= self.capacity {
                inner.entries.clear();
            }
        }
        inner.entries.insert(key, (Instant::now(), value));
    }

    /// Replaces an existing entry's value (keeps its insertion time).
    pub fn update(&self, key: &K, value: V) {
        if let Some(entry) = self.lock().entries.get_mut(key) {
            entry.1 = value;
        }
    }

    pub fn remove(&self, key: &K) {
        let mut inner = self.lock();
        inner.epoch = inner.epoch.wrapping_add(1);
        inner.entries.remove(key);
    }

    /// Removes every entry for which `predicate` returns true.
    pub fn remove_where(&self, predicate: impl Fn(&V) -> bool) {
        let mut inner = self.lock();
        inner.epoch = inner.epoch.wrapping_add(1);
        inner.entries.retain(|_, (_, value)| !predicate(value));
    }

    pub fn purge_expired(&self) {
        let ttl = self.ttl;
        self.lock().entries.retain(|_, (inserted, _)| inserted.elapsed() < ttl);
    }

    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A caller's hold on a key's load gate; the last caller of a gate removes it
/// however it leaves (a value, an error, or a cancelled request).
struct Gate<'a, K: Eq + Hash, V> {
    cache: &'a TtlCache<K, V>,
    key: &'a K,
    gate: Arc<tokio::sync::Mutex<()>>,
}

impl<K: Eq + Hash, V> Drop for Gate<'_, K, V> {
    fn drop(&mut self) {
        let mut loading = self.cache.loading.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        // The map's handle and this one: nobody else waits on it.
        if loading.get(self.key).is_some_and(|current| Arc::ptr_eq(current, &self.gate))
            && Arc::strong_count(&self.gate) <= 2
        {
            loading.remove(self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_capacity_and_removal() {
        // A long TTL where nothing may expire (a loaded test host can pause
        // the thread for longer than a short one), a short one for expiry.
        let cache = TtlCache::new(Duration::from_secs(60), 2);
        cache.insert_if_epoch(0, 1, "a");
        cache.insert_if_epoch(0, 2, "b");
        assert_eq!(cache.get(&1), Some("a"));
        cache.insert_if_epoch(0, 3, "c"); // over capacity, nothing expired -> cleared
        assert_eq!(cache.len(), 1);
        cache.remove_where(|v| *v == "c");
        assert!(cache.is_empty());
        let short = TtlCache::new(Duration::from_millis(30), 2);
        let epoch = short.epoch();
        short.insert_if_epoch(epoch, 4, "d");
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(short.get(&4), None);
    }

    #[tokio::test]
    async fn concurrent_misses_make_one_load() {
        let cache = Arc::new(TtlCache::new(Duration::from_secs(5), 10));
        let loads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let (cache, loads) = (cache.clone(), loads.clone());
            tasks.push(tokio::spawn(async move {
                cache
                    .get_or_load(1, || async {
                        loads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok::<_, ()>("v")
                    })
                    .await
            }));
        }
        for task in tasks {
            assert_eq!(task.await.ok(), Some(Ok("v")));
        }
        assert_eq!(loads.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(cache.loading.lock().map(|l| l.is_empty()).unwrap_or(false));
        // A failed load caches nothing; the next caller loads again.
        let failed: Result<&str, &str> = cache.get_or_load(2, || async { Err("down") }).await;
        assert_eq!((failed, cache.get(&2)), (Err("down"), None));
    }

    #[test]
    fn removal_during_lookup_prevents_stale_insert() {
        let cache = TtlCache::new(Duration::from_secs(5), 10);
        let epoch = cache.epoch();
        cache.remove(&1); // revocation races with the lookup
        cache.insert_if_epoch(epoch, 1, "stale");
        assert_eq!(cache.get(&1), None);
    }
}
