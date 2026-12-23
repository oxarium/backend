//! Analytics v2: the shard map (insights.md "Shards"). Each replica keeps
//! the shards and which one owns each environment in memory, refreshed at
//! most every 5 s (shards whole, placements changed lately). A stale entry
//! is harmless: the shard answers `409 wrong_shard`, the sender forgets the
//! entry and asks the database again.
//!
//! Self-host has a map of one: the configured shard (`ANALYTICS_V2_SHARD`)
//! is registered as `local` at the first refresh.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use uuid::Uuid;

use super::forward::{ForwardConfig, ShardAddr};
use crate::crypto::{Aad, Keyring};
use crate::error::{AppError, AppResult};
use crate::repo::analytics_shards as repo;

pub const REFRESH: Duration = Duration::from_secs(5);
/// Placements are read again from this long before the newest one seen: a
/// transaction may commit after a later one with an earlier `now()`.
const OVERLAP: time::Duration = time::Duration::seconds(30);
/// The configured shard's name and nominal capacity (it is the only one).
pub const CONFIGURED_NAME: &str = "local";
const CONFIGURED_BYTES: i64 = 100 << 30;
const CONFIGURED_EVENTS_S: i32 = 1_000;

pub struct Shard {
    pub id: Uuid,
    pub name: String,
    pub addr: ShardAddr,
    /// The bearer token; never logged.
    pub token: Option<String>,
    /// `https://`: the client config that accepts only the pinned certificate.
    pub tls: Option<Arc<rustls::ClientConfig>>,
    pub state: String,
}

impl fmt::Debug for Shard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shard").field("id", &self.id).field("name", &self.name).field("addr", &self.addr).finish()
    }
}

/// `unix:<path>`, `https://<host>:<port>`, or `http://<host>:<port>` with
/// a loopback host (TCP between machines is TLS).
pub fn parse_url(url: &str) -> Option<ShardAddr> {
    if let Some(path) = url.strip_prefix("unix:") {
        return path.starts_with('/').then(|| ShardAddr::Unix(path.into()));
    }
    let (tls, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (None, Some(rest)) => (false, rest),
        _ => return None,
    };
    let authority = rest.trim_end_matches('/');
    let (host, port) = authority.rsplit_once(':')?;
    if host.is_empty() || port.parse::<u16>().is_err() || authority.contains(['/', '@', '?', '#']) {
        return None;
    }
    if tls {
        return Some(ShardAddr::Https(authority.to_owned()));
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = bare == "localhost" || bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
    loopback.then(|| ShardAddr::Http(authority.to_owned()))
}

pub fn url_of(addr: &ShardAddr) -> String {
    match addr {
        ShardAddr::Unix(path) => format!("unix:{}", path.display()),
        ShardAddr::Http(authority) => format!("http://{authority}"),
        ShardAddr::Https(authority) => format!("https://{authority}"),
    }
}

#[derive(Default)]
struct Inner {
    shards: HashMap<Uuid, Arc<Shard>>,
    places: HashMap<Uuid, Uuid>,
    refreshed: Option<Instant>,
    since: Option<OffsetDateTime>,
    registered: bool,
}

pub struct ShardMap {
    configured: Option<ForwardConfig>,
    inner: RwLock<Inner>,
    refreshing: tokio::sync::Mutex<()>,
}

impl ShardMap {
    pub fn new(configured: Option<ForwardConfig>) -> Self {
        Self { configured, inner: RwLock::default(), refreshing: tokio::sync::Mutex::new(()) }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The shard this replica believes owns `environment_id`, without asking the database.
    pub fn cached(&self, environment_id: Uuid) -> Option<Uuid> {
        self.read().places.get(&environment_id).copied()
    }

    pub fn shard(&self, id: Uuid) -> Option<Arc<Shard>> {
        self.read().shards.get(&id).cloned()
    }

    pub fn shards(&self) -> Vec<Arc<Shard>> {
        self.read().shards.values().cloned().collect()
    }

    /// Drops what this replica believes about these environments: the next
    /// [`Self::resolve`] asks the database.
    pub fn forget(&self, environments: &[Uuid]) {
        let mut inner = self.write();
        for env in environments {
            inner.places.remove(env);
        }
    }

    /// Reads shards and changed placements again, at most every 5 s unless `force`.
    pub async fn refresh(&self, db: &crate::pool::Db, keyring: &Keyring, force: bool) -> AppResult<()> {
        let _one = self.refreshing.lock().await;
        if !force && self.read().refreshed.is_some_and(|at| at.elapsed() < REFRESH) {
            return Ok(());
        }
        if !self.read().registered {
            self.register_configured(db, keyring).await?;
            self.write().registered = true;
        }
        let mut shards = HashMap::new();
        for row in repo::shards(db).await? {
            let Some(addr) = parse_url(&row.url) else {
                tracing::warn!(shard = %row.name, "analytics shard with an unusable URL; skipped");
                continue;
            };
            let token = match (&row.token_key_id, &row.token_sealed) {
                (Some(key_id), Some(sealed)) => {
                    let plain = keyring.open(key_id, sealed, Aad::AnalyticsShardToken { shard_id: row.id })?;
                    Some(String::from_utf8(plain).map_err(AppError::internal)?)
                }
                _ => None,
            };
            let tls = match (&addr, &row.tls_sha256) {
                (ShardAddr::Https(_), Some(pin)) => Some(super::pin::client(pin).map_err(AppError::internal)?),
                _ => None,
            };
            shards.insert(row.id, Arc::new(Shard { id: row.id, name: row.name, addr, token, tls, state: row.state }));
        }
        let since = self.read().since.map(|s| s - OVERLAP);
        let changed = repo::placements_since(db, since).await?;
        let mut inner = self.write();
        inner.shards = shards;
        for (env, shard, at) in changed {
            inner.places.insert(env, shard);
            if inner.since.is_none_or(|s| at > s) {
                inner.since = Some(at);
            }
        }
        inner.refreshed = Some(Instant::now());
        Ok(())
    }

    /// The shard that owns the environment, placing it if it has none.
    /// `None`: no shard is active.
    pub async fn resolve(
        &self,
        db: &crate::pool::Db,
        keyring: &Keyring,
        environment_id: Uuid,
    ) -> AppResult<Option<Arc<Shard>>> {
        self.refresh(db, keyring, false).await?;
        if let Some(shard) = self.cached(environment_id).and_then(|id| self.shard(id)) {
            return Ok(Some(shard));
        }
        let shard_id = match repo::placement(db, environment_id).await? {
            Some(p) => p.shard_id,
            None => match repo::place(db, environment_id).await? {
                Some(id) => id,
                None => return Ok(None),
            },
        };
        if self.shard(shard_id).is_none() {
            self.refresh(db, keyring, true).await?;
        }
        self.write().places.insert(environment_id, shard_id);
        Ok(self.shard(shard_id))
    }

    /// Registers the configured shard (self-host) under [`CONFIGURED_NAME`].
    async fn register_configured(&self, db: &crate::pool::Db, keyring: &Keyring) -> AppResult<()> {
        let Some(config) = &self.configured else { return Ok(()) };
        let Some(addr) = &config.shard else { return Ok(()) };
        let url = url_of(addr);
        let existing: Option<Uuid> = sqlx::query_scalar("SELECT id FROM analytics_shards WHERE name = $1")
            .bind(CONFIGURED_NAME)
            .fetch_optional(db)
            .await?;
        let mut id = existing.unwrap_or_else(Uuid::now_v7);
        // Twice at most: another replica may create the row first, with its own id.
        for _ in 0..2 {
            let sealed = match &config.token {
                Some(token) => Some(keyring.seal(token.as_bytes(), Aad::AnalyticsShardToken { shard_id: id })?),
                None => None,
            };
            let row = repo::NewShard {
                id,
                name: CONFIGURED_NAME,
                url: &url,
                region: "",
                capacity_bytes: CONFIGURED_BYTES,
                capacity_events_s: CONFIGURED_EVENTS_S,
                token: sealed.as_ref().map(|s| (s.key_id.as_str(), s.blob.as_slice())),
                tls_sha256: config.tls_sha256.as_deref(),
            };
            let got = repo::upsert_configured(db, &row).await?;
            if got == id {
                return Ok(());
            }
            id = got;
        }
        Err(AppError::internal("registering the configured analytics shard"))
    }

    /// A map with these shards and placements (tests).
    #[cfg(test)]
    pub fn with(shards: Vec<Shard>, places: &[(Uuid, Uuid)]) -> Self {
        let map = Self::new(None);
        {
            let mut inner = map.write();
            inner.shards = shards.into_iter().map(|s| (s.id, Arc::new(s))).collect();
            inner.places = places.iter().copied().collect();
            inner.refreshed = Some(Instant::now());
            inner.registered = true;
        }
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            parse_url("unix:/run/oxarium/analytics.sock"),
            Some(ShardAddr::Unix("/run/oxarium/analytics.sock".into()))
        );
        assert_eq!(parse_url("https://10.0.0.5:8700"), Some(ShardAddr::Https("10.0.0.5:8700".into())));
        assert_eq!(parse_url("http://127.0.0.1:8700"), Some(ShardAddr::Http("127.0.0.1:8700".into())));
        assert_eq!(parse_url("http://[::1]:8700/"), Some(ShardAddr::Http("[::1]:8700".into())));
        for bad in
            ["unix:relative", "https://10.0.0.5", "https://a@b:1", "http://10.0.0.5:8700", "ftp://x:1", "https://:80"]
        {
            assert_eq!(parse_url(bad), None, "{bad}");
        }
        for addr in [ShardAddr::Https("h:1".into()), ShardAddr::Http("localhost:1".into())] {
            assert_eq!(parse_url(&url_of(&addr)), Some(addr));
        }
    }
}
