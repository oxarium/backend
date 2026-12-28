//! The control plane's snapshot (`GET /agent/v1/data/projects`, fleet-protocol.md "Data API
//! service"): which addresses are served, by which database, with which keys. It holds no secret:
//! public keys, and the SHA-256 of the secret keys.

use std::collections::HashMap;
use std::sync::Arc;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Snapshot {
    pub generation: i64,
    pub db_routers: Vec<DbRouter>,
    pub databases: Vec<Database>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DbRouter {
    pub instance_id: String,
    pub address: String,
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Database {
    #[serde(rename = "ref")]
    pub db_ref: String,
    pub project_id: String,
    pub environment_id: String,
    /// The API host, lower case.
    pub host: String,
    /// `""` for production, `/preview/<name>` for a preview.
    pub path: String,
    pub issuer: String,
    pub publishable_key: String,
    pub secret_keys: Vec<SecretKey>,
    pub jwks: Vec<Jwk>,
    pub settings: Settings,
    pub memory_bytes: u64,
    /// The DB routers' `pool.data` of the database: the connections of both logins together.
    #[serde(default)]
    pub pool_data: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SecretKey {
    /// Lower-case hex.
    pub sha256: String,
    /// RFC 3339; `None`: does not expire.
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    pub kid: String,
    #[serde(default)]
    pub kty: String,
    #[serde(default)]
    pub crv: String,
    #[serde(default)]
    pub x: String,
    #[serde(default)]
    pub y: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    pub schemas: Vec<String>,
    pub max_rows: u64,
    pub anon_exact_count: bool,
    #[serde(default)]
    pub timeouts_ms: Timeouts,
    /// `/realtime/v1` is served too.
    #[serde(default)]
    pub realtime: bool,
    /// Nobody joins a channel there that is not private.
    #[serde(default)]
    pub realtime_private_only: bool,
}

/// How long a statement of each role may run, in milliseconds (`docs/data-api.md` section 4). What the
/// snapshot leaves out has its default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Timeouts {
    pub anon: u64,
    pub authenticated: u64,
    pub service_role: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self { anon: 3000, authenticated: 8000, service_role: 8000 }
    }
}

/// A database entry ready to serve: its P-256 keys decoded once.
#[derive(Debug)]
pub struct Served {
    pub db: Database,
    /// `(kid, uncompressed point)`; a JWK that is not a P-256 key is left out.
    pub keys: Vec<(String, Vec<u8>)>,
}

impl Served {
    pub fn key(&self, kid: &str) -> Option<&[u8]> {
        self.keys.iter().find(|(k, _)| k == kid).map(|(_, p)| p.as_slice())
    }
}

/// The snapshot by address.
#[derive(Debug, Default)]
pub struct Routes {
    pub generation: i64,
    pub db_routers: Vec<DbRouter>,
    by_host: HashMap<String, Vec<Arc<Served>>>,
}

/// Where a request goes: the entry and the path after `/rest/v1` or `/realtime/v1`.
#[derive(Debug)]
pub struct Target<'a> {
    pub served: &'a Arc<Served>,
    pub rest: &'a str,
}

impl Routes {
    pub fn new(snapshot: Snapshot) -> Self {
        let mut by_host: HashMap<String, Vec<Arc<Served>>> = HashMap::new();
        for db in snapshot.databases {
            let keys = db
                .jwks
                .iter()
                .filter(|k| k.kty == "EC" && k.crv == "P-256")
                .filter_map(|k| Some((k.kid.clone(), crate::jws::p256_point(&k.x, &k.y)?)))
                .collect();
            let host = db.host.to_ascii_lowercase();
            by_host.entry(host).or_default().push(Arc::new(Served { db, keys }));
        }
        Self { generation: snapshot.generation, db_routers: snapshot.db_routers, by_host }
    }

    /// The entry for `host` (without a port) and `path`: `/rest/v1…` for production,
    /// `/preview/<name>/rest/v1…` for that preview. `None`: not served here (`404`).
    pub fn target<'a>(&'a self, host: &str, path: &'a str) -> Option<Target<'a>> {
        self.below("/rest/v1", host, path)
    }

    /// The same for `/realtime/v1`, where it is switched on.
    pub fn realtime<'a>(&'a self, host: &str, path: &'a str) -> Option<Target<'a>> {
        self.below("/realtime/v1", host, path).filter(|to| to.served.db.settings.realtime)
    }

    fn below<'a>(&'a self, api: &str, host: &str, path: &'a str) -> Option<Target<'a>> {
        let entries = self.by_host.get(host.to_ascii_lowercase().as_str())?;
        entries.iter().find_map(|served| {
            let rest = path.strip_prefix(served.db.path.as_str())?.strip_prefix(api)?;
            (rest.is_empty() || rest.starts_with('/')).then_some(Target { served, rest })
        })
    }

    /// A database's entry, if it is still in the snapshot.
    pub fn served(&self, db_ref: &str) -> Option<Arc<Served>> {
        self.by_host.values().flatten().find(|s| s.db.db_ref == db_ref).cloned()
    }

    /// Whether a database is still in the snapshot.
    pub fn serves(&self, db_ref: &str) -> bool {
        self.by_host.values().flatten().any(|s| s.db.db_ref == db_ref)
    }

    /// `Some(pool_data)` of a database in the snapshot (`Some(None)`: it names none).
    pub fn pool_data(&self, db_ref: &str) -> Option<Option<u32>> {
        self.by_host.values().flatten().find(|s| s.db.db_ref == db_ref).map(|s| s.db.pool_data)
    }

    pub fn databases(&self) -> usize {
        self.by_host.values().map(Vec::len).sum()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{Routes, Snapshot, Timeouts};

    fn snapshot() -> Snapshot {
        serde_json::from_str(
            r#"{"generation": 12,
                "db_routers": [{"instance_id": "r1", "address": "10.90.0.3", "port": 7433}],
                "databases": [
                  {"ref": "k3x9p2m7q4r8tz", "project_id": "p", "environment_id": "e1",
                   "host": "P4K9.apps.example.com", "path": "", "issuer": "https://p4k9.apps.example.com/auth/v1",
                   "publishable_key": "p4k9", "secret_keys": [{"sha256": "ab", "expires_at": null}],
                   "jwks": [{"kid": "k", "kty": "EC", "crv": "P-256", "x": "AAAA", "y": "AAAA", "use": "sig"}],
                   "settings": {"schemas": ["public"], "max_rows": 1000, "anon_exact_count": true},
                   "memory_bytes": 268435456},
                  {"ref": "z3x9p2m7q4r8tz", "project_id": "p", "environment_id": "e2",
                   "host": "p4k9.apps.example.com", "path": "/preview/feat", "issuer": "https://p4k9.apps.example.com/preview/feat/auth/v1",
                   "publishable_key": "p4k9", "secret_keys": [], "jwks": [],
                   "settings": {"schemas": ["public"], "max_rows": 1000, "anon_exact_count": false,
                                "timeouts_ms": {"anon": 1000, "service_role": 60000}},
                   "memory_bytes": 268435456, "later": "a field added later"}
                ]}"#,
        )
        .unwrap()
    }

    #[test]
    fn the_address_decides_the_environment() {
        let routes = Routes::new(snapshot());
        assert_eq!(routes.databases(), 2);
        let t = routes.target("p4k9.apps.example.com", "/rest/v1/notes").unwrap();
        assert_eq!((t.served.db.environment_id.as_str(), t.rest), ("e1", "/notes"));
        let t = routes.target("P4K9.APPS.example.com", "/preview/feat/rest/v1/notes").unwrap();
        assert_eq!((t.served.db.environment_id.as_str(), t.rest), ("e2", "/notes"));
        assert!(routes.target("p4k9.apps.example.com", "/preview/other/rest/v1/notes").is_none());
        assert!(routes.target("p4k9.apps.example.com", "/rest/v10/notes").is_none());
        assert!(routes.target("other.apps.example.com", "/rest/v1/notes").is_none());
        assert!(routes.target("p4k9.apps.example.com", "/auth/v1/token").is_none());
        // A JWK whose point does not decode is left out, not an error.
        assert!(routes.target("p4k9.apps.example.com", "/rest/v1").unwrap().served.keys.is_empty());
    }

    #[test]
    fn a_time_limit_that_is_not_named_is_the_default() {
        let of: Vec<Timeouts> = snapshot().databases.iter().map(|d| d.settings.timeouts_ms).collect();
        assert_eq!(of[0], Timeouts { anon: 3000, authenticated: 8000, service_role: 8000 });
        assert_eq!(of[1], Timeouts { anon: 1000, authenticated: 8000, service_role: 60_000 });
    }
}
