//! What an edition and a tier allow: the one place the code asks (self-host.md "No plans, no plan
//! limits"). In the cloud a tier's numbers are what a plan sells; a self-hosted server has no plans,
//! so it limits only what protects the server (its memory, its disk, the routers' own caps) and
//! starts new things with the tier's defaults.

use crate::compute::routes::FREE_MAX_REQUESTS;
use crate::config::{Config, Edition};
use crate::domain::{DatabaseTier, Pool, ServiceTier};
use serde_json::{Value, json};

/// Instances of one app on a self-hosted server.
pub const SELF_HOST_MAX_REPLICAS: i32 = 10;
/// An app's memory on a self-hosted server: 8 GiB, and only what the server has room for
/// (`422 does_not_fit`).
pub const SELF_HOST_MAX_MEMORY_BYTES: i64 = 8 << 30;
/// Clients of one database where no plan counts them: the router's own caps bound it.
pub const UNCOUNTED_CLIENTS: u32 = 100_000;

/// What an app of a tier may be given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppLimits {
    pub max_replicas: i32,
    pub max_cpu_millis: i32,
    pub max_memory_bytes: i64,
    /// The longest idle time before it sleeps; `None`: any (60 s to 24 h) or never.
    pub longest_sleep_s: Option<i32>,
    /// Requests at once per app at the router; `None`: only the router's own caps.
    pub max_requests: Option<u32>,
}

/// What a database of a tier may be given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatabaseLimits {
    /// The most its disk may hold; `None`: no quota, the server's disk.
    pub quota_bytes: Option<i64>,
    pub max_clients: u32,
}

pub fn app(config: &Config, tier: ServiceTier) -> AppLimits {
    app_of(config.console.edition, config.compute.tier(tier), tier)
}

fn app_of(edition: Edition, defaults: &crate::config::AppTier, tier: ServiceTier) -> AppLimits {
    match edition {
        Edition::Cloud => AppLimits {
            max_replicas: defaults.max_replicas,
            max_cpu_millis: defaults.max_cpu_millis,
            max_memory_bytes: defaults.max_memory_bytes,
            // A tier that sleeps allows at most its own idle time, and never "never".
            longest_sleep_s: defaults.sleep_after_s,
            max_requests: (tier == ServiceTier::Free).then_some(FREE_MAX_REQUESTS),
        },
        Edition::SelfHost => AppLimits {
            max_replicas: SELF_HOST_MAX_REPLICAS.max(defaults.max_replicas),
            max_cpu_millis: defaults.max_cpu_millis,
            max_memory_bytes: SELF_HOST_MAX_MEMORY_BYTES.max(defaults.max_memory_bytes),
            longest_sleep_s: None,
            max_requests: None,
        },
    }
}

pub fn database(config: &Config, tier: DatabaseTier) -> DatabaseLimits {
    let defaults = match tier {
        DatabaseTier::Free => &config.databases.free,
        DatabaseTier::Paid => &config.databases.paid,
    };
    database_of(config.console.edition, tier, defaults.quota_bytes)
}

pub(crate) fn database_of(edition: Edition, tier: DatabaseTier, default_quota: i64) -> DatabaseLimits {
    match (edition, tier) {
        (Edition::SelfHost, _) => DatabaseLimits { quota_bytes: None, max_clients: UNCOUNTED_CLIENTS },
        (Edition::Cloud, DatabaseTier::Free) => DatabaseLimits { quota_bytes: Some(default_quota), max_clients: 200 },
        (Edition::Cloud, DatabaseTier::Paid) => DatabaseLimits { quota_bytes: Some(default_quota), max_clients: 1_000 },
    }
}

/// Whether `cpu_millis` is also a cap: in the cloud, where it is a size that was sold.
pub fn cpu_capped(config: &Config) -> bool {
    config.console.edition == Edition::Cloud
}

/// `resources.cpu_max_millis` of a spec: `Some(0)` (no cap) where nothing was sold, absent
/// (the cap is `cpu_millis`) where a size was. Only agents that know the field get it.
pub fn cpu_max_millis(cpu_cap: bool, agent_knows_it: bool) -> Option<i64> {
    (!cpu_cap && agent_knows_it).then_some(0)
}

/// `resources.memory_max_bytes` of a database's spec (fleet-protocol.md, "A self-hosted
/// database's memory is a guarantee"): on a self-hosted server the container may grow to half
/// of the node's memory, in whole 64 MiB, as page cache the kernel takes back when anybody else
/// needs it; never below `memory_bytes`, which stays the guarantee. Absent in the cloud (the size
/// is what was sold) and for agents that do not know the field.
pub fn database_memory_max(
    edition: Edition,
    memory_bytes: i64,
    node_memory_bytes: i64,
    agent_knows_it: bool,
) -> Option<i64> {
    const STEP: i64 = 64 << 20;
    if edition != Edition::SelfHost || !agent_knows_it {
        return None;
    }
    let half = node_memory_bytes.max(0) / 2 / STEP * STEP;
    Some(half.max(memory_bytes))
}

/// `resources.memory_max_bytes` of a container from a compose file (apps.md "Memory and CPU"): the
/// limit of the file, and never more than the server has beside what it keeps for itself; without one
/// in the file exactly that. `memory_bytes`, which the scheduler counts, is the least.
pub fn app_memory_max(memory_bytes: i64, of_the_file: Option<i64>, pool: Pool, node_memory_bytes: i64) -> i64 {
    /// The largest that an agent takes.
    const MOST: i64 = 1 << 40;
    let server = (node_memory_bytes - pool.reserve_bytes()).min(MOST);
    of_the_file.map_or(server, |max| max.min(server)).max(memory_bytes)
}

/// `max_connections` of a self-hosted server's databases, whatever the server has, so that more
/// CPUs need no restart (database.md "Self-hosted servers", *Connections and settings*): 60 for the
/// pool, 6 for the platform, 32 for the Data API and 9 for the rest. A running server takes it at
/// its next start.
pub const SELF_HOST_MAX_CONNECTIONS: i64 = 107;

/// A running self-hosted server with at least this many connections has room for the pool of its
/// node's CPUs (the setting before the Data API).
const SELF_HOST_POOL_READY: i64 = 75;

/// Connections of a running server that are none of the pools' (superuser, the agent, backups).
const RESERVED_CONNECTIONS: i64 = 9;

/// `pool.data`: at least this many, at most [`DATA_POOL_MAX`].
pub const DATA_POOL_MIN: u32 = 4;
pub const DATA_POOL_MAX: u32 = 32;

/// The Postgres settings of a self-hosted server's database, whatever its tier: what a Free plan
/// sells is not what a server can do. `effective_cache_size` is the agent's (it follows the
/// container's limit). `None` in the cloud, where the tier's stay (`db::spec::settings`).
pub fn database_settings(edition: Edition, memory_bytes: i64) -> Option<Value> {
    if edition != Edition::SelfHost {
        return None;
    }
    let mib = memory_bytes.max(0) >> 20;
    Some(json!({
        "max_connections": SELF_HOST_MAX_CONNECTIONS,
        "shared_buffers": format!("{}MB", (mib / 4).max(32)),
        "work_mem": "4MB",
        "maintenance_work_mem": "64MB",
        "max_wal_size": "1GB",
        "autovacuum_max_workers": 3,
    }))
}

/// `max_connections` of the Postgres that the apps of a workspace share. An app from a compose file
/// keeps its connections (session mode), and each of them is one of the server's: most open ten,
/// some a hundred. Whatever the server has, as [`SELF_HOST_MAX_CONNECTIONS`]; in the cloud one for
/// each 8 MiB that the plan has.
pub fn app_max_connections(edition: Edition, memory_bytes: i64) -> i64 {
    match edition {
        Edition::SelfHost => APP_MAX_CONNECTIONS,
        Edition::Cloud => (memory_bytes.max(0) >> 23).clamp(APP_MIN_CONNECTIONS, APP_MAX_CONNECTIONS),
    }
}

const APP_MAX_CONNECTIONS: i64 = 300;
const APP_MIN_CONNECTIONS: i64 = 40;

/// The route's pool of that Postgres: what the running server has, but for the ten of superusers,
/// the agent and the backups. Until its agent has said how many: as if it had the fewest.
pub fn app_pool(running_max_connections: Option<i64>) -> u32 {
    let running = running_max_connections.unwrap_or(APP_MIN_CONNECTIONS);
    u32::try_from((running - 10).clamp(1, 1000)).unwrap_or(1)
}

/// The route's pool of a database, `(size, platform)`. On a self-hosted server 10 and 5 for each
/// CPU of its node (60 at most) and 6, but only once the running Postgres has the connections
/// for them (`running_max_connections`, from the agent's report: it is read at the server's
/// start, so a new spec alone does not raise it). Until then, and in the cloud, the tier's.
pub fn database_pool(
    edition: Edition,
    tier: DatabaseTier,
    node_cpu_millis: Option<i64>,
    running_max_connections: Option<i64>,
) -> (u32, u32) {
    let ready = running_max_connections.is_some_and(|n| n >= SELF_HOST_POOL_READY);
    if edition != Edition::SelfHost || !ready {
        return (crate::db::spec::pool_size(tier), crate::db::spec::platform_share(tier));
    }
    let cpus = node_cpu_millis.unwrap_or(0).max(0) / 1000;
    (u32::try_from((10 + 5 * cpus).min(60)).unwrap_or(60), 6)
}

/// The route's pool of a database with the Data API on, `(size, platform, data)`: `pool.data` is
/// twice the node's CPUs, 4 to 32 (fleet-protocol.md "Data API service"). On a self-hosted server
/// whose running Postgres has no room for both (it still runs with the old 75), the Data API gets
/// what is left and at least 4, and `pool.size` is that much smaller until its next start
/// (database.md). In the cloud and before the room is there: 4 beside the tier's pool.
pub fn database_pool_with_data(
    edition: Edition,
    tier: DatabaseTier,
    node_cpu_millis: Option<i64>,
    running_max_connections: Option<i64>,
) -> (u32, u32, u32) {
    let (size, platform) = database_pool(edition, tier, node_cpu_millis, running_max_connections);
    let ready = running_max_connections.is_some_and(|n| n >= SELF_HOST_POOL_READY);
    let (Some(running), true) = (running_max_connections, edition == Edition::SelfHost && ready) else {
        return (size, platform, DATA_POOL_MIN);
    };
    let cpus = node_cpu_millis.unwrap_or(0).max(0) / 1000;
    let wanted =
        u32::try_from((2 * cpus).clamp(i64::from(DATA_POOL_MIN), i64::from(DATA_POOL_MAX))).unwrap_or(DATA_POOL_MIN);
    // Room for the pool and the Data API together.
    let room = u32::try_from((running - i64::from(platform) - RESERVED_CONNECTIONS).max(0)).unwrap_or(0);
    let data = wanted.min(room.saturating_sub(size)).max(DATA_POOL_MIN);
    let size = size.min(room.saturating_sub(data)).max(1);
    (size, platform, data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppTier;

    fn free() -> AppTier {
        AppTier {
            cpu_millis: 250,
            memory_bytes: 256 << 20,
            max_cpu_millis: 250,
            max_memory_bytes: 256 << 20,
            sleep_after_s: Some(1800),
            max_replicas: 1,
        }
    }

    /// A file's limit counts as far as the server goes, and without one an app may take what is there.
    #[test]
    fn a_container_of_a_file_may_take_what_the_server_has() {
        const GIB: i64 = 1 << 30;
        let server = 2 * GIB - Pool::System.reserve_bytes();
        let max = |of_the_file| app_memory_max(256 << 20, of_the_file, Pool::System, 2 * GIB);
        assert_eq!(max(None), server);
        assert_eq!(max(Some(GIB)), GIB);
        assert_eq!(max(Some(64 * GIB)), server);
        // Never less than what it counts, on whatever server, and never more than an agent takes.
        assert_eq!(app_memory_max(512 << 20, Some(256 << 20), Pool::System, 2 * GIB), 512 << 20);
        assert_eq!(app_memory_max(256 << 20, None, Pool::System, 0), 256 << 20);
        assert_eq!(app_memory_max(256 << 20, None, Pool::Compute, i64::MAX), 1024 * GIB);
    }

    #[test]
    fn the_cloud_keeps_what_its_plans_sell() {
        let app = app_of(Edition::Cloud, &free(), ServiceTier::Free);
        assert_eq!(
            app,
            AppLimits {
                max_replicas: 1,
                max_cpu_millis: 250,
                max_memory_bytes: 256 << 20,
                longest_sleep_s: Some(1800),
                max_requests: Some(200),
            }
        );
        let paid = AppTier { sleep_after_s: None, max_replicas: 3, ..free() };
        let app = app_of(Edition::Cloud, &paid, ServiceTier::Paid);
        assert_eq!((app.max_replicas, app.longest_sleep_s, app.max_requests), (3, None, None));
        let db = database_of(Edition::Cloud, DatabaseTier::Free, 1 << 30);
        assert_eq!(db, DatabaseLimits { quota_bytes: Some(1 << 30), max_clients: 200 });
        let db = database_of(Edition::Cloud, DatabaseTier::Paid, 10 << 30);
        assert_eq!(db, DatabaseLimits { quota_bytes: Some(10 << 30), max_clients: 1_000 });
    }

    #[test]
    fn a_self_hosted_server_has_no_plan_limits() {
        for tier in [ServiceTier::Free, ServiceTier::Paid] {
            let app = app_of(Edition::SelfHost, &free(), tier);
            assert_eq!(
                app,
                AppLimits {
                    max_replicas: 10,
                    max_cpu_millis: 250,
                    max_memory_bytes: 8 << 30,
                    longest_sleep_s: None,
                    max_requests: None,
                }
            );
        }
        for tier in [DatabaseTier::Free, DatabaseTier::Paid] {
            let db = database_of(Edition::SelfHost, tier, 1 << 30);
            assert_eq!(db, DatabaseLimits { quota_bytes: None, max_clients: 100_000 });
        }
    }

    #[test]
    fn only_an_agent_that_knows_the_field_gets_no_cap() {
        assert_eq!(cpu_max_millis(false, true), Some(0));
        assert_eq!(cpu_max_millis(false, false), None);
        assert_eq!(cpu_max_millis(true, true), None);
    }

    #[test]
    fn a_self_hosted_database_has_the_servers_connections_once_it_runs_with_them() {
        let (free, paid) = (DatabaseTier::Free, DatabaseTier::Paid);
        // Not yet restarted (17), or no number from the agent: the tier's 5 and 4.
        assert_eq!(database_pool(Edition::SelfHost, free, Some(2000), Some(17)), (5, 4));
        assert_eq!(database_pool(Edition::SelfHost, free, Some(2000), None), (5, 4));
        // Running with 75: 10 and 5 a CPU (1: 15, 2: 20, 4: 30), 60 at most, platform 6.
        assert_eq!(database_pool(Edition::SelfHost, free, Some(1000), Some(75)), (15, 6));
        assert_eq!(database_pool(Edition::SelfHost, free, Some(2000), Some(75)), (20, 6));
        assert_eq!(database_pool(Edition::SelfHost, paid, Some(4000), Some(75)), (30, 6));
        assert_eq!(database_pool(Edition::SelfHost, free, Some(64_000), Some(75)), (60, 6));
        // The cloud keeps its tiers.
        assert_eq!(database_pool(Edition::Cloud, free, Some(4000), Some(75)), (5, 4));
        assert_eq!(database_pool(Edition::Cloud, paid, Some(4000), Some(75)), (15, 6));
    }

    #[test]
    fn the_data_api_has_a_pool_of_its_own_in_the_room_the_server_has() {
        let (free, paid) = (DatabaseTier::Free, DatabaseTier::Paid);
        let pool = |cpu, running| database_pool_with_data(Edition::SelfHost, free, Some(cpu), running);
        // Running with 107: the pool as before, twice the CPUs beside it, 4 to 32.
        assert_eq!(pool(1000, Some(107)), (15, 6, 4));
        assert_eq!(pool(4000, Some(107)), (30, 6, 8));
        assert_eq!(pool(64_000, Some(107)), (60, 6, 32));
        // Still running with 75: what is left, at least 4, and the pool that much smaller.
        assert_eq!(pool(4000, Some(75)), (30, 6, 8));
        assert_eq!(pool(16_000, Some(75)), (56, 6, 4));
        assert_eq!(pool(64_000, Some(75)), (56, 6, 4));
        // Never more than the server has room for, the reserve kept.
        for cpu in [1000, 2000, 4000, 8000, 16_000, 64_000] {
            for running in [75, 107] {
                let (size, platform, data) = pool(cpu, Some(running));
                assert!(i64::from(size + platform + data) + 9 <= running, "{cpu} {running}");
            }
        }
        // Before the restart, and in the cloud: 4 beside the tier's pool.
        assert_eq!(pool(4000, Some(17)), (5, 4, 4));
        assert_eq!(pool(4000, None), (5, 4, 4));
        assert_eq!(database_pool_with_data(Edition::Cloud, paid, Some(4000), Some(107)), (15, 6, 4));
    }

    #[test]
    fn a_self_hosted_database_has_the_servers_settings() {
        let s = database_settings(Edition::SelfHost, 1 << 30).unwrap_or_default();
        assert_eq!(
            s,
            json!({ "max_connections": 107, "shared_buffers": "256MB", "work_mem": "4MB",
                    "maintenance_work_mem": "64MB", "max_wal_size": "1GB", "autovacuum_max_workers": 3 })
        );
        // A quarter of the guarantee, at least 32 MB.
        assert_eq!(database_settings(Edition::SelfHost, 64 << 20).unwrap_or_default()["shared_buffers"], "32MB");
        assert!(database_settings(Edition::Cloud, 1 << 30).is_none());
    }

    #[test]
    fn the_postgres_of_the_apps_has_room_for_the_connections_they_keep() {
        assert_eq!(app_max_connections(Edition::SelfHost, 256 << 20), 300);
        assert_eq!(app_pool(Some(300)), 290);
        assert_eq!(app_max_connections(Edition::Cloud, 256 << 20), 40);
        assert_eq!(app_max_connections(Edition::Cloud, 1 << 30), 128);
        assert_eq!(app_max_connections(Edition::Cloud, 64 << 30), 300);
        // A server that has not said how many it runs with, or says something odd.
        assert_eq!((app_pool(None), app_pool(Some(3)), app_pool(Some(i64::MAX))), (30, 1, 1000));
    }

    #[test]
    fn a_self_hosted_database_may_grow_to_half_of_the_server() {
        let gib = 1i64 << 30;
        // 4 GB: half, in whole 64 MiB.
        assert_eq!(database_memory_max(Edition::SelfHost, 256 << 20, 4 * gib, true), Some(2 * gib));
        // A node's odd size is rounded down: 3.9 GiB -> 1 984 MiB (31 x 64 MiB).
        assert_eq!(
            database_memory_max(Edition::SelfHost, 256 << 20, 4 * gib - 100 * (1 << 20), true),
            Some(31 * (64 << 20))
        );
        // Never below the guarantee.
        assert_eq!(database_memory_max(Edition::SelfHost, 768 << 20, gib, true), Some(768 << 20));
        // The cloud and an older agent: absent.
        assert_eq!(database_memory_max(Edition::Cloud, 256 << 20, 4 * gib, true), None);
        assert_eq!(database_memory_max(Edition::SelfHost, 256 << 20, 4 * gib, false), None);
    }
}
