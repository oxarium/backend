//! What an edition and a tier allow: the one place the code asks (self-host.md "No plans, no plan
//! limits"). In the cloud a tier's numbers are what a plan sells; a self-hosted server has no plans,
//! so it limits only what protects the server (its memory, its disk, the routers' own caps) and
//! starts new things with the tier's defaults.

use crate::compute::routes::FREE_MAX_REQUESTS;
use crate::config::{Config, Edition};
use crate::domain::{DatabaseTier, ServiceTier};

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
