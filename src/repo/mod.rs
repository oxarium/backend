//! Repositories: every SQL statement of the application lives here, as
//! static strings with bound parameters (no string-built SQL).
//!
//! Functions taking `impl PgExecutor` run a single statement and accept a pool
//! or a transaction; functions taking `&mut PgConnection` run several and are
//! meant to be called inside the caller's transaction.

/// Every instance with what it counts on its node: the one definition of "placed" behind the
/// scheduler, both controllers, `does_not_fit`, the fleet summary, the free tier's check and the
/// autoscaler (fleet-protocol.md "Fit on a `system` node"). On a `system` node an instance counts
/// by what it is ([`crate::fleet::scheduler::Share`]): the built-in routers nothing (the reserve
/// holds them), a build nothing (it gets what is free), what may sleep a quarter, an app that does
/// not half, everything else whole; on every other node whole. A sandbox counts nothing on any: no
/// app is refused because of one. Whether it sleeps or is an app is in its own `spec`. Integer
/// division, as `Share::count`; a test holds the two together over every kind. Columns: `id`,
/// `node_id`, `workload_id`, `kind`, `cpu_millis`, `memory_bytes`. Defined before the modules,
/// which see it.
macro_rules! placed_instances {
    () => {
        "(SELECT pi.id, pi.node_id, pi.workload_id, pi.kind, \
                 CASE pd.d WHEN 0 THEN 0 ELSE pi.cpu_millis / pd.d END AS cpu_millis, \
                 CASE pd.d WHEN 0 THEN 0 ELSE pi.memory_bytes / pd.d END AS memory_bytes \
          FROM instances pi JOIN nodes pn ON pn.id = pi.node_id \
          LEFT JOIN system_workloads pw ON pw.id = pi.workload_id \
          CROSS JOIN LATERAL (SELECT CASE \
              WHEN pi.kind = 'sandbox' THEN 0 \
              WHEN pn.pool <> 'system' THEN 1 \
              WHEN pw.name IN ('db-router', 'http-router') OR pi.kind = 'build' THEN 0 \
              WHEN jsonb_typeof(pi.spec -> 'sleep_after_s') = 'number' THEN 4 \
              WHEN pi.kind = 'container' AND jsonb_typeof(pi.spec -> 'service') = 'object' THEN 2 \
              ELSE 1 END AS d) pd)"
    };
}

/// [`placed_instances!`] for the tests that hold it to [`crate::fleet::scheduler::Share`].
#[doc(hidden)]
pub const PLACED_INSTANCES_SQL: &str = placed_instances!();

pub mod accounts;
pub mod acme;
pub mod addons;
pub mod admin_console;
pub mod analytics;
pub mod analytics_annotations;
pub mod analytics_shards;
pub mod app_backups;
pub mod app_catalogue;
pub mod app_databases;
pub mod app_restores;
pub mod approvals;
pub mod apps;
pub mod audit;
pub mod autoscale;
pub mod billing;
pub mod builds;
pub mod commands;
pub mod compute;
pub mod data_api;
pub mod data_api_metrics;
pub mod databases;
pub mod domains;
pub mod enduser;
pub mod environments;
pub mod fleet;
pub mod git;
pub mod github;
pub mod imports;
pub mod invitations;
pub mod ledgers;
pub mod logs;
pub mod members;
pub mod mfa;
pub mod migrations;
pub mod numbers;
pub mod operators;
pub mod platform_hosts;
pub mod platform_names;
pub mod prefetch;
pub mod previews;
pub mod projects;
pub mod reach;
pub mod registry;
pub mod sandbox_names;
pub mod sandbox_ports;
pub mod sandboxes;
pub mod service_metrics;
pub mod sessions;
pub mod settings;
pub mod setup;
pub mod tokens;
pub mod variables;
pub mod webhooks;
pub mod workloads;
pub mod workspaces;

#[cfg(test)]
mod tests {
    /// The SQL names the same routers as the scheduler.
    #[test]
    fn placed_instances_knows_the_builtin_routers() {
        let sql = placed_instances!();
        for name in [crate::db::ROUTER_WORKLOAD, crate::compute::ROUTER_WORKLOAD] {
            assert!(crate::fleet::scheduler::is_builtin_router(name));
            assert!(sql.contains(&format!("'{name}'")), "{name}");
        }
    }
}
