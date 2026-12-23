//! Repositories: every SQL statement of the application lives here, as
//! static strings with bound parameters (no string-built SQL).
//!
//! Functions taking `impl PgExecutor` run a single statement and accept a pool
//! or a transaction; functions taking `&mut PgConnection` run several and are
//! meant to be called inside the caller's transaction.

/// Every instance with what it costs on its node: the one definition of "placed" behind the
/// scheduler, both controllers, `does_not_fit`, the fleet summary, the free tier's check and the
/// autoscaler (fleet-protocol.md "Fit on a `system` node"). The built-in routers (`db-router`,
/// `http-router`: [`crate::fleet::scheduler::is_builtin_router`]) cost nothing on a `system`
/// node, whose reserve holds them. Columns: `id`, `node_id`, `workload_id`, `kind`,
/// `cpu_millis`, `memory_bytes`. Defined before the modules, which see it.
macro_rules! placed_instances {
    () => {
        "(SELECT pi.id, pi.node_id, pi.workload_id, pi.kind, \
                 CASE WHEN pn.pool = 'system' AND pw.name IN ('db-router', 'http-router') THEN 0 \
                      ELSE pi.cpu_millis END AS cpu_millis, \
                 CASE WHEN pn.pool = 'system' AND pw.name IN ('db-router', 'http-router') THEN 0 \
                      ELSE pi.memory_bytes END AS memory_bytes \
          FROM instances pi JOIN nodes pn ON pn.id = pi.node_id \
          LEFT JOIN system_workloads pw ON pw.id = pi.workload_id)"
    };
}

pub mod accounts;
pub mod acme;
pub mod admin_console;
pub mod analytics;
pub mod analytics_annotations;
pub mod analytics_shards;
pub mod approvals;
pub mod audit;
pub mod autoscale;
pub mod billing;
pub mod builds;
pub mod compute;
pub mod data_api;
pub mod databases;
pub mod domains;
pub mod enduser;
pub mod environments;
pub mod fleet;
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
pub mod prefetch;
pub mod previews;
pub mod projects;
pub mod registry;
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
