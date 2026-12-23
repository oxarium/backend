//! Repositories: every SQL statement of the application lives here, as
//! static strings with bound parameters (no string-built SQL).
//!
//! Functions taking `impl PgExecutor` run a single statement and accept a pool
//! or a transaction; functions taking `&mut PgConnection` run several and are
//! meant to be called inside the caller's transaction.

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
