//! Every table of the control-plane database is on one of two lists (self-host.md "What is
//! saved"): saved with its rows, or left out with a reason (its schema is saved, its rows are not).
//! A table on neither list fails a test (tests/platform_backup.rs), so a new table is a decision.
//! A left-out table may not be the target of a saved table's foreign key: its rows would be
//! missing on restore.

/// Tables whose rows are left out of the backup, with the reason.
pub const LEFT_OUT: &[(&str, &str)] = &[
    ("sessions", "console sessions: nobody stays signed in on a copy"),
    ("mfa_tickets", "second-factor tickets between password and code"),
    ("console_email_links", "one-time sign-in links"),
    ("console_oauth_flows", "OAuth sign-ins between start and callback"),
    ("github_states", "nonces of GitHub flows between start and callback"),
    (
        "database_sessions",
        "temporary database logins: nobody stays signed in on a copy",
    ),
    ("join_tokens", "join tokens: a copy must not let a machine join"),
    ("acme_challenges", "ACME challenges of an issuance under way"),
    ("acme_leases", "ACME steps under way (a lease per hostname)"),
    ("analytics_salts", "a visitor salt must not outlive its day"),
    (
        "analytics_seen",
        "visitor hashes of the day: as the salt, they must not outlive it",
    ),
    ("database_metrics", "metrics: fill up again"),
    ("service_metrics", "metrics: fill up again"),
    ("service_usage", "CPU and memory series: fill up again"),
    ("service_events", "the graphs' instance states: fill up again"),
    ("http_service_stats", "router counters: fill up again"),
    ("router_reports", "DB router reports: fill up again"),
    ("database_router_stats", "DB router counters: fill up again"),
    (
        "data_api_errors",
        "what the Data API reported in the last minute: fills up again",
    ),
    ("data_api_metrics", "metrics: fill up again"),
    (
        "data_api_served",
        "what the Data API serves: noted with the next snapshot",
    ),
    (
        "data_api_holders",
        "what each Data API instance has: noted when it asks",
    ),
    ("instance_mail_hours", "mail sent per hour: fills up again"),
    ("autoscale_pools", "since when a pool signals: fills up again"),
    (
        "database_reach",
        "whether each Workspace DB answers: the new server finds out itself",
    ),
    (
        "node_prefetch",
        "what a node was last sent: the old node is gone after a restore",
    ),
    (
        "service_commands",
        "commands in containers of the old servers: a copy must not run one again",
    ),
    (
        "import_follows",
        "the connection to a moved app's old database, kept for a day: a copy must not keep it longer",
    ),
    ("alert_messages", "messages on their way: a copy must not tell old news"),
    (
        "awaited_images",
        "what releases have asked the old node for: they ask the new one again",
    ),
    (
        "app_catalogue",
        "the newest catalogue of apps: a release carries one, and it is downloaded again",
    ),
];

/// Tables saved with their rows.
pub const SAVED: &[&str] = &[
    "_sqlx_migrations",
    "account_identities",
    "accounts",
    "acme_accounts",
    "acme_orders",
    "alert_channel_addresses",
    "alert_channels",
    "alert_rule_settings",
    "alerts",
    "analytics_annotations",
    "analytics_count_cursors",
    "analytics_daily",
    "analytics_days",
    "analytics_digest_runs",
    "analytics_drops",
    "analytics_erasures",
    "analytics_event_counts",
    "analytics_event_names",
    "analytics_exports",
    "analytics_hourly",
    "analytics_placements",
    "analytics_rollup_hours",
    "analytics_rollup_sessions",
    "analytics_settings",
    "analytics_shards",
    "api_tokens",
    "app_databases",
    "app_sources",
    "approvals",
    "audit_events",
    "auth_numbers",
    "auth_project_ends",
    "auth_project_signing_keys",
    "auth_provider_app",
    "auth_providers",
    "auth_secret_keys",
    "auth_signing_keys",
    "backup_downloads",
    "billing_connections",
    "billing_settings",
    "billing_volume_daily",
    "billing_workspaces",
    "builds",
    "certificates",
    "compute_attention",
    "credit_draws",
    "cron_runs",
    // Tokens that are refused until they end: refused on the restored server as well.
    "data_revocations",
    "database_backups",
    "database_credentials",
    "database_events",
    "database_migrations",
    "database_system_migrations",
    "database_verifications",
    "databases",
    "deployment_containers",
    "deployment_env",
    "deployment_files",
    "deployment_services",
    "deployments",
    "domains",
    "end_user_attributes",
    "environment_versions",
    "environments",
    "fleet_ca",
    "fleet_state",
    "github_deliveries",
    "github_installations",
    "imports",
    "import_variables",
    "instance_secrets",
    "instance_settings",
    "instance_setup",
    "instances",
    "invitations",
    "ledgers",
    "log_chunks",
    "memberships",
    "nodes",
    "operations",
    "operator_notices",
    "operators",
    "payer_numbers",
    "platform_backups",
    "platform_hosts",
    "platform_installation",
    "platform_invoices",
    "platform_meter_counters",
    "platform_meter_state",
    "platform_payments",
    "platform_plans",
    "platform_usage",
    "product_prices",
    "products",
    "project_apps",
    "project_auth",
    "project_billing_numbers",
    "project_data_api",
    "projects",
    "provider_nodes",
    "recovery_codes",
    "registry_credentials",
    "removed_instances",
    "repository_links",
    "service_runtimes",
    "service_volumes",
    "services",
    "status_components",
    "status_days",
    "status_incident_updates",
    "status_incidents",
    "system_workloads",
    "variables",
    "volumes",
    "webhook_deliveries",
    "webhook_endpoints",
    "webhook_events",
    "webhook_signing_keys",
    "workspace_auth",
    "workspace_exports",
    "workspace_plans",
    "workspace_user_numbers",
    "workspaces",
];

/// `pg_dump` arguments that leave the rows of [`LEFT_OUT`] out.
pub fn exclude_args() -> impl Iterator<Item = String> {
    LEFT_OUT
        .iter()
        .map(|(table, _)| format!("--exclude-table-data=public.{table}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_table_is_on_both_lists_or_twice() {
        let mut all: Vec<&str> = SAVED.iter().copied().chain(LEFT_OUT.iter().map(|(t, _)| *t)).collect();
        let n = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), n, "a table twice");
        assert!(LEFT_OUT.iter().all(|(_, why)| !why.is_empty()));
        assert!(exclude_args().all(|a| a.starts_with("--exclude-table-data=public.")));
    }
}
