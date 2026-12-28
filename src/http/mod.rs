//! HTTP layer: router, middleware stack, extractors and handlers.

pub mod answers;
pub mod bodies;
pub mod cookies;
pub mod extract;
pub mod first;
pub mod handlers;
pub mod hold;
pub mod inflight;
pub mod middleware;
pub mod spa;
pub mod to_end;
pub mod uploads;
pub mod weight;

use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::middleware::from_fn_with_state;
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post, put};
use http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Method};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};

use crate::error::AppError;
use crate::state::AppState;
use handlers::{
    addons, admin, admin_console, agents, analytics, app_backups, app_catalogue, approvals, apps, attributes, auth,
    billing, commands, compute, data_api, databases, enduser, imports, instance, ledgers, me, platform, projects,
    sandboxes, system, users, webhooks, workspaces,
};

/// Default request body limit.
pub const BODY_LIMIT: usize = 64 * 1024;
/// `PUT .../variables/{key}`: a 32 KiB value can expand up to 6x when
/// JSON-escaped, so this one route accepts more (the value itself is still
/// capped at 32768 bytes).
pub const VARIABLE_BODY_LIMIT: usize = 256 * 1024;
/// `POST .../sandboxes`: its variables have as much together, and are escaped as well.
pub const SANDBOX_BODY_LIMIT: usize = 256 * 1024;
/// `POST .../query`: SQL up to 100 KiB, JSON-escaped.
pub const QUERY_BODY_LIMIT: usize = 640 * 1024;
/// `POST .../commands`: 64 KiB of input beside 32 KiB of values and the command itself, JSON-escaped.
pub const COMMAND_BODY_LIMIT: usize = 640 * 1024;
/// `POST .../deployments`: `oxarium.toml`, the migration files and the seed
/// travel in the request (compute.md "Sources").
pub const DEPLOYMENT_BODY_LIMIT: usize = 6 * 1024 * 1024;
/// `POST .../apps` and its check: a compose file of 256 KiB with its settings and values, escaped.
pub const APP_BODY_LIMIT: usize = 1024 * 1024;
/// Console queries run up to 60 s; the router connection and the result
/// transfer get the rest.
const LONG_TIMEOUT: Duration = Duration::from_secs(75);

/// Required on every request that moves a balance, honoured on those that
/// record money (billing.md "Ledger").
pub const IDEMPOTENCY_KEY: http::HeaderName = http::HeaderName::from_static("idempotency-key");

/// Retry of an approved database request.
pub const APPROVAL_ID: http::HeaderName = http::HeaderName::from_static("x-approval-id");

fn cors(state: &AppState) -> CorsLayer {
    let origins: Vec<HeaderValue> =
        state.config.allowed_origins.iter().filter_map(|o| HeaderValue::from_str(o).ok()).collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_credentials(true)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE])
        .allow_headers([
            CONTENT_TYPE,
            AUTHORIZATION,
            middleware::REQUEST_ID,
            middleware::CHANGE_REASON,
            middleware::AGENT_NAME,
            middleware::AGENT_PROMPT,
            APPROVAL_ID,
            IDEMPOTENCY_KEY,
        ])
        .expose_headers([middleware::REQUEST_ID, RETRY_AFTER])
        .max_age(Duration::from_secs(600))
}

fn api_routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(system::healthz))
        .route("/readyz", get(system::readyz))
        .route("/v1/meta", get(system::meta))
        .route("/llms.txt", get(agents::llms))
        .route("/llms-full.txt", get(agents::llms_full))
        // auth
        .route("/v1/auth/setup", post(auth::setup))
        .route("/v1/auth/login", post(auth::login))
        .route("/v1/auth/login/mfa", post(auth::login_mfa))
        .route("/v1/auth/oauth/{provider}/start", get(auth::oauth_start))
        .route("/v1/auth/oauth/{provider}/callback", get(auth::oauth_callback))
        .route("/v1/auth/email-link", post(auth::email_link))
        .route("/v1/auth/email-link/verify", post(auth::email_link_verify))
        .route("/v1/auth/confirm", post(auth::confirm))
        .route("/v1/auth/logout", post(auth::logout))
        .route("/v1/auth/token", get(auth::token_info))
        .route("/v1/invitations/{token}", get(auth::preview_invitation))
        .route("/v1/invitations/{token}/accept", post(auth::accept_invitation))
        // me
        .route("/v1/me", get(me::get).patch(me::update).delete(me::delete))
        .route("/v1/me/password", post(me::change_password))
        .route("/v1/me/mfa/totp", post(me::start_totp))
        .route("/v1/me/mfa/totp/enable", post(me::enable_totp))
        .route("/v1/me/mfa/totp/disable", post(me::disable_totp))
        .route("/v1/me/sessions", get(me::list_sessions))
        .route("/v1/me/sessions/{session_id}", delete(me::revoke_session))
        .route("/v1/compute/sizes", get(compute::sizes))
        // the catalogue of apps
        .route("/v1/apps", get(app_catalogue::list))
        .route("/v1/apps/{app_slug}", get(app_catalogue::get))
        .route("/v1/apps/{app_slug}/logo", get(app_catalogue::logo))
        // workspaces
        .route("/v1/workspaces", get(workspaces::list).post(workspaces::create))
        .route(
            "/v1/workspaces/{workspace_id}",
            get(workspaces::get).patch(workspaces::rename).delete(workspaces::delete),
        )
        .route("/v1/workspaces/{workspace_id}/summary", get(workspaces::summary))
        .route("/v1/workspaces/{workspace_id}/restore", post(workspaces::restore))
        .route("/v1/workspaces/{workspace_id}/exports", get(workspaces::exports).post(workspaces::request_export))
        .route("/v1/workspaces/{workspace_id}/members", get(workspaces::list_members))
        .route(
            "/v1/workspaces/{workspace_id}/members/{account_id}",
            axum::routing::patch(workspaces::change_member_role).delete(workspaces::remove_member),
        )
        .route(
            "/v1/workspaces/{workspace_id}/invitations",
            get(workspaces::list_invitations).post(workspaces::create_invitation),
        )
        .route("/v1/workspaces/{workspace_id}/invitations/{invitation_id}", delete(workspaces::revoke_invitation))
        .route("/v1/workspaces/{workspace_id}/tokens", get(workspaces::list_tokens).post(workspaces::create_token))
        .route("/v1/workspaces/{workspace_id}/tokens/{token_id}", delete(workspaces::revoke_token))
        .route("/v1/workspaces/{workspace_id}/approvals", get(approvals::list))
        .route("/v1/workspaces/{workspace_id}/audit", get(workspaces::audit))
        // projects, environments, variables
        .route("/v1/workspaces/{workspace_id}/projects", get(projects::list).post(projects::create))
        .route("/v1/projects/{project_id}", get(projects::get).patch(projects::rename).delete(projects::delete))
        .route(
            "/v1/projects/{project_id}/environments",
            get(projects::list_environments).post(projects::create_environment),
        )
        .route("/v1/environments/{environment_id}", delete(projects::delete_environment))
        .route("/v1/imports/{import_id}", get(imports::get))
        .route("/v1/imports/{import_id}/cancel", post(imports::cancel))
        .route("/v1/imports/{import_id}/cutover", post(imports::cutover))
        .route("/v1/imports/{import_id}/source", delete(imports::erase_source))
        .route("/v1/environments/{environment_id}/variables", get(projects::list_variables))
        .route(
            "/v1/environments/{environment_id}/variables/{key}",
            put(projects::set_variable)
                .layer(DefaultBodyLimit::max(VARIABLE_BODY_LIMIT))
                .delete(projects::delete_variable),
        )
        // approvals
        .route("/v1/approvals/{approval_id}", get(approvals::get))
        .route("/v1/approvals/{approval_id}/approve", post(approvals::approve))
        .route("/v1/approvals/{approval_id}/reject", post(approvals::reject))
        // admin: operators and fleet
        .route("/v1/admin/github/app/manifest", post(handlers::github::manifest))
        .route(
            "/v1/admin/github/app",
            get(handlers::github::get_app).post(handlers::github::register_app).delete(handlers::github::delete_app),
        )
        .route("/v1/workspaces/{workspace_id}/github/installations", get(handlers::github::installations))
        .route("/v1/github/installations", post(handlers::github::link_installation))
        .route(
            "/v1/workspaces/{workspace_id}/github/installations/{installation_id}",
            axum::routing::delete(handlers::github::unlink_installation),
        )
        .route(
            "/v1/workspaces/{workspace_id}/github/installations/{installation_id}/repositories",
            get(handlers::github::repositories),
        )
        .route(
            "/v1/projects/{project_id}/repository",
            get(handlers::repository::get_link)
                .put(handlers::repository::put_link)
                .delete(handlers::repository::delete_link),
        )
        .route("/v1/projects/{project_id}/repository/webhook-secret", post(handlers::repository::new_webhook_secret))
        .route("/v1/projects/{project_id}/repository/host-key", delete(handlers::repository::forget_host_key))
        .route("/v1/workspaces/{workspace_id}/alerts", get(handlers::alerts::list))
        .route("/v1/workspaces/{workspace_id}/alerts/{alert_id}/acknowledge", post(handlers::alerts::acknowledge))
        .route(
            "/v1/workspaces/{workspace_id}/alert-rules",
            get(handlers::alerts::rules).put(handlers::alerts::put_rules),
        )
        .route(
            "/v1/workspaces/{workspace_id}/alert-channels",
            get(handlers::alerts::channels).post(handlers::alerts::create_channel),
        )
        .route(
            "/v1/alert-channels/{channel_id}",
            patch(handlers::alerts::update_channel).delete(handlers::alerts::delete_channel),
        )
        .route("/v1/alert-channels/{channel_id}/secret", post(handlers::alerts::new_secret))
        .route("/v1/alert-channels/{channel_id}/test", post(handlers::alerts::test_channel))
        .route("/webhooks/telegram", post(handlers::alerts::telegram_webhook))
        .route("/v1/status", get(handlers::status::document))
        .route("/status.json", get(handlers::status::document))
        .route("/status", get(handlers::status::page))
        .route("/v1/admin/status/incidents", post(handlers::status::create_incident))
        .route("/v1/admin/status/incidents/{incident_id}/updates", post(handlers::status::add_update))
        .route("/alerts/confirm", get(handlers::alerts::confirm_page).post(handlers::alerts::confirm))
        .route("/webhooks/github", post(handlers::github::webhook))
        .route("/webhooks/git/{link_id}", post(handlers::repository::webhook))
        .route("/v1/admin/overview", get(admin::overview))
        .route("/v1/admin/nodes", get(admin::list_nodes))
        .route("/v1/admin/nodes/{node_id}", get(admin::get_node))
        .route("/v1/admin/databases/{database_id}/verify", post(databases::admin_verify))
        .route("/v1/admin/workloads", get(admin::list_workloads).post(admin::create_workload))
        .route(
            "/v1/admin/workloads/{workload_id}",
            get(admin::get_workload).patch(admin::update_workload).delete(admin::delete_workload),
        )
        .route("/v1/admin/instances/{instance_id}/restart", post(admin::restart_instance))
        .route("/v1/instance/settings", get(instance::list))
        .route("/v1/instance/settings/{group}", get(instance::get).put(instance::put).delete(instance::delete))
        .route("/v1/instance/settings/{group}/test", post(instance::test))
        .route("/v1/instance/backups", get(instance::backups))
        .route("/v1/instance/release", get(instance::release))
        .route("/v1/instance/release/upgrade", post(instance::upgrade))
        .route("/v1/instance/sign-in", get(instance::sign_in))
        .route("/v1/instance/backups/recovery-key/confirm", post(instance::confirm_recovery_key))
        .route("/v1/admin/operators", get(admin::list_operators).post(admin::grant_operator))
        .route("/v1/admin/operators/{account_id}", delete(admin::revoke_operator))
        .route("/v1/admin/audit", get(admin::audit))
        // databases
        .route("/v1/projects/{project_id}/databases", get(databases::list_for_project))
        .route(
            "/v1/environments/{environment_id}/database",
            get(databases::get_for_environment).post(databases::create),
        )
        .route("/v1/databases/{database_id}", get(databases::get).patch(databases::update).delete(databases::delete))
        .route("/v1/databases/{database_id}/backups", get(databases::backups).post(databases::backup_now))
        .route("/v1/databases/{database_id}/backups/{backup}/download", post(databases::request_download))
        .route("/v1/files/{token}", get(handlers::files::file))
        .route("/v1/databases/{database_id}/downloads", get(databases::downloads))
        .route("/v1/databases/{database_id}/downloads/{download_id}", get(databases::download))
        .route("/v1/databases/{database_id}/restore", post(databases::restore_new))
        .route("/v1/databases/{database_id}/restore/in-place", post(databases::restore))
        .route("/v1/databases/{database_id}/archive", post(databases::archive))
        .route("/v1/databases/{database_id}/unarchive", post(databases::unarchive))
        .route("/v1/databases/{database_id}/credentials/rotate", post(databases::rotate))
        .route("/v1/databases/{database_id}/connection/reveal", post(databases::reveal))
        .route("/v1/databases/{database_id}/annotations", get(databases::annotations))
        .route("/v1/databases/{database_id}/metrics", get(databases::metrics))
        .route("/v1/databases/{database_id}/extensions", get(databases::extensions))
        .route(
            "/v1/databases/{database_id}/extensions/{extension}",
            put(databases::add_extension).delete(databases::remove_extension),
        )
        .route("/v1/databases/{database_id}/schema", get(databases::schema))
        .route("/v1/databases/{database_id}/sessions", get(databases::list_sessions).post(databases::create_session))
        .route("/v1/databases/{database_id}/sessions/{db_session_id}", delete(databases::revoke_session))
        .route(
            "/v1/workspaces/{workspace_id}/database",
            get(databases::workspace_database).post(databases::create_workspace_database),
        )
        .route("/v1/workspaces/{workspace_id}/apps/database", get(databases::apps_database))
        .route("/v1/workspaces/{workspace_id}/database/access", get(databases::list_access))
        .route("/v1/workspaces/{workspace_id}/database/access/{project_id}", put(databases::put_access))
        // end-user sign-in (iteration 5, auth.md)
        .route("/v1/workspaces/{workspace_id}/auth", get(enduser::get_workspace).put(enduser::put_workspace))
        .route("/v1/workspaces/{workspace_id}/auth/sender/dns", get(enduser::sender_dns))
        .route("/v1/projects/{project_id}/auth", get(enduser::get_project).patch(enduser::patch_project))
        .route("/v1/projects/{project_id}/workspace-database/rotate-preview", post(databases::rotate_preview))
        // the Data API's setting (docs/data-api.md section 3)
        .route("/v1/projects/{project_id}/data-api", get(data_api::get).patch(data_api::patch))
        .route("/v1/projects/{project_id}/data-api/objects", get(data_api::objects))
        .route("/v1/projects/{project_id}/data-api/advice", get(data_api::advice))
        .route("/v1/projects/{project_id}/data-api/metrics", get(data_api::metrics))
        .route("/v1/environments/{environment_id}/auth/secret-key/rotate", post(enduser::rotate_secret_key))
        .route("/v1/projects/{project_id}/users", get(users::list_project).post(users::create_account))
        .route("/v1/projects/{project_id}/users/{user_id}", get(users::account).delete(users::delete_account))
        .route("/v1/projects/{project_id}/users/{user_id}/ban", post(users::ban_account))
        .route("/v1/projects/{project_id}/users/{user_id}/unban", post(users::unban_account))
        .route("/v1/projects/{project_id}/users/{user_id}/password-link", post(users::account_password_link))
        .route("/v1/projects/{project_id}/users/{user_id}/second-step/reset", post(users::reset_account_second_step))
        .route(
            "/v1/projects/{project_id}/users/{user_id}/attributes",
            axum::routing::patch(users::write_account_attributes),
        )
        .route("/v1/projects/{project_id}/users/{user_id}/export", get(users::export_account))
        .route("/v1/projects/{project_id}/users/{user_id}/sessions/revoke", post(users::revoke_account_sessions))
        .route(
            "/v1/projects/{project_id}/users/{user_id}/sessions/{session_id}",
            axum::routing::delete(users::end_account_session),
        )
        .route("/v1/workspaces/{workspace_id}/users", get(users::list_workspace))
        .route("/v1/workspaces/{workspace_id}/users/{user_id}", get(users::detail).delete(users::erase))
        .route("/v1/workspaces/{workspace_id}/users/{user_id}/ban", post(users::ban))
        .route("/v1/workspaces/{workspace_id}/users/{user_id}/unban", post(users::unban))
        .route("/v1/workspaces/{workspace_id}/users/{user_id}/sessions/revoke", post(users::revoke_sessions))
        .route("/v1/workspaces/{workspace_id}/users/{user_id}/second-step/reset", post(users::reset_second_step))
        .route("/v1/workspaces/{workspace_id}/users/{user_id}/export", get(users::export))
        .route("/v1/workspaces/{workspace_id}/users/{user_id}/attributes", patch(users::write_attributes))
        .route(
            "/v1/workspaces/{workspace_id}/attributes",
            get(attributes::list_workspace).post(attributes::define_workspace),
        )
        .route("/v1/projects/{project_id}/agents.md", get(agents::agents_md))
        .route("/v1/projects/{project_id}/attributes", get(attributes::list_project).post(attributes::define_project))
        .route("/v1/attributes/{attribute_id}", patch(attributes::update).delete(attributes::delete))
        .route("/v1/environments/{environment_id}/webhooks", get(webhooks::list).post(webhooks::create))
        .route("/v1/webhooks/{webhook_id}", patch(webhooks::update).delete(webhooks::delete))
        .route("/v1/webhooks/{webhook_id}/test", post(webhooks::test))
        .route("/v1/webhooks/{webhook_id}/deliveries", get(webhooks::deliveries))
        .route("/v1/webhook-deliveries/{delivery_id}/redeliver", post(webhooks::redeliver))
        .route("/v1/projects/{project_id}/webhook-signing-key/rotate", post(webhooks::rotate_key))
        // billing (iteration 6, billing.md "Control-plane API")
        .route("/v1/workspaces/{workspace_id}/billing", get(billing::workspace_summary))
        .route("/v1/workspaces/{workspace_id}/billing/connections", get(billing::workspace_connections))
        .route(
            "/v1/workspaces/{workspace_id}/billing/connections/{provider}/{mode}",
            put(billing::put_workspace_connection).delete(billing::delete_workspace_connection),
        )
        .route("/v1/projects/{project_id}/billing/connections", get(billing::project_connections))
        .route(
            "/v1/projects/{project_id}/billing/connections/{provider}/{mode}",
            put(billing::put_project_connection).delete(billing::delete_project_connection),
        )
        .route("/v1/projects/{project_id}/billing", get(billing::summary))
        .route("/v1/projects/{project_id}/payments", get(billing::payments))
        .route("/v1/projects/{project_id}/payments/{payment_id}", get(billing::payment))
        .route("/v1/projects/{project_id}/payments/{payment_id}/review", post(billing::review_payment))
        .route("/v1/projects/{project_id}/payments/{payment_id}/mark-refunded", post(billing::mark_refunded))
        .route("/v1/projects/{project_id}/payments/{payment_id}/proof", get(billing::payment_proof))
        .route("/v1/projects/{project_id}/subscriptions", get(billing::subscriptions))
        .route("/v1/projects/{project_id}/subscriptions/{subscription_id}/cancel", post(billing::cancel_subscription))
        .route(
            "/v1/projects/{project_id}/users/{user_id}/entitlements",
            get(billing::user_entitlements).post(billing::change_entitlement),
        )
        .route("/v1/projects/{project_id}/billing/settings", get(billing::settings).patch(billing::update_settings))
        .route("/v1/projects/{project_id}/products", get(billing::products).post(billing::create_product))
        .route(
            "/v1/products/{product_id}",
            get(billing::product).patch(billing::update_product).delete(billing::delete_product),
        )
        // ledgers (iteration 6, billing.md "Ledger")
        .route("/v1/workspaces/{workspace_id}/ledgers", get(ledgers::list).post(ledgers::create))
        .route("/v1/workspaces/{workspace_id}/ledgers/{ledger}", patch(ledgers::update).delete(ledgers::delete))
        .route("/v1/workspaces/{workspace_id}/ledgers/{ledger}/balances", get(ledgers::balances))
        .route("/v1/workspaces/{workspace_id}/ledgers/{ledger}/entries", get(ledgers::entries))
        .route("/v1/workspaces/{workspace_id}/ledgers/{ledger}/adjust", post(ledgers::adjust))
        .route("/v1/workspaces/{workspace_id}/users/{user_id}/balances", get(ledgers::user_balances))
        .route("/v1/projects/{project_id}/analytics", get(analytics::get).delete(analytics::erase))
        .route(
            "/v1/projects/{project_id}/analytics/v2/settings",
            get(handlers::analytics_delivery::settings).put(handlers::analytics_delivery::update_settings),
        )
        .route(
            "/v1/projects/{project_id}/analytics/v2/settings/digest/test",
            post(handlers::analytics_delivery::digest_test),
        )
        .route(
            "/v1/environments/{environment_id}/analytics/v2/exports",
            get(handlers::analytics_delivery::exports).post(handlers::analytics_delivery::request_export),
        )
        .route(
            "/v1/projects/{project_id}/analytics/settings",
            get(analytics::settings).patch(analytics::update_settings),
        )
        .route(
            "/v1/projects/{project_id}/analytics/annotations",
            get(analytics::annotations).post(analytics::create_annotation),
        )
        .route("/v1/projects/{project_id}/analytics/annotations/{annotation_id}", delete(analytics::delete_annotation))
        .route("/v1/environments/{environment_id}/analytics/v2/{kind}", post(analytics::v2_post))
        .route("/v1/environments/{environment_id}/analytics/v2/realtime", get(analytics::v2_realtime))
        .route("/v1/environments/{environment_id}/analytics/v2/users", get(analytics::v2_users))
        .route("/v1/environments/{environment_id}/analytics/v2/users/{user_id}", get(analytics::v2_user))
        .route("/v1/admin/databases", get(databases::admin_list))
        .route("/v1/admin/databases/{database_id}", get(databases::admin_get).patch(databases::admin_update))
        .route(
            "/v1/admin/databases/{database_id}/maintenance",
            post(databases::admin_maintenance).delete(databases::admin_cancel_maintenance),
        )
        // compute and deploy (iteration 4, slice 1)
        .route("/v1/projects/{project_id}/summary", get(compute::project_summary))
        .route("/v1/projects/{project_id}/app", get(apps::get))
        .route("/v1/projects/{project_id}/app/source", get(apps::source))
        .route(
            "/v1/projects/{project_id}/app/backups",
            get(app_backups::list).post(app_backups::back_up).patch(app_backups::change),
        )
        .route("/v1/projects/{project_id}/app/restore", post(app_backups::restore).delete(app_backups::undo))
        .route("/v1/projects/{project_id}/app/volumes/{volume_id}", delete(apps::delete_volume))
        .route("/v1/addons/{addon_id}/variables/reveal", post(addons::reveal))
        .route(
            "/v1/addons/{addon_id}/backups",
            get(app_backups::list).post(app_backups::back_up).patch(app_backups::change),
        )
        .route("/v1/addons/{addon_id}/restore", post(app_backups::restore).delete(app_backups::undo))
        .route("/v1/projects/{project_id}/services", get(compute::list_services).post(compute::create_service))
        .route(
            "/v1/services/{service_id}",
            get(compute::get_service).patch(compute::update_service).delete(compute::delete_service),
        )
        .route("/v1/services/{service_id}/metrics", get(compute::service_metrics))
        .route("/v1/environments/{environment_id}/services", get(compute::list_runtimes))
        .route(
            "/v1/environments/{environment_id}/services/{service_id}",
            get(compute::get_runtime).patch(compute::update_runtime).delete(compute::remove_runtime),
        )
        .route(
            "/v1/environments/{environment_id}/services/{service_id}/runs",
            get(compute::list_runs).post(compute::run_now),
        )
        .route("/v1/environments/{environment_id}/services/{service_id}/pause", post(compute::pause))
        .route("/v1/environments/{environment_id}/services/{service_id}/resume", post(compute::resume))
        .route("/v1/environments/{environment_id}/restart", post(compute::restart))
        .route("/v1/environments/{environment_id}/disks", get(compute::list_disks))
        .route("/v1/environments/{environment_id}/disks/{disk_id}", delete(compute::delete_disk))
        .route("/v1/deployments/{deployment_id}", get(compute::get_deployment))
        .route("/v1/deployments/{deployment_id}/start", post(compute::start_deployment))
        .route("/v1/projects/{project_id}/registry-credentials", get(compute::list_registry_credentials))
        .route(
            "/v1/projects/{project_id}/registry-credentials/{registry_host}",
            put(compute::set_registry_credential).delete(compute::delete_registry_credential),
        )
        .route("/v1/registry/jwks", get(compute::registry_jwks))
        // The OAuth2 form docker and BuildKit try first answers 404: they
        // fall back to the GET.
        .route("/v1/registry/token", get(compute::registry_token).post(compute::registry_token_oauth))
        .route("/v1/environments/{environment_id}/domains", get(compute::list_domains).post(compute::create_domain))
        .route("/v1/domains/{domain_id}", get(compute::get_domain).delete(compute::delete_domain))
        .route("/v1/domains/{domain_id}/verify", post(compute::verify_domain))
        .route(
            "/v1/projects/{project_id}/deploy-settings",
            get(compute::get_deploy_settings).patch(compute::update_deploy_settings),
        )
        .route("/v1/deployments/{deployment_id}/cancel", post(compute::cancel_deployment))
        .route("/v1/deployments/{deployment_id}/promote", post(compute::promote_deployment))
        .route("/v1/environments/{environment_id}/rollback", post(compute::rollback))
        .route("/v1/admin/environments/{environment_id}/services/{service_id}", patch(compute::admin_update_runtime))
}

/// Routes that run longer than the request timeout: console queries (up to
/// 60 s plus connection setup) and the tunnel upgrade (which itself
/// answers at once; the relay runs on the upgraded connection).
/// Routes of the hosted cloud, served only in cloud mode (`OXARIUM_EDITION=cloud`): plans and
/// billing of workspaces, the admin console of every customer, shard administration and
/// multi-server management. A self-hosted install is one server and answers 404 for them.
fn cloud_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/workspaces/{workspace_id}/plan", get(platform::plan).post(platform::change_plan))
        .route("/v1/workspaces/{workspace_id}/limits", get(platform::limits))
        .route("/v1/workspaces/{workspace_id}/plan/checkout", post(platform::plan_checkout))
        .route("/v1/workspaces/{workspace_id}/credit/checkout", post(platform::credit_checkout))
        .route("/v1/plans", get(platform::plans))
        .route("/v1/workspaces/{workspace_id}/usage", get(platform::usage))
        .route("/v1/workspaces/{workspace_id}/invoices", get(platform::invoices))
        .route("/v1/platform-invoices/{invoice_id}", get(platform::invoice))
        .route("/v1/platform-invoices/{invoice_id}/print", get(platform::invoice_print))
        .route(
            "/v1/workspaces/{workspace_id}/invoice-details",
            get(platform::invoice_details).put(platform::set_invoice_details),
        )
        .route("/v1/admin/nodes/{node_id}/cordon", post(admin::cordon))
        .route("/v1/admin/nodes/{node_id}/uncordon", post(admin::uncordon))
        .route("/v1/admin/nodes/{node_id}/drain", post(admin::drain))
        .route("/v1/admin/nodes/{node_id}/restore-elsewhere", post(databases::admin_restore_elsewhere))
        .route("/v1/admin/join-tokens", get(admin::list_join_tokens).post(admin::create_join_token))
        .route("/v1/admin/join-tokens/{join_token_id}", delete(admin::revoke_join_token))
        .route("/v1/admin/analytics/shards", get(analytics::shards_list).post(analytics::shards_register))
        .route(
            "/v1/admin/analytics/shards/{shard_id}",
            axum::routing::patch(analytics::shards_update).delete(analytics::shards_delete),
        )
        .route("/v1/admin/analytics/shards/{shard_id}/rebuild", post(analytics::shards_rebuild))
        .route("/v1/admin/analytics/shards/{shard_id}/repin", post(analytics::shards_repin))
        .route("/v1/admin/analytics/environments/{environment_id}", get(analytics::placement))
        .route("/v1/admin/analytics/environments/{environment_id}/move", post(analytics::move_environment))
        .route("/v1/admin/accounts", get(admin_console::list_accounts))
        .route("/v1/admin/accounts/{account_id}", get(admin_console::get_account))
        .route("/v1/admin/accounts/{account_id}/disable", post(admin_console::disable_account))
        .route("/v1/admin/accounts/{account_id}/enable", post(admin_console::enable_account))
        .route("/v1/admin/accounts/{account_id}/sign-out", post(admin_console::sign_out_account))
        .route("/v1/admin/projects", get(admin_console::list_projects))
        .route("/v1/admin/projects/{project_id}", get(admin_console::get_project))
        .route("/v1/admin/projects/{project_id}/suspend", post(admin_console::suspend_project))
        .route("/v1/admin/projects/{project_id}/resume", post(admin_console::resume_project))
        .route("/v1/admin/compute", get(admin_console::list_compute))
        .route("/v1/admin/workspaces", get(admin_console::list_workspaces))
        .route("/v1/admin/workspaces/{workspace_id}", get(admin_console::get_workspace))
        .route("/v1/admin/platform-invoices", get(admin_console::list_invoices))
        .route("/v1/admin/platform-payments", get(admin_console::list_payments))
        .route("/v1/admin/platform-payments/{payment_id}", get(admin_console::get_payment))
        .route("/v1/admin/platform-payments/{payment_id}/proof", get(admin_console::payment_proof))
        .route("/v1/admin/plans", get(platform::admin_plans))
        .route("/v1/admin/plans/{plan}", put(platform::admin_update_plan))
        .route("/v1/admin/workspaces/{workspace_id}/plan", post(platform::admin_set_plan))
        .route("/v1/admin/workspaces/{workspace_id}/currency", post(platform::admin_set_currency))
        .route("/v1/admin/workspaces/{workspace_id}/restore", post(workspaces::admin_restore))
        .route("/v1/admin/platform-payments/{payment_id}/review", post(platform::admin_review))
        .route("/v1/admin/platform-invoices/{invoice_id}/void", post(platform::admin_void))
        .route("/v1/admin/databases/{database_id}/move", post(databases::admin_move))
        .route("/v1/admin/nodes/{node_id}", delete(admin::remove_node))
}

fn long_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/databases/{database_id}/query",
            post(databases::query).layer(DefaultBodyLimit::max(QUERY_BODY_LIMIT)),
        )
        .route("/v1/databases/{database_id}/tunnel", get(databases::tunnel))
        // Starting an import reads Vercel (up to five calls of 10 s each).
        .route("/v1/projects/{project_id}/imports", get(imports::list).post(imports::create))
        // Log search reads object storage within its own 5 s budget.
        .route("/v1/environments/{environment_id}/logs", get(compute::environment_logs))
        .route("/v1/environments/{environment_id}/logs/stream", get(compute::stream_logs))
        .route("/v1/deployments/{deployment_id}/logs", get(compute::deployment_logs))
        // A command in a container is waited for, up to 25 s.
        .route(
            "/v1/environments/{environment_id}/services/{service_id}/commands",
            post(commands::create).layer(DefaultBodyLimit::max(COMMAND_BODY_LIMIT)),
        )
        .route("/v1/environments/{environment_id}/services/{service_id}/commands/{command_id}", get(commands::get))
        .route("/v1/environments/{environment_id}/services/{service_id}/terminal", get(commands::terminal))
        // The same goes for a sandbox to run, whose image may have to be looked up first.
        .route(
            "/v1/environments/{environment_id}/sandboxes",
            get(sandboxes::list).post(sandboxes::create).layer(DefaultBodyLimit::max(SANDBOX_BODY_LIMIT)),
        )
        .route(
            "/v1/environments/{environment_id}/sandboxes/run",
            post(sandboxes::run).layer(DefaultBodyLimit::max(DEPLOYMENT_BODY_LIMIT)),
        )
        .merge(one_sandbox())
        // The images of a compose file are looked up at their registries.
        .route(
            "/v1/workspaces/{workspace_id}/apps/check",
            post(apps::check).layer(DefaultBodyLimit::max(APP_BODY_LIMIT)),
        )
        .route("/v1/workspaces/{workspace_id}/apps", post(apps::install).layer(DefaultBodyLimit::max(APP_BODY_LIMIT)))
        .route("/v1/projects/{project_id}/app/update", post(apps::update).layer(DefaultBodyLimit::max(APP_BODY_LIMIT)))
        .route(
            "/v1/environments/{environment_id}/addons/check",
            post(addons::check).layer(DefaultBodyLimit::max(APP_BODY_LIMIT)),
        )
        .route(
            "/v1/environments/{environment_id}/addons",
            get(addons::list).post(addons::add).layer(DefaultBodyLimit::max(APP_BODY_LIMIT)),
        )
        .route(
            "/v1/addons/{addon_id}",
            get(addons::get).patch(addons::change).delete(addons::remove).layer(DefaultBodyLimit::max(APP_BODY_LIMIT)),
        )
        .route("/v1/addons/{addon_id}/recover", post(addons::recover))
        .route("/v1/addons/{addon_id}/update", post(addons::update))
        .route(
            "/v1/environments/{environment_id}/deployments",
            get(compute::list_deployments)
                .post(compute::create_deployment)
                .layer(DefaultBodyLimit::max(DEPLOYMENT_BODY_LIMIT)),
        )
        // Migrations talk to the database (which may have to wake first).
        .route("/v1/databases/{database_id}/migrations", get(databases::list_migrations))
        .route(
            "/v1/databases/{database_id}/migrations",
            post(databases::apply_migrations).layer(DefaultBodyLimit::max(DEPLOYMENT_BODY_LIMIT)),
        )
        .route(
            "/v1/databases/{database_id}/migrations/plan",
            post(databases::plan_migrations).layer(DefaultBodyLimit::max(DEPLOYMENT_BODY_LIMIT)),
        )
}

/// Everything there is about a sandbox that somebody has.
fn one_sandbox() -> Router<AppState> {
    Router::new()
        .route("/v1/sandboxes/{sandbox_id}", get(sandboxes::get).delete(sandboxes::end))
        .route("/v1/sandboxes/{sandbox_id}/extend", post(sandboxes::extend))
        .route("/v1/sandboxes/{sandbox_id}/ports", post(sandboxes::open_port))
        .route(
            "/v1/sandboxes/{sandbox_id}/commands",
            post(sandboxes::run_command).layer(DefaultBodyLimit::max(COMMAND_BODY_LIMIT)),
        )
        .route(
            "/v1/sandboxes/{sandbox_id}/commands/{command_id}",
            get(sandboxes::command).delete(sandboxes::end_command),
        )
        .route("/v1/sandboxes/{sandbox_id}/terminal", get(sandboxes::terminal))
        .route(
            "/v1/sandboxes/{sandbox_id}/files",
            get(sandboxes::get_file).put(sandboxes::put_file).delete(sandboxes::delete_file),
        )
}

/// The same for a project's own code ([`crate::enduser::sandboxes`]). It names no environment: it has one.
pub(crate) fn sandboxes_of_apps() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/sandboxes",
            get(sandboxes::list).post(sandboxes::create).layer(DefaultBodyLimit::max(SANDBOX_BODY_LIMIT)),
        )
        .route("/v1/sandboxes/run", post(sandboxes::run).layer(DefaultBodyLimit::max(DEPLOYMENT_BODY_LIMIT)))
        .merge(one_sandbox())
        .layer(from_fn_with_state(to_end::Deadline(LONG_TIMEOUT), to_end::deadline))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
}

/// Builds the application with its full middleware stack.
pub fn router(state: AppState) -> Router {
    let api = state.config.compute.public_api_url.as_deref().unwrap_or(&state.config.public_dashboard_url);
    crate::error::set_doc_base(api);
    let api_routes = if state.config.cloud() {
        api_routes().merge(cloud_routes())
    } else {
        // The one cloud method on a path a self-hosted install keeps (reading a node): 404 as
        // the other cloud routes, not 405.
        api_routes().route("/v1/admin/nodes/{node_id}", delete(|| async { AppError::not_found() }))
    };
    // A write that times out, or whose client goes away, still runs to its end ([`to_end`]).
    let deadline = |limit: std::time::Duration| from_fn_with_state(to_end::Deadline(limit), to_end::deadline);
    let routes =
        api_routes.layer(deadline(state.config.request_timeout)).merge(long_routes().layer(deadline(LONG_TIMEOUT)));
    let routes = match state.config.dashboard_dir.as_deref() {
        Some(dir) => {
            let spa = spa::Spa::new(dir);
            routes.fallback(move |req: Request| spa.clone().serve(req))
        }
        None => routes.fallback(|| async { AppError::not_found().into_response() }),
    };
    // Layers run outside-in from the last one added.
    routes
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(from_fn_with_state(state.api_in_flight.clone(), inflight::limit))
        // Outside the in-flight cap: requests waiting out a hold take no slot.
        .layer(from_fn_with_state(state.hold.clone(), hold::gate))
        .layer(axum::middleware::from_fn(middleware::change_reason))
        // Problem texts in the caller's language (`Accept-Language`: id or en).
        .layer(axum::middleware::from_fn(crate::lang::layer))
        .layer(from_fn_with_state(state.clone(), middleware::csrf))
        .layer(cors(&state))
        .layer(CatchPanicLayer::new())
        .layer(from_fn_with_state(state.clone(), middleware::envelope))
        .with_state(state)
}
