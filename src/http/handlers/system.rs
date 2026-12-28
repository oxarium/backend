use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::StatusCode;

use crate::compute::builders::CannotBuild;
use crate::compute::builds;
use crate::config::Edition;
use crate::error::AppError;
use crate::fleet::Offers;
use crate::models::Meta;
use crate::sandboxes::servers::{self, CannotSandbox};
use crate::state::AppState;

pub const FEATURES: &[&str] =
    &["projects", "environments", "variables", "members", "tokens", "approvals", "audit", "mfa", "fleet", "alerts"];

/// `FEATURES`, plus `databases` with managed databases configured
/// (`POSTGRES_IMAGE`, `ROUTER_IMAGE`; their backups need `BACKUP_S3_*`) and
/// `compute` with compute configured (`APPS_DOMAIN`, `HTTP_ROUTER_IMAGE`).
pub fn features(config: &crate::config::Config) -> Vec<&'static str> {
    let mut features = FEATURES.to_vec();
    if config.databases.enabled() {
        features.push("databases");
    }
    if crate::apps::on(config) {
        features.extend(["apps", "addons"]);
    }
    if config.compute.enabled() {
        features.push("compute");
        // Analytics collects through the HTTP router.
        features.push("analytics");
        if config.analytics_v2.is_some() {
            features.push("analytics_v2");
        } else if config.analytics_embedded {
            // Embedded (self-host default): overview and realtime only.
            features.push("analytics_v2");
            features.push("analytics_v2_embedded");
        }
    }
    if config.auth_enabled() {
        features.push("auth");
        features.push("auth_accounts");
    }
    if config.billing_enabled() {
        features.push("billing");
    }
    if config.ledger_enabled() {
        features.push("ledger");
    }
    if config.platform.enabled {
        features.push("platform_billing");
    }
    // The platform's own backup and its releases: for whoever runs the server (self-host.md).
    if config.console.edition == Edition::SelfHost {
        features.push("instance_backups");
        features.push("instance_release");
    }
    features
}

pub async fn healthz() -> &'static str {
    "ok"
}

/// Ready when the database answers within two seconds.
pub async fn readyz(State(state): State<AppState>) -> Response {
    // Degraded, not down, while a planned restart holds the API and for
    // the first 30 s of an outage (requests wait for the database).
    if state.hold.held() {
        return "degraded: database restart".into_response();
    }
    let ping = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.db);
    let ok = matches!(tokio::time::timeout(Duration::from_secs(2), ping).await, Ok(Ok(_)));
    match state.hold.note_ping(ok) {
        None => "ok".into_response(),
        Some(down) if down < Duration::from_secs(30) => "degraded: database unavailable".into_response(),
        Some(_) => (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response(),
    }
}

pub async fn meta(State(state): State<AppState>) -> Json<Meta> {
    let mut features = features(&state.config);
    let look = || async {
        let builds = builds::offer(&state).await?;
        let sandboxes = servers::offered(&state).await?;
        Ok::<_, AppError>(Offers { uploads: builds.upload.is_ok(), git: builds.git, sandboxes })
    };
    let offers = state.fleet.offers.get_or_load((), look).await.ok();
    if offers.is_some_and(|offers| offers.uploads) {
        features.push("builds");
    }
    if offers.is_some_and(|offers| offers.git.is_ok()) {
        features.push("git");
    }
    if (features.contains(&"builds") || features.contains(&"git")) && crate::apps::on(&state.config) {
        features.push("compose_builds");
    }
    if offers.is_some_and(|offers| offers.sandboxes.is_ok()) {
        features.push("sandboxes");
    }
    features
        .extend(crate::compute::Part::ALL.into_iter().filter(|part| part.on(&state)).map(crate::compute::Part::name));
    if crate::service::github::registered(&state).await {
        features.push("github");
    }
    let registry_host = state.config.compute.registry_host.clone().filter(|_| features.contains(&"registries"));
    Json(Meta {
        version: env!("CARGO_PKG_VERSION"),
        edition: state.config.console.edition.as_str(),
        sign_in_methods: crate::service::console_signin::methods(&state.config),
        signups: if state.config.console.open_signups { "open" } else { "invite_only" },
        setup_required: !state.setup.is_done(),
        registry_host,
        console_url: state.config.public_dashboard_url.clone(),
        features,
        cannot_build: offers.and_then(|offers| offers.git.err()).map(CannotBuild::as_str),
        cannot_sandbox: offers.and_then(|offers| offers.sandboxes.err()).map(CannotSandbox::as_str),
    })
}
