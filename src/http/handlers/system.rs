use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::StatusCode;

use crate::models::Meta;
use crate::state::AppState;

pub const FEATURES: &[&str] =
    &["projects", "environments", "variables", "members", "tokens", "approvals", "audit", "mfa", "fleet"];
/// With managed databases configured (`POSTGRES_IMAGE`, `ROUTER_IMAGE`,
/// `BACKUP_S3_*`).
pub const FEATURES_WITH_DATABASES: &[&str] =
    &["projects", "environments", "variables", "members", "tokens", "approvals", "audit", "mfa", "fleet", "databases"];

pub async fn healthz() -> &'static str {
    "ok"
}

/// Ready when the database answers within two seconds.
pub async fn readyz(State(state): State<AppState>) -> Response {
    let ping = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.db);
    match tokio::time::timeout(Duration::from_secs(2), ping).await {
        Ok(Ok(_)) => "ok".into_response(),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response(),
    }
}

pub async fn meta(State(state): State<AppState>) -> Json<Meta> {
    let features = if state.config.databases.enabled() { FEATURES_WITH_DATABASES } else { FEATURES };
    Json(Meta { version: env!("CARGO_PKG_VERSION"), setup_required: !state.setup.is_done(), features })
}
