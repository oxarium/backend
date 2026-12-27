//! Server events of Oxarium itself into analytics v2 (insights.md "Payments become events"):
//! billing's `purchase`, `subscription_started` and `refund` in the payment's environment, and
//! the platform's `signup`, `sign_in` and `purchase` in `PLATFORM_ANALYTICS_ENVIRONMENT`.
//! They go to v2 only (v1's revenue comes from billing), best effort: an event that cannot be
//! queued is logged and dropped, never an error for the caller.

use std::net::IpAddr;

use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::state::AppState;

/// `account:<id>`: how a console account appears as a `user_id` in the platform environment.
pub fn account_user(account_id: Uuid) -> String {
    format!("account:{account_id}")
}

/// One event, as `oxa-analytics` takes it (`source: server` or `platform`).
#[derive(Debug, Default)]
pub struct ServerEvent {
    pub environment_id: Uuid,
    pub name: &'static str,
    pub source: &'static str,
    pub user_id: Option<String>,
    /// The 16 hex digits of a visitor hash, when the event links an anonymous visitor.
    pub visitor: Option<String>,
    pub revenue_minor: Option<i64>,
    pub currency: Option<String>,
    pub props: Map<String, Value>,
}

/// Queues `event` for its environment's shard. Nothing without v2, or when the environment's
/// project does not collect analytics.
pub async fn send(state: &AppState, event: ServerEvent) {
    let Some(forward) = state.analytics.forwarder(state.config.analytics_v2.as_ref()) else { return };
    let target = match super::target_of_environment(state, event.environment_id).await {
        Ok(Some(target)) => target,
        Ok(None) => return,
        Err(err) => {
            tracing::warn!(error = ?err, name = event.name, "server event not sent");
            return;
        }
    };
    let at = OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default();
    let line = json!({
        "environment_id": event.environment_id,
        "project_id": target.project_id,
        "event_id": Uuid::now_v7(),
        "at": at,
        "name": event.name,
        "source": event.source,
        "visitor": event.visitor,
        "user_id": event.user_id,
        "revenue_minor": event.revenue_minor,
        "currency": event.currency,
        "props": (!event.props.is_empty()).then_some(Value::Object(event.props)),
        "weight": 1,
    });
    let Ok(mut bytes) = serde_json::to_vec(&line) else { return };
    bytes.push(b'\n');
    if !forward.enqueue_lines(vec![(event.environment_id, bytes)]) {
        tracing::warn!(name = event.name, "server event dropped: the v2 buffer is full");
    }
}

/// The visitor hash the HTTP router gives a request to `project_id` today (http-router
/// `analytics::visitor`): SHA-256 over the salt, the project id, a zero byte, the address
/// (4 or 16 bytes), a zero byte and the `User-Agent`; the first 64 bits in hex.
pub fn visitor_hash(salt: &[u8], project_id: Uuid, address: IpAddr, user_agent: &str) -> String {
    let mut input = Vec::with_capacity(salt.len() + 64 + user_agent.len());
    input.extend_from_slice(salt);
    input.extend_from_slice(project_id.to_string().as_bytes());
    input.push(0);
    match address.to_canonical() {
        IpAddr::V4(v4) => input.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => input.extend_from_slice(&v6.octets()),
    }
    input.push(0);
    input.extend_from_slice(user_agent.as_bytes());
    let digest = crate::crypto::sha256(&input);
    format!(
        "{:016x}",
        u64::from_be_bytes([digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]])
    )
}

/// The environment `PLATFORM_ANALYTICS_ENVIRONMENT` names: an environment id, or the
/// production environment of `<workspace-slug>/<project-slug>`. Looked up every time: the
/// events it serves are a few per sign-in and payment.
pub async fn platform_environment(state: &AppState) -> Option<Uuid> {
    let named = state.config.platform.analytics_environment.as_deref()?;
    if let Ok(id) = Uuid::parse_str(named) {
        return Some(id);
    }
    let (workspace, project) = named.split_once('/')?;
    let found = sqlx::query_scalar(
        "SELECT e.id FROM environments e JOIN projects p ON p.id = e.project_id JOIN workspaces w ON w.id = p.workspace_id \
          WHERE w.slug = $1 AND p.slug = $2 AND e.kind = 'production' LIMIT 1",
    )
    .bind(workspace)
    .bind(project)
    .fetch_optional(&state.db)
    .await;
    match found {
        Ok(found) => found,
        Err(err) => {
            tracing::warn!(error = %err, "PLATFORM_ANALYTICS_ENVIRONMENT not resolved");
            None
        }
    }
}

/// A console sign-in (or the first session of a new account, `signup`) in the platform
/// environment, linking today's anonymous visits of that site to the account. After the
/// commit: it asks the database itself.
pub async fn console_session(state: &AppState, account_id: Uuid, signup: bool, meta: &crate::service::ClientMeta) {
    let Some(environment_id) = platform_environment(state).await else { return };
    let visitor = match (meta.ip, meta.user_agent.as_deref()) {
        (Some(ip), Some(ua)) => site_visitor(state, environment_id, ip, ua).await,
        _ => None,
    };
    let event = ServerEvent {
        environment_id,
        name: if signup { "signup" } else { "sign_in" },
        source: "platform",
        user_id: Some(account_user(account_id)),
        visitor,
        ..ServerEvent::default()
    };
    send(state, event).await;
}

async fn site_visitor(state: &AppState, environment_id: Uuid, ip: IpAddr, ua: &str) -> Option<String> {
    let target = super::target_of_environment(state, environment_id).await.ok().flatten()?;
    let salt = super::salt::current(state).await.ok()?;
    let bytes = data_encoding::BASE64.decode(salt.salt.as_bytes()).ok()?;
    Some(visitor_hash(&bytes, target.project_id, ip, ua))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same bytes as http-router's `visitor` (its unit test vector).
    #[test]
    fn the_hash_follows_the_router() {
        let salt = [7u8; 32];
        let project = Uuid::parse_str("0193a5f0-0000-7000-8000-000000000001").unwrap_or_default();
        let a = visitor_hash(&salt, project, "203.0.113.9".parse().unwrap_or(IpAddr::from([0, 0, 0, 0])), "UA/1");
        // Computed apart from this code, from the formula (Python hashlib).
        assert_eq!(a, "2a0bbe1e3e16a167");
        assert_eq!(
            a,
            visitor_hash(&salt, project, "::ffff:203.0.113.9".parse().unwrap_or(IpAddr::from([0, 0, 0, 0])), "UA/1")
        );
        assert_ne!(
            a,
            visitor_hash(&salt, project, "203.0.113.10".parse().unwrap_or(IpAddr::from([0, 0, 0, 0])), "UA/1")
        );
    }
}
