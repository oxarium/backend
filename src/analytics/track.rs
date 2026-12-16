//! `POST /v1/events` on the sign-in host (insights.md "API", server-side
//! `ox.analytics.track`): a project's backend reports a custom event with
//! its environment's secret key. Counted like a script event; the visitor
//! is a hash of the user id, so one user counts once per day and event.

use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use super::event::{Chunk, Trusted, WireEvent, is_event_name};
use crate::crypto::{looks_like_secret_key, sha256};
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::state::AppState;

/// Largest body of one event.
pub const BODY_MAX: usize = 2 * 1024;
const USER_ID_MAX: usize = 255;

#[derive(Debug, Default, Deserialize)]
pub struct TrackRequest {
    pub name: Option<String>,
    pub user_id: Option<String>,
    /// Analytics v2 only (insights.md "Identified users"): custom properties,
    /// and a payment's amount in minor units with its ISO 4217 code.
    pub props: Option<serde_json::Map<String, serde_json::Value>>,
    pub revenue_minor: Option<i64>,
    pub currency: Option<String>,
}

fn currency_ok(code: &str) -> bool {
    code.len() == 3 && code.bytes().all(|b| b.is_ascii_uppercase())
}

/// The environment a secret key belongs to, if the key is valid and of
/// this workspace. Cached for 30 seconds per replica: an event costs no
/// query, and a rotated key stops within that time.
async fn environment_of(state: &AppState, workspace_id: Uuid, key: &str) -> AppResult<Option<Uuid>> {
    if !looks_like_secret_key(key) {
        return Ok(None);
    }
    let hash = sha256(key.as_bytes());
    let cache = &state.analytics.keys;
    let owner = match cache.get(&hash) {
        Some(hit) => hit,
        None => {
            let epoch = cache.epoch();
            let owner = repo::enduser::secret_key_owner(&state.db, &hash)
                .await?
                .map(|owner| (owner.workspace_id, owner.environment_id));
            cache.insert_if_epoch(epoch, hash, owner);
            owner
        }
    };
    Ok(owner.filter(|(workspace, _)| *workspace == workspace_id).map(|(_, environment)| environment))
}

/// The 64 bits a user counts under: stable per project, not reversible to
/// the id without knowing the project.
fn visitor_of(project_id: Uuid, user_id: &str) -> u64 {
    let mut input = Vec::with_capacity(17 + user_id.len());
    input.extend_from_slice(project_id.as_bytes());
    input.push(0);
    input.extend_from_slice(user_id.as_bytes());
    let digest = sha256(&input);
    u64::from_be_bytes([digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]])
}

/// Queues one event (`body`: `{ name, user_id? }`, read only after the key
/// was accepted). `401` for a key that is not this workspace's, `429` past
/// the key's rate (1 000 at once, then 100 a second, per environment and
/// replica), `422` for a bad name, `503` with `Retry-After` when the queue is full. A
/// project with analytics off is answered like any other and counts nothing.
pub async fn track(state: &AppState, workspace_id: Uuid, key: Option<&str>, body: &[u8]) -> AppResult<()> {
    let Some(environment_id) = environment_of(state, workspace_id, key.unwrap_or("")).await? else {
        return Err(AppError::unauthenticated());
    };
    state.limits.events_key.check(&environment_id)?;
    let req: TrackRequest = crate::http::extract::parse_json(body)?;
    let name = req.name.as_deref().unwrap_or("");
    if !is_event_name(name) || name == super::event::PAGEVIEW {
        return Err(AppError::field("name", "invalid_format"));
    }
    let user_id = req.user_id.as_deref().unwrap_or("");
    if user_id.len() > USER_ID_MAX {
        return Err(AppError::field("user_id", "too_long"));
    }
    if req.currency.as_deref().is_some_and(|c| !currency_ok(c)) || req.currency.is_some() != req.revenue_minor.is_some()
    {
        return Err(AppError::field("currency", "invalid_value"));
    }
    if req.revenue_minor.is_some_and(|r| !(0..=1_000_000_000_000).contains(&r)) {
        return Err(AppError::field("revenue_minor", "out_of_range"));
    }
    let Some(target) = super::target_of_environment(state, environment_id).await? else {
        return Ok(());
    };
    if !state.analytics.has_room(1) {
        return Err(AppError::overloaded());
    }
    let visitor = (!user_id.is_empty()).then(|| format!("{:016x}", visitor_of(target.project_id, user_id)));
    let mut chunk = Chunk::with_capacity(1);
    let index = chunk.add_target(target);
    let wire = WireEvent {
        name: name.into(),
        visitor: visitor.as_deref().unwrap_or("").into(),
        props: req.props,
        ..WireEvent::default()
    };
    let trusted = Trusted {
        source: Some("server"),
        user_id: (!user_id.is_empty()).then_some(user_id),
        revenue_minor: req.revenue_minor,
        currency: req.currency.as_deref(),
    };
    chunk.push_with(index, &wire, &trusted, OffsetDateTime::now_utc());
    state.analytics.push(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visitors_are_stable_per_project() {
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        assert_eq!(visitor_of(a, "user_1"), visitor_of(a, "user_1"));
        assert_ne!(visitor_of(a, "user_1"), visitor_of(a, "user_2"));
        assert_ne!(visitor_of(a, "user_1"), visitor_of(b, "user_1"));
    }
}
