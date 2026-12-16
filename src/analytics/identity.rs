//! `oxarium.identify(accessToken)` (insights.md "Identified users"): the
//! router passes the app's Oxarium auth access token with the event; the
//! event keeps only the token's `sub`, never the token. An invalid or
//! expired token leaves the event anonymous.

use std::collections::HashMap;

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::state::AppState;

/// Tokens checked while one report is read: a page's events carry the same one.
#[derive(Default)]
pub struct Checked(HashMap<(Uuid, String), Option<String>>);

/// The user an access token names, when the workspace signed it, it is an
/// access token (`scope`, `sid`) and it has not expired.
pub async fn user_of(state: &AppState, checked: &mut Checked, workspace_id: Uuid, token: &str) -> Option<String> {
    if token.is_empty() || token.len() > 4096 {
        return None;
    }
    let key = (workspace_id, token.to_owned());
    if let Some(hit) = checked.0.get(&key) {
        return hit.clone();
    }
    let user = match crate::enduser::key_set(state, workspace_id).await {
        Ok(keys) => keys.verify(token).and_then(|claims| access_sub(&claims, OffsetDateTime::now_utc())),
        // A workspace without sign-in has no keys: anonymous.
        Err(_) => None,
    };
    checked.0.insert(key, user.clone());
    user
}

/// `sub` of verified claims, when they are an access token's and not expired.
fn access_sub(claims: &Value, now: OffsetDateTime) -> Option<String> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    text("scope")?;
    text("sid")?;
    let exp = claims.get("exp").and_then(Value::as_i64)?;
    if exp <= now.unix_timestamp() {
        return None;
    }
    let sub = text("sub")?;
    Uuid::try_parse(sub).ok().map(|id| id.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_live_access_tokens_name_a_user() {
        let now = OffsetDateTime::now_utc();
        let sub = Uuid::now_v7();
        let at = |exp: i64| json!({ "sub": sub, "sid": "s", "scope": "openid", "exp": now.unix_timestamp() + exp });
        assert_eq!(access_sub(&at(60), now), Some(sub.to_string()));
        assert_eq!(access_sub(&at(-1), now), None, "expired");
        let id_token = json!({ "sub": sub, "exp": now.unix_timestamp() + 60 });
        assert_eq!(access_sub(&id_token, now), None, "an ID token is not an access token");
        let mut odd = at(60);
        odd["sub"] = json!("not-a-uuid");
        assert_eq!(access_sub(&odd, now), None);
    }
}
