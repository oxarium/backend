//! Plain OAuth 2: the user answer from `userinfo_endpoint` with the access
//! token, which the caller drops right after (never stored). GitHub's
//! addresses come from their own list call.

use serde_json::Value;

use super::{Error, get_json};
use crate::state::AppState;

/// The user answer of `endpoint` for `access_token`.
pub async fn user(state: &AppState, endpoint: &str, access_token: &str) -> Result<Value, Error> {
    get_json(state, endpoint, access_token).await
}

/// GitHub's primary address, and whether GitHub verified it, from the list
/// next to the user answer (`…/user` → `…/user/emails`). Only the primary
/// one counts.
pub async fn github_primary(
    state: &AppState,
    userinfo_endpoint: &str,
    access_token: &str,
) -> Result<Option<(String, bool)>, Error> {
    let url = format!("{}/emails", userinfo_endpoint.split('?').next().unwrap_or("").trim_end_matches('/'));
    let list = get_json(state, &url, access_token).await?;
    Ok(primary(&list))
}

fn primary(list: &Value) -> Option<(String, bool)> {
    let primary = list.as_array()?.iter().find(|e| e.get("primary").and_then(Value::as_bool) == Some(true))?;
    let email = primary.get("email").and_then(Value::as_str)?.to_owned();
    Some((email, primary.get("verified").and_then(Value::as_bool) == Some(true)))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_github_s_primary_address_counts() {
        let list = json!([
            { "email": "old@example.test", "primary": false, "verified": true },
            { "email": "ana@example.test", "primary": true, "verified": false },
        ]);
        assert_eq!(primary(&list), Some(("ana@example.test".to_owned(), false)));
        assert_eq!(primary(&json!([{ "email": "a@example.test", "verified": true }])), None);
        assert_eq!(primary(&json!({ "message": "Bad credentials" })), None);
    }
}
