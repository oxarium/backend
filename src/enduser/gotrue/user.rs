//! `PUT /auth/v1/user` (`updateUser`, auth.md "`updateUser`").

use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{Error, bearer, body, reply};
use crate::enduser::connect;
use crate::enduser::store;
use crate::enduser::web::Ctx;
use crate::state::AppState;

#[derive(Deserialize)]
struct UpdateBody {
    data: Option<Value>,
    password: Option<String>,
    email: Option<String>,
    phone: Option<String>,
}

pub(super) async fn update_user(State(state): State<AppState>, ctx: Ctx, raw_body: Bytes) -> Response {
    reply(run(&state, &ctx, &raw_body).await)
}

async fn run(state: &AppState, ctx: &Ctx, raw_body: &[u8]) -> Result<Value, Error> {
    let (client, token) = bearer(state, ctx).await?;
    let b: UpdateBody = body(raw_body)?;
    // A preview's `data` goes to `consents.preview_user_metadata`, which
    // does not exist yet: until it does, a preview changes nothing.
    if ctx.preview().is_some() {
        return Err(Error::new(StatusCode::FORBIDDEN, "not_in_preview", "Not available at a preview"));
    }
    if b.phone.as_deref().is_some_and(|p| !p.is_empty()) {
        return Err(Error::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "phone_provider_disabled",
            "Phone logins are disabled",
        ));
    }
    if b.password.is_some() || b.email.is_some() {
        return Err(Error::validation("Only data can be changed so far"));
    }
    let project = client.row.project_id;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    match store::gotrue_user(&mut conn, token.user_id, token.session_id, project).await? {
        Some(found) if found.banned => return Err(Error::banned_bearer()),
        Some(_) => {}
        None => return Err(Error::session_not_found()),
    }
    if let Some(data) = b.data {
        let Value::Object(changes) = data else {
            return Err(Error::validation("data must be an object"));
        };
        let current = store::lock_account_metadata(&mut conn, project, token.user_id, token.session_id)
            .await?
            .ok_or(Error::session_not_found())?;
        let merged = merge(current, changes);
        if !crate::enduser::token::user_metadata_fits(&merged) {
            conn.rollback().await?;
            return Err(Error::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_failed",
                "user_metadata would be larger than 16 KiB",
            ));
        }
        store::write_account_metadata(&mut conn, project, token.user_id, &merged).await?;
    }
    match store::gotrue_user(&mut conn, token.user_id, token.session_id, project).await? {
        Some(found) => Ok(found.user),
        None => Err(Error::session_not_found()),
    }
}

/// `data` merged into `user_metadata` at the top level; a key set to
/// `null` is removed.
fn merge(current: Value, changes: Map<String, Value>) -> Value {
    let mut merged = match current {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    for (key, value) in changes {
        if value.is_null() {
            merged.remove(&key);
        } else {
            merged.insert(key, value);
        }
    }
    Value::Object(merged)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn data_merges_at_the_top_level_and_null_removes() {
        let current = json!({ "a": 1, "b": { "x": 1 }, "c": 3 });
        let Value::Object(changes) = json!({ "b": { "y": 2 }, "c": null, "d": 4 }) else { unreachable!() };
        assert_eq!(merge(current, changes), json!({ "a": 1, "b": { "y": 2 }, "d": 4 }));
    }
}
