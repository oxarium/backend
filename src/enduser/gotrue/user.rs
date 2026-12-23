//! `PUT /auth/v1/user` (`updateUser`, auth.md "`updateUser`").

use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::signup::{Refused, refused_answer};
use super::{Error, answer, bearer, body, sign_out_sql};
use crate::enduser::clients::Client;
use crate::enduser::connect;
use crate::enduser::signin::{self, PasswordOutcome, Recheck};
use crate::enduser::store;
use crate::enduser::web::Ctx;
use crate::state::AppState;
use crate::wsdb::statement;

#[derive(Deserialize)]
struct UpdateBody {
    data: Option<Value>,
    password: Option<String>,
    current_password: Option<String>,
    nonce: Option<String>,
    email: Option<String>,
    phone: Option<String>,
}

pub(super) async fn update_user(State(state): State<AppState>, ctx: Ctx, raw_body: Bytes) -> Response {
    match run(&state, &ctx, &raw_body).await {
        Ok(user) => answer(StatusCode::OK, &user),
        Err(refused) => refused_answer(refused),
    }
}

async fn run(state: &AppState, ctx: &Ctx, raw_body: &[u8]) -> Result<Value, Refused> {
    let (client, token) = bearer(state, ctx).await?;
    let b: UpdateBody = body(raw_body)?;
    // A preview's `data` goes to `consents.preview_user_metadata`, which
    // does not exist yet: until it does, a preview changes nothing.
    if ctx.preview().is_some() {
        return Err(Error::new(StatusCode::FORBIDDEN, "not_in_preview", "Not available at a preview").into());
    }
    if b.phone.as_deref().is_some_and(|p| !p.is_empty()) {
        let msg = "Phone logins are disabled";
        return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "phone_provider_disabled", msg).into());
    }
    if b.email.as_deref().is_some_and(|e| !e.is_empty()) {
        return Err(Error::validation("Changing the email address is not available yet").into());
    }
    let project = client.row.project_id;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    match store::gotrue_user(&mut conn, token.user_id, token.session_id, project).await? {
        Some(found) if found.banned => return Err(Error::banned_bearer().into()),
        Some(_) => {}
        None => return Err(Error::session_not_found().into()),
    }
    let password = b.password.filter(|p| !p.is_empty());
    // Checked before anything is written: an error writes nothing.
    let metadata = match b.data {
        Some(Value::Object(changes)) => Some(changes),
        Some(Value::Null) | None => None,
        Some(_) => return Err(Error::validation("data must be an object").into()),
    };
    // Too much `data` is refused before a password is written: the
    // password and `data` are two writes, and every refusal comes first.
    if let Some(changes) = &metadata {
        let fits = data_fits(&mut conn, project, token.user_id, token.session_id, changes).await?;
        conn.rollback().await?;
        if !fits {
            return Err(too_large());
        }
    }
    if let Some(password) = password {
        drop(conn);
        let wanted = Wanted { password, current: b.current_password, nonce: b.nonce };
        change_password(state, ctx, &client, token.user_id, token.session_id, wanted).await?;
        conn = connect(state, ctx.tenant.workspace_id).await?;
    }
    if let Some(changes) = metadata {
        let current = store::lock_account_metadata(&mut conn, project, token.user_id, token.session_id)
            .await?
            .ok_or(Error::session_not_found())?;
        let merged = merge(current, changes);
        // Another call may have added to it meanwhile.
        if !crate::enduser::token::user_metadata_fits(&merged) {
            conn.rollback().await?;
            return Err(too_large());
        }
        store::write_account_metadata(&mut conn, project, token.user_id, &merged).await?;
    }
    match store::gotrue_user(&mut conn, token.user_id, token.session_id, project).await? {
        Some(found) => Ok(found.user),
        None => Err(Error::session_not_found().into()),
    }
}

/// Whether `changes` merged into the account's `user_metadata` fit. Opens
/// a transaction block that the caller rolls back; an error leaves none
/// open.
async fn data_fits(
    conn: &mut crate::wsdb::Conn,
    project: Uuid,
    sub: Uuid,
    session: Uuid,
    changes: &Map<String, Value>,
) -> Result<bool, Refused> {
    let current = store::lock_account_metadata(conn, project, sub, session).await?;
    let Some(current) = current else { return Err(Error::session_not_found().into()) };
    Ok(crate::enduser::token::user_metadata_fits(&merge(current, changes.clone())))
}

fn too_large() -> Refused {
    let msg = "user_metadata would be larger than 16 KiB";
    Error::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", msg).into()
}

/// What `updateUser({ password })` was sent.
struct Wanted {
    password: String,
    current: Option<String>,
    nonce: Option<String>,
}

/// `updateUser({ password })` (auth.md "Changing a password"): the
/// account's own password, never compared with the person's. No connection
/// is held while hashing.
async fn change_password(
    state: &AppState,
    ctx: &Ctx,
    client: &Client,
    sub: Uuid,
    session: Uuid,
    wanted: Wanted,
) -> Result<(), Refused> {
    let project = client.row.project_id;
    let look = {
        let mut conn = connect(state, ctx.tenant.workspace_id).await?;
        store::password_change_look(&mut conn, project, sub, session).await?.ok_or(Error::session_not_found())?
    };
    let Some(email) = look.email.clone() else {
        let msg = "Updating password of an anonymous user without an email is not allowed";
        return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", msg).into());
    };
    let min = usize::try_from(client.row.password_min_length).unwrap_or(signin::PASSWORD_MIN);
    let reasons = signin::weak_reasons(&wanted.password, &email, min);
    if !reasons.is_empty() {
        return Err(Refused::Weak(reasons, min));
    }
    // `current_password`, when sent, is checked as a sign-in checks it:
    // the same function and limits on failures. The guess is held until the
    // password is written.
    let mut proven = look.recent;
    let mut _guess = None;
    if let Some(current) = wanted.current.filter(|c| !c.is_empty()) {
        let way = store::PasswordWay::Api;
        match signin::check_password(state, ctx, &email, current, Recheck::Here, Some(project), way).await? {
            PasswordOutcome::Valid { guess, .. } => {
                _guess = Some(guess);
                proven = true;
            }
            PasswordOutcome::TooMany => return Err(Error::rate_limited().into()),
            PasswordOutcome::Wrong | PasswordOutcome::NotConfirmed | PasswordOutcome::Inactive => {
                let msg = "Current password required when setting new password.";
                return Err(Error::new(StatusCode::BAD_REQUEST, "current_password_mismatch", msg).into());
            }
        }
    }
    // The nonce of `reauthenticate` is not served yet: it proves nothing.
    let _ = wanted.nonce;
    if client.row.secure_password_change && !proven {
        let msg = "Password update requires reauthentication";
        return Err(Error::new(StatusCode::BAD_REQUEST, "reauthentication_needed", msg).into());
    }
    if state.passwords.verify(wanted.password.clone(), look.hash.clone()).await?.valid {
        let msg = "New password should be different from the old password.";
        return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "same_password", msg).into());
    }
    let hash = state.passwords.hash(wanted.password).await?;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let sign_out = sign_out_sql();
    let others = statement(&sign_out, crate::params![sub, project, session, "others", None::<String>]);
    store::set_account_password(&mut conn, project, look.holder, &email, &hash, others).await?;
    crate::enduser::notices::password_changed(state, &ctx.tenant, ctx.lang(None), &email);
    Ok(())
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
