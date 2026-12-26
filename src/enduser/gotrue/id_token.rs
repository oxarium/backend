//! `POST /auth/v1/token?grant_type=id_token` (auth.md "Phase A provider
//! calls (A6)", `signInWithIdToken`): an ID token that an app got from the
//! provider itself (native Google and Apple sign-in), and with
//! `link_identity` and the user's token, `linkIdentity({ token })`.
//!
//! The signature and the claims are checked before anything is read from a
//! database or counts for a workspace. Who signs in is decided by the
//! callback's function; where the callback shows the code page this call,
//! which has no page, answers `provider_email_needs_verification`.

use axum::http::StatusCode;
use data_encoding::HEXLOWER;
use serde::Deserialize;
use serde_json::Value;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

use super::{Error, Proof, env_of, signed_in, signup_open};
use crate::crypto::sha256;
use crate::enduser::connect;
use crate::enduser::provider::{self, Configured, oidc};
use crate::enduser::store::{self, Way};
use crate::enduser::web::Ctx;
use crate::state::AppState;

#[derive(Deserialize)]
pub(super) struct IdTokenBody {
    provider: Option<String>,
    id_token: Option<String>,
    access_token: Option<String>,
    nonce: Option<String>,
    #[serde(default)]
    link_identity: bool,
    // `client_id` and `issuer` choose nothing: `provider` names the record.
}

fn invalid_nonce(msg: &'static str) -> Error {
    Error::new(StatusCode::BAD_REQUEST, "invalid_nonce", msg)
}

fn needs_proof() -> Error {
    let msg = "Sign in to the account first, then link this login to it";
    Error::new(StatusCode::UNPROCESSABLE_ENTITY, "provider_email_needs_verification", msg)
}

/// The token's `nonce` claim against the one sent: the hex SHA-256 of the
/// one sent, never that one itself, or the holder of a stolen token would
/// read the claim out of it and send it. `Ok(true)`: neither has one, and
/// the record allows it, so the token works once.
fn nonce_of(claims: &Value, sent: Option<&str>, without_nonce: bool) -> Result<bool, Error> {
    let claim = claims.get("nonce").and_then(Value::as_str).filter(|n| !n.is_empty());
    match (claim, sent.filter(|n| !n.is_empty())) {
        (Some(claim), Some(sent)) => {
            let hashed = HEXLOWER.encode(&sha256(sent.as_bytes()));
            if hashed.len() == claim.len() && bool::from(hashed.as_bytes().ct_eq(claim.as_bytes())) {
                Ok(false)
            } else {
                Err(invalid_nonce("Nonces mismatch"))
            }
        }
        (None, None) if without_nonce => Ok(true),
        (None, None) => Err(invalid_nonce("A nonce is required for this provider")),
        _ => Err(invalid_nonce("Passed nonce and nonce in id_token should either both exist or not.")),
    }
}

pub(super) async fn grant(state: &AppState, ctx: &Ctx, b: IdTokenBody) -> Result<Value, Error> {
    // As GoTrue: a name it does not know is `validation_failed`, a provider
    // that is off `provider_disabled`.
    let key = b.provider.as_deref().and_then(crate::enduser::providers::from_gotrue);
    let key = key.ok_or(Error::validation("Unsupported provider: provider is not enabled"))?;
    let unsupported = || Error::new(StatusCode::BAD_REQUEST, "provider_disabled", "Provider is not enabled");
    let configured = Configured::of(&ctx.tenant, &key).ok_or_else(unsupported)?;
    if !matches!(configured.record.kind, crate::enduser::providers::Kind::Oidc) {
        return Err(Error::validation("Only OpenID Connect providers take an id_token"));
    }
    let token = b.id_token.as_deref().filter(|t| !t.is_empty()).ok_or(Error::invalid_credentials())?;
    let app = ctx.tenant.provider_apps.iter().find(|a| a.key == key);
    let extra: &[String] = app.map_or(&[], |a| a.extra_client_ids.as_slice());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    // Signature and claims first: nothing is read or counted before.
    let (claims, person) = match configured.app_id_token(state, token, extra, now).await {
        Ok(found) => found,
        Err(provider::Error::Rejected(why)) => {
            tracing::info!(workspace = %ctx.tenant.workspace_id, provider = %key, %why, "id_token refused");
            state.enduser.limits.token_failed(ctx.ip);
            return Err(Error::invalid_credentials());
        }
        Err(provider::Error::Unavailable(why)) => {
            tracing::warn!(workspace = %ctx.tenant.workspace_id, provider = %key, %why, "id_token provider");
            let msg = "The provider could not be reached";
            return Err(Error::new(StatusCode::INTERNAL_SERVER_ERROR, "unexpected_failure", msg));
        }
    };
    let once = match nonce_of(&claims, b.nonce.as_deref(), app.is_some_and(|a| a.id_token_without_nonce)) {
        Ok(once) => once,
        Err(err) => {
            state.enduser.limits.token_failed(ctx.ip);
            return Err(err);
        }
    };
    // `access_token` is used for nothing but this, and kept nowhere. A token
    // without `at_hash` says nothing about it: then it is ignored, as at
    // GoTrue (Google's on Android has none).
    if let Some(access) = b.access_token.as_deref().filter(|a| !a.is_empty())
        && claims.get("at_hash").is_some()
        && !oidc::at_hash_fits(token, &claims, access)
    {
        state.enduser.limits.token_failed(ctx.ip);
        return Err(Error::invalid_credentials());
    }
    // The claims are the provider's, as many as it likes: nothing below waits with them.
    let exp = claims.get("exp").and_then(Value::as_i64).unwrap_or(0);
    drop(claims);
    if b.link_identity {
        return link(state, ctx, &configured, &person, (token, exp, once)).await;
    }
    let client = super::client(state, ctx).await?;
    if super::oauth::provider_on(&ctx.tenant, &client, &key).is_none() {
        return Err(unsupported());
    }
    let project = client.row.project_id;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    if once && !spend(&mut conn, project, token, exp).await? {
        state.enduser.limits.token_failed(ctx.ip);
        return Err(Error::invalid_credentials());
    }
    let place = (project, signup_open(ctx, &client), ctx.preview().is_some());
    let user = match crate::enduser::signin::provider::app_without_page(&mut conn, &ctx.macs, &person, place).await? {
        Ok(user) => user,
        Err("user_banned") => return Err(Error::banned()),
        Err("signup_disabled") => {
            let msg = "Signups not allowed for this instance";
            return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "signup_disabled", msg));
        }
        Err(_) => return Err(needs_proof()),
    };
    let proof = Proof::of(&user, Way::oauth(&person.key));
    signed_in(state, ctx, &mut conn, &client, proof, env_of(ctx)).await
}

/// A token without nonce works once: its hash is kept until it expires,
/// in a unique row, so two calls at the same moment cannot both pass.
async fn spend(conn: &mut crate::wsdb::Conn, project: uuid::Uuid, token: &str, exp: i64) -> Result<bool, Error> {
    Ok(store::spend_id_token(conn, project, &spent_hash(token), exp + oidc::SKEW_S).await?)
}

/// What a spent token is known by: its signed part (`header.payload`), not
/// the whole string. A signature can have more than one valid form (ES256's
/// (r, s) and (r, n - s)), so the holder of a spent token could otherwise
/// make another string of it.
fn spent_hash(token: &str) -> String {
    let signed = token.rsplit_once('.').map_or(token, |(signed, _)| signed);
    HEXLOWER.encode(&sha256(format!("id_token:{signed}").as_bytes()))
}

/// `linkIdentity({ token })`: the user's token names the account and its
/// session, the ID token the login; the rules of `linkIdentity` hold
/// (manual linking, not at a preview, an anonymous account takes the
/// address, `way_added`), and the answer is a new session of the account.
async fn link(
    state: &AppState,
    ctx: &Ctx,
    configured: &Configured,
    person: &provider::Person,
    (token, exp, once): (&str, i64, bool),
) -> Result<Value, Error> {
    let (client, bearer) = super::bearer(state, ctx).await?;
    if ctx.preview().is_some() {
        return Err(Error::not_in_preview());
    }
    if !client.row.manual_linking {
        return Err(Error::new(StatusCode::NOT_FOUND, "manual_linking_disabled", "Manual linking is disabled"));
    }
    if super::oauth::provider_on(&ctx.tenant, &client, &configured.record.key).is_none() {
        return Err(Error::new(StatusCode::BAD_REQUEST, "provider_disabled", "Provider is not enabled"));
    }
    let project = client.row.project_id;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    if once && !spend(&mut conn, project, token, exp).await? {
        state.enduser.limits.token_failed(ctx.ip);
        return Err(Error::invalid_credentials());
    }
    let mut l = store::LinkIdentity {
        project,
        user: bearer.user_id,
        session: bearer.session_id,
        aal2: bearer.aal2,
        provider: &person.key,
        issuer: person.issuer.as_deref(),
        subject: &person.subject,
        email: person.email.as_deref(),
        address: person.email.as_deref().filter(|_| person.email_verified),
        owned: person.authoritative,
    };
    let msg = "Identity is already linked to another user";
    let taken = || Error::new(StatusCode::UNPROCESSABLE_ENTITY, "identity_already_exists", msg);
    let email_exists =
        || Error::new(StatusCode::UNPROCESSABLE_ENTITY, "email_exists", "Email address already exists in the system");
    match store::link_identity(&mut conn, &l, false).await? {
        store::Linking::Free { anonymous: true, .. } if l.address.is_none() => return Err(needs_proof()),
        store::Linking::Free { anonymous: true, address_taken: true, .. } => return Err(email_exists()),
        store::Linking::Free { anonymous, .. } => {
            if !anonymous {
                l.address = None;
            }
        }
        store::Linking::Taken => return Err(taken()),
        store::Linking::AddressTaken => return Err(email_exists()),
        store::Linking::NeedsStep => return Err(Error::linking_needs_step()),
        store::Linking::Gone | store::Linking::Linked { .. } => return Err(Error::session_not_found()),
    }
    let user = match store::link_identity(&mut conn, &l, true).await? {
        store::Linking::Linked { user, tell } => {
            if tell && !user.email.is_empty() {
                let (lang, app, name) = (ctx.lang(None), &client.branding.app_name, &configured.record.name);
                crate::enduser::notices::way_added(state, &ctx.tenant, lang, &user.email, app, name);
            }
            user
        }
        store::Linking::Taken => return Err(taken()),
        store::Linking::AddressTaken => return Err(email_exists()),
        store::Linking::NeedsStep => return Err(Error::linking_needs_step()),
        _ => return Err(Error::session_not_found()),
    };
    // A guest account that took the address: as it is now (whatever anybody
    // held of it ended in the write).
    let user = match l.address {
        Some(_) => store::user_now(&mut conn, user.id, project).await?.ok_or_else(Error::session_not_found)?,
        None => user,
    };
    let proof = Proof { step_of: Some(bearer.session_id), ..Proof::of(&user, Way::oauth(&person.key)) };
    signed_in(state, ctx, &mut conn, &client, proof, env_of(ctx)).await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_nonce_is_the_hash_of_the_one_sent_or_that_one() {
        let hashed = HEXLOWER.encode(&sha256(b"raw-nonce"));
        assert_eq!(nonce_of(&json!({ "nonce": hashed }), Some("raw-nonce"), false).ok(), Some(false));
        assert!(
            nonce_of(&json!({ "nonce": "raw-nonce" }), Some("raw-nonce"), false).is_err(),
            "never the claim itself"
        );
        assert!(nonce_of(&json!({ "nonce": "other" }), Some("raw-nonce"), false).is_err());
        assert!(nonce_of(&json!({ "nonce": "raw-nonce" }), None, true).is_err(), "one side only");
        assert!(nonce_of(&json!({}), Some("raw-nonce"), true).is_err(), "one side only");
        assert!(nonce_of(&json!({}), None, false).is_err(), "neither, and the record wants one");
        assert_eq!(nonce_of(&json!({}), None, true).ok(), Some(true), "neither: works once");
    }

    #[test]
    fn a_spent_token_is_known_by_its_signed_part_whatever_form_its_signature_has() {
        assert_eq!(spent_hash("header.payload.signature-one"), spent_hash("header.payload.signature-two"));
        assert_ne!(spent_hash("header.payload.sig"), spent_hash("header.other.sig"));
    }
}
