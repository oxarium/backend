//! `PUT /auth/v1/user` (`updateUser`, auth.md "`updateUser`").

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::signup::{Refused, refused_answer};
use super::{Error, answer, bearer, body};
use crate::crypto::random_array;
use crate::enduser::clients::Client;
use crate::enduser::limits::Guess;
use crate::enduser::not_me::{About, Button};
use crate::enduser::pages::Lang;
use crate::enduser::passkeys::Site;
use crate::enduser::profile::Metadata;
use crate::enduser::signin::{self, PasswordOutcome, Recheck};
use crate::enduser::store;
use crate::enduser::token::user_metadata_may_become;
use crate::enduser::web::Ctx;
use crate::enduser::{connect, mail, notices};
use crate::error::AppError;
use crate::mailer::Priority;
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
    /// PKCE for an address change's links (`@supabase/ssr` sends it).
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

pub(super) async fn update_user(
    State(state): State<AppState>,
    ctx: Ctx,
    RawQuery(raw): RawQuery,
    raw_body: Bytes,
) -> Response {
    run(&state, &ctx, raw.as_deref(), &raw_body).await.unwrap_or_else(refused_answer)
}

async fn run(state: &AppState, ctx: &Ctx, raw_query: Option<&str>, raw_body: &[u8]) -> Result<Response, Refused> {
    let (client, token) = bearer(state, ctx).await?;
    let b: UpdateBody = body(raw_body)?;
    // At a preview only `data` is written, to its own
    // `preview_user_metadata`; anything else refuses the whole call (auth.md
    // "At a preview's address").
    let preview = ctx.preview().is_some();
    let sent = |v: &Option<String>| v.as_deref().is_some_and(|v| !v.is_empty());
    if preview && (sent(&b.password) || sent(&b.email) || sent(&b.phone) || sent(&b.nonce) || sent(&b.current_password))
    {
        return Err(Error::not_in_preview().into());
    }
    if b.phone.as_deref().is_some_and(|p| !p.is_empty()) {
        let msg = "Phone logins are disabled";
        return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "phone_provider_disabled", msg).into());
    }
    let new_email = match b.email.as_deref().filter(|e| !e.is_empty()) {
        Some(asked) => Some(crate::enduser::web::email(asked).ok_or_else(|| {
            Refused::from(Error::new(
                StatusCode::BAD_REQUEST,
                "email_address_invalid",
                "Unable to validate email address: invalid format",
            ))
        })?),
        None => None,
    };
    let project = client.row.project_id;
    let password = b.password.filter(|p| !p.is_empty());
    // From here on `data` and the stored metadata are text: the call waits
    // for a hash, for mails and for connections, and parsed they may take a
    // hundred times as much memory.
    let changes = match b.data {
        Some(changes @ Value::Object(_)) => Some(changes.to_string()),
        Some(Value::Null) | None => None,
        Some(_) => return Err(Error::validation("data must be an object").into()),
    };
    let column = store::metadata_column(preview);
    let stored = changes.as_ref().map(|_| column);
    let session = (token.session_id, token.aal2);
    let mut look = read_look(state, ctx, project, token.user_id, session, stored).await?;
    // Its own address again changes nothing.
    let new_email = new_email.filter(|new| look.email.as_deref() != Some(new.as_str()));
    let changing = if password.is_some() || new_email.is_some() {
        store::Changing::WaysIn { aal2: token.aal2 }
    } else {
        store::Changing::Data
    };
    if changing != store::Changing::Data && !look.may_change {
        return Err(needs_step());
    }
    // Every refusal comes before the hash; the hash is made without a
    // connection held, and written with the rest in one transaction.
    let mut metadata = metadata_with(&look, changes.as_deref())?;
    // The guess of `current_password` is held until the password is written.
    let (hash, _guess) = match password {
        Some(password) => {
            let wanted = Wanted { password, current: b.current_password, nonce: b.nonce };
            let (hash, guess) = new_hash(state, ctx, &client, token.session_id, &look, wanted).await?;
            (Some(hash), guess)
        }
        None => (None, None),
    };
    // An address change only asks: two mails, written before the rest, so
    // a refusal for the mail limits writes nothing else.
    let mut asked_change = None;
    let mut keep = Vec::new();
    if let Some(new) = new_email {
        let redirect =
            super::redirect_of(ctx, &client, super::query(raw_query).get("redirect_to").map(String::as_str))?;
        let pkce = super::pkce_of(b.code_challenge.as_deref(), b.code_challenge_method.as_deref())?;
        let to = Target { redirect, pkce };
        keep = request_change(state, ctx, &client, (token.user_id, session), &look, &new, to).await?;
        asked_change = Some(new);
    }
    let guard = store::session_guard("$2::uuid", "$1::uuid", "$3::uuid", ("$6::jsonb", column), changing);
    let (held, sign_out) = (super::sign_out_held_sql(), super::sign_out_sql_if(&guard));
    let passkeys = hash.as_ref().and_then(|_| Site::project(&state.config, &client));
    // Another call may change the metadata between the read and the write:
    // then it is read and merged once more.
    for _ in 0..2 {
        let read = look.metadata.as_deref().map(RawValue::get);
        let others = hash.as_ref().map(|_| {
            let (sub, session) = (token.user_id, token.session_id);
            [
                statement(&held, crate::params![sub, project, None::<&str>]),
                statement(&sign_out, crate::params![sub, project, session, "others", None::<&str>, read]),
            ]
        });
        let update = store::AccountUpdate {
            project,
            sub: token.user_id,
            session: token.session_id,
            email: look.email.as_deref().unwrap_or_default(),
            client: client.id(),
            hash: hash.as_deref(),
            passkeys: passkeys.as_ref().map(|site| site.name.as_str()),
            read,
            metadata: metadata.as_deref(),
            preview,
            keep: &keep,
            changing,
        };
        let mut conn = connect(state, ctx.tenant.workspace_id).await?;
        match store::update_account(&mut conn, &update, others).await? {
            store::Updated::Done { user: found, ended, passkeys, since } => {
                drop(conn);
                ended.tell(state, ctx.tenant.workspace_id).await;
                if hash.is_some()
                    && let Some(email) = &look.email
                {
                    let (lang, app) = (ctx.lang(None), client.app());
                    let button = Button::of(state, ctx, lang, Some(app), About::PasswordChanged, since, email);
                    let (app, button) = (Some(app.name), button.as_ref());
                    notices::password_changed(state, &ctx.tenant, lang, email, passkeys, app, button);
                }
                let mut user = found.user();
                if let Some(new) = &asked_change {
                    user.new_email = Some(new);
                    user.email_change_sent_at = Some(time::OffsetDateTime::now_utc());
                }
                return Ok(answer(StatusCode::OK, &user));
            }
            store::Updated::Gone => return Err(Error::session_not_found().into()),
            store::Updated::NeedsStep => return Err(needs_step()),
            store::Updated::Changed => {
                drop(conn);
                look = read_look(state, ctx, project, token.user_id, session, stored).await?;
                metadata = metadata_with(&look, changes.as_deref())?;
            }
        }
    }
    let msg = "The user changed meanwhile; try again";
    Err(Error::new(StatusCode::CONFLICT, "conflict", msg).into())
}

/// Where an address change's links lead: the redirect, and the PKCE
/// challenge of the browser that asked, if any.
struct Target {
    redirect: String,
    pkce: Option<String>,
}

/// `updateUser({ email })` (auth.md "`updateUser`"): a code and a link to
/// the new address and, when the account has a confirmed one, to the
/// current address too; the change is made when both are confirmed. The
/// new address is not checked for conflicts now: every address gets the
/// same answer until it confirmed.
async fn request_change(
    state: &AppState,
    ctx: &Ctx,
    client: &Client,
    (sub, session): (Uuid, (Uuid, bool)),
    look: &store::PasswordChangeLook,
    new: &str,
    to: Target,
) -> Result<Vec<Uuid>, Refused> {
    let current = look.email.as_deref().filter(|_| look.confirmed);
    let (new_id, current_id) = {
        let mut conn = connect(state, ctx.tenant.workspace_id).await?;
        match store::request_email_change(&mut conn, client.row.project_id, sub, session, current, new).await? {
            Ok(ids) => ids,
            Err(store::Blocked::Gone) => return Err(Error::session_not_found().into()),
            Err(store::Blocked::NeedsStep) => return Err(needs_step()),
        }
    };
    let asked = std::iter::once(new_id).chain(current_id).collect();
    let mut mails = vec![(new, new_id)];
    if let (Some(current), Some(id)) = (current, current_id) {
        mails.push((current, id));
    }
    for (address, id) in mails {
        let flow = super::LinkFlow {
            c: client.id().to_owned(),
            r: to.redirect.clone(),
            e: super::env_of(ctx).as_str().to_owned(),
            // Both mails carry it; the half that completes the change opens
            // the session with `?code=` for the browser that asked.
            ch: to.pkce.clone(),
            n: false,
            p: ctx.preview(),
            s: None,
            t: Some("email_change".to_owned()),
            x: Some(id),
            a: false,
        };
        let request = signin::CodeRequest {
            code_id: Uuid::now_v7(),
            email: address,
            purpose: mail::Purpose::EmailChange,
            flow: &flow.encode(),
            // Not bound to a browser; no browser hash matches it.
            browser_hash: &crate::enduser::flow::token_hash(&crate::enduser::flow::new_token()?),
            // The new address has no account yet; it gets its code.
            allow_new: true,
            // An address change's link lives 24 h (auth.md "Mails and their limits").
            link_minutes: 24 * 60,
            project: Some(client.row.project_id),
            lang: ctx.lang(None),
            app: &client.branding.app_name,
            link_path: "/auth/v1/verify",
            note: None,
        };
        match signin::mail_code(state, ctx, &request).await {
            Ok(store::CodeWritten::Limited) => {
                let msg = "Email rate limit exceeded";
                return Err(Error::new(StatusCode::TOO_MANY_REQUESTS, "over_email_send_rate_limit", msg).into());
            }
            Ok(_) => {}
            Err(signin::CodeError::Mail) => return Err(Error::unavailable().into()),
            Err(signin::CodeError::App(err)) => return Err(err.into()),
        }
    }
    Ok(asked)
}

/// A new password or address of an account with a second step that the
/// session did not pass (`401`, as at GoTrue).
fn needs_step() -> Refused {
    let msg = "AAL2 session is required to update email or password when MFA is enabled.";
    Error::new(StatusCode::UNAUTHORIZED, "insufficient_aal", msg).into()
}

/// The account as the bearer call sees it, read once without a lock, with
/// the metadata of a column if one is named; `session_not_found` when the
/// session or account is gone, the ban's answer when banned. `session`:
/// the token's, and whether it says `aal2`.
async fn read_look(
    state: &AppState,
    ctx: &Ctx,
    project: Uuid,
    sub: Uuid,
    session: (Uuid, bool),
    metadata: Option<&'static str>,
) -> Result<store::PasswordChangeLook, Refused> {
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    match store::password_change_look(&mut conn, project, sub, session, metadata).await? {
        Some(look) if look.banned => Err(Error::banned_bearer().into()),
        Some(look) => Ok(look),
        None => Err(Error::session_not_found().into()),
    }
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

/// `updateUser({ password })` (auth.md "Changing a password"): every
/// check, then the hash of the account's own password, never compared with
/// the person's. No connection is held while hashing.
async fn new_hash(
    state: &AppState,
    ctx: &Ctx,
    client: &Client,
    session: Uuid,
    look: &store::PasswordChangeLook,
    wanted: Wanted,
) -> Result<(String, Option<Guess>), Refused> {
    let project = client.row.project_id;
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
    // the same function and limits on failures.
    let mut proven = look.recent;
    let mut guess = None;
    if let Some(current) = wanted.current.filter(|c| !c.is_empty()) {
        let way = store::PasswordWay::Api;
        match signin::check_password(state, ctx, &email, current, Recheck::Here, Some(project), way).await? {
            PasswordOutcome::Valid { guess: held, .. } => {
                guess = Some(held);
                proven = true;
            }
            PasswordOutcome::TooMany => return Err(Error::rate_limited().into()),
            PasswordOutcome::Wrong | PasswordOutcome::NotConfirmed | PasswordOutcome::Inactive => {
                let msg = "Current password required when setting new password.";
                return Err(Error::new(StatusCode::BAD_REQUEST, "current_password_mismatch", msg).into());
            }
        }
    }
    // The nonce of `reauthenticate`: only when it is needed, so a nonce is
    // not used up by a call that did not need it.
    if client.row.secure_password_change
        && !proven
        && let Some(nonce) = wanted.nonce.filter(|n| !n.is_empty())
    {
        let mut conn = connect(state, ctx.tenant.workspace_id).await?;
        proven = nonce_valid(&mut conn, ctx, &email, session, &nonce).await?;
    }
    if client.row.secure_password_change && !proven {
        let msg = "Password update requires reauthentication";
        return Err(Error::new(StatusCode::BAD_REQUEST, "reauthentication_needed", msg).into());
    }
    if state.passwords.verify_in(Some(project), wanted.password.clone(), look.hash.clone()).await?.valid {
        let msg = "New password should be different from the old password.";
        return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "same_password", msg).into());
    }
    Ok((state.passwords.hash(wanted.password).await?, guess))
}

/// The flow of a `reauthenticate` nonce: bound to the session that asked
/// for it. Not `gotrue|…`, so `verify` never takes it, and no page holds
/// its browser hash.
fn nonce_flow(session: Uuid) -> String {
    format!("gotrue-nonce|{session}")
}

/// Whether `nonce` is the live nonce of `session` for `email`: ten
/// minutes, five attempts, once.
async fn nonce_valid(
    conn: &mut crate::wsdb::Conn,
    ctx: &Ctx,
    email: &str,
    session: Uuid,
    nonce: &str,
) -> Result<bool, Refused> {
    let nonce = nonce.trim();
    if nonce.len() != 6 || !nonce.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let Some((id, stored)) = store::nonce_attempt(conn, email, &nonce_flow(session)).await? else { return Ok(false) };
    let expected = data_encoding::HEXLOWER.encode(&ctx.macs.code_hash(id, nonce));
    if !bool::from(expected.as_bytes().ct_eq(stored.as_bytes())) {
        return Ok(false);
    }
    Ok(store::consume_code(conn, id).await?)
}

/// `GET /auth/v1/reauthenticate` (auth.md "`updateUser`"): a six-digit
/// nonce to the account's address, for `updateUser({ password, nonce })`.
/// The mail limits count it as a sign-in mail.
pub(super) async fn reauthenticate(State(state): State<AppState>, ctx: Ctx) -> Response {
    match send_nonce(&state, &ctx).await {
        Ok(()) => answer(StatusCode::OK, &json!({})),
        Err(refused) => refused_answer(refused),
    }
}

async fn send_nonce(state: &AppState, ctx: &Ctx) -> Result<(), Refused> {
    let (client, token) = bearer(state, ctx).await?;
    if ctx.preview().is_some() {
        return Err(Error::not_in_preview().into());
    }
    let project = client.row.project_id;
    let look = read_look(state, ctx, project, token.user_id, (token.session_id, token.aal2), None).await?;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let Some(email) = look.email else {
        let msg = "Reauthentication requires the user to have an email or a phone number";
        return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", msg).into());
    };
    let Some(sender) = mail::sender(state, &ctx.tenant) else { return Err(Error::unavailable().into()) };
    let ws = ctx.tenant.workspace_id;
    if sender.instance && !state.enduser.limits.mail(ws) {
        crate::enduser::limit_tripped(state, ws, "mail");
        return Ok(());
    }
    // The plan's hourly quota of the instance's sender (platform::mail_quota).
    if sender.instance {
        crate::platform::mail_quota::take(state, ws).await?;
    }
    let code_id = Uuid::now_v7();
    let code = signin::six_digits()?;
    let hex = data_encoding::HEXLOWER;
    let flow = nonce_flow(token.session_id);
    let created = store::create_code(
        &mut conn,
        &store::NewCode {
            id: code_id,
            email: &email,
            purpose: "signin",
            code_hash: &hex.encode(&ctx.macs.code_hash(code_id, &code)),
            // No link and no browser: random hashes nobody holds.
            link_hash: &hex.encode(&random_array::<32>()?),
            browser_hash: &hex.encode(&random_array::<32>()?),
            flow: &flow,
            allow_new: true,
            link_minutes: store::CODE_MINUTES,
            project: Some(project),
        },
    )
    .await?;
    match created {
        store::CodeWritten::Live => {}
        store::CodeWritten::Used => return Ok(()),
        store::CodeWritten::Limited => {
            let msg = "Email rate limit exceeded";
            return Err(Error::new(StatusCode::TOO_MANY_REQUESTS, "over_email_send_rate_limit", msg).into());
        }
    }
    let app = &client.branding.app_name;
    let (subject, intro, valid) = match ctx.lang(None) {
        Lang::En => (
            format!("Your confirmation code for {app}"),
            "Use this code to confirm it is you before your password changes:",
            "The code is valid for 10 minutes. If you did not ask for it, someone may be signed in to your account: \
             change your password.",
        ),
        Lang::Id => (
            format!("Kode konfirmasi {app} Anda"),
            "Gunakan kode ini untuk konfirmasi bahwa ini Anda sebelum kata sandi Anda berubah:",
            "Kode berlaku 10 menit. Jika Anda tidak memintanya, mungkin ada orang lain yang masuk ke akun Anda: \
             ganti kata sandi Anda.",
        ),
    };
    let message = mail::plain_mail(&sender, &email, subject, &[intro, valid], Some(&code));
    state.mailer.send(message, Priority::Code).map_err(|_| AppError::database_unavailable())?;
    Ok(())
}

/// `DELETE /auth/v1/user/identities/{id}` (`unlinkIdentity`, auth.md
/// "Identities"): removes a way in of the account, never the person's.
/// The last way in (no password, no other identity) stays: `422
/// single_identity_not_deletable`; so does `email` while the account has
/// its address: `422 validation_failed`.
pub(super) async fn unlink_identity(State(state): State<AppState>, ctx: Ctx, Path(id): Path<String>) -> Response {
    match unlink(&state, &ctx, &id).await {
        Ok(()) => answer(StatusCode::OK, &json!({})),
        Err(refused) => refused_answer(refused),
    }
}

async fn unlink(state: &AppState, ctx: &Ctx, id: &str) -> Result<(), Refused> {
    let (client, token) = bearer(state, ctx).await?;
    if ctx.preview().is_some() {
        return Err(Error::not_in_preview().into());
    }
    if !client.row.manual_linking {
        return Err(Error::new(StatusCode::NOT_FOUND, "manual_linking_disabled", "Manual linking is disabled").into());
    }
    let project = client.row.project_id;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let found = match store::gotrue_user(&mut conn, token.user_id, token.session_id, project, false).await? {
        Some(found) if found.banned => return Err(Error::banned_bearer().into()),
        Some(found) => found,
        None => return Err(Error::session_not_found().into()),
    };
    let session = (token.session_id, token.aal2);
    let look = store::password_change_look(&mut conn, project, token.user_id, session, None)
        .await?
        .ok_or(Error::session_not_found())?;
    if !look.may_change {
        return Err(Error::linking_needs_step().into());
    }
    let identities = found.profile.identities();
    let not_found = || -> Refused {
        Error::new(StatusCode::UNPROCESSABLE_ENTITY, "identity_not_found", "Identity doesn't exist").into()
    };
    let wanted = Uuid::try_parse(id).map_err(|_| not_found())?;
    let Some(identity) = identities.iter().find(|identity| identity.identity_id == wanted) else {
        return Err(not_found());
    };
    if identities.len() <= 1 && look.hash.is_none() {
        let msg = "User must have at least 1 identity after unlinking";
        return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "single_identity_not_deletable", msg).into());
    }
    if identity.provider == "email" {
        let msg = "The email identity stays as long as the account has its email address";
        return Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", msg).into());
    }
    // One statement under the session's lock, which counts again what is
    // left: two calls at once cannot remove the last two ways in.
    match store::unlink_identity(&mut conn, project, token.user_id, session, wanted).await? {
        store::Unlinked::Removed => Ok(()),
        store::Unlinked::Missing => Err(not_found()),
        store::Unlinked::Last => {
            let msg = "User must have at least 1 identity after unlinking";
            Err(Error::new(StatusCode::UNPROCESSABLE_ENTITY, "single_identity_not_deletable", msg).into())
        }
        store::Unlinked::Blocked(store::Blocked::Gone) => Err(Error::session_not_found().into()),
        store::Unlinked::Blocked(store::Blocked::NeedsStep) => Err(Error::linking_needs_step().into()),
    }
}

/// What `changes` (`data`) make of the metadata that were read; refused
/// when an account may not store as much.
fn metadata_with(look: &store::PasswordChangeLook, changes: Option<&str>) -> Result<Option<String>, Refused> {
    let (Some(read), Some(changes)) = (&look.metadata, changes) else { return Ok(None) };
    let merged = merge(read.get(), changes).map_err(AppError::internal)?;
    // As `merge` writes them: the database's text has more blanks.
    let stored = || merge(read.get(), "{}").map_or(0, |stored| stored.len());
    if user_metadata_may_become(merged.len(), stored) { Ok(Some(merged)) } else { Err(too_large()) }
}

/// `changes` merged into `current` at the top level; a key set to `null` is
/// removed. All three are the text of a JSON object, and a value that no
/// change names stays as it is written.
fn merge(current: &str, changes: &str) -> serde_json::Result<String> {
    let mut merged: Metadata = serde_json::from_str(current).unwrap_or_default();
    for (key, value) in serde_json::from_str::<Metadata>(changes)? {
        if value.is_null() {
            merged.remove(&key);
        } else {
            merged.insert(key, value);
        }
    }
    serde_json::to_string(&merged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enduser::token::USER_METADATA_MAX_BYTES;

    #[test]
    fn data_merges_at_the_top_level_and_null_removes() {
        let current = r#"{"a": [1.50, 12345678901234567890123], "b": {"x": 1}, "c": 3}"#;
        let merged = merge(current, r#"{"b":{"y":2},"c":null,"d":4,"e":null}"#).unwrap();
        assert_eq!(merged, r#"{"a":[1.50,12345678901234567890123],"b":{"y":2},"d":4}"#);
        // A preview's own column may hold anything: what is no object counts as an empty one.
        assert_eq!(merge("[1]", r#"{"d":4}"#).unwrap(), r#"{"d":4}"#);
    }

    #[test]
    fn metadata_have_their_limit() {
        let look = |metadata: &str| store::PasswordChangeLook {
            banned: false,
            metadata: Some(RawValue::from_string(metadata.to_owned()).unwrap()),
            holder: Uuid::nil(),
            email: None,
            hash: None,
            recent: false,
            confirmed: false,
            may_change: true,
        };
        let long = format!(r#"{{"a":"{}"}}"#, "x".repeat(USER_METADATA_MAX_BYTES - 8));
        let most = metadata_with(&look(r#"{ "a" : 1 }"#), Some(&long)).ok().flatten();
        assert_eq!(most.as_deref(), Some(long.as_str()));
        assert!(metadata_with(&look(r#"{"b": 1}"#), Some(&long)).is_err());
        // More than that came with an import: it may shrink, stay as long, and not grow, by no blank either.
        let more = look(&format!(r#"{{"a": "{}", "b": 1}}"#, "x".repeat(USER_METADATA_MAX_BYTES)));
        for (changes, goes) in [("{}", true), (r#"{"b":2}"#, true), (r#"{"b":null}"#, true), (r#"{"b":10}"#, false)] {
            assert_eq!(metadata_with(&more, Some(changes)).is_ok(), goes, "{changes}");
        }
        assert!(metadata_with(&look("{}"), None).is_ok_and(|metadata| metadata.is_none()));
    }
}
