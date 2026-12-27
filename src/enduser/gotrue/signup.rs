//! `POST /auth/v1/signup` (`signUp`, auth.md "Phase A client calls (A4)",
//! "Sign-up"; docs/auth-parity.md "Case / Result").
//!
//! One function builds the answer, from the request and an id, and reads
//! nothing for it: an address that has an account here, a sign-up that
//! waits, a person only, or nobody, all get the same fields. Only the
//! account this call creates has its real id in it (rule 6).

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use super::{
    Error, LinkFlow, SCOPE, answer, body, client, env_of, methods, pkce_of, query, redirect_of, signed_in, signup_open,
};
use crate::domain::EnvironmentKind;
use crate::enduser::clients::Client;
use crate::enduser::connect;
use crate::enduser::flow::{new_token, token_hash};
use crate::enduser::mail::Purpose;
use crate::enduser::session::Proof;
use crate::enduser::signin::{self, CodeError, CodeRequest};
use crate::enduser::store::{self, NewAccount, NewSignup, User};
use crate::enduser::web::{self, Ctx};
use crate::state::AppState;

#[derive(Deserialize)]
struct SignupBody {
    email: Option<String>,
    password: Option<String>,
    #[serde(default)]
    data: Option<Value>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

/// Why a sign-up is refused.
pub(super) enum Refused {
    Gotrue(Error),
    /// `422 weak_password` with its reasons.
    Weak(Vec<&'static str>, usize),
}

impl From<Error> for Refused {
    fn from(err: Error) -> Self {
        Self::Gotrue(err)
    }
}

impl From<crate::wsdb::DbError> for Refused {
    fn from(err: crate::wsdb::DbError) -> Self {
        Self::Gotrue(err.into())
    }
}

impl From<crate::error::AppError> for Refused {
    fn from(err: crate::error::AppError) -> Self {
        Self::Gotrue(err.into())
    }
}

pub(super) async fn signup(
    State(state): State<AppState>,
    ctx: Ctx,
    RawQuery(raw): RawQuery,
    raw_body: Bytes,
) -> Response {
    match run(&state, &ctx, raw.as_deref(), &raw_body).await {
        Ok(body) => answer(StatusCode::OK, &body),
        Err(refused) => refused_answer(refused),
    }
}

/// The answer of a refused call; `422 weak_password` with its reasons.
pub(super) fn refused_answer(refused: Refused) -> Response {
    match refused {
        Refused::Gotrue(err) => err.into_response(),
        Refused::Weak(reasons, min) => {
            let msg = format!("Password should be at least {min} characters, common and guessable ones are refused.");
            let extra = json!({ "weak_password": { "reasons": reasons } });
            super::error_answer(StatusCode::UNPROCESSABLE_ENTITY, "weak_password", msg, Some(extra))
        }
    }
}

fn refuse(code: &'static str, msg: &'static str) -> Refused {
    Refused::Gotrue(Error::new(StatusCode::UNPROCESSABLE_ENTITY, code, msg))
}

async fn run(state: &AppState, ctx: &Ctx, raw: Option<&str>, raw_body: &[u8]) -> Result<Value, Refused> {
    let client = client(state, ctx).await?;
    let b: SignupBody = body(raw_body)?;
    let metadata = match b.data {
        None | Some(Value::Null) => json!({}),
        Some(Value::Object(map)) => Value::Object(map),
        Some(_) => return Err(Error::validation("data must be an object").into()),
    };
    if !crate::enduser::token::user_metadata_fits(&metadata) {
        // `422 validation_failed`, as `updateUser` past the same limit.
        return Err(
            Error::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed", "data is larger than 16 KiB").into()
        );
    }
    let Some(raw_email) = b.email.as_deref().filter(|e| !e.is_empty()) else {
        if b.password.as_deref().is_some_and(|p| !p.is_empty()) {
            return Err(Error::validation("To sign up, please provide your email").into());
        }
        return anonymous(state, ctx, &client, &metadata).await;
    };
    if !methods(state, ctx, &client).password {
        return Err(refuse("email_provider_disabled", "Email signups are disabled"));
    }
    let email = web::email(raw_email)
        .ok_or_else(|| refuse("email_address_invalid", "Unable to validate email address: invalid format"))?;
    let password = b.password.filter(|p| !p.is_empty()).ok_or(Error::validation("Signup requires a valid password"))?;
    let min = usize::try_from(client.row.password_min_length).unwrap_or(signin::PASSWORD_MIN);
    let reasons = signin::weak_reasons(&password, &email, min);
    if !reasons.is_empty() {
        return Err(Refused::Weak(reasons, min));
    }
    if !signup_open(ctx, &client) {
        return Err(refuse("signup_disabled", "Signups not allowed for this instance"));
    }
    if state.enduser.limits.signups.check(&ctx.ip).is_err() {
        crate::enduser::limit_tripped(state, ctx.tenant.workspace_id, "signups");
        return Err(Error::rate_limited().into());
    }
    let redirect = redirect_of(ctx, &client, query(raw).get("redirect_to").map(String::as_str))?;
    let pkce = pkce_of(b.code_challenge.as_deref(), b.code_challenge_method.as_deref())?;
    let project = client.row.project_id;
    let confirm = client.row.confirm_email;
    // One round trip: the mail limits (read first, the same for every
    // address) and what the address has here. No connection is held while
    // the hashes wait for their slots; the writes settle races themselves.
    let look = {
        let mut conn = connect(state, ctx.tenant.workspace_id).await?;
        store::signup_look(&mut conn, project, &email).await?
    };
    if confirm && look.too_soon {
        return Err(too_soon());
    }
    // One hash and one check in every case: the time does not tell what the
    // address has. The check is against the newest waiting password, else a
    // dummy.
    let hash = state.passwords.hash(password.clone()).await?;
    let waiting_hash = match &look.waiting {
        Some(waiting) => waiting.hash.clone(),
        None => look.newest_hash.clone(),
    };
    let same = state.passwords.verify_in(Some(project), password, waiting_hash).await?.valid;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let preview = env_of(ctx) == EnvironmentKind::Preview;
    // A sign-up that waits keeps its `data` in its challenge: the account
    // takes it only when the sign-up is confirmed (and not contested).
    let nothing = json!({});
    let mut account = NewAccount {
        project,
        email: Some(&email),
        metadata: &nothing,
        password_hash: None,
        scopes: SCOPE,
        preview,
        outside: None,
        key: None,
    };

    if !confirm {
        // Confirmations off: a session at once, for an address nobody
        // confirmed; a known address is GoTrue's `user_already_exists`.
        if look.account {
            return Err(refuse("user_already_exists", "User already registered"));
        }
        account.password_hash = Some(&hash);
        account.metadata = &metadata;
        let made = store::create_account(&mut conn, &ctx.macs, &account)
            .await?
            .ok_or_else(|| refuse("user_already_exists", "User already registered"))?;
        if made.banned {
            return Err(Error::banned().into());
        }
        let holder = holder_user(made.holder, &email);
        let proof = Proof::of(&holder, "pwd");
        return Ok(signed_in(state, ctx, &mut conn, &client, proof, env_of(ctx)).await?);
    }

    let flow = |challenge: Option<Uuid>| LinkFlow {
        c: client.id().to_owned(),
        r: redirect.clone(),
        e: env_of(ctx).as_str().to_owned(),
        ch: pkce.clone(),
        n: false,
        p: ctx.preview(),
        s: challenge,
        t: None,
        x: None,
        a: false,
    };
    let mut id = Uuid::now_v7();
    // The challenge that the mail confirms; none: the mail holds a sign-in.
    let challenge = if look.person && pkce.is_none() {
        // Without PKCE nothing could tell the person from a stranger as the
        // mail comes back: the mail holds a sign-in for the person instead.
        // The password waits without an account, so that trying it answers
        // as for a new address (auth.md "Sign-up").
        store::park_signup(&mut conn, project, &email, &hash).await?;
        None
    } else if let Some(waiting) = &look.waiting {
        if same {
            // The same party: its newest browser is the one that counts.
            store::set_signup_pkce(&mut conn, waiting.id, pkce.as_deref()).await?;
            Some(waiting.id)
        } else {
            // Another password: two parties may be signing up. Each waits in
            // its own challenge; a confirmation outside starts neither.
            let challenge = Uuid::now_v7();
            let signup = NewSignup {
                id: challenge,
                project,
                holder: waiting.holder,
                email: &email,
                password_hash: &hash,
                pkce: pkce.as_deref(),
                metadata: &metadata,
            };
            store::create_signup(&mut conn, &signup, true).await?;
            Some(challenge)
        }
    } else if look.account {
        // An account here: nothing changes; the mail offers a sign-in. The
        // password waits without an account, as above.
        store::park_signup(&mut conn, project, &email, &hash).await?;
        None
    } else if let Some(made) = store::create_account(&mut conn, &ctx.macs, &account).await? {
        let challenge = Uuid::now_v7();
        let signup = NewSignup {
            id: challenge,
            project,
            holder: made.holder,
            email: &email,
            password_hash: &hash,
            pkce: pkce.as_deref(),
            metadata: &metadata,
        };
        store::create_signup(&mut conn, &signup, false).await?;
        id = made.id;
        Some(challenge)
    } else {
        // Made in the meantime by another call: as for a known address.
        store::park_signup(&mut conn, project, &email, &hash).await?;
        None
    };
    // The mail writes its code over a connection of its own. With this one still held, as many sign-ups at once as
    // there are for the workspace would all wait for one more, and all be refused.
    drop(conn);
    let purpose = if challenge.is_some() { Purpose::SignUp } else { Purpose::SignIn };
    mail(state, ctx, &client, &email, flow(challenge), purpose).await?;
    Ok(user_answer(id, &email, &metadata))
}

#[derive(Deserialize)]
struct ResendBody {
    #[serde(rename = "type")]
    kind: Option<String>,
    email: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

/// `POST /auth/v1/resend?redirect_to=` (`resend`): a new code and link for
/// the sign-up that waits for the address, with its password and
/// metadata; `{}` whether one waits or not. `email_change` waits for
/// `updateUser({ email })` and sends nothing yet.
pub(super) async fn resend(
    State(state): State<AppState>,
    ctx: Ctx,
    RawQuery(raw): RawQuery,
    raw_body: Bytes,
) -> Response {
    match resend_run(&state, &ctx, raw.as_deref(), &raw_body).await {
        Ok(()) => answer(StatusCode::OK, &json!({})),
        Err(Refused::Gotrue(err)) => err.into_response(),
        Err(Refused::Weak(..)) => Error::validation("Unable to resend").into_response(),
    }
}

async fn resend_run(state: &AppState, ctx: &Ctx, raw: Option<&str>, raw_body: &[u8]) -> Result<(), Refused> {
    let client = client(state, ctx).await?;
    let b: ResendBody = body(raw_body)?;
    let kind = b.kind.as_deref().unwrap_or("");
    if !matches!(kind, "signup" | "email_change") {
        return Err(Error::validation("Missing one of these types: signup, email_change").into());
    }
    if kind == "email_change" && ctx.preview().is_some() {
        return Err(Error::new(StatusCode::FORBIDDEN, "not_in_preview", "Not available at a preview").into());
    }
    let email = b
        .email
        .as_deref()
        .and_then(web::email)
        .ok_or_else(|| refuse("email_address_invalid", "Unable to validate email address: invalid format"))?;
    let redirect = redirect_of(ctx, &client, query(raw).get("redirect_to").map(String::as_str))?;
    let pkce = pkce_of(b.code_challenge.as_deref(), b.code_challenge_method.as_deref())?;
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    // Counted before anything is looked up: the same for every address.
    let limit = if kind == "email_change" { "email_change" } else { "signin" };
    if store::mail_too_soon(&mut conn, &email, limit).await? {
        return Err(too_soon());
    }
    if kind == "email_change" {
        // Every half that still waits, each to its own address; the same
        // answer when none waits.
        let halves = store::waiting_change(&mut conn, client.row.project_id, &email).await?;
        if halves.is_empty() {
            return if store::count_mail_call(&mut conn, &email).await? { Ok(()) } else { Err(too_soon()) };
        }
        drop(conn);
        for half in halves {
            let flow = LinkFlow {
                c: client.id().to_owned(),
                r: redirect.clone(),
                e: env_of(ctx).as_str().to_owned(),
                ch: pkce.clone(),
                n: false,
                p: ctx.preview(),
                s: None,
                t: Some("email_change".to_owned()),
                x: Some(half.id),
                a: false,
            };
            mail(state, ctx, &client, &half.email, flow, Purpose::EmailChange).await?;
        }
        return Ok(());
    }
    let waiting = store::renew_signup(&mut conn, client.row.project_id, &email).await?;
    let Some(renewed) = waiting else {
        // Nothing to send: the call is counted all the same, so a second one
        // answers 429 for this address as for one that waits.
        return if store::count_mail_call(&mut conn, &email).await? { Ok(()) } else { Err(too_soon()) };
    };
    drop(conn);
    // A password that waits without an account: the sign-in mail again.
    let (challenge, purpose) =
        if renewed.bound { (Some(renewed.id), Purpose::SignUp) } else { (None, Purpose::SignIn) };
    let flow = LinkFlow {
        c: client.id().to_owned(),
        r: redirect,
        e: env_of(ctx).as_str().to_owned(),
        ch: pkce,
        n: false,
        p: ctx.preview(),
        s: challenge,
        t: None,
        x: None,
        a: false,
    };
    mail(state, ctx, &client, &email, flow, purpose).await
}

fn too_soon() -> Refused {
    Refused::Gotrue(Error::new(
        StatusCode::TOO_MANY_REQUESTS,
        "over_email_send_rate_limit",
        "Email rate limit exceeded",
    ))
}

/// `signInAnonymously`: an account without an address or a person, and a
/// session of it (auth.md "Anonymous accounts").
async fn anonymous(state: &AppState, ctx: &Ctx, client: &Client, metadata: &Value) -> Result<Value, Refused> {
    if !client.row.anonymous {
        return Err(refuse("anonymous_provider_disabled", "Anonymous sign-ins are disabled"));
    }
    if !signup_open(ctx, client) {
        return Err(refuse("signup_disabled", "Signups not allowed for this instance"));
    }
    if state.enduser.limits.anonymous.check(&ctx.ip).is_err() {
        crate::enduser::limit_tripped(state, ctx.tenant.workspace_id, "signups");
        return Err(Error::rate_limited().into());
    }
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let account = NewAccount {
        project: client.row.project_id,
        email: None,
        metadata,
        password_hash: None,
        scopes: SCOPE,
        preview: env_of(ctx) == EnvironmentKind::Preview,
        outside: None,
        key: None,
    };
    let made = store::create_account(&mut conn, &ctx.macs, &account).await?.ok_or(Error::unavailable())?;
    let holder = holder_user(made.holder, "");
    let proof = Proof::of(&holder, "anonymous");
    Ok(signed_in(state, ctx, &mut conn, client, proof, env_of(ctx)).await?)
}

/// The holder of a new account as the session needs it.
fn holder_user(id: Uuid, email: &str) -> User {
    User { id, email: email.to_owned(), email_verified: false, name: None, picture: None, status: "active".to_owned() }
}

/// Mails a code and a link for `flow`; a mail not sent for its limits is
/// the same answer.
async fn mail(
    state: &AppState,
    ctx: &Ctx,
    client: &Client,
    email: &str,
    flow: LinkFlow,
    purpose: Purpose,
) -> Result<(), Refused> {
    let request = CodeRequest {
        code_id: Uuid::now_v7(),
        email,
        purpose,
        flow: &flow.encode(),
        browser_hash: &token_hash(&new_token()?),
        // The account exists (it may have no person).
        allow_new: true,
        // A sign-up's and an address change's link live 24 h, a sign-in's
        // as long as its code.
        link_minutes: if matches!(purpose, Purpose::SignUp | Purpose::EmailChange) {
            24 * 60
        } else {
            store::CODE_MINUTES
        },
        project: Some(client.row.project_id),
        lang: ctx.lang(None),
        app: &client.branding.app_name,
        link_path: "/auth/v1/verify",
        // A sign-in mail after a sign-up: the address has an account, and
        // the new password was not used.
        note: (purpose == Purpose::SignIn).then_some(crate::enduser::mail::Note::PasswordNotUsed),
    };
    match signin::mail_code(state, ctx, &request).await {
        Ok(store::CodeWritten::Limited) => Err(too_soon()),
        Ok(_) => Ok(()),
        Err(CodeError::Mail) => Err(Error::unavailable().into()),
        Err(CodeError::App(err)) => Err(err.into()),
    }
}

/// GoTrue's user of a sign-up that waits: built from the request and `id`
/// alone.
fn user_answer(id: Uuid, email: &str, data: &Value) -> Value {
    let now = OffsetDateTime::now_utc().format(&Rfc3339).unwrap_or_default();
    let address = json!({ "sub": id, "email": email, "email_verified": false, "phone_verified": false });
    let mut metadata = data.clone();
    if let (Some(m), Some(i)) = (metadata.as_object_mut(), address.as_object()) {
        for (k, v) in i {
            m.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    // The identity has what the sign-up got as `data` too, as GoTrue's,
    // under the address's own keys.
    let mut identity_data = data.clone();
    match (identity_data.as_object_mut(), address.as_object()) {
        (Some(m), Some(i)) => m.extend(i.clone()),
        _ => identity_data = address,
    }
    json!({
        "id": id, "aud": "authenticated", "role": "authenticated", "email": email, "phone": "",
        "confirmation_sent_at": now,
        "app_metadata": { "provider": "email", "providers": ["email"] },
        "user_metadata": metadata,
        "identities": [{
            "identity_id": Uuid::now_v7(), "id": id, "user_id": id, "identity_data": identity_data,
            "provider": "email", "last_sign_in_at": now, "created_at": now, "updated_at": now, "email": email,
        }],
        "created_at": now, "updated_at": now, "is_anonymous": false,
    })
}
