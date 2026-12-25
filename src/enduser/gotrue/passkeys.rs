//! `supabase.auth.signInWithPasskey`, `registerPasskey` and `passkey.*` (auth.md "Phase B: passkeys"): the passkeys of
//! a project's own accounts, which the pages of its app ask for. A person's are for the sign-in pages, and no answer
//! here tells that there are any (docs/auth-parity.md rule 6).

use std::fmt::Display;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use http::StatusCode;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::factors::{Call, admitted, no_guests};
use super::{Error, SCOPE, client, done, gotrue_session, reply};
use crate::domain::EnvironmentKind;
use crate::enduser::clients::Client;
use crate::enduser::factors::{self, Answers, Look, MAX_NAME, NewPasskey, Passkey, Unfit, Verdict};
use crate::enduser::passkeys::{self, Challenge, Holder, Purpose, Question, Site, Still, Unasked};
use crate::enduser::session::{self, ForApp, Proof, Refused as NoSession};
use crate::enduser::store::Way;
use crate::enduser::web::Ctx;
use crate::enduser::webauthn::{Answer, Refused, first_name};
use crate::enduser::{connect, limit_tripped, takes_new_accounts};
use crate::error::AppError;
use crate::state::AppState;
use crate::wsdb::{Json, first};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/v1/passkeys", get(list))
        .route("/auth/v1/passkeys/{id}", patch(rename).delete(remove))
        .route("/auth/v1/passkeys/registration/options", post(ask_new))
        .route("/auth/v1/passkeys/registration/verify", post(add))
        .route("/auth/v1/passkeys/authentication/options", post(ask))
        .route("/auth/v1/passkeys/authentication/verify", post(answer))
}

// ------------------------------------------------------------------ refusals, in GoTrue's words

const NEEDS_STEP: &str = "AAL2 session is required to manage passkeys when MFA is enabled";
const NEEDS_SIGN_IN: &str = "Changing the passkeys requires reauthentication";

const fn off() -> Error {
    Error::new(StatusCode::NOT_FOUND, "passkey_disabled", "Passkeys are disabled")
}

const fn bad(code: &'static str, msg: &'static str) -> Error {
    Error::new(StatusCode::BAD_REQUEST, code, msg)
}

const fn unasked() -> Error {
    bad("webauthn_challenge_not_found", "Challenge not found or already used")
}

/// Why an answer is not taken. That can be said as long as nothing was looked up for it.
fn unfit(what: &str, why: impl Display) -> Error {
    Error { msg: format!("{what}: {why}").into(), ..bad("webauthn_verification_failed", "") }
}

fn refused(why: Refused) -> Error {
    let unread = matches!(why, Refused::Shape(_));
    unfit(if unread { "Invalid credential response" } else { "Credential verification failed" }, why)
}

/// Somebody in this project has the passkey.
pub(super) const fn taken() -> Error {
    let msg = "This credential is already registered";
    Error::new(StatusCode::UNPROCESSABLE_ENTITY, "webauthn_credential_exists", msg)
}

/// An id of nobody's passkey, or of somebody else's.
pub(super) const fn unknown() -> Error {
    Error::new(StatusCode::NOT_FOUND, "validation_failed", "Passkey not found")
}

// ------------------------------------------------------------------ a call

/// Where the project's app may ask for passkeys: nowhere at a preview.
pub(super) fn site(state: &AppState, ctx: &Ctx, client: &Client) -> Result<Site, Error> {
    Site::project(&state.config, client).filter(|_| ctx.preview().is_none()).ok_or(off())
}

/// A call about the passkeys of the account that its token names. Whether there are any here at all comes first.
async fn own<'a>(state: &'a AppState, ctx: &'a Ctx) -> Result<(Call<'a>, Site), Error> {
    let client = client(state, ctx).await?;
    let site = site(state, ctx, &client)?;
    Ok((Call::of(state, ctx).await?, site))
}

fn body<B: DeserializeOwned>(raw: &[u8]) -> Result<B, Error> {
    serde_json::from_slice(raw).map_err(|err| {
        let msg = format!("Could not parse request body as JSON: {err}");
        Error { msg: msg.into(), ..bad("bad_json", "") }
    })
}

/// What a page gets for the browser: the question, and until when it counts.
fn asks(challenge: &Challenge, options: Value) -> Value {
    json!({ "challenge_id": challenge.id, "options": options, "expires_at": challenge.ends_at })
}

#[derive(Deserialize)]
struct AnswerBody {
    challenge_id: Option<String>,
    credential: Option<Value>,
}

/// The id of the question that a page says it answers, and what the device says to it.
fn answered(raw: &[u8]) -> Result<(Uuid, Answer), Error> {
    let b: AnswerBody = body(raw)?;
    let id = b.challenge_id.filter(|id| !id.is_empty()).ok_or(Error::validation("challenge_id is required"))?;
    let credential = b.credential.ok_or(Error::validation("credential is required"))?;
    let id = Uuid::try_parse(&id).map_err(|_| Error::validation("challenge_id must be a valid UUID"))?;
    let answer = serde_json::from_value(credential).map_err(|err| unfit("Invalid credential response", err))?;
    Ok((id, answer))
}

/// The question that `challenge` answers, when it is the one with this `id`.
fn answers(question: &Question<'_>, ctx: &Ctx, challenge: &[u8], id: Uuid) -> Result<Uuid, Error> {
    match question.answered(&ctx.macs, challenge, OffsetDateTime::now_utc()) {
        Ok(asked) if asked == id => Ok(asked),
        Ok(_) | Err(Unasked::Unknown) => Err(unasked()),
        Err(Unasked::Over) => Err(bad("webauthn_challenge_expired", "Challenge has expired")),
    }
}

/// Whether a page of `origin` may still ask, which nobody remembers.
async fn still(state: &AppState, project: Uuid, site: &Site, origin: &str) -> Result<(), Error> {
    match passkeys::still(state, project, &site.name, origin).await? {
        Still::Here => Ok(()),
        Still::Off => Err(off()),
        Still::Left => Err(refused(Refused::Origin)),
    }
}

// ------------------------------------------------------------------ signing in

/// Whoever signs in is nobody yet, so the question is for anybody.
fn to_sign_in(site: &Site) -> Question<'_> {
    Question { site, purpose: Purpose::SignIn, whom: &[] }
}

/// `POST /auth/v1/passkeys/authentication/options` (`signInWithPasskey`, first half). It writes nothing.
async fn ask(State(state): State<AppState>, ctx: Ctx) -> Response {
    let result = async {
        let client = client(&state, &ctx).await?;
        let site = site(&state, &ctx, &client)?;
        let challenge = to_sign_in(&site).ask(&ctx.macs, OffsetDateTime::now_utc())?;
        Ok(asks(&challenge, challenge.to_sign_in(&site)))
    };
    reply(result.await)
}

/// `POST /auth/v1/passkeys/authentication/verify` (`signInWithPasskey`, second half): a session, which has passed the
/// second step when the device has checked who holds it.
async fn answer(State(state): State<AppState>, ctx: Ctx, raw: Bytes) -> Response {
    // The project's own secret key passes a blocked address (auth.md "Limits").
    if ctx.server_key.is_none() && state.enduser.limits.token_blocked(ctx.ip) {
        limit_tripped(&state, ctx.tenant.workspace_id, "token_failures");
        return Error::rate_limited().into_response();
    }
    reply(sign_in(&state, &ctx, &raw).await)
}

async fn sign_in(state: &AppState, ctx: &Ctx, raw: &[u8]) -> Result<Value, Error> {
    let client = client(state, ctx).await?;
    let site = site(state, ctx, &client)?;
    let (id, answer) = answered(raw)?;
    let shown = site.place().shown(&answer).map_err(refused)?;
    let asked = answers(&to_sign_in(&site), ctx, &shown.challenge, id)?;
    still(state, client.row.project_id, &site, &shown.origin).await?;
    // From here on something was looked up: whether anybody has the passkey is not said, and guesses are counted.
    let failed = |why: &str, answer: Error| {
        tracing::debug!(workspace = %ctx.tenant.workspace_id, why, "passkey refused");
        state.enduser.limits.token_failed(ctx.ip);
        answer
    };
    let nobodys = bad("webauthn_verification_failed", "Credential verification failed");
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let proven = passkeys::proven(&mut conn, &site, asked, &shown).await?;
    let (used, held) = proven.map_err(|why| failed(&why, nobodys))?;
    if held.unconfirmed {
        return Err(Error::new(StatusCode::FORBIDDEN, "email_not_confirmed", "Email not confirmed"));
    }
    let Json(user) = &held.user;
    if !user.active() {
        return Err(Error::banned_bearer());
    }
    let proof = Proof::of(user, Way::passkey(&used));
    let open = takes_new_accounts(&client);
    let app = ForApp { client: &client, env: EnvironmentKind::Production, scope: SCOPE, open };
    match session::complete(state, ctx, &mut conn, proof, app).await {
        Ok(done) => Ok(gotrue_session(done.tokens, &done.granted.user())?),
        Err(NoSession::Stale | NoSession::Closed) => Err(failed("it was used a moment ago, or is gone", unasked())),
        Err(NoSession::Banned) => Err(Error::banned_bearer()),
        Err(NoSession::Failed(err)) => Err(err.into()),
    }
}

// ------------------------------------------------------------------ the account's own

/// A passkey as its owner's app sees it, and its project's server.
fn shown(passkey: &Passkey) -> Result<Value, AppError> {
    #[derive(serde::Serialize)]
    struct Shown<'a> {
        id: Uuid,
        friendly_name: &'a str,
        #[serde(with = "time::serde::rfc3339")]
        created_at: OffsetDateTime,
        #[serde(with = "time::serde::rfc3339::option", skip_serializing_if = "Option::is_none")]
        last_used_at: Option<OffsetDateTime>,
    }
    let Passkey { id, name, created_at, last_used_at, .. } = passkey;
    let shown = Shown { id: *id, friendly_name: name, created_at: *created_at, last_used_at: *last_used_at };
    serde_json::to_value(shown).map_err(AppError::internal)
}

/// All of an account.
pub(super) fn shown_all(passkeys: &[Passkey]) -> Result<Value, AppError> {
    Ok(Value::Array(passkeys.iter().map(shown).collect::<Result<_, _>>()?))
}

/// Only the session that asked may answer.
fn question<'a>(site: &'a Site, call: &'a Call<'_>) -> Question<'a> {
    Question { site, purpose: Purpose::Add, whom: call.token.session_id.as_bytes() }
}

/// Whether the account may have one more passkey for `site`, and this session may add it.
fn may_add(call: &Call<'_>, site: &Site, look: &Look) -> Result<(), Error> {
    if look.anonymous {
        return Err(no_guests());
    }
    call.may_change(look, NEEDS_STEP, NEEDS_SIGN_IN)?;
    if factors::enough(&look.passkeys, &site.name) { Err(full()) } else { Ok(()) }
}

const fn full() -> Error {
    Error::new(StatusCode::UNPROCESSABLE_ENTITY, "too_many_passkeys", "Maximum number of passkeys reached")
}

/// `POST /auth/v1/passkeys/registration/options` (`registerPasskey`, first half).
async fn ask_new(State(state): State<AppState>, ctx: Ctx) -> Response {
    let result = async {
        let (call, site) = own(&state, &ctx).await?;
        let mut conn = call.connect().await?;
        let look = factors::read(&mut conn, &call.ask).await?.ok_or(Error::session_not_found())?;
        drop(conn);
        admitted(&look)?;
        may_add(&call, &site, &look)?;
        let name = look.email.as_deref().unwrap_or("account");
        let called = look.called.as_deref().filter(|called| !called.is_empty());
        let app = &call.client.branding.app_name;
        let holder = Holder { id: call.token.user_id, name, shown: called.unwrap_or(name), at: app };
        let challenge = question(&site, &call).ask(&ctx.macs, OffsetDateTime::now_utc())?;
        Ok(asks(&challenge, challenge.to_add(&site, &holder, &look.passkeys)))
    };
    reply(result.await)
}

/// `POST /auth/v1/passkeys/registration/verify` (`registerPasskey`, second half): the answer is the new passkey.
async fn add(State(state): State<AppState>, ctx: Ctx, raw: Bytes) -> Response {
    let result = async {
        let (mut call, site) = own(&state, &ctx).await?;
        let (id, answer) = answered(&raw)?;
        let device = site.place().added(&answer).map_err(refused)?;
        let asked = answers(&question(&site, &call), &ctx, &device.challenge, id)?;
        still(&state, call.client.row.project_id, &site, &device.origin).await?;
        call.ask.answers = Some(Answers::Question(asked));
        let new = NewPasskey {
            id: Uuid::now_v7(),
            name: first_name(device.aaguid),
            rp_id: &site.name,
            asked,
            device: &device,
        };
        let added = call.settle(|look| {
            may_add(&call, &site, look)?;
            match factors::add_passkey(call.ask.owner, look, &new) {
                Ok((made, writes)) => Ok(Verdict::Write(made, writes)),
                Err(Unfit::Used { .. }) => Err(unasked()),
                Err(Unfit::Known) => Err(taken()),
                Err(Unfit::Full) => Err(full()),
            }
        });
        let (made, written) = added.await?;
        let passkey: Option<Json<Passkey>> = first(written.results.into_iter().nth(made))?;
        let Json(passkey) = passkey.ok_or_else(|| AppError::internal("a passkey was added and not returned"))?;
        Ok(shown(&passkey)?)
    };
    reply(result.await)
}

/// `GET /auth/v1/passkeys` (`passkey.list`): all of them, those of a name from before too.
async fn list(State(state): State<AppState>, ctx: Ctx) -> Response {
    let result = async {
        let (call, _) = own(&state, &ctx).await?;
        let mut conn = call.connect().await?;
        let look = factors::read(&mut conn, &call.ask).await?.ok_or(Error::session_not_found())?;
        admitted(&look)?;
        Ok(shown_all(&look.passkeys)?)
    };
    reply(result.await)
}

#[derive(Deserialize)]
struct RenameBody {
    friendly_name: Option<String>,
}

/// `PATCH /auth/v1/passkeys/{id}` (`passkey.update`).
async fn rename(State(state): State<AppState>, ctx: Ctx, Path(id): Path<String>, raw: Bytes) -> Response {
    let result = async {
        let (call, _) = own(&state, &ctx).await?;
        let id = Uuid::try_parse(&id).map_err(|_| unknown())?;
        let b: RenameBody = body(&raw)?;
        let name = b.friendly_name.unwrap_or_default();
        if name.is_empty() {
            return Err(Error::validation("friendly_name is required"));
        }
        if name.chars().count() > MAX_NAME {
            return Err(Error::validation("friendly_name must be 120 characters or less"));
        }
        if !factors::name_fits(&name) {
            return Err(Error::validation("friendly_name must not have control characters"));
        }
        let mut conn = call.connect().await?;
        let named = factors::rename_passkey(&mut conn, &call.ask, id, &name).await?;
        let named = named.ok_or(Error::session_not_found())?;
        if named.banned {
            return Err(Error::banned_bearer());
        }
        if !named.live {
            return Err(Error::session_not_found());
        }
        Ok(shown(&named.passkey.ok_or(unknown())?)?)
    };
    reply(result.await)
}

/// `DELETE /auth/v1/passkeys/{id}` (`passkey.delete`): whoever else signed in with it is out.
async fn remove(State(state): State<AppState>, ctx: Ctx, Path(id): Path<String>) -> Response {
    let result = async {
        let (call, _) = own(&state, &ctx).await?;
        let id = Uuid::try_parse(&id).map_err(|_| unknown())?;
        let removed = call.change(|look| {
            let passkey = look.passkey(id).ok_or(unknown())?;
            call.may_change(look, NEEDS_STEP, NEEDS_SIGN_IN)?;
            Ok(((), factors::remove_passkey(&call.ask, look, passkey.id)))
        });
        removed.await
    };
    done(result.await)
}
