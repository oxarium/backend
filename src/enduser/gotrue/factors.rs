//! `supabase.auth.mfa.*` (auth.md "Phase B: the second step"): what a session of an account may do with the account's
//! own factors. The person's are set on the pages, and no answer here tells that there are any (docs/auth-parity.md
//! rule 6): an id that is not the account's is unknown, whosever it is.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::Response;
use axum::routing::{delete, get, post};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Error, SCOPE, bearer, body, env_of, gotrue_session, reply};
use crate::enduser::clients::Client;
use crate::enduser::factors::{
    self, Answers, Ask, Check, Enrolment, Factor, Kind, Look, MAX_NAME, Outcome, Owner, RecoveryCodes, Verdict, Writes,
    Written,
};
use crate::enduser::flow::new_token;
use crate::enduser::store::{Granted, NewRefresh};
use crate::enduser::web::Ctx;
use crate::enduser::{connect, limit_tripped, notices, token};
use crate::error::AppError;
use crate::state::AppState;
use crate::wsdb::{Conn, first};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/v1/factors", post(enroll))
        .route("/auth/v1/factors/{id}", delete(unenroll))
        .route("/auth/v1/factors/{id}/challenge", post(challenge))
        .route("/auth/v1/factors/{id}/verify", post(verify))
        .route("/auth/v1/factors/recovery-codes", get(codes_left).post(generate).delete(delete_codes))
        .route("/auth/v1/factors/recovery-codes/regenerate", post(regenerate))
        .route("/auth/v1/factors/recovery-codes/verify", post(verify_code))
}

// ------------------------------------------------------------------ refusals, in GoTrue's words

pub(super) const fn no_factor() -> Error {
    Error::new(StatusCode::NOT_FOUND, "mfa_factor_not_found", "Factor not found")
}

const fn no_codes() -> Error {
    Error::new(StatusCode::NOT_FOUND, "mfa_factor_not_found", "The user has not enrolled recovery codes")
}

const fn unprocessable(code: &'static str, msg: &'static str) -> Error {
    Error::new(StatusCode::UNPROCESSABLE_ENTITY, code, msg)
}

const fn wrong_code(kind: Kind) -> Error {
    let msg = match kind {
        Kind::RecoveryCode => "Invalid recovery code entered",
        _ => "Invalid TOTP code entered",
    };
    unprocessable("mfa_verification_failed", msg)
}

const fn other_kind() -> Error {
    Error::validation("factor_type needs to be totp, phone, or webauthn")
}

const fn empty_code() -> Error {
    Error::validation("Code needs to be non-empty")
}

/// The id in the path.
pub(super) fn factor_id(id: &str) -> Result<Uuid, Error> {
    let refused = Error::new(StatusCode::NOT_FOUND, "validation_failed", "factor_id must be an UUID");
    Uuid::try_parse(id).map_err(|_| refused)
}

pub(super) const fn no_guests() -> Error {
    Error::new(StatusCode::FORBIDDEN, "no_authorization", "Anonymous user not allowed to perform these actions")
}

/// A name that somebody gives: what their mails and pages can show as it is.
fn name_of(given: Option<String>, what: &str) -> Result<String, Error> {
    let name = given.unwrap_or_default();
    if name.chars().count() > MAX_NAME {
        return Err(Error::validation_owned(format!("{what} may have at most {MAX_NAME} characters")));
    }
    if name.chars().any(char::is_control) {
        return Err(Error::validation_owned(format!("{what} must not have control characters")));
    }
    Ok(name)
}

// ------------------------------------------------------------------ a call

/// A call, of a session of the account that its token names.
pub(super) struct Call<'a> {
    state: &'a AppState,
    ctx: &'a Ctx,
    pub client: Arc<Client>,
    pub token: token::AccessToken,
    pub ask: Ask,
}

impl<'a> Call<'a> {
    pub async fn of(state: &'a AppState, ctx: &'a Ctx) -> Result<Self, Error> {
        let (client, token) = bearer(state, ctx).await?;
        let ask = Ask {
            owner: Owner::Account { project: client.row.project_id, id: token.user_id },
            session: Some(token.session_id),
            preview: ctx.preview(),
            address: ctx.ip,
            answers: None,
        };
        Ok(Self { state, ctx, client, token, ask })
    }

    /// One that changes which factors there are: production's own, never at a preview's address.
    async fn changing(state: &'a AppState, ctx: &'a Ctx) -> Result<Self, Error> {
        let call = Self::of(state, ctx).await?;
        if call.ask.preview.is_some() { Err(Error::not_in_preview()) } else { Ok(call) }
    }

    fn workspace(&self) -> Uuid {
        self.ctx.tenant.workspace_id
    }

    pub async fn connect(&self) -> Result<Conn, Error> {
        Ok(connect(self.state, self.workspace()).await?)
    }

    /// The session passed a factor of this account that is still there, and the token is of after that.
    fn raised(&self, look: &Look) -> bool {
        self.token.aal2 && look.passed()
    }

    /// [`Self::raised`], and lately where the project asks for a recent proof.
    fn proven(&self, look: &Look) -> bool {
        self.raised(look) && (!self.client.row.secure_password_change || look.passed_recently())
    }

    /// The session may add or remove what the account signs in with: it is [`Self::proven`], or there is no second step
    /// and where the project asks for a recent proof it began lately. The two messages say what is missing.
    pub fn may_change(&self, look: &Look, step: &'static str, sign_in: &'static str) -> Result<(), Error> {
        if look.guarded() && !self.proven(look) {
            return Err(Error::needs_step(step));
        }
        if !look.guarded() && self.client.row.secure_password_change && !look.signed_in_recently() {
            return Err(Error::new(StatusCode::BAD_REQUEST, "reauthentication_needed", sign_in));
        }
        Ok(())
    }

    /// Decides on the account's second step while the account is locked, writes that ([`factors::settle`]) and tells
    /// it: the Data API which sessions ended, and the owner by mail.
    pub async fn settle<T>(&self, decide: impl Fn(&Look) -> Result<Verdict<T>, Error>) -> Result<(T, Written), Error> {
        let mut conn = self.connect().await?;
        let decide = |look: &Look| admitted(look).and_then(|()| decide(look));
        let outcome = factors::settle(self.state, self.workspace(), &mut conn, &self.ask, decide).await?;
        drop(conn);
        let (tenant, lang, app) = (&self.ctx.tenant, self.ctx.lang(None), &self.client.branding.app_name);
        match outcome {
            Outcome::Written(done, mut written) => {
                if let Some((to, change)) = &written.notice {
                    notices::second_step(self.state, tenant, lang, to, Some(app), *change);
                }
                std::mem::take(&mut written.ended).tell(self.state, self.workspace()).await;
                Ok((done, written))
            }
            Outcome::Wrong(kind, locked) => {
                if let Some(to) = locked {
                    notices::codes_locked(self.state, tenant, lang, &to, Some(app));
                }
                Err(wrong_code(kind))
            }
            Outcome::Refused(refused) => Err(refused),
            Outcome::Gone => Err(Error::session_not_found()),
            Outcome::Taken => Err(super::passkeys::taken()),
        }
    }

    /// [`Self::settle`] for a change of what factors there are.
    pub async fn change<T>(&self, decide: impl Fn(&Look) -> Result<(T, Writes), Error>) -> Result<T, Error> {
        let decide = |look: &Look| decide(look).map(|(done, writes)| Verdict::Write(done, writes));
        Ok(self.settle(decide).await?.0)
    }

    /// [`Self::settle`] for a code of `kind`, which `check` looks at: a right one opens a new chain of refresh tokens
    /// at `aal2` in this session.
    async fn pass(&self, kind: Kind, check: impl Fn(&Look) -> Result<Check, Error>) -> Result<Value, Error> {
        let keys = self.ctx.keys(self.state).await?;
        let refresh_token = new_token()?;
        let token_hash = self.ctx.bound_hash(&refresh_token);
        let decide = |look: &Look| {
            let proof = match check(look)? {
                Check::Right(proof) => proof,
                Check::Wrong => return Ok(Verdict::Wrong(kind)),
                Check::Used => return Err(wrong_code(kind)),
                Check::Slow(slow) => return Ok(Verdict::Slow(slow)),
                Check::Locked { limit, wait } => {
                    limit_tripped(self.state, self.workspace(), limit);
                    return Err(locked(kind, wait));
                }
            };
            let mut writes = factors::passed(&self.ask, look, &proof);
            let begins = NewRefresh {
                id: Uuid::now_v7(),
                family_id: Uuid::now_v7(),
                token_hash: &token_hash,
                user_id: look.user,
                session_id: self.token.session_id,
                client_id: self.client.id(),
                project_id: self.client.row.project_id,
                scope: if self.token.scope.is_empty() { SCOPE } else { &self.token.scope },
                env: env_of(self.ctx).as_str(),
                confidential: false,
                step: None,
            };
            let answer = factors::raise(&mut writes, &begins, &proof);
            Ok(Verdict::Write(answer, writes))
        };
        let (answer, mut written) = self.settle(decide).await?;
        // The session ended while the code was looked at.
        let granted: Option<Granted> = first(written.results.get_mut(answer).map(std::mem::take))?;
        let granted = granted.ok_or(Error::session_not_found())?;
        let tokens = token::mint(&keys, self.ctx, &granted, None, Some(&refresh_token))?;
        Ok(gotrue_session(tokens, &granted.user())?)
    }
}

/// Who may ask at all.
pub(super) fn admitted(look: &Look) -> Result<(), Error> {
    if look.banned {
        return Err(Error::banned_bearer());
    }
    if look.session.is_none() {
        return Err(Error::session_not_found());
    }
    Ok(())
}

// ------------------------------------------------------------------ factors

#[derive(Deserialize)]
struct EnrollBody {
    factor_type: Option<String>,
    friendly_name: Option<String>,
    issuer: Option<String>,
}

/// `POST /auth/v1/factors` (`mfa.enroll`).
async fn enroll(State(state): State<AppState>, ctx: Ctx, raw: Bytes) -> Response {
    let result = async {
        let call = Call::changing(&state, &ctx).await?;
        let b: EnrollBody = body(&raw)?;
        match b.factor_type.as_deref() {
            Some("totp") => {}
            Some("phone") => {
                return Err(unprocessable("mfa_phone_enroll_not_enabled", "MFA enroll is disabled for Phone"));
            }
            Some("webauthn") => {
                return Err(unprocessable("mfa_webauthn_enroll_not_enabled", "MFA enroll is disabled for WebAuthn"));
            }
            _ => return Err(other_kind()),
        }
        let name = name_of(b.friendly_name, "friendly_name")?;
        let issuer = name_of(b.issuer, "issuer")?;
        let issuer = if issuer.is_empty() { &call.client.branding.app_name } else { &issuer };
        call.change(|look| {
            room_for(look, &name)?;
            // Whoever enrols first keeps everybody else out of the calls that need the step.
            let sign_in = "Enrolling a factor requires reauthentication";
            call.may_change(look, "AAL2 required to enroll a new factor", sign_in)?;
            let new = Enrolment::new()?;
            let uri = new.uri(issuer, look.email.as_deref().unwrap_or("account"));
            let picture = crate::qr::svg(&uri, "QR code").ok_or_else(|| AppError::internal("no QR code"))?;
            let writes = new.store(&state.keyring, call.workspace(), call.ask.owner, look, &name)?;
            let totp = json!({ "qr_code": picture, "secret": new.secret(), "uri": uri });
            Ok((json!({ "id": new.id, "type": "totp", "friendly_name": name, "totp": totp }), writes))
        })
        .await
    };
    reply(result.await)
}

/// Whether the account may have one more factor, with this name.
fn room_for(look: &Look, name: &str) -> Result<(), Error> {
    if look.anonymous {
        return Err(no_guests());
    }
    if look.named(name) {
        let msg = format!("A factor with the friendly name {name:?} for this user already exists");
        return Err(Error { msg: msg.into(), ..unprocessable("mfa_factor_name_conflict", "") });
    }
    if look.full() {
        let msg = "Maximum number of verified factors reached, unenroll to continue";
        return Err(unprocessable("too_many_enrolled_mfa_factors", msg));
    }
    Ok(())
}

/// `POST /auth/v1/factors/{id}/challenge` (`mfa.challenge`).
async fn challenge(State(state): State<AppState>, ctx: Ctx, Path(id): Path<String>) -> Response {
    let result = async {
        let call = Call::of(&state, &ctx).await?;
        let factor = factor_id(&id)?;
        let mut conn = call.connect().await?;
        let new = Uuid::now_v7();
        let found = factors::challenge(&mut conn, &call.ask, factor, new).await?.ok_or(Error::session_not_found())?;
        if found.banned {
            return Err(Error::banned_bearer());
        }
        if !found.live {
            return Err(Error::session_not_found());
        }
        match (found.kind, found.expires_at) {
            (None, _) => Err(no_factor()),
            (Some(kind), Some(at)) => Ok(json!({ "id": new, "type": kind.as_str(), "expires_at": at })),
            // One that nobody has verified is production's business.
            (Some(Kind::Totp), None) => Err(Error::not_in_preview()),
            (Some(_), None) => Err(other_kind()),
        }
    };
    reply(result.await)
}

#[derive(Deserialize)]
struct VerifyBody {
    challenge_id: Option<Uuid>,
    code: Option<String>,
}

/// `POST /auth/v1/factors/{id}/verify` (`mfa.verify`): the session goes on at `aal2`.
async fn verify(State(state): State<AppState>, ctx: Ctx, Path(id): Path<String>, raw: Bytes) -> Response {
    let result = async {
        let mut call = Call::of(&state, &ctx).await?;
        let factor = factor_id(&id)?;
        let b: VerifyBody = body(&raw)?;
        let code = b.code.filter(|code| !code.is_empty()).ok_or(empty_code())?;
        let answered = b.challenge_id.unwrap_or_default();
        call.ask.answers = Some(Answers::Challenge(answered, factor));
        call.pass(Kind::Totp, |look| {
            let found = look.factor(factor).ok_or(no_factor())?;
            if found.kind != Kind::Totp {
                return Err(other_kind());
            }
            may_verify(&call, look, found)?;
            match &look.challenge {
                None => {
                    let msg = "MFA factor with the provided challenge ID not found";
                    return Err(unprocessable("mfa_factor_not_found", msg));
                }
                Some(challenge) if challenge.expired || challenge.over() => {
                    let msg = format!(
                        "MFA challenge {answered} has expired, verify against another challenge or create a new \
                         challenge."
                    );
                    return Err(Error { msg: msg.into(), ..unprocessable("mfa_challenge_expired", "") });
                }
                Some(_) => {}
            }
            Ok(look.check(&state.keyring, call.workspace(), found, &code)?)
        })
        .await
    };
    reply(result.await)
}

/// A factor that nobody has verified becomes one of the account's only for a session that passed the others, or
/// somebody with the password alone would add their own beside them.
fn may_verify(call: &Call<'_>, look: &Look, factor: &Factor) -> Result<(), Error> {
    if factor.verified {
        return Ok(());
    }
    if call.ask.preview.is_some() {
        return Err(Error::not_in_preview());
    }
    if look.guarded() && !call.raised(look) {
        return Err(Error::needs_step("AAL2 required to verify a new factor"));
    }
    Ok(())
}

/// Too many wrong codes: no other is looked at for `wait` seconds, right or wrong.
fn locked(kind: Kind, wait: i64) -> Error {
    let refused = if kind == Kind::RecoveryCode {
        let msg = "Too many failed verification attempts, try again later";
        Error::new(StatusCode::TOO_MANY_REQUESTS, "mfa_recovery_codes_locked", msg)
    } else {
        Error::rate_limited()
    };
    Error { wait: Some(wait), ..refused }
}

/// `DELETE /auth/v1/factors/{id}` (`mfa.unenroll`).
async fn unenroll(State(state): State<AppState>, ctx: Ctx, Path(id): Path<String>) -> Response {
    let result = async {
        let call = Call::changing(&state, &ctx).await?;
        let factor = factor_id(&id)?;
        call.change(|look| {
            let found = look.factor(factor).ok_or(no_factor())?;
            if found.kind == Kind::RecoveryCode {
                let msg = "Recovery codes cannot be unenrolled with this endpoint, use DELETE /factors/recovery-codes";
                return Err(unprocessable("validation_failed", msg));
            }
            if found.verified && !call.proven(look) {
                return Err(unprocessable("insufficient_aal", "AAL2 required to unenroll verified factor"));
            }
            Ok((json!({ "id": factor }), factors::remove(&call.ask, look, factor)))
        })
        .await
    };
    reply(result.await)
}

// ------------------------------------------------------------------ recovery codes

#[derive(Default, Deserialize)]
struct GenerateBody {
    friendly_name: Option<String>,
}

#[derive(Deserialize)]
struct CodeBody {
    code: Option<String>,
}

/// `GET /auth/v1/factors/recovery-codes` (`mfa.recoveryCodes.getStatus`).
async fn codes_left(State(state): State<AppState>, ctx: Ctx) -> Response {
    let result = async {
        let call = Call::changing(&state, &ctx).await?;
        let mut conn = call.connect().await?;
        let look = factors::read(&mut conn, &call.ask).await?.ok_or(Error::session_not_found())?;
        admitted(&look)?;
        let codes = look.recovery().ok_or(no_codes())?;
        Ok(json!({
            "id": codes.id, "type": codes.kind.as_str(), "total": look.codes_made, "remaining": look.codes_left(),
        }))
    };
    reply(result.await)
}

/// A new set as the one answer that has it.
fn shown(set: &RecoveryCodes, name: &str) -> Value {
    let mut answer = json!({
        "id": set.factor, "type": Kind::RecoveryCode.as_str(), "total": set.codes.len(), "codes": set.codes,
    });
    if !name.is_empty() {
        answer["friendly_name"] = json!(name);
    }
    answer
}

/// `POST /auth/v1/factors/recovery-codes` (`mfa.recoveryCodes.generate`): the first set, beside a factor.
async fn generate(State(state): State<AppState>, ctx: Ctx, raw: Bytes) -> Response {
    let result = async {
        let call = Call::changing(&state, &ctx).await?;
        let b: GenerateBody = if raw.is_empty() { GenerateBody::default() } else { body(&raw)? };
        let name = name_of(b.friendly_name, "friendly_name")?;
        let name = if name.is_empty() { "Recovery codes" } else { &name };
        call.change(|look| {
            if !call.proven(look) {
                return Err(Error::needs_step("AAL2 required to generate recovery codes"));
            }
            if look.recovery().is_some() {
                let msg = "Recovery codes are already enrolled for this user, use regenerate to rotate them";
                return Err(unprocessable("mfa_verified_factor_exists", msg));
            }
            room_for(look, name)?;
            if look.devices().next().is_none() {
                let msg = "At least one other verified factor is required to generate recovery codes";
                return Err(unprocessable("mfa_recovery_codes_sole_factor", msg));
            }
            let (set, writes) = RecoveryCodes::new(call.ask.owner, look, name)?;
            Ok((shown(&set, name), writes))
        })
        .await
    };
    reply(result.await)
}

/// `POST /auth/v1/factors/recovery-codes/regenerate` (`mfa.recoveryCodes.regenerate`): the old codes end.
async fn regenerate(State(state): State<AppState>, ctx: Ctx) -> Response {
    let result = async {
        let call = Call::changing(&state, &ctx).await?;
        call.change(|look| {
            if !call.proven(look) {
                return Err(Error::needs_step("AAL2 required to regenerate recovery codes"));
            }
            let name = &look.recovery().ok_or(no_codes())?.name;
            let (set, writes) = RecoveryCodes::new(call.ask.owner, look, name)?;
            Ok((shown(&set, name), writes))
        })
        .await
    };
    reply(result.await)
}

/// `POST /auth/v1/factors/recovery-codes/verify` (`mfa.recoveryCodes.verify`): the session goes on at `aal2`, and the
/// code is used up.
async fn verify_code(State(state): State<AppState>, ctx: Ctx, raw: Bytes) -> Response {
    let result = async {
        let call = Call::changing(&state, &ctx).await?;
        let b: CodeBody = body(&raw)?;
        let typed = |code: &String| code.chars().any(|c| !matches!(c, '-' | ' '));
        let code = b.code.filter(typed).ok_or(empty_code())?;
        call.pass(Kind::RecoveryCode, |look| Ok(look.check_recovery(&code))).await
    };
    reply(result.await)
}

/// `DELETE /auth/v1/factors/recovery-codes` (`mfa.recoveryCodes.unenroll`).
async fn delete_codes(State(state): State<AppState>, ctx: Ctx) -> Response {
    let result = async {
        let call = Call::changing(&state, &ctx).await?;
        call.change(|look| {
            if !call.proven(look) {
                return Err(Error::needs_step("AAL2 required to delete recovery codes"));
            }
            let codes = look.recovery().ok_or(no_codes())?.id;
            // Whoever has lost their device would shut themselves out.
            if look.step().is_some_and(|step| step.kind == Kind::RecoveryCode) {
                let msg = "Recovery codes cannot be deleted from a session that was verified with a recovery code. \
                           Verify with another factor first, or unenroll the factor you have lost access to.";
                return Err(unprocessable("mfa_recovery_codes_in_use", msg));
            }
            Ok((json!({ "id": codes }), factors::remove(&call.ask, look, codes)))
        })
        .await
    };
    reply(result.await)
}
