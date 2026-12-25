//! Signing in on the pages with a passkey (auth.md "Phase B: passkeys", "On the pages"): the button beside the other
//! ways in, and what a device has signed for it. It is the first proof and the person's second step in one, so nobody
//! is asked for a code of theirs afterwards; a project whose account has a second step of its own asks for that one all
//! the same.

use std::fmt::Display;

use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use time::OffsetDateTime;
use uuid::Uuid;

use super::step::{self, Proven};
use super::{Context, Post, View, ask_for_code, post, render_signin};
use crate::enduser::pages::{Page, T};
use crate::enduser::passkeys::{self, Purpose, Question, Site, Unasked, Used};
use crate::enduser::store::{User, Way};
use crate::enduser::web::{Ctx, failure_page, message_page};
use crate::enduser::webauthn::{Answer, Refused, Shown};
use crate::enduser::{connect, limit_tripped, mail};
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::service::enduser_auth::Methods;
use crate::state::AppState;
use crate::wsdb::Conn;

/// Nobody but the browser that got the page may answer.
fn question<'a>(site: &'a Site, pre: &'a str) -> Question<'a> {
    Question { site, purpose: Purpose::SignIn, whom: pre.as_bytes() }
}

/// The button, for whoever's browser knows passkeys.
pub(super) fn button(page: &mut Page, ctx: &Ctx, c: &Context, pre: &str) -> AppResult<()> {
    let Some(site) = Site::pages(&ctx.tenant.issuer) else { return Ok(()) };
    let options = question(&site, pre).ask(&ctx.macs, OffsetDateTime::now_utc())?.to_sign_in(&site);
    page.passkey_form("/signin/passkey", &ctx.macs.csrf(pre), &[("flow", c.sealed.as_str())], "get", &options);
    page.button(page.t(T::PasskeySignIn), None, c.methods.password || c.methods.email_code);
    page.end_form();
    Ok(())
}

/// Why a passkey signs nobody in.
enum No {
    /// Passkeys are off, whatever the page said.
    Off,
    /// Too many came from this address that were refused.
    Blocked,
    /// The page was open for too long.
    Late,
    /// All of it gets one answer, which so does not say whether somebody has the passkey. Why, is for the log.
    Refused(String),
    /// It is right, and they may not sign in.
    Inactive,
    Failed(AppError),
}

fn no(why: impl Display) -> No {
    No::Refused(why.to_string())
}

impl<E: Into<AppError>> From<E> for No {
    fn from(err: E) -> Self {
        Self::Failed(err.into())
    }
}

/// `POST /signin/passkey` (`flow`, `credential`: what the device says, as JSON).
pub async fn answer(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let credential = form.get("credential").map(String::as_str).unwrap_or_default();
    let (error, status) = match sign_in(&state, &ctx, &c, &pre, credential).await {
        Ok(page) => return page,
        Err(No::Failed(err)) => return failure_page(&ctx, c.lang, err),
        Err(No::Off) => {
            return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::BadRequest);
        }
        Err(No::Blocked) => {
            limit_tripped(&state, ctx.tenant.workspace_id, "token_failures");
            (T::TooMany, StatusCode::TOO_MANY_REQUESTS)
        }
        Err(No::Late) => (T::PasskeyLate, StatusCode::BAD_REQUEST),
        Err(No::Refused(why)) => {
            tracing::debug!(workspace = %ctx.tenant.workspace_id, why, "passkey refused");
            state.enduser.limits.token_failed(ctx.ip);
            (T::PasskeyRefused, StatusCode::UNAUTHORIZED)
        }
        Err(No::Inactive) => (T::CannotSignIn, StatusCode::FORBIDDEN),
    };
    render_signin(&ctx, &c, &pre, View::SignIn, "", Some((error, status)), &[])
}

async fn sign_in(state: &AppState, ctx: &Ctx, c: &Context, pre: &str, credential: &str) -> Result<Response, No> {
    let (used, user, conn) = proven(state, ctx, c, pre, credential).await?;
    if !user.active() {
        return Err(No::Inactive);
    }
    // As after a password: only a proven address gets a session here.
    if !user.email_verified {
        drop(conn);
        let page = (View::SignIn, user.email.as_str());
        return Ok(ask_for_code(state, ctx, (c, pre), page, &user.email, mail::Purpose::SignIn).await);
    }
    let proven = Proven::of(&user, Way::passkey(&used));
    let page = step::sign_in(state, ctx, conn, (c, pre), &proven).await?;
    page.ok_or_else(|| no("it was used a moment ago, or is gone"))
}

/// Whose passkey has signed what this browser was asked, and the connection that found them.
async fn proven(
    state: &AppState,
    ctx: &Ctx,
    c: &Context,
    pre: &str,
    credential: &str,
) -> Result<(Used, User, Conn), No> {
    let site = Site::pages(&ctx.tenant.issuer).filter(|_| c.methods.passkey).ok_or(No::Off)?;
    if state.enduser.limits.token_blocked(ctx.ip) {
        return Err(No::Blocked);
    }
    let (asked, shown) = read(ctx, &site, pre, credential)?;
    // This process remembers the settings for a while. Passkeys that somebody has just switched off open nothing.
    let settings = repo::enduser::settings(&state.db, ctx.tenant.workspace_id).await?;
    if !settings.is_some_and(|row| Methods::of(&state.config, &row).passkey) {
        return Err(No::Off);
    }
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let held = passkeys::of_person(&mut conn, &site, &shown.credential_id).await?;
    let held = held.ok_or_else(|| no("nobody has it"))?;
    let user = held.user.0;
    if shown.handle != user.id.to_string().as_bytes() {
        return Err(no("it is somebody else's than it says"));
    }
    let used = held.passkey.proven(&site, asked, &shown).map_err(no)?;
    if !used.verified {
        return Err(no(Refused::Verification));
    }
    Ok((used, user, conn))
}

/// What the device says, and the question that it answers. Nothing is looked up for it.
fn read(ctx: &Ctx, site: &Site, pre: &str, credential: &str) -> Result<(Uuid, Shown), No> {
    let answer: Answer = serde_json::from_str(credential).map_err(no)?;
    let shown = site.place().shown(&answer).map_err(no)?;
    match question(site, pre).answered(&ctx.macs, &shown.challenge, OffsetDateTime::now_utc()) {
        Ok(asked) => Ok((asked, shown)),
        Err(Unasked::Over) => Err(No::Late),
        Err(Unasked::Unknown) => Err(no("this browser was not asked for it")),
    }
}
