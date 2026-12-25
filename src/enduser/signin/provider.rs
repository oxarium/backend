//! The pages of the sign-in providers ([`crate::enduser::provider`] holds
//! the protocol, auth.md "Sign-in providers"): start, callback, and the
//! one-time proof that links a provider to an account that already exists.
//!
//! - `POST /signin/{key}` starts: state, nonce and verifier go into a
//!   cookie MAC'd and bound to the pre-session (10 min); `303` to the
//!   provider.
//! - `GET /signin/{key}/callback` checks the state in constant time and
//!   redeems the code. Apple answers with a form post (`POST`), which is
//!   cross-site: the browser leaves the pre-session cookie out (`SameSite=
//!   Lax`), so that post only turns into the same `GET` (a top-level
//!   navigation, which carries it), and nothing is decided on it.
//! - Who the identity joins is decided in one place ([`known`]): a known
//!   identity signs in; an address the provider owns signs up (sign-up
//!   open) or links after the account's password or a code; any other
//!   address is proven by a code first; no address, no sign-in.

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde_json::Value;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    Context, PasswordOutcome, Post, Recheck, check_password, context, open_session, post, signed_in, six_digits,
};
use crate::crypto::{random_array, sha256};
use crate::enduser::clients::Client;
use crate::enduser::flow::{self, token_hash};
use crate::enduser::gotrue::oauth::{self, AppFlow, Failed, LinkOf};
use crate::enduser::gotrue::{AppEnd, app_end};
use crate::enduser::pages::{Page, T, html_to};
use crate::enduser::provider::{self, Callback, Configured, Pending, Person, ProviderTokens, STATE_TTL_S};
use crate::enduser::store::{self, Attempt, USER_JSON, User, Way};
use crate::enduser::web::{self, Ctx, failure_page, message_page, pairs, see_other};
use crate::enduser::{connect, mail};
use crate::error::{AppError, AppResult};
use crate::mailer::Priority;
use crate::params;
use crate::state::AppState;
use crate::wsdb::Conn;

const PENDING: &[u8] = b"provider-state/v1/";
const LINK: &[u8] = b"provider-link/v1/";
/// The link proof must happen within this long of the provider's answer.
const LINK_TTL_S: i64 = 900;
/// The page's question of a `linkIdentity` without PKCE.
const LINK_APP: &[u8] = b"provider-link-app/v1/";
/// Longest `code` and `state` taken from a callback.
const CODE_MAX: usize = 2048;
/// Longest `user` (Apple's name at the first sign-in) taken from a callback.
const APPLE_USER_MAX: usize = 1024;

fn redirect_uri(ctx: &Ctx, key: &str) -> String {
    format!("{}/signin/{key}/callback", ctx.tenant.issuer)
}

/// The provider `key` as this page may use it: on for the workspace and
/// not turned off by the project.
fn shown(c: &Context, key: &str) -> Option<Configured> {
    c.providers.iter().find(|p| p.record.key == key).cloned()
}

fn failed(ctx: &Ctx, c: &Context, name: &str) -> Response {
    let text = crate::enduser::pages::t(c.lang, T::ProviderFailed).replace("{name}", name);
    web::message_text_page(ctx, c.client.as_deref(), c.lang, StatusCode::BAD_GATEWAY, &text)
}

/// `POST /signin/{key}` (`flow`): to the provider's authorization endpoint.
pub async fn start(State(state): State<AppState>, Path(key): Path<String>, ctx: Ctx, body: Bytes) -> Response {
    let Post { c, pre, .. } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let Some(configured) = shown(&c, &key) else {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::BadRequest);
    };
    let made = (|| AppResult::Ok((flow::new_token()?, flow::new_token()?, flow::new_token()?)))();
    let Ok((state_value, nonce, verifier)) = made else {
        return failure_page(&ctx, c.lang, AppError::internal("random"));
    };
    let pending = Pending {
        key: key.clone(),
        state: state_value,
        nonce,
        verifier,
        flow: c.sealed.clone(),
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        app: None,
    };
    let hint = c.flow.as_ref().and_then(|f| f.login_hint.as_deref());
    let more = provider::More::default();
    let target = match configured.authorization(&state, &redirect_uri(&ctx, &key), &pending, hint, &more).await {
        Ok(target) => target,
        Err(err) => {
            tracing::warn!(workspace = %ctx.tenant.workspace_id, provider = %key, error = %err, "provider start");
            return failed(&ctx, &c, &configured.record.name);
        }
    };
    let cookie = flow::google_cookie(&ctx.macs.seal_json(PENDING, &pre, &pending), STATE_TTL_S);
    // A page of ours that refreshes to the provider, not a `303`: Chrome
    // applies `form-action` to every redirect after a form submission, and
    // a provider sends on by itself (Microsoft to personal accounts'
    // server, a company's own one). A refresh is no form submission, and
    // the browser replaces the page in its history.
    let name = configured.record.name.to_string();
    let mut page = Page::new(c.lang);
    let label = page.t(T::ContinueTo).replace("{name}", &name);
    page.refresh(&target);
    page.h1(&label);
    page.link(&target, &label);
    let document = page.render(&label, &ctx.brand(c.client.as_deref()));
    web::with_cookies(html_to(StatusCode::OK, document, &c.form_targets()), &[cookie])
}

/// `GET /signin/{key}/start?flow=…`: an app's flow from `/authorize`
/// (auth.md "Phase A provider calls (A6)"). The cookie of [`start`], bound
/// to this browser, then `303` to the provider: no form was submitted, so
/// `form-action` does not hold the redirect.
pub async fn app_start(
    State(state): State<AppState>,
    Path(key): Path<String>,
    ctx: Ctx,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let lang = ctx.lang(None);
    let expired = || message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::Expired);
    if !crate::enduser::providers::is_key(&key) {
        return AppError::not_found().into_response();
    }
    let q = pairs(query.as_deref().unwrap_or("").as_bytes()).unwrap_or_default();
    let Some(mut app) = q.get("flow").and_then(|f| AppFlow::open(&ctx.macs, &key, f)) else {
        return expired();
    };
    let found = async {
        let Some(api) = oauth::app_host(&state, &ctx, &app).await? else { return Ok(None) };
        let client = web::client_of(&state, &ctx, &api.project.project_ref).await?;
        Ok::<_, AppError>(client.filter(|c| c.row.project_id == app.project))
    };
    let client = match found.await {
        Ok(Some(client)) => client,
        Ok(None) => return expired(),
        Err(err) => return failure_page(&ctx, lang, err),
    };
    let Some(configured) = oauth::provider_on(&ctx.tenant, &client, &key) else {
        return message_page(&ctx, Some(&*client), lang, StatusCode::BAD_REQUEST, T::BadRequest);
    };
    let made = (|| AppResult::Ok((ctx.pre_session()?, flow::new_token()?, flow::new_token()?, flow::new_token()?)))();
    let Ok(((pre, pre_cookie), state_value, nonce, verifier)) = made else {
        return failure_page(&ctx, lang, AppError::internal("random"));
    };
    // The provider's parameters go into its address, not into the cookie.
    let extra = std::mem::take(&mut app.extra);
    let pending = Pending {
        key: key.clone(),
        state: state_value,
        nonce,
        verifier,
        flow: String::new(),
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        app: Some(app),
    };
    let scopes = pending.app.as_ref().map(|a| a.scopes.clone()).unwrap_or_default();
    let more = provider::More { scopes: &scopes, extra: &extra };
    let target = match configured.authorization(&state, &redirect_uri(&ctx, &key), &pending, None, &more).await {
        Ok(target) => target,
        Err(err) => {
            tracing::warn!(workspace = %ctx.tenant.workspace_id, provider = %key, error = %err, "provider start");
            let text = crate::enduser::pages::t(lang, T::ProviderFailed).replace("{name}", &configured.record.name);
            return web::message_text_page(&ctx, Some(&*client), lang, StatusCode::BAD_GATEWAY, &text);
        }
    };
    let cookie = flow::google_cookie(&ctx.macs.seal_json(PENDING, &pre, &pending), STATE_TTL_S);
    see_other(&target, &[pre_cookie, cookie])
}

/// `POST /signin/{key}/callback`: Apple's `form_post`. Cross-site, so the
/// pre-session cookie is not here: the same fields go on to the `GET`
/// callback, a top-level navigation that carries it.
pub async fn callback_post(State(state): State<AppState>, Path(key): Path<String>, ctx: Ctx, body: Bytes) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    // Only a provider's key goes into the address, nothing else of the path.
    if !crate::enduser::providers::is_key(&key) {
        return crate::error::AppError::not_found().into_response();
    }
    let form = pairs(&body).unwrap_or_default();
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (name, max) in [("code", CODE_MAX), ("state", CODE_MAX), ("error", 100), ("user", APPLE_USER_MAX)] {
        if let Some(value) = form.get(name).filter(|v| v.len() <= max) {
            query.append_pair(name, value);
        }
    }
    let target = format!("{}/signin/{key}/callback?{}", ctx.tenant.issuer, query.finish());
    see_other(&target, &[])
}

/// `GET /signin/{key}/callback?state=…&code=…`.
pub async fn callback(
    State(state): State<AppState>,
    Path(key): Path<String>,
    ctx: Ctx,
    RawQuery(query): RawQuery,
) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let lang = ctx.lang(None);
    let q = pairs(query.as_deref().unwrap_or("").as_bytes()).unwrap_or_default();
    let clear = flow::google_cookie("", 0);
    let expired = || {
        web::with_cookies(
            message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::Expired),
            std::slice::from_ref(&clear),
        )
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let pre = flow::token_cookie(&ctx.headers, flow::PRE_COOKIE);
    let raw = crate::http::extract::session_cookie(&ctx.headers, flow::GOOGLE_COOKIE);
    let pending: Option<Pending> = match (&pre, &raw) {
        (Some(pre), Some(raw)) => ctx.macs.open_json(PENDING, pre, raw),
        _ => None,
    };
    // The state is this provider's: a callback of another one is no answer to it.
    let fresh = |p: &Pending| now - p.issued_at < STATE_TTL_S && p.key == key;
    let (Some(pre), Some(pending)) = (pre, pending.filter(fresh)) else {
        return expired();
    };
    let given = q.get("state").map(String::as_str).unwrap_or("");
    if given.len() != pending.state.len() || !bool::from(given.as_bytes().ct_eq(pending.state.as_bytes())) {
        return expired();
    }
    // An app's flow ends at the app, never on these pages.
    if let Some(app) = &pending.app {
        let answer = app_callback(&state, &ctx, lang, &q, (pre.as_str(), &pending), app).await;
        return web::with_cookies(answer, &[clear]);
    }
    let c = match context(&state, &ctx, Some(&pending.flow), None).await {
        Ok(c) => c,
        Err(page) => return web::with_cookies(page, &[clear]),
    };
    let answer = finish(&state, &ctx, &c, &pre, &q, &pending).await;
    web::with_cookies(answer, &[clear])
}

async fn finish(
    state: &AppState,
    ctx: &Ctx,
    c: &Context,
    pre: &str,
    q: &std::collections::HashMap<String, String>,
    pending: &Pending,
) -> Response {
    let Some(configured) = shown(c, &pending.key) else {
        return message_page(ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::BadRequest);
    };
    let name = configured.record.name.to_string();
    let Some(code) = q.get("code") else {
        // `error=access_denied` and the like: the person said no there.
        return failed(ctx, c, &name);
    };
    if code.is_empty() || code.len() > CODE_MAX {
        return message_page(ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::BadRequest);
    }
    let apple_name = configured.form_post().then(|| q.get("user").and_then(|u| provider::apple_name(u))).flatten();
    let redirect = redirect_uri(ctx, &pending.key);
    let back = Callback { redirect_uri: &redirect, code, pending, apple_name };
    let mut person = match configured.redeem(state, ctx.tenant.workspace_id, back).await {
        Ok((person, _)) => person,
        Err(err) => {
            match &err {
                provider::Error::Unavailable(_) => {
                    let ws = ctx.tenant.workspace_id;
                    tracing::warn!(workspace = %ws, provider = %pending.key, error = %err, "provider sign-in")
                }
                provider::Error::Rejected(why) => tracing::info!(
                    workspace = %ctx.tenant.workspace_id, provider = %pending.key, why, "provider sign-in rejected"
                ),
            }
            return failed(ctx, c, &name);
        }
    };
    person.flow = pending.flow.clone();
    let mut conn = match connect(state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(ctx, c.lang, err),
    };
    // A session on these pages always means a proven address
    // (docs/auth-parity.md rule 5): where the provider is not authoritative
    // for it, or the person's address is unproven, a code proves it first.
    match known(&mut conn, &ctx.macs, &person, Place::Pages { signup_open: c.signup_open(ctx) }).await {
        Ok(Known::Linked(user)) | Ok(Known::Created(user)) if user.active() && user.email_verified => {
            signed_in(state, ctx, &mut conn, c, &user, Way::fed(&pending.key)).await
        }
        Ok(Known::Linked(user)) if user.active() && person.email.is_some() => {
            link_page(ctx, c, pre, &person, &name, &mut conn, None, StatusCode::OK).await
        }
        Ok(Known::Exists | Known::Unproven) => {
            link_page(ctx, c, pre, &person, &name, &mut conn, None, StatusCode::OK).await
        }
        Ok(_) => message_page(ctx, c.client.as_deref(), c.lang, StatusCode::FORBIDDEN, T::CannotSignIn),
        Err(err) => failure_page(ctx, c.lang, err),
    }
}

/// The provider's answer to an app's flow ([`oauth::authorize`]): the end
/// at the app, a code or tokens or an error; a page only when there is no
/// app left to go to (project, environment or redirect URI gone).
async fn app_callback(
    state: &AppState,
    ctx: &Ctx,
    lang: crate::enduser::pages::Lang,
    q: &std::collections::HashMap<String, String>,
    (pre, pending): (&str, &Pending),
    app: &AppFlow,
) -> Response {
    let (app_ctx, client) = match oauth::app_of(state, ctx, app).await {
        Ok(Some(found)) => found,
        Ok(None) => return message_page(ctx, None, lang, StatusCode::BAD_REQUEST, T::Expired),
        Err(err) => return failure_page(ctx, lang, err),
    };
    let to_app = |location: Option<String>| match location {
        Some(location) => see_other(&location, &[]),
        None => message_page(ctx, Some(&*client), lang, StatusCode::BAD_REQUEST, T::BadRequest),
    };
    let Some(configured) = oauth::provider_on(&ctx.tenant, &client, &pending.key) else {
        return to_app(oauth::failed_location(app, &pending.key, &Failed::Provider));
    };
    let name = configured.record.name.to_string();
    let fail = |failed: Failed| to_app(oauth::failed_location(app, &name, &failed));
    let Some(code) = q.get("code") else {
        // Only the person's own no is `access_denied`; any other error, or
        // no answer at all, is the provider's failure. Its `error` (never
        // the description) goes into our log, cut short.
        let error = q.get("error").map(String::as_str).unwrap_or("");
        if declined(error, q.get("error_reason").map(String::as_str)) {
            return fail(Failed::Declined);
        }
        let error: String = error.chars().take(64).filter(|c| !c.is_control()).collect();
        tracing::info!(workspace = %ctx.tenant.workspace_id, provider = %pending.key, error, "app provider error");
        return fail(Failed::Provider);
    };
    if code.is_empty() || code.len() > CODE_MAX {
        return fail(Failed::Provider);
    }
    let apple_name = configured.form_post().then(|| q.get("user").and_then(|u| provider::apple_name(u))).flatten();
    let redirect = redirect_uri(ctx, &pending.key);
    let back = Callback { redirect_uri: &redirect, code, pending, apple_name };
    // No connection is held while the provider is waited for.
    let (person, tokens) = match configured.redeem(state, ctx.tenant.workspace_id, back).await {
        Ok(found) => found,
        Err(err) => {
            let ws = ctx.tenant.workspace_id;
            match &err {
                provider::Error::Unavailable(_) => {
                    tracing::warn!(workspace = %ws, provider = %pending.key, error = %err, "app provider sign-in")
                }
                provider::Error::Rejected(why) => {
                    tracing::info!(workspace = %ws, provider = %pending.key, why, "app provider sign-in rejected")
                }
            }
            return fail(Failed::Provider);
        }
    };
    // The provider's tokens go to the app only where the workspace allows
    // it, and never with linkIdentity.
    let given = ctx.tenant.provider_apps.iter().any(|a| a.key == pending.key && a.app_tokens) && app.link.is_none();
    let tokens = given.then_some(&tokens);
    app_signed_in(state, (ctx, &app_ctx), &client, (pre, app, tokens), &person, &name).await
}

/// The provider's words for the person's own no: `access_denied` (with
/// Facebook's `error_reason=user_denied`), Apple's and LinkedIn's
/// cancellations.
fn declined(error: &str, reason: Option<&str>) -> bool {
    match error {
        "access_denied" => reason.is_none_or(|r| r == "user_denied"),
        "user_cancelled_authorize" | "user_cancelled_login" => true,
        _ => false,
    }
}

/// Who the person of an app's flow is ([`known`] in the app's place), and
/// the end at the app: its session, why there is none, or A3's code page
/// for the address, in this browser.
async fn app_signed_in(
    state: &AppState,
    (ctx, app_ctx): (&Ctx, &Ctx),
    client: &Client,
    (pre, app, tokens): (&str, &AppFlow, Option<&ProviderTokens>),
    person: &Person,
    name: &str,
) -> Response {
    if let Some(link) = &app.link {
        return app_link(state, (ctx, app_ctx), client, (pre, app, link), person, name).await;
    }
    let to_app = |location: Option<String>| match location {
        Some(location) => see_other(&location, &[]),
        None => message_page(ctx, Some(client), ctx.lang(None), StatusCode::BAD_REQUEST, T::BadRequest),
    };
    let mut conn = match connect(state, app_ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(_) => return to_app(oauth::failed_location(app, name, &Failed::Unavailable)),
    };
    let place = Place::App {
        project: client.row.project_id,
        open: crate::enduser::gotrue::signup_open(app_ctx, client),
        preview: app.preview.is_some(),
    };
    let found = known(&mut conn, &app_ctx.macs, person, place).await;
    // The address is proven by a code first: an address that has an account
    // here or a provider whose word does not count, and a person whose
    // address is not proven, as on the pages. The page names the app, the
    // provider and the address, and its form ends at the app.
    let needs_code = match &found {
        Ok(Known::Exists | Known::Unproven) => true,
        Ok(Known::Linked(user)) => user.active() && !user.email_verified && person.email.is_some(),
        _ => false,
    };
    if needs_code {
        let mut person = person.clone();
        person.app = Some(app.clone());
        let c = match context(state, ctx, None, Some(&client.id().to_owned())).await {
            Ok(c) => c,
            Err(page) => return page,
        };
        return link_page(ctx, &c, pre, &person, name, &mut conn, None, StatusCode::OK).await;
    }
    let user = match found {
        Ok(Known::Account(user)) if user.active() => Ok(user),
        Ok(Known::Linked(user)) if user.active() && user.email_verified => Ok(user),
        Ok(Known::Created(user)) => Ok(user),
        // Unproven and without an address to prove: as no address.
        Ok(Known::Linked(user)) if user.active() => Err(Failed::Denied("provider_email_needs_verification")),
        Ok(Known::Account(_) | Known::Linked(_) | Known::Banned) => Err(Failed::Denied("user_banned")),
        Ok(Known::Closed) => Err(Failed::Denied("signup_disabled")),
        Ok(Known::NoAddress | Known::Exists | Known::Unproven) => {
            Err(Failed::Denied("provider_email_needs_verification"))
        }
        Err(err) => {
            tracing::warn!(workspace = %app_ctx.tenant.workspace_id, error = %err, "app provider sign-in");
            Err(Failed::Unavailable)
        }
    };
    let location = match user {
        Ok(user) => app_finish(state, app_ctx, &mut conn, client, (app, tokens), &user).await,
        Err(failed) => Err(failed),
    };
    to_app(location.or_else(|failed| oauth::failed_location(app, name, &failed).ok_or(())).ok())
}

/// `linkIdentity`'s answer from the provider (auth.md "Phase A provider
/// calls (A6)"): a way in for the account and the session that asked,
/// never for its person, and never written here. With PKCE it waits with a
/// code for the exchange, which only the browser that asked can make;
/// without, our page asks first and names the account. An identity that
/// somebody here has is refused at once.
async fn app_link(
    state: &AppState,
    (ctx, app_ctx): (&Ctx, &Ctx),
    client: &Client,
    (pre, app, link): (&str, &AppFlow, &LinkOf),
    person: &Person,
    name: &str,
) -> Response {
    let to_app = |failed: Failed| match oauth::failed_location(app, name, &failed) {
        Some(location) => see_other(&location, &[]),
        None => message_page(ctx, Some(client), ctx.lang(None), StatusCode::BAD_REQUEST, T::BadRequest),
    };
    // An anonymous account becomes a permanent one with the provider's
    // address, where the provider's word counts for it; the look tells
    // whether the account is anonymous and whether the address is free.
    let verified = person.email.as_deref().filter(|_| person.email_verified);
    let mut l = store::LinkIdentity {
        project: client.row.project_id,
        user: link.user,
        session: link.session,
        aal2: link.aal2,
        provider: &person.key,
        issuer: person.issuer.as_deref(),
        subject: &person.subject,
        email: person.email.as_deref(),
        address: verified,
        owned: person.authoritative,
    };
    let mut conn = match connect(state, app_ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(_) => return to_app(Failed::Unavailable),
    };
    let account = match store::link_identity(&mut conn, &l, false).await {
        Ok(store::Linking::Free { email, anonymous, address_taken }) => {
            if anonymous && l.address.is_none() {
                // Only a code would prove the address: no page of ours
                // proves it in this flow.
                return to_app(Failed::Denied("provider_email_needs_verification"));
            }
            if anonymous && address_taken {
                return to_app(Failed::Denied("email_exists"));
            }
            if !anonymous {
                l.address = None;
            }
            email
        }
        Ok(store::Linking::Taken) => return to_app(Failed::Denied("identity_already_exists")),
        Ok(store::Linking::AddressTaken) => return to_app(Failed::Denied("email_exists")),
        Ok(store::Linking::NeedsStep) => return to_app(Failed::Denied("insufficient_aal")),
        Ok(store::Linking::Gone | store::Linking::Linked { .. }) => {
            return to_app(Failed::Denied("session_not_found"));
        }
        Err(_) => return to_app(Failed::Unavailable),
    };
    let id = Uuid::now_v7();
    let Some(challenge) = &app.challenge else {
        if store::wait_link(&mut conn, id, &l, None, None).await.is_err() {
            return to_app(Failed::Unavailable);
        }
        return link_ask_page(ctx, client, (pre, app, &account), person, name, id);
    };
    let Ok(token) = flow::new_token() else { return to_app(Failed::Unavailable) };
    let code = format!("{}{token}", crate::enduser::gotrue::LINK_CODE);
    if store::wait_link(&mut conn, id, &l, Some(&app_ctx.bound_hash(&code)), Some(challenge)).await.is_err() {
        return to_app(Failed::Unavailable);
    }
    match web::redirect_with(&app.redirect(), &[("code", &code)]) {
        Some(location) => see_other(&location, &[]),
        None => to_app(Failed::Unavailable),
    }
}

/// What the page of a `linkIdentity` without PKCE carries: the waiting
/// link and its flow, bound to this browser.
#[derive(serde::Serialize, serde::Deserialize)]
struct LinkAsk {
    #[serde(rename = "i")]
    id: Uuid,
    #[serde(rename = "a")]
    app: AppFlow,
    #[serde(rename = "t")]
    issued_at: i64,
}

/// "Connect GitHub (octo@…) to sari@… at Shop?": both accounts named, with
/// yes and no.
fn link_ask_page(
    ctx: &Ctx,
    client: &Client,
    (pre, app, account): (&str, &AppFlow, &str),
    person: &Person,
    name: &str,
    id: Uuid,
) -> Response {
    let lang = ctx.lang(None);
    let ask = LinkAsk { id, app: app.clone(), issued_at: OffsetDateTime::now_utc().unix_timestamp() };
    let sealed = ctx.macs.seal_json(LINK_APP, pre, &ask);
    let mut page = Page::new(lang);
    let title = page.t(T::LinkAppTitle).replace("{name}", name);
    let account = if account.is_empty() { page.t(T::GuestAccount) } else { account };
    let login = person.email.clone().or_else(|| person.name.clone()).unwrap_or_else(|| person.subject.clone());
    // The provider's word last: nothing it says is read as a placeholder.
    let question = page
        .t(T::LinkAppAsk)
        .replace("{name}", name)
        .replace("{account}", account)
        .replace("{app}", &client.branding.app_name)
        .replace("{login}", &login);
    let (yes, no) = (page.t(T::Connect), page.t(T::Cancel));
    page.h1(&title);
    page.p(&question);
    page.form("/signin/provider/link/app", &ctx.macs.csrf(pre), &[("flow", ""), ("link", sealed.as_str())]);
    page.button(yes, Some(("answer", "yes")), false);
    page.button(no, Some(("answer", "no")), true);
    page.end_form();
    let targets: Vec<String> = crate::enduser::pages::form_target(&app.redirect).into_iter().collect();
    html_to(StatusCode::OK, page.render(&title, &ctx.brand(Some(client))), &targets)
}

/// `POST /signin/provider/link/app` (`link`, `answer`): the page's answer.
/// Either answer spends the waiting link; yes writes the identity while the
/// session that asked lives, and the app gets the account's tokens in the
/// fragment; no gives it `access_denied`.
pub async fn link_app(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let expired = || message_page(&ctx, None, c.lang, StatusCode::BAD_REQUEST, T::Expired);
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let ask = form
        .get("link")
        .and_then(|v| ctx.macs.open_json::<LinkAsk>(LINK_APP, &pre, v))
        .filter(|a| now - a.issued_at < LINK_TTL_S);
    let Some(ask) = ask else { return expired() };
    let app = &ask.app;
    let Some(link) = &app.link else { return expired() };
    let (app_ctx, client) = match oauth::app_of(&state, &ctx, app).await {
        Ok(Some(found)) => found,
        Ok(None) => return expired(),
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let name = oauth::provider_on(&ctx.tenant, &client, &app.key)
        .map_or_else(|| app.key.clone(), |configured| configured.record.name.to_string());
    let end = |failed: Failed| match oauth::failed_location(app, &name, &failed) {
        Some(location) => web::to_app(&ctx, c.lang, &location, &[]),
        None => expired(),
    };
    let mut conn = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let project = client.row.project_id;
    let waiting = match store::take_link(&mut conn, project, None, Some(ask.id)).await {
        Ok(Some(waiting)) if waiting.user_id == link.user && waiting.session == link.session => waiting,
        Ok(_) => return expired(),
        Err(err) => return failure_page(&ctx, c.lang, err.into()),
    };
    if form.get("answer").map(String::as_str) != Some("yes") {
        return end(Failed::Declined);
    }
    let user = match store::link_identity(&mut conn, &waiting.identity(project), true).await {
        Ok(store::Linking::Linked { user, tell }) => {
            if tell && !user.email.is_empty() {
                crate::enduser::notices::way_added(
                    &state,
                    &ctx.tenant,
                    c.lang,
                    &user.email,
                    &client.branding.app_name,
                    &name,
                );
            }
            user
        }
        Ok(store::Linking::Taken) => return end(Failed::Denied("identity_already_exists")),
        Ok(store::Linking::AddressTaken) => return end(Failed::Denied("email_exists")),
        Ok(store::Linking::NeedsStep) => return end(Failed::Denied("insufficient_aal")),
        Ok(_) => return end(Failed::Denied("session_not_found")),
        Err(_) => return end(Failed::Unavailable),
    };
    if waiting.address.is_none() {
        // A permanent account: no tokens to this browser. It need not be
        // the one that asked (the start's address opens in any browser for
        // ten minutes, and the page names the account to whoever has it);
        // the session that asked is the app's own, it refreshes and sees
        // the new identity.
        return web::to_app(&ctx, c.lang, &app.redirect(), &[]);
    }
    // A guest account took the address: everything anybody held of it
    // ended in the write, so the account is this browser's alone now.
    let user = match store::user_now(&mut conn, user.id, project).await {
        Ok(Some(user)) => user,
        _ => return end(Failed::Unavailable),
    };
    let back_to = app.redirect();
    let way = Way::oauth(&app.key);
    let finish = AppEnd { redirect: &app.redirect, back_to: &back_to, challenge: None, way, provider_tokens: None };
    match app_end(&state, &app_ctx, &mut conn, &client, &user, &finish, None).await {
        Ok(location) => web::to_app(&ctx, c.lang, &location, &[]),
        Err(_) => end(Failed::Unavailable),
    }
}

/// The session of `user` for the app of the flow, and where its end is.
async fn app_finish(
    state: &AppState,
    app_ctx: &Ctx,
    conn: &mut Conn,
    client: &Client,
    (app, tokens): (&AppFlow, Option<&ProviderTokens>),
    user: &User,
) -> Result<String, Failed> {
    // A proven person takes over the account that waits here for the
    // address (docs/auth-parity.md rules 2 and 3), as a mailed link does:
    // what somebody set up there without proof ends.
    if user.email_verified {
        use crate::enduser::member::{Waiting, join_waiting};
        match join_waiting(conn, client.row.project_id, user.id, &user.email).await {
            Ok(Waiting::Banned | Waiting::Joined { banned: true }) => return Err(Failed::Denied("user_banned")),
            Ok(_) => {}
            Err(_) => return Err(Failed::Unavailable),
        }
    }
    let back_to = app.redirect();
    let end = AppEnd {
        redirect: &app.redirect,
        back_to: &back_to,
        challenge: app.challenge.as_deref(),
        way: Way::oauth(&app.key),
        provider_tokens: tokens,
    };
    match app_end(state, app_ctx, conn, client, user, &end, None).await {
        Ok(location) => Ok(location),
        // A closed project that the person has no account in, as GoTrue's
        // `signup_disabled`; a ban of the project.
        Err(err) if err.code() == "otp_expired" => Err(Failed::Denied("signup_disabled")),
        Err(err) if err.code() == "user_banned" => Err(Failed::Denied("user_banned")),
        Err(_) => Err(Failed::Unavailable),
    }
}

/// The app of a link form's person, when it came in an app's flow: its
/// API host's context and client, and the page's context for that app;
/// the expired page when the app went away.
async fn app_of_person(
    state: &AppState,
    ctx: &Ctx,
    p: &Person,
    c: Context,
) -> Result<(Context, Option<(Ctx, std::sync::Arc<Client>)>), Response> {
    let Some(app) = &p.app else { return Ok((c, None)) };
    let (app_ctx, client) = match oauth::app_of(state, ctx, app).await {
        Ok(Some(found)) => found,
        Ok(None) => return Err(message_page(ctx, None, c.lang, StatusCode::BAD_REQUEST, T::Expired)),
        Err(err) => return Err(failure_page(ctx, c.lang, err)),
    };
    let c = context(state, ctx, None, Some(&client.id().to_owned())).await?;
    Ok((c, Some((app_ctx, client))))
}

/// The code proved the address of an app's flow: then as an address the
/// provider owns (a sign-in with proof; the identity becomes the
/// person's), and the end at the app. A form post ends there with a
/// refresh page.
async fn app_verified(
    state: &AppState,
    (ctx, app_ctx): (&Ctx, &Ctx),
    client: &Client,
    c: &Context,
    conn: &mut Conn,
    p: &Person,
) -> Response {
    let Some(app) = &p.app else { return message_page(ctx, None, c.lang, StatusCode::BAD_REQUEST, T::Expired) };
    let name = name_of(c, p);
    let email = p.email.as_deref().unwrap_or("");
    let open = crate::enduser::gotrue::signup_open(app_ctx, client);
    let project = Some(client.row.project_id);
    let user = match store::user_by_verified_email(conn, &ctx.macs, email, open, "email", project).await {
        Ok(Some(_)) => match link(conn, p, None).await {
            Ok(Some(user)) if user.active() => Ok(user),
            Ok(Some(_)) => Err(Failed::Denied("user_banned")),
            Ok(None) => Err(Failed::Denied("identity_already_exists")),
            Err(_) => Err(Failed::Unavailable),
        },
        Ok(None) => Err(Failed::Denied("signup_disabled")),
        Err(_) => Err(Failed::Unavailable),
    };
    let location = match user {
        Ok(user) => app_finish(state, app_ctx, conn, client, (app, None), &user).await,
        Err(failed) => Err(failed),
    };
    match location.or_else(|failed| oauth::failed_location(app, &name, &failed).ok_or(())) {
        Ok(location) => web::to_app(ctx, c.lang, &location, &[]),
        Err(()) => message_page(ctx, Some(client), c.lang, StatusCode::BAD_REQUEST, T::BadRequest),
    }
}

/// Where a link form may end: an app's flow at the app, else the page's.
fn targets(c: &Context, p: &Person) -> Vec<String> {
    match &p.app {
        Some(app) => crate::enduser::pages::form_target(&app.redirect).into_iter().collect(),
        None => c.form_targets(),
    }
}

/// Where a provider's person signs in: the workspace's pages, or an app's
/// own flow in its project (auth.md "Phase A provider calls (A6)", who
/// signs in).
#[derive(Clone, Copy)]
enum Place {
    /// A session there means a proven address (docs/auth-parity.md rule 5).
    Pages { signup_open: bool },
    App {
        project: Uuid,
        /// New people and accounts may be made.
        open: bool,
        /// Made at a preview's address.
        preview: bool,
    },
}

enum Known {
    /// The identity is an account's of the app's project: its holder.
    Account(User),
    /// The identity is a person's: that person.
    Linked(User),
    /// A new user, created with the identity.
    Created(User),
    /// The email has an account without this identity: proof needed.
    Exists,
    /// Unknown, and sign-up is closed.
    Closed,
    /// Unknown, and the provider gave no address.
    NoAddress,
    /// A ban kept for the address came back with the new account.
    Banned,
    /// Unknown, and the provider is not authoritative for the address: a
    /// code proves it, then the person is made ([`link_verify`]).
    Unproven,
}

/// The identity's columns as statements take them: provider key, issuer
/// (`None` for a preset), subject.
fn identity(p: &Person) -> Vec<Option<String>> {
    params![p.key, p.issuer, p.subject]
}

/// Who signs in at an app where no page of ours is on the way
/// (`signInWithIdToken`): the callback's rules ([`known`]), and where the
/// callback shows the code page, `provider_email_needs_verification`, with
/// nothing mailed. A proven person takes over the account that waits for
/// the address here, as at the callback. The user, or the refusal's
/// `error_code`.
pub(crate) async fn app_without_page(
    conn: &mut Conn,
    macs: &flow::Macs,
    p: &Person,
    (project, open, preview): (Uuid, bool, bool),
) -> AppResult<Result<User, &'static str>> {
    const PROOF: &str = "provider_email_needs_verification";
    let user = match known(conn, macs, p, Place::App { project, open, preview }).await? {
        Known::Account(user) if user.active() => user,
        Known::Linked(user) if user.active() && user.email_verified => user,
        Known::Created(user) => user,
        Known::Linked(user) if user.active() => return Ok(Err(PROOF)),
        Known::Account(_) | Known::Linked(_) | Known::Banned => return Ok(Err("user_banned")),
        Known::Closed => return Ok(Err("signup_disabled")),
        Known::NoAddress | Known::Exists | Known::Unproven => return Ok(Err(PROOF)),
    };
    if user.email_verified {
        use crate::enduser::member::{Waiting, join_waiting};
        if let Waiting::Banned | Waiting::Joined { banned: true } =
            join_waiting(conn, project, user.id, &user.email).await?
        {
            return Ok(Err("user_banned"));
        }
    }
    Ok(Ok(user))
}

/// Who the provider's person is, in this order (auth.md "Phase A provider
/// calls (A6)", who signs in): in an app's place first the identity of an
/// account of its project; then a person's identity, whose address and last
/// sign-in are kept current in the same statement; then by the address.
///
/// - On the pages a new person is made (email verified as the provider
///   says) when the provider owns the address, it is unknown and sign-up is
///   open; any other address needs proof first.
/// - In an app's place an owned address is a sign-in with proof (the
///   person is found or made, and the identity becomes theirs); a verified
///   one that no account of the project has makes a new account at once,
///   confirmed outside, which joins nobody; any other needs proof first.
async fn known(conn: &mut Conn, macs: &flow::Macs, p: &Person, place: Place) -> AppResult<Known> {
    let project = match place {
        Place::App { project, .. } => Some(project),
        Place::Pages { .. } => None,
    };
    let mut values = identity(p);
    values.extend(params![p.email, project]);
    let found: Value = conn
        .query_one(
            &format!(
                "WITH a AS (UPDATE auth.identities SET email = coalesce($4, email), last_sign_in_at = now(), \
                                   updated_at = now() \
                             WHERE $5::uuid IS NOT NULL AND provider = $1 AND issuer IS NOT DISTINCT FROM $2 \
                               AND subject = $3 AND project_id = $5::uuid RETURNING user_id), \
                      i AS (UPDATE auth.identities SET email = coalesce($4, email), last_sign_in_at = now(), \
                                   updated_at = now() \
                             WHERE provider = $1 AND issuer IS NOT DISTINCT FROM $2 AND subject = $3 \
                               AND project_id IS NULL AND NOT EXISTS (SELECT 1 FROM a) RETURNING user_id) \
                 SELECT jsonb_build_object( \
                   'account', (SELECT {account} FROM a JOIN auth.users u ON u.id = a.user_id LIMIT 1), \
                   'linked', (SELECT {USER_JSON} FROM i JOIN auth.users u ON u.id = i.user_id LIMIT 1), \
                   'exists', EXISTS (SELECT 1 FROM auth.users WHERE email = $4), \
                   'here', EXISTS (SELECT 1 FROM auth.consents WHERE project_id = $5::uuid AND email = $4))",
                account = store::user_json_in("$5::uuid"),
            ),
            values,
        )
        .await?;
    let user = |name: &str| -> AppResult<Option<User>> {
        match found.get(name).filter(|u| !u.is_null()) {
            Some(user) => Ok(Some(serde_json::from_value(user.clone()).map_err(AppError::internal)?)),
            None => Ok(None),
        }
    };
    if let Some(user) = user("account")? {
        return Ok(Known::Account(user));
    }
    if let Some(user) = user("linked")? {
        return Ok(Known::Linked(user));
    }
    // An identity nobody knows needs an address to join or make a person.
    let Some(email) = p.email.as_deref() else { return Ok(Known::NoAddress) };
    let (project, open, preview) = match place {
        Place::Pages { signup_open } => return pages_person(conn, macs, p, email, &found, signup_open).await,
        Place::App { project, open, preview } => (project, open, preview),
    };
    // No word on the address that counts: proof first, always.
    if !p.email_verified {
        return Ok(Known::Unproven);
    }
    if p.authoritative {
        // A sign-in with proof (rules 2 and 3); an account that waits for
        // the address makes its person even when sign-up is closed.
        if store::user_by_verified_email(conn, macs, email, open, "email", Some(project)).await?.is_none() {
            return Ok(Known::Closed);
        }
        return Ok(link(conn, p, None).await?.map_or(Known::Exists, Known::Linked));
    }
    // Verified, not owned: an account here (a waiting one too) needs the
    // code; else a new account, which opens nothing that is there.
    if found["here"].as_bool().unwrap_or(true) {
        return Ok(Known::Exists);
    }
    if !open {
        return Ok(Known::Closed);
    }
    let nothing = serde_json::json!({});
    let account = store::NewAccount {
        project,
        email: Some(email),
        metadata: &nothing,
        password_hash: None,
        scopes: crate::enduser::gotrue::SCOPE,
        preview,
        outside: Some(store::Outside { provider: &p.key, issuer: p.issuer.as_deref(), subject: &p.subject }),
        key: None,
    };
    Ok(match store::create_account(conn, macs, &account).await? {
        Some(made) if made.banned => Known::Banned,
        Some(made) => Known::Created(User {
            id: made.holder,
            email: email.to_owned(),
            email_verified: false,
            name: None,
            picture: None,
            status: "active".to_owned(),
        }),
        // Made in the meantime by another sign-in: proven like any other.
        None => Known::Exists,
    })
}

/// [`known`] on the pages, for an unknown identity with an address.
async fn pages_person(
    conn: &mut Conn,
    macs: &flow::Macs,
    p: &Person,
    email: &str,
    found: &Value,
    signup_open: bool,
) -> AppResult<Known> {
    // Where the provider is no proof, the answer must not tell whether the
    // address has a person or sign-up is closed (rule 6): the same code page
    // for all, and "cannot sign in" only after the code.
    if !p.authoritative {
        return Ok(Known::Unproven);
    }
    if found["exists"].as_bool().unwrap_or(true) {
        return Ok(Known::Exists);
    }
    if !signup_open {
        return Ok(Known::Closed);
    }
    let id = Uuid::now_v7();
    let given = store::give_back_bans(macs, email, None);
    let mut values = params![id, email, p.email_verified, p.name, p.picture];
    values.extend(identity(p));
    let mut statements = vec![crate::wsdb::statement(
        "WITH u AS (INSERT INTO auth.users (id, email, email_verified, name, picture_url) \
                    VALUES ($1, $2, $3::boolean, $4, $5) ON CONFLICT (email) DO NOTHING RETURNING id) \
         INSERT INTO auth.identities (user_id, provider, issuer, subject, email, last_sign_in_at) \
         SELECT id, $6, $7, $8, $2, now() FROM u ON CONFLICT DO NOTHING",
        values,
    )];
    statements.push(crate::wsdb::statement(&given.0, given.1.clone()));
    let select = format!("SELECT {USER_JSON} FROM auth.users u WHERE u.id = $1");
    statements.push(crate::wsdb::statement(&select, params![id]));
    let results = conn.run(&statements).await?;
    let created = results.last().map(crate::wsdb::rows::<User>).transpose()?.and_then(|r| r.into_iter().next());
    // Created in the meantime by another sign-in: prove it like any other.
    Ok(created.map_or(Known::Exists, Known::Created))
}

/// Stores the identity for the person of its address and returns that
/// user; `None` when the identity is another person's, or when the password
/// that proved the address does not count any more (its `attempt` is over).
/// A person may have more than one login of a provider (docs/auth-parity.md
/// "One address, one account").
async fn link(conn: &mut Conn, p: &Person, attempt: Option<&Attempt>) -> AppResult<Option<User>> {
    let Some(email) = p.email.as_deref() else { return Ok(None) };
    let mut insert = params![email];
    insert.extend(identity(p));
    insert.extend(Attempt::params(attempt));
    let mut select = identity(p);
    select.extend(params![email]);
    let results = conn
        .run(&[
            crate::wsdb::statement("SELECT 1 FROM auth.users WHERE email = $1 FOR NO KEY UPDATE", params![email]),
            crate::wsdb::statement(
                &store::add_event(
                    &format!(
                        "i AS (INSERT INTO auth.identities (user_id, provider, issuer, subject, email, set_by, \
                                                            last_sign_in_at) \
                               SELECT u.id, $2, $3, $4, $1, 'user', now() FROM auth.users u \
                                WHERE u.email = $1 AND {} \
                               ON CONFLICT DO NOTHING RETURNING user_id), ",
                        Attempt::good_sql("u.id", 5)
                    ),
                    "SELECT c.project_id, c.user_id FROM i JOIN auth.consents c ON c.user_id = i.user_id",
                    "way_added",
                    "user",
                    Some(way(p)),
                ),
                insert,
            ),
            crate::wsdb::statement(
                &format!(
                    "SELECT {USER_JSON} FROM auth.identities i JOIN auth.users u ON u.id = i.user_id \
                      WHERE i.provider = $1 AND i.issuer IS NOT DISTINCT FROM $2 AND i.subject = $3 \
                        AND i.project_id IS NULL AND u.email = $4"
                ),
                select,
            ),
        ])
        .await?;
    Ok(results.last().map(crate::wsdb::rows::<User>).transpose()?.and_then(|r| r.into_iter().next()))
}

/// "This email has an account: prove it is yours once."
#[allow(clippy::too_many_arguments)]
async fn link_page(
    ctx: &Ctx,
    c: &Context,
    pre: &str,
    p: &Person,
    name: &str,
    conn: &mut Conn,
    error: Option<T>,
    status: StatusCode,
) -> Response {
    let email = p.email.as_deref().unwrap_or("");
    // The password is offered only where the provider called the address
    // verified; otherwise the page is the same whoever has the address.
    // An app's flow proves the address with the code only.
    let has_password = p.app.is_none()
        && p.email_verified
        && conn
            .query_one::<Value>(
                "SELECT jsonb_build_object('p', EXISTS (SELECT 1 FROM auth.users u JOIN auth_private.passwords pw \
                                                       ON pw.user_id = u.id \
                                                    WHERE u.email = $1 AND u.email_verified))",
                params![email],
            )
            .await
            .map(|v| v["p"].as_bool().unwrap_or(false))
            .unwrap_or(false);
    let sealed = ctx.macs.seal_json(LINK, pre, p);
    let csrf = ctx.macs.csrf(pre);
    let mut page = Page::new(c.lang);
    let title = page.t(T::ProviderLinkTitle).replace("{name}", name);
    page.h1(&title);
    page.error(error.map(|e| page.t(e)));
    page.p(page.t(if p.app.is_some() { T::ProviderLinkAskCode } else { T::ProviderLinkAsk }));
    page.p(email);
    let hidden = [("flow", c.sealed.as_str()), ("link", sealed.as_str())];
    if has_password {
        page.form("/signin/provider/link", &csrf, &hidden);
        page.input(
            page.t(T::Password),
            "password",
            "password",
            "",
            "autocomplete=\"current-password\" maxlength=\"128\"",
        );
        page.button(page.t(T::Continue), None, false);
        page.end_form();
    }
    page.form("/signin/provider/link/code", &csrf, &hidden);
    page.button(page.t(T::SendCode), None, has_password);
    page.end_form();
    if p.app.is_none() {
        page.link(&c.href("signin"), page.t(T::StartOver));
    }
    html_to(status, page.render(&title, &ctx.brand(c.client.as_deref())), &targets(c, p))
}

/// The person of a link form, still fresh and with an address.
fn person_of(ctx: &Ctx, pre: &str, form: &std::collections::HashMap<String, String>) -> Option<Person> {
    let p: Person = ctx.macs.open_json(LINK, pre, form.get("link")?)?;
    (OffsetDateTime::now_utc().unix_timestamp() - p.issued_at < LINK_TTL_S && p.email.is_some()).then_some(p)
}

/// The way an account event names: a preset's key, or `custom`. Static:
/// it is part of the statement's text, so nothing of a setting goes in.
fn way(p: &Person) -> &'static str {
    crate::enduser::providers::PRESETS.iter().find(|k| **k == p.key).copied().unwrap_or("custom")
}

/// The provider's name for a link page (the key when it is gone).
fn name_of(c: &Context, p: &Person) -> String {
    shown(c, &p.key).map_or_else(|| p.key.clone(), |configured| configured.record.name.to_string())
}

/// What a link code is for: this identity only. `/signin/code` refuses it
/// (no sign-in intent).
fn link_flow(p: &Person) -> String {
    let identity = format!("{}\0{}\0{}", p.key, p.issuer.as_deref().unwrap_or(""), p.subject);
    format!("plink|{}", data_encoding::HEXLOWER.encode(&sha256(identity.as_bytes())))
}

/// Links `p` to the person of its address, who proved it with a code, and
/// signs them in.
async fn linked(state: &AppState, ctx: &Ctx, c: &Context, conn: &mut Conn, p: &Person) -> Response {
    match link(conn, p, None).await {
        Ok(Some(user)) if user.active() => signed_in(state, ctx, conn, c, &user, "otp".into()).await,
        Ok(_) => message_page(ctx, c.client.as_deref(), c.lang, StatusCode::FORBIDDEN, T::CannotSignIn),
        Err(err) => failure_page(ctx, c.lang, err),
    }
}

/// Links `p` to `user`, whose password was typed, and signs them in. `None`:
/// the attempt is over, which counts and answers like a wrong password.
async fn linked_by_password(
    state: &AppState,
    ctx: &Ctx,
    c: &Context,
    conn: &mut Conn,
    p: &Person,
    user: &User,
    attempt: &Attempt,
) -> AppResult<Option<Response>> {
    let page = match link(conn, p, Some(attempt)).await? {
        Some(user) if user.active() => open_session(state, ctx, conn, c, &user, "pwd".into(), Some(attempt)).await,
        _ => attempt
            .good(conn, user.id)
            .await?
            .then(|| message_page(ctx, c.client.as_deref(), c.lang, StatusCode::FORBIDDEN, T::CannotSignIn)),
    };
    if page.is_none() {
        attempt.failed(conn).await?;
    }
    Ok(page)
}

/// `POST /signin/provider/link` (`link`, `password`): the password proves
/// the account; the identity is linked and the user signed in.
pub async fn link_password(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    // An app's flow proves the address with the code only: a password of
    // the workspace's pages opens nothing there.
    let Some(p) = person_of(&ctx, &pre, &form).filter(|p| p.app.is_none()) else {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::Expired);
    };
    let name = name_of(&c, &p);
    let email = p.email.clone().unwrap_or_default();
    let password = form.get("password").cloned().unwrap_or_default();
    let outcome = if password.is_empty() || password.len() > super::PASSWORD_MAX * 4 {
        Ok(PasswordOutcome::Wrong)
    } else {
        check_password(&state, &ctx, &email, password, Recheck::Here, None, store::PasswordWay::Pages).await
    };
    let mut conn = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let bad = (Some(T::BadCredentials), StatusCode::UNAUTHORIZED);
    let (error, status) = match outcome {
        // A password proves no address nobody proved (an import's): the
        // code does (the page then offers only the code).
        Ok(PasswordOutcome::Valid { user, .. }) if !user.email_verified => (None, StatusCode::OK),
        Ok(PasswordOutcome::Valid { user, attempt, .. }) => {
            match linked_by_password(&state, &ctx, &c, &mut conn, &p, &user, &attempt).await {
                Ok(Some(page)) => return page,
                Ok(None) => bad,
                Err(err) => return failure_page(&ctx, c.lang, err),
            }
        }
        Ok(PasswordOutcome::TooMany) => (Some(T::TooMany), StatusCode::TOO_MANY_REQUESTS),
        Ok(PasswordOutcome::Wrong | PasswordOutcome::Inactive | PasswordOutcome::NotConfirmed) => bad,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    link_page(&ctx, &c, &pre, &p, &name, &mut conn, error, status).await
}

/// `POST /signin/provider/link/code` (`link`): a code to the account's
/// address, for this browser.
pub async fn link_code(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let Some(p) = person_of(&ctx, &pre, &form) else {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::Expired);
    };
    let (c, app) = match app_of_person(&state, &ctx, &p, c).await {
        Ok(found) => found,
        Err(page) => return page,
    };
    // Whose code it is: the workspace's pages, or the app's project.
    let (allow_new, place) = match &app {
        Some((app_ctx, client)) => {
            (crate::enduser::gotrue::signup_open(app_ctx, client), client.branding.app_name.clone())
        }
        None => (c.signup_open(&ctx), ctx.tenant.workspace_name.clone()),
    };
    let mut conn = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let code_id = Uuid::now_v7();
    match send_code(&state, &ctx, (&c, allow_new, place.as_str()), &mut conn, &pre, &p, code_id).await {
        // Not sent (limits): the same page; the code just never arrives.
        Ok(()) => code_page(&ctx, &c, (pre.as_str(), &p), &form, code_id, None, StatusCode::OK),
        Err(err) => failure_page(&ctx, c.lang, err),
    }
}

async fn send_code(
    state: &AppState,
    ctx: &Ctx,
    (c, allow_new, place): (&Context, bool, &str),
    conn: &mut Conn,
    pre: &str,
    p: &Person,
    code_id: Uuid,
) -> AppResult<()> {
    let Some(email) = p.email.as_deref() else { return Ok(()) };
    let Some(sender) = mail::sender(state, &ctx.tenant) else { return Err(AppError::database_unavailable()) };
    let ws = ctx.tenant.workspace_id;
    if sender.instance && !state.enduser.limits.mail(ws) {
        crate::enduser::limit_tripped(state, ws, "mail");
        return Ok(());
    }
    // The plan's hourly quota of the instance's sender (platform::mail_quota).
    if sender.instance {
        crate::platform::mail_quota::take(state, ctx.tenant.workspace_id).await?;
    }
    let code = six_digits()?;
    let hex = data_encoding::HEXLOWER;
    let created = store::create_code(
        conn,
        &store::NewCode {
            id: code_id,
            email,
            purpose: "signin",
            code_hash: &hex.encode(&ctx.macs.code_hash(code_id, &code)),
            link_hash: &hex.encode(&random_array::<32>()?),
            browser_hash: &token_hash(pre),
            flow: &link_flow(p),
            // An unknown address gets it when sign-up is open: the code then
            // makes the person (`link_verify`).
            allow_new,
            link_minutes: store::CODE_MINUTES,
            project: None,
        },
    )
    .await?;
    if !created.live() {
        return Ok(());
    }
    let name = name_of(c, p);
    let (subject, intro, valid) = match c.lang {
        crate::enduser::pages::Lang::En => (
            format!("Connect {name} to your {place} account"),
            format!("Use this code to connect your {name} account:"),
            "The code is valid for 10 minutes. If you did not ask for it, you can ignore this email.",
        ),
        crate::enduser::pages::Lang::Id => (
            format!("Hubungkan {name} ke akun {place} Anda"),
            format!("Gunakan kode ini untuk menghubungkan akun {name} Anda:"),
            "Kode berlaku 10 menit. Jika Anda tidak memintanya, abaikan email ini.",
        ),
    };
    let message = mail::plain_mail(&sender, email, subject, &[intro.as_str(), valid], Some(&code));
    state.mailer.send(message, Priority::Code).map_err(|_| AppError::database_unavailable())
}

fn code_page(
    ctx: &Ctx,
    c: &Context,
    (pre, p): (&str, &Person),
    form: &std::collections::HashMap<String, String>,
    code_id: Uuid,
    error: Option<T>,
    status: StatusCode,
) -> Response {
    let mut page = Page::new(c.lang);
    let title = page.t(T::CodeSentTitle);
    page.h1(title);
    page.error(error.map(|e| page.t(e)));
    page.p(page.t(T::CodeSent));
    let id = code_id.to_string();
    let link = form.get("link").map(String::as_str).unwrap_or("");
    page.form(
        "/signin/provider/link/verify",
        &ctx.macs.csrf(pre),
        &[("flow", c.sealed.as_str()), ("link", link), ("code_id", &id)],
    );
    page.input(
        page.t(T::Code),
        "code",
        "text",
        "",
        "inputmode=\"numeric\" autocomplete=\"one-time-code\" pattern=\"[0-9]{6}\" maxlength=\"6\"",
    );
    page.button(page.t(T::Verify), None, false);
    page.end_form();
    if p.app.is_none() {
        page.link(&c.href("signin"), page.t(T::StartOver));
    }
    html_to(status, page.render(title, &ctx.brand(c.client.as_deref())), &targets(c, p))
}

/// `POST /signin/provider/link/verify` (`link`, `code_id`, `code`).
pub async fn link_verify(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let Some(p) = person_of(&ctx, &pre, &form) else {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::Expired);
    };
    let (c, app) = match app_of_person(&state, &ctx, &p, c).await {
        Ok(found) => found,
        Err(page) => return page,
    };
    let email = p.email.clone().unwrap_or_default();
    let code_id = form.get("code_id").and_then(|id| Uuid::try_parse(id).ok()).unwrap_or_else(Uuid::nil);
    let code = form.get("code").map(|c| c.trim().to_owned()).unwrap_or_default();
    let wrong = || code_page(&ctx, &c, (pre.as_str(), &p), &form, code_id, Some(T::BadCode), StatusCode::UNAUTHORIZED);
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return wrong();
    }
    let mut conn = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let row = match store::code_attempt(&mut conn, code_id, &token_hash(&pre)).await {
        Ok(Some(row)) => row,
        Ok(None) => return wrong(),
        Err(err) => return failure_page(&ctx, c.lang, err.into()),
    };
    let expected = data_encoding::HEXLOWER.encode(&ctx.macs.code_hash(code_id, &code));
    let same_link = row.flow == link_flow(&p) && row.email == email;
    if !same_link || !bool::from(expected.as_bytes().ct_eq(row.code_hash.as_bytes())) {
        return wrong();
    }
    match store::consume_code(&mut conn, code_id).await {
        Ok(true) => {
            if let Some((app_ctx, client)) = &app {
                return app_verified(&state, (&ctx, app_ctx), client, &c, &mut conn, &p).await;
            }
            // The code proved the address: it is marked, and the person is
            // made when there is none and sign-up is open.
            match store::user_by_verified_email(&mut conn, &ctx.macs, &email, c.signup_open(&ctx), "email", None).await
            {
                Ok(_) => linked(&state, &ctx, &c, &mut conn, &p).await,
                Err(err) => failure_page(&ctx, c.lang, err.into()),
            }
        }
        Ok(false) => wrong(),
        Err(err) => failure_page(&ctx, c.lang, err.into()),
    }
}
