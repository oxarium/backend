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

use super::{Context, PasswordOutcome, Post, Recheck, check_password, context, post, signed_in, six_digits};
use crate::crypto::{random_array, sha256};
use crate::enduser::flow::{self, token_hash};
use crate::enduser::gotrue::oauth::{self, AppFlow};
use crate::enduser::pages::{Page, T, html_to};
use crate::enduser::provider::{self, Callback, Configured, Pending, Person, STATE_TTL_S};
use crate::enduser::store::{self, USER_JSON, User};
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
    // An app's flow ends at the app, not on these pages; until that end is
    // served, it ends here.
    if pending.app.is_some() {
        return expired();
    }
    let given = q.get("state").map(String::as_str).unwrap_or("");
    if given.len() != pending.state.len() || !bool::from(given.as_bytes().ct_eq(pending.state.as_bytes())) {
        return expired();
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
        Ok(person) => person,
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
    match known(&mut conn, &ctx.macs, &person, c.signup_open(ctx)).await {
        Ok(Known::Linked(user)) | Ok(Known::Created(user)) if user.active() && user.email_verified => {
            signed_in(state, ctx, &mut conn, c, &user, "fed").await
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

enum Known {
    /// The identity is known: its user.
    Linked(User),
    /// A new user, created with the identity.
    Created(User),
    /// The email has an account without this identity: proof needed.
    Exists,
    /// Unknown, and sign-up is closed; or unknown without an address.
    Closed,
    /// Unknown, and the provider is not authoritative for the address: a
    /// code proves it, then the person is made ([`link_verify`]).
    Unproven,
}

/// The identity's columns as statements take them: provider key, issuer
/// (`None` for a preset), subject.
fn identity(p: &Person) -> Vec<Option<String>> {
    params![p.key, p.issuer, p.subject]
}

/// Finds the identity's user (the person's identity, not an account's) and
/// keeps its address and last sign-in current in the same statement;
/// creates the user (email verified as the provider says) when the email is
/// unknown, the provider owns it and sign-up is open, and gives a ban kept
/// for it back.
async fn known(conn: &mut Conn, macs: &flow::Macs, p: &Person, signup_open: bool) -> AppResult<Known> {
    let mut values = identity(p);
    values.extend(params![p.email]);
    let found: Value = conn
        .query_one(
            &format!(
                "WITH i AS (UPDATE auth.identities SET email = coalesce($4, email), last_sign_in_at = now(), \
                                   updated_at = now() \
                             WHERE provider = $1 AND issuer IS NOT DISTINCT FROM $2 AND subject = $3 \
                               AND project_id IS NULL RETURNING user_id) \
                 SELECT jsonb_build_object( \
                   'linked', (SELECT {USER_JSON} FROM i JOIN auth.users u ON u.id = i.user_id LIMIT 1), \
                   'exists', EXISTS (SELECT 1 FROM auth.users WHERE email = $4))"
            ),
            values,
        )
        .await?;
    if let Some(user) = found.get("linked").filter(|u| !u.is_null()) {
        return Ok(Known::Linked(serde_json::from_value(user.clone()).map_err(AppError::internal)?));
    }
    // An identity nobody knows needs an address to join or make a person.
    let Some(email) = p.email.as_deref() else { return Ok(Known::Closed) };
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
/// user; `None` when the identity is another person's. A person may have
/// more than one login of a provider (docs/auth-parity.md "One address, one
/// account").
async fn link(conn: &mut Conn, p: &Person) -> AppResult<Option<User>> {
    let Some(email) = p.email.as_deref() else { return Ok(None) };
    let mut insert = params![email];
    insert.extend(identity(p));
    let mut select = identity(p);
    select.extend(params![email]);
    let results = conn
        .run(&[
            crate::wsdb::statement(
                &store::add_event(
                    "i AS (INSERT INTO auth.identities (user_id, provider, issuer, subject, email, set_by, \
                                                        last_sign_in_at) \
                           SELECT id, $2, $3, $4, $1, 'user', now() FROM auth.users WHERE email = $1 \
                           ON CONFLICT DO NOTHING RETURNING user_id), ",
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
    let has_password = p.email_verified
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
    page.p(page.t(T::ProviderLinkAsk));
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
    page.link(&c.href("signin"), page.t(T::StartOver));
    html_to(status, page.render(&title, &ctx.brand(c.client.as_deref())), &c.form_targets())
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

async fn linked(state: &AppState, ctx: &Ctx, c: &Context, conn: &mut Conn, p: &Person, amr: &str) -> Response {
    match link(conn, p).await {
        Ok(Some(user)) if user.active() => signed_in(state, ctx, conn, c, &user, amr).await,
        Ok(_) => message_page(ctx, c.client.as_deref(), c.lang, StatusCode::FORBIDDEN, T::CannotSignIn),
        Err(err) => failure_page(ctx, c.lang, err),
    }
}

/// `POST /signin/provider/link` (`link`, `password`): the password proves
/// the account; the identity is linked and the user signed in.
pub async fn link_password(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let Some(p) = person_of(&ctx, &pre, &form) else {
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
    let again = |error, status| (error, status);
    let retry = match outcome {
        // A password proves no address nobody proved (an import's): the
        // code does (the page then offers only the code).
        Ok(PasswordOutcome::Valid { user, .. }) if !user.email_verified => Some(again(None, StatusCode::OK)),
        Ok(PasswordOutcome::Valid { .. }) => None,
        Ok(PasswordOutcome::TooMany) => Some(again(Some(T::TooMany), StatusCode::TOO_MANY_REQUESTS)),
        Ok(PasswordOutcome::Wrong | PasswordOutcome::Inactive | PasswordOutcome::NotConfirmed) => {
            Some(again(Some(T::BadCredentials), StatusCode::UNAUTHORIZED))
        }
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    if let Some((error, status)) = retry {
        return link_page(&ctx, &c, &pre, &p, &name, &mut conn, error, status).await;
    }
    linked(&state, &ctx, &c, &mut conn, &p, "pwd").await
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
    let mut conn = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let code_id = Uuid::now_v7();
    match send_code(&state, &ctx, &c, &mut conn, &pre, &p, code_id).await {
        // Not sent (limits): the same page; the code just never arrives.
        Ok(()) => code_page(&ctx, &c, &pre, &form, code_id, None, StatusCode::OK),
        Err(err) => failure_page(&ctx, c.lang, err),
    }
}

async fn send_code(
    state: &AppState,
    ctx: &Ctx,
    c: &Context,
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
            allow_new: c.signup_open(ctx),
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
            format!("Connect {name} to your {} account", ctx.tenant.workspace_name),
            format!("Use this code to connect your {name} account:"),
            "The code is valid for 10 minutes. If you did not ask for it, you can ignore this email.",
        ),
        crate::enduser::pages::Lang::Id => (
            format!("Hubungkan {name} ke akun {} Anda", ctx.tenant.workspace_name),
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
    pre: &str,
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
    page.link(&c.href("signin"), page.t(T::StartOver));
    html_to(status, page.render(title, &ctx.brand(c.client.as_deref())), &c.form_targets())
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
    let email = p.email.clone().unwrap_or_default();
    let code_id = form.get("code_id").and_then(|id| Uuid::try_parse(id).ok()).unwrap_or_else(Uuid::nil);
    let code = form.get("code").map(|c| c.trim().to_owned()).unwrap_or_default();
    let wrong = || code_page(&ctx, &c, &pre, &form, code_id, Some(T::BadCode), StatusCode::UNAUTHORIZED);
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
            // The code proved the address: it is marked, and the person is
            // made when there is none and sign-up is open.
            match store::user_by_verified_email(&mut conn, &ctx.macs, &email, c.signup_open(&ctx), "email", None).await
            {
                Ok(_) => linked(&state, &ctx, &c, &mut conn, &p, "otp").await,
                Err(err) => failure_page(&ctx, c.lang, err.into()),
            }
        }
        Ok(false) => wrong(),
        Err(err) => failure_page(&ctx, c.lang, err.into()),
    }
}
