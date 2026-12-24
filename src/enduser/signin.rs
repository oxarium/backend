//! The hosted sign-in pages and their form posts (auth.md "Sign-in
//! methods", "Pages"): email + password, email codes with a magic link,
//! sign-up (a code first, so every email is verified) and password reset
//! (a code, then a new password).
//!
//! No enumeration: a code request always answers "if this address can sign
//! in, we sent a code", and a wrong password answers the same as an
//! unknown email after the same hashing work. Every form post carries the
//! CSRF token of the browser's pre-session.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::response::Response;
use data_encoding::BASE64URL_NOPAD;
use http::{HeaderValue, StatusCode};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::{random_array, sha256};
use crate::enduser::authorize::{continue_flow, csrf_ok};
use crate::enduser::clients::Client;
use crate::enduser::connect;
use crate::enduser::flow::{self, Flow, Ticket, token_hash};
use crate::enduser::limits::{ADDRESS_FAILURES, Guess, USER_FAILURES, address_bytes, failure_key};
use crate::enduser::mail::{self, Purpose};
use crate::enduser::pages::{Lang, Page, T, html_to, origin_of};
use crate::enduser::store;
use crate::enduser::web::{self, Ctx, failure_page, message_page, pairs};
use crate::error::AppResult;
use crate::mailer::Priority;
use crate::service::enduser_auth::Methods;
use crate::state::AppState;
use crate::wsdb::Conn;

pub mod provider;

/// auth.md "Sign-in methods": 10–128 characters.
pub const PASSWORD_MIN: usize = 10;
pub const PASSWORD_MAX: usize = 128;

/// The bundled list (AU-08): the 10 000 most common passwords of 10-128
/// characters, lowercased; source and licence in the file's header.
static COMMON_LIST: LazyLock<HashSet<String>> = LazyLock::new(|| decode_common(include_str!("common_passwords.txt")));

/// Front coding (scripts/gen_common_passwords.py): each line is one character
/// for the length shared with the line before (`chr(48 + n)`), then the rest.
/// Header lines start with `#`, below `0`, so no entry is mistaken for one.
fn decode_common(text: &str) -> HashSet<String> {
    let mut set = HashSet::with_capacity(10_000);
    let mut previous = String::new();
    for line in text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut chars = line.chars();
        let shared = chars.next().map_or(0, |c| (c as usize).saturating_sub(48));
        let mut word: String = previous.chars().take(shared).collect();
        word.push_str(chars.as_str());
        set.insert(word.clone());
        previous = word;
    }
    set
}

/// Refused as well: a short built-in list, with this region's common ones the bundled list lacks.
const COMMON: &[&str] = &[
    "1234567890",
    "0123456789",
    "0987654321",
    "1111111111",
    "1234512345",
    "12345678910",
    "123456789012",
    "123123123123",
    "qwertyuiop",
    "qwertyuiop123",
    "qwerty12345",
    "qwerty123456",
    "1q2w3e4r5t",
    "1q2w3e4r5t6y",
    "q1w2e3r4t5",
    "q1w2e3r4t5y6",
    "1qaz2wsx3edc",
    "qazwsxedc123",
    "asdfghjkl1",
    "asdfghjkl123",
    "zxcvbnm123",
    "password12",
    "password01",
    "password123",
    "password1234",
    "passw0rd123",
    "p@ssw0rd123",
    "p@ssword123",
    "iloveyou12",
    "iloveyou123",
    "abcdefghij",
    "abc1234567",
    "a123456789",
    "123456789a",
    "1234567890a",
    "987654321a",
    "football123",
    "baseball123",
    "princess123",
    "sunshine123",
    "welcome123",
    "welcome1234",
    "monkey1234",
    "dragon1234",
    "letmein123",
    "superman123",
    "trustno1234",
    "adminadmin",
    "administrator",
    "changeme123",
    "aaaaaaaaaa",
    "secret1234",
    "master1234",
    "shadow1234",
    "michael123",
    "jennifer123",
    "computer123",
    "internet123",
    "indonesia1",
    "indonesia123",
    "bismillah1",
    "bismillah123",
    "jakarta123",
    "sayang1234",
    "rahasia123",
    "katasandi123",
];

/// Whether a new password follows the rules of auth.md.
pub fn password_acceptable(password: &str, email: &str) -> bool {
    let length = password.chars().count();
    if !(PASSWORD_MIN..=PASSWORD_MAX).contains(&length) {
        return false;
    }
    let lower = password.to_lowercase();
    let mut chars = lower.chars();
    let first = chars.next();
    if chars.all(|c| Some(c) == first) || COMMON.contains(&lower.as_str()) || COMMON_LIST.contains(&lower) {
        return false;
    }
    let local = email.split('@').next().unwrap_or("");
    !(local.chars().count() >= 3 && lower.contains(local))
}

/// Why a new password of a project's API is weak, as GoTrue's
/// `weak_password.reasons` (auth.md "Sign-up"): `length` below the
/// project's `min_length` (or above the maximum), `pwned` for the common
/// list or one repeated character, `characters` for the address's local
/// part. Empty: acceptable.
pub fn weak_reasons(password: &str, email: &str, min_length: usize) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    let length = password.chars().count();
    if length < min_length.max(PASSWORD_MIN) || length > PASSWORD_MAX {
        reasons.push("length");
    }
    let lower = password.to_lowercase();
    let mut chars = lower.chars();
    let first = chars.next();
    if chars.all(|c| Some(c) == first) || COMMON.contains(&lower.as_str()) || COMMON_LIST.contains(&lower) {
        reasons.push("pwned");
    }
    let local = email.split('@').next().unwrap_or("");
    if local.chars().count() >= 3 && lower.contains(local) {
        reasons.push("characters");
    }
    reasons
}

/// The page's flow (optional: a sign-in may start on the bare page) and
/// the client it names.
struct Context {
    flow: Option<Flow>,
    sealed: String,
    client: Option<Arc<Client>>,
    methods: Methods,
    /// The sign-in providers this page shows: on for the workspace, with a
    /// client, not turned off by the project.
    providers: Vec<crate::enduser::provider::Configured>,
    /// Their authorization origins, for `form-action` of the page that
    /// shows them.
    provider_origins: Vec<String>,
    lang: Lang,
}

async fn context(
    state: &AppState,
    ctx: &Ctx,
    raw_flow: Option<&String>,
    client_hint: Option<&String>,
) -> Result<Context, Response> {
    let now = OffsetDateTime::now_utc();
    let flow = match raw_flow.filter(|f| !f.is_empty()) {
        Some(raw) => match ctx.macs.open_flow(raw, now) {
            Some(flow) => Some(flow),
            None => return Err(message_page(ctx, None, ctx.lang(None), StatusCode::BAD_REQUEST, T::Expired)),
        },
        None => None,
    };
    let lang = ctx.lang(flow.as_ref());
    let client_id = flow.as_ref().map(|f| f.client_id.as_str()).or(client_hint.map(String::as_str));
    let client = match client_id {
        Some(id) => match web::client_of(state, ctx, id).await {
            Ok(found) => found,
            Err(err) => return Err(failure_page(ctx, lang, err)),
        },
        None => None,
    };
    if flow.is_some() && client.is_none() {
        return Err(message_page(ctx, None, lang, StatusCode::BAD_REQUEST, T::BadClient));
    }
    let workspace = Methods::of(&ctx.tenant.settings);
    let methods = client.as_ref().map_or(workspace, |c| c.methods(workspace));
    let sealed = flow.as_ref().map(|f| ctx.macs.flow(f)).unwrap_or_default();
    let disabled: &[String] = client.as_ref().map_or(&[], |c| c.row.disabled_methods.as_slice());
    let providers: Vec<_> = crate::enduser::provider::Configured::all(&ctx.tenant)
        .into_iter()
        .filter(|p| !disabled.iter().any(|d| *d == p.record.key) && (p.record.key != "google" || methods.google))
        .collect();
    let mut provider_origins: Vec<String> = providers.iter().flat_map(|p| p.form_origins(state)).collect();
    provider_origins.dedup();
    Ok(Context { flow, sealed, client, methods, providers, provider_origins, lang })
}

impl Context {
    fn href(&self, view: &str) -> String {
        let mut url = format!("/signin?view={view}");
        if !self.sealed.is_empty() {
            url.push_str("&flow=");
            url.push_str(&self.sealed);
        } else if let Some(client) = &self.client {
            url.push_str("&client_id=");
            url.push_str(client.id());
        }
        url
    }

    /// Where this page's forms may end: the app's redirect URI.
    fn form_targets(&self) -> Vec<String> {
        self.flow.as_ref().and_then(|f| origin_of(&f.redirect_uri)).into_iter().collect()
    }

    /// [`Self::form_targets`] of a page with the providers' buttons: their
    /// authorization origins first.
    fn form_targets_with_providers(&self) -> Vec<String> {
        let mut targets = self.provider_origins.clone();
        targets.extend(self.form_targets());
        targets
    }

    fn signup_open(&self, ctx: &Ctx) -> bool {
        ctx.tenant.settings.signup == "open"
    }

    fn app_name<'a>(&'a self, ctx: &'a Ctx) -> &'a str {
        self.client.as_ref().map_or(ctx.tenant.workspace_name.as_str(), |c| c.branding.app_name.as_str())
    }
}

/// Which form a sign-in page shows.
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    SignIn,
    SignUp,
    Forgot,
}

fn render_signin(
    ctx: &Ctx,
    c: &Context,
    pre: &str,
    view: View,
    email: &str,
    error: Option<(T, StatusCode)>,
    cookies: &[Option<HeaderValue>],
) -> Response {
    let status = error.map_or(StatusCode::OK, |(_, s)| s);
    let error = error.map(|(e, _)| e);
    let mut page = Page::new(c.lang);
    let csrf = ctx.macs.csrf(pre);
    let hidden = [("flow", c.sealed.as_str())];
    let title = match view {
        View::SignIn => page.t(T::SignIn),
        View::SignUp => page.t(T::SignUpTitle),
        View::Forgot => page.t(T::ResetTitle),
    };
    page.h1(title);
    page.error(error.map(|e| page.t(e)));
    match view {
        View::SignIn => {
            for provider in &c.providers {
                page.form(&format!("/signin/{}", provider.record.key), &csrf, &hidden);
                let label = page.t(T::ContinueWith).replace("{name}", &provider.record.name);
                page.button(&label, None, c.methods.password || c.methods.email_code);
                page.end_form();
            }
            if c.methods.password {
                page.form("/signin/password", &csrf, &hidden);
                page.input(page.t(T::Email), "email", "email", email, "autocomplete=\"username\" maxlength=\"254\"");
                page.input(
                    page.t(T::Password),
                    "password",
                    "password",
                    "",
                    "autocomplete=\"current-password\" maxlength=\"128\"",
                );
                page.button(page.t(T::SignIn), None, false);
                page.end_form();
            }
            if c.methods.email_code {
                if c.methods.password {
                    page.p(page.t(T::OrCode));
                }
                page.form("/signin/email", &csrf, &[("flow", c.sealed.as_str()), ("intent", "signin")]);
                page.input(page.t(T::Email), "email", "email", email, "autocomplete=\"username\" maxlength=\"254\"");
                page.button(page.t(T::SendCode), None, c.methods.password);
                page.end_form();
            }
            if c.methods.password {
                page.link(&c.href("forgot"), page.t(T::Forgot));
                if c.signup_open(ctx) {
                    page.link(&c.href("signup"), page.t(T::CreateAccount));
                }
            }
        }
        View::SignUp | View::Forgot => {
            let intent = if view == View::SignUp { "signup" } else { "reset" };
            page.form("/signin/email", &csrf, &[("flow", c.sealed.as_str()), ("intent", intent)]);
            page.input(page.t(T::Email), "email", "email", email, "autocomplete=\"username\" maxlength=\"254\"");
            page.button(page.t(T::Continue), None, false);
            page.end_form();
            page.link(&c.href("signin"), page.t(T::SignIn));
        }
    }
    let document = page.render(title, &ctx.brand(c.client.as_deref()));
    let targets = if view == View::SignIn { c.form_targets_with_providers() } else { c.form_targets() };
    web::with_cookies(html_to(status, document, &targets), cookies)
}

/// `GET /signin?flow=…&view=signin|signup|forgot`.
pub async fn signin_page(State(state): State<AppState>, ctx: Ctx, RawQuery(query): RawQuery) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let q = pairs(query.as_deref().unwrap_or("").as_bytes()).unwrap_or_default();
    let c = match context(&state, &ctx, q.get("flow"), q.get("client_id")).await {
        Ok(c) => c,
        Err(page) => return page,
    };
    let (pre, cookie) = match ctx.pre_session() {
        Ok(found) => found,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let view = match q.get("view").map(String::as_str) {
        Some("signup") if c.methods.password && c.signup_open(&ctx) => View::SignUp,
        Some("forgot") if c.methods.password => View::Forgot,
        _ => View::SignIn,
    };
    let hint = c.flow.as_ref().and_then(|f| f.login_hint.clone()).unwrap_or_default();
    render_signin(&ctx, &c, &pre, view, &hint, None, &[cookie])
}

/// A checked form post: the form, its context and the pre-session.
struct Post {
    form: HashMap<String, String>,
    c: Context,
    pre: String,
}

async fn post(state: &AppState, ctx: &Ctx, body: &[u8]) -> Result<Post, Response> {
    ctx.page_limit(state)?;
    let lang = ctx.lang(None);
    let Some(form) = web::form(&ctx.headers, body) else {
        return Err(message_page(ctx, None, lang, StatusCode::BAD_REQUEST, T::BadRequest));
    };
    let pre = flow::token_cookie(&ctx.headers, flow::PRE_COOKIE);
    let Some(pre) = pre.filter(|_| csrf_ok(ctx, &form)) else {
        return Err(message_page(ctx, None, lang, StatusCode::FORBIDDEN, T::Expired));
    };
    let c = context(state, ctx, form.get("flow"), None).await?;
    Ok(Post { form, c, pre })
}

/// Opens an SSO session for `user` in this browser and continues the flow;
/// a browser new to the user may get the new-device notice.
async fn signed_in(
    state: &AppState,
    ctx: &Ctx,
    conn: &mut Conn,
    c: &Context,
    user: &store::User,
    amr: &str,
) -> Response {
    match open_session(state, ctx, conn, c, user, amr, None).await {
        Some(page) => page,
        None => failure_page(ctx, c.lang, crate::error::AppError::internal("sign-in session not opened")),
    }
}

/// [`signed_in`]; with a password sign-in's failure keys (user, address)
/// the session opens only while both are under their limits, and `None`
/// means they were reached meanwhile: nothing was written, and the caller
/// answers exactly like a wrong password.
async fn open_session(
    state: &AppState,
    ctx: &Ctx,
    conn: &mut Conn,
    c: &Context,
    user: &store::User,
    amr: &str,
    under_limits: Option<(&str, &str)>,
) -> Option<Response> {
    let user_id = user.id;
    let opened = async {
        let token = flow::new_token()?;
        let replaced = ctx.sso_token().map(|t| token_hash(&t));
        let opened = store::create_session(
            conn,
            &store::NewSession {
                id: Uuid::now_v7(),
                user_id,
                token_hash: &token_hash(&token),
                amr,
                ip: ctx.raw_ip.map(|ip| ip.to_string()),
                user_agent: ctx.user_agent(),
                replaces: replaced.as_deref(),
                under_limits,
                project_id: None,
            },
        )
        .await?;
        AppResult::Ok(opened.then_some(token))
    };
    match opened.await {
        Ok(Some(token)) => {
            let device = crate::enduser::notices::device_seen(state, ctx, conn, user_id, &user.email, c.lang).await;
            let cookies = [flow::sso_cookie(&token), device];
            Some(continue_flow(state, ctx, conn, c.flow.as_ref(), &token, &cookies).await)
        }
        Ok(None) => None,
        Err(err) => Some(failure_page(ctx, c.lang, err)),
    }
}

/// Where the limits are checked again after the hash, for failures written
/// meanwhile.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recheck {
    /// In the caller's own write that opens the session (no round trip more).
    InTheWrite,
    /// Here, with one more read (re-authentication, linking).
    Here,
}

/// The failure keys of one password attempt: the typed address and the
/// client's address. The check counts under them, and so do the write that
/// opens the session and a failure after it; nothing builds them again from
/// the user, whose address may not be the one that was typed.
#[derive(Debug, Clone)]
pub struct FailureKeys {
    pub user: String,
    pub address: String,
}

/// What a password check found. One lives for one request and is matched
/// at once; a box would only add an allocation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum PasswordOutcome {
    /// Right password. `rehash` replaces a hash with older parameters; the
    /// caller stores it with the sign-in's write, and keeps `guess` until
    /// the session is open.
    /// `waits`: at a project's API, an account without a person waits there
    /// for the address; the sign-in takes it over.
    Valid { user: store::User, rehash: Option<store::Rehash>, guess: Guess, keys: FailureKeys, waits: bool },
    /// Unknown user, wrong password, or the user's failures are over the limit.
    Wrong,
    /// The address's failures are over the limit.
    TooMany,
    /// Right password, but the user may not sign in: banned, as a person or
    /// by the project signed in to.
    Inactive,
    /// At a project's API: not the account's or the person's password, but
    /// the newest waiting sign-up's for the address (auth.md "Sign-up":
    /// `email_not_confirmed`). Not a failure.
    NotConfirmed,
}

/// Checks an email and password against the limits of auth.md: unknown users
/// cost the same hashing work, failures are counted per user and address,
/// and an older hash is made again (returned, not stored).
///
/// No connection is held while hashing (auth.md "Cost per operation"): the
/// check reads with one, gives it back, hashes, and only a failure (or
/// [`Recheck::Here`]) takes one again. A burst of sign-ins waits in the
/// hashing queue, not in the workspace's few connections.
///
/// The one place for "read the counts, hash, check again": the hosted and
/// API sign-in, re-authentication on the account page and linking Google
/// with a password all come here. Checks of the same user in flight on this
/// replica count against the limit before the hash ([`Limits::guess`]).
///
/// With `project`, that project's ban makes the user [`PasswordOutcome::Inactive`]
/// too, read in the same query.
///
/// [`Limits::guess`]: crate::enduser::limits::Limits::guess
pub(crate) async fn check_password(
    state: &AppState,
    ctx: &Ctx,
    email: &str,
    password: String,
    limits: Recheck,
    project: Option<Uuid>,
    way: store::PasswordWay,
) -> AppResult<PasswordOutcome> {
    let user_key = failure_key("password_user", email.as_bytes());
    let address_key = failure_key("password_address", &address_bytes(ctx.ip));
    // Entered before the failures are read; left when this function's
    // failure is written, or by the caller once the session is open.
    let (guess, ahead) = state.enduser.limits.guess(ctx.tenant.workspace_id, &user_key);
    let check = {
        let mut conn = connect(state, ctx.tenant.workspace_id).await?;
        store::password_check(&mut conn, email, &user_key, &address_key, project, way).await?
    };
    if check.address_failures >= ADDRESS_FAILURES {
        crate::enduser::limit_tripped(state, ctx.tenant.workspace_id, "password_address");
        return Ok(PasswordOutcome::TooMany);
    }
    if check.user_failures + ahead >= USER_FAILURES {
        crate::enduser::limit_tripped(state, ctx.tenant.workspace_id, "password_user");
        // auth.md: further attempts for that user fail without hashing; so
        // do those beyond the limit while earlier ones are still hashing.
        return Ok(PasswordOutcome::Wrong);
    }
    // Unknown users and users without a password cost the same hashing work.
    let stored = check.user.as_ref().and(check.hash.clone());
    let source = check.source();
    let verified = state.passwords.verify(password.clone(), stored).await?;
    // At a project's API a failed attempt costs a second hash: the newest
    // waiting sign-up's password, else a dummy, so its time tells nothing
    // (rule 6). One that gets in costs one hash (auth.md "Cost per
    // operation"). The person's password went first: a stranger's sign-up
    // does not lock them out (rule 5).
    if !verified.valid && way != store::PasswordWay::Pages {
        let waiting = state.passwords.verify(password.clone(), check.waiting_hash.clone()).await?.valid;
        if waiting {
            return Ok(PasswordOutcome::NotConfirmed);
        }
    }
    let known = check.user.is_some();
    let mut over = false;
    if verified.valid && limits == Recheck::Here {
        // Failures may have been written while it hashed (another replica):
        // a right password over the limits counts like a wrong one.
        let mut conn = connect(state, ctx.tenant.workspace_id).await?;
        let now = store::password_check(&mut conn, email, &user_key, &address_key, project, way).await?;
        over = now.user_failures >= USER_FAILURES || now.address_failures >= ADDRESS_FAILURES;
    }
    let Some(user) = check.user.filter(|_| verified.valid && !over) else {
        let mut conn = connect(state, ctx.tenant.workspace_id).await?;
        store::password_failed(&mut conn, &user_key, &address_key).await?;
        // The failure that locks the user out: one "was this you?" a day.
        // Guesses sent together all read the same count before their hash,
        // so those in flight count too.
        if known
            && check.user_failures + ahead + 1 >= USER_FAILURES
            && store::lockout_notice_claim(&mut conn, &user_key).await.unwrap_or(false)
        {
            crate::enduser::notices::locked_out(state, &ctx.tenant, ctx.lang(None), email);
        }
        return Ok(PasswordOutcome::Wrong);
    };
    if !user.active() {
        return Ok(PasswordOutcome::Inactive);
    }
    let mut rehash = None;
    // Only a sign-in stores it (with its write).
    if verified.needs_rehash && limits == Recheck::InTheWrite {
        match state.passwords.hash(password).await {
            Ok(hash) => rehash = source.rehash(hash),
            // The old hash stays; it still verifies.
            Err(err) => tracing::warn!(error = %err, "password rehash failed"),
        }
    }
    let keys = FailureKeys { user: user_key, address: address_key };
    Ok(PasswordOutcome::Valid { user, rehash, guess, keys, waits: check.waits })
}

/// `POST /signin/password`.
pub async fn password(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    if !c.methods.password {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::BadRequest);
    }
    let raw_email = form.get("email").map(String::as_str).unwrap_or("");
    let password = form.get("password").cloned().unwrap_or_default();
    let again = |error: T, status: StatusCode| {
        render_signin(&ctx, &c, &pre, View::SignIn, raw_email, Some((error, status)), &[])
    };
    let Some(email) = web::email(raw_email) else { return again(T::BadCredentials, StatusCode::UNAUTHORIZED) };
    if password.is_empty() || password.len() > PASSWORD_MAX * 4 {
        return again(T::BadCredentials, StatusCode::UNAUTHORIZED);
    }
    let project = c.client.as_ref().map(|client| client.row.project_id);
    let outcome =
        check_password(&state, &ctx, &email, password, Recheck::InTheWrite, project, store::PasswordWay::Pages).await;
    let (user, rehash, _guess, failure) = match outcome {
        Ok(PasswordOutcome::Valid { user, rehash, guess, keys, .. }) => (user, rehash, guess, keys),
        // Only a project's API reads a waiting sign-up's password.
        Ok(PasswordOutcome::Wrong | PasswordOutcome::NotConfirmed) => {
            return again(T::BadCredentials, StatusCode::UNAUTHORIZED);
        }
        Ok(PasswordOutcome::TooMany) => return again(T::TooMany, StatusCode::TOO_MANY_REQUESTS),
        Ok(PasswordOutcome::Inactive) => return again(T::CannotSignIn, StatusCode::FORBIDDEN),
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    // A session on these pages always means a proven address
    // (docs/auth-parity.md rule 5): a person whose address nobody proved (an
    // import's `confirmed: false`) gets the code page first, as a code
    // sign-in does; the code marks the address and opens the session.
    if !user.email_verified {
        let code_id = Uuid::now_v7();
        return match send_code(&state, &ctx, &c, &pre, code_id, &email, Purpose::SignIn).await {
            Ok(_) => render_code(&ctx, &c, &pre, code_id, None, StatusCode::OK),
            Err(CodeError::Mail) => again(T::MailFailed, StatusCode::SERVICE_UNAVAILABLE),
            Err(CodeError::App(err)) if err.code() == crate::error::ErrorCode::MailQuotaExceeded => {
                again(T::MailQuota, StatusCode::TOO_MANY_REQUESTS)
            }
            Err(CodeError::App(err)) => failure_page(&ctx, c.lang, err),
        };
    }
    let mut conn = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let keys = Some((failure.user.as_str(), failure.address.as_str()));
    match open_session(&state, &ctx, &mut conn, &c, &user, "pwd", keys).await {
        Some(page) => {
            if let Some(rehash) = rehash
                && let Err(err) = store::rehash(&mut conn, user.id, &rehash).await
            {
                tracing::warn!(error = %err, "password rehash failed");
            }
            page
        }
        // Right password, but the limits were reached while it hashed:
        // counted and answered like a wrong one.
        None => match store::password_failed(&mut conn, &failure.user, &failure.address).await {
            Ok(()) => again(T::BadCredentials, StatusCode::UNAUTHORIZED),
            Err(err) => failure_page(&ctx, c.lang, err.into()),
        },
    }
}

/// The code page after a code request (the same whether or not a code
/// was sent).
fn render_code(ctx: &Ctx, c: &Context, pre: &str, code_id: Uuid, error: Option<T>, status: StatusCode) -> Response {
    let mut page = Page::new(c.lang);
    let title = page.t(T::CodeSentTitle);
    page.h1(title);
    page.error(error.map(|e| page.t(e)));
    page.p(page.t(T::CodeSent));
    let id = code_id.to_string();
    page.form("/signin/code", &ctx.macs.csrf(pre), &[("flow", c.sealed.as_str()), ("code_id", &id)]);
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

/// A random 6-digit code (uniform: rejection sampling).
pub(crate) fn six_digits() -> AppResult<String> {
    loop {
        let n = u32::from_be_bytes(random_array::<4>()?);
        if n < 4_294_000_000 {
            return Ok(format!("{:06}", n % 1_000_000));
        }
    }
}

/// `POST /signin/email` (`intent` = `signin` | `signup` | `reset`).
pub async fn email_code(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let intent = form.get("intent").map(String::as_str).unwrap_or("");
    let (purpose, allowed, view) = match intent {
        "signin" => (Purpose::SignIn, c.methods.email_code, View::SignIn),
        "signup" => (Purpose::SignUp, c.methods.password && c.signup_open(&ctx), View::SignUp),
        "reset" => (Purpose::Reset, c.methods.password, View::Forgot),
        _ => (Purpose::SignIn, false, View::SignIn),
    };
    if !allowed {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::BadRequest);
    }
    let raw_email = form.get("email").map(String::as_str).unwrap_or("");
    let Some(email) = web::email(raw_email) else {
        return render_signin(&ctx, &c, &pre, view, raw_email, Some((T::InvalidEmail, StatusCode::BAD_REQUEST)), &[]);
    };
    if purpose == Purpose::SignUp && state.enduser.limits.signups.check(&ctx.ip).is_err() {
        crate::enduser::limit_tripped(&state, ctx.tenant.workspace_id, "signups");
        return render_signin(&ctx, &c, &pre, view, raw_email, Some((T::TooMany, StatusCode::TOO_MANY_REQUESTS)), &[]);
    }
    let code_id = Uuid::now_v7();
    match send_code(&state, &ctx, &c, &pre, code_id, &email, purpose).await {
        Ok(_) => render_code(&ctx, &c, &pre, code_id, None, StatusCode::OK),
        Err(CodeError::Mail) => {
            render_signin(&ctx, &c, &pre, view, raw_email, Some((T::MailFailed, StatusCode::SERVICE_UNAVAILABLE)), &[])
        }
        Err(CodeError::App(err)) if err.code() == crate::error::ErrorCode::MailQuotaExceeded => {
            render_signin(&ctx, &c, &pre, view, raw_email, Some((T::MailQuota, StatusCode::TOO_MANY_REQUESTS)), &[])
        }
        Err(CodeError::App(err)) => failure_page(&ctx, c.lang, err),
    }
}

pub(crate) enum CodeError {
    Mail,
    App(crate::error::AppError),
}

impl<E: Into<crate::error::AppError>> From<E> for CodeError {
    fn from(err: E) -> Self {
        Self::App(err.into())
    }
}

/// Stores and mails a code when the address may get one; anything else is
/// silently not sent (limits, unknown address without sign-up).
async fn send_code(
    state: &AppState,
    ctx: &Ctx,
    c: &Context,
    pre: &str,
    code_id: Uuid,
    email: &str,
    purpose: Purpose,
) -> Result<store::CodeWritten, CodeError> {
    let intent = match purpose {
        Purpose::SignIn | Purpose::EmailChange => "signin",
        Purpose::SignUp => "signup",
        Purpose::Reset => "reset",
    };
    mail_code(
        state,
        ctx,
        &CodeRequest {
            code_id,
            email,
            purpose,
            flow: &format!("{intent}|{}", c.sealed),
            browser_hash: &token_hash(pre),
            allow_new: purpose != Purpose::Reset && c.signup_open(ctx),
            link_minutes: store::CODE_MINUTES,
            project: None,
            lang: c.lang,
            app: c.app_name(ctx),
            link_path: "/signin/link",
            note: None,
        },
    )
    .await
}

/// A code to store and mail.
pub(crate) struct CodeRequest<'a> {
    pub code_id: Uuid,
    pub email: &'a str,
    pub purpose: Purpose,
    /// Stored with the code: what its use continues.
    pub flow: &'a str,
    /// The browser that may use it.
    pub browser_hash: &'a str,
    /// An address without a user may get one (sign-up open).
    pub allow_new: bool,
    /// How long the link lives ([`store::NewCode::link_minutes`]).
    pub link_minutes: i32,
    /// [`store::NewCode::project`].
    pub project: Option<Uuid>,
    pub lang: Lang,
    pub app: &'a str,
    /// Path of the magic link on the sign-in host (`?token=` is appended).
    pub link_path: &'a str,
    /// What the mail says first, if anything.
    pub note: Option<mail::Note>,
}

/// Stores a code and mails it with its magic link when it is
/// [`store::CodeWritten::Live`]; otherwise nothing is sent.
pub(crate) async fn mail_code(
    state: &AppState,
    ctx: &Ctx,
    r: &CodeRequest<'_>,
) -> Result<store::CodeWritten, CodeError> {
    let Some(sender) = mail::sender(state, &ctx.tenant) else { return Err(CodeError::Mail) };
    if sender.instance {
        let ws = ctx.tenant.workspace_id;
        if !state.enduser.limits.mail(ws) {
            crate::enduser::limit_tripped(state, ws, "mail");
            return Ok(store::CodeWritten::Used);
        }
    }
    // The plan's hourly quota of the instance's sender (platform::mail_quota).
    if sender.instance {
        crate::platform::mail_quota::take(state, ctx.tenant.workspace_id).await?;
    }
    let code = six_digits()?;
    let secret = random_array::<32>()?;
    let mut link_token = Vec::with_capacity(48);
    link_token.extend_from_slice(r.code_id.as_bytes());
    link_token.extend_from_slice(&secret);
    let link_token = BASE64URL_NOPAD.encode(&link_token);
    let hex = data_encoding::HEXLOWER;
    let db_purpose = match r.purpose {
        Purpose::SignIn | Purpose::SignUp | Purpose::EmailChange => "signin",
        Purpose::Reset => "password",
    };
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let created = store::create_code(
        &mut conn,
        &store::NewCode {
            id: r.code_id,
            email: r.email,
            purpose: db_purpose,
            code_hash: &hex.encode(&ctx.macs.code_hash(r.code_id, &code)),
            link_hash: &hex.encode(&sha256(&secret)),
            browser_hash: r.browser_hash,
            flow: r.flow,
            allow_new: r.allow_new,
            link_minutes: r.link_minutes,
            project: r.project,
        },
    )
    .await?;
    if !created.live() {
        return Ok(created);
    }
    let link = format!("{}{}?token={link_token}", ctx.base(), r.link_path);
    let mail = mail::code_mail(
        &sender,
        &mail::CodeMail {
            to: r.email,
            lang: r.lang,
            purpose: r.purpose,
            app: r.app,
            workspace: &ctx.tenant.workspace_name,
            code: &code,
            link: &link,
            note: r.note,
        },
    );
    state.mailer.send(mail, Priority::Code).map_err(|_| CodeError::Mail)?;
    Ok(store::CodeWritten::Live)
}

/// A verified code's next step: sign in (email codes), or choose a
/// password (sign-up, reset).
async fn code_verified(state: &AppState, ctx: &Ctx, pre: &str, row: store::CodeRow, amr: &str) -> Response {
    let (intent, sealed) = row.flow.split_once('|').unwrap_or(("", ""));
    let sealed = (!sealed.is_empty()).then(|| sealed.to_owned());
    let c = match context(state, ctx, sealed.as_ref(), None).await {
        Ok(c) => c,
        Err(page) => return page,
    };
    match intent {
        "signin" => {
            let mut conn = match connect(state, ctx.tenant.workspace_id).await {
                Ok(conn) => conn,
                Err(err) => return failure_page(ctx, c.lang, err),
            };
            match store::user_by_verified_email(&mut conn, &ctx.macs, &row.email, c.signup_open(ctx), "email", None)
                .await
            {
                Ok(Some(user)) if user.active() => signed_in(state, ctx, &mut conn, &c, &user, amr).await,
                Ok(_) => message_page(ctx, c.client.as_deref(), c.lang, StatusCode::FORBIDDEN, T::CannotSignIn),
                Err(err) => failure_page(ctx, c.lang, err.into()),
            }
        }
        "signup" | "reset" => {
            let ticket = Ticket {
                email: row.email,
                intent: intent.to_owned(),
                issued_at: OffsetDateTime::now_utc().unix_timestamp(),
            };
            render_set_password(ctx, &c, pre, &ctx.macs.ticket(pre, &ticket), None, StatusCode::OK)
        }
        _ => message_page(ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::BadCode),
    }
}

fn render_set_password(
    ctx: &Ctx,
    c: &Context,
    pre: &str,
    ticket: &str,
    error: Option<T>,
    status: StatusCode,
) -> Response {
    let mut page = Page::new(c.lang);
    let title = page.t(T::SetPasswordTitle);
    page.h1(title);
    page.error(error.map(|e| page.t(e)));
    page.p(page.t(T::PasswordRules));
    page.form("/signin/password/set", &ctx.macs.csrf(pre), &[("flow", c.sealed.as_str()), ("ticket", ticket)]);
    page.input(
        page.t(T::NewPassword),
        "password",
        "password",
        "",
        "autocomplete=\"new-password\" minlength=\"10\" maxlength=\"128\"",
    );
    page.button(page.t(T::Continue), None, false);
    page.end_form();
    html_to(status, page.render(title, &ctx.brand(c.client.as_deref())), &c.form_targets())
}

/// `POST /signin/code`.
pub async fn code(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let code_id = form.get("code_id").and_then(|id| Uuid::try_parse(id).ok()).unwrap_or_else(Uuid::nil);
    let code = form.get("code").map(|c| c.trim().to_owned()).unwrap_or_default();
    let wrong = || render_code(&ctx, &c, &pre, code_id, Some(T::BadCode), StatusCode::UNAUTHORIZED);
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
    if !bool::from(expected.as_bytes().ct_eq(row.code_hash.as_bytes())) {
        return wrong();
    }
    match store::consume_code(&mut conn, code_id).await {
        Ok(true) => {}
        Ok(false) => return wrong(),
        Err(err) => return failure_page(&ctx, c.lang, err.into()),
    }
    drop(conn);
    code_verified(&state, &ctx, &pre, row, "otp").await
}

/// The code id and secret of a magic link token.
pub(crate) fn parse_link(token: &str) -> Option<(Uuid, Vec<u8>)> {
    if token.len() != 64 {
        return None;
    }
    let bytes = BASE64URL_NOPAD.decode(token.as_bytes()).ok()?;
    let (id, secret) = bytes.split_at_checked(16)?;
    Some((Uuid::from_slice(id).ok()?, secret.to_vec()))
}

/// `GET /signin/link?token=…`: asks before using the link, so a mail
/// scanner that follows links does not burn it.
pub async fn link_page(State(state): State<AppState>, ctx: Ctx, RawQuery(query): RawQuery) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let q = pairs(query.as_deref().unwrap_or("").as_bytes()).unwrap_or_default();
    let lang = ctx.lang(None);
    let Some(token) = q.get("token").filter(|t| parse_link(t).is_some()) else {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadCode);
    };
    let (pre, cookie) = match ctx.pre_session() {
        Ok(found) => found,
        Err(err) => return failure_page(&ctx, lang, err),
    };
    let targets = link_targets(&state, &ctx, token).await;
    let mut page = Page::new(lang);
    let title = page.t(T::LinkTitle);
    let ask = page.t(T::LinkAsk);
    page.h1(title).p(ask);
    page.form("/signin/link", &ctx.macs.csrf(&pre), &[("token", token)]);
    page.button(page.t(T::Continue), None, false);
    page.end_form();
    web::with_cookies(html_to(StatusCode::OK, page.render(title, &ctx.brand(None)), &targets), &[cookie])
}

/// The redirect origin of the flow a magic link continues (read only: the
/// link is not used here); none when the link names no live code.
async fn link_targets(state: &AppState, ctx: &Ctx, token: &str) -> Vec<String> {
    let Some((code_id, _)) = parse_link(token) else { return Vec::new() };
    let Ok(mut conn) = connect(state, ctx.tenant.workspace_id).await else { return Vec::new() };
    let Ok(Some(stored)) = store::code_flow(&mut conn, code_id).await else { return Vec::new() };
    let sealed = stored.split_once('|').map_or("", |(_, sealed)| sealed);
    ctx.macs.open_flow(sealed, OffsetDateTime::now_utc()).and_then(|f| origin_of(&f.redirect_uri)).into_iter().collect()
}

/// `POST /signin/link`: the magic link, in the browser that asked for it.
pub async fn link(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let lang = ctx.lang(None);
    let Some(form) = web::form(&ctx.headers, &body) else {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadRequest);
    };
    let pre = flow::token_cookie(&ctx.headers, flow::PRE_COOKIE);
    let Some(pre) = pre.filter(|_| csrf_ok(&ctx, &form)) else {
        return message_page(&ctx, None, lang, StatusCode::FORBIDDEN, T::Expired);
    };
    let bad = || message_page(&ctx, None, lang, StatusCode::UNAUTHORIZED, T::BadCode);
    let Some((code_id, secret)) = form.get("token").and_then(|t| parse_link(t)) else { return bad() };
    let mut conn = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(&ctx, lang, err),
    };
    let row = match store::code_attempt(&mut conn, code_id, &token_hash(&pre)).await {
        Ok(Some(row)) => row,
        Ok(None) => return bad(),
        Err(err) => return failure_page(&ctx, lang, err.into()),
    };
    let expected = data_encoding::HEXLOWER.encode(&sha256(&secret));
    if !bool::from(expected.as_bytes().ct_eq(row.link_hash.as_bytes())) {
        return bad();
    }
    match store::consume_code(&mut conn, code_id).await {
        Ok(true) => {}
        Ok(false) => return bad(),
        Err(err) => return failure_page(&ctx, lang, err.into()),
    }
    drop(conn);
    code_verified(&state, &ctx, &pre, row, "otp").await
}

/// `POST /signin/password/set`: the new password after a verified code
/// (sign-up creates the user; reset changes the password and ends every
/// other session).
pub async fn set_password(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let raw_ticket = form.get("ticket").map(String::as_str).unwrap_or("");
    let Some(ticket) = ctx.macs.open_ticket(&pre, raw_ticket, OffsetDateTime::now_utc()) else {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::Expired);
    };
    if !c.methods.password {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::BadRequest);
    }
    let password = form.get("password").cloned().unwrap_or_default();
    if !password_acceptable(&password, &ticket.email) {
        return render_set_password(&ctx, &c, &pre, raw_ticket, Some(T::WeakPassword), StatusCode::BAD_REQUEST);
    }
    let hash = match state.passwords.hash(password).await {
        Ok(hash) => hash,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let mut conn = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    let create = ticket.intent == "signup" && c.signup_open(&ctx);
    let user = match store::user_by_verified_email(&mut conn, &ctx.macs, &ticket.email, create, "email", None).await {
        Ok(Some(user)) if user.active() => user,
        Ok(_) => return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::FORBIDDEN, T::CannotSignIn),
        Err(err) => return failure_page(&ctx, c.lang, err.into()),
    };
    if let Err(err) = store::set_password(&mut conn, user.id, &hash, &ticket.email).await {
        return failure_page(&ctx, c.lang, err.into());
    }
    if ticket.intent == "reset" {
        crate::enduser::notices::password_changed(&state, &ctx.tenant, c.lang, &user.email);
    }
    signed_in(&state, &ctx, &mut conn, &c, &user, "pwd").await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_reasons_name_each_rule() {
        assert!(weak_reasons("violet-lantern-orbit", "ana@example.test", 10).is_empty());
        assert_eq!(weak_reasons("violet-lan", "ana@example.test", 12), ["length"]);
        assert_eq!(weak_reasons("Password123", "ana@example.test", 10), ["pwned"]);
        assert_eq!(weak_reasons("my-anastasia-pw", "anastasia@example.test", 10), ["characters"]);
    }

    #[test]
    fn password_rules() {
        assert!(password_acceptable("correct horse battery", "ana@example.test"));
        assert!(!password_acceptable("short", "ana@example.test"));
        assert!(!password_acceptable(&"x".repeat(129), "ana@example.test"));
        assert!(!password_acceptable("1234567890", "ana@example.test"), "common");
        assert!(!password_acceptable("Password123", "ana@example.test"), "common, any case");
        assert!(!password_acceptable("QwertyUiop", "ana@example.test"), "in the bundled list, any case");
        assert!(!password_acceptable("iloveyou12", "ana@example.test"), "in the bundled list");
        assert!(password_acceptable("violet-lantern-orbit", "ana@example.test"));
        assert!(!password_acceptable("zzzzzzzzzzzz", "ana@example.test"), "one character");
        assert!(!password_acceptable("my-anastasia-pw", "anastasia@example.test"), "the email's local part");
        assert!(password_acceptable("ab-long-enough-pw", "ab@example.test"), "two letters are no rule");
    }

    #[test]
    fn codes_and_links() {
        for _ in 0..100 {
            let Ok(code) = six_digits() else { panic!("code") };
            assert_eq!(code.len(), 6);
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
        }
        let mut raw = Uuid::nil().as_bytes().to_vec();
        raw.extend_from_slice(&[9u8; 32]);
        let token = BASE64URL_NOPAD.encode(&raw);
        assert_eq!(parse_link(&token).map(|(id, s)| (id, s.len())), Some((Uuid::nil(), 32)));
        assert_eq!(parse_link("short"), None);
    }

    #[test]
    fn the_bundled_list_decodes_to_10000_entries() {
        let list = &*COMMON_LIST;
        assert_eq!(list.len(), 10_000);
        assert!(list.iter().all(|w| (10..=128).contains(&w.chars().count()) && *w == w.to_lowercase()));
        for word in ["qwertyuiop", "1234567890", "1q2w3e4r5t", "0987654321"] {
            assert!(list.contains(word), "{word}");
        }
        let small = decode_common("# header\n0abcdefghij\n9x\n5zzzzzz\n");
        assert_eq!(small, HashSet::from(["abcdefghij".into(), "abcdefghix".into(), "abcdezzzzzz".into()]));
    }
}
