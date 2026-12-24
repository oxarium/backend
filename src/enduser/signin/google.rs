//! The pages of Google sign-in ([`crate::enduser::google`] holds the
//! protocol): start, callback, and the one-time proof that links Google to
//! an account that already exists.

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use serde_json::Value;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Context, PasswordOutcome, Post, Recheck, check_password, context, post, signed_in, six_digits};
use crate::crypto::random_array;
use crate::enduser::flow::{self, token_hash};
use crate::enduser::google::{self, GoogleError, Pending, Person, STATE_TTL_S};
use crate::enduser::pages::{Page, T, html_to};
use crate::enduser::store::{self, USER_JSON, User};
use crate::enduser::web::{self, Ctx, failure_page, message_page, pairs, see_other};
use crate::enduser::{connect, mail};
use crate::error::{AppError, AppResult};
use crate::mailer::Priority;
use crate::params;
use crate::state::AppState;
use crate::wsdb::Conn;

const PENDING: &[u8] = b"google-state/v1/";
const LINK: &[u8] = b"google-link/v1/";
/// The link proof must happen within this long of Google's answer.
const LINK_TTL_S: i64 = 900;

fn redirect_uri(ctx: &Ctx) -> String {
    format!("{}/signin/google/callback", ctx.tenant.issuer)
}

fn failed(ctx: &Ctx, c: &Context) -> Response {
    message_page(ctx, c.client.as_deref(), c.lang, StatusCode::BAD_GATEWAY, T::GoogleFailed)
}

/// `POST /signin/google` (`flow`): to Google's authorization endpoint.
pub async fn start(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { c, pre, .. } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let Some(client_id) = ctx.tenant.settings.google_client_id.clone().filter(|_| c.methods.google) else {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::BadRequest);
    };
    let provider = match google::provider(&state).await {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!(workspace = %ctx.tenant.workspace_id, error = %err, "google discovery failed");
            return failed(&ctx, &c);
        }
    };
    let made = (|| AppResult::Ok((flow::new_token()?, flow::new_token()?, flow::new_token()?)))();
    let Ok((state_value, nonce, verifier)) = made else {
        return failure_page(&ctx, c.lang, AppError::internal("random"));
    };
    let pending = Pending {
        state: state_value,
        nonce,
        verifier,
        flow: c.sealed.clone(),
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
    };
    let Ok(mut target) = url::Url::parse(&provider.authorization_endpoint) else { return failed(&ctx, &c) };
    target
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &client_id)
        .append_pair("redirect_uri", &redirect_uri(&ctx))
        .append_pair("scope", "openid email profile")
        .append_pair("state", &pending.state)
        .append_pair("nonce", &pending.nonce)
        .append_pair("code_challenge", &google::challenge(&pending.verifier))
        .append_pair("code_challenge_method", "S256");
    if let Some(hint) = c.flow.as_ref().and_then(|f| f.login_hint.as_deref()) {
        target.query_pairs_mut().append_pair("login_hint", hint);
    }
    let cookie = flow::google_cookie(&ctx.macs.seal_json(PENDING, &pre, &pending), STATE_TTL_S);
    see_other(target.as_str(), &[cookie])
}

/// `GET /signin/google/callback?state=…&code=…`.
pub async fn callback(State(state): State<AppState>, ctx: Ctx, RawQuery(query): RawQuery) -> Response {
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
    let (Some(pre), Some(pending)) = (pre, pending.filter(|p| now - p.issued_at < STATE_TTL_S)) else {
        return expired();
    };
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
    let (Some(code), Some(client_id)) = (q.get("code"), ctx.tenant.settings.google_client_id.as_deref()) else {
        // `error=access_denied` and the like: the user said no at Google.
        return failed(ctx, c);
    };
    if !c.methods.google || code.is_empty() || code.len() > 2048 {
        return message_page(ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::BadRequest);
    }
    let Some(secret) = google::client_secret(state, &ctx.tenant) else { return failed(ctx, c) };
    let mut person = match google::redeem(state, client_id, &secret, &redirect_uri(ctx), code, pending).await {
        Ok(person) => person,
        Err(err) => {
            match &err {
                GoogleError::Unavailable(_) => {
                    tracing::warn!(workspace = %ctx.tenant.workspace_id, error = %err, "google")
                }
                GoogleError::Rejected(why) => {
                    tracing::info!(workspace = %ctx.tenant.workspace_id, why, "google sign-in rejected")
                }
            }
            return failed(ctx, c);
        }
    };
    person.flow = pending.flow.clone();
    let mut conn = match connect(state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(ctx, c.lang, err),
    };
    // A session on these pages always means a proven address
    // (docs/auth-parity.md rule 5): where Google is not authoritative for
    // it, or the person's address is unproven, a code proves it first.
    match known(&mut conn, &ctx.macs, &person, c.signup_open(ctx)).await {
        Ok(Known::Linked(user)) | Ok(Known::Created(user)) if user.active() && user.email_verified => {
            signed_in(state, ctx, &mut conn, c, &user, "fed").await
        }
        Ok(Known::Linked(user)) if user.active() => {
            link_page(ctx, c, pre, &person, &mut conn, None, StatusCode::OK).await
        }
        Ok(Known::Exists | Known::Unproven) => link_page(ctx, c, pre, &person, &mut conn, None, StatusCode::OK).await,
        Ok(_) => message_page(ctx, c.client.as_deref(), c.lang, StatusCode::FORBIDDEN, T::CannotSignIn),
        Err(err) => failure_page(ctx, c.lang, err),
    }
}

enum Known {
    /// The Google identity is known: its user.
    Linked(User),
    /// A new user, created with the identity.
    Created(User),
    /// The email has an account without this identity: proof needed.
    Exists,
    /// Unknown, and sign-up is closed.
    Closed,
    /// Unknown, and Google is not authoritative for the address: a code
    /// proves it, then the person is made ([`link_verify`]).
    Unproven,
}

/// Finds the identity's user (the person's Google, not an account's);
/// creates the user (email verified as Google says) when the email is
/// unknown and sign-up is open, and gives a ban kept for it back.
async fn known(conn: &mut Conn, macs: &flow::Macs, p: &Person, signup_open: bool) -> AppResult<Known> {
    let found: Value = conn
        .query_one(
            &format!(
                "SELECT jsonb_build_object( \
                   'linked', (SELECT {USER_JSON} FROM auth.identities i JOIN auth.users u ON u.id = i.user_id \
                               WHERE i.provider = 'google' AND i.subject = $1 AND i.project_id IS NULL), \
                   'exists', EXISTS (SELECT 1 FROM auth.users WHERE email = $2))"
            ),
            params![p.subject, p.email],
        )
        .await?;
    if let Some(user) = found.get("linked").filter(|u| !u.is_null()) {
        return Ok(Known::Linked(serde_json::from_value(user.clone()).map_err(AppError::internal)?));
    }
    // Where Google is no proof, the answer must not tell whether the
    // address has a person or sign-up is closed (rule 6): the same code page
    // for all, and "cannot sign in" only after the code.
    if !p.authoritative() {
        return Ok(Known::Unproven);
    }
    if found["exists"].as_bool().unwrap_or(true) {
        return Ok(Known::Exists);
    }
    if !signup_open {
        return Ok(Known::Closed);
    }
    let id = Uuid::now_v7();
    let given = store::give_back_bans(macs, &p.email, None);
    let mut statements = vec![crate::wsdb::statement(
        "WITH u AS (INSERT INTO auth.users (id, email, email_verified, name, picture_url) \
                    VALUES ($1, $2, $3::boolean, $4, $5) ON CONFLICT (email) DO NOTHING RETURNING id) \
         INSERT INTO auth.identities (user_id, provider, subject) SELECT id, 'google', $6 FROM u \
         ON CONFLICT DO NOTHING",
        params![id, p.email, p.email_verified, p.name, p.picture, p.subject],
    )];
    statements.push(crate::wsdb::statement(&given.0, given.1.clone()));
    let select = format!("SELECT {USER_JSON} FROM auth.users u WHERE u.id = $1");
    statements.push(crate::wsdb::statement(&select, params![id]));
    let results = conn.run(&statements).await?;
    let created = results.last().map(crate::wsdb::rows::<User>).transpose()?.and_then(|r| r.into_iter().next());
    // Created in the meantime by another sign-in: prove it like any other.
    Ok(created.map_or(Known::Exists, Known::Created))
}

/// Stores the Google identity for the person of `email` and returns that
/// user; `None` when the identity is another person's. A person may have
/// more than one Google login (docs/auth-parity.md "One address, one
/// account").
async fn link(conn: &mut Conn, p: &Person) -> AppResult<Option<User>> {
    let results = conn
        .run(&[
            crate::wsdb::statement(
                &store::add_event(
                    "i AS (INSERT INTO auth.identities (user_id, provider, subject, set_by) \
                           SELECT id, 'google', $2, 'user' FROM auth.users WHERE email = $1 \
                           ON CONFLICT DO NOTHING RETURNING user_id), ",
                    "SELECT c.project_id, c.user_id FROM i JOIN auth.consents c ON c.user_id = i.user_id",
                    "way_added",
                    "user",
                    Some("google"),
                ),
                params![p.email, p.subject],
            ),
            crate::wsdb::statement(
                &format!(
                    "SELECT {USER_JSON} FROM auth.identities i JOIN auth.users u ON u.id = i.user_id \
                      WHERE i.provider = 'google' AND i.subject = $1 AND i.project_id IS NULL AND u.email = $2"
                ),
                params![p.subject, p.email],
            ),
        ])
        .await?;
    Ok(results.last().map(crate::wsdb::rows::<User>).transpose()?.and_then(|r| r.into_iter().next()))
}

/// "This email has an account: prove it is yours once."
async fn link_page(
    ctx: &Ctx,
    c: &Context,
    pre: &str,
    p: &Person,
    conn: &mut Conn,
    error: Option<T>,
    status: StatusCode,
) -> Response {
    // The password is offered only where Google called the address verified;
    // otherwise the page is the same whoever has the address.
    let has_password = p.email_verified
        && conn
            .query_one::<Value>(
                "SELECT jsonb_build_object('p', EXISTS (SELECT 1 FROM auth.users u JOIN auth_private.passwords pw \
                                                       ON pw.user_id = u.id \
                                                    WHERE u.email = $1 AND u.email_verified))",
                params![p.email],
            )
            .await
            .map(|v| v["p"].as_bool().unwrap_or(false))
            .unwrap_or(false);
    let sealed = ctx.macs.seal_json(LINK, pre, p);
    let csrf = ctx.macs.csrf(pre);
    let mut page = Page::new(c.lang);
    let title = page.t(T::GoogleLinkTitle);
    page.h1(title);
    page.error(error.map(|e| page.t(e)));
    page.p(page.t(T::GoogleLinkAsk));
    page.p(&p.email);
    let hidden = [("flow", c.sealed.as_str()), ("link", sealed.as_str())];
    if has_password {
        page.form("/signin/google/link", &csrf, &hidden);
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
    page.form("/signin/google/link/code", &csrf, &hidden);
    page.button(page.t(T::SendCode), None, has_password);
    page.end_form();
    page.link(&c.href("signin"), page.t(T::StartOver));
    html_to(status, page.render(title, &ctx.brand(c.client.as_deref())), &c.form_targets())
}

/// The person of a link form, still fresh.
fn person_of(ctx: &Ctx, pre: &str, form: &std::collections::HashMap<String, String>) -> Option<Person> {
    let p: Person = ctx.macs.open_json(LINK, pre, form.get("link")?)?;
    (OffsetDateTime::now_utc().unix_timestamp() - p.issued_at < LINK_TTL_S).then_some(p)
}

async fn linked(state: &AppState, ctx: &Ctx, c: &Context, conn: &mut Conn, p: &Person, amr: &str) -> Response {
    match link(conn, p).await {
        Ok(Some(user)) if user.active() => signed_in(state, ctx, conn, c, &user, amr).await,
        Ok(_) => message_page(ctx, c.client.as_deref(), c.lang, StatusCode::FORBIDDEN, T::CannotSignIn),
        Err(err) => failure_page(ctx, c.lang, err),
    }
}

/// `POST /signin/google/link` (`link`, `password`): the password proves the
/// account; Google is linked and the user signed in.
pub async fn link_password(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let Some(p) = person_of(&ctx, &pre, &form) else {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::Expired);
    };
    let password = form.get("password").cloned().unwrap_or_default();
    let outcome = if password.is_empty() || password.len() > super::PASSWORD_MAX * 4 {
        Ok(PasswordOutcome::Wrong)
    } else {
        check_password(&state, &ctx, &p.email, password, Recheck::Here, None, store::PasswordWay::Pages).await
    };
    let mut conn = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(&ctx, c.lang, err),
    };
    match outcome {
        // A password proves no address nobody proved (an import's): the
        // code does (the page then offers only the code).
        Ok(PasswordOutcome::Valid { user, .. }) if !user.email_verified => {
            return link_page(&ctx, &c, &pre, &p, &mut conn, None, StatusCode::OK).await;
        }
        Ok(PasswordOutcome::Valid { .. }) => {}
        Ok(PasswordOutcome::TooMany) => {
            return link_page(&ctx, &c, &pre, &p, &mut conn, Some(T::TooMany), StatusCode::TOO_MANY_REQUESTS).await;
        }
        Ok(PasswordOutcome::Wrong | PasswordOutcome::Inactive | PasswordOutcome::NotConfirmed) => {
            return link_page(&ctx, &c, &pre, &p, &mut conn, Some(T::BadCredentials), StatusCode::UNAUTHORIZED).await;
        }
        Err(err) => return failure_page(&ctx, c.lang, err),
    }
    linked(&state, &ctx, &c, &mut conn, &p, "pwd").await
}

/// `POST /signin/google/link/code` (`link`): a code to the account's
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
    let Some(sender) = mail::sender(state, &ctx.tenant) else { return Err(AppError::database_unavailable()) };
    let ws = ctx.tenant.workspace_id;
    if sender.instance
        && (state.enduser.limits.mail_minute.check(&ws).is_err() || state.enduser.limits.mail_day.check(&ws).is_err())
    {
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
            email: &p.email,
            purpose: "signin",
            code_hash: &hex.encode(&ctx.macs.code_hash(code_id, &code)),
            link_hash: &hex.encode(&random_array::<32>()?),
            browser_hash: &token_hash(pre),
            // Not a sign-in intent: `/signin/code` refuses it.
            flow: &format!("glink|{}", p.subject),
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
    let (subject, intro, valid) = match c.lang {
        crate::enduser::pages::Lang::En => (
            format!("Connect Google to your {} account", ctx.tenant.workspace_name),
            "Use this code to connect your Google account:",
            "The code is valid for 10 minutes. If you did not ask for it, you can ignore this email.",
        ),
        crate::enduser::pages::Lang::Id => (
            format!("Hubungkan Google ke akun {} Anda", ctx.tenant.workspace_name),
            "Gunakan kode ini untuk menghubungkan akun Google Anda:",
            "Kode berlaku 10 menit. Jika Anda tidak memintanya, abaikan email ini.",
        ),
    };
    let message = mail::plain_mail(&sender, &p.email, subject, &[intro, valid], Some(&code));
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
        "/signin/google/link/verify",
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

/// `POST /signin/google/link/verify` (`link`, `code_id`, `code`).
pub async fn link_verify(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let Post { form, c, pre } = match post(&state, &ctx, &body).await {
        Ok(post) => post,
        Err(page) => return page,
    };
    let Some(p) = person_of(&ctx, &pre, &form) else {
        return message_page(&ctx, c.client.as_deref(), c.lang, StatusCode::BAD_REQUEST, T::Expired);
    };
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
    let same_link = row.flow == format!("glink|{}", p.subject) && row.email == p.email;
    if !same_link || !bool::from(expected.as_bytes().ct_eq(row.code_hash.as_bytes())) {
        return wrong();
    }
    match store::consume_code(&mut conn, code_id).await {
        Ok(true) => {
            // The code proved the address: it is marked, and the person is
            // made when there is none and sign-up is open.
            match store::user_by_verified_email(&mut conn, &ctx.macs, &p.email, c.signup_open(&ctx), "email", None)
                .await
            {
                Ok(_) => linked(&state, &ctx, &c, &mut conn, &p, "otp").await,
                Err(err) => failure_page(&ctx, c.lang, err.into()),
            }
        }
        Ok(false) => wrong(),
        Err(err) => failure_page(&ctx, c.lang, err.into()),
    }
}
