//! `/account` (auth.md "Account page (AU-01)"): the user's own page on the
//! sign-in host, with the SSO session. Profile, email change (a code to the
//! current address, one to the new, a notice to the old one), password,
//! sessions, connected projects, export and "delete my account".
//!
//! Every form posts with the CSRF token of the pre-session. Changes that
//! matter (email, password, export, delete) need a **recent sign-in**
//! (`auth_time` within 10 minutes); otherwise the page asks for the
//! password, or an email code for users without one, first. The address
//! takes the code in any case: it is the way back in after a password got
//! into other hands. An email change to an address another user has gets the
//! same answer and no mail.
//!
//! Whoever has a second step passed it within these 10 minutes too, and what
//! an account of theirs guards with one of its own changes only with a code
//! of that ([`step`]). A passkey is added only after more than a password
//! ([`passkey`]).

pub mod passkey;
pub mod step;

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use http::{HeaderValue, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use step::{Codes, Guarded, Passed};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::crypto::random_array;
use crate::enduser::authorize::csrf_ok;
use crate::enduser::ended::{self, Ended};
use crate::enduser::factors::{Passkey, listed_sql, passkeys_sql};
use crate::enduser::flow::{self, token_hash};
use crate::enduser::not_me::{About, Button};
use crate::enduser::pages::{Lang, MAILED_CODE, Page, T, esc, html};
use crate::enduser::passkeys::{self, PASSKEY};
use crate::enduser::signin::{PasswordOutcome, Recheck, check_password};
use crate::enduser::store::{self, Attempt, Session, USER_HELD};
use crate::enduser::users;
use crate::enduser::web::{self, Ctx, failure_page, message_page, pairs, see_other};
use crate::enduser::{connect, device, mail, relay};
use crate::error::{AppError, AppResult};
use crate::mailer::Priority;
use crate::params;
use crate::repo::enduser::{ProjectName, project_names};
use crate::state::AppState;
use crate::wsdb::{Conn, affected, statement};

/// A sign-in at most this old counts as recent.
pub const RECENT_S: i64 = 600;
/// Sessions listed on the page.
const SESSIONS_SHOWN: i64 = 50;
const PICTURE_MAX: usize = 2048;
const NAME_MAX: usize = 200;

/// The page's own texts.
#[derive(Clone, Copy, Debug)]
enum A {
    Title,
    Profile,
    Name,
    Picture,
    Save,
    EmailTitle,
    EmailHelp,
    NewEmail,
    ChangeEmail,
    PasswordTitle,
    SetPassword,
    SetPasswordHelp,
    Sessions,
    ThisBrowser,
    Revoke,
    RevokeOthers,
    Projects,
    NoProjects,
    Withdraw,
    ExportTitle,
    Export,
    DeleteTitle,
    DeleteHelp,
    Delete,
    ConfirmTitle,
    ConfirmHelp,
    ConfirmCodeHelp,
    Confirm,
    NeedsConfirm,
    Saved,
    EmailCodeSent,
    OwnCodeSent,
    EmailInUse,
    Deleted,
    WrongEmail,
    BadPicture,
    SignOut,
}

fn a(lang: Lang, key: A) -> &'static str {
    use A::*;
    match (lang, key) {
        (Lang::En, Title) => "Your account",
        (Lang::Id, Title) => "Akun Anda",
        (Lang::En, Profile) => "Profile",
        (Lang::Id, Profile) => "Profil",
        (Lang::En, Name) => "Name",
        (Lang::Id, Name) => "Nama",
        (Lang::En, Picture) => "Picture URL (https)",
        (Lang::Id, Picture) => "URL foto (https)",
        (Lang::En, Save) => "Save",
        (Lang::Id, Save) => "Simpan",
        (Lang::En, EmailTitle) => "Email address",
        (Lang::Id, EmailTitle) => "Alamat email",
        (Lang::En, EmailHelp) => {
            "To change it, first enter a code that we send to your current address. If you can no longer read mail \
             there, contact the app's support."
        }
        (Lang::Id, EmailHelp) => {
            "Untuk menggantinya, masukkan dulu kode yang kami kirim ke alamat Anda sekarang. Jika Anda tidak dapat \
             lagi membuka email di alamat itu, hubungi dukungan aplikasi."
        }
        (Lang::En, NewEmail) => "New email address",
        (Lang::Id, NewEmail) => "Alamat email baru",
        (Lang::En, ChangeEmail) => "Change email",
        (Lang::Id, ChangeEmail) => "Ganti email",
        (Lang::En, PasswordTitle) => "Password",
        (Lang::Id, PasswordTitle) => "Kata sandi",
        (Lang::En, SetPassword) => "Save password",
        (Lang::Id, SetPassword) => "Simpan kata sandi",
        (Lang::En, SetPasswordHelp) => "Your other sessions are signed out.",
        (Lang::Id, SetPasswordHelp) => "Sesi lain akan keluar.",
        (Lang::En, Sessions) => "Where you are signed in",
        (Lang::Id, Sessions) => "Tempat Anda masuk",
        (Lang::En, ThisBrowser) => "This browser",
        (Lang::Id, ThisBrowser) => "Browser ini",
        (Lang::En, Revoke) => "Sign out",
        (Lang::Id, Revoke) => "Keluarkan",
        (Lang::En, RevokeOthers) => "Sign out everywhere else",
        (Lang::Id, RevokeOthers) => "Keluar dari semua tempat lain",
        (Lang::En, Projects) => "Connected apps",
        (Lang::Id, Projects) => "Aplikasi terhubung",
        (Lang::En, NoProjects) => "No app uses your account yet.",
        (Lang::Id, NoProjects) => "Belum ada aplikasi yang memakai akun Anda.",
        (Lang::En, Withdraw) => "Disconnect",
        (Lang::Id, Withdraw) => "Putuskan",
        (Lang::En, ExportTitle) => "Your data",
        (Lang::Id, ExportTitle) => "Data Anda",
        (Lang::En, Export) => "Download my data (JSON)",
        (Lang::Id, Export) => "Unduh data saya (JSON)",
        (Lang::En, DeleteTitle) => "Delete my account",
        (Lang::Id, DeleteTitle) => "Hapus akun saya",
        (Lang::En, DeleteHelp) => "This cannot be undone. Type your email address to confirm.",
        (Lang::Id, DeleteHelp) => "Ini tidak dapat dibatalkan. Ketik alamat email Anda untuk konfirmasi.",
        (Lang::En, Delete) => "Delete my account",
        (Lang::Id, Delete) => "Hapus akun saya",
        (Lang::En, ConfirmTitle) => "Confirm it is you",
        (Lang::Id, ConfirmTitle) => "Konfirmasi bahwa ini Anda",
        (Lang::En, ConfirmHelp) => {
            "To change your password or your second step, export or delete, enter your password."
        }
        (Lang::Id, ConfirmHelp) => {
            "Untuk mengganti kata sandi atau langkah kedua, mengekspor atau menghapus, masukkan kata sandi Anda."
        }
        (Lang::En, ConfirmCodeHelp) => {
            "To change your email, your password or your second step, export or delete, confirm with a code."
        }
        (Lang::Id, ConfirmCodeHelp) => {
            "Untuk mengganti email, kata sandi atau langkah kedua, mengekspor atau menghapus, konfirmasi dengan kode."
        }
        (Lang::En, Confirm) => "Confirm",
        (Lang::Id, Confirm) => "Konfirmasi",
        (Lang::En, NeedsConfirm) => "Confirm it is you first.",
        (Lang::Id, NeedsConfirm) => "Konfirmasi dulu bahwa ini Anda.",
        (Lang::En, Saved) => "Saved.",
        (Lang::Id, Saved) => "Tersimpan.",
        (Lang::En, EmailCodeSent) => "If this address can be used, we sent it a 6-digit code. Enter it to finish.",
        (Lang::Id, EmailCodeSent) => {
            "Jika alamat ini dapat dipakai, kami telah mengirim kode 6 digit. Masukkan untuk menyelesaikan."
        }
        (Lang::En, OwnCodeSent) => "We sent a 6-digit code to your current address:",
        (Lang::Id, OwnCodeSent) => "Kami telah mengirim kode 6 digit ke alamat Anda sekarang:",
        (Lang::En, EmailInUse) => "This address cannot be used. Try another one.",
        (Lang::Id, EmailInUse) => "Alamat ini tidak dapat dipakai. Coba alamat lain.",
        (Lang::En, Deleted) => "Your account was deleted.",
        (Lang::Id, Deleted) => "Akun Anda telah dihapus.",
        (Lang::En, WrongEmail) => "That is not your email address.",
        (Lang::Id, WrongEmail) => "Itu bukan alamat email Anda.",
        (Lang::En, BadPicture) => "The picture must be an https URL of at most 2 KiB.",
        (Lang::Id, BadPicture) => "Foto harus berupa URL https paling panjang 2 KiB.",
        (Lang::En, SignOut) => "Sign out",
        (Lang::Id, SignOut) => "Keluar",
    }
}

// ------------------------------------------------------------------ SQL

#[derive(Debug, Deserialize)]
struct Listed {
    id: Uuid,
    ip: Option<String>,
    user_agent: Option<String>,
    last_seen_at: String,
}

#[derive(Debug, Deserialize)]
struct Consent {
    project_id: Uuid,
}

#[derive(Debug, Deserialize)]
struct Overview {
    has_password: bool,
    sessions: Vec<Listed>,
    consents: Vec<Consent>,
    /// The second step of the person's own.
    factors: Vec<step::Own>,
    passkeys: Vec<Passkey>,
    guarded: Vec<Guarded>,
}

async fn overview(conn: &mut Conn, user_id: Uuid) -> AppResult<Overview> {
    let sql = format!(
        "SELECT jsonb_build_object( \
           'has_password', EXISTS (SELECT 1 FROM auth_private.passwords p WHERE p.user_id = $1), \
           'sessions', COALESCE((SELECT jsonb_agg(x ORDER BY x->>'last_seen_at' DESC) FROM ( \
                SELECT jsonb_build_object('id', s.id, 'ip', s.ip, 'user_agent', s.user_agent, \
                                          'last_seen_at', s.last_seen_at) AS x \
                  FROM auth_private.sessions s WHERE s.user_id = $1 AND s.expires_at > now() \
                 ORDER BY s.last_seen_at DESC LIMIT {SESSIONS_SHOWN}) l), '[]'::jsonb), \
           'consents', COALESCE((SELECT jsonb_agg(jsonb_build_object('project_id', c.project_id) ORDER BY c.granted_at) \
                                   FROM auth.consents c WHERE c.user_id = $1 AND {consented}), '[]'::jsonb), \
           'factors', {factors}, 'passkeys', {passkeys}, 'guarded', {guarded})",
        consented = users::consented("c"),
        factors = listed_sql("f.user_id = $1 AND f.project_id IS NULL", ""),
        passkeys = passkeys_sql("f.user_id = $1 AND f.project_id IS NULL"),
        guarded = step::GUARDED,
    );
    Ok(conn.query_one(&sql, params![user_id]).await?)
}

/// A sign-in proved again: the `auth_time` of `session` is now, and `amr`
/// begins with this proof ([`Me::by_mail`] reads it there). `false`, and
/// nothing written, when the `attempt` of the password that proved it is
/// over, or the session is.
async fn reauthenticated(conn: &mut Conn, session: &Session, amr: &str, attempt: Option<&Attempt>) -> AppResult<bool> {
    let sql = format!(
        "UPDATE auth_private.sessions SET auth_time = now(), amr = $2::text || array_remove(amr, $2::text) \
          WHERE id = $1 AND {}",
        Attempt::good_sql("$3::uuid", 4)
    );
    let mut written = params![session.id, amr, session.user.id];
    written.extend(Attempt::params(attempt));
    let results = conn.run(&[statement(USER_HELD, params![session.user.id]), statement(&sql, written)]).await?;
    Ok(results.last().is_some_and(|result| affected(result) == 1))
}

// ------------------------------------------------------------------ context

/// The signed-in user of this browser.
struct Me {
    conn: Conn,
    session: Session,
    lang: Lang,
}

impl Me {
    /// They signed in lately, and passed their second step lately when they
    /// have one.
    fn recent(&self) -> bool {
        self.signed_in_recently() && self.session.step_at.is_none_or(lately)
    }

    fn signed_in_recently(&self) -> bool {
        lately(self.session.auth_time)
    }

    /// A recent sign-in whose newest proof is a code mailed to the person's
    /// address; a password proves only that somebody knows it.
    fn by_mail(&self) -> bool {
        self.recent() && self.session.amr.first().is_some_and(|proof| proof == "otp")
    }

    /// [`Self::by_mail`], or a recent sign-in whose newest proof is a passkey.
    fn by_more_than_a_password(&self) -> bool {
        self.by_mail() || (self.recent() && self.session.amr.first().is_some_and(|proof| proof == PASSKEY))
    }
}

fn lately(at: OffsetDateTime) -> bool {
    (OffsetDateTime::now_utc() - at).whole_seconds() <= RECENT_S
}

/// The session of the SSO cookie, or the answer that sends the browser to
/// the sign-in page.
async fn me(state: &AppState, ctx: &Ctx) -> Result<Me, Response> {
    let lang = ctx.lang(None);
    let Some(token) = ctx.sso_token() else { return Err(see_other("/signin", &[])) };
    let mut conn = connect(state, ctx.tenant.workspace_id).await.map_err(|e| failure_page(ctx, lang, e))?;
    match store::session(&mut conn, &token_hash(&token), None).await {
        Ok(Some(session)) if session.user.active() => Ok(Me { conn, session, lang }),
        Ok(_) => Err(see_other("/signin", &[flow::clear_sso_cookie()])),
        Err(err) => Err(failure_page(ctx, lang, err.into())),
    }
}

/// A form post of the page: limits, the form, CSRF, the session.
async fn post(state: &AppState, ctx: &Ctx, body: &[u8]) -> Result<(HashMap<String, String>, String, Me), Response> {
    ctx.page_limit(state)?;
    let lang = ctx.lang(None);
    let Some(form) = web::form(&ctx.headers, body) else {
        return Err(message_page(ctx, None, lang, StatusCode::BAD_REQUEST, T::BadRequest));
    };
    let pre = flow::token_cookie(&ctx.headers, flow::PRE_COOKIE);
    let Some(pre) = pre.filter(|_| csrf_ok(ctx, &form)) else {
        return Err(message_page(ctx, None, lang, StatusCode::FORBIDDEN, T::Expired));
    };
    let me = me(state, ctx).await?;
    Ok((form, pre, me))
}

fn back(notice: &str) -> Response {
    see_other(&format!("/account?done={notice}"), &[])
}

fn when(raw: &str) -> String {
    OffsetDateTime::parse(raw, &Rfc3339).map(device::utc_minute).unwrap_or_default()
}

// ------------------------------------------------------------------ the page

/// `GET /account`.
pub async fn account_page(State(state): State<AppState>, ctx: Ctx, RawQuery(query): RawQuery) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let q = pairs(query.as_deref().unwrap_or("").as_bytes()).unwrap_or_default();
    let notice = q.contains_key("done").then(|| a(ctx.lang(None), A::Saved));
    let mut me = match me(&state, &ctx).await {
        Ok(me) => me,
        Err(answer) => return answer,
    };
    render(&state, &ctx, &mut me, None, notice, StatusCode::OK).await
}

async fn render(
    state: &AppState,
    ctx: &Ctx,
    me: &mut Me,
    error: Option<&str>,
    notice: Option<&str>,
    status: StatusCode,
) -> Response {
    let lang = me.lang;
    let mut overview = match overview(&mut me.conn, me.session.user.id).await {
        Ok(o) => o,
        Err(err) => return failure_page(ctx, lang, err),
    };
    let mut ids: Vec<Uuid> = overview.consents.iter().map(|c| c.project_id).collect();
    ids.extend(overview.guarded.iter().map(|account| account.project_id));
    let names = match project_names(&state.db, ctx.tenant.workspace_id, &ids).await {
        Ok(names) => names,
        Err(err) => return failure_page(ctx, lang, err.into()),
    };
    step::name(&mut overview.guarded, &names);
    let (pre, cookie) = match ctx.pre_session() {
        Ok(found) => found,
        Err(err) => return failure_page(ctx, lang, err),
    };
    let csrf = ctx.macs.csrf(&pre);
    let user = &me.session.user;
    let mut page = Page::new(lang);
    let title = a(lang, A::Title);
    page.wide().top(title, &user.email, ("/logout", a(lang, A::SignOut)));
    page.error(error).notice(notice);

    page.section(a(lang, A::Profile), None);
    page.form("/account/profile", &csrf, &[]);
    optional_input(&mut page, a(lang, A::Name), "name", user.name.as_deref().unwrap_or(""), NAME_MAX);
    optional_input(&mut page, a(lang, A::Picture), "picture_url", user.picture.as_deref().unwrap_or(""), PICTURE_MAX);
    page.button(a(lang, A::Save), None, false);
    page.end_form().end_section();

    if me.by_mail() {
        page.section(a(lang, A::EmailTitle), None);
        page.form("/account/email", &csrf, &[]);
        page.input(a(lang, A::NewEmail), "email", "email", "", "autocomplete=\"email\" maxlength=\"254\"");
        page.button(a(lang, A::ChangeEmail), None, false);
        page.end_form().end_section();
    } else if me.recent() || overview.has_password {
        // Without a password the code below opens this form too.
        page.section(a(lang, A::EmailTitle), Some(a(lang, A::EmailHelp)));
        code_button(&mut page, &csrf, true);
        page.end_section();
    }
    if me.recent() {
        page.section(a(lang, A::PasswordTitle), Some(page.t(T::PasswordRules)));
        page.form("/account/password", &csrf, &[]);
        page.input(
            page.t(T::NewPassword),
            "password",
            "password",
            "",
            "autocomplete=\"new-password\" minlength=\"10\" maxlength=\"128\"",
        );
        page.button(a(lang, A::SetPassword), None, false);
        page.small(a(lang, A::SetPasswordHelp));
        page.end_form().end_section();
    } else if me.signed_in_recently() {
        step::confirm(&mut page, lang);
    } else {
        let help = if overview.has_password { A::ConfirmHelp } else { A::ConfirmCodeHelp };
        page.section(a(lang, A::ConfirmTitle), Some(a(lang, help)));
        if overview.has_password {
            page.form("/account/reauth", &csrf, &[]);
            page.input(
                page.t(T::Password),
                "password",
                "password",
                "",
                "autocomplete=\"current-password\" maxlength=\"128\"",
            );
            page.button(a(lang, A::Confirm), None, false);
            page.end_form();
        } else {
            code_button(&mut page, &csrf, false);
        }
        page.end_section();
    }
    if let Err(err) = passkey::section(&mut page, state, ctx, me, &csrf, &overview) {
        return failure_page(ctx, lang, err);
    }
    step::section(&mut page, me, &csrf, &overview);

    page.section(a(lang, A::Sessions), None).rows();
    for s in &overview.sessions {
        let seen: Vec<String> = device::short_ip(s.ip.as_deref()).into_iter().chain([when(&s.last_seen_at)]).collect();
        page.row(&device::label(s.user_agent.as_deref()), &seen);
        if s.id == me.session.id {
            page.tag(a(lang, A::ThisBrowser));
        } else {
            page.form("/account/sessions/revoke", &csrf, &[("session_id", &s.id.to_string())]);
            page.button(a(lang, A::Revoke), None, true);
            page.end_form();
        }
        page.end_row();
    }
    page.end_rows();
    if overview.sessions.len() > 1 {
        page.form("/account/sessions/revoke", &csrf, &[("session_id", "others")]);
        page.button(a(lang, A::RevokeOthers), None, true);
        page.end_form();
    }
    page.end_section();

    page.section(a(lang, A::Projects), None);
    let apps: Vec<&ProjectName> = overview
        .consents
        .iter()
        .filter_map(|consent| names.iter().find(|project| project.id == consent.project_id))
        .collect();
    if apps.is_empty() {
        page.p(a(lang, A::NoProjects));
    } else {
        page.rows();
        for project in apps {
            page.row(&project.name, &[]);
            page.form("/account/consents/withdraw", &csrf, &[("project_id", &project.id.to_string())]);
            page.button(a(lang, A::Withdraw), None, true);
            page.end_form().end_row();
        }
        page.end_rows();
    }
    page.end_section();

    if me.recent() {
        page.section(a(lang, A::ExportTitle), None);
        page.form("/account/export", &csrf, &[]);
        step::fields(&mut page, lang, &overview.guarded, false);
        page.button(a(lang, A::Export), None, true);
        page.end_form().end_section();
        page.section(a(lang, A::DeleteTitle), Some(a(lang, A::DeleteHelp)));
        page.form("/account/delete", &csrf, &[]);
        page.input(page.t(T::Email), "confirm_email", "email", "", "autocomplete=\"off\" maxlength=\"254\"");
        step::fields(&mut page, lang, &overview.guarded, true);
        page.danger(a(lang, A::Delete));
        page.end_form().end_section();
    }
    web::with_cookies(page.answer(status, title, &ctx.brand(None), &[]), &[cookie])
}

/// In place of a form that wants a code mailed to the person's address
/// ([`Me::by_mail`]): the button that sends it.
fn code_button(page: &mut Page, csrf: &str, secondary: bool) {
    page.form("/account/reauth/code", csrf, &[]);
    page.button(page.t(T::SendCode), None, secondary);
    page.end_form();
}

fn optional_input(page: &mut Page, label: &str, name: &str, value: &str, max: usize) {
    page.raw(&format!(
        "<label>{}<input name=\"{}\" type=\"text\" value=\"{}\" maxlength=\"{max}\"></label>",
        esc(label),
        esc(name),
        esc(value)
    ));
}

/// Re-renders the page with an error.
async fn again(state: &AppState, ctx: &Ctx, me: &mut Me, error: &str, status: StatusCode) -> Response {
    render(state, ctx, me, Some(error), None, status).await
}

/// The page answer for a change that needs a recent sign-in.
async fn needs_recent(state: &AppState, ctx: &Ctx, me: &mut Me) -> Option<Response> {
    if me.recent() {
        return None;
    }
    let text = a(me.lang, A::NeedsConfirm);
    Some(again(state, ctx, me, text, StatusCode::FORBIDDEN).await)
}

// ------------------------------------------------------------------ profile

/// `POST /account/profile` (`name`, `picture_url`): `user.updated`.
pub async fn profile(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let name = form.get("name").map(|n| n.trim()).filter(|n| !n.is_empty());
    let picture = form.get("picture_url").map(|p| p.trim()).filter(|p| !p.is_empty());
    if name.is_some_and(|n| n.chars().count() > NAME_MAX || n.chars().any(char::is_control)) {
        let text = crate::enduser::pages::t(me.lang, T::BadRequest);
        return again(&state, &ctx, &mut me, text, StatusCode::BAD_REQUEST).await;
    }
    let picture_ok = picture.is_none_or(|p| {
        p.len() <= PICTURE_MAX
            && url::Url::parse(p)
                .is_ok_and(|u| u.scheme() == "https" && u.host_str().is_some() && u.username().is_empty())
    });
    if !picture_ok {
        let text = a(me.lang, A::BadPicture);
        return again(&state, &ctx, &mut me, text, StatusCode::BAD_REQUEST).await;
    }
    let update = "UPDATE auth.users SET name = $2, picture_url = $3, \
                         updated_at = CASE WHEN name IS DISTINCT FROM $2 OR picture_url IS DISTINCT FROM $3 \
                                           THEN now() ELSE updated_at END WHERE id = $1";
    let announce = users::updated_events("c.user_id = $1");
    let user_id = me.session.user.id;
    let result = me
        .conn
        .run(&[statement(update, params![user_id, name, picture]), statement(&announce, params![user_id])])
        .await;
    match result {
        Ok(_) => {
            relay::relay_soon(&state, ctx.tenant.workspace_id);
            back("profile")
        }
        Err(err) => failure_page(&ctx, me.lang, err.into()),
    }
}

// ------------------------------------------------------------------ codes

/// Mails a 6-digit code (no magic link) for an account step; stores it
/// bound to this browser. `Ok(false)` when it is silently not sent (the
/// address's limits).
/// What [`send_code`] mails: to whom, the flow stored with the code, the
/// subject and the lines above and below the code.
struct CodeMail<'a> {
    to: &'a str,
    stored_flow: &'a str,
    subject: String,
    intro: &'a str,
    outro: &'a str,
}

/// The address an account step's code went to.
#[derive(Clone, Copy)]
enum SentTo<'a> {
    /// The person's current one.
    Current,
    /// The one they want; the page does not say whether it is free. It asks
    /// for the codes of these accounts too, which move along.
    New(&'a [Guarded]),
}

async fn send_code(state: &AppState, ctx: &Ctx, me: &mut Me, pre: &str, m: CodeMail<'_>) -> AppResult<Option<Uuid>> {
    let Some(sender) = mail::sender(state, &ctx.tenant) else { return Err(AppError::database_unavailable()) };
    let ws = ctx.tenant.workspace_id;
    if sender.instance && !state.enduser.limits.mail(ws) {
        crate::enduser::limit_tripped(state, ws, "mail");
        return Ok(None);
    }
    // The plan's hourly quota of the instance's sender (platform::mail_quota).
    if sender.instance {
        crate::platform::mail_quota::take(state, ctx.tenant.workspace_id).await?;
    }
    let code_id = Uuid::now_v7();
    let code = crate::enduser::signin::six_digits()?;
    let hex = data_encoding::HEXLOWER;
    let created = store::create_code(
        &mut me.conn,
        &store::NewCode {
            id: code_id,
            email: m.to,
            purpose: "signin",
            code_hash: &hex.encode(&ctx.macs.code_hash(code_id, &code)),
            // No link for these codes: a random hash nobody holds.
            link_hash: &hex.encode(&random_array::<32>()?),
            browser_hash: &token_hash(pre),
            flow: m.stored_flow,
            allow_new: true,
            link_minutes: store::CODE_MINUTES,
            project: None,
        },
    )
    .await?;
    if !created.live() {
        return Ok(None);
    }
    let message = mail::plain_mail(&sender, m.to, m.subject, &[m.intro, m.outro], Some(&code));
    state.mailer.send(message, Priority::Code).map_err(|_| AppError::database_unavailable())?;
    Ok(Some(code_id))
}

/// The code entry page of an account step.
fn code_page(
    ctx: &Ctx,
    me: &Me,
    pre: &str,
    to: SentTo<'_>,
    code_id: Uuid,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let lang = me.lang;
    let mut page = Page::new(lang);
    let title = page.t(T::CodeSentTitle);
    page.h1(title);
    page.error(error);
    let action = match to {
        SentTo::Current => {
            page.p(&format!("{} {}", a(lang, A::OwnCodeSent), me.session.user.email));
            "/account/reauth/verify"
        }
        SentTo::New(_) => {
            page.p(a(lang, A::EmailCodeSent));
            "/account/email/verify"
        }
    };
    let id = code_id.to_string();
    page.form(action, &ctx.macs.csrf(pre), &[("code_id", &id)]);
    page.input(page.t(T::Code), "code", "text", "", MAILED_CODE);
    if let SentTo::New(accounts) = to {
        step::fields(&mut page, lang, accounts, true);
    }
    page.button(page.t(T::Verify), None, false);
    page.end_form();
    page.link("/account", page.t(T::StartOver));
    html(status, page.render(title, &ctx.brand(None)))
}

/// The mailed code that a form answers.
fn code_id(form: &HashMap<String, String>) -> Uuid {
    form.get("code_id").and_then(|id| Uuid::try_parse(id).ok()).unwrap_or_default()
}

/// Checks a code of this browser, counting the attempt: the flow it was
/// stored with, or `None`. It is not used up ([`store::consume_code`]).
async fn check_code(ctx: &Ctx, me: &mut Me, pre: &str, form: &HashMap<String, String>) -> AppResult<Option<String>> {
    let code_id = code_id(form);
    let code = form.get("code").map(|c| c.trim().to_owned()).unwrap_or_default();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let Some(row) = store::code_attempt(&mut me.conn, code_id, &token_hash(pre)).await? else { return Ok(None) };
    let expected = data_encoding::HEXLOWER.encode(&ctx.macs.code_hash(code_id, &code));
    Ok(bool::from(expected.as_bytes().ct_eq(row.code_hash.as_bytes())).then_some(row.flow))
}

// ------------------------------------------------------------------ re-authentication

/// `POST /account/reauth` (`password`): a recent sign-in again, with the
/// failure limits of the sign-in page.
pub async fn reauth(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let password = form.get("password").cloned().unwrap_or_default();
    let lang = me.lang;
    let bad = crate::enduser::pages::t(lang, T::BadCredentials);
    if password.is_empty() || password.len() > crate::enduser::signin::PASSWORD_MAX * 4 {
        return again(&state, &ctx, &mut me, bad, StatusCode::UNAUTHORIZED).await;
    }
    let email = me.session.user.email.clone();
    // No connection is held while hashing (auth.md "Cost per operation").
    let Me { conn, session, lang } = me;
    drop(conn);
    // The person's password, whichever project: no project's ban.
    let outcome = check_password(&state, &ctx, &email, password, Recheck::Here, None, store::PasswordWay::Pages).await;
    let mut me = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => Me { conn, session, lang },
        Err(err) => return failure_page(&ctx, lang, err),
    };
    let attempt = match outcome {
        Ok(PasswordOutcome::Valid { attempt, .. }) => attempt,
        Ok(PasswordOutcome::TooMany) => {
            let text = crate::enduser::pages::t(lang, T::TooMany);
            return again(&state, &ctx, &mut me, text, StatusCode::TOO_MANY_REQUESTS).await;
        }
        Ok(PasswordOutcome::Wrong | PasswordOutcome::Inactive | PasswordOutcome::NotConfirmed) => {
            return again(&state, &ctx, &mut me, bad, StatusCode::UNAUTHORIZED).await;
        }
        Err(err) => return failure_page(&ctx, lang, err),
    };
    match reauthenticated(&mut me.conn, &me.session, "pwd", Some(&attempt)).await {
        Ok(true) => see_other("/account", &[]),
        Ok(false) => match attempt.failed(&mut me.conn).await {
            Ok(()) => again(&state, &ctx, &mut me, bad, StatusCode::UNAUTHORIZED).await,
            Err(err) => failure_page(&ctx, lang, err.into()),
        },
        Err(err) => failure_page(&ctx, lang, err),
    }
}

/// `POST /account/reauth/code`: a code to the user's own address (users
/// without a password, and everybody for the address form).
pub async fn reauth_code(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (_, pre, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let to = me.session.user.email.clone();
    let stored = format!("reauth|{}", me.session.id);
    let (subject, intro, outro) = match me.lang {
        Lang::En => (
            format!("Your confirmation code for {}", ctx.tenant.workspace_name),
            "Use this code to confirm it is you:",
            "The code is valid for 10 minutes. If you did not ask for it, somebody else is signed in to your account: \
             give the code to nobody and change your password.",
        ),
        Lang::Id => (
            format!("Kode konfirmasi {} Anda", ctx.tenant.workspace_name),
            "Gunakan kode ini untuk konfirmasi bahwa ini Anda:",
            "Kode berlaku 10 menit. Jika Anda tidak memintanya, ada orang lain yang masuk ke akun Anda: jangan \
             berikan kode ini kepada siapa pun dan ganti kata sandi Anda.",
        ),
    };
    let mail = CodeMail { to: &to, stored_flow: &stored, subject, intro, outro };
    match send_code(&state, &ctx, &mut me, &pre, mail).await {
        Ok(Some(id)) => code_page(&ctx, &me, &pre, SentTo::Current, id, None, StatusCode::OK),
        // Over the mail limits. Their own address: there is nothing to hide.
        Ok(None) => {
            let text = crate::enduser::pages::t(me.lang, T::TooMany);
            again(&state, &ctx, &mut me, text, StatusCode::TOO_MANY_REQUESTS).await
        }
        Err(err) => failure_page(&ctx, me.lang, err),
    }
}

/// `POST /account/reauth/verify` (`code_id`, `code`).
pub async fn reauth_verify(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, pre, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let expected = format!("reauth|{}", me.session.id);
    let code_id = code_id(&form);
    let confirmed = async {
        let checked = check_code(&ctx, &mut me, &pre, &form).await?;
        let right = checked.is_some_and(|flow| flow == expected) && store::consume_code(&mut me.conn, code_id).await?;
        if right {
            reauthenticated(&mut me.conn, &me.session, "otp", None).await?;
        }
        AppResult::Ok(right)
    };
    match confirmed.await {
        Ok(true) => see_other("/account", &[]),
        Ok(false) => {
            let text = crate::enduser::pages::t(me.lang, T::BadCode);
            code_page(&ctx, &me, &pre, SentTo::Current, code_id, Some(text), StatusCode::UNAUTHORIZED)
        }
        Err(err) => failure_page(&ctx, me.lang, err),
    }
}

// ------------------------------------------------------------------ email

/// `POST /account/email` (`email`, recent sign-in by a mailed code): a code
/// to the new address. An address in use gets the same page and no mail.
pub async fn email_start(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, pre, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    if !me.by_mail() {
        let text = a(me.lang, A::NeedsConfirm);
        return again(&state, &ctx, &mut me, text, StatusCode::FORBIDDEN).await;
    }
    let Some(new) = form.get("email").and_then(|e| web::email(e)) else {
        let text = crate::enduser::pages::t(me.lang, T::InvalidEmail);
        return again(&state, &ctx, &mut me, text, StatusCode::BAD_REQUEST).await;
    };
    if new == me.session.user.email {
        let text = a(me.lang, A::EmailInUse);
        return again(&state, &ctx, &mut me, text, StatusCode::BAD_REQUEST).await;
    }
    let taken: AppResult<Value> = me
        .conn
        .query_one(
            "SELECT jsonb_build_object('taken', EXISTS (SELECT 1 FROM auth.users WHERE email = $1))",
            params![new],
        )
        .await
        .map_err(Into::into);
    let taken = match taken {
        Ok(v) => v["taken"].as_bool().unwrap_or(true),
        Err(err) => return failure_page(&ctx, me.lang, err),
    };
    let accounts = match step::guarded(&state, &ctx, &mut me).await {
        Ok(accounts) => accounts,
        Err(err) => return failure_page(&ctx, me.lang, err),
    };
    if taken {
        // No enumeration: the same page, a code id that names nothing.
        return code_page(&ctx, &me, &pre, SentTo::New(&accounts), Uuid::now_v7(), None, StatusCode::OK);
    }
    let stored = format!("email|{}|{new}", me.session.user.id);
    let (subject, intro, outro) = match me.lang {
        Lang::En => (
            format!("Confirm your new email for {}", ctx.tenant.workspace_name),
            "Use this code to confirm your new email address:",
            "The code is valid for 10 minutes. If you did not ask for it, you can ignore this email.",
        ),
        Lang::Id => (
            format!("Konfirmasi email baru Anda untuk {}", ctx.tenant.workspace_name),
            "Gunakan kode ini untuk mengonfirmasi alamat email baru Anda:",
            "Kode berlaku 10 menit. Jika Anda tidak memintanya, abaikan email ini.",
        ),
    };
    let mail = CodeMail { to: &new, stored_flow: &stored, subject, intro, outro };
    match send_code(&state, &ctx, &mut me, &pre, mail).await {
        // Not sent (limits): the same page; the code just never arrives.
        Ok(id) => {
            let id = id.unwrap_or_else(Uuid::now_v7);
            code_page(&ctx, &me, &pre, SentTo::New(&accounts), id, None, StatusCode::OK)
        }
        Err(err) => failure_page(&ctx, me.lang, err),
    }
}

/// What became of a new address.
enum Moved {
    /// It is theirs, and that of their accounts.
    To(String, Passed),
    /// The code mailed there is not right, or not good any more.
    BadCode,
    /// The code of an account ([`Codes::Refused`]).
    Refused(String, StatusCode, Option<i64>),
    /// Somebody else has it since.
    Taken,
}

/// Moves the person and their accounts to the address whose mailed code the
/// `form` has. The codes of `accounts` are looked at after that one, and with
/// one that is not right the mailed code stays good.
async fn move_address(
    state: &AppState,
    ctx: &Ctx,
    me: &mut Me,
    pre: &str,
    form: &HashMap<String, String>,
    accounts: &[Guarded],
) -> AppResult<Moved> {
    let user_id = me.session.user.id;
    let flow = check_code(ctx, me, pre, form).await?.unwrap_or_default();
    let Some(new) = flow.strip_prefix(&format!("email|{user_id}|")) else { return Ok(Moved::BadCode) };
    let passed = match step::passed(state, ctx, me, form, accounts, true).await? {
        Codes::Right(passed) => passed,
        Codes::Refused { text, status, wait } => return Ok(Moved::Refused(text, status, wait)),
    };
    if !store::consume_code_of(&mut me.conn, code_id(form), me.session.id).await? {
        me.conn.rollback().await?;
        return Ok(Moved::BadCode);
    }
    let announce = users::updated_events("c.user_id = $1");
    let moved = me
        .conn
        .run(&[
            statement(
                "UPDATE auth.users SET email = $2, email_verified = true, updated_at = now() WHERE id = $1",
                params![user_id, new],
            ),
            statement(
                "UPDATE auth.identities SET subject = $2 WHERE user_id = $1 AND provider IN ('email', 'password')",
                params![user_id, new],
            ),
            // The person's accounts take the address along, confirmed here
            // (an account with the new address in its project is a conflict).
            statement(
                "UPDATE auth.consents SET email = $2, email_confirmed_at = now(), confirmed_by = 'inside', \
                 updated_at = now() WHERE user_id = $1",
                params![user_id, new],
            ),
            statement(&announce, params![user_id]),
            statement("COMMIT", Vec::new()),
        ])
        .await;
    match moved {
        Ok(_) => Ok(Moved::To(new.to_owned(), passed)),
        Err(err) if err.unique_violation().is_some() => {
            me.conn.rollback().await?;
            Ok(Moved::Taken)
        }
        Err(err) => Err(err.into()),
    }
}

/// `POST /account/email/verify` (`code_id`, `code`): the change takes
/// effect, `user.updated` goes out, the old address gets a notice.
pub async fn email_verify(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, pre, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let old = me.session.user.email.clone();
    let accounts = match step::guarded(&state, &ctx, &mut me).await {
        Ok(accounts) => accounts,
        Err(err) => return failure_page(&ctx, me.lang, err),
    };
    let (text, status, wait) = match move_address(&state, &ctx, &mut me, &pre, &form, &accounts).await {
        Ok(Moved::To(new, passed)) => return moved(&state, &ctx, me, (&old, &new), passed, &accounts),
        Ok(Moved::Taken) => {
            let text = a(me.lang, A::EmailInUse);
            return again(&state, &ctx, &mut me, text, StatusCode::CONFLICT).await;
        }
        Ok(Moved::BadCode) => {
            let text = crate::enduser::pages::t(me.lang, T::BadCode);
            (text.to_owned(), StatusCode::UNAUTHORIZED, None)
        }
        Ok(Moved::Refused(text, status, wait)) => (text, status, wait),
        Err(err) => return failure_page(&ctx, me.lang, err),
    };
    let page = code_page(&ctx, &me, &pre, SentTo::New(&accounts), code_id(&form), Some(&text), status);
    step::retry_after(page, wait)
}

/// The person has the address `new`: the apps hear of it, and `old` too.
fn moved(
    state: &AppState,
    ctx: &Ctx,
    me: Me,
    (old, new): (&str, &str),
    passed: Passed,
    accounts: &[Guarded],
) -> Response {
    let Me { conn, lang, .. } = me;
    drop(conn);
    passed.moved().tell(state, ctx, lang, accounts);
    relay::relay_soon(state, ctx.tenant.workspace_id);
    if let Some(sender) = mail::sender(state, &ctx.tenant) {
        let (subject, text) = match lang {
            Lang::En => (
                format!("Your email for {} was changed", ctx.tenant.workspace_name),
                format!(
                    "The email address of your account was changed to {new}. If you did not do this, contact the app's support."
                ),
            ),
            Lang::Id => (
                format!("Email Anda untuk {} telah diganti", ctx.tenant.workspace_name),
                format!(
                    "Alamat email akun Anda telah diganti menjadi {new}. Jika bukan Anda, hubungi dukungan aplikasi."
                ),
            ),
        };
        let notice = mail::plain_mail(&sender, old, subject, &[&text], None);
        if state.mailer.send(notice, Priority::Notice).is_err() {
            tracing::warn!(workspace = %ctx.tenant.workspace_id, "email change notice not queued");
        }
    }
    back("email")
}

// ------------------------------------------------------------------ password

/// `POST /account/password` (`password`, recent sign-in): set or change;
/// every other session ends.
pub async fn password(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    if let Some(answer) = needs_recent(&state, &ctx, &mut me).await {
        return answer;
    }
    let password = form.get("password").cloned().unwrap_or_default();
    let email = me.session.user.email.clone();
    if !crate::enduser::signin::password_acceptable(&password, &email) {
        let text = crate::enduser::pages::t(me.lang, T::WeakPassword);
        return again(&state, &ctx, &mut me, text, StatusCode::BAD_REQUEST).await;
    }
    // No connection is held while hashing (auth.md "Cost per operation").
    let Me { conn, session, lang } = me;
    drop(conn);
    let hash = match state.passwords.hash(password).await {
        Ok(hash) => hash,
        Err(err) => return failure_page(&ctx, lang, err),
    };
    let mut conn = match connect(&state, ctx.tenant.workspace_id).await {
        Ok(conn) => conn,
        Err(err) => return failure_page(&ctx, lang, err),
    };
    let pages = passkeys::pages_of(&state, &ctx.tenant);
    let name = pages.as_ref().map(|site| site.name.as_str());
    let result = store::set_password(&mut conn, session.user.id, &hash, &email, session.id, name).await;
    drop(conn);
    match result {
        Ok(Some(written)) => {
            written.ended.tell(&state, ctx.tenant.workspace_id).await;
            let button = Button::of(&state, &ctx, lang, None, About::PasswordChanged, written.since, &email);
            let (passkeys, button) = (written.passkeys, button.as_ref());
            crate::enduser::notices::password_changed(&state, &ctx.tenant, lang, &email, passkeys, None, button);
            back("password")
        }
        Ok(None) => see_other("/signin", &[flow::clear_sso_cookie()]),
        Err(err) => failure_page(&ctx, lang, err.into()),
    }
}

// ------------------------------------------------------------------ sessions and consents

/// `POST /account/sessions/revoke` (`session_id`, or `others`): the
/// session ends with its refresh tokens.
pub async fn revoke_session(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let user_id = me.session.user.id;
    let current = me.session.id;
    let which = match form.get("session_id").map(String::as_str) {
        Some("others") => Some(("user_id = $1 AND id <> $2", current)),
        Some(raw) => match Uuid::try_parse(raw) {
            Ok(id) if id != current => Some(("user_id = $1 AND id = $2", id)),
            _ => None,
        },
        None => None,
    };
    let result = match which {
        Some((condition, id)) => {
            let sql = ended::sessions_sql(condition);
            me.conn.run(&[statement(&sql, params![user_id, id])]).await.and_then(|r| Ended::of(r.first()))
        }
        None => Ok(Ended::default()),
    };
    let lang = me.lang;
    drop(me);
    match result {
        Ok(ended) => {
            ended.tell(&state, ctx.tenant.workspace_id).await;
            back("sessions")
        }
        Err(err) => failure_page(&ctx, lang, err.into()),
    }
}

/// `POST /account/consents/withdraw` (`project_id`): the project's
/// tokens, sessions and waiting codes of the user end and it gets
/// `user.disconnected` (auth.md "Consent"). The account stays, marked
/// (docs/auth-parity.md "Withdrawing is not deleting"): its id, ban and
/// metadata are there when the person enters again.
pub async fn withdraw(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let Some(project_id) = form.get("project_id").and_then(|p| Uuid::try_parse(p).ok()) else {
        return back("projects");
    };
    let user_id = me.session.user.id;
    let announce = users::events_sql("user.disconnected", "c.user_id = $1 AND c.project_id = $2", false);
    let theirs = "user_id = $1 AND project_id = $2";
    let (held, tokens, sessions) = (ended::held_sql(theirs), ended::tokens_sql(theirs), ended::sessions_sql(theirs));
    let result = me
        .conn
        .run(&[
            statement(&announce, params![user_id, project_id]),
            statement(
                "UPDATE auth.consents SET withdrawn_at = now(), updated_at = now() \
                  WHERE user_id = $1 AND project_id = $2 AND withdrawn_at IS NULL",
                params![user_id, project_id],
            ),
            statement(&held, params![user_id, project_id]),
            statement(&tokens, params![user_id, project_id]),
            statement(&sessions, params![user_id, project_id]),
            statement(
                "DELETE FROM auth_private.grants WHERE user_id = $1 AND project_id = $2",
                params![user_id, project_id],
            ),
            statement(
                "DELETE FROM auth_private.challenges WHERE user_id = $1 AND project_id = $2",
                params![user_id, project_id],
            ),
        ])
        .await;
    let lang = me.lang;
    drop(me);
    let ended = result.and_then(|results| {
        let mut ended = Ended::of(results.get(3))?;
        ended.add(Ended::of(results.get(4))?);
        Ok(ended)
    });
    match ended {
        Ok(ended) => {
            ended.tell(&state, ctx.tenant.workspace_id).await;
            relay::relay_soon(&state, ctx.tenant.workspace_id);
            back("projects")
        }
        Err(err) => failure_page(&ctx, lang, err.into()),
    }
}

// ------------------------------------------------------------------ export and delete

/// The codes in `form` for the accounts that have a second step of their
/// own, used up; or the page that says what is wrong with them. Where they
/// are not `needed`, also the accounts that are left out.
async fn codes_of_accounts(
    state: &AppState,
    ctx: &Ctx,
    me: &mut Me,
    form: &HashMap<String, String>,
    needed: bool,
) -> Result<Vec<Guarded>, Response> {
    let lang = me.lang;
    let failed = |err| failure_page(ctx, lang, err);
    let mut accounts = step::guarded(state, ctx, me).await.map_err(failed)?;
    match step::passed(state, ctx, me, form, &accounts, needed).await.map_err(failed)? {
        Codes::Right(passed) => {
            me.conn.commit().await.map_err(|err| failed(err.into()))?;
            let without = passed.without.clone();
            passed.tell(state, ctx, lang, &accounts);
            accounts.retain(|account| without.contains(&account.project_id));
            Ok(accounts)
        }
        Codes::Refused { text, status, wait } => {
            Err(step::retry_after(again(state, ctx, me, &text, status).await, wait))
        }
    }
}

/// What an export counts while it is made: the database's text, its rows and the answer are there side by side.
const EXPORT_ROOM: usize = 4 * 1024 * 1024;

/// What a person downloads: their export, and what is not in it.
#[derive(serde::Serialize)]
struct Download {
    #[serde(flatten)]
    export: users::Export,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    left_out: Vec<Value>,
}

/// `POST /account/export` (recent sign-in): the admin export's JSON, as a
/// download. `left_out` names the projects whose account has a second step
/// of its own and whose code was not given: nothing of these is in it. It
/// has a place beside the listener's long bodies until its last byte is
/// taken; `503` while there is no room for one more.
pub async fn export(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    if let Some(answer) = needs_recent(&state, &ctx, &mut me).await {
        return answer;
    }
    // Before the codes, which are used up.
    let Some(place) = state.enduser.bodies.for_answer(ctx.ip, EXPORT_ROOM) else {
        return failure_page(&ctx, me.lang, AppError::overloaded());
    };
    let left_out = match codes_of_accounts(&state, &ctx, &mut me, &form, false).await {
        Ok(left_out) => left_out,
        Err(answer) => return answer,
    };
    let without: Vec<Uuid> = left_out.iter().map(|account| account.project_id).collect();
    match users::export(&mut me.conn, me.session.user.id, &without).await {
        Ok(Some(export)) => {
            let named = |account: &Guarded| json!({ "project_id": account.project_id, "name": account.name });
            let doc = Download { export, left_out: left_out.iter().map(named).collect() };
            let text = serde_json::to_vec_pretty(&doc).unwrap_or_default();
            let mut response = (StatusCode::OK, place.until_taken(text)).into_response();
            let headers = response.headers_mut();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            headers.insert(CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"account.json\""));
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Ok(None) => see_other("/signin", &[]),
        Err(err) => failure_page(&ctx, me.lang, err.into()),
    }
}

/// `POST /account/delete` (`confirm_email`, recent sign-in): the admin's
/// erasure, audited as `user.deleted` by the user.
pub async fn delete(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    if let Some(answer) = needs_recent(&state, &ctx, &mut me).await {
        return answer;
    }
    let typed = form.get("confirm_email").map(|e| crate::validation::normalize_email(e)).unwrap_or_default();
    if typed != me.session.user.email {
        let text = a(me.lang, A::WrongEmail);
        return again(&state, &ctx, &mut me, text, StatusCode::BAD_REQUEST).await;
    }
    if let Err(answer) = codes_of_accounts(&state, &ctx, &mut me, &form, true).await {
        return answer;
    }
    let user_id = me.session.user.id;
    let erased = match users::erase(&mut me.conn, &ctx.macs, user_id).await {
        Ok(erased) => erased,
        Err(err) => return failure_page(&ctx, me.lang, err.into()),
    };
    let lang = me.lang;
    drop(me);
    relay::relay_soon(&state, ctx.tenant.workspace_id);
    let accounts = erased.as_ref().map_or(&[][..], |e| e.accounts.as_slice());
    // Every token of each account ends for the Data API too.
    for account in accounts {
        ended::account_closed(&state, account.project_id, account.id).await;
    }
    // Their analytics too, one erasure per account (insights.md "Who erases").
    if let Err(err) = crate::analytics::erasure::request_accounts(&state.db, ctx.tenant.workspace_id, accounts).await {
        tracing::error!(error = %err, "analytics erasure of a self-deletion was not recorded");
    }
    let projects = erased.map_or(0, |e| e.projects);
    // The actor columns know accounts, tokens and the system: an end user
    // is recorded as `system` named "end user", with `metadata.actor`.
    let actor = crate::domain::Actor::from_columns("system", None, "end user".to_owned());
    let name = user_id.to_string();
    let event = crate::repo::audit::NewEvent {
        workspace_id: Some(ctx.tenant.workspace_id),
        actor: &actor,
        action: "user.deleted",
        resource: Some(crate::repo::audit::Resource::new("end_user", user_id, &name)),
        project_id: None,
        ip: None,
        metadata: json!({ "actor": "user", "projects_told": projects }),
        reason: None,
    };
    if let Err(err) = crate::repo::audit::insert(&state.db, &event).await {
        tracing::error!(error = %err, "audit of a self-deletion failed");
    }
    let mut page = Page::new(lang);
    let title = a(lang, A::DeleteTitle);
    page.h1(title).p(a(lang, A::Deleted));
    web::with_cookies(html(StatusCode::OK, page.render(title, &ctx.brand(None))), &[flow::clear_sso_cookie()])
}
