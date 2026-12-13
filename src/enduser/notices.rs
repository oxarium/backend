//! The notices to end users (auth.md "Email"): "your password was changed"
//! and "new sign-in from a new device". Both are best effort: a sign-in or
//! a password change never fails because a notice could not be queued, and
//! the logs name neither the address nor the user.

use http::HeaderValue;
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::enduser::flow::{self, token_hash};
use crate::enduser::pages::Lang;
use crate::enduser::web::Ctx;
use crate::enduser::{Tenant, device, mail};
use crate::mailer::Priority;
use crate::params;
use crate::state::AppState;
use crate::wsdb::Conn;

/// A device cookie not seen for this long makes the browser new again.
pub const DEVICE_DAYS: i64 = 90;

fn account_url(tenant: &Tenant) -> String {
    format!("{}/account", tenant.issuer)
}

fn queue(state: &AppState, tenant: &Tenant, to: &str, subject: String, paragraphs: &[&str], what: &str) {
    let Some(sender) = mail::sender(state, tenant) else { return };
    let message = mail::plain_mail(&sender, to, subject, paragraphs, None);
    if state.mailer.send(message, Priority::Notice).is_err() {
        tracing::warn!(workspace = %tenant.workspace_id, notice = what, "end-user notice not queued");
    }
}

/// "Your password was changed", after a reset or a change on the account
/// page.
pub fn password_changed(state: &AppState, tenant: &Tenant, lang: Lang, to: &str) {
    let url = account_url(tenant);
    let (subject, body, help) = match lang {
        Lang::En => (
            format!("Your password for {} was changed", tenant.workspace_name),
            "The password of your account was just changed, and your other sessions were signed out.".to_owned(),
            format!("If you did not do this, reset your password now and review your account: {url}"),
        ),
        Lang::Id => (
            format!("Kata sandi Anda untuk {} telah diganti", tenant.workspace_name),
            "Kata sandi akun Anda baru saja diganti, dan sesi Anda yang lain telah dikeluarkan.".to_owned(),
            format!("Jika bukan Anda, atur ulang kata sandi sekarang dan periksa akun Anda: {url}"),
        ),
    };
    queue(state, tenant, to, subject, &[&body, &help], "password_changed");
}

#[derive(Debug, Deserialize)]
struct Seen {
    known: bool,
    first: bool,
}

/// After a sign-in: records this browser's device cookie for the user and,
/// when the workspace asks for it, mails the user if the browser is new
/// to them. A user's first browser never gets the mail. Returns the cookie
/// to set (`None` when the browser keeps its cookie or the step failed,
/// for instance on a database without `auth_0004_users` yet).
pub async fn device_seen(
    state: &AppState,
    ctx: &Ctx,
    conn: &mut Conn,
    user_id: Uuid,
    email: &str,
    lang: Lang,
) -> Option<HeaderValue> {
    let presented = flow::token_cookie(&ctx.headers, flow::DEVICE_COOKIE);
    let (token, cookie) = match presented {
        Some(token) => (token, None),
        None => {
            let token = flow::new_token().ok()?;
            let cookie = flow::device_cookie(&token);
            (token, cookie)
        }
    };
    // One statement, one snapshot: what was known before this sign-in,
    // then the cookie recorded and the user's stale ones dropped.
    let sql = format!(
        "WITH seen AS ( \
            SELECT EXISTS (SELECT 1 FROM auth_private.devices WHERE user_id = $1 AND hash = decode($2, 'hex') \
                             AND last_seen_at > now() - interval '{DEVICE_DAYS} days') AS known, \
                   NOT EXISTS (SELECT 1 FROM auth_private.devices WHERE user_id = $1) AS first), \
         stale AS (DELETE FROM auth_private.devices WHERE user_id = $1 AND hash <> decode($2, 'hex') \
                     AND last_seen_at < now() - interval '{DEVICE_DAYS} days'), \
         up AS (INSERT INTO auth_private.devices (user_id, hash) VALUES ($1, decode($2, 'hex')) \
                ON CONFLICT (user_id, hash) DO UPDATE SET last_seen_at = now()) \
         SELECT jsonb_build_object('known', known, 'first', first) FROM seen"
    );
    let seen: Seen = match conn.query_one(&sql, params![user_id, token_hash(&token)]).await {
        Ok(seen) => seen,
        Err(err) => {
            tracing::warn!(workspace = %ctx.tenant.workspace_id, error = %err, "device cookie not recorded");
            return None;
        }
    };
    if ctx.tenant.settings.notify_new_device && !seen.known && !seen.first {
        new_device(state, ctx, email, lang);
    }
    cookie
}

fn new_device(state: &AppState, ctx: &Ctx, to: &str, lang: Lang) {
    let tenant = &ctx.tenant;
    let when = device::utc_minute(OffsetDateTime::now_utc());
    let browser = device::label(ctx.user_agent());
    let ip = ctx.raw_ip.map(|ip| ip.to_string());
    let place = device::short_ip(ip.as_deref()).unwrap_or_else(|| "-".to_owned());
    let url = account_url(tenant);
    let (subject, body, help) = match lang {
        Lang::En => (
            format!("New sign-in to {}", tenant.workspace_name),
            format!("Your account was signed in from a new browser: {browser}, {place}, {when}."),
            format!("If this was not you, change your password and sign out the other sessions: {url}"),
        ),
        Lang::Id => (
            format!("Login baru ke {}", tenant.workspace_name),
            format!("Akun Anda masuk dari browser baru: {browser}, {place}, {when}."),
            format!("Jika bukan Anda, ganti kata sandi dan keluarkan sesi lain: {url}"),
        ),
    };
    queue(state, tenant, to, subject, &[&body, &help], "new_device");
}
