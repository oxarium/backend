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

/// After an address change (auth.md "`updateUser`"), to the address the
/// account had: also one that was never confirmed, which nobody asked. The
/// new address is not named: the old one may be a stranger's.
pub fn address_changed(state: &AppState, tenant: &Tenant, lang: Lang, to: &str, app: &str) {
    let (subject, body, help) = match lang {
        Lang::En => (
            format!("Your email address for {app} was changed"),
            format!("Your account at {app} uses another email address from now on; this one no longer signs in to it."),
            "If you did not do this, contact the app's support now.".to_owned(),
        ),
        Lang::Id => (
            format!("Alamat email Anda untuk {app} telah diganti"),
            format!(
                "Akun Anda di {app} kini memakai alamat email lain; alamat ini tidak lagi bisa dipakai untuk masuk."
            ),
            "Jika bukan Anda, segera hubungi dukungan aplikasi tersebut.".to_owned(),
        ),
    };
    queue(state, tenant, to, subject, &[&body, &help], "address_changed");
}

/// A new way in to an account (`linkIdentity`), to its address: at most
/// one a day (the account's events say when it was told last).
pub fn way_added(state: &AppState, tenant: &Tenant, lang: Lang, to: &str, app: &str, provider: &str) {
    let (subject, body, help) = match lang {
        Lang::En => (
            format!("{provider} can now sign in to your {app} account"),
            format!("A {provider} login was connected to your account at {app}; it signs in to it from now on."),
            "If you did not do this, remove it in the app and contact its support.".to_owned(),
        ),
        Lang::Id => (
            format!("{provider} kini bisa masuk ke akun {app} Anda"),
            format!(
                "Login {provider} telah dihubungkan ke akun Anda di {app}; mulai sekarang login itu bisa masuk ke sana."
            ),
            "Jika bukan Anda, hapus di aplikasi tersebut dan hubungi dukungannya.".to_owned(),
        ),
    };
    queue(state, tenant, to, subject, &[&body, &help], "way_added");
}

/// An address change to an address that already has an account here (or a
/// person of the workspace) was confirmed by both halves: nothing changed;
/// the address hears why (docs/auth-parity.md: nothing merges).
pub fn address_taken(state: &AppState, tenant: &Tenant, lang: Lang, to: &str, app: &str) {
    let (subject, body, help) = match lang {
        Lang::En => (
            format!("This email address already has an account at {app}"),
            format!("Someone asked to move an account at {app} to this address, but it already has an account there."),
            "Nothing was changed. Sign in with this address instead. If you did not ask for this, you can ignore \
             this email."
                .to_owned(),
        ),
        Lang::Id => (
            format!("Alamat email ini sudah punya akun di {app}"),
            format!(
                "Ada yang meminta memindahkan akun di {app} ke alamat ini, padahal alamat ini sudah punya akun di sana."
            ),
            "Tidak ada yang diubah. Masuklah dengan alamat ini. Jika Anda tidak memintanya, abaikan email ini."
                .to_owned(),
        ),
    };
    queue(state, tenant, to, subject, &[&body, &help], "address_taken");
}

/// After a contested sign-up was confirmed (auth.md "Sign-up"): two
/// sign-ups with different passwords, so neither password was kept; the
/// mail offers to set one.
pub fn set_a_password(state: &AppState, tenant: &Tenant, lang: Lang, to: &str, app: &str) {
    let (subject, body, help) = match lang {
        Lang::En => (
            format!("Choose a password for {app}"),
            format!(
                "Your email address for {app} is confirmed and you are signed in. It was used for two sign-ups with \
                 different passwords, and nobody can tell which one was yours, so neither password was kept."
            ),
            "To sign in with a password later, choose a new one in the app, or use \"Forgot password\" when you sign \
             in. If you did not sign up, you can ignore this email."
                .to_owned(),
        ),
        Lang::Id => (
            format!("Pilih kata sandi untuk {app}"),
            format!(
                "Alamat email Anda untuk {app} sudah dikonfirmasi dan Anda sudah masuk. Alamat ini dipakai untuk dua \
                 pendaftaran dengan kata sandi berbeda, dan tidak ada yang bisa tahu mana milik Anda, jadi keduanya \
                 tidak disimpan."
            ),
            "Untuk masuk dengan kata sandi nanti, pilih kata sandi baru di aplikasi, atau gunakan \"Lupa kata sandi\" \
             saat masuk. Jika Anda tidak mendaftar, abaikan email ini."
                .to_owned(),
        ),
    };
    queue(state, tenant, to, subject, &[&body, &help], "set_a_password");
}

/// "Was this you?": the password failures that just locked the user out
/// for 15 minutes (auth.md "Limits"), at most once a day.
pub fn locked_out(state: &AppState, tenant: &Tenant, lang: Lang, to: &str) {
    let url = account_url(tenant);
    let (subject, body, help) = match lang {
        Lang::En => (
            format!("Was this you? Sign-in to {} paused", tenant.workspace_name),
            "Someone entered a wrong password for your account several times, so password sign-in is paused for 15 minutes. Sign-in with an email code still works.".to_owned(),
            format!("If this was not you, nobody got in, but consider a new password: {url}"),
        ),
        Lang::Id => (
            format!("Apakah ini Anda? Masuk ke {} dijeda", tenant.workspace_name),
            "Seseorang beberapa kali memasukkan kata sandi yang salah untuk akun Anda, jadi masuk dengan kata sandi dijeda selama 15 menit. Masuk dengan kode email tetap bisa.".to_owned(),
            format!("Jika bukan Anda, tidak ada yang berhasil masuk, tetapi pertimbangkan kata sandi baru: {url}"),
        ),
    };
    queue(state, tenant, to, subject, &[&body, &help], "locked_out");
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
