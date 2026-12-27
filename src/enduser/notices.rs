//! The notices to end users (auth.md "Email"): "your password was changed"
//! and "new sign-in from a new device". Both are best effort: a sign-in or
//! a password change never fails because a notice could not be queued, and
//! the logs name neither the address nor the user.
//!
//! Whoever hears of a change that they did not make has a button for it
//! ([`super::not_me`]), where the change was a user's and the address is a
//! confirmed one. The other mails say whom to ask.

use http::HeaderValue;
use serde::Deserialize;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::enduser::factors::{Change, Kind, Locked, Written};
use crate::enduser::flow::{self, token_hash};
use crate::enduser::mail::Block;
use crate::enduser::not_me::{About, App, Button, Since, person_since};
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
    format!("{}/account", tenant.sign_in_url)
}

fn queue(state: &AppState, tenant: &Tenant, to: &str, subject: String, blocks: &[Block<'_>], what: &str) {
    let Some(sender) = mail::sender(state, tenant) else { return };
    let message = mail::blocks_mail(&sender, to, subject, blocks);
    if state.mailer.send(message, Priority::Notice).is_err() {
        tracing::warn!(workspace = %tenant.workspace_id, notice = what, "end-user notice not queued");
    }
}

/// `body`, then for whoever did not do it the button, or `help` where there
/// is none, and `more`.
fn blocks<'a>(body: &'a str, button: Option<&'a Button>, help: &'a str, more: Option<&'a str>) -> Vec<Block<'a>> {
    let mut blocks = vec![Block::Text(body)];
    match button {
        Some(Button { before, text, link, after }) => {
            blocks.extend([Block::Text(before), Block::Button { text, link }, Block::Text(after)]);
        }
        None => blocks.push(Block::Text(help)),
    }
    blocks.extend(more.map(Block::Text));
    blocks
}

/// "Your password was changed", after a reset or a change on the account
/// page, or of an account at `app`, whose owner looks after it there. So
/// many `passkeys` open the account all the same. Without a `button` a key or
/// the support changed it, or nobody has confirmed the address.
pub fn password_changed(
    state: &AppState,
    tenant: &Tenant,
    lang: Lang,
    to: &str,
    passkeys: i64,
    app: Option<&str>,
    button: Option<&Button>,
) {
    let whose = app.unwrap_or(&tenant.workspace_name);
    let page = || account_url(tenant);
    let (subject, body, help, place) = match lang {
        Lang::En => (
            format!("Your password for {whose} was changed"),
            "The password of your account was just changed, and your other sessions were signed out.",
            app.map_or_else(
                || format!("If you did not do this, reset your password now and review your account: {}", page()),
                |app| format!("If you did not do this, reset your password in {app} now and tell its support."),
            ),
            app.map_or_else(
                || format!("on your account page: {}", page()),
                |app| format!("in {app} or ask its support."),
            ),
        ),
        Lang::Id => (
            format!("Kata sandi Anda untuk {whose} telah diganti"),
            "Kata sandi akun Anda baru saja diganti, dan sesi Anda yang lain telah dikeluarkan.",
            app.map_or_else(
                || format!("Jika bukan Anda, atur ulang kata sandi sekarang dan periksa akun Anda: {}", page()),
                |app| format!("Jika bukan Anda, segera atur ulang kata sandi di {app} dan hubungi dukungannya."),
            ),
            app.map_or_else(
                || format!("di halaman akun Anda: {}", page()),
                |app| format!("di {app} atau hubungi dukungannya."),
            ),
        ),
    };
    let still = match (lang, passkeys) {
        (_, ..=0) => None,
        (Lang::En, 1) => {
            Some(format!("A passkey still signs in to your account. If it is not yours, remove it {place}"))
        }
        (Lang::En, n) => {
            Some(format!("{n} passkeys still sign in to your account. If one of them is not yours, remove it {place}"))
        }
        (Lang::Id, n) => Some(format!(
            "{n} passkey masih bisa dipakai untuk masuk ke akun Anda. Jika ada yang bukan milik Anda, hapus {place}"
        )),
    };
    queue(state, tenant, to, subject, &blocks(body, button, &help, still.as_deref()), "password_changed");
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
    queue(state, tenant, to, subject, &blocks(&body, None, &help, None), "address_changed");
}

/// A new way in to an account of `app` (`linkIdentity`), to its address: at
/// most one a day (the account's events say when it was told last).
pub fn way_added(
    state: &AppState,
    ctx: &Ctx,
    lang: Lang,
    app: App<'_>,
    provider: &str,
    to: &str,
    since: Option<Since>,
) {
    let button = Button::of(state, ctx, lang, Some(app), About::ProviderAdded, since, to);
    let App { name: app, .. } = app;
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
    queue(state, &ctx.tenant, to, subject, &blocks(&body, button.as_ref(), &help, None), "way_added");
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
    queue(state, tenant, to, subject, &blocks(&body, None, &help, None), "address_taken");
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
    queue(state, tenant, to, subject, &blocks(&body, None, &help, None), "set_a_password");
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
    queue(state, tenant, to, subject, &blocks(&body, None, &help, None), "locked_out");
}

/// "Your password does not sign in to this app": somebody typed the right
/// password of a person with a second step in the own form of `app`, where it
/// opens nothing (docs/auth-parity.md section 4, rule 4), at most once a day.
/// The app hears of a wrong password only.
pub fn password_elsewhere(state: &AppState, tenant: &Tenant, lang: Lang, to: &str, app: &str, button: Option<&Button>) {
    let (url, workspace) = (account_url(tenant), &tenant.workspace_name);
    let (subject, body, help) = match lang {
        Lang::En => (
            format!("Your {workspace} password does not work in {app}'s own form"),
            format!(
                "Someone typed the right password of your {workspace} account in the sign-in form of {app}. You have \
                 set up a second step, which that form does not ask for, so nobody was signed in. If it was you: \
                 sign in there with a code by email, or choose \"Forgot password\" there to set a password for {app} \
                 alone."
            ),
            format!("If it was not you, somebody knows your password: change it now: {url}"),
        ),
        Lang::Id => (
            format!("Kata sandi {workspace} Anda tidak berlaku di formulir {app}"),
            format!(
                "Seseorang memasukkan kata sandi akun {workspace} Anda yang benar di formulir masuk {app}. Anda sudah \
                 mengatur langkah kedua, dan formulir itu tidak memintanya, jadi tidak ada yang masuk. Jika itu Anda: \
                 masuklah di sana dengan kode lewat email, atau pilih \"Lupa kata sandi\" di sana untuk membuat kata \
                 sandi khusus {app}."
            ),
            format!("Jika bukan Anda, ada orang yang tahu kata sandi Anda: segera ganti: {url}"),
        ),
    };
    queue(state, tenant, to, subject, &blocks(&body, button, &help, None), "password_elsewhere");
}

/// What somebody did to their own second step or passkeys, in the call that
/// has `written` it: [`second_step`] with the button.
pub fn own_step(state: &AppState, ctx: &Ctx, lang: Lang, app: Option<App<'_>>, written: &Written) {
    let Some((to, change)) = &written.notice else { return };
    let button = Button::of(state, ctx, lang, app, About::of(*change), written.since, to);
    second_step(state, &ctx.tenant, lang, to, app.map(|app| app.name), *change, button.as_ref());
}

/// What happened to the second step or a passkey of an account of `app`
/// (auth.md "Phase B: the second step", "Phase B: passkeys"), to its
/// address; without one to the person's own, which are for the workspace's
/// pages and stand on `/account`. Without a `button` a key or the support did
/// it, or nobody has confirmed the address.
pub fn second_step(
    state: &AppState,
    tenant: &Tenant,
    lang: Lang,
    to: &str,
    app: Option<&str>,
    change: Change,
    button: Option<&Button>,
) {
    let own = app.is_none();
    let app = app.unwrap_or(&tenant.workspace_name);
    let device = |kind| match (lang, kind) {
        (Lang::En, Kind::Phone) => "A phone number",
        (Lang::En, _) => "An authenticator app",
        (Lang::Id, Kind::Phone) => "Nomor telepon",
        (Lang::Id, _) => "Aplikasi autentikator",
    };
    let (subject, body) = match lang {
        Lang::En => match change {
            Change::Added(Kind::RecoveryCode) => (
                format!("Recovery codes were made for your {app} account"),
                "Each of them works once in place of a code from your authenticator app. Keep them where only you can \
                 find them."
                    .to_owned(),
            ),
            Change::Added(Kind::Passkey) => (
                format!("A passkey was added to your {app} account"),
                "From now on whoever has it can sign in to your account without a password and without a code."
                    .to_owned(),
            ),
            Change::Added(kind) => (
                format!("{} was added to your {app} account", device(kind)),
                "From now on it can confirm that it is you who signs in. Other sessions that had not confirmed that \
                 were signed out."
                    .to_owned(),
            ),
            Change::Removed { kind: Kind::RecoveryCode, .. } => (
                format!("The recovery codes of your {app} account were deleted"),
                "They no longer work. Without your authenticator app, only the app's support can help you sign in."
                    .to_owned(),
            ),
            Change::Removed { kind: Kind::Passkey, .. } => (
                format!("A passkey was removed from your {app} account"),
                "It no longer signs in to your account. Other sessions that it had opened were signed out."
                    .to_owned(),
            ),
            Change::Removed { kind, last: false } => (
                format!("{} was removed from your {app} account", device(kind)),
                "It no longer confirms that it is you who signs in. Your account still has another second step."
                    .to_owned(),
            ),
            Change::Removed { kind, last: true } => (
                format!("{} was removed from your {app} account", device(kind)),
                "Your account has no second step any more: a password, a code by email or a connected login is \
                 enough to sign in."
                    .to_owned(),
            ),
            Change::NewCodes => (
                format!("New recovery codes for your {app} account"),
                "The older ones no longer work. Keep the new ones where only you can find them.".to_owned(),
            ),
            Change::CodeUsed { left } => (
                format!("A recovery code was used for your {app} account"),
                format!("One of your recovery codes just confirmed a sign-in. Codes left: {left}."),
            ),
            Change::Reset { password, pages } => (
                format!("The second step of your {app} account was reset"),
                format!(
                    "The support of {app} removed your authenticator apps, recovery codes and passkeys and signed your \
                     account out everywhere. {}{} You can add them again once you have signed in.",
                    if password {
                        "If it had a password, that one no longer works: choose \"Forgot password\" to set a new one."
                    } else {
                        "Your password is still the same."
                    },
                    if pages {
                        format!(
                            " Your password for the sign-in page of {} no longer works either, and every app that you \
                             entered through that page has signed you out.",
                            tenant.workspace_name
                        )
                    } else {
                        String::new()
                    }
                ),
            ),
        },
        Lang::Id => match change {
            Change::Added(Kind::RecoveryCode) => (
                format!("Kode pemulihan dibuat untuk akun {app} Anda"),
                "Setiap kode bisa dipakai sekali sebagai pengganti kode dari aplikasi autentikator Anda. Simpan di \
                 tempat yang hanya Anda ketahui."
                    .to_owned(),
            ),
            Change::Added(Kind::Passkey) => (
                format!("Passkey ditambahkan ke akun {app} Anda"),
                "Mulai sekarang siapa pun yang memegangnya bisa masuk ke akun Anda tanpa kata sandi dan tanpa kode."
                    .to_owned(),
            ),
            Change::Added(kind) => (
                format!("{} ditambahkan ke akun {app} Anda", device(kind)),
                "Mulai sekarang ini bisa memastikan bahwa Andalah yang masuk. Sesi lain yang belum memastikannya telah \
                 dikeluarkan."
                    .to_owned(),
            ),
            Change::Removed { kind: Kind::RecoveryCode, .. } => (
                format!("Kode pemulihan akun {app} Anda dihapus"),
                "Kode-kode itu tidak berlaku lagi. Tanpa aplikasi autentikator, hanya dukungan aplikasi tersebut yang \
                 bisa membantu Anda masuk."
                    .to_owned(),
            ),
            Change::Removed { kind: Kind::Passkey, .. } => (
                format!("Passkey dihapus dari akun {app} Anda"),
                "Passkey itu tidak bisa lagi dipakai untuk masuk ke akun Anda. Sesi lain yang dibuka dengannya telah \
                 dikeluarkan."
                    .to_owned(),
            ),
            Change::Removed { kind, last: false } => (
                format!("{} dihapus dari akun {app} Anda", device(kind)),
                "Ini tidak lagi memastikan bahwa Andalah yang masuk. Akun Anda masih punya langkah kedua yang lain."
                    .to_owned(),
            ),
            Change::Removed { kind, last: true } => (
                format!("{} dihapus dari akun {app} Anda", device(kind)),
                "Akun Anda tidak lagi punya langkah kedua: kata sandi, kode lewat email, atau login yang terhubung \
                 sudah cukup untuk masuk."
                    .to_owned(),
            ),
            Change::NewCodes => (
                format!("Kode pemulihan baru untuk akun {app} Anda"),
                "Kode yang lama tidak berlaku lagi. Simpan yang baru di tempat yang hanya Anda ketahui.".to_owned(),
            ),
            Change::CodeUsed { left } => (
                format!("Kode pemulihan dipakai untuk akun {app} Anda"),
                format!("Salah satu kode pemulihan Anda baru saja dipakai untuk masuk. Kode yang tersisa: {left}."),
            ),
            Change::Reset { password, pages } => (
                format!("Langkah kedua akun {app} Anda direset"),
                format!(
                    "Dukungan {app} menghapus aplikasi autentikator, kode pemulihan, dan passkey Anda serta \
                     mengeluarkan akun Anda dari semua perangkat. {}{} Anda bisa menambahkannya lagi setelah masuk.",
                    if password {
                        "Jika akun Anda punya kata sandi, kata sandi itu tidak berlaku lagi: pilih \"Lupa kata sandi\" \
                         untuk membuat yang baru."
                    } else {
                        "Kata sandi Anda tetap sama."
                    },
                    if pages {
                        format!(
                            " Kata sandi Anda untuk halaman masuk {} juga tidak berlaku lagi, dan semua aplikasi yang \
                             Anda masuki lewat halaman itu telah mengeluarkan Anda.",
                            tenant.workspace_name
                        )
                    } else {
                        String::new()
                    }
                ),
            ),
        },
    };
    let help = match (lang, change) {
        (Lang::En, Change::Added(Kind::Passkey)) if own => {
            "If you did not do this, somebody else can sign in to your account: remove the passkey on your account \
             page now and set a new password."
        }
        (Lang::Id, Change::Added(Kind::Passkey)) if own => {
            "Jika bukan Anda, ada orang lain yang bisa masuk ke akun Anda: segera hapus passkey itu di halaman akun \
             Anda dan buat kata sandi baru."
        }
        // Whoever added a device can keep the owner from setting a new password.
        (Lang::En, Change::Added(kind)) if kind != Kind::RecoveryCode => {
            "If you did not do this, somebody else can sign in to your account: contact the app's support now."
        }
        (Lang::Id, Change::Added(kind)) if kind != Kind::RecoveryCode => {
            "Jika bukan Anda, ada orang lain yang bisa masuk ke akun Anda: segera hubungi dukungan aplikasi tersebut."
        }
        (Lang::En, Change::Reset { .. }) => {
            "If you did not ask for this, somebody may be trying to get into your account: contact the app's support \
             now."
        }
        (Lang::Id, Change::Reset { .. }) => {
            "Jika Anda tidak memintanya, mungkin ada orang yang mencoba masuk ke akun Anda: segera hubungi dukungan \
             aplikasi tersebut."
        }
        (Lang::En, _) => "If you did not do this, change your password and contact the app's support now.",
        (Lang::Id, _) => "Jika bukan Anda, segera ganti kata sandi Anda dan hubungi dukungan aplikasi tersebut.",
    };
    let passkey = matches!(change, Change::Added(Kind::Passkey) | Change::Removed { kind: Kind::Passkey, .. });
    let stands = match lang {
        Lang::En if passkey => "Your passkeys are on your account page:",
        Lang::En => "Your second step is on your account page:",
        Lang::Id if passkey => "Passkey Anda ada di halaman akun Anda:",
        Lang::Id => "Langkah kedua Anda ada di halaman akun Anda:",
    };
    let page = own.then(|| format!("{stands} {}", account_url(tenant)));
    queue(state, tenant, to, subject, &blocks(&body, button, help, page.as_deref()), "second_step");
}

/// The wrong codes that just locked an account's second step, or without an
/// `app` the person's own, at most once a day: whoever types them has got
/// past everything else.
pub fn codes_locked(state: &AppState, ctx: &Ctx, lang: Lang, app: Option<App<'_>>, locked: &Locked) {
    let Locked { to, since } = locked;
    let button = Button::of(state, ctx, lang, app, About::WrongCodes, *since, to);
    let app = app.map_or(ctx.tenant.workspace_name.as_str(), |app| app.name);
    let (subject, body, help) = match lang {
        Lang::En => (
            format!("Was this you? Wrong codes for your {app} account"),
            "Someone signed in to your account and typed several wrong codes for its second step. Nobody got past it, \
             but they may know your password. No code of your authenticator app is taken for a while; your recovery \
             codes still work.",
            "If this was not you, change your password as soon as you can.",
        ),
        Lang::Id => (
            format!("Apakah ini Anda? Kode salah untuk akun {app} Anda"),
            "Seseorang masuk ke akun Anda lalu beberapa kali memasukkan kode langkah kedua yang salah. Tidak ada yang \
             berhasil melewatinya, tetapi orang itu mungkin tahu kata sandi Anda. Untuk sementara kode dari aplikasi \
             autentikator Anda tidak diterima; kode pemulihan tetap bisa dipakai.",
            "Jika bukan Anda, ganti kata sandi Anda sesegera mungkin.",
        ),
    };
    queue(state, &ctx.tenant, to, subject, &blocks(body, button.as_ref(), help, None), "codes_locked");
}

#[derive(Debug, Deserialize)]
struct Seen {
    known: bool,
    first: bool,
    since: Option<Since>,
}

/// After the sign-in that has opened the session of the cookie `session`:
/// records this browser's device cookie for the user and, when the workspace
/// asks for it, mails the user if the browser is new to them. A user's first
/// browser never gets the mail. Returns the cookie to set (`None` when the
/// browser keeps its cookie or the step failed, for instance on a database
/// without `auth_0004_users` yet).
pub async fn device_seen(
    state: &AppState,
    ctx: &Ctx,
    conn: &mut Conn,
    user_id: Uuid,
    email: &str,
    lang: Lang,
    session: &str,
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
    // then the cookie recorded and the user's stale ones dropped. It is not
    // recorded when the session has ended since: whoever ended it with "that
    // was not me" had the browsers forgotten too.
    let sql = format!(
        "WITH seen AS ( \
            SELECT EXISTS (SELECT 1 FROM auth_private.devices WHERE user_id = $1 AND hash = decode($2, 'hex') \
                             AND last_seen_at > now() - interval '{DEVICE_DAYS} days') AS known, \
                   NOT EXISTS (SELECT 1 FROM auth_private.devices WHERE user_id = $1) AS first), \
         stale AS (DELETE FROM auth_private.devices WHERE user_id = $1 AND hash <> decode($2, 'hex') \
                     AND last_seen_at < now() - interval '{DEVICE_DAYS} days'), \
         up AS (INSERT INTO auth_private.devices (user_id, hash) \
                SELECT $1::uuid, decode($2, 'hex') \
                 WHERE EXISTS (SELECT 1 FROM auth_private.sessions WHERE token_hash = decode($3, 'hex')) \
                ON CONFLICT (user_id, hash) DO UPDATE SET last_seen_at = now()) \
         SELECT jsonb_build_object('known', known, 'first', first, \
                                   'since', CASE WHEN NOT known AND NOT first THEN ({since}) END) FROM seen",
        // What was written with the session came with this browser too.
        since = person_since(
            "coalesce((SELECT s.created_at FROM auth_private.sessions s WHERE s.token_hash = decode($3, 'hex')), now())"
        ),
    );
    let seen: Seen = match conn.query_one(&sql, params![user_id, token_hash(&token), token_hash(session)]).await {
        Ok(seen) => seen,
        Err(err) => {
            tracing::warn!(workspace = %ctx.tenant.workspace_id, error = %err, "device cookie not recorded");
            return None;
        }
    };
    if ctx.tenant.settings.notify_new_device && !seen.known && !seen.first {
        new_device(state, ctx, email, lang, seen.since);
    }
    cookie
}

fn new_device(state: &AppState, ctx: &Ctx, to: &str, lang: Lang, since: Option<Since>) {
    let tenant = &ctx.tenant;
    let button = Button::of(state, ctx, lang, None, About::NewBrowser, since, to);
    let when = device::utc_minute(OffsetDateTime::now_utc());
    let browser = device::label(ctx.user_agent());
    let ip = ctx.raw_ip.map(|ip| ip.to_string());
    let place = device::short_ip(ip.as_deref()).unwrap_or_else(|| "-".to_owned());
    let url = account_url(tenant);
    let (subject, body, help, page) = match lang {
        Lang::En => (
            format!("New sign-in to {}", tenant.workspace_name),
            format!("Your account was signed in from a new browser: {browser}, {place}, {when}."),
            format!("If this was not you, change your password and sign out the other sessions: {url}"),
            format!("Your sessions are on your account page: {url}"),
        ),
        Lang::Id => (
            format!("Login baru ke {}", tenant.workspace_name),
            format!("Akun Anda masuk dari browser baru: {browser}, {place}, {when}."),
            format!("Jika bukan Anda, ganti kata sandi dan keluarkan sesi lain: {url}"),
            format!("Sesi Anda ada di halaman akun Anda: {url}"),
        ),
    };
    let page = button.is_some().then_some(page.as_str());
    queue(state, tenant, to, subject, &blocks(&body, button.as_ref(), &help, page), "new_device");
}
