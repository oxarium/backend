//! The hosted pages (auth.md "Pages", AU-01): plain HTML and one
//! stylesheet, English and Bahasa Indonesia by `Accept-Language`
//! (`ui_locales` overrides). None needs a script. One that offers a passkey
//! has one ([`PASSKEY_SCRIPT`]), and no other page lets any run. Every
//! value that reaches the markup goes through [`esc`]. Every page carries
//! the CSP of the contract and `frame-ancestors 'none'`; a page whose forms
//! can end in a redirect to the app adds the origin of the flow's
//! registered redirect URI to `form-action` (browsers apply it to the
//! redirects after a form post).

use std::fmt::Write as _;
use std::sync::LazyLock;

use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::enduser::passkeys::Purpose;

/// auth.md "Pages". `form-action` gains the app's origin ([`csp_with`]),
/// never a provider's: the start goes on with a refresh
/// ([`Page::refresh`]).
pub const CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self' https:; \
                       form-action 'self'; frame-ancestors 'none'";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Id,
}

impl Lang {
    fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Id => "id",
        }
    }

    /// The first supported language of `ui_locales`, else of
    /// `Accept-Language`, else English.
    pub fn pick(ui_locales: Option<&str>, headers: &HeaderMap) -> Self {
        let parse = |list: &str, sep: char| {
            list.split(sep).take(10).find_map(|tag| {
                let tag = tag.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
                match tag.split(['-', '_']).next() {
                    Some("id" | "in") => Some(Self::Id),
                    Some("en") => Some(Self::En),
                    _ => None,
                }
            })
        };
        ui_locales
            .and_then(|l| parse(l, ' '))
            .or_else(|| {
                headers.get(http::header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()).and_then(|v| parse(v, ','))
            })
            .unwrap_or(Self::En)
    }
}

/// Every text of the pages.
#[derive(Clone, Copy, Debug)]
pub enum T {
    /// `{name}`: the app's, or the workspace's.
    SignInTo,
    /// `{name}`: the workspace's.
    WithAccount,
    Email,
    Password,
    NewPassword,
    SignIn,
    SendCode,
    /// Between the providers and the form.
    Or,
    NoAccount,
    CreateAccount,
    Forgot,
    SignUpTitle,
    ResetTitle,
    Continue,
    CodeSentTitle,
    CodeSent,
    Code,
    Verify,
    SetPasswordTitle,
    PasswordRules,
    ConsentTitle,
    ConsentIntro,
    ScopeIdentity,
    ScopeEmail,
    ScopeProfile,
    ScopeOffline,
    ScopeAttributes,
    Allow,
    Deny,
    SignedInTitle,
    SignedIn,
    LogoutTitle,
    LogoutAsk,
    LogOut,
    SignedOut,
    Terms,
    Privacy,
    BadCredentials,
    BadCode,
    CannotSignIn,
    NoNewUsers,
    /// One half of an address change is confirmed; the other waits.
    ConfirmOther,
    UseAnotherAccount,
    TooMany,
    Expired,
    WeakPassword,
    InvalidEmail,
    MailFailed,
    /// The app's hourly emails through the shared sender are used up (platform::mail_quota).
    MailQuota,
    TryLater,
    BadRequest,
    BadClient,
    /// Of an app that still sends people to the address that signed them in before 0.2.0.
    OldAddress,
    LinkTitle,
    LinkAsk,
    StartOver,
    /// `{name}`: the provider's.
    ContinueWith,
    /// `{name}`: the provider's.
    ContinueTo,
    /// `{name}`: the provider's.
    ProviderLinkTitle,
    ProviderLinkAsk,
    /// [`T::ProviderLinkAsk`] of an app's flow: the code only.
    ProviderLinkAskCode,
    /// `{name}`: the provider's.
    ProviderFailed,
    /// `{name}`: the provider's.
    LinkAppTitle,
    /// `{name}`, `{login}`, `{account}`, `{app}`.
    LinkAppAsk,
    GuestAccount,
    Connect,
    Cancel,
    StepTitle,
    /// `{name}`: the app's, or the workspace's.
    StepAsk,
    /// `{name}` as in [`T::StepAsk`].
    StepAskRecovery,
    StepDevice,
    /// `{n}`: which of them, counted from 1.
    StepUnnamed,
    RecoveryCode,
    StepUseRecovery,
    StepUseDevice,
    StepLost,
    StepForeign,
    StepBack,
    StepWrong,
    StepWrongRecovery,
    StepLocked,
    PasskeySignIn,
    PasskeyRefused,
    PasskeyLate,
    /// The device or the person has said no: all that the browser tells.
    PasskeyUnused,
    /// The same when one was to be added, and whatever we refuse then.
    PasskeyNotAdded,
    PasskeyKnown,
}

pub fn t(lang: Lang, key: T) -> &'static str {
    use T::*;
    match (lang, key) {
        (Lang::En, SignInTo) => "Sign in to {name}",
        (Lang::Id, SignInTo) => "Masuk ke {name}",
        (Lang::En, WithAccount) => "With your {name} account",
        (Lang::Id, WithAccount) => "Dengan akun {name} Anda",
        (Lang::En, Email) => "Email",
        (Lang::Id, Email) => "Email",
        (Lang::En, Password) => "Password",
        (Lang::Id, Password) => "Kata sandi",
        (Lang::En, NewPassword) => "New password",
        (Lang::Id, NewPassword) => "Kata sandi baru",
        (Lang::En, SignIn) => "Sign in",
        (Lang::Id, SignIn) => "Masuk",
        (Lang::En, SendCode) => "Email me a code",
        (Lang::Id, SendCode) => "Kirim kode ke email saya",
        (Lang::En, Or) => "or",
        (Lang::Id, Or) => "atau",
        (Lang::En, NoAccount) => "New here?",
        (Lang::Id, NoAccount) => "Belum punya akun?",
        (Lang::En, CreateAccount) => "Create an account",
        (Lang::Id, CreateAccount) => "Buat akun",
        (Lang::En, Forgot) => "Forgot your password?",
        (Lang::Id, Forgot) => "Lupa kata sandi?",
        (Lang::En, SignUpTitle) => "Create your account",
        (Lang::Id, SignUpTitle) => "Buat akun Anda",
        (Lang::En, ResetTitle) => "Reset your password",
        (Lang::Id, ResetTitle) => "Atur ulang kata sandi",
        (Lang::En, Continue) => "Continue",
        (Lang::Id, Continue) => "Lanjutkan",
        (Lang::En, CodeSentTitle) => "Check your email",
        (Lang::Id, CodeSentTitle) => "Periksa email Anda",
        (Lang::En, CodeSent) => {
            "If this address can sign in, we sent it a 6-digit code and a link. The code is valid for 10 minutes."
        }
        (Lang::Id, CodeSent) => {
            "Jika alamat ini dapat masuk, kami telah mengirim kode 6 digit dan tautan. Kode berlaku 10 menit."
        }
        (Lang::En, Code) => "Code",
        (Lang::Id, Code) => "Kode",
        (Lang::En, Verify) => "Verify",
        (Lang::Id, Verify) => "Verifikasi",
        (Lang::En, SetPasswordTitle) => "Choose a password",
        (Lang::Id, SetPasswordTitle) => "Pilih kata sandi",
        (Lang::En, PasswordRules) => "10 to 128 characters, not a common password and not your email.",
        (Lang::Id, PasswordRules) => "10 sampai 128 karakter, bukan kata sandi umum dan bukan email Anda.",
        (Lang::En, ConsentTitle) => "Allow access",
        (Lang::Id, ConsentTitle) => "Izinkan akses",
        (Lang::En, ConsentIntro) => "wants to use your account. It will receive:",
        (Lang::Id, ConsentIntro) => "ingin menggunakan akun Anda. Aplikasi ini akan menerima:",
        (Lang::En, ScopeIdentity) => "A user id for you",
        (Lang::Id, ScopeIdentity) => "ID pengguna Anda",
        (Lang::En, ScopeEmail) => "Your email address",
        (Lang::Id, ScopeEmail) => "Alamat email Anda",
        (Lang::En, ScopeProfile) => "Your name and picture",
        (Lang::Id, ScopeProfile) => "Nama dan foto Anda",
        (Lang::En, ScopeOffline) => "Access while you are away (stays signed in)",
        (Lang::Id, ScopeOffline) => "Akses saat Anda tidak aktif (tetap masuk)",
        (Lang::En, ScopeAttributes) => "The attributes of your account",
        (Lang::Id, ScopeAttributes) => "Atribut akun Anda",
        (Lang::En, Allow) => "Allow",
        (Lang::Id, Allow) => "Izinkan",
        (Lang::En, Deny) => "Deny",
        (Lang::Id, Deny) => "Tolak",
        (Lang::En, SignedInTitle) => "You are signed in",
        (Lang::Id, SignedInTitle) => "Anda sudah masuk",
        (Lang::En, SignedIn) => "Return to the app you came from.",
        (Lang::Id, SignedIn) => "Kembali ke aplikasi asal Anda.",
        (Lang::En, LogoutTitle) => "Sign out",
        (Lang::Id, LogoutTitle) => "Keluar",
        (Lang::En, LogoutAsk) => "Do you want to sign out of",
        (Lang::Id, LogoutAsk) => "Apakah Anda ingin keluar dari",
        (Lang::En, LogOut) => "Sign out",
        (Lang::Id, LogOut) => "Keluar",
        (Lang::En, SignedOut) => "You are signed out.",
        (Lang::Id, SignedOut) => "Anda sudah keluar.",
        (Lang::En, Terms) => "Terms",
        (Lang::Id, Terms) => "Ketentuan",
        (Lang::En, Privacy) => "Privacy",
        (Lang::Id, Privacy) => "Privasi",
        (Lang::En, BadCredentials) => "The email or password is not correct.",
        (Lang::Id, BadCredentials) => "Email atau kata sandi salah.",
        (Lang::En, BadCode) => "This code is not valid or has expired. Ask for a new one.",
        (Lang::Id, BadCode) => "Kode tidak valid atau sudah kedaluwarsa. Minta kode baru.",
        (Lang::En, CannotSignIn) => "This account cannot sign in.",
        (Lang::Id, CannotSignIn) => "Akun ini tidak dapat masuk.",
        (Lang::En, NoNewUsers) => "This app takes no new users.",
        (Lang::Id, NoNewUsers) => "Aplikasi ini tidak menerima pengguna baru.",
        (Lang::En, ConfirmOther) => "Confirmed. Now open the link sent to your other address.",
        (Lang::Id, ConfirmOther) => "Terkonfirmasi. Sekarang buka tautan yang dikirim ke alamat Anda yang lain.",
        (Lang::En, UseAnotherAccount) => "Use another account",
        (Lang::Id, UseAnotherAccount) => "Pakai akun lain",
        (Lang::En, TooMany) => "Too many attempts. Wait a few minutes and try again.",
        (Lang::Id, TooMany) => "Terlalu banyak percobaan. Tunggu beberapa menit lalu coba lagi.",
        (Lang::En, Expired) => "This page has expired. Start again from the app.",
        (Lang::Id, Expired) => "Halaman ini sudah kedaluwarsa. Mulai lagi dari aplikasi.",
        (Lang::En, WeakPassword) => "Choose another password: 10 to 128 characters, not common, not your email.",
        (Lang::Id, WeakPassword) => "Pilih kata sandi lain: 10 sampai 128 karakter, bukan yang umum, bukan email Anda.",
        (Lang::En, InvalidEmail) => "Enter a valid email address.",
        (Lang::Id, InvalidEmail) => "Masukkan alamat email yang valid.",
        (Lang::En, MailFailed) => "The email could not be sent right now. Try again in a moment.",
        (Lang::Id, MailFailed) => "Email tidak dapat dikirim saat ini. Coba lagi sebentar lagi.",
        (Lang::En, MailQuota) => {
            "This app has sent all the sign-in emails it may this hour, so no email was sent. Try again later."
        }
        (Lang::Id, MailQuota) => {
            "Aplikasi ini sudah mengirim semua email masuk yang boleh dalam satu jam ini, jadi email tidak dikirim. Coba lagi nanti."
        }
        (Lang::En, TryLater) => "Sign-in is not available right now. Try again in a moment.",
        (Lang::Id, TryLater) => "Masuk tidak tersedia saat ini. Coba lagi sebentar lagi.",
        (Lang::En, BadRequest) => "This sign-in request is not valid.",
        (Lang::Id, BadRequest) => "Permintaan masuk ini tidak valid.",
        (Lang::En, BadClient) => "The app or its return address is not registered. Contact the app's owner.",
        (Lang::Id, BadClient) => "Aplikasi atau alamat kembalinya tidak terdaftar. Hubungi pemilik aplikasi.",
        (Lang::En, OldAddress) => "This app still signs people in the old way, and whoever makes it has to update it.",
        (Lang::Id, OldAddress) => {
            "Aplikasi ini masih memakai cara masuk yang lama, dan pembuatnya harus memperbaruinya."
        }
        (Lang::En, LinkTitle) => "Continue signing in",
        (Lang::Id, LinkTitle) => "Lanjutkan masuk",
        (Lang::En, LinkAsk) => "Continue signing in with the link from your email?",
        (Lang::Id, LinkAsk) => "Lanjutkan masuk dengan tautan dari email Anda?",
        (Lang::En, StartOver) => "Start over",
        (Lang::Id, StartOver) => "Mulai lagi",
        (Lang::En, ContinueWith) => "Continue with {name}",
        (Lang::Id, ContinueWith) => "Lanjutkan dengan {name}",
        (Lang::En, ContinueTo) => "Continue to {name}",
        (Lang::Id, ContinueTo) => "Lanjutkan ke {name}",
        (Lang::En, ProviderLinkTitle) => "Connect your {name} account",
        (Lang::Id, ProviderLinkTitle) => "Hubungkan akun {name} Anda",
        (Lang::En, ProviderLinkAsk) => {
            "An account with this email already exists. Confirm it is yours once, with its password or a code we email to it."
        }
        (Lang::Id, ProviderLinkAsk) => {
            "Akun dengan email ini sudah ada. Konfirmasi sekali bahwa ini milik Anda, dengan kata sandinya atau kode yang kami kirim."
        }
        (Lang::En, ProviderFailed) => "Signing in with {name} did not work. Try again or use another method.",
        (Lang::Id, ProviderFailed) => "Masuk dengan {name} tidak berhasil. Coba lagi atau gunakan cara lain.",
        (Lang::En, ProviderLinkAskCode) => {
            "An account with this email may exist already. Confirm the address once, with a code we email to it."
        }
        (Lang::Id, ProviderLinkAskCode) => {
            "Mungkin sudah ada akun dengan email ini. Konfirmasi alamatnya sekali, dengan kode yang kami kirim ke sana."
        }
        (Lang::En, LinkAppTitle) => "Connect {name}?",
        (Lang::Id, LinkAppTitle) => "Hubungkan {name}?",
        (Lang::En, LinkAppAsk) => "Connect {name} ({login}) to {account} at {app}?",
        (Lang::Id, LinkAppAsk) => "Hubungkan {name} ({login}) ke {account} di {app}?",
        (Lang::En, GuestAccount) => "a guest account",
        (Lang::Id, GuestAccount) => "akun tamu",
        (Lang::En, Connect) => "Connect",
        (Lang::Id, Connect) => "Hubungkan",
        (Lang::En, Cancel) => "Cancel",
        (Lang::Id, Cancel) => "Batal",
        (Lang::En, StepTitle) => "Confirm that it is you",
        (Lang::Id, StepTitle) => "Pastikan ini Anda",
        (Lang::En, StepAsk) => "Enter the 6-digit code that your authenticator app shows for {name}.",
        (Lang::Id, StepAsk) => "Masukkan kode 6 digit yang ditampilkan aplikasi autentikator Anda untuk {name}.",
        (Lang::En, StepAskRecovery) => "Enter one of your recovery codes for {name}. Each of them works once.",
        (Lang::Id, StepAskRecovery) => {
            "Masukkan salah satu kode pemulihan Anda untuk {name}. Setiap kode hanya berlaku sekali."
        }
        (Lang::En, StepDevice) => "Device",
        (Lang::Id, StepDevice) => "Perangkat",
        (Lang::En, StepUnnamed) => "Authenticator app {n}",
        (Lang::Id, StepUnnamed) => "Aplikasi autentikator {n}",
        (Lang::En, RecoveryCode) => "Recovery code",
        (Lang::Id, RecoveryCode) => "Kode pemulihan",
        (Lang::En, StepUseRecovery) => "Use a recovery code",
        (Lang::Id, StepUseRecovery) => "Gunakan kode pemulihan",
        (Lang::En, StepUseDevice) => "Use your authenticator app",
        (Lang::Id, StepUseDevice) => "Gunakan aplikasi autentikator Anda",
        (Lang::En, StepLost) => {
            "If you have lost your device and your recovery codes, ask the app's support to reset your second step."
        }
        (Lang::Id, StepLost) => {
            "Jika perangkat dan kode pemulihan Anda hilang, minta dukungan aplikasi untuk mereset langkah kedua Anda."
        }
        (Lang::En, StepForeign) => "If you did not set this up, ask the app's support.",
        (Lang::Id, StepForeign) => "Jika bukan Anda yang mengaturnya, hubungi dukungan aplikasi.",
        (Lang::En, StepBack) => "Back to your account",
        (Lang::Id, StepBack) => "Kembali ke akun Anda",
        (Lang::En, StepWrong) => "This code is not right or has been used. Enter the one that your app shows now.",
        (Lang::Id, StepWrong) => {
            "Kode ini salah atau sudah dipakai. Masukkan kode yang sedang ditampilkan aplikasi Anda."
        }
        (Lang::En, StepWrongRecovery) => "This recovery code is not right or has been used.",
        (Lang::Id, StepWrongRecovery) => "Kode pemulihan ini salah atau sudah dipakai.",
        (Lang::En, StepLocked) => "Too many wrong codes. No code is accepted for a while; try again later.",
        (Lang::Id, StepLocked) => {
            "Terlalu banyak kode salah. Untuk sementara tidak ada kode yang diterima; coba lagi nanti."
        }
        (Lang::En, PasskeySignIn) => "Sign in with a passkey",
        (Lang::Id, PasskeySignIn) => "Masuk dengan passkey",
        (Lang::En, PasskeyRefused) => "This passkey cannot sign you in here. Try another one, or sign in another way.",
        (Lang::Id, PasskeyRefused) => {
            "Passkey ini tidak dapat dipakai untuk masuk di sini. Coba passkey lain, atau masuk dengan cara lain."
        }
        (Lang::En, PasskeyLate) => "That took too long. Please try again.",
        (Lang::Id, PasskeyLate) => "Waktunya sudah habis. Silakan coba lagi.",
        (Lang::En, PasskeyUnused) => "No passkey was used. Try again, or sign in another way.",
        (Lang::Id, PasskeyUnused) => "Tidak ada passkey yang dipakai. Coba lagi, atau masuk dengan cara lain.",
        (Lang::En, PasskeyNotAdded) => "No passkey was added. Please try again.",
        (Lang::Id, PasskeyNotAdded) => "Tidak ada passkey yang ditambahkan. Silakan coba lagi.",
        (Lang::En, PasskeyKnown) => "This device has a passkey for this account already.",
        (Lang::Id, PasskeyKnown) => "Perangkat ini sudah punya passkey untuk akun ini.",
    }
}

/// HTML-escapes text and attribute values.
pub fn esc(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 8);
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Who the page is for: the project that started the flow and its workspace.
pub struct Brand<'a> {
    pub workspace: &'a str,
    pub app: Option<&'a str>,
    pub accent: &'a str,
    pub logo_url: Option<&'a str>,
    pub terms_url: Option<&'a str>,
    pub privacy_url: Option<&'a str>,
}

/// The field for a code that we mail: six digits, which a phone types from the message.
pub const MAILED_CODE: &str = "class=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" \
                               pattern=\"[0-9]{6}\" maxlength=\"6\"";
/// The field for a code of an authenticator app, which may show it in two halves.
pub const APP_CODE: &str = "class=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" maxlength=\"10\"";

/// A page being written.
pub struct Page {
    pub lang: Lang,
    body: String,
    /// Where the stylesheets are: `/assets` on the sign-in host.
    assets: String,
    referrer: &'static str,
    /// Where a `<meta http-equiv="refresh">` sends the browser on, if anywhere.
    refresh: Option<String>,
    /// The title says whose page it is, so nothing above it does.
    named: bool,
    /// Sections below each other in place of one card.
    wide: bool,
    /// It has [`PASSKEY_SCRIPT`].
    script: bool,
}

impl Page {
    pub fn new(lang: Lang) -> Self {
        Self {
            lang,
            body: String::with_capacity(2048),
            assets: "/assets".to_owned(),
            referrer: "no-referrer",
            refresh: None,
            named: false,
            wide: false,
            script: false,
        }
    }

    /// The title has the app's name in it: the line above it, which says whose page this is, is left out.
    pub fn named(&mut self) -> &mut Self {
        self.named = true;
        self
    }

    /// A page of sections ([`Self::section`]).
    pub fn wide(&mut self) -> &mut Self {
        self.wide = true;
        self
    }

    /// The stylesheets below another path (a project's API host serves them
    /// below `/auth/v1/assets`).
    pub fn assets_at(&mut self, path: &str) -> &mut Self {
        path.clone_into(&mut self.assets);
        self
    }

    /// `<meta name="referrer" content="same-origin">`: a form POST to its own
    /// host then carries a real `Origin` in browsers without
    /// `Sec-Fetch-Site`; nothing leaves the host.
    pub fn same_origin_referrer(&mut self) -> &mut Self {
        self.referrer = "same-origin";
        self
    }

    pub fn t(&self, key: T) -> &'static str {
        t(self.lang, key)
    }

    /// Sends the browser on to `url` at once with a refresh, which is no
    /// form submission: `form-action` does not follow it, nor whatever the
    /// next site redirects to.
    pub fn refresh(&mut self, url: &str) -> &mut Self {
        self.refresh = Some(url.to_owned());
        self
    }

    pub fn raw(&mut self, html: &str) -> &mut Self {
        self.body.push_str(html);
        self
    }

    pub fn h1(&mut self, text: &str) -> &mut Self {
        let _ = write!(self.body, "<h1>{}</h1>", esc(text));
        self
    }

    pub fn p(&mut self, text: &str) -> &mut Self {
        self.paragraph("", text)
    }

    fn paragraph(&mut self, attributes: &str, text: &str) -> &mut Self {
        let _ = write!(self.body, "<p{attributes}>{}</p>", esc(text));
        self
    }

    /// What belongs to the title, right below it.
    pub fn under(&mut self, text: &str) -> &mut Self {
        self.paragraph(" class=\"under\"", text)
    }

    /// A remark beside the matter.
    pub fn small(&mut self, text: &str) -> &mut Self {
        self.paragraph(" class=\"small\"", text)
    }

    /// The line between two ways to go on.
    pub fn or(&mut self) -> &mut Self {
        self.paragraph(" class=\"or\"", self.t(T::Or))
    }

    pub fn error(&mut self, text: Option<&str>) -> &mut Self {
        if let Some(text) = text {
            self.paragraph(" class=\"error\" role=\"alert\"", text);
        }
        self
    }

    /// What was done.
    pub fn notice(&mut self, text: Option<&str>) -> &mut Self {
        if let Some(text) = text {
            self.paragraph(" class=\"notice\" role=\"status\"", text);
        }
        self
    }

    /// The title of a [`Self::wide`] page and whose it is, with the way out beside them.
    pub fn top(&mut self, title: &str, whose: &str, (href, leave): (&str, &str)) -> &mut Self {
        self.raw("<div class=\"top\"><div>").h1(title).under(whose).raw("</div>");
        self.link_button(href, leave, true).raw("</div>")
    }

    /// A part of a [`Self::wide`] page: its title and what it is for, beside what follows.
    pub fn section(&mut self, title: &str, help: Option<&str>) -> &mut Self {
        let _ = write!(self.body, "<section><header><h2>{}</h2>", esc(title));
        if let Some(help) = help {
            self.p(help);
        }
        self.raw("</header><div>")
    }

    pub fn end_section(&mut self) -> &mut Self {
        self.raw("</div></section>")
    }

    /// A list of things that the person has, each a [`Self::row`].
    pub fn rows(&mut self) -> &mut Self {
        self.raw("<ul class=\"rows\">")
    }

    /// The name of one of them and what is known of it. A form of its own or a [`Self::tag`] may follow, then
    /// [`Self::end_row`].
    pub fn row(&mut self, name: &str, known: &[String]) -> &mut Self {
        self.open_row(name, known).end_known()
    }

    /// [`Self::row`] with more below what is known ([`Self::fold`]), up to [`Self::end_known`].
    pub fn open_row(&mut self, name: &str, known: &[String]) -> &mut Self {
        let _ = write!(self.body, "<li><div><strong>{}</strong>", esc(name));
        for fact in known {
            let _ = write!(self.body, "<span>{}</span> ", esc(fact));
        }
        self
    }

    pub fn end_known(&mut self) -> &mut Self {
        self.raw("</div>")
    }

    /// What `text` shows and hides, up to [`Self::end_fold`].
    pub fn fold(&mut self, text: &str) -> &mut Self {
        let _ = write!(self.body, "<details><summary>{}</summary>", esc(text));
        self
    }

    pub fn end_fold(&mut self) -> &mut Self {
        self.raw("</details>")
    }

    /// What sets this [`Self::row`] apart.
    pub fn tag(&mut self, text: &str) -> &mut Self {
        let _ = write!(self.body, "<span class=\"tag\">{}</span>", esc(text));
        self
    }

    pub fn end_row(&mut self) -> &mut Self {
        self.raw("</li>")
    }

    pub fn end_rows(&mut self) -> &mut Self {
        self.raw("</ul>")
    }

    /// `<form method=post action=…>` with the CSRF token and hidden fields.
    pub fn form(&mut self, action: &str, csrf: &str, hidden: &[(&str, &str)]) -> &mut Self {
        self.form_with(action, "", csrf, hidden)
    }

    /// A form that [`PASSKEY_SCRIPT`] shows and sends, where the browser knows passkeys: its button makes the
    /// browser's call for `purpose` with `options`.
    pub fn passkey_form(
        &mut self,
        action: &str,
        csrf: &str,
        hidden: &[(&str, &str)],
        purpose: Purpose,
        options: &Value,
    ) -> &mut Self {
        self.script = true;
        let (call, unused, known) = match purpose {
            Purpose::SignIn => ("get", T::PasskeyUnused, None),
            Purpose::Add => ("create", T::PasskeyNotAdded, Some(("known", self.t(T::PasskeyKnown)))),
        };
        let options = options.to_string();
        let mut attributes = " hidden".to_owned();
        let given = [("passkey", call), ("options", options.as_str()), ("unused", self.t(unused))];
        for (name, value) in given.into_iter().chain(known) {
            let _ = write!(attributes, " data-{name}=\"{}\"", esc(value));
        }
        self.form_with(action, &attributes, csrf, hidden);
        self.body.push_str(
            "<input type=\"hidden\" name=\"credential\" value=\"\"><p class=\"error\" role=\"alert\" hidden></p>",
        );
        self
    }

    fn form_with(&mut self, action: &str, attributes: &str, csrf: &str, hidden: &[(&str, &str)]) -> &mut Self {
        let _ = write!(
            self.body,
            "<form method=\"post\" action=\"{}\"{attributes}><input type=\"hidden\" name=\"csrf\" value=\"{}\">",
            esc(action),
            esc(csrf)
        );
        for (name, value) in hidden {
            let _ = write!(self.body, "<input type=\"hidden\" name=\"{}\" value=\"{}\">", esc(name), esc(value));
        }
        self
    }

    pub fn input(&mut self, label: &str, name: &str, kind: &str, value: &str, extra: &str) -> &mut Self {
        let _ = write!(
            self.body,
            "<label>{}<input name=\"{}\" type=\"{}\" value=\"{}\" required {}></label>",
            esc(label),
            esc(name),
            esc(kind),
            esc(value),
            extra
        );
        self
    }

    /// [`Self::input`] with a link beside its label. The link comes after the field for the keyboard too.
    pub fn input_beside(
        &mut self,
        label: &str,
        name: &str,
        kind: &str,
        extra: &str,
        (href, text): (&str, &str),
    ) -> &mut Self {
        let _ = write!(
            self.body,
            "<div class=\"field\"><label for=\"{name}\">{}</label>\
             <input id=\"{name}\" name=\"{name}\" type=\"{}\" value=\"\" required {extra}>\
             <a href=\"{}\">{}</a></div>",
            esc(label),
            esc(kind),
            esc(href),
            esc(text),
            name = esc(name),
        );
        self
    }

    /// One of `options`, each its value and its text; `chosen` is the value of the one that it begins with.
    pub fn select(&mut self, label: &str, name: &str, options: &[(String, String)], chosen: &str) -> &mut Self {
        let _ = write!(self.body, "<label>{}<select name=\"{}\">", esc(label), esc(name));
        for (value, text) in options {
            let selected = if value == chosen { " selected" } else { "" };
            let _ = write!(self.body, "<option value=\"{}\"{selected}>{}</option>", esc(value), esc(text));
        }
        self.body.push_str("</select></label>");
        self
    }

    pub fn button(&mut self, text: &str, name: Option<(&str, &str)>, secondary: bool) -> &mut Self {
        let class = if secondary { " class=\"secondary\"" } else { "" };
        let named = name.map(|(n, v)| format!(" name=\"{}\" value=\"{}\"", esc(n), esc(v))).unwrap_or_default();
        self.submit(&format!("{class}{named}"), text)
    }

    /// Another button of the form, which sends it to `path` whether or not its fields are filled in.
    pub fn button_to(&mut self, path: &str, text: &str, (name, value): (&str, &str)) -> &mut Self {
        let to = format!(
            " class=\"secondary\" formaction=\"{}\" formnovalidate name=\"{}\" value=\"{}\"",
            esc(path),
            esc(name),
            esc(value)
        );
        self.submit(&to, text)
    }

    /// The button for what cannot be undone.
    pub fn danger(&mut self, text: &str) -> &mut Self {
        self.submit(" class=\"danger\"", text)
    }

    fn submit(&mut self, attributes: &str, text: &str) -> &mut Self {
        let _ = write!(self.body, "<button type=\"submit\"{attributes}>{}</button>", esc(text));
        self
    }

    pub fn end_form(&mut self) -> &mut Self {
        self.body.push_str("</form>");
        self
    }

    pub fn link(&mut self, href: &str, text: &str) -> &mut Self {
        self.link_after("", href, text)
    }

    /// A link that is the way on from here, so it looks like a button.
    pub fn link_button(&mut self, href: &str, text: &str, secondary: bool) -> &mut Self {
        let class = if secondary { "button secondary" } else { "button" };
        let _ = write!(self.body, "<a href=\"{}\" class=\"{class}\">{}</a>", esc(href), esc(text));
        self
    }

    /// [`Self::link`] behind a word on whom it is for.
    pub fn link_after(&mut self, ask: &str, href: &str, text: &str) -> &mut Self {
        let gap = if ask.is_empty() { "" } else { " " };
        let ask = esc(ask);
        let _ = write!(self.body, "<p class=\"link\">{ask}{gap}<a href=\"{}\">{}</a></p>", esc(href), esc(text));
        self
    }

    /// The whole document.
    pub fn render(&self, title: &str, brand: &Brand<'_>) -> String {
        let mut out = String::with_capacity(self.body.len() + 1024);
        let accent = brand.accent.trim_start_matches('#');
        let (assets, look) = (esc(&self.assets), LOOK.as_str());
        let _ = write!(
            out,
            "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
             <meta name=\"color-scheme\" content=\"light dark\">\
             <meta name=\"referrer\" content=\"{}\">{}<title>{}</title>\
             <link rel=\"stylesheet\" href=\"{assets}/signin.css?{look}\">\
             <link rel=\"stylesheet\" href=\"{assets}/accent/{}.css?{look}\">",
            self.lang.code(),
            self.referrer,
            self.refresh
                .as_deref()
                .map_or(String::new(), |url| format!("<meta http-equiv=\"refresh\" content=\"0;url={}\">", esc(url))),
            esc(title),
            esc(accent),
        );
        if self.script {
            let _ = write!(out, "<script src=\"{assets}/passkey.js?{look}\" defer></script>");
        }
        out.push_str(if self.wide { "</head><body class=\"wide\"><main>" } else { "</head><body><main>" });
        // A page that refreshes loads nothing that is not cached: a browser
        // starts the refresh only once the page has loaded, pictures too.
        if self.refresh.is_none()
            && let Some(logo) = brand.logo_url.filter(|u| u.starts_with("https://"))
        {
            let _ = write!(out, "<img class=\"logo\" src=\"{}\" alt=\"\">", esc(logo));
        }
        if !self.named {
            let _ = write!(out, "<p class=\"brand\">{}</p>", esc(brand.app.unwrap_or(brand.workspace)));
        }
        out.push_str(&self.body);
        out.push_str("</main>");
        let links: Vec<String> = [(brand.terms_url, T::Terms), (brand.privacy_url, T::Privacy)]
            .into_iter()
            .filter_map(|(url, key)| {
                url.filter(|u| u.starts_with("https://"))
                    .map(|u| format!("<a href=\"{}\" rel=\"noopener noreferrer\">{}</a>", esc(u), esc(self.t(key))))
            })
            .collect();
        if !links.is_empty() {
            let _ = write!(out, "<footer>{}</footer>", links.concat());
        }
        out.push_str("</body></html>");
        out
    }

    /// The page as an answer, whose forms may end in a redirect to `form_targets`. Our own script may run there when
    /// it has one.
    pub fn answer(&self, status: StatusCode, title: &str, brand: &Brand<'_>, form_targets: &[String]) -> Response {
        let scripts = if self.script { "default-src 'none'; script-src 'self';" } else { "default-src 'none';" };
        let csp = csp_with(form_targets).replacen("default-src 'none';", scripts, 1);
        sent(status, self.render(title, brand), &csp)
    }
}

/// An HTML answer with the pages' headers.
pub fn html(status: StatusCode, document: String) -> Response {
    html_to(status, document, &[])
}

/// The origin (`scheme://host[:port]`) of an `http(s)` URI, as `form-action`
/// names it. Callers pass only URIs already checked against a client's
/// registered ones.
pub fn origin_of(uri: &str) -> Option<String> {
    let url = url::Url::parse(uri).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

/// Whether a form that ends at `uri` answers with a page that refreshes to
/// it ([`crate::enduser::web::to_app`]): `https`, or `http` at a loopback
/// host.
pub fn refreshable(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri) else { return false };
    match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(url::Host::Domain(host))) => host == "localhost",
        ("http", Some(url::Host::Ipv4(ip))) => ip.is_loopback(),
        ("http", Some(url::Host::Ipv6(ip))) => ip.is_loopback(),
        _ => false,
    }
}

/// What `form-action` must name for a form that ends at the redirect URI
/// `uri`: nothing where the end is a refresh ([`refreshable`]); an app's
/// own scheme (`com.example.app:`, RFC 3986 characters only) where it is a
/// `303`, which Android needs to open the app; the origin of any other
/// `http` URI.
pub fn form_target(uri: &str) -> Option<String> {
    if refreshable(uri) {
        return None;
    }
    let url = url::Url::parse(uri).ok()?;
    match url.scheme() {
        "http" => origin_of(uri),
        "https" | "javascript" | "data" | "file" | "blob" => None,
        scheme
            if scheme.starts_with(|c: char| c.is_ascii_lowercase())
                && scheme.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b)) =>
        {
            Some(format!("{scheme}:"))
        }
        _ => None,
    }
}

/// The CSP with these origins added to `form-action`.
pub fn csp_with(form_targets: &[String]) -> String {
    let mut extra = String::new();
    for origin in form_targets {
        // An origin is scheme, host and port: nothing that could end the
        // directive or the header.
        let safe = origin.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:/[]+".contains(&b));
        if safe && !extra.split(' ').any(|o| o == origin) {
            extra.push(' ');
            extra.push_str(origin);
        }
    }
    CSP.replacen("form-action 'self';", &format!("form-action 'self'{extra};"), 1)
}

/// [`html`] for a page whose forms may end in a redirect to `form_targets`.
pub fn html_to(status: StatusCode, document: String, form_targets: &[String]) -> Response {
    sent(status, document, &csp_with(form_targets))
}

fn sent(status: StatusCode, document: String, csp: &str) -> Response {
    let mut response = (status, document).into_response();
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    let csp = HeaderValue::from_str(csp).unwrap_or(HeaderValue::from_static(CSP));
    headers.insert(http::header::CONTENT_SECURITY_POLICY, csp);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `/assets/passkey.js`.
pub const PASSKEY_SCRIPT: &str = include_str!("passkey.js");

/// `/assets/signin.css`.
pub const STYLESHEET: &str = include_str!("signin.css");

/// What ends the addresses of the stylesheets and the script: a browser keeps them for a day, so others need another
/// address.
static LOOK: LazyLock<String> = LazyLock::new(|| {
    // How an accent is served shows on one that dark mode keeps and one that it changes.
    let accents = ["ffe600", "1d4ed8"].into_iter().filter_map(accent_stylesheet);
    let own = Sha256::new_with_prefix(STYLESHEET).chain_update(PASSKEY_SCRIPT);
    let all = accents.fold(own, |all, accent| all.chain_update(accent));
    data_encoding::HEXLOWER.encode(&all.finalize()[..4])
});

type Rgb = [u8; 3];

/// The card of dark mode, `--card` in the stylesheet.
const DARK_CARD: Rgb = [0x1b, 0x1e, 0x24];

/// `/assets/accent/<rrggbb>.css`: the project's colour and the text colour
/// with the better contrast on it. Dark mode has a colour of its own where
/// this one hardly stands out from its card.
pub fn accent_stylesheet(hex: &str) -> Option<String> {
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let [_, r, g, b] = u32::from_str_radix(hex, 16).ok()?.to_be_bytes();
    let mut css = format!(":root{{{}}}", accent_colours([r, g, b]));
    if let Some(lighter) = on_dark([r, g, b]) {
        let _ = write!(css, "@media (prefers-color-scheme:dark){{:root{{{}}}}}", accent_colours(lighter));
    }
    Some(css)
}

fn accent_colours(accent: Rgb) -> String {
    let [r, g, b] = accent;
    let luminance = luminance(accent);
    // Contrast with white is 1.05 / (L + 0.05), with near-black (L + 0.05) / 0.06.
    let on = if 1.05 / (luminance + 0.05) >= (luminance + 0.05) / 0.06 { "#ffffff" } else { "#111111" };
    format!("--accent:#{r:02x}{g:02x}{b:02x};--on-accent:{on}")
}

/// In place of an accent with a contrast below 3:1 on the dark card (WCAG's least for a control): near-white for one
/// that is hardly a colour, else the same hue brighter, and from the brightest on towards white, as far as it needs.
fn on_dark(accent: Rgb) -> Option<Rgb> {
    let stands_out = |colour: &Rgb| (luminance(*colour) + 0.05) / (luminance(DARK_CARD) + 0.05) >= 3.0;
    if stands_out(&accent) {
        return None;
    }
    let [r, g, b] = accent;
    let most = r.max(g).max(b);
    if most - r.min(g).min(b) < 24 {
        return Some([0xf1, 0xf2, 0xf4]);
    }
    let brightest = accent.map(|channel| (f64::from(channel) * 255.0 / f64::from(most)).round() as u8);
    let steps = |from: Rgb, to: Rgb| (1..=20).map(move |step| between(from, to, f64::from(step) / 20.0));
    steps(accent, brightest).chain(steps(brightest, [255; 3])).find(stands_out)
}

/// The colour that is `part` of the way from `a` to `b`.
fn between(a: Rgb, b: Rgb, part: f64) -> Rgb {
    std::array::from_fn(|i| (f64::from(a[i]) + (f64::from(b[i]) - f64::from(a[i])) * part).round() as u8)
}

/// WCAG relative luminance.
fn luminance(colour: Rgb) -> f64 {
    let [r, g, b] = colour.map(|channel| {
        let v = f64::from(channel) / 255.0;
        if v <= 0.039_28 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    });
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(esc("<a href=\"x\">'&'</a>"), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;");
    }

    #[test]
    fn languages() {
        let mut headers = HeaderMap::new();
        assert_eq!(Lang::pick(None, &headers), Lang::En);
        headers.insert(http::header::ACCEPT_LANGUAGE, HeaderValue::from_static("id-ID,id;q=0.9,en;q=0.8"));
        assert_eq!(Lang::pick(None, &headers), Lang::Id);
        assert_eq!(Lang::pick(Some("en"), &headers), Lang::En, "ui_locales overrides");
        assert_eq!(Lang::pick(Some("fr de"), &headers), Lang::Id);
        headers.insert(http::header::ACCEPT_LANGUAGE, HeaderValue::from_static("fr, en-GB;q=0.5"));
        assert_eq!(Lang::pick(None, &headers), Lang::En);
    }

    #[test]
    fn accent_contrast() {
        assert_eq!(accent_stylesheet("FFE600").as_deref(), Some(":root{--accent:#ffe600;--on-accent:#111111}"));
        assert_eq!(accent_stylesheet("c65129").as_deref(), Some(":root{--accent:#c65129;--on-accent:#ffffff}"));
        assert_eq!(accent_stylesheet("1d4ed"), None);
        assert_eq!(accent_stylesheet("zzzzzz"), None);
    }

    /// An accent that would hardly be seen on the dark card has another colour there, with a text that can be read.
    #[test]
    fn accent_on_dark() {
        assert!(STYLESHEET.contains("--card:#1b1e24"), "the card that the accents are measured against");
        let dark =
            |hex| accent_stylesheet(hex).unwrap().split_once("(prefers-color-scheme:dark)").unwrap().1.to_owned();
        assert_eq!(dark("1f2328"), "{:root{--accent:#f1f2f4;--on-accent:#111111}}", "hardly a colour: near-white");
        assert_eq!(dark("000000"), "{:root{--accent:#f1f2f4;--on-accent:#111111}}");
        assert_eq!(dark("1d4ed8"), "{:root{--accent:#2159f5;--on-accent:#ffffff}}", "blue stays blue");
        for hex in ["000080", "0000ff", "400000", "003300", "1a0033", "7f1d1d", "14532d"] {
            let accent = dark(hex);
            let [_, r, g, b] = u32::from_str_radix(&accent[17..23], 16).unwrap().to_be_bytes();
            let contrast = (luminance([r, g, b]) + 0.05) / (luminance(DARK_CARD) + 0.05);
            assert!((3.0..4.5).contains(&contrast), "{hex}: {accent}: {contrast}");
        }
    }

    /// A stylesheet that changed has an address of its own: browsers keep the one before it for a day.
    #[test]
    fn stylesheets_have_the_address_of_their_content() {
        let html = Page::new(Lang::En).render("t", &brand("Kedai", None));
        let look = html.split_once("/assets/signin.css?").unwrap().1.split('"').next().unwrap();
        assert!(look.len() == 8 && look.bytes().all(|b| b.is_ascii_hexdigit()), "{look}");
        assert!(html.contains(&format!("/assets/accent/1d4ed8.css?{look}\"")), "{html}");
    }

    /// Whose page it is stands above the title, unless the title says it.
    #[test]
    fn one_name_on_a_page() {
        let mut page = Page::new(Lang::En);
        page.h1("Check your email");
        let of_an_app = page.render("t", &brand("Kedai", Some("Kopi Kita")));
        assert!(of_an_app.contains("<p class=\"brand\">Kopi Kita</p><h1>Check your email</h1>"), "{of_an_app}");
        assert!(!of_an_app.contains("Kedai"), "{of_an_app}");
        assert!(page.render("t", &brand("Kedai", None)).contains("<p class=\"brand\">Kedai</p>"));
        assert!(!page.named().render("t", &brand("Kedai", Some("Kopi Kita"))).contains("class=\"brand\""));
    }

    fn brand<'a>(workspace: &'a str, app: Option<&'a str>) -> Brand<'a> {
        Brand { workspace, app, accent: "#1d4ed8", logo_url: None, terms_url: None, privacy_url: None }
    }

    #[test]
    fn pages_escape_brand_values() {
        let brand = Brand {
            logo_url: Some("javascript:alert(1)"),
            terms_url: Some("https://example.test/terms?a=1&b=\"2\""),
            ..brand("<script>", Some("A&B"))
        };
        let mut page = Page::new(Lang::En);
        page.h1("x");
        let html = page.render("t", &brand);
        assert!(html.contains("A&amp;B"));
        let workspace = page.render("t", &Brand { app: None, ..brand });
        assert!(workspace.contains("&lt;script&gt;") && !workspace.contains("<script>"));
        assert!(!html.contains("javascript:"), "only https logos");
        assert!(html.contains("b=&quot;2&quot;"));
    }

    #[test]
    fn a_script_runs_only_where_a_passkey_is_offered() {
        let brand = brand("Kopi", None);
        let targets = ["http://app.example.test".to_owned()];
        let policy = |page: &Page| {
            let answer = page.answer(StatusCode::OK, "t", &brand, &targets);
            answer.headers()[http::header::CONTENT_SECURITY_POLICY].to_str().unwrap().to_owned()
        };
        let mut page = Page::new(Lang::En);
        page.form("/signin/password", "c", &[]).end_form();
        assert_eq!(policy(&page), csp_with(&targets));
        assert!(!policy(&page).contains("script") && !page.render("t", &brand).contains("script"));

        let options = serde_json::json!({ "challenge": "\"><script>" });
        page.passkey_form("/signin/passkey", "c", &[("flow", "f")], Purpose::SignIn, &options).end_form();
        let (csp, html) = (policy(&page), page.render("t", &brand));
        assert!(csp.starts_with("default-src 'none'; script-src 'self'; style-src 'self';"), "{csp}");
        assert!(csp.contains("form-action 'self' http://app.example.test;"), "{csp}");
        let script = format!("<script src=\"/assets/passkey.js?{}\" defer></script></head>", *LOOK);
        assert!(html.contains(&script) && html.matches("<script").count() == 1, "{html}");
        let form = "<form method=\"post\" action=\"/signin/passkey\" hidden data-passkey=\"get\" \
                    data-options=\"{&quot;challenge&quot;:&quot;\\&quot;&gt;&lt;script&gt;&quot;}\" data-unused=\"";
        assert!(html.contains(form) && !html.contains("data-known"), "{html}");

        let mut page = Page::new(Lang::En);
        page.passkey_form("/account/passkey", "c", &[], Purpose::Add, &options).end_form();
        let html = page.render("t", &brand);
        assert!(html.contains(" data-passkey=\"create\"") && html.contains(" data-known=\"This device"), "{html}");
    }
}
