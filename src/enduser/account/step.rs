//! The second step on `/account` (auth.md "Account page"): the person's own, which guards the pages and every app that
//! is opened from them. And the codes of their accounts that have one of their own: a form that changes what it guards
//! there asks for that code too, so that this page is no way around it (docs/auth-parity.md, rule 9).

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use http::header::RETRY_AFTER;
use http::{HeaderValue, StatusCode};
use serde::Deserialize;
use uuid::Uuid;

use super::{A, Me, Overview, a, again, back, code_button, optional_input, post, when};
use crate::enduser::ended::{Ended, sessions_sql};
use crate::enduser::factors::{
    self, Answers, Ask, Enrolment, Kind, Look, MAX_NAME, Outcome, Owner, Proof, RecoveryCodes, Tried, Verdict, Written,
    name_fits,
};
use crate::enduser::not_me::App;
use crate::enduser::notices;
use crate::enduser::pages::{APP_CODE, Lang, Page, T, esc, html, t};
use crate::enduser::signin::step::{AGAIN, Refusal, Typed, proof_of};
use crate::enduser::web::{Ctx, failure_page};
use crate::error::{AppError, AppResult};
use crate::params;
use crate::repo::enduser::{ProjectName, project_names};
use crate::state::AppState;

/// The section's own texts.
#[derive(Clone, Copy)]
pub(super) enum S {
    Title,
    Help,
    Warning,
    MailFirst,
    Name,
    Add,
    Added,
    LastUsed,
    Remove,
    CodesLeft,
    NewCodes,
    Confirm,
    ConfirmHelp,
    SetupTitle,
    Scan,
    Key,
    Finish,
    CodesTitle,
    CodesHelp,
    CodesKept,
    NameTaken,
    Full,
    AccountAsks,
    AccountCode,
    AccountDevice,
    AccountLeftOut,
    AccountWrong,
    AccountMissing,
    AccountLocked,
}

pub(super) fn s(lang: Lang, key: S) -> &'static str {
    use S::*;
    match (lang, key) {
        (Lang::En, Title) => "Second step",
        (Lang::Id, Title) => "Langkah kedua",
        (Lang::En, Help) => {
            "With a second step you also enter a code from an authenticator app when you sign in. It protects this \
             page and every app that you open from here."
        }
        (Lang::Id, Help) => {
            "Dengan langkah kedua, Anda juga memasukkan kode dari aplikasi autentikator saat masuk. Ini melindungi \
             halaman ini dan setiap aplikasi yang Anda buka dari sini."
        }
        (Lang::En, Warning) => {
            "Apps that ask for your password in a form of their own will then want a code by email, or a password that \
             you set in that app."
        }
        (Lang::Id, Warning) => {
            "Aplikasi yang meminta kata sandi Anda di formulirnya sendiri nanti akan meminta kode lewat email, atau \
             kata sandi yang Anda buat di aplikasi itu."
        }
        (Lang::En, MailFirst) => {
            "Before you add the first one, enter a code that we send to your email address. So nobody who only knows \
             your password can lock you out."
        }
        (Lang::Id, MailFirst) => {
            "Sebelum menambahkan yang pertama, masukkan kode yang kami kirim ke alamat email Anda. Jadi orang yang \
             hanya tahu kata sandi Anda tidak bisa mengunci akun Anda."
        }
        (Lang::En, Name) => "Name of the device (optional)",
        (Lang::Id, Name) => "Nama perangkat (opsional)",
        (Lang::En, Add) => "Add an authenticator app",
        (Lang::Id, Add) => "Tambahkan aplikasi autentikator",
        (Lang::En, Added) => "added {when}",
        (Lang::Id, Added) => "ditambahkan {when}",
        (Lang::En, LastUsed) => "last used {when}",
        (Lang::Id, LastUsed) => "terakhir dipakai {when}",
        (Lang::En, Remove) => "Remove",
        (Lang::Id, Remove) => "Hapus",
        (Lang::En, CodesLeft) => "Recovery codes left: {n}",
        (Lang::Id, CodesLeft) => "Kode pemulihan tersisa: {n}",
        (Lang::En, NewCodes) => "Make new recovery codes",
        (Lang::Id, NewCodes) => "Buat kode pemulihan baru",
        (Lang::En, Confirm) => "Confirm with your authenticator app",
        (Lang::Id, Confirm) => "Konfirmasi dengan aplikasi autentikator",
        (Lang::En, ConfirmHelp) => "To change something here, first enter a code from your authenticator app.",
        (Lang::Id, ConfirmHelp) => {
            "Untuk mengubah sesuatu di sini, masukkan dulu kode dari aplikasi autentikator Anda."
        }
        (Lang::En, SetupTitle) => "Set up your authenticator app",
        (Lang::Id, SetupTitle) => "Siapkan aplikasi autentikator Anda",
        (Lang::En, Scan) => "Scan this picture with your authenticator app:",
        (Lang::Id, Scan) => "Pindai gambar ini dengan aplikasi autentikator Anda:",
        (Lang::En, Key) => "Or type this key into it. Both are shown only now:",
        (Lang::Id, Key) => "Atau ketik kunci ini di aplikasi itu. Keduanya hanya ditampilkan sekarang:",
        (Lang::En, Finish) => "Then enter the 6-digit code that the app shows.",
        (Lang::Id, Finish) => "Lalu masukkan kode 6 digit yang ditampilkan aplikasi itu.",
        (Lang::En, CodesTitle) => "Your recovery codes",
        (Lang::Id, CodesTitle) => "Kode pemulihan Anda",
        (Lang::En, CodesHelp) => {
            "Each of them works once in place of a code from your authenticator app. They are shown only now: keep \
             them where only you can find them."
        }
        (Lang::Id, CodesHelp) => {
            "Setiap kode bisa dipakai sekali sebagai pengganti kode dari aplikasi autentikator Anda. Kode ini hanya \
             ditampilkan sekarang: simpan di tempat yang hanya Anda ketahui."
        }
        (Lang::En, CodesKept) => "I have kept them",
        (Lang::Id, CodesKept) => "Sudah saya simpan",
        (Lang::En, NameTaken) => "You already have a device with this name.",
        (Lang::Id, NameTaken) => "Anda sudah punya perangkat dengan nama ini.",
        (Lang::En, Full) => "You have as many devices as you can have. Remove one first.",
        (Lang::Id, Full) => "Jumlah perangkat Anda sudah penuh. Hapus salah satu dulu.",
        (Lang::En, AccountAsks) => {
            "{name} has a second step of its own. Enter the code that your authenticator app shows for {name}, or one \
             of its recovery codes."
        }
        (Lang::Id, AccountAsks) => {
            "{name} punya langkah kedua sendiri. Masukkan kode yang ditampilkan aplikasi autentikator Anda untuk \
             {name}, atau salah satu kode pemulihannya."
        }
        (Lang::En, AccountCode) => "Code for {name}",
        (Lang::Id, AccountCode) => "Kode untuk {name}",
        (Lang::En, AccountDevice) => "Device for {name}",
        (Lang::Id, AccountDevice) => "Perangkat untuk {name}",
        (Lang::En, AccountLeftOut) => "Without the code for {name} the file has nothing of your account there.",
        (Lang::Id, AccountLeftOut) => {
            "Tanpa kode untuk {name}, berkas ini tidak memuat apa pun dari akun Anda di sana."
        }
        (Lang::En, AccountWrong) => "The code for {name} is not right or has been used. Nothing was done.",
        (Lang::Id, AccountWrong) => "Kode untuk {name} salah atau sudah dipakai. Tidak ada yang dilakukan.",
        (Lang::En, AccountMissing) => "Enter the code for {name}. Nothing was done.",
        (Lang::Id, AccountMissing) => "Masukkan kode untuk {name}. Tidak ada yang dilakukan.",
        (Lang::En, AccountLocked) => {
            "Too many wrong codes for {name}. No code for it is accepted for a while; try again later."
        }
        (Lang::Id, AccountLocked) => {
            "Terlalu banyak kode salah untuk {name}. Untuk sementara kode untuknya tidak diterima; coba lagi nanti."
        }
    }
}

// ------------------------------------------------------------------ on the page

/// One of the person's own factors, as [`factors::listed_sql`] gives it.
#[derive(Debug, Deserialize)]
pub(super) struct Own {
    id: Uuid,
    kind: Kind,
    name: Option<String>,
    created_at: String,
    last_used_at: Option<String>,
    codes_left: Option<i64>,
}

/// The section, below what asks for a recent sign-in.
pub(super) fn section(page: &mut Page, me: &Me, csrf: &str, overview: &Overview) {
    let (lang, recent, own) = (me.lang, me.recent(), &overview.factors);
    page.section(s(lang, S::Title), Some(s(lang, S::Help)));
    let devices = || own.iter().filter(|factor| factor.kind != Kind::RecoveryCode);
    let first = devices().next().is_none();
    if first {
        page.p(s(lang, S::Warning));
    } else {
        page.rows();
        for (device, n) in devices().zip(1..) {
            let unnamed = || t(lang, T::StepUnnamed).replace("{n}", &format!("{n}"));
            let used = device.last_used_at.as_deref().map(|used| (S::LastUsed, used));
            let known: Vec<String> = [(S::Added, device.created_at.as_str())]
                .into_iter()
                .chain(used)
                .map(|(what, at)| s(lang, what).replace("{when}", &when(at)))
                .collect();
            page.row(&device.name.clone().unwrap_or_else(unnamed), &known);
            if recent {
                page.form("/account/step/remove", csrf, &[("factor", &device.id.to_string())]);
                page.button(s(lang, S::Remove), None, true);
                page.end_form();
            }
            page.end_row();
        }
        let left = own.iter().find_map(|factor| factor.codes_left).unwrap_or(0);
        page.row(&s(lang, S::CodesLeft).replace("{n}", &left.to_string()), &[]);
        if recent {
            page.form("/account/step/codes", csrf, &[]);
            page.button(s(lang, S::NewCodes), None, true);
            page.end_form();
        }
        page.end_row().end_rows();
    }
    if first && !me.by_mail() && (recent || overview.has_password) {
        page.p(s(lang, S::MailFirst));
        code_button(page, csrf, true);
    } else if recent {
        page.form("/account/step", csrf, &[]);
        optional_input(page, s(lang, S::Name), "name", "", MAX_NAME);
        page.button(s(lang, S::Add), None, !first);
        page.end_form();
    } else {
        page.small(a(lang, A::NeedsConfirm));
    }
    page.end_section();
}

/// In place of the password: they signed in lately, but passed their second step longer ago.
pub(super) fn confirm(page: &mut Page, lang: Lang) {
    page.section(a(lang, A::ConfirmTitle), Some(s(lang, S::ConfirmHelp)));
    page.link_button(AGAIN, s(lang, S::Confirm), false).end_section();
}

// ------------------------------------------------------------------ the person's own

/// Why nothing is changed.
pub(super) enum Not {
    /// They did not sign in or pass their second step lately, not with a mailed code for the first one, or the
    /// session has ended.
    Recent,
    /// The page says why.
    Says(&'static str, StatusCode),
    Code(Refusal),
}

impl From<Refusal> for Not {
    fn from(refusal: Refusal) -> Self {
        Self::Code(refusal)
    }
}

impl From<AppError> for Not {
    fn from(err: AppError) -> Self {
        Self::Code(Refusal::Failed(err))
    }
}

/// A change that was not made, and who asked for it.
pub(super) struct Refused {
    pub me: Box<Me>,
    pub why: Not,
}

impl Refused {
    /// The account page, which says why.
    pub async fn page(mut self, state: &AppState, ctx: &Ctx) -> Response {
        let lang = self.me.lang;
        let (text, status) = match self.why {
            Not::Recent => (a(lang, A::NeedsConfirm), StatusCode::FORBIDDEN),
            Not::Says(text, status) => (text, status),
            Not::Code(Refusal::Failed(err)) => return failure_page(ctx, lang, err),
            Not::Code(Refusal::Closed) => (t(lang, T::Expired), StatusCode::BAD_REQUEST),
            Not::Code(Refusal::Locked(wait)) => {
                let text = t(lang, T::StepLocked);
                let page = again(state, ctx, &mut self.me, text, StatusCode::TOO_MANY_REQUESTS).await;
                return retry_after(page, Some(wait));
            }
            Not::Code(_) => (t(lang, T::StepWrong), StatusCode::UNAUTHORIZED),
        };
        again(state, ctx, &mut self.me, text, status).await
    }
}

/// `page`, which says for how many seconds no code is looked at.
pub(super) fn retry_after(mut page: Response, wait: Option<i64>) -> Response {
    if let Some(wait) = wait {
        page.headers_mut().insert(RETRY_AFTER, HeaderValue::from(wait));
    }
    page
}

/// Decides on the person's second step or their passkeys while they are held, writes that and tells it. Only of
/// somebody who signed in lately, and passed the step that there is.
pub(super) async fn change<D>(
    state: &AppState,
    ctx: &Ctx,
    mut me: Me,
    answers: Option<Answers>,
    decide: impl Fn(&Ask, &Look) -> Result<Verdict<D>, Not>,
) -> Result<D, Refused> {
    let (tenant, lang) = (&ctx.tenant, me.lang);
    let owner = Owner::Person(me.session.user.id);
    let ask = Ask { owner, session: Some(me.session.id), preview: None, address: ctx.ip, answers };
    let decide = |look: &Look| {
        let recent = look.signed_in_recently() && (!look.guarded() || look.passed_recently());
        if recent && !look.banned { decide(&ask, look) } else { Err(Not::Recent) }
    };
    let why: Not = match factors::settle(state, tenant.workspace_id, &mut me.conn, &ask, decide).await {
        Ok(Outcome::Written(done, written)) => {
            // The Data API is told without a connection of the Workspace DB.
            drop(me);
            notices::own_step(state, ctx, lang, None, &written);
            written.ended.tell(state, tenant.workspace_id).await;
            return Ok(done);
        }
        Ok(Outcome::Wrong(kind, locked)) => {
            if let Some(locked) = locked {
                notices::codes_locked(state, ctx, lang, None, &locked);
            }
            Refusal::Wrong(kind).into()
        }
        Ok(Outcome::Refused(why)) => why,
        Ok(Outcome::Gone) => Refusal::Closed.into(),
        Ok(Outcome::Taken) => Not::Says(t(lang, T::PasskeyNotAdded), StatusCode::CONFLICT),
        Err(err) => err.into(),
    };
    Err(Refused { me: Box::new(me), why })
}

/// `POST /account/step` (`name`, recent sign-in): one more authenticator app. The answer has its secret, this once.
/// The first one wants the sign-in by a mailed code, as a new address does: the mailbox is the way back in once
/// somebody else knows the password, and behind a second step it is none any more.
pub async fn add(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, pre, mut me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let name = form.get("name").map(|name| name.trim()).unwrap_or_default();
    if !name_fits(name) {
        let text = t(me.lang, T::BadRequest);
        return again(&state, &ctx, &mut me, text, StatusCode::BAD_REQUEST).await;
    }
    let (lang, email, by_mail) = (me.lang, me.session.user.email.clone(), me.by_mail());
    let added = change(&state, &ctx, me, None, |ask, look| {
        if !look.guarded() && !by_mail {
            return Err(Not::Recent);
        }
        if !name.is_empty() && look.named(name) {
            return Err(Not::Says(s(lang, S::NameTaken), StatusCode::CONFLICT));
        }
        if look.full() {
            return Err(Not::Says(s(lang, S::Full), StatusCode::CONFLICT));
        }
        let new = Enrolment::new()?;
        let writes = new.store(&state.keyring, ctx.tenant.workspace_id, ask.owner, look, name)?;
        Ok(Verdict::Write(new, writes))
    });
    match added.await {
        Ok(new) => setup(&ctx, lang, &pre, new.id, Some((&new, email.as_str())), None),
        Err(refused) => refused.page(&state, &ctx).await,
    }
}

/// The page that asks for the first code of the authenticator `factor`. A `new` one's secret stands there for the
/// address that comes with it, and never again: after a wrong code there is only the form.
fn setup(
    ctx: &Ctx,
    lang: Lang,
    pre: &str,
    factor: Uuid,
    new: Option<(&Enrolment, &str)>,
    error: Option<(&str, StatusCode)>,
) -> Response {
    let mut page = Page::new(lang);
    let title = s(lang, S::SetupTitle);
    page.h1(title);
    page.error(error.map(|(text, _)| text));
    if let Some((new, email)) = new {
        page.p(s(lang, S::Scan));
        page.raw(&crate::qr::svg(&new.uri(&ctx.tenant.workspace_name, email), "QR code").unwrap_or_default());
        page.p(s(lang, S::Key));
        page.raw(&format!("<p class=\"key\">{}</p>", esc(&new.secret())));
    }
    page.p(s(lang, S::Finish));
    page.form("/account/step/verify", &ctx.macs.csrf(pre), &[("factor", &factor.to_string())]);
    page.input(page.t(T::Code), "code", "text", "", APP_CODE);
    page.button(page.t(T::Verify), None, false);
    page.end_form();
    page.link("/account", page.t(T::StepBack));
    let status = error.map_or(StatusCode::OK, |(_, status)| status);
    html(status, page.render(title, &ctx.brand(None)))
}

/// `POST /account/step/verify` (`factor`, `code`, recent sign-in): the app shows the right code, so it guards the pages
/// from now on. With the first one every other session of theirs ends, as with a new password, and the page has their
/// recovery codes.
pub async fn verify(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, pre, me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let (id, code) = (factor_of(&form), form.get("code").map(|code| code.trim()).unwrap_or_default());
    let (lang, session, workspace) = (me.lang, me.session.id, ctx.tenant.workspace_id);
    let verified = change(&state, &ctx, me, None, |ask, look| {
        let factor = look.factor(id).filter(|factor| !factor.verified).ok_or(Refusal::Closed)?;
        let checked = look.check(&state.keyring, workspace, factor, code)?;
        let proof = match proof_of(&state, workspace, factor.kind, checked) {
            Ok(proof) => proof,
            Err(Refusal::Wrong(kind)) => return Ok(Verdict::Wrong(kind)),
            Err(refusal) => return Err(refusal.into()),
        };
        let mut writes = factors::passed(ask, look, &proof);
        factors::stepped(&mut writes, session, &proof);
        if look.guarded() {
            return Ok(Verdict::Write(None, writes));
        }
        writes.ends(sessions_sql("user_id = $1 AND id <> $2::uuid"), params![look.user, session]);
        let codes = RecoveryCodes::add(&mut writes, ask.owner, look, CODES)?;
        Ok(Verdict::Write(Some(codes), writes))
    });
    match verified.await {
        Ok(Some(codes)) => recovery(&ctx, lang, &codes),
        Ok(None) => back("step"),
        Err(Refused { why: Not::Code(Refusal::Locked(wait)), .. }) => {
            let error = (t(lang, T::StepLocked), StatusCode::TOO_MANY_REQUESTS);
            retry_after(setup(&ctx, lang, &pre, id, None, Some(error)), Some(wait))
        }
        Err(Refused { why: Not::Code(Refusal::Wrong(_) | Refusal::Used(_)), .. }) => {
            setup(&ctx, lang, &pre, id, None, Some((t(lang, T::StepWrong), StatusCode::UNAUTHORIZED)))
        }
        Err(refused) => refused.page(&state, &ctx).await,
    }
}

/// The name of a person's recovery codes: nobody else sees it.
const CODES: &str = "Recovery codes";

fn factor_of(form: &HashMap<String, String>) -> Uuid {
    form.get("factor").and_then(|id| Uuid::try_parse(id).ok()).unwrap_or_default()
}

/// The page with new recovery codes, this once.
fn recovery(ctx: &Ctx, lang: Lang, set: &RecoveryCodes) -> Response {
    let mut page = Page::new(lang);
    let title = s(lang, S::CodesTitle);
    page.h1(title);
    page.p(s(lang, S::CodesHelp));
    page.raw("<ul class=\"key\">");
    for code in &set.codes {
        page.raw(&format!("<li>{}</li>", esc(code)));
    }
    page.raw("</ul>");
    page.link_button("/account", s(lang, S::CodesKept), false);
    html(StatusCode::OK, page.render(title, &ctx.brand(None)))
}

/// `POST /account/step/remove` (`factor`, recent sign-in): with the last one the recovery codes go too. Whoever else
/// signed in with it is out.
pub async fn remove(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let id = factor_of(&form);
    let removed = change(&state, &ctx, me, None, |ask, look| {
        let device = look.devices().find(|device| device.id == id).ok_or(Refusal::Closed)?;
        Ok(Verdict::Write((), factors::remove(ask, look, device.id)))
    });
    match removed.await {
        // It is gone already.
        Ok(()) | Err(Refused { why: Not::Code(Refusal::Closed), .. }) => back("step"),
        Err(refused) => refused.page(&state, &ctx).await,
    }
}

/// `POST /account/step/codes` (recent sign-in): ten new recovery codes; the older ones end.
pub async fn codes(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (_, _, me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let lang = me.lang;
    let made = change(&state, &ctx, me, None, |ask, look| {
        look.devices().next().ok_or(Refusal::Closed)?;
        let (set, writes) = RecoveryCodes::new(ask.owner, look, CODES)?;
        Ok(Verdict::Write(set, writes))
    });
    match made.await {
        Ok(set) => recovery(&ctx, lang, &set),
        Err(refused) => refused.page(&state, &ctx).await,
    }
}

// ------------------------------------------------------------------ the codes of their accounts

/// An account of the person that has a second step of its own.
#[derive(Debug, Deserialize)]
pub(super) struct Guarded {
    pub project_id: Uuid,
    devices: Vec<Device>,
    /// Its project's; none when that is gone for good, and then no form has a field for its code.
    #[serde(skip)]
    pub name: Option<String>,
    /// Its project's API address begins with it.
    #[serde(skip)]
    label: String,
}

impl Guarded {
    fn app(&self) -> Option<App<'_>> {
        let name = self.name.as_deref()?;
        Some(App { project: self.project_id, label: &self.label, name })
    }
}

#[derive(Debug, Deserialize)]
struct Device {
    id: Uuid,
    name: String,
}

/// SQL: the [`Guarded`] accounts of the user `$1`, as a JSON array. Also those whose consent they have withdrawn.
pub(super) const GUARDED: &str = "(SELECT coalesce(jsonb_agg(jsonb_build_object('project_id', g.project_id, \
                                                               'devices', coalesce(g.devices, '[]')) \
                                             ORDER BY g.project_id), '[]') \
       FROM (SELECT f.project_id, jsonb_agg(jsonb_build_object('id', f.id, 'name', f.name) \
                                            ORDER BY f.created_at, f.id) FILTER (WHERE f.kind = 'totp') AS devices \
               FROM auth_private.factors f \
              WHERE f.user_id = $1 AND f.project_id IS NOT NULL AND f.verified_at IS NOT NULL \
                AND f.kind <> 'passkey' \
              GROUP BY f.project_id) g)";

/// The accounts of `me` that have a second step of their own.
pub(super) async fn guarded(state: &AppState, ctx: &Ctx, me: &mut Me) -> AppResult<Vec<Guarded>> {
    let mut accounts: Vec<Guarded> =
        me.conn.query_one(&format!("SELECT {GUARDED}"), params![me.session.user.id]).await?;
    let ids: Vec<Uuid> = accounts.iter().map(|account| account.project_id).collect();
    name(&mut accounts, &project_names(&state.db, ctx.tenant.workspace_id, &ids).await?);
    Ok(accounts)
}

pub(super) fn name(accounts: &mut [Guarded], names: &[ProjectName]) {
    for account in accounts {
        if let Some(named) = names.iter().find(|named| named.id == account.project_id) {
            account.name = Some(named.name.clone());
            account.label.clone_from(&named.api_label);
        }
    }
}

/// Adds a field to the form for the code of each of `accounts`. Where that is not `needed`, the page says what happens
/// without it.
pub(super) fn fields(page: &mut Page, lang: Lang, accounts: &[Guarded], needed: bool) {
    for account in accounts {
        let Some(name) = &account.name else { continue };
        let text = |key| s(lang, key).replace("{name}", name);
        page.p(&text(S::AccountAsks));
        if !needed {
            page.p(&text(S::AccountLeftOut));
        }
        let project = account.project_id.simple();
        if account.devices.len() > 1 {
            let unnamed = |n: usize| t(lang, T::StepUnnamed).replace("{n}", &n.to_string());
            let named = |(n, device): (usize, &Device)| {
                (device.id.to_string(), if device.name.is_empty() { unnamed(n + 1) } else { device.name.clone() })
            };
            let devices: Vec<(String, String)> = account.devices.iter().enumerate().map(named).collect();
            page.select(&text(S::AccountDevice), &format!("factor_{project}"), &devices, "");
        }
        let (label, field) = (text(S::AccountCode), format!("code_{project}"));
        if needed {
            let more = "autocomplete=\"one-time-code\" autocapitalize=\"none\" spellcheck=\"false\" maxlength=\"40\"";
            page.input(&label, &field, "text", "", more);
        } else {
            optional_input(page, &label, &field, "", 40);
        }
    }
}

/// What became of the codes in a form for [`Guarded`] accounts.
pub(super) enum Codes {
    Right(Passed),
    /// Nothing is changed. The page says this, and until when no code is looked at.
    Refused {
        text: String,
        status: StatusCode,
        wait: Option<i64>,
    },
}

/// The codes were right and are used up, in a transaction that is still open: the change comes into it.
#[derive(Default)]
pub(super) struct Passed {
    /// The account's project and what its code wrote.
    written: Vec<(Uuid, Written)>,
    /// The projects whose code was not given.
    pub without: Vec<Uuid>,
}

impl Passed {
    /// The accounts have left the address where they hear of it, and with that no button in a mail there counts.
    pub fn moved(mut self) -> Self {
        for (_, written) in &mut self.written {
            written.since = None;
        }
        self
    }

    /// After the commit: it was a right code, so whoever got into these projects without one is out.
    pub fn tell(self, state: &AppState, ctx: &Ctx, lang: Lang, accounts: &[Guarded]) {
        let mut ended = Ended::default();
        for (project, written) in self.written {
            let app = accounts.iter().find(|account| account.project_id == project).and_then(Guarded::app);
            notices::own_step(state, ctx, lang, app, &written);
            ended.add(written.ended);
        }
        ended.tell_later(state, ctx.tenant.workspace_id);
    }
}

/// Looks at the codes of `form` ([`fields`]) for every account of `me` that has a second step of its own, while all of
/// them are held. The first one that is not right ends it, and then none is used up: that one is counted, and no other
/// is looked at. Where they are not `needed`, an account without a code is left out.
pub(super) async fn passed(
    state: &AppState,
    ctx: &Ctx,
    me: &mut Me,
    form: &HashMap<String, String>,
    accounts: &[Guarded],
    needed: bool,
) -> AppResult<Codes> {
    let mut tried = HashMap::new();
    loop {
        match passed_once(state, ctx, me, form, accounts, needed, &tried).await? {
            Ok(codes) => return Ok(codes),
            Err((project, found)) => tried.insert(project, found),
        };
    }
}

/// `Err`: what became of a code that had to be looked at with nobody held. Then all of it is done again, with that
/// among what was `tried`.
async fn passed_once(
    state: &AppState,
    ctx: &Ctx,
    me: &mut Me,
    form: &HashMap<String, String>,
    accounts: &[Guarded],
    needed: bool,
    tried: &HashMap<Uuid, Tried>,
) -> AppResult<Result<Codes, (Uuid, Tried)>> {
    let (tenant, lang, user) = (&ctx.tenant, me.lang, me.session.user.id);
    let looks = factors::look_at_accounts(&mut me.conn, user, me.session.id, ctx.ip, tried).await?;
    let mut right: Vec<(&Ask, &Look, Proof)> = Vec::new();
    let mut passed = Passed::default();
    for (ask, look) in &looks {
        let Owner::Account { project, .. } = ask.owner else { continue };
        let Some(account) = accounts.iter().find(|account| account.project_id == project) else {
            // It has its second step since the form was asked for.
            me.conn.rollback().await?;
            return Ok(Ok(refused(a(lang, A::NeedsConfirm).to_owned(), StatusCode::CONFLICT, None)));
        };
        let Some(app) = account.app() else {
            if !needed {
                passed.without.push(project);
            }
            continue;
        };
        let typed = typed(form, project, look);
        if typed.code.is_empty() && !needed {
            passed.without.push(project);
            continue;
        }
        let refusal = match typed.check(state, tenant.workspace_id, look) {
            Ok(proof) => {
                right.push((ask, look, proof));
                continue;
            }
            Err(Refusal::Slow(slow)) => {
                let found = slow.find(state, tenant.workspace_id, &mut me.conn, ask).await?;
                return Ok(Err((project, found)));
            }
            Err(refusal) => refusal,
        };
        if let Refusal::Wrong(kind) = refusal {
            if let Some(locked) = factors::wrong(&mut me.conn, ask, kind).await?.told(look) {
                notices::codes_locked(state, ctx, lang, Some(app), &locked);
            }
        } else {
            me.conn.rollback().await?;
        }
        let (text, status, wait) = match refusal {
            Refusal::Failed(err) => return Err(err),
            Refusal::Locked(wait) => (S::AccountLocked, StatusCode::TOO_MANY_REQUESTS, Some(wait)),
            Refusal::Wrong(_) | Refusal::Used(_) => (S::AccountWrong, StatusCode::UNAUTHORIZED, None),
            Refusal::Nothing | Refusal::Closed | Refusal::Slow(_) => (S::AccountMissing, StatusCode::BAD_REQUEST, None),
        };
        return Ok(Ok(refused(s(lang, text).replace("{name}", app.name), status, wait)));
    }
    for (ask, look, proof) in right {
        let Owner::Account { project, .. } = ask.owner else { continue };
        passed.written.push((project, factors::passed(ask, look, &proof).run(&mut me.conn).await?));
    }
    Ok(Ok(Codes::Right(passed)))
}

fn refused(text: String, status: StatusCode, wait: Option<i64>) -> Codes {
    Codes::Refused { text, status, wait }
}

/// What was typed for the account in `project`: a recovery code when it looks like one, else what a device shows.
fn typed(form: &HashMap<String, String>, project: Uuid, look: &Look) -> Typed {
    let given = |field: &str| form.get(&format!("{field}_{}", project.simple()));
    let code = given("code").map(|code| code.trim().to_owned()).unwrap_or_default();
    let mut devices = look.devices();
    let only = devices.next().filter(|_| devices.next().is_none()).map(|device| device.id);
    let factor = given("factor").and_then(|id| Uuid::try_parse(id).ok()).or(only);
    Typed { recovery: factors::like_recovery(&code), code, factor }
}
