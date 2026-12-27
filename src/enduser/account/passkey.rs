//! The person's passkeys on `/account` (auth.md "Account page", "Phase B: passkeys"): each signs them in on the pages,
//! and is both steps there. One is added only after more than a password: it outlives the password, so whoever knows
//! nothing else must not get one.

use std::fmt::Display;

use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use time::OffsetDateTime;
use uuid::Uuid;

use super::step::{Not, Refused, S, change, s};
use super::{A, Me, Overview, a, back, code_button, post};
use crate::enduser::device;
use crate::enduser::factors::{self, Answers, NewPasskey, Passkey, Unfit, Verdict, Writes};
use crate::enduser::pages::{Lang, Page, T, t};
use crate::enduser::passkeys::{self, Holder, Purpose, Question, Site, Unasked};
use crate::enduser::web::Ctx;
use crate::enduser::webauthn::{Added, Answer, first_name};
use crate::error::AppResult;
use crate::params;
use crate::state::AppState;

/// The section's own texts.
#[derive(Clone, Copy)]
enum P {
    Title,
    Help,
    Off,
    NoneYet,
    MailFirst,
    Name,
    Rename,
    Add,
    Elsewhere,
    Full,
}

fn p(lang: Lang, key: P) -> &'static str {
    use P::*;
    match (lang, key) {
        (Lang::En, Title) => "Passkeys",
        (Lang::Id, Title) => "Passkey",
        (Lang::En, Help) => {
            "A passkey signs you in with your fingerprint, your face or the PIN of your device, without a password and \
             without a code. It still works after you change your password."
        }
        (Lang::Id, Help) => {
            "Dengan passkey Anda masuk memakai sidik jari, wajah, atau PIN perangkat, tanpa kata sandi dan tanpa kode. \
             Passkey tetap berlaku setelah Anda mengganti kata sandi."
        }
        (Lang::En, Off) => "Passkeys are switched off here, so these sign nobody in.",
        (Lang::Id, Off) => "Passkey sedang dinonaktifkan di sini, jadi tidak bisa dipakai untuk masuk.",
        (Lang::En, NoneYet) => "You have none yet.",
        (Lang::Id, NoneYet) => "Anda belum punya passkey.",
        (Lang::En, MailFirst) => {
            "Before you add one, enter a code that we send to your email address. So nobody who only knows your \
             password can add a passkey of their own."
        }
        (Lang::Id, MailFirst) => {
            "Sebelum menambahkan passkey, masukkan kode yang kami kirim ke alamat email Anda. Jadi orang yang hanya \
             tahu kata sandi Anda tidak bisa menambahkan passkey miliknya."
        }
        (Lang::En, Name) => "Name of the passkey",
        (Lang::Id, Name) => "Nama passkey",
        (Lang::En, Rename) => "Rename",
        (Lang::Id, Rename) => "Ganti nama",
        (Lang::En, Add) => "Add a passkey",
        (Lang::Id, Add) => "Tambahkan passkey",
        (Lang::En, Elsewhere) => "made for {name}, signs nobody in here",
        (Lang::Id, Elsewhere) => "dibuat untuk {name}, tidak bisa dipakai di sini",
        (Lang::En, Full) => "You have as many passkeys as you can have. Remove one first.",
        (Lang::Id, Full) => "Jumlah passkey Anda sudah penuh. Hapus salah satu dulu.",
    }
}

/// Only the session that got the page may answer.
fn question<'a>(site: &'a Site, me: &'a Me) -> Question<'a> {
    Question { site, purpose: Purpose::Add, whom: me.session.id.as_bytes() }
}

// ------------------------------------------------------------------ on the page

/// The section, below what asks for a recent sign-in. Where passkeys are off, there is none for whoever has none.
pub(super) fn section(
    page: &mut Page,
    state: &AppState,
    ctx: &Ctx,
    me: &Me,
    csrf: &str,
    overview: &Overview,
) -> AppResult<()> {
    let site = passkeys::pages_of(state, &ctx.tenant);
    let (lang, own) = (me.lang, &overview.passkeys);
    if site.is_none() && own.is_empty() {
        return Ok(());
    }
    page.section(p(lang, P::Title), Some(p(lang, if site.is_some() { P::Help } else { P::Off })));
    if own.is_empty() {
        page.p(p(lang, P::NoneYet));
    } else {
        page.rows();
        for passkey in own {
            row(page, me, csrf, passkey, site.as_ref());
        }
        page.end_rows();
    }
    if let Some(site) = site {
        one_more(page, ctx, me, csrf, overview, &site)?;
    }
    page.end_section();
    Ok(())
}

/// One that they have. What it is called says nothing to anybody but them, so its form stays folded.
fn row(page: &mut Page, me: &Me, csrf: &str, passkey: &Passkey, site: Option<&Site>) {
    let lang = me.lang;
    let time = |key, at| s(lang, key).replace("{when}", &device::utc_minute(at));
    let mut known = vec![time(S::Added, passkey.created_at)];
    known.extend(passkey.last_used_at.map(|used| time(S::LastUsed, used)));
    let elsewhere = passkey.rp_id.as_ref().filter(|name| site.is_some_and(|site| site.name != **name));
    known.extend(elsewhere.map(|name| p(lang, P::Elsewhere).replace("{name}", name)));
    page.open_row(&passkey.name, &known);
    if !me.recent() {
        page.end_known().end_row();
        return;
    }
    let id = passkey.id.to_string();
    page.fold(p(lang, P::Rename));
    page.form("/account/passkey/rename", csrf, &[("passkey", &id)]);
    page.input(p(lang, P::Name), "name", "text", &passkey.name, "autocomplete=\"off\" maxlength=\"120\"");
    page.button(a(lang, A::Save), None, true);
    page.end_form().end_fold().end_known();
    page.form("/account/passkey/remove", csrf, &[("passkey", &id)]);
    page.button(s(lang, S::Remove), None, true);
    page.end_form().end_row();
}

/// The button that adds one, or what has to come before.
fn one_more(page: &mut Page, ctx: &Ctx, me: &Me, csrf: &str, overview: &Overview, site: &Site) -> AppResult<()> {
    let (lang, own) = (me.lang, &overview.passkeys);
    let guarded = !overview.factors.is_empty();
    if factors::enough(own, &site.name) {
        page.small(p(lang, P::Full));
    } else if me.recent() && (guarded || me.by_more_than_a_password()) {
        let user = &me.session.user;
        let holder = Holder {
            id: user.id,
            name: &user.email,
            shown: user.name.as_deref().unwrap_or(&user.email),
            at: &ctx.tenant.workspace_name,
        };
        let options = question(site, me).ask(&ctx.macs, OffsetDateTime::now_utc())?.to_add(site, &holder, own);
        page.passkey_form("/account/passkey", csrf, &[], Purpose::Add, &options);
        page.button(p(lang, P::Add), None, !own.is_empty());
        page.end_form();
    } else if !guarded && (me.recent() || overview.has_password) {
        page.p(p(lang, P::MailFirst));
        code_button(page, csrf, true);
    } else {
        page.small(a(lang, A::NeedsConfirm));
    }
    Ok(())
}

// ------------------------------------------------------------------ changes

/// The page for a change that was made, or not.
async fn page(state: &AppState, ctx: &Ctx, made: Result<(), Refused>) -> Response {
    match made {
        Ok(()) => back("passkey"),
        Err(refused) => refused.page(state, ctx).await,
    }
}

/// `POST /account/passkey` (`credential`: what the device says, as JSON; recent sign-in by more than a password).
/// Nobody is signed out by it.
pub async fn add(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let (lang, proven) = (me.lang, me.by_more_than_a_password());
    let credential = form.get("credential").map(String::as_str).unwrap_or_default();
    let (site, asked, new) = match read(&state, &ctx, &me, credential).await {
        Ok(read) => read,
        Err(why) => return Refused { me: Box::new(me), why }.page(&state, &ctx).await,
    };
    let answers = Some(Answers::Question(asked));
    let added = change(&state, &ctx, me, answers, |ask, look| {
        if !look.guarded() && !proven {
            return Err(Not::Recent);
        }
        let conflict = |text| Err(Not::Says(text, StatusCode::CONFLICT));
        let id = Uuid::now_v7();
        let new = NewPasskey { id, name: first_name(new.aaguid), rp_id: &site.name, asked, device: &new };
        match factors::add_passkey(ask.owner, look, &new) {
            Ok((_, writes)) => Ok(Verdict::Write((), writes)),
            // The same form once more.
            Err(Unfit::Used { added: true }) => Ok(Verdict::Write((), Writes::default())),
            Err(Unfit::Used { added: false }) => Err(late(lang)),
            Err(Unfit::Known) => conflict(t(lang, T::PasskeyKnown)),
            Err(Unfit::Full) => conflict(p(lang, P::Full)),
        }
    });
    let added = added.await;
    page(&state, &ctx, added).await
}

/// Where the passkey is for, the question that the device has answered, and what it says.
async fn read(state: &AppState, ctx: &Ctx, me: &Me, credential: &str) -> Result<(Site, Uuid, Added), Not> {
    let refused = |why: &dyn Display| {
        tracing::debug!(workspace = %ctx.tenant.workspace_id, %why, "passkey not added");
        Not::Says(t(me.lang, T::PasskeyNotAdded), StatusCode::BAD_REQUEST)
    };
    let off = || Not::Says(p(me.lang, P::Off), StatusCode::BAD_REQUEST);
    let site = Site::pages(&ctx.tenant.sign_in_url).ok_or_else(off)?;
    let answer: Answer = serde_json::from_str(credential).map_err(|err| refused(&err))?;
    let new = site.place().added(&answer).map_err(|why| refused(&why))?;
    let asked = question(&site, me).answered(&ctx.macs, &new.challenge, OffsetDateTime::now_utc());
    let asked = asked.map_err(|why| match why {
        Unasked::Over => late(me.lang),
        Unasked::Unknown => refused(&"this session was not asked for it"),
    })?;
    if passkeys::on_now(state, ctx.tenant.workspace_id).await? { Ok((site, asked, new)) } else { Err(off()) }
}

fn late(lang: Lang) -> Not {
    Not::Says(t(lang, T::PasskeyLate), StatusCode::BAD_REQUEST)
}

/// `POST /account/passkey/rename` (`passkey`, `name`, recent sign-in).
pub async fn rename(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let (id, lang) = (passkey_of(&form), me.lang);
    let name = form.get("name").map(|name| name.trim()).unwrap_or_default();
    let named = change(&state, &ctx, me, None, |_, look| {
        if name.is_empty() || !factors::name_fits(name) {
            return Err(Not::Says(t(lang, T::BadRequest), StatusCode::BAD_REQUEST));
        }
        let mut writes = Writes::default();
        if look.passkey(id).is_some() {
            writes
                .add("UPDATE auth_private.factors SET name = $2, updated_at = now() WHERE id = $1", params![id, name]);
        }
        Ok(Verdict::Write((), writes))
    });
    let named = named.await;
    page(&state, &ctx, named).await
}

/// `POST /account/passkey/remove` (`passkey`, recent sign-in): whoever else signed in with it is out.
pub async fn remove(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    let (form, _, me) = match post(&state, &ctx, &body).await {
        Ok(p) => p,
        Err(answer) => return answer,
    };
    let id = passkey_of(&form);
    let removed = change(&state, &ctx, me, None, |ask, look| {
        // It may be gone already.
        let gone = look.passkey(id).map(|passkey| factors::remove_passkey(ask, look, passkey.id));
        Ok(Verdict::Write((), gone.unwrap_or_default()))
    });
    let removed = removed.await;
    page(&state, &ctx, removed).await
}

fn passkey_of(form: &std::collections::HashMap<String, String>) -> Uuid {
    form.get("passkey").and_then(|id| Uuid::try_parse(id).ok()).unwrap_or_default()
}
