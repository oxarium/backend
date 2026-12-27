//! "That was not me" (auth.md, Phase B): the button in our mails about changes, its link, the page that asks and what a
//! press ends.
//!
//! A press lets nobody in, it only takes away. So a link may lie in a mailbox for days, and it does the same for every
//! mail: all sessions and passwords go, with whatever came since the change that the mail was about. An authenticator
//! app stays, always: a link that took it off would be the way around it for whoever reads the mailbox.
//!
//! Whom a link is for, the person with all their accounts or one account alone, is in it ([`Link::whole`]) and stands
//! in the mail and on the page. No press takes more than that.

use std::sync::{Arc, LazyLock};

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::response::Response;
use data_encoding::BASE64URL_NOPAD;
use http::header::REFERRER_POLICY;
use http::{HeaderValue, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use super::clients::Client;
use super::ended::{Ended, sessions_sql};
use super::factors::{Change, Kind, Owner, Writes};
use super::flow::{self, Macs};
use super::pages::{Lang, T, esc, html};
use super::store::{EVENTS_KEPT, PERSON_STATUS, USER_HELD};
use super::users::ACCOUNT_ID;
use super::web::{self, Ctx, failure_page, message_page, pairs, with_cookies};
use super::{ApiProject, connect, device, environment_issuer, limit_tripped, relay};
use crate::db::pgwire::{DEADLOCK_DETECTED, StatementResult};
use crate::error::AppResult;
use crate::params;
use crate::state::AppState;
use crate::wsdb::{Conn, DbResult, rows};

/// Days for which a link counts, from the change on.
const DAYS: i64 = 7;
/// What a link says, before its MAC: a byte, the time, an id and the hash of an address.
const SAID: usize = 1 + 8 + 16 + 16;
/// The bit of the first byte that says [`Link::whole`]; the others are the place in [`About::ALL`].
const WHOLE: u8 = 0x80;

/// What a mail was about, as the events and the audit log name it (`EndUserEvent.about`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum About {
    PasswordChanged,
    ProviderAdded,
    PasskeyAdded,
    PasskeyRemoved,
    AuthenticatorAdded,
    AuthenticatorRemoved,
    RecoveryCodesMade,
    RecoveryCodeUsed,
    RecoveryCodesDeleted,
    NewBrowser,
    PasswordElsewhere,
    WrongCodes,
}

impl About {
    /// Links have the place of one: a new one goes to the end.
    const ALL: [Self; 12] = [
        Self::PasswordChanged,
        Self::ProviderAdded,
        Self::PasskeyAdded,
        Self::PasskeyRemoved,
        Self::AuthenticatorAdded,
        Self::AuthenticatorRemoved,
        Self::RecoveryCodesMade,
        Self::RecoveryCodeUsed,
        Self::RecoveryCodesDeleted,
        Self::NewBrowser,
        Self::PasswordElsewhere,
        Self::WrongCodes,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PasswordChanged => "password_changed",
            Self::ProviderAdded => "provider_added",
            Self::PasskeyAdded => "passkey_added",
            Self::PasskeyRemoved => "passkey_removed",
            Self::AuthenticatorAdded => "authenticator_added",
            Self::AuthenticatorRemoved => "authenticator_removed",
            Self::RecoveryCodesMade => "recovery_codes_made",
            Self::RecoveryCodeUsed => "recovery_code_used",
            Self::RecoveryCodesDeleted => "recovery_codes_deleted",
            Self::NewBrowser => "new_browser",
            Self::PasswordElsewhere => "password_elsewhere",
            Self::WrongCodes => "wrong_codes",
        }
    }

    /// What the owner of a second step or a passkey hears of. None for what the support has done: the app decided it,
    /// and its support is who to ask.
    pub fn of(change: Change) -> Option<Self> {
        Some(match change {
            Change::Added(Kind::Passkey) => Self::PasskeyAdded,
            Change::Added(Kind::RecoveryCode) | Change::NewCodes => Self::RecoveryCodesMade,
            Change::Added(Kind::Totp | Kind::Phone) => Self::AuthenticatorAdded,
            Change::Removed { kind: Kind::Passkey, .. } => Self::PasskeyRemoved,
            Change::Removed { kind: Kind::RecoveryCode, .. } => Self::RecoveryCodesDeleted,
            Change::Removed { kind: Kind::Totp | Kind::Phone, .. } => Self::AuthenticatorRemoved,
            Change::CodeUsed { .. } => Self::RecoveryCodeUsed,
            Change::Reset { .. } => return None,
        })
    }

    /// What has happened to somebody's account at `name`, for the page.
    fn happened(self, lang: Lang, name: &str, when: &str) -> String {
        match lang {
            Lang::En => {
                let what = match self {
                    Self::PasswordChanged => format!("the password of your {name} account was changed"),
                    Self::ProviderAdded => format!("a login was connected to your {name} account"),
                    Self::PasskeyAdded => format!("a passkey was added to your {name} account"),
                    Self::PasskeyRemoved => format!("a passkey was removed from your {name} account"),
                    Self::AuthenticatorAdded => format!("an authenticator app was added to your {name} account"),
                    Self::AuthenticatorRemoved => format!("an authenticator app was removed from your {name} account"),
                    Self::RecoveryCodesMade => format!("recovery codes were made for your {name} account"),
                    Self::RecoveryCodeUsed => format!("a recovery code was used for your {name} account"),
                    Self::RecoveryCodesDeleted => format!("the recovery codes of your {name} account were deleted"),
                    Self::NewBrowser => format!("your {name} account was signed in from a new browser"),
                    Self::PasswordElsewhere => {
                        format!("someone typed the password of your {name} account in an app's own sign-in form")
                    }
                    Self::WrongCodes => format!("someone typed wrong codes for your {name} account"),
                };
                format!("On {when} {what}.")
            }
            Lang::Id => {
                let what = match self {
                    Self::PasswordChanged => format!("kata sandi akun {name} Anda diganti"),
                    Self::ProviderAdded => format!("sebuah login dihubungkan ke akun {name} Anda"),
                    Self::PasskeyAdded => format!("passkey ditambahkan ke akun {name} Anda"),
                    Self::PasskeyRemoved => format!("passkey dihapus dari akun {name} Anda"),
                    Self::AuthenticatorAdded => format!("aplikasi autentikator ditambahkan ke akun {name} Anda"),
                    Self::AuthenticatorRemoved => format!("aplikasi autentikator dihapus dari akun {name} Anda"),
                    Self::RecoveryCodesMade => format!("kode pemulihan dibuat untuk akun {name} Anda"),
                    Self::RecoveryCodeUsed => format!("kode pemulihan dipakai untuk akun {name} Anda"),
                    Self::RecoveryCodesDeleted => format!("kode pemulihan akun {name} Anda dihapus"),
                    Self::NewBrowser => format!("akun {name} Anda masuk dari browser baru"),
                    Self::PasswordElsewhere => {
                        format!("seseorang memasukkan kata sandi akun {name} Anda di formulir masuk sebuah aplikasi")
                    }
                    Self::WrongCodes => format!("seseorang memasukkan kode yang salah untuk akun {name} Anda"),
                };
                format!("Pada {when} {what}.")
            }
        }
    }
}

// ------------------------------------------------------------------ the link

/// What the link of a mail says (`t`). There is no address in it that anybody can read, and no row is kept for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Link {
    about: About,
    /// For the person with all their accounts; otherwise for one account alone.
    whole: bool,
    /// When the change was, in microseconds, by the clock of the Workspace DB: by another one something that came
    /// with it could count as older.
    since: i64,
    /// The account, or on the sign-in pages the person.
    id: Uuid,
    /// The address that the mail went to ([`Self::hashed`]).
    address: [u8; 16],
}

impl Link {
    /// The hash of the address of `id`, under the key of this server and for this workspace.
    fn hashed(macs: &Macs, id: Uuid, address: &str) -> [u8; 16] {
        macs.mac(b"not-me-address/v1/", &[id.as_bytes(), address.trim().to_lowercase().as_bytes()])
    }

    fn mac(macs: &Macs, project: Option<Uuid>, said: &[u8]) -> [u8; 16] {
        let project = project.map(Uuid::into_bytes);
        macs.mac(b"not-me/v1/", &[project.as_ref().map_or(&[], |id| id.as_slice()), said])
    }

    /// 76 characters, good at the API address of `project`, or without one on the sign-in pages.
    fn seal(&self, macs: &Macs, project: Option<Uuid>) -> String {
        let mut said = Vec::with_capacity(SAID + 16);
        let whole = if self.whole { WHOLE } else { 0 };
        said.push(self.about as u8 | whole);
        said.extend(self.since.to_be_bytes());
        said.extend(self.id.into_bytes());
        said.extend(self.address);
        let mac = Self::mac(macs, project, &said);
        said.extend(mac);
        BASE64URL_NOPAD.encode(&said)
    }

    /// One that this server has made for this place, whether or not it still counts.
    fn open(macs: &Macs, project: Option<Uuid>, t: &str) -> Option<Self> {
        let bytes = BASE64URL_NOPAD.decode(t.as_bytes()).ok()?;
        let (said, mac) = bytes.split_at_checked(SAID)?;
        if !bool::from(Self::mac(macs, project, said)[..].ct_eq(mac)) {
            return None;
        }
        let (first, rest) = said.split_first()?;
        let (since, rest) = rest.split_first_chunk()?;
        let (id, address) = rest.split_first_chunk()?;
        Some(Self {
            about: *About::ALL.get(usize::from(first & !WHOLE))?,
            whole: first & WHOLE != 0,
            since: i64::from_be_bytes(*since),
            id: Uuid::from_bytes(*id),
            address: address.try_into().ok()?,
        })
    }

    fn at(&self) -> OffsetDateTime {
        let since = OffsetDateTime::from_unix_timestamp_nanos(i128::from(self.since) * 1000);
        since.unwrap_or(OffsetDateTime::UNIX_EPOCH)
    }

    /// [`Self::at`] as the events and the audit log have it, to the microsecond.
    fn written(&self) -> String {
        self.at().format(&Rfc3339).unwrap_or_default()
    }

    /// Young enough, by the clock of this server. At a press the Workspace DB asks its own.
    fn counts(&self) -> bool {
        OffsetDateTime::now_utc() - self.at() < Duration::days(DAYS)
    }

    fn went_to(&self, macs: &Macs, address: &str) -> bool {
        Self::hashed(macs, self.id, address)[..].ct_eq(&self.address[..]).into()
    }
}

// ------------------------------------------------------------------ the button of a mail

/// The app that a mail is about. A mail without one is about what a person has for the sign-in pages.
#[derive(Clone, Copy, Debug)]
pub struct App<'a> {
    pub project: Uuid,
    /// Its API address begins with it.
    pub label: &'a str,
    pub name: &'a str,
}

/// When a change was made and whom its button is for, as the transaction that makes it says ([`Since::of`]).
#[derive(Clone, Copy, Debug, Deserialize)]
pub struct Since {
    /// Its time, in microseconds.
    at: i64,
    /// The account or the person.
    id: Uuid,
    whole: bool,
}

/// The query of [`Since`] for the account `$2` of the project `$1`: for the person with all their accounts when the
/// mail goes to the address of that person. Nothing when nobody has confirmed the address: a stranger may read there.
static ACCOUNT_SINCE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT jsonb_build_object('at', {at}, 'id', {ACCOUNT_ID}, \
                                   'whole', coalesce(u.email_verified AND u.email = c.email, false)) \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND c.email_confirmed_at IS NOT NULL",
        at = micros("now()"),
    )
});

static PERSON_SINCE: LazyLock<String> = LazyLock::new(|| person_since("now()"));

/// The query of [`Since`] for the person `$1`, whose change was at `at` (SQL).
pub(super) fn person_since(at: &str) -> String {
    format!(
        "SELECT jsonb_build_object('at', {}, 'id', u.id, 'whole', true) FROM auth.users u \
          WHERE u.id = $1 AND u.email_verified",
        micros(at)
    )
}

/// The time `at` (SQL) in microseconds, exactly.
fn micros(at: &str) -> String {
    format!("(extract(epoch FROM {at}) * 1000000)::bigint")
}

impl Since {
    /// The query for a change to what `owner` has, which belongs into the transaction of that change.
    pub fn of(owner: Owner) -> (&'static str, Vec<Option<String>>) {
        match owner {
            Owner::Account { project, id } => (ACCOUNT_SINCE.as_str(), params![project, id]),
            Owner::Person(id) => (PERSON_SINCE.as_str(), params![id]),
        }
    }

    /// What it has found.
    pub fn read(found: Option<&StatementResult>) -> DbResult<Option<Self>> {
        Ok(found.map(rows::<Self>).transpose()?.and_then(|found| found.into_iter().next()))
    }
}

/// The button of a mail, with what stands before and after it.
#[derive(Debug)]
pub struct Button {
    pub before: String,
    pub text: &'static str,
    pub link: String,
    pub after: &'static str,
}

impl Button {
    /// Of a mail to `to` about a change to what somebody has at `app`, always with production's address. None when the
    /// change says so ([`Since`], [`About::of`]).
    pub fn of(
        state: &AppState,
        ctx: &Ctx,
        lang: Lang,
        app: Option<App<'_>>,
        about: impl Into<Option<About>>,
        since: Option<Since>,
        to: &str,
    ) -> Option<Self> {
        let Since { at, id, whole } = since?;
        let place = match app {
            Some(app) => environment_issuer(&state.config, app.label, None)?,
            None => ctx.tenant.sign_in_url.clone(),
        };
        let link = Link { about: about.into()?, whole, since: at, id, address: Link::hashed(&ctx.macs, id, to) };
        let workspace = ctx.tenant.workspace_name.as_str();
        let reach = reach(lang, whole, workspace, app.map_or(workspace, |app| app.name));
        let (before, after) = match lang {
            Lang::En => (
                format!("If that was not you, open this page and press the button there. {reach}"),
                "The link works once, for seven days. If you have several emails like this one, the oldest is enough. \
                 The page asks for no password and no code.",
            ),
            Lang::Id => (
                format!("Jika itu bukan Anda, buka halaman ini dan tekan tombol di sana. {reach}"),
                "Tautan ini berlaku sekali, selama tujuh hari. Jika Anda menerima beberapa email seperti ini, yang \
                 paling lama sudah cukup. Halaman itu tidak meminta kata sandi atau kode.",
            ),
        };
        let link = format!("{place}/not-me?t={}", link.seal(&ctx.macs, app.map(|app| app.project)));
        Some(Self { before, text: that_was_not_me(lang), link, after })
    }
}

/// What the button is called.
fn that_was_not_me(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "That was not me",
        Lang::Id => "Itu bukan saya",
    }
}

/// Which apps a press signs out of. The mail and the page say it before the click, in the same words: whoever presses
/// because of one app has to know first what it does to the others.
fn reach(lang: Lang, whole: bool, workspace: &str, app: &str) -> String {
    match (lang, whole) {
        (Lang::En, true) => {
            format!("This signs you out of every app of {workspace}, and your passwords stop working in all of them.")
        }
        (Lang::En, false) => format!("This signs you out of {app}, and your password stops working there."),
        (Lang::Id, true) => format!(
            "Anda akan dikeluarkan dari semua aplikasi {workspace}, dan kata sandi Anda tidak berlaku lagi di semuanya."
        ),
        (Lang::Id, false) => {
            format!("Anda akan dikeluarkan dari {app}, dan kata sandi Anda tidak berlaku lagi di sana.")
        }
    }
}

// ------------------------------------------------------------------ what a press ends

/// The time `param` of a link (SQL), to the microsecond.
fn moment(param: &str) -> String {
    format!("(timestamptz 'epoch' + {param}::bigint * interval '1 microsecond')")
}

/// The event `e` goes when its account has more than it keeps (SQL). A press stays for as long as it makes links over:
/// whoever has the account could write a hundred other events after it.
pub(super) fn event_goes() -> String {
    format!("NOT (e.kind = 'not_me' AND e.at > now() - interval '{DAYS} days')")
}

/// The login `i` of a provider goes: it came `since`.
fn login_goes(since: &str) -> String {
    format!("i.provider NOT IN ('email', 'password') AND i.created_at >= {since}")
}

/// The factor `f` goes: a passkey that came `since`; the recovery codes, all of them, when they were made or one was
/// used since, for whoever used one may have the others; and an app that somebody is just adding. Never an app that is
/// there.
fn factor_goes(since: &str) -> String {
    format!(
        "CASE f.kind \
              WHEN 'passkey' THEN f.created_at >= {since} \
              WHEN 'recovery_code' THEN f.updated_at >= {since} \
                   OR EXISTS (SELECT 1 FROM auth_private.recovery_codes rc \
                               WHERE rc.factor_id = f.id AND rc.used_at >= {since}) \
              ELSE f.verified_at IS NULL END"
    )
}

/// What a press finds while it holds the rows of the user and of their accounts.
#[derive(Debug, Deserialize)]
struct Found {
    /// The person, or whoever holds an account that has none.
    user: Uuid,
    address: Option<String>,
    /// It is for the person with all their accounts.
    whole: bool,
    /// Everything of the user goes: it is for the person, or this account is all that the user holds.
    every: bool,
    fresh: bool,
    used: bool,
    accounts: Vec<Account>,
    /// The person has a password, and it goes.
    password: bool,
    /// They have one that stays, because this is for one account of theirs alone. It opens that one too.
    persons: bool,
    /// What came since the change.
    ways: Vec<Gone>,
    /// Logins of providers and passkeys that open the account afterwards.
    logins: i64,
    passkeys: i64,
    /// An authenticator app still asks.
    app: bool,
}

/// An account that a press is for.
#[derive(Debug, Deserialize)]
struct Account {
    project: Uuid,
    /// A password that opens it goes.
    password: bool,
}

/// A login, a passkey or recovery codes that go.
#[derive(Debug, Deserialize)]
struct Gone {
    /// None: the person's.
    project: Option<Uuid>,
    /// The provider, `passkey` or `recovery_code`.
    kind: String,
}

/// The query of [`Found`]: `$1` the project and `$2` the account, or no project and the person; `$3` [`Link::whole`],
/// `$4` [`Link::since`].
///
/// A link is over when one from the same time or an earlier one was used after that: that press took what this one
/// would. One for the person looks at the person's presses, one for an account at the account's. So a press for the
/// account alone leaves a later link for the person as it is; only the very same link is over with it.
fn found_sql(person: bool) -> String {
    let since = moment("$4");
    let (from, whole, address) = if person {
        ("auth.users u WHERE $1::uuid IS NULL AND u.id = $2::uuid AND u.email IS NOT NULL", "$3::boolean", "u.email")
    } else {
        (
            "auth.consents c JOIN auth.users u ON u.id = c.user_id \
              WHERE c.project_id = $1::uuid AND coalesce(c.subject, c.user_id) = $2::uuid AND c.deleted_at IS NULL",
            "coalesce($3::boolean AND u.email_verified AND u.email = c.email, false)",
            "c.email",
        )
    };
    let theirs = |t: &str| format!("{t}.user_id = w.id AND (w.every OR {t}.project_id = $1::uuid)");
    let opens =
        |t: &str| format!("{t}.user_id = w.id AND (w.every OR {t}.project_id = $1::uuid OR {t}.project_id IS NULL)");
    let changed = "(e.data ->> 'changed_at')::timestamptz";
    format!(
        "SELECT jsonb_build_object( \
           'user', w.id, 'address', w.address, 'whole', w.whole, 'every', w.every, \
           'fresh', {since} > now() - interval '{DAYS} days', \
           'used', EXISTS (SELECT 1 FROM auth_private.account_events e \
                            WHERE e.user_id = w.id AND e.kind = 'not_me' \
                              AND ((CASE WHEN w.whole THEN e.project_id IS NULL ELSE e.project_id = $1::uuid END \
                                    AND e.at >= {since} AND {changed} <= {since}) \
                                   OR (e.project_id = $1::uuid AND {changed} = {since}))), \
           'accounts', coalesce((SELECT jsonb_agg(jsonb_build_object( \
                                            'project', a.project_id, \
                                            'password', w.password OR EXISTS ( \
                                                SELECT 1 FROM auth_private.project_passwords pp \
                                                 WHERE pp.project_id = a.project_id AND pp.user_id = w.id))) \
                                   FROM auth.consents a WHERE {accounts} AND a.deleted_at IS NULL), '[]'::jsonb), \
           'password', w.password, 'persons', w.persons, \
           'ways', coalesce((SELECT jsonb_agg(jsonb_build_object('project', x.project, 'kind', x.kind)) \
                               FROM (SELECT i.project_id AS project, i.provider AS kind FROM auth.identities i \
                                      WHERE {logins} AND {login_goes} \
                                     UNION ALL \
                                     SELECT f.project_id, f.kind FROM auth_private.factors f \
                                      WHERE {factors} AND f.verified_at IS NOT NULL AND {factor_goes}) x), \
                            '[]'::jsonb), \
           'logins', (SELECT count(*) FROM auth.identities i \
                       WHERE {logins_open} AND i.provider NOT IN ('email', 'password') \
                         AND ({logins} AND {login_goes}) IS NOT TRUE), \
           'passkeys', (SELECT count(*) FROM auth_private.factors f \
                         WHERE {factors_open} AND f.kind = 'passkey' AND ({factors} AND {factor_goes}) IS NOT TRUE), \
           'app', EXISTS (SELECT 1 FROM auth_private.factors f \
                           WHERE {factors} AND f.verified_at IS NOT NULL \
                             AND f.kind NOT IN ('passkey', 'recovery_code'))) \
           FROM (SELECT n.*, n.every AND n.has_password AS password, NOT n.every AND n.has_password AS persons \
                   FROM (SELECT u.id, {address} AS address, {whole} AS whole, {whole} OR u.email IS NULL AS every, \
                                EXISTS (SELECT 1 FROM auth_private.passwords p WHERE p.user_id = u.id) \
                                    AS has_password \
                           FROM {from} AND {PERSON_STATUS} <> 'deleted') n) w",
        accounts = theirs("a"),
        logins = theirs("i"),
        logins_open = opens("i"),
        login_goes = login_goes(&since),
        factors = theirs("f"),
        factors_open = opens("f"),
        factor_goes = factor_goes(&since),
    )
}

/// Opens a transaction that holds the user and their accounts, and looks. An account stays the same one when its user
/// becomes another, so once it is held its user is held again: the person whom it has joined meanwhile.
async fn find(conn: &mut Conn, project: Option<Uuid>, link: &Link) -> DbResult<Option<Found>> {
    let mut asks = Writes::default();
    asks.add("BEGIN", Vec::new());
    if let Some(project) = project {
        let account = format!("auth.consents c WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2");
        let user = format!("SELECT 1 FROM auth.users WHERE id = (SELECT c.user_id FROM {account}) FOR NO KEY UPDATE");
        asks.add(user.clone(), params![project, link.id]);
        asks.add(format!("SELECT 1 FROM {account} FOR NO KEY UPDATE"), params![project, link.id]);
        asks.add(user, params![project, link.id]);
        if link.whole {
            let all = format!("SELECT 1 FROM auth.consents o WHERE o.user_id = (SELECT c.user_id FROM {account})");
            asks.add(format!("{all} ORDER BY o.project_id FOR NO KEY UPDATE"), params![project, link.id]);
        }
    } else {
        asks.add(USER_HELD, params![link.id]);
        let all = "SELECT 1 FROM auth.consents WHERE user_id = $1 ORDER BY project_id FOR NO KEY UPDATE";
        asks.add(all, params![link.id]);
    }
    asks.add(found_sql(project.is_none()), params![project, link.id, link.whole, link.since]);
    let written = asks.run(conn).await?;
    let found = written.results.last().map(rows::<Found>).transpose()?;
    Ok(found.and_then(|found| found.into_iter().next()))
}

/// The mailed codes and links to the address `$1` are over. A change of address on the sign-in pages waits for one at
/// the new address, and for the session that has asked for it.
const CODES_END: &str = "UPDATE auth_private.codes SET consumed_at = now() WHERE email = $1 AND consumed_at IS NULL";

/// [`CODES_END`] for the app `$2` alone: whoever proves the address on the sign-in pages need not be whose account this
/// is.
static APP_CODES_END: LazyLock<String> = LazyLock::new(|| {
    format!("{CODES_END} AND CASE WHEN flow LIKE 'gotrue|%' THEN substr(flow, 8)::jsonb ->> 'c' = $2::text END")
});

/// Adds the events `$2` of the user `$1`. Of each account, and of the person, the newest stay, as with every event
/// ([`super::store::add_event`]).
static EVENTS_ADDED: LazyLock<String> = LazyLock::new(|| {
    format!(
        "WITH ev AS (INSERT INTO auth_private.account_events (id, project_id, user_id, kind, data) \
                     SELECT gen_random_uuid(), n.project_id, $1::uuid, n.kind, n.data \
                       FROM jsonb_to_recordset($2::jsonb) AS n (project_id uuid, kind text, data jsonb) \
                     RETURNING project_id) \
         DELETE FROM auth_private.account_events e \
          USING (SELECT project_id, count(*) AS added FROM ev GROUP BY project_id) a \
          WHERE e.user_id = $1::uuid AND e.project_id IS NOT DISTINCT FROM a.project_id AND {goes} \
            AND e.id IN (SELECT x.id FROM auth_private.account_events x \
                          WHERE x.user_id = $1::uuid AND x.project_id IS NOT DISTINCT FROM a.project_id \
                          ORDER BY x.at DESC OFFSET greatest({EVENTS_KEPT} - a.added, 0))",
        goes = event_goes()
    )
});

impl Found {
    /// The link opens the account that it was made for, and no press has done yet what it would.
    fn counts(&self, macs: &Macs, link: &Link) -> bool {
        let theirs = self.address.as_deref().is_some_and(|address| link.went_to(macs, address));
        theirs && self.fresh && !self.used
    }

    /// What goes, and what is written down of it. `api` is the project at whose address the button was pressed.
    fn ends(&self, link: &Link, api: Option<&ApiProject>) -> Writes {
        let project = api.map(|api| api.project_id).filter(|_| !self.every);
        let theirs = |t: &str| format!("{t}.user_id = $1 AND ($2::uuid IS NULL OR {t}.project_id = $2)");
        let of = || params![self.user, project];
        let since_then = || params![self.user, project, link.since];
        let since = moment("$3");
        let mut writes = Writes::default();
        writes.add("DELETE FROM auth_private.passwords WHERE user_id = $1 AND $2::uuid IS NULL", of());
        writes.add(format!("DELETE FROM auth_private.project_passwords p WHERE {}", theirs("p")), of());
        let logins = format!("i.provider = 'password' OR ({})", login_goes(&since));
        writes.add(format!("DELETE FROM auth.identities i WHERE {} AND ({logins})", theirs("i")), since_then());
        writes.add(
            format!("DELETE FROM auth_private.factors f WHERE {} AND {}", theirs("f"), factor_goes(&since)),
            since_then(),
        );
        match api.filter(|_| !self.whole) {
            Some(api) => writes.add(APP_CODES_END.as_str(), params![self.address, api.project_ref]),
            None => writes.add(CODES_END, params![self.address]),
        };
        writes.add(format!("DELETE FROM auth_private.challenges w WHERE {}", theirs("w")), of());
        let known = "DELETE FROM auth_private.devices WHERE user_id = $1 AND $2::uuid IS NULL AND first_seen_at >=";
        writes.add(format!("{known} {since}"), since_then());
        match project {
            Some(project) => writes.end_account(self.user, project),
            None => writes.ends(sessions_sql("user_id = $1"), params![self.user]),
        }
        writes.add(EVENTS_ADDED.as_str(), params![self.user, self.events(link, api)]);
        writes.add(
            "INSERT INTO auth_private.outbox (id, type, project_id, user_id, payload) \
             VALUES (uuidv7(), 'auth.not_me', $1::uuid, $2::uuid, $3::jsonb)",
            params![api.map(|api| api.project_id).filter(|_| !self.whole), self.user, self.audit(link)],
        );
        writes
    }

    /// The events of every account that it was for: what went, that the user has said it and of which time, and for the
    /// one that the mail was about also what that was. A person has one of their own, which no project reads.
    fn events(&self, link: &Link, api: Option<&ApiProject>) -> Value {
        let not_me = |project: Option<Uuid>, about: bool| {
            let mut data = json!({ "by": "user", "changed_at": link.written() });
            if about {
                data["about"] = link.about.as_str().into();
            }
            json!({ "project_id": project, "kind": "not_me", "data": data })
        };
        let mut events = Vec::new();
        for Account { project, password } in &self.accounts {
            if *password {
                events.push(json!({ "project_id": project, "kind": "password_ended", "data": { "by": "user" } }));
            }
            // What the holder of an account has besides is that account's.
            let its = |way: &&Gone| way.project == Some(*project) || (way.project.is_none() && !self.whole);
            for Gone { kind, .. } in self.ways.iter().filter(its) {
                let data = json!({ "by": "user", "way": kind });
                events.push(json!({ "project_id": project, "kind": "way_removed", "data": data }));
            }
            events.push(not_me(Some(*project), api.is_some_and(|api| api.project_id == *project)));
        }
        if self.whole {
            events.push(not_me(None, true));
        }
        events.into()
    }

    /// The entry of the audit log, about the person, or about the account alone ([`super::gotrue::admin::audit`]).
    fn audit(&self, link: &Link) -> Value {
        const CODES: &str = "recovery_code";
        let mut ways: Vec<&str> = self.ways.iter().map(|way| way.kind.as_str()).filter(|kind| *kind != CODES).collect();
        ways.sort_unstable();
        ways.dedup();
        json!({ "audit": {
            "account": if self.whole { self.user } else { link.id },
            "about": link.about.as_str(),
            "changed_at": link.written(),
            "password": self.password || self.accounts.iter().any(|account| account.password),
            "ways": ways,
            "recovery_codes": self.ways.iter().any(|way| way.kind == CODES),
            "second_step": self.app,
        } })
    }
}

/// Presses the button. `None`: the link is over, and nothing was changed.
async fn press_once(conn: &mut Conn, ctx: &Ctx, link: &Link) -> DbResult<Option<(Found, Ended)>> {
    let api = ctx.api.as_ref().map(|api| &*api.project);
    let found = find(conn, api.map(|api| api.project_id), link).await?;
    let Some(found) = found.filter(|found| found.counts(&ctx.macs, link)) else {
        conn.rollback().await?;
        return Ok(None);
    };
    let ended = found.ends(link, api).commit(conn).await?.ended;
    Ok(Some((found, ended)))
}

// ------------------------------------------------------------------ the page

/// `GET /auth/v1/not-me?t=…` and `GET /not-me?t=…`: asks. Mail scanners open links, so it changes nothing, and it reads
/// nothing in the Workspace DB.
pub async fn page(State(state): State<AppState>, ctx: Ctx, RawQuery(raw): RawQuery) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let client = match app(&state, &ctx).await {
        Ok(client) => client,
        Err(err) => return failure_page(&ctx, ctx.lang(None), err),
    };
    let t = raw.and_then(|raw| pairs(raw.as_bytes())).and_then(|mut query| query.remove("t")).unwrap_or_default();
    match opened(&state, &ctx, client.as_deref(), &t) {
        Ok(link) => ask(&ctx, client.as_deref(), &link, &t),
        Err(no) => no,
    }
}

/// `POST` to the same address: presses the button.
pub async fn press(State(state): State<AppState>, ctx: Ctx, raw_body: Bytes) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let lang = ctx.lang(None);
    let Some(mut form) = web::form(&ctx.headers, &raw_body) else {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadRequest);
    };
    let client = match app(&state, &ctx).await {
        Ok(client) => client,
        Err(err) => return failure_page(&ctx, lang, err),
    };
    let client = client.as_deref();
    if !web::same_origin(&ctx) {
        return say(&ctx, client, StatusCode::FORBIDDEN, from_the_mail(lang));
    }
    let link = match opened(&state, &ctx, client, &form.remove("t").unwrap_or_default()) {
        Ok(link) => link,
        Err(no) => return no,
    };
    match pressed(&state, &ctx, &link).await {
        Ok(Some(found)) => done(&ctx, client, &found),
        Ok(None) => say(&ctx, client, StatusCode::BAD_REQUEST, &over(lang, name(&ctx, client))),
        Err(err) => failure_page(&ctx, lang, err),
    }
}

/// [`press_once`], and once more when Postgres ended the transaction because it and another waited for each other. What
/// ended is told once the connection is given back.
async fn pressed(state: &AppState, ctx: &Ctx, link: &Link) -> AppResult<Option<Found>> {
    let workspace = ctx.tenant.workspace_id;
    let mut conn = connect(state, workspace).await?;
    let pressed = match press_once(&mut conn, ctx, link).await {
        Err(err) if err.sqlstate() == Some(DEADLOCK_DETECTED) => {
            conn.rollback().await?;
            press_once(&mut conn, ctx, link).await?
        }
        pressed => pressed?,
    };
    drop(conn);
    let Some((found, ended)) = pressed else { return Ok(None) };
    relay::relay_soon(state, workspace);
    ended.tell(state, workspace).await;
    Ok(Some(found))
}

/// The app at whose address this is; none on the sign-in pages.
async fn app(state: &AppState, ctx: &Ctx) -> AppResult<Option<Arc<Client>>> {
    match &ctx.api {
        Some(api) => web::client_of(state, ctx, &api.project.project_ref).await,
        None => Ok(None),
    }
}

/// What the page calls the app, or on the sign-in pages the workspace.
fn name<'a>(ctx: &'a Ctx, client: Option<&'a Client>) -> &'a str {
    client.map_or(ctx.tenant.workspace_name.as_str(), |client| client.branding.app_name.as_str())
}

/// The link of `t`, when it was made here and is young enough. One that we have not made is counted like a wrong secret
/// at `/token`. A preview has none.
fn opened(state: &AppState, ctx: &Ctx, client: Option<&Client>, t: &str) -> Result<Link, Response> {
    let lang = ctx.lang(None);
    if state.enduser.limits.token_blocked(ctx.ip) {
        limit_tripped(state, ctx.tenant.workspace_id, "token_failures");
        return Err(message_page(ctx, client, lang, StatusCode::TOO_MANY_REQUESTS, T::TooMany));
    }
    let project = ctx.api.as_ref().map(|api| api.project.project_id);
    let link = Link::open(&ctx.macs, project, t);
    if link.is_none() {
        state.enduser.limits.token_failed(ctx.ip);
    }
    link.filter(|link| link.counts() && ctx.preview().is_none())
        .ok_or_else(|| say(ctx, client, StatusCode::BAD_REQUEST, &over(lang, name(ctx, client))))
}

/// The page with the button. Without a cookie its `Origin` says that the form is ours ([`web::same_origin`]).
fn ask(ctx: &Ctx, client: Option<&Client>, link: &Link, t: &str) -> Response {
    let (lang, name) = (ctx.lang(None), name(ctx, client));
    let mut page = ctx.page(lang);
    page.same_origin_referrer();
    page.h1(title(lang)).p(&link.about.happened(lang, name, &device::utc_minute(link.at())));
    page.p(&reach(lang, link.whole, &ctx.tenant.workspace_name, name));
    let (goes, items, stays) = beside(lang);
    page.p(goes).raw("<ul>");
    for item in items {
        page.raw(&format!("<li>{}</li>", esc(item)));
    }
    page.raw("</ul>").p(stays).p(&app_stays(lang, name));
    let path = if ctx.api.is_some() { "/auth/v1/not-me" } else { "/not-me" };
    page.form(path, "", &[("t", t)]).button(that_was_not_me(lang), None, false).end_form();
    let mut answer = html(StatusCode::OK, page.render(title(lang), &ctx.brand(client)));
    answer.headers_mut().insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    answer
}

/// The page after the press.
fn done(ctx: &Ctx, client: Option<&Client>, found: &Found) -> Response {
    let (lang, name) = (ctx.lang(None), name(ctx, client));
    let mut page = ctx.page(lang);
    let title = match lang {
        Lang::En => "Everybody is signed out",
        Lang::Id => "Semua sudah dikeluarkan",
    };
    let forgot = page.t(T::Forgot);
    page.h1(title).p(&is_done(lang, found.whole, &ctx.tenant.workspace_name, name)).p(&come_back(lang, forgot));
    if found.persons {
        page.p(&persons_password(lang, &ctx.tenant.workspace_name));
    }
    if let Some(text) = still_open(lang, found.logins, found.passkeys) {
        page.p(&text);
    }
    if found.app {
        page.p(&app_stays(lang, name));
    }
    if ctx.api.is_some() {
        return html(StatusCode::OK, page.render(title, &ctx.brand(client)));
    }
    page.link_button("/account", page.t(T::SignIn), false);
    // The session of its cookie has ended.
    with_cookies(html(StatusCode::OK, page.render(title, &ctx.brand(client))), &[flow::clear_sso_cookie()])
}

/// A page that has changed nothing and says why.
fn say(ctx: &Ctx, client: Option<&Client>, status: StatusCode, text: &str) -> Response {
    let title = title(ctx.lang(None));
    let mut page = ctx.page(ctx.lang(None));
    page.h1(title).error(Some(text));
    html(status, page.render(title, &ctx.brand(client)))
}

fn title(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Was that not you?",
        Lang::Id => "Bukan Anda?",
    }
}

/// What goes besides the sessions and passwords, and what stays.
fn beside(lang: Lang) -> (&'static str, [&'static str; 3], &'static str) {
    match lang {
        Lang::En => (
            "This goes too:",
            [
                "logins and passkeys that were added since then",
                "your recovery codes, if any were made or used since then",
                "codes and links in our other emails, and a change of your email address that still waits",
            ],
            "Older logins and passkeys stay, and so does your data.",
        ),
        Lang::Id => (
            "Yang juga dihapus:",
            [
                "login dan passkey yang ditambahkan sejak saat itu",
                "kode pemulihan Anda, jika ada yang dibuat atau dipakai sejak saat itu",
                "kode dan tautan di email kami yang lain, dan penggantian alamat email yang masih menunggu",
            ],
            "Login dan passkey yang lebih lama tetap ada, begitu juga data Anda.",
        ),
    }
}

/// Said before the press, and after it when there is one. Whoever was locked out by an app of somebody else has to know
/// that the button leaves it, and who takes it off.
fn app_stays(lang: Lang, support: &str) -> String {
    match lang {
        Lang::En => format!(
            "An authenticator app stays, also one that somebody else has added. If you are asked for a code and have \
             no such app, the support of {support} can take it off."
        ),
        Lang::Id => format!(
            "Aplikasi autentikator tetap ada, juga yang ditambahkan orang lain. Jika Anda dimintai kode dan tidak \
             punya aplikasi itu, dukungan {support} bisa menghapusnya."
        ),
    }
}

/// What has ended. The server of an app may check an access token by itself, and that one is good until it expires.
fn is_done(lang: Lang, whole: bool, workspace: &str, app: &str) -> String {
    match (lang, whole) {
        (Lang::En, true) => format!(
            "Your account is signed out of every app of {workspace}, and your passwords no longer work. An app may \
             take up to ten minutes to notice."
        ),
        (Lang::En, false) => format!(
            "Your account is signed out of {app}, and your password no longer works there. The app may take up to ten \
             minutes to notice."
        ),
        (Lang::Id, true) => format!(
            "Akun Anda sudah dikeluarkan dari semua aplikasi {workspace}, dan kata sandi Anda tidak berlaku lagi. \
             Sebuah aplikasi bisa butuh sampai sepuluh menit untuk mengetahuinya."
        ),
        (Lang::Id, false) => format!(
            "Akun Anda sudah dikeluarkan dari {app}, dan kata sandi Anda tidak berlaku lagi di sana. Aplikasi itu bisa \
             butuh sampai sepuluh menit untuk mengetahuinya."
        ),
    }
}

/// `forgot` is the link on the sign-in page, in the words that it has there.
fn come_back(lang: Lang, forgot: &str) -> String {
    match lang {
        Lang::En => {
            format!("To come back, sign in with a code by email, or choose \"{forgot}\" and set a new password.")
        }
        Lang::Id => {
            format!("Untuk masuk lagi, gunakan kode lewat email, atau pilih \"{forgot}\" dan buat kata sandi baru.")
        }
    }
}

/// After a press for one account alone, whose person has a password of their own: that opens the account where it has
/// none, so "your password no longer works there" would not be all of it.
fn persons_password(lang: Lang, workspace: &str) -> String {
    match lang {
        Lang::En => format!(
            "The password of your {workspace} account opens it too, and still works. If somebody else may know that \
             one, set a new one."
        ),
        Lang::Id => format!(
            "Kata sandi akun {workspace} Anda juga bisa membukanya, dan masih berlaku. Jika mungkin ada orang lain \
             yang tahu, buat yang baru."
        ),
    }
}

/// What is older than the change and opens the account as before: the owner looks at it once they are in.
fn still_open(lang: Lang, logins: i64, passkeys: i64) -> Option<String> {
    let some = |n: i64, one: &str, more: &str| (n > 0).then(|| format!("{n} {}", if n == 1 { one } else { more }));
    let left: Vec<String> = match lang {
        Lang::En => [some(logins, "login", "logins"), some(passkeys, "passkey", "passkeys")],
        Lang::Id => [some(logins, "login", "login"), some(passkeys, "passkey", "passkey")],
    }
    .into_iter()
    .flatten()
    .collect();
    if left.is_empty() {
        return None;
    }
    let left = left.join(", ");
    Some(match lang {
        Lang::En => format!(
            "From before, these still open your account: {left}. Look at them once you are signed in, and remove what \
             you do not know."
        ),
        Lang::Id => format!(
            "Yang lama dan masih membuka akun Anda: {left}. Periksa setelah Anda masuk, dan hapus yang tidak Anda \
             kenal."
        ),
    })
}

/// One text for a link that is over, one that was never ours, and one whose account is gone.
fn over(lang: Lang, support: &str) -> String {
    match lang {
        Lang::En => format!(
            "This link has been used, or it is older than seven days. Nothing was changed now. If you need help, ask \
             the support of {support}."
        ),
        Lang::Id => format!(
            "Tautan ini sudah dipakai, atau lebih dari tujuh hari. Tidak ada yang diubah sekarang. Jika Anda butuh \
             bantuan, hubungi dukungan {support}."
        ),
    }
}

fn from_the_mail(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "Nothing was changed. Open the link in the email again, and press the button on that page.",
        Lang::Id => "Tidak ada yang diubah. Buka lagi tautan di email, lalu tekan tombol di halaman itu.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(about: About, whole: bool) -> Link {
        Link { about, whole, since: 1_798_243_201_123_456, id: Uuid::from_u128(7), address: [9; 16] }
    }

    #[test]
    fn a_link_opens_in_its_place_only() {
        let (macs, other) = (Macs::new([1; 32], Uuid::from_u128(1)), Macs::new([1; 32], Uuid::from_u128(2)));
        let (here, there) = (Some(Uuid::from_u128(3)), Some(Uuid::from_u128(4)));
        for about in About::ALL {
            for whole in [true, false] {
                let made = link(about, whole);
                for (place, others) in [(here, [there, None]), (None, [here, there])] {
                    let t = made.seal(&macs, place);
                    assert_eq!(t.len(), 76);
                    assert_eq!(Link::open(&macs, place, &t), Some(made));
                    assert_eq!(others.map(|place| Link::open(&macs, place, &t)), [None, None]);
                    assert_eq!(Link::open(&other, place, &t), None, "another workspace");
                }
            }
        }
    }

    #[test]
    fn a_changed_link_does_not_open() {
        let macs = Macs::new([1; 32], Uuid::from_u128(1));
        let t = link(About::PasskeyAdded, true).seal(&macs, None);
        let bytes = BASE64URL_NOPAD.decode(t.as_bytes()).unwrap();
        for at in 0..bytes.len() {
            for bit in 0..8 {
                let mut changed = bytes.clone();
                changed[at] ^= 1 << bit;
                assert_eq!(Link::open(&macs, None, &BASE64URL_NOPAD.encode(&changed)), None, "byte {at}, bit {bit}");
            }
        }
        for cut in 0..t.len() {
            assert_eq!(Link::open(&macs, None, &t[..cut]), None, "{cut} characters");
        }
        for more in ["A", "AAAA", "=", " ", "\n"] {
            assert_eq!(Link::open(&macs, None, &format!("{t}{more}")), None, "{more:?} behind it");
        }
    }

    #[test]
    fn a_link_is_for_an_address_and_a_time() {
        let macs = Macs::new([1; 32], Uuid::from_u128(1));
        let id = Uuid::from_u128(7);
        let made = Link { address: Link::hashed(&macs, id, "ana@example.test"), ..link(About::WrongCodes, false) };
        assert!(made.went_to(&macs, " Ana@Example.test"));
        assert!(!made.went_to(&macs, "eva@example.test"));
        assert!(!Link { id: Uuid::from_u128(8), ..made }.went_to(&macs, "ana@example.test"), "of another account");
        assert_eq!(made.written(), "2026-12-26T00:00:01.123456Z");
        let ago = |age: Duration| {
            let since = OffsetDateTime::now_utc() - age;
            Link { since: i64::try_from(since.unix_timestamp_nanos() / 1000).unwrap(), ..made }
        };
        assert!(ago(Duration::ZERO).counts() && ago(Duration::days(DAYS) - Duration::MINUTE).counts());
        assert!(!ago(Duration::days(DAYS) + Duration::MINUTE).counts());
        assert!(!Link { since: i64::MIN, ..made }.counts(), "no time at all");
    }

    #[test]
    fn what_is_left_is_counted_in_words() {
        let en = |logins, passkeys| still_open(Lang::En, logins, passkeys).unwrap_or_default();
        assert_eq!(en(0, 0), "");
        assert!(en(1, 0).contains("open your account: 1 login. "));
        assert!(en(2, 1).contains("open your account: 2 logins, 1 passkey. "));
        assert!(still_open(Lang::Id, 0, 2).unwrap().contains("akun Anda: 2 passkey. "));
    }

    #[test]
    fn every_kind_of_change_has_words_and_a_name() {
        let mut names: Vec<&str> = About::ALL.iter().map(|about| about.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), About::ALL.len());
        for (place, about) in About::ALL.into_iter().enumerate() {
            assert_eq!(about as usize, place, "a link says the place of {}", about.as_str());
            for lang in [Lang::En, Lang::Id] {
                let text = about.happened(lang, "Kopi", "2026-12-26 00:00 UTC");
                assert!(
                    text.contains("Kopi") && text.contains("2026-12-26 00:00 UTC") && text.ends_with('.'),
                    "{text}"
                );
            }
        }
    }
}
