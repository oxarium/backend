//! The second step (auth.md "Phase B: the second step"): the factors of an account or a person, the codes that pass
//! them, and how often somebody may guess.
//!
//! Every call that changes something is one transaction of two round trips ([`settle`]). The first locks the owner and
//! reads all of their second step at once ([`look`]), the caller decides, and the second writes and commits. So of two
//! requests with the same code one is the first, and no burst of guesses gets past the limit.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::LazyLock;

use data_encoding::HEXLOWER;
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::connect;
use super::ended::{Ended, ended_row, held_sql, sessions_sql};
use super::limits::{
    self, ADDRESS_FAILURES, CODE_ATTEMPTS, FAILURE_WINDOW_MIN, STEP_FAILURES, STEP_FAILURES_DAY, USER_FAILURES,
};
use super::not_me::Since;
use super::passkeys::answered_sql;
use super::store::{Attempt, NewRefresh, OPENING_ANSWER, PERSON_STATUS, REFRESH_DAYS, add_event};
use super::users::{ACCOUNT_ID, consented, may_act};
use super::webauthn::Added;
use crate::crypto::{self, Aad, Keyring};
use crate::db::pgwire::{DEADLOCK_DETECTED, StatementResult};
use crate::domain::EnvironmentKind;
use crate::error::{AppError, AppResult};
use crate::params;
use crate::state::AppState;
use crate::totp::{self, SECRET_LEN};
use crate::wsdb::{Conn, DbError, DbResult, affected, epoch, rows, statement};

/// Factors that one account or person may have, verified or not.
pub const MAX_FACTORS: usize = 10;
/// Passkeys that one account or person may have for one name.
pub const MAX_PASSKEYS: usize = 10;
/// Characters of a factor's name, and of the issuer that an app gives.
pub const MAX_NAME: usize = 120;
/// Recovery codes of one set.
pub const RECOVERY_CODES: usize = 10;
/// Seconds for which a challenge can be answered.
pub const CHALLENGE_S: i64 = 300;
/// Seconds for which a ticket can be answered.
const TICKET_S: i64 = 600;
/// Challenges of one session at a time, and tickets of one person; the oldest goes.
const CHALLENGES: i64 = 10;
/// Minutes after which the next enrolment removes a factor that nobody verified.
const ENROLMENT_MIN: i64 = 5;
/// How old "a recent proof" may be, in seconds (auth.md "The project's settings").
const RECENT_S: f64 = 600.0;
/// Characters of the issuer in the address of a QR code, so that it fits with any name and any email address.
const QR_ISSUER: usize = 60;
/// Mails of one kind about one second step in a day: where addresses are not confirmed, anybody can cause them for any
/// address.
const MAILS_DAY: usize = 3;

/// SQL with its parameters, to run in one round trip with others.
pub type Part = (Cow<'static, str>, Vec<Option<String>>);

fn part(sql: impl Into<Cow<'static, str>>, params: Vec<Option<String>>) -> Part {
    (sql.into(), params)
}

/// Runs `parts` in one round trip.
async fn run(conn: &mut Conn, parts: Vec<Part>) -> DbResult<Vec<StatementResult>> {
    let (texts, params): (Vec<Cow<'static, str>>, Vec<Vec<Option<String>>>) = parts.into_iter().unzip();
    let statements: Vec<_> = texts.iter().zip(params).map(|(sql, params)| statement(sql, params)).collect();
    conn.run(&statements).await
}

// ------------------------------------------------------------------ whose, and who asks

/// Whose second step it is. It guards the place where it was set (docs/auth-parity.md rule 9), so an account's and
/// its person's are two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// The account `id` (the `sub` of its tokens) of `project`.
    Account { project: Uuid, id: Uuid },
    /// The person, by their own id.
    Person(Uuid),
}

impl Owner {
    /// The project, none for a person, and the id: `$1` and `$2` of the statements here.
    fn ids(self) -> (Option<Uuid>, Uuid) {
        match self {
            Self::Account { project, id } => (Some(project), id),
            Self::Person(id) => (None, id),
        }
    }

    /// The rows that a change of the second step holds: the user first, as joining and leaving do, then the account,
    /// which stays the same one when its user becomes another.
    fn locks(self) -> Vec<Part> {
        let (project, id) = self.ids();
        match self {
            Self::Account { .. } => vec![
                part(USER_LOCK.as_str(), params![project, id]),
                part(
                    format!(
                        "SELECT 1 FROM auth.consents c WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 FOR NO KEY UPDATE"
                    ),
                    params![project, id],
                ),
            ],
            Self::Person(_) => {
                vec![part("SELECT 1 FROM auth.users WHERE id = $1 FOR NO KEY UPDATE", params![id])]
            }
        }
    }

    /// `attempts.key` of the wrong codes, in hex: the plain ids, which SQL can put together as well ([`forgive_sql`]).
    fn key(self, preview: bool) -> String {
        let (project, id) = self.ids();
        let project = project.map(|project| project.simple().to_string()).unwrap_or_default();
        format!("{project}{}{}", id.simple(), if preview { "01" } else { "" })
    }
}

static USER_LOCK: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT 1 FROM auth.users WHERE id = (SELECT c.user_id FROM auth.consents c \
                                               WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2) FOR NO KEY UPDATE"
    )
});

/// Who asks, and for whose second step.
#[derive(Clone, Copy, Debug)]
pub struct Ask {
    pub owner: Owner,
    /// The session that asks; none on the pages before there is one.
    pub session: Option<Uuid>,
    /// The preview environment whose address was called. Its code holds what its visitors send there: a code that it
    /// tries uses up a time step and changes nothing else of production's, and its wrong ones count apart, so that it
    /// locks nobody out.
    pub preview: Option<Uuid>,
    /// Where the call comes from, as the limits count it ([`limits::address_key`]).
    pub address: IpAddr,
    pub answers: Option<Answers>,
}

/// What a code answers. After five wrong ones it is over.
#[derive(Clone, Copy, Debug)]
pub enum Answers {
    /// The challenge of a project's API, and the factor it is for.
    Challenge(Uuid, Uuid),
    /// The ticket of somebody who has passed the first step on the pages: a row of `challenges`, kind `second_step`.
    Ticket(Uuid),
    /// The question that a new passkey answers. Its row, of the kind `webauthn`, is there once it was answered.
    Question(Uuid),
    /// A field for this account in a form of `/account`, of the person whose it is. Also when they have withdrawn their
    /// consent: the account, its address and its second step are there when they come back.
    Form,
}

impl Ask {
    /// An admin asks, who has no session here and types no code.
    pub fn of_an_admin(owner: Owner) -> Self {
        Self { owner, session: None, preview: None, address: Ipv4Addr::UNSPECIFIED.into(), answers: None }
    }

    /// The kind of environment whose tokens the call is about.
    fn env(&self) -> &'static str {
        let kind = if self.preview.is_some() { EnvironmentKind::Preview } else { EnvironmentKind::Production };
        kind.as_str()
    }

    fn owner_key(&self) -> String {
        self.owner.key(self.preview.is_some())
    }

    fn address_key(&self) -> String {
        let label = if self.preview.is_some() { "mfa_address_preview" } else { "mfa_address" };
        limits::failure_key(label, &limits::address_bytes(self.address))
    }

    /// `challenges.data` of a challenge for `factor`: it is good for this factor in this session at this address.
    fn challenge_data(&self, factor: Uuid) -> Value {
        json!({ "factor": factor, "session": self.session, "preview": self.preview })
    }

    /// The row that the code answers, and the data that it must have where a client says which row it is. That of a
    /// ticket comes from a page's own seal, that of a question from its MAC.
    fn answered(&self) -> (Option<Uuid>, Option<Value>) {
        match self.answers {
            Some(Answers::Challenge(id, factor)) => (Some(id), Some(self.challenge_data(factor))),
            Some(Answers::Ticket(id) | Answers::Question(id)) => (Some(id), None),
            Some(Answers::Form) | None => (None, None),
        }
    }
}

// ------------------------------------------------------------------ what there is

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Totp,
    RecoveryCode,
    Passkey,
    Phone,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
            Self::Passkey => "passkey",
            Self::Phone => "phone",
        }
    }

    /// Its name in the `amr` claim (GoTrue's).
    pub fn method(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::RecoveryCode => "mfa/recovery_code",
            Self::Passkey => "passkey",
            Self::Phone => "mfa/phone",
        }
    }
}

/// What happened to somebody's second step. They hear of it by mail, and an account's events have the first two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Added(Kind),
    /// With the last one there is no second step any more.
    Removed {
        kind: Kind,
        last: bool,
    },
    /// Recovery codes in place of older ones.
    NewCodes,
    CodeUsed {
        left: usize,
    },
    /// An admin took all of it away, and with `password` that too; for an account with `pages` also the password of the
    /// workspace's pages and the sessions there.
    Reset {
        password: bool,
        pages: bool,
    },
}

impl Change {
    /// Its mails are counted under this.
    fn mail(self) -> u8 {
        match self {
            Self::Added(_) => 1,
            Self::Removed { .. } => 2,
            Self::NewCodes => 3,
            Self::CodeUsed { .. } => 4,
            Self::Reset { .. } => 5,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct Factor {
    pub id: Uuid,
    pub kind: Kind,
    /// Empty when it has none.
    pub name: String,
    /// Somebody proved to have it. Until then it guards nothing.
    pub verified: bool,
    /// Not verified for so long that the next enrolment removes it.
    pub stale: bool,
    key_id: Option<String>,
    /// Hex of the sealed secret.
    sealed: Option<String>,
    last_step: i64,
}

/// A passkey: a way in, which passes the second step by itself. Nobody is ever asked for one.
#[derive(Debug, Deserialize)]
pub struct Passkey {
    pub id: Uuid,
    pub name: String,
    /// The name of the site that it was added under. None for one that came with an import, until its device has said
    /// it at a sign-in.
    pub rp_id: Option<String>,
    /// The id that its device gave it, in hex.
    pub credential_id: String,
    pub transports: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

impl Passkey {
    /// Whether it may be one for `name`.
    pub fn may_be_for(&self, name: &str) -> bool {
        self.rp_id.as_deref().is_none_or(|own| own == name)
    }
}

/// The session that asks.
#[derive(Debug, Deserialize)]
pub struct Asking {
    /// Seconds since its sign-in.
    signed_in: f64,
    /// The newest step that counts here, with a factor of this owner that is still there: of an account the step of a
    /// live chain of the session's refresh tokens in this kind of environment, of a person that of the single sign-on.
    pub step: Option<Step>,
}

#[derive(Debug, Deserialize)]
pub struct Step {
    pub kind: Kind,
    /// Seconds since then.
    age: f64,
}

/// What the code or the new passkey answers ([`Answers`]), when it is there.
#[derive(Debug, Deserialize)]
pub struct Challenge {
    pub expired: bool,
    attempts: i64,
    /// What waits with a ticket.
    #[serde(default)]
    pub data: Value,
}

impl Challenge {
    /// Five wrong codes end it.
    pub fn over(&self) -> bool {
        self.attempts >= CODE_ATTEMPTS
    }
}

/// An owner's second step as it stands while their row is locked ([`look`]).
#[derive(Debug, Deserialize)]
pub struct Look {
    /// The user that the factors hang on: the person, or the holder of an account without one.
    pub user: Uuid,
    /// A ban, the person's or the project's, keeps them out.
    pub banned: bool,
    /// Where they hear of changes.
    pub email: Option<String>,
    /// What an account calls itself (`user_metadata.name`).
    #[serde(default)]
    pub called: Option<String>,
    pub anonymous: bool,
    /// To an admin of an account: its user has a password of the workspace's pages, and no second step there that would
    /// ask for more.
    #[serde(default)]
    pub pages_password: bool,
    /// None when it has ended.
    pub session: Option<Asking>,
    /// Oldest first, and no passkeys: having one asks for nothing.
    pub factors: Vec<Factor>,
    /// Oldest first.
    pub passkeys: Vec<Passkey>,
    /// Hashes of the recovery codes that nobody has used, and how many there were.
    codes: Vec<String>,
    pub codes_made: usize,
    /// Seconds until a code is looked at again: for the owner's wrong ones, the address's, and the wrong recovery
    /// codes of the session. 0: now.
    owner_wait: i64,
    address_wait: i64,
    codes_wait: i64,
    /// The same for the owner's tries at the codes of an import ([`Slow`]), and what became of the one that is made.
    slow_wait: i64,
    #[serde(skip)]
    tried: Option<Tried>,
    pub challenge: Option<Challenge>,
}

impl Look {
    pub fn factor(&self, id: Uuid) -> Option<&Factor> {
        self.factors.iter().find(|factor| factor.id == id)
    }

    /// The one that the recovery codes belong to.
    pub fn recovery(&self) -> Option<&Factor> {
        self.factors.iter().find(|factor| factor.kind == Kind::RecoveryCode)
    }

    /// The factors that can be asked for a code, besides the recovery codes.
    pub fn devices(&self) -> impl Iterator<Item = &Factor> {
        self.factors.iter().filter(|factor| factor.verified && factor.kind == Kind::Totp)
    }

    /// There is a second step.
    pub fn guarded(&self) -> bool {
        self.factors.iter().any(|factor| factor.verified)
    }

    /// The session passed it.
    pub fn passed(&self) -> bool {
        self.step().is_some()
    }

    pub fn step(&self) -> Option<&Step> {
        self.session.as_ref().and_then(|session| session.step.as_ref())
    }

    /// The session passed it within the last ten minutes.
    pub fn passed_recently(&self) -> bool {
        self.step().is_some_and(|step| step.age < RECENT_S)
    }

    /// The session began with a sign-in within the last ten minutes.
    pub fn signed_in_recently(&self) -> bool {
        self.session.as_ref().is_some_and(|session| session.signed_in < RECENT_S)
    }

    /// Recovery codes that are left.
    pub fn codes_left(&self) -> usize {
        self.codes.len()
    }

    /// Seconds until a code of an authenticator is looked at again; 0: now.
    pub fn wait(&self) -> i64 {
        self.owner_wait.max(self.address_wait)
    }

    /// The factors that stay when a new one comes.
    fn staying(&self) -> impl Iterator<Item = &Factor> {
        self.factors.iter().filter(|factor| !factor.stale)
    }

    /// One of them has this name.
    pub fn named(&self, name: &str) -> bool {
        self.staying().any(|factor| factor.name == name)
    }

    pub fn passkey(&self, id: Uuid) -> Option<&Passkey> {
        self.passkeys.iter().find(|passkey| passkey.id == id)
    }

    /// They are as many as somebody may have.
    pub fn full(&self) -> bool {
        self.staying().count() >= MAX_FACTORS
    }

    /// Everything of the second step, and the passkeys.
    pub fn all(&self) -> Vec<Uuid> {
        self.owned().map(|(id, _)| id).collect()
    }

    fn owned(&self) -> impl Iterator<Item = (Uuid, Kind)> {
        let factors = self.factors.iter().map(|factor| (factor.id, factor.kind));
        factors.chain(self.passkeys.iter().map(|passkey| (passkey.id, Kind::Passkey)))
    }

    /// The kinds of `gone`, each once: what the audit log says of them.
    pub fn kinds(&self, gone: &[Uuid]) -> Vec<&'static str> {
        let named = self.owned().filter(|(id, _)| gone.contains(id)).map(|(_, kind)| kind.as_str());
        named.collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// What goes when `factor` does: with the last other one the recovery codes too, which are never the only way.
    pub fn go_with(&self, factor: Uuid) -> Vec<Uuid> {
        let stays = |f: &&Factor| f.id != factor && f.verified && f.kind != Kind::RecoveryCode;
        let last = !self.factors.iter().any(|f| stays(&f));
        let codes = self.recovery().filter(|codes| last && codes.id != factor);
        std::iter::once(factor).chain(codes.map(|codes| codes.id)).collect()
    }
}

/// SQL: the factors `f` that are verified and `own` (SQL of a boolean), the oldest first, as the console shows them
/// (openapi `EndUserFactor`), each with the fields `more` too. Never a secret or a code. Passkeys are ways in and stand
/// among those.
pub(crate) fn listed_sql(own: &str, more: &str) -> String {
    format!(
        "coalesce((SELECT jsonb_agg(jsonb_build_object( \
                                      'id', f.id, 'kind', f.kind, 'name', nullif(f.name, ''), 'set_by', f.set_by, \
                                      'created_at', f.created_at, 'last_used_at', f.last_used_at, \
                                      'codes_left', CASE WHEN f.kind = 'recovery_code' THEN \
                                         (SELECT count(*) FROM auth_private.recovery_codes r \
                                           WHERE r.factor_id = f.id AND r.used_at IS NULL) END, \
                                      'before_proof', f.before_proof{more}) ORDER BY f.created_at, f.id) \
                     FROM auth_private.factors f \
                    WHERE f.verified_at IS NOT NULL AND f.kind <> 'passkey' AND {own}), '[]'::jsonb)"
    )
}

crate::columns! {
    /// The second step that the chain of the refresh token or code `t` began with, if any. A rotation keeps it.
    pub struct Passed(t: &str) {
        pub factor: Option<Uuid> = format!("{t}.step_factor"),
        pub method: Option<String> = format!("{t}.step_method"),
        pub at: Option<OffsetDateTime> = epoch(&format!("{t}.step_at")),
        /// Its factor, the account's own or the person's, is still there and of whoever holds the account now: only so
        /// long do the tokens say `aal2`. Nobody without a step pays for a look into the table.
        pub counts: bool = format!(
            "CASE WHEN {t}.step_factor IS NULL THEN false ELSE \
               EXISTS (SELECT 1 FROM auth_private.factors sf \
                        WHERE sf.id = {t}.step_factor AND sf.user_id = {t}.user_id AND sf.verified_at IS NOT NULL \
                          AND (sf.project_id IS NULL OR sf.project_id = {t}.project_id)) END"
        ),
    }
}

/// SQL: the passkey `f` ([`Passkey`]).
const PASSKEY: &str = "jsonb_build_object( \
    'id', f.id, 'name', f.name, 'rp_id', f.rp_id, 'credential_id', encode(f.credential_id, 'hex'), \
    'transports', f.transports, 'created_at', f.created_at, 'last_used_at', f.last_used_at)";

/// SQL: how many of the passkeys `f` that are `own` (SQL of a boolean) are for the name `rp_id` (SQL). A new password
/// ends none of them.
pub(crate) fn count_passkeys_sql(own: &str, rp_id: &str) -> String {
    format!(
        "SELECT to_jsonb(count(*)) FROM auth_private.factors f \
          WHERE {own} AND f.kind = 'passkey' AND (f.rp_id = {rp_id} OR f.rp_id IS NULL)"
    )
}

/// What [`count_passkeys_sql`] has counted, or none where nobody asked.
pub(crate) fn counted(result: Option<&StatementResult>) -> DbResult<i64> {
    let count = result.map(rows::<i64>).transpose()?;
    Ok(count.and_then(|count| count.first().copied()).unwrap_or_default())
}

/// SQL: a query for the passkeys `f` that are `own` (SQL of a boolean), each as the console shows it among the ways in
/// (openapi `EndUserWayIn`).
pub(crate) fn passkey_ways_sql(own: &str) -> String {
    format!(
        "SELECT jsonb_build_object('id', f.id, 'kind', f.kind, 'detail', nullif(f.name, ''), 'set_by', f.set_by, \
                                   'created_at', f.created_at, 'last_used_at', f.last_used_at) \
           FROM auth_private.factors f WHERE {own} AND f.kind = 'passkey'"
    )
}

/// SQL: the passkeys `f` that are `own` (SQL of a boolean) in an export, the oldest first, each with the fields `more`
/// too. Never a key.
pub(crate) fn passkeys_export_sql(own: &str, more: &str) -> String {
    format!(
        "coalesce((SELECT jsonb_agg(jsonb_build_object( \
                                      'id', f.id, 'name', nullif(f.name, ''), 'rp_id', f.rp_id, 'set_by', f.set_by, \
                                      'created_at', f.created_at, 'last_used_at', f.last_used_at{more}) \
                                    ORDER BY f.created_at, f.id) \
                     FROM auth_private.factors f WHERE {own} AND f.kind = 'passkey'), '[]'::jsonb)"
    )
}

/// SQL: the passkeys `f` that are `own` (SQL of a boolean), the oldest first.
pub(crate) fn passkeys_sql(own: &str) -> String {
    format!(
        "coalesce((SELECT jsonb_agg({PASSKEY} ORDER BY f.created_at, f.id) \
                     FROM auth_private.factors f WHERE {own} AND f.kind = 'passkey'), '[]'::jsonb)"
    )
}

/// SQL: the refresh token or code `t` passed a factor of its own account that is still there. The person's step, or
/// that of a factor which has been removed, is none here.
pub(crate) fn passed_here(t: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM auth_private.factors pf \
                  WHERE pf.id = {t}.step_factor AND pf.user_id = {t}.user_id AND pf.project_id = {t}.project_id \
                    AND pf.verified_at IS NOT NULL)"
    )
}

/// SQL: whoever has passed `factor` (SQL of a uuid, null: none) gets past the second step that is set in one place,
/// whose factors `gf` are `own` (SQL): there is none, or this is one of them (docs/auth-parity.md rule 9). A passkey
/// guards nothing, and is counted only for whom it let in.
fn gate(own: &str, factor: &str) -> String {
    format!(
        "(SELECT coalesce(bool_or(gf.id IS NOT DISTINCT FROM {factor}), true) \
            FROM auth_private.factors gf \
           WHERE {own} AND gf.verified_at IS NOT NULL AND (gf.kind <> 'passkey' OR gf.id = {factor}))"
    )
}

/// [`gate`] of the workspace's pages, which guards what the person `user` set there.
pub(crate) fn pages_gate(user: &str, factor: &str) -> String {
    gate(&format!("gf.user_id = {user} AND gf.project_id IS NULL"), factor)
}

/// [`gate`] of the project `project`, for the account of `user` there. An app's own sign-in does not come through here:
/// it opens at `aal1`, and what that may do is the app's to say.
pub(crate) fn project_gate(user: &str, project: &str, factor: &str) -> String {
    gate(&format!("gf.user_id = {user} AND gf.project_id = {project}"), factor)
}

/// SQL: the session `s` may change how its account `c` signs in (auth.md "What needs `aal2`"). The account has no
/// second step, or the session passed it here and `aal2` (SQL of a boolean) says that the call's token is of after
/// that.
pub(crate) fn may_change(s: &str, c: &str, aal2: &str) -> String {
    format!(
        "(NOT EXISTS (SELECT 1 FROM auth_private.factors mf \
                       WHERE mf.user_id = {c}.user_id AND mf.project_id = {c}.project_id \
                         AND mf.verified_at IS NOT NULL AND mf.kind <> 'passkey') \
          OR ({aal2} AND EXISTS (SELECT 1 FROM auth_private.refresh_tokens mt \
                                  WHERE mt.session_id = {s}.id AND mt.project_id = {c}.project_id \
                                    AND mt.env = 'production' AND mt.rotated_at IS NULL AND mt.expires_at > now() \
                                    AND {passed})))",
        passed = passed_here("mt"),
    )
}

/// SQL: seconds until the rows of `kind` under `key` (SQL of a bytea) are fewer than each of `limits` in its window
/// (`(number, interval)`), the longest window last; 0 when they are.
fn wait_sql(kind: &str, key: &str, limits: &[(i64, &str)]) -> String {
    let ends: Vec<String> = limits
        .iter()
        .map(|(number, window)| format!("max(a.at) FILTER (WHERE a.n = {number}) + interval '{window}'"))
        .collect();
    let (most, longest) = limits.last().copied().unwrap_or((1, "0 seconds"));
    format!(
        "(SELECT greatest(0, ceil(extract(epoch FROM greatest({ends}) - now())))::bigint \
            FROM (SELECT at, row_number() OVER (ORDER BY at DESC) AS n FROM auth_private.attempts \
                   WHERE kind = '{kind}' AND key = {key} AND at > now() - interval '{longest}' \
                   ORDER BY at DESC LIMIT {most}) a)",
        ends = ends.join(", "),
    )
}

/// SQL of the wait for the wrong codes under the owner's key `key`.
fn owner_wait_sql(key: &str) -> String {
    let minutes = format!("{FAILURE_WINDOW_MIN} minutes");
    wait_sql("mfa_user", key, &[(STEP_FAILURES, minutes.as_str()), (STEP_FAILURES_DAY, "1 day")])
}

/// The query of [`look`]: `$1` project, `$2` id, `$3` session, `$4` kind of environment, `$5` and `$6` the keys of the
/// owner's and the address's wrong codes, `$7` and `$8` what the code answers and its data; of an account `$9` whether
/// one without the person's consent counts too.
fn look_sql(person: bool) -> String {
    let minutes = format!("{FAILURE_WINDOW_MIN} minutes");
    let (from, own, late, banned, shown, step, answers) = if person {
        (
            format!("auth.users u WHERE $1::uuid IS NULL AND u.id = $2 AND {PERSON_STATUS} <> 'deleted'"),
            "f.user_id = u.id AND f.project_id IS NULL",
            // Its secret was on one page, which nobody finds again: whoever adds another one begins anew.
            "true".to_owned(),
            format!("{PERSON_STATUS} = 'banned'"),
            "'email', u.email, 'anonymous', false",
            // Only production's pages open single sign-ons.
            "SELECT f.kind, s.step_at AS at FROM auth_private.factors f \
              WHERE f.id = s.step_factor AND $4::text = 'production'",
            "(ch.kind = 'second_step' AND ch.user_id = u.id OR ch.kind = 'webauthn') AND $8::jsonb IS NULL",
        )
    } else {
        (
            format!(
                "auth.consents c JOIN auth.users u ON u.id = c.user_id \
                  WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {PERSON_STATUS} <> 'deleted' \
                    AND ({} OR $9::boolean)",
                consented("c")
            ),
            "f.user_id = u.id AND f.project_id = $1",
            format!("f.created_at < now() - interval '{ENROLMENT_MIN} minutes'"),
            format!("{PERSON_STATUS} = 'banned' OR NOT ({})", may_act(Some("$2"))),
            "'email', coalesce(c.email, u.email), 'anonymous', c.is_anonymous, \
             'called', CASE jsonb_typeof(c.user_metadata -> 'name') WHEN 'string' THEN c.user_metadata ->> 'name' END, \
             'pages_password', $3::uuid IS NULL \
                AND EXISTS (SELECT 1 FROM auth_private.passwords p WHERE p.user_id = u.id) \
                AND NOT EXISTS (SELECT 1 FROM auth_private.factors p \
                                 WHERE p.user_id = u.id AND p.project_id IS NULL AND p.verified_at IS NOT NULL \
                                   AND p.kind <> 'passkey')",
            "SELECT f.kind, t.step_at AS at \
               FROM auth_private.refresh_tokens t JOIN auth_private.factors f ON f.id = t.step_factor \
              WHERE t.session_id = s.id AND t.project_id = $1 AND t.env = $4::text \
                AND t.rotated_at IS NULL AND t.expires_at > now()",
            "(ch.kind = 'factor' AND ch.data = $8::jsonb OR ch.kind = 'webauthn' AND $8::jsonb IS NULL)",
        )
    };
    format!(
        "SELECT jsonb_build_object( \
           'user', u.id, 'banned', {banned}, {shown}, \
           'session', (SELECT jsonb_build_object( \
                                'signed_in', extract(epoch FROM now() - s.auth_time), \
                                'step', (SELECT jsonb_build_object('kind', x.kind, \
                                                                   'age', extract(epoch FROM now() - x.at)) \
                                           FROM ({step} AND {own} AND f.verified_at IS NOT NULL \
                                                 ORDER BY at DESC LIMIT 1) x)) \
                         FROM auth_private.sessions s \
                        WHERE s.id = $3 AND s.user_id = u.id AND s.expires_at > now()), \
           'factors', coalesce((SELECT jsonb_agg(jsonb_build_object( \
                                         'id', f.id, 'kind', f.kind, 'name', f.name, \
                                         'verified', f.verified_at IS NOT NULL, \
                                         'stale', f.verified_at IS NULL AND {late}, \
                                         'key_id', f.key_id, 'sealed', encode(f.sealed, 'hex'), \
                                         'last_step', f.last_step) ORDER BY f.created_at, f.id) \
                                  FROM auth_private.factors f WHERE {own} AND f.kind <> 'passkey'), '[]'), \
           'passkeys', {passkeys}, \
           'codes', coalesce((SELECT jsonb_agg(rc.hash) \
                                FROM auth_private.recovery_codes rc JOIN auth_private.factors f ON f.id = rc.factor_id \
                               WHERE {own} AND rc.used_at IS NULL), '[]'), \
           'codes_made', (SELECT count(*) \
                            FROM auth_private.recovery_codes rc JOIN auth_private.factors f ON f.id = rc.factor_id \
                           WHERE {own}), \
           'owner_wait', {owner_wait}, 'address_wait', {address_wait}, 'codes_wait', {codes_wait}, \
           'slow_wait', {slow_wait}, \
           'challenge', (SELECT jsonb_build_object('expired', ch.expires_at <= now(), 'attempts', ch.attempts, \
                                                   'data', ch.data) \
                           FROM auth_private.challenges ch WHERE ch.id = $7 AND {answers})) \
           FROM {from}",
        passkeys = passkeys_sql(own),
        owner_wait = owner_wait_sql("decode($5, 'hex')"),
        address_wait = wait_sql("mfa_address", "decode($6, 'hex')", &[(ADDRESS_FAILURES, &minutes)]),
        codes_wait = wait_sql("mfa_recovery", "uuid_send($3)", &[(USER_FAILURES, &minutes)]),
        slow_wait = wait_sql("mfa_recovery", "decode($5, 'hex')", &[(USER_FAILURES, &minutes)]),
    )
}

static ACCOUNT_LOOK: LazyLock<String> = LazyLock::new(|| look_sql(false));
static PERSON_LOOK: LazyLock<String> = LazyLock::new(|| look_sql(true));

/// Opens a transaction, locks the owner and reads their second step, in one round trip. The caller ends the
/// transaction ([`Writes::commit`], [`wrong`] or a rollback). None, and no transaction, when the owner is gone or has
/// withdrawn the consent.
pub async fn look(conn: &mut Conn, ask: &Ask) -> DbResult<Option<Look>> {
    let mut parts = vec![part("BEGIN", Vec::new())];
    parts.extend(ask.owner.locks());
    parts.push(read_part(ask));
    let found = run(conn, parts).await?.last().map(rows).transpose()?.and_then(|found| found.into_iter().next());
    if found.is_none() {
        conn.rollback().await?;
    }
    Ok(found)
}

/// What a caller may write.
pub enum Verdict<T> {
    /// These, and what it makes of them afterwards.
    Write(T, Writes),
    /// A wrong code of this kind: it is counted.
    Wrong(Kind),
    /// One that is looked at now, and then `decide` is asked again.
    Slow(Slow),
}

/// How a change ended.
pub enum Outcome<T, E> {
    Written(T, Written),
    /// The wrong code is counted, and who hears that no further one is looked at for a while.
    Wrong(Kind, Option<Locked>),
    /// Nothing is written.
    Refused(E),
    /// The owner is gone or has withdrawn the consent.
    Gone,
    /// Somebody else in the same place has the passkey that it adds. Nothing is written.
    Taken,
}

/// One change of a second step, or one code for it: `decide` sees it while its owner is locked, and what it says is
/// written. Once more from the start when Postgres ended the transaction because it and another waited for each other,
/// as the purge may: that one takes the factors first and then their accounts.
pub async fn settle<T, E>(
    state: &AppState,
    workspace_id: Uuid,
    conn: &mut Conn,
    ask: &Ask,
    decide: impl Fn(&Look) -> Result<Verdict<T>, E>,
) -> AppResult<Outcome<T, E>> {
    let mut tried = None;
    loop {
        let settled = match settle_once(conn, ask, tried.as_ref(), &decide).await {
            Err(err) if err.unique_violation() == Some("factors_credential_key") => {
                conn.rollback().await?;
                return Ok(Outcome::Taken);
            }
            Err(err) if err.sqlstate() == Some(DEADLOCK_DETECTED) => {
                conn.rollback().await?;
                settle_once(conn, ask, tried.as_ref(), &decide).await?
            }
            settled => settled?,
        };
        match settled {
            Ok(done) => return Ok(done),
            Err(slow) => tried = Some(slow.find(state, workspace_id, conn, ask).await?),
        }
    }
}

/// `Err`: a code of an import has to be looked at first. That happens once, for the next look knows of it.
async fn settle_once<T, E>(
    conn: &mut Conn,
    ask: &Ask,
    tried: Option<&Tried>,
    decide: &impl Fn(&Look) -> Result<Verdict<T>, E>,
) -> DbResult<Result<Outcome<T, E>, Slow>> {
    let Some(mut look) = look(conn, ask).await? else { return Ok(Ok(Outcome::Gone)) };
    look.tried = tried.cloned();
    Ok(Ok(match decide(&look) {
        Ok(Verdict::Write(done, writes)) => Outcome::Written(done, writes.commit(conn).await?),
        Ok(Verdict::Wrong(kind)) => {
            let counted = wrong(conn, ask, kind).await?;
            Outcome::Wrong(kind, counted.told(&look))
        }
        Ok(Verdict::Slow(slow)) => return Ok(Err(slow)),
        Err(refused) => {
            conn.rollback().await?;
            Outcome::Refused(refused)
        }
    }))
}

/// [`look`] for an answer that changes nothing: no transaction and no lock.
pub async fn read(conn: &mut Conn, ask: &Ask) -> DbResult<Option<Look>> {
    let (sql, params) = read_part(ask);
    conn.query_opt(&sql, params).await
}

fn read_part(ask: &Ask) -> Part {
    let (project, id) = ask.owner.ids();
    let (answered, data) = ask.answered();
    let keys = (ask.owner_key(), ask.address_key());
    let mut values = params![project, id, ask.session, ask.env(), keys.0, keys.1, answered, data];
    match ask.owner {
        Owner::Account { .. } => {
            values.extend(params![matches!(ask.answers, Some(Answers::Form))]);
            part(ACCOUNT_LOOK.as_str(), values)
        }
        Owner::Person(_) => part(PERSON_LOOK.as_str(), values),
    }
}

/// The accounts of the person `user` that have a second step of their own, each as the forms on `/account` ask for its
/// code ([`Answers::Form`]) and with its [`Look`], which knows what was `tried` for the project. Opens a transaction
/// that holds the person and these accounts; the caller ends it.
pub async fn look_at_accounts(
    conn: &mut Conn,
    user: Uuid,
    session: Uuid,
    address: IpAddr,
    tried: &HashMap<Uuid, Tried>,
) -> DbResult<Vec<(Ask, Look)>> {
    #[derive(Deserialize)]
    struct Guarded {
        project: Uuid,
        id: Uuid,
    }
    let guarded = format!(
        "SELECT jsonb_build_object('project', c.project_id, 'id', {ACCOUNT_ID}) FROM auth.consents c \
          WHERE c.user_id = $1 \
            AND EXISTS (SELECT 1 FROM auth_private.factors f \
                         WHERE f.user_id = c.user_id AND f.project_id = c.project_id AND f.verified_at IS NOT NULL \
                           AND f.kind <> 'passkey') \
          ORDER BY c.project_id FOR NO KEY UPDATE OF c"
    );
    let mut parts = vec![part("BEGIN", Vec::new())];
    parts.extend(Owner::Person(user).locks());
    parts.push(part(guarded, params![user]));
    let accounts: Vec<Guarded> = run(conn, parts).await?.last().map(rows).transpose()?.unwrap_or_default();
    let asks = accounts.into_iter().map(|Guarded { project, id }| {
        let owner = Owner::Account { project, id };
        Ask { owner, session: Some(session), preview: None, address, answers: Some(Answers::Form) }
    });
    let asks: Vec<Ask> = asks.collect();
    if asks.is_empty() {
        return Ok(Vec::new());
    }
    let looks = run(conn, asks.iter().map(read_part).collect()).await?;
    let look = |look| rows::<Look>(look)?.pop().ok_or_else(|| DbError::Decode("a held account has no look".into()));
    let looks = looks.iter().map(look).collect::<DbResult<Vec<_>>>()?;
    let knows = |(ask, look): (Ask, Look)| {
        let tried = ask.owner.ids().0.and_then(|project| tried.get(&project).cloned());
        (ask, Look { tried, ..look })
    };
    Ok(asks.into_iter().zip(looks).map(knows).collect())
}

// ------------------------------------------------------------------ codes

/// A code that somebody typed.
#[derive(Debug, PartialEq, Eq)]
pub enum Check {
    /// It passes: [`passed`] writes it down.
    Right(Proof),
    /// It does not, and is counted: [`wrong`].
    Wrong,
    /// It was right and somebody has used it. Refused like a wrong one but not counted: that is no guess, or it was
    /// counted before it was looked at ([`Slow`]).
    Used,
    /// It may be a code of an import, and [`Slow::find`] tells.
    Slow(Slow),
    /// There were too many wrong ones, as `limit` counts them (auth.md "Limits"). None is looked at for `wait` seconds.
    Locked { limit: &'static str, wait: i64 },
}

/// A factor that was passed, and what the code uses up.
#[derive(Debug, PartialEq, Eq)]
pub struct Proof {
    pub factor: Uuid,
    pub kind: Kind,
    spent: Spent,
}

#[derive(Debug, PartialEq, Eq)]
enum Spent {
    /// The time step: only a later one is taken from now on.
    Step(i64),
    /// The hash of a recovery code.
    Code(String),
}

impl Look {
    /// The longer of `own` and the wait of the address.
    fn locked(&self, own: i64) -> Option<Check> {
        let (limit, wait) =
            if self.address_wait > own { ("mfa_address", self.address_wait) } else { ("mfa_user", own) };
        (wait > 0).then_some(Check::Locked { limit, wait })
    }

    /// Whether `code` passes the authenticator `factor` now.
    pub fn check(&self, keyring: &Keyring, workspace_id: Uuid, factor: &Factor, code: &str) -> AppResult<Check> {
        if let Some(locked) = self.locked(self.owner_wait) {
            return Ok(locked);
        }
        let (Kind::Totp, Some(key_id), Some(sealed)) = (factor.kind, &factor.key_id, &factor.sealed) else {
            return Ok(Check::Wrong);
        };
        let sealed = HEXLOWER.decode(sealed.as_bytes()).map_err(AppError::internal)?;
        let secret = keyring.open(key_id, &sealed, Aad::EndUserFactor { workspace_id, factor_id: factor.id })?;
        let secret: [u8; SECRET_LEN] =
            secret.try_into().map_err(|_| AppError::internal("the secret of a factor has another length"))?;
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let Some(step) = totp::verify(secret, &code, totp::now_unix())? else { return Ok(Check::Wrong) };
        let step = i64::try_from(step).map_err(AppError::internal)?;
        if step <= factor.last_step {
            return Ok(Check::Used);
        }
        Ok(Check::Right(Proof { factor: factor.id, kind: factor.kind, spent: Spent::Step(step) }))
    }

    /// Whether `code` is one of the recovery codes that are left. The owner's wrong codes of an authenticator do not
    /// stand in its way: whoever has the password may cause those, and nobody guesses one of these.
    pub fn check_recovery(&self, code: &str) -> Check {
        let right = |hash: String| {
            let factor = self.recovery().filter(|_| self.codes.contains(&hash))?;
            Some(Check::Right(Proof { factor: factor.id, kind: factor.kind, spent: Spent::Code(hash) }))
        };
        if let Some(Tried(found)) = &self.tried {
            return found.clone().and_then(right).unwrap_or(Check::Used);
        }
        if let Some(locked) = self.locked(self.codes_wait) {
            return locked;
        }
        if let Some(right) = self.recovery().and_then(|factor| recovery_hash(factor.id, code)).and_then(right) {
            return right;
        }
        let hashes: Vec<String> = self.codes.iter().filter(|hash| hash.starts_with('$')).cloned().collect();
        match imported_code(code).filter(|_| !hashes.is_empty()) {
            Some(code) => self.locked(self.slow_wait).unwrap_or(Check::Slow(Slow { code, hashes })),
            None => Check::Wrong,
        }
    }
}

/// How a recovery code is kept: SHA-256 over its factor's id and the code itself. It has 79 random bits, so nobody
/// finds it from the hash. None when it cannot be one.
fn recovery_hash(factor: Uuid, code: &str) -> Option<String> {
    let code = crypto::normalize_recovery_code(code)?;
    Some(HEXLOWER.encode(&crypto::sha256(&[factor.as_bytes(), code.as_bytes()].concat())))
}

/// A recovery code of GoTrue as it hashes one: 13 to 32 characters of base32 in lowercase. None when it cannot be one.
fn imported_code(typed: &str) -> Option<String> {
    let code: String = typed.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect();
    let code = code.to_ascii_lowercase();
    ((13..=32).contains(&code.len()) && code.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))).then_some(code)
}

/// What somebody typed looks like a recovery code, not like what a device shows.
pub fn like_recovery(typed: &str) -> bool {
    crypto::normalize_recovery_code(typed).or_else(|| imported_code(typed)).is_some()
}

/// A code that may be one of an import. Those are kept as their source hashed them, with Argon2id, so to compare it
/// with one takes as long as a password does. Hence it is counted before that, and for its owner instead of the
/// session: whoever knows the password may open sessions without end.
#[derive(Debug, PartialEq, Eq)]
pub struct Slow {
    code: String,
    hashes: Vec<String>,
}

/// The hash of a [`Slow`] code; none: it was a wrong one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tried(Option<String>);

impl Slow {
    /// Counts it and commits, so that nobody is held, and looks at it among the passwords that are checked, with no
    /// connection held. The owner is looked at again afterwards, on the one that is in `conn` then: somebody else may
    /// have used the code.
    pub async fn find(self, state: &AppState, workspace_id: Uuid, conn: &mut Conn, ask: &Ask) -> AppResult<Tried> {
        let counted = params!["mfa_recovery", ask.owner_key(), ask.address_key()];
        run(conn, vec![part(COUNTED, counted), part("COMMIT", Vec::new())]).await?;
        conn.give_back();
        let (project, _) = ask.owner.ids();
        let mut found = None;
        for hash in self.hashes {
            if state.passwords.verify_in(project, self.code.clone(), Some(hash.clone())).await?.valid {
                found = Some(hash);
                break;
            }
        }
        *conn = connect(state, workspace_id).await?;
        Ok(Tried(found))
    }
}

/// Counts a code that did not pass: under `$2`, of the kind `$1`, and for the address `$3`.
const COUNTED: &str = "INSERT INTO auth_private.attempts (kind, key) \
    SELECT v.kind, decode(v.key, 'hex') \
      FROM (VALUES ($1::text, $2::text), ('mfa_address', $3::text)) v (kind, key) \
     WHERE v.key IS NOT NULL";

/// A wrong code that was counted.
#[derive(Debug)]
pub struct Counted {
    /// No further code of the owner is looked at from now on, and they have not heard of it today: somebody has their
    /// password.
    pub locks: bool,
    since: Option<Since>,
}

/// Whose second step wrong codes have just locked: where they hear of it, and what the button of that mail needs.
#[derive(Debug)]
pub struct Locked {
    pub to: String,
    pub since: Option<Since>,
}

impl Counted {
    /// The owner, whose [`look`] this is, when they hear of it.
    pub fn told(self, look: &Look) -> Option<Locked> {
        let to = look.email.clone().filter(|_| self.locks)?;
        Some(Locked { to, since: self.since })
    }
}

/// Writes a wrong code down and commits: one of an authenticator for the owner, a recovery code for the session, both
/// for the address and at what they answer.
pub async fn wrong(conn: &mut Conn, ask: &Ask, kind: Kind) -> DbResult<Counted> {
    let recovery = kind == Kind::RecoveryCode;
    let (answered, data) = ask.answered();
    let (counted, key) = if recovery {
        ("mfa_recovery", ask.session.map(|session| session.simple().to_string()))
    } else {
        ("mfa_user", Some(ask.owner_key()))
    };
    let mut writes = Writes::default();
    writes.add(COUNTED, params![counted, key, ask.address_key()]);
    writes.add(
        "UPDATE auth_private.challenges SET attempts = attempts + 1 \
          WHERE id = $1 AND kind IN ('factor', 'second_step') AND data = coalesce($2::jsonb, data)",
        params![answered, data],
    );
    let claim = writes.add(LOCKOUT_NOTICE.as_str(), params![ask.owner_key(), ask.owner.key(false), !recovery]);
    writes.since(ask.owner);
    let written = writes.commit(conn).await?;
    Ok(Counted { locks: written.wrote(claim), since: written.since })
}

/// Takes the owner's one mail of the day about wrong codes, `$2` their key for it, if `$3` and the count under `$1` now
/// locks them.
static LOCKOUT_NOTICE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "INSERT INTO auth_private.attempts (kind, key) \
         SELECT 'lockout_notice', decode($2, 'hex') \
          WHERE $3::boolean AND {} > 0 \
            AND NOT EXISTS (SELECT 1 FROM auth_private.attempts \
                             WHERE kind = 'lockout_notice' AND key = decode($2, 'hex') \
                               AND at > now() - interval '1 day')",
        owner_wait_sql("decode($1, 'hex')")
    )
});

/// The statements of one round trip, as after a [`look`]: the caller adds its own and commits all of them together.
#[derive(Debug, Default)]
pub struct Writes {
    parts: Vec<Part>,
    /// Which of them say what sessions they ended.
    ended: Vec<usize>,
    /// What the owner hears of, at which address, and which of them takes one of the day's mails for it.
    notice: Option<(usize, String, Change)>,
    /// Which of them says when that is ([`Since`]).
    since: Option<usize>,
    /// Which of them counts passkeys.
    passkeys: Option<usize>,
}

/// What they did.
pub struct Written {
    pub results: Vec<StatementResult>,
    /// Sessions that ended, for the Data API.
    pub ended: Ended,
    /// What the owner hears of now, and at which address: nothing, or not once more today.
    pub notice: Option<(String, Change)>,
    /// What the button of that mail needs, where the owner has done it.
    pub since: Option<Since>,
    /// Passkeys with which the person signs in still, where that was asked ([`Writes::count_passkeys`]).
    pub passkeys: i64,
}

impl Written {
    /// The statement at this place wrote something.
    pub fn wrote(&self, at: usize) -> bool {
        self.results.get(at).is_some_and(|result| affected(result) > 0)
    }
}

impl Writes {
    /// Adds a statement and returns its place in the results.
    pub fn add(&mut self, sql: impl Into<Cow<'static, str>>, params: Vec<Option<String>>) -> usize {
        self.parts.push(part(sql, params));
        self.parts.len() - 1
    }

    /// Runs them all, and commits.
    pub async fn commit(mut self, conn: &mut Conn) -> DbResult<Written> {
        self.add("COMMIT", Vec::new());
        self.run(conn).await
    }

    /// Runs them all: where no transaction is open they are one of their own.
    pub async fn run(self, conn: &mut Conn) -> DbResult<Written> {
        let results = run(conn, self.parts).await?;
        let mut ended = Ended::default();
        for at in self.ended {
            ended.add(Ended::of(results.get(at))?);
        }
        let claimed = |at: usize| results.get(at).is_some_and(|claim| affected(claim) == 1);
        let notice = self.notice.filter(|(at, ..)| claimed(*at)).map(|(_, to, change)| (to, change));
        let since = Since::read(self.since.and_then(|at| results.get(at)))?;
        let passkeys = counted(self.passkeys.and_then(|at| results.get(at)))?;
        Ok(Written { results, ended, notice, since, passkeys })
    }

    /// Asks what the button of a mail about these needs. They are a change to what `owner` has.
    pub fn since(&mut self, owner: Owner) {
        let (sql, params) = Since::of(owner);
        self.since = Some(self.add(sql, params));
    }

    /// Counts the passkeys with which the person `user` signs in to the pages of that `name`.
    pub fn count_passkeys(&mut self, user: Uuid, name: &str) {
        let count = count_passkeys_sql("f.user_id = $1 AND f.project_id IS NULL", "$2");
        self.passkeys = Some(self.add(count, params![user, name]));
    }

    /// The owner, whose [`look`] this is, hears of what they changed themselves, and the events of an account tell of a
    /// factor that came or went.
    fn tell(&mut self, owner: Owner, look: &Look, change: Change) {
        match change {
            Change::Added(kind) => self.event(owner, look, "way_added", kind, "user"),
            Change::Removed { kind, .. } => self.event(owner, look, "way_removed", kind, "user"),
            Change::NewCodes | Change::CodeUsed { .. } | Change::Reset { .. } => {}
        }
        self.mail(owner, look, change);
        if self.notice.is_some() {
            self.since(owner);
        }
    }

    /// Writes into the events of an account, not of a person: every project of theirs would read it.
    fn event(&mut self, owner: Owner, look: &Look, event: &'static str, kind: Kind, by: &'static str) {
        let Some(project) = owner.ids().0 else { return };
        let account = "SELECT $1::uuid AS project_id, $2::uuid AS user_id";
        self.add(add_event("", account, event, by, Some(kind.as_str())), params![project, look.user]);
    }

    /// The owner hears of `change` by mail, if they have an address and not too many of these today.
    pub fn mail(&mut self, owner: Owner, look: &Look, change: Change) {
        let Some(to) = &look.email else { return };
        let key = format!("{}{:02x}", owner.key(false), change.mail());
        let claim = self.add(
            format!(
                "INSERT INTO auth_private.attempts (kind, key) \
                 SELECT 'mfa_mail', decode($1, 'hex') \
                  WHERE (SELECT count(*) FROM (SELECT 1 FROM auth_private.attempts \
                                                WHERE kind = 'mfa_mail' AND key = decode($1, 'hex') \
                                                  AND at > now() - interval '1 day' LIMIT {MAILS_DAY}) m) < {MAILS_DAY}"
            ),
            params![key],
        );
        self.notice = Some((claim, to.clone(), change));
    }

    /// Ends what is weak ([`weak_ends_sql`]) of the account of `user` in `project`, but not the session that asks. A
    /// refresh that has begun is waited for first ([`held_sql`]).
    fn end(&mut self, weak: &'static str, user: Uuid, project: Uuid, session: Option<Uuid>) {
        self.add(CHAINS_HELD.as_str(), params![user, project]);
        self.ends(weak, params![user, project, session]);
    }

    /// Ends everything that hangs on the account of `user` in `project` ([`Self::end`]).
    pub fn end_account(&mut self, user: Uuid, project: Uuid) {
        self.end(&ALL_ENDS, user, project, None);
    }

    /// Adds a statement that ends sessions and says which ([`Ended::of`]).
    pub fn ends(&mut self, sql: impl Into<Cow<'static, str>>, params: Vec<Option<String>>) {
        let at = self.add(sql, params);
        self.ended.push(at);
    }
}

/// The changes of address of the account of user `$1` in project `$2` that wait for a click in a mail.
const ADDRESS_CHANGES_END: &str = "DELETE FROM auth_private.challenges \
    WHERE user_id = $1 AND project_id = $2 AND kind IN ('email_change_current', 'email_change_new')";

static CHAINS_HELD: LazyLock<String> = LazyLock::new(|| held_sql("user_id = $1 AND project_id = $2"));

/// What a right code writes. It and its challenge are used up. In production the owner's factors that are not verified
/// go, and of an account everything in its project that did not pass a factor of this account, except the session that
/// asks: whoever got in with the password alone is out.
pub fn passed(ask: &Ask, look: &Look, proof: &Proof) -> Writes {
    let mut writes = Writes::default();
    let step = match &proof.spent {
        Spent::Step(step) => Some(*step),
        Spent::Code(hash) => {
            writes.add(
                "UPDATE auth_private.recovery_codes SET used_at = now() \
                  WHERE factor_id = $1 AND hash = $2 AND used_at IS NULL",
                params![proof.factor, hash],
            );
            None
        }
    };
    if let (Some(answered), _) = ask.answered() {
        writes.add("DELETE FROM auth_private.challenges WHERE id = $1", params![answered]);
    }
    let preview = ask.preview.is_some();
    if !preview {
        let change = match proof.kind {
            Kind::RecoveryCode => Some(Change::CodeUsed { left: look.codes_left().saturating_sub(1) }),
            kind => look.factor(proof.factor).filter(|factor| !factor.verified).map(|_| Change::Added(kind)),
        };
        if let Some(change) = change {
            writes.tell(ask.owner, look, change);
        }
    }
    writes.add(
        "UPDATE auth_private.factors \
            SET last_step = coalesce($2::bigint, last_step), last_used_at = now(), \
                before_proof = before_proof AND $3::boolean, \
                updated_at = CASE WHEN verified_at IS NULL THEN now() ELSE updated_at END, \
                verified_at = coalesce(verified_at, now()) \
          WHERE id = $1",
        params![proof.factor, step, preview],
    );
    if preview {
        return writes;
    }
    let (project, _) = ask.owner.ids();
    writes.add(
        "DELETE FROM auth_private.factors \
          WHERE user_id = $1 AND project_id IS NOT DISTINCT FROM $2::uuid AND verified_at IS NULL",
        params![look.user, project],
    );
    if let Some(project) = project {
        if !look.guarded() {
            // Asked for without a second step, and it would move the address past the one there is now.
            writes.add(ADDRESS_CHANGES_END, params![look.user, project]);
        }
        writes.end(&UNPASSED_ENDS, look.user, project, ask.session);
    }
    writes
}

/// Lets the session of `r` go on in a new chain of refresh tokens that begins with the step of `proof`: its other
/// chains here end at once, also inside the seconds in which a used token gets its answer again, so none of them ever
/// says `aal2`. The new one is of the client and scope of the newest of them; `r` says these for a session without
/// one. Add it last. Returns the place of the answer ([`super::store::Granted`]): no row when the session has ended
/// meanwhile.
pub(crate) fn raise(writes: &mut Writes, r: &NewRefresh<'_>, proof: &Proof) -> usize {
    // Held until the commit: a sign-out or a refresh that came first is seen, one that comes now waits.
    writes.add("SELECT 1 FROM auth_private.sessions WHERE id = $1 FOR UPDATE", params![r.session_id]);
    writes.add(
        RAISED.as_str(),
        params![
            r.id,
            r.family_id,
            r.token_hash,
            r.user_id,
            r.session_id,
            r.client_id,
            r.project_id,
            r.scope,
            r.env,
            proof.factor,
            proof.kind.method()
        ],
    );
    writes.add(OPENING_ANSWER.as_str(), params![r.id])
}

/// The person whose single sign-on `session` is passed their own second step in it with `proof`.
pub(crate) fn stepped(writes: &mut Writes, session: Uuid, proof: &Proof) {
    writes.add(
        "UPDATE auth_private.sessions SET step_factor = $2::uuid, step_method = $3, step_at = now() \
          WHERE id = $1 AND project_id IS NULL",
        params![session, proof.factor, proof.kind.method()],
    );
}

/// Gives the new refresh token `$1` the step that the session `$2` passed in the same project and kind of environment,
/// while it counts there.
pub(crate) static STEP_TAKEN: LazyLock<String> = LazyLock::new(|| {
    format!(
        "UPDATE auth_private.refresh_tokens n \
            SET step_factor = o.step_factor, step_method = o.step_method, step_at = o.step_at \
           FROM auth_private.refresh_tokens o \
          WHERE n.id = $1 AND o.session_id = $2 AND o.user_id = n.user_id AND o.project_id = n.project_id \
            AND o.env = n.env AND o.rotated_at IS NULL AND o.expires_at > now() AND {}",
        passed_here("o")
    )
});

static RAISED: LazyLock<String> = LazyLock::new(|| {
    format!(
        "WITH gone AS (DELETE FROM auth_private.refresh_tokens \
                        WHERE session_id = $5 AND project_id = $7 AND env = $9 \
                       RETURNING id, client_id, scope, confidential, rotated_at), \
              codes AS (DELETE FROM auth_private.grants \
                         WHERE expires_at > now() AND consumed_at IS NULL \
                           AND session_id = $5 AND project_id = $7 AND env = $9), \
              newest AS (SELECT client_id, scope, confidential FROM gone \
                          ORDER BY rotated_at IS NOT NULL, id DESC LIMIT 1) \
         INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, user_id, session_id, client_id, \
                                                  project_id, scope, env, confidential, step_factor, step_method, \
                                                  step_at, expires_at) \
         SELECT $1::uuid, $2::uuid, decode($3, 'hex'), s.user_id, s.id, coalesce(n.client_id, $6::text), $7::uuid, \
                coalesce(n.scope, $8::text), $9::text, coalesce(n.confidential, false), $10::uuid, $11::text, now(), \
                now() + interval '{REFRESH_DAYS} days' \
           FROM auth_private.sessions s LEFT JOIN newest n ON true \
          WHERE s.id = $5 AND s.user_id = $4::uuid AND s.expires_at > now()"
    )
});

/// Ends what hangs on the account of user `$1` in project `$2` and is `weak` (SQL over a refresh token or code): the
/// chains, the codes that nobody has redeemed, and the sessions of the project on which nothing else hangs. The session
/// `$3` stays. A single sign-on is the person's and only loses this project's tokens. Returns what ended
/// ([`ended_row`]) of other sessions; the one that asks knows.
fn weak_ends_sql(weak: fn(&str) -> String) -> String {
    let (token, code) = (weak("t"), weak("g"));
    format!(
        "WITH gone AS (DELETE FROM auth_private.refresh_tokens t \
                        WHERE t.user_id = $1 AND t.project_id = $2 AND {token} \
                       RETURNING t.id, t.session_id, t.env), \
              codes AS (DELETE FROM auth_private.grants g \
                         WHERE g.expires_at > now() AND g.consumed_at IS NULL \
                           AND g.user_id = $1 AND g.project_id = $2 AND {code}), \
              ended AS (DELETE FROM auth_private.sessions s \
                         WHERE s.user_id = $1 AND s.project_id = $2 AND s.id IS DISTINCT FROM $3::uuid \
                           AND NOT EXISTS (SELECT 1 FROM auth_private.refresh_tokens t \
                                            WHERE t.session_id = s.id AND t.id NOT IN (SELECT id FROM gone)) \
                        RETURNING s.id) \
         SELECT {session} FROM ended e \
         UNION ALL \
         SELECT DISTINCT {chain} FROM gone \
          WHERE gone.session_id IS DISTINCT FROM $3::uuid AND gone.session_id NOT IN (SELECT id FROM ended) \
            AND NOT EXISTS (SELECT 1 FROM auth_private.refresh_tokens t \
                             WHERE t.session_id = gone.session_id AND t.project_id = $2 AND t.env = gone.env \
                               AND t.id NOT IN (SELECT id FROM gone))",
        session = ended_row("e.id", "$2::uuid", "NULL"),
        chain = ended_row("gone.session_id", "$2::uuid", "gone.env"),
    )
}

/// What did not pass a factor of the account that is still there.
static UNPASSED_ENDS: LazyLock<String> = LazyLock::new(|| weak_ends_sql(|t| format!("NOT {}", passed_here(t))));

/// What never passed any step.
static STEPLESS_ENDS: LazyLock<String> = LazyLock::new(|| weak_ends_sql(|t| format!("{t}.step_factor IS NULL")));

/// Everything.
static ALL_ENDS: LazyLock<String> = LazyLock::new(|| weak_ends_sql(|_| "true".to_owned()));

/// Removes `factor`, and with the last one the recovery codes ([`Look::go_with`]). Whoever waits at the question for a
/// code must not gain from that: then every session of the account that never passed a step ends, except the one that
/// asks. Of a person every other single sign-on ends that did not pass a factor which is left, or a passkey.
pub fn remove(ask: &Ask, look: &Look, factor: Uuid) -> Writes {
    let mut writes = Writes::default();
    let gone = look.go_with(factor);
    let stay = look.factors.iter().filter(|f| f.verified && !gone.contains(&f.id));
    let mut left: Vec<Uuid> = stay.map(|f| f.id).collect();
    let guarded = !left.is_empty();
    left.extend(look.passkeys.iter().map(|passkey| passkey.id));
    writes.add("DELETE FROM auth_private.factors WHERE id = ANY($1::uuid[])", params![array(&gone)]);
    if let Some(factor) = look.factor(factor).filter(|factor| factor.verified) {
        writes.tell(ask.owner, look, Change::Removed { kind: factor.kind, last: !guarded });
    }
    match ask.owner.ids().0 {
        Some(project) if look.guarded() && !guarded => {
            writes.end(&STEPLESS_ENDS, look.user, project, ask.session);
        }
        None if look.guarded() => {
            goes_on(&mut writes, ask, look, &left);
            writes.ends(
                sessions_sql(
                    "user_id = $1 AND project_id IS NULL AND id IS DISTINCT FROM $2::uuid \
                     AND NOT coalesce(step_factor = ANY($3::uuid[]), false)",
                ),
                params![look.user, ask.session, array(&left)],
            );
        }
        _ => {}
    }
    writes
}

/// The single sign-on that asks goes on when the factor that it passed is not among those that are `left`: with another
/// device of the person, or without a step as everybody then does.
fn goes_on(writes: &mut Writes, ask: &Ask, look: &Look, left: &[Uuid]) {
    let next = look.devices().map(|device| device.id).find(|id| left.contains(id));
    writes.add(
        "UPDATE auth_private.sessions \
            SET step_factor = $2::uuid, step_method = CASE WHEN $2::uuid IS NOT NULL THEN step_method END, \
                step_at = CASE WHEN $2::uuid IS NOT NULL THEN step_at END \
          WHERE id = $1 AND NOT coalesce(step_factor = ANY($3::uuid[]), false)",
        params![ask.session, next, array(left)],
    );
}

/// Removes `passkey`. The other sessions that it opened end, and nothing else: it guarded nothing.
pub fn remove_passkey(ask: &Ask, look: &Look, passkey: Uuid) -> Writes {
    let mut writes = Writes::default();
    writes.add("DELETE FROM auth_private.factors WHERE id = $1", params![passkey]);
    writes.tell(ask.owner, look, Change::Removed { kind: Kind::Passkey, last: false });
    if ask.owner.ids().0.is_none() {
        let left: Vec<Uuid> = look.all().into_iter().filter(|id| *id != passkey).collect();
        goes_on(&mut writes, ask, look, &left);
    }
    let opened = json!([{ "method": Kind::Passkey.method(), "factor": passkey }]);
    writes.ends(
        sessions_sql("user_id = $1 AND id IS DISTINCT FROM $2::uuid AND methods @> $3::jsonb"),
        params![look.user, ask.session, opened],
    );
    writes
}

/// Takes `gone` away for an admin (`by`: `key` or `admin`) from the `owner` whose [`look`] this is. With a passkey or
/// a factor that was verified every session of theirs ends and a change of address that waits goes: nobody proves to an
/// admin which of them are the owner's. Without a second step left, the wrong codes that were counted were for secrets
/// that are gone. The caller adds the mail.
pub fn take_away(writes: &mut Writes, owner: Owner, look: &Look, gone: &[Uuid], by: &'static str) {
    writes.add("DELETE FROM auth_private.factors WHERE id = ANY($1::uuid[])", params![array(gone)]);
    let unproven = |id: Uuid| look.factor(id).is_some_and(|factor| !factor.verified);
    let went: Vec<Kind> =
        look.owned().filter(|(id, _)| gone.contains(id) && !unproven(*id)).map(|(_, kind)| kind).collect();
    if went.is_empty() {
        return;
    }
    for kind in went {
        writes.event(owner, look, "way_removed", kind, by);
    }
    if !look.factors.iter().any(|factor| factor.verified && !gone.contains(&factor.id)) {
        let (sql, params) = forgive(owner);
        writes.add(sql, params);
    }
    match owner.ids().0 {
        Some(project) => {
            writes.add(ADDRESS_CHANGES_END, params![look.user, project]);
            writes.end_account(look.user, project);
        }
        // On the pages a change of address needs the session that asked for it.
        None => writes.ends(sessions_sql("user_id = $1"), params![look.user]),
    }
}

/// Takes the whole second step of `owner` away in the console, with the passkeys, which pass it, and unless
/// `keep_password` with their password, which they set again by mail: whoever knows it and talks the support into this
/// is not in with it alone. That holds for the password of the workspace's pages as well, and for the sessions there:
/// with either somebody enters this project. A second step that the person set there guards both, and then they stay
/// ([`Look::pages_password`]). Returns the writes with the place among their results that says, as a boolean, whether
/// something is left to come in with.
pub fn reset(owner: Owner, look: &Look, keep_password: bool) -> (Writes, usize) {
    let mut writes = Writes::default();
    take_away(&mut writes, owner, look, &look.all(), "admin");
    let password = !keep_password;
    let pages = password && look.pages_password;
    let project = owner.ids().0;
    if pages || (password && project.is_none()) {
        writes.add(PERSON_PASSWORD_ENDS.as_str(), params![look.user]);
    }
    if pages {
        writes.ends(sessions_sql("user_id = $1 AND project_id IS NULL"), params![look.user]);
    }
    if let Some(project) = project.filter(|_| password) {
        // After the person's: that one tells the accounts that have none of their own.
        writes.add(ACCOUNT_PASSWORD_ENDS.as_str(), params![look.user, project]);
    }
    writes.mail(owner, look, Change::Reset { password, pages });
    let left = match project {
        Some(project) => writes.add(ACCOUNT_OPENS.as_str(), params![project, look.user]),
        None => writes.add(PERSON_OPENS.as_str(), params![look.user]),
    };
    (writes, left)
}

/// Whether a password or whatever needs none opens an account, and the sign-in pages to a person.
static ACCOUNT_OPENS: LazyLock<String> = LazyLock::new(super::accounts::opens_sql);
static PERSON_OPENS: LazyLock<String> = LazyLock::new(super::users::opens_sql);

/// The own password of the account of user `$1` in project `$2`.
static ACCOUNT_PASSWORD_ENDS: LazyLock<String> = LazyLock::new(|| {
    add_event(
        "own AS (DELETE FROM auth_private.project_passwords \
                  WHERE user_id = $1 AND project_id = $2 RETURNING project_id, user_id), ",
        "SELECT project_id, user_id FROM own",
        "password_ended",
        "admin",
        None,
    )
});

/// The password of the person `$1`: every account of theirs without one of its own had this one.
static PERSON_PASSWORD_ENDS: LazyLock<String> = LazyLock::new(|| {
    add_event(
        "own AS (DELETE FROM auth_private.passwords WHERE user_id = $1 RETURNING user_id), \
         way AS (DELETE FROM auth.identities \
                  WHERE user_id = $1 AND provider = 'password' AND project_id IS NULL), ",
        "SELECT c.project_id, c.user_id FROM auth.consents c JOIN own ON own.user_id = c.user_id \
          WHERE NOT EXISTS (SELECT 1 FROM auth_private.project_passwords pp \
                             WHERE pp.project_id = c.project_id AND pp.user_id = c.user_id)",
        "password_ended",
        "admin",
        None,
    )
});

/// `items` as the text of a Postgres array; none of them has a character that would need quotes.
fn array(items: &[impl ToString]) -> String {
    format!("{{{}}}", items.iter().map(ToString::to_string).collect::<Vec<_>>().join(","))
}

/// Sets the wrong codes of `owner` back, as their new password does and nothing else (auth.md "Limits"). Only for
/// whoever passed this very second step or may remove it: with the mailbox alone somebody sets one new password after
/// the other, and each would give them new tries. So a person's says nothing for the second steps of their accounts.
pub fn forgive(owner: Owner) -> Part {
    match owner {
        Owner::Account { project, id } => {
            part(forgive_account_sql("$1::uuid", "$2::uuid", "true"), params![project, id])
        }
        Owner::Person(id) => part(forgive_person_sql("$1::uuid", "true"), params![id]),
    }
}

/// [`forgive`] of a person, `id` as SQL, while `guard` holds.
pub(crate) fn forgive_person_sql(id: &str, guard: &str) -> String {
    forgive_sql(&format!("uuid_send({id})"), guard)
}

/// [`forgive`] of an account, `project` and `id` as SQL, while `guard` holds.
pub(crate) fn forgive_account_sql(project: &str, id: &str, guard: &str) -> String {
    forgive_sql(&format!("uuid_send({project}) || uuid_send({id})"), guard)
}

fn forgive_sql(key: &str, guard: &str) -> String {
    format!(
        "DELETE FROM auth_private.attempts \
          WHERE kind = 'mfa_user' AND key IN ({key}, {key} || '\\x01'::bytea) AND {guard}"
    )
}

// ------------------------------------------------------------------ challenges

/// What [`challenge`] found.
#[derive(Debug, Deserialize)]
pub struct Challenged {
    pub banned: bool,
    /// The session lasts.
    pub live: bool,
    /// The factor, when the account has it, and whether it is verified.
    pub kind: Option<Kind>,
    pub verified: Option<bool>,
    /// When the new challenge ends, in seconds since 1970; none: nothing was written.
    pub expires_at: Option<i64>,
}

/// A challenge `id` for `factor`, in one round trip: only its session answers it, and only here. Of a factor that is no
/// authenticator there is none, nor at a preview of one that is not verified. None when the account is gone.
pub async fn challenge(conn: &mut Conn, ask: &Ask, factor: Uuid, id: Uuid) -> DbResult<Option<Challenged>> {
    let (project, account) = ask.owner.ids();
    let mut parts = Vec::new();
    if ask.preview.is_none() {
        parts.extend(ask.owner.locks());
    }
    let answer = parts.len();
    parts.push(part(
        CHALLENGE.as_str(),
        params![project, account, ask.session, factor, id, ask.challenge_data(factor), ask.preview.is_some()],
    ));
    parts.push(part(
        format!(
            "DELETE FROM auth_private.challenges WHERE id IN ( \
               SELECT ch.id FROM auth_private.challenges ch JOIN auth_private.sessions s ON s.user_id = ch.user_id \
                WHERE s.id = $1 AND ch.kind = 'factor' AND ch.data ->> 'session' = s.id::text \
                ORDER BY ch.created_at DESC, ch.id DESC OFFSET {CHALLENGES})"
        ),
        params![ask.session],
    ));
    if ask.preview.is_none() {
        parts.push(part(
            "UPDATE auth_private.factors SET last_challenged_at = now() \
              WHERE id = $1 AND EXISTS (SELECT 1 FROM auth_private.challenges WHERE id = $2)",
            params![factor, id],
        ));
    }
    let results = run(conn, parts).await?;
    Ok(results.get(answer).map(rows).transpose()?.and_then(|found| found.into_iter().next()))
}

/// `account`: whose session `$3` asks, the account `$2` of project `$1`; whether a ban keeps it out, and whether the
/// session lasts.
static ASKING: LazyLock<String> = LazyLock::new(|| {
    format!(
        "account AS ( \
           SELECT u.id AS user_id, {PERSON_STATUS} = 'banned' OR NOT ({act}) AS banned, \
                  EXISTS (SELECT 1 FROM auth_private.sessions s \
                           WHERE s.id = $3 AND s.user_id = u.id AND s.expires_at > now()) AS live \
             FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
            WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {PERSON_STATUS} <> 'deleted' AND {consented})",
        act = may_act(Some("$2")),
        consented = consented("c"),
    )
});

/// `$1` project, `$2` account, `$3` session, `$4` factor, `$5` the challenge's id, `$6` its data, `$7` at a preview.
static CHALLENGE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "WITH {asking}, \
              factor AS ( \
                SELECT f.id, f.kind, f.verified_at IS NOT NULL AS verified \
                  FROM auth_private.factors f JOIN account a ON a.user_id = f.user_id \
                 WHERE f.id = $4 AND f.project_id = $1 AND f.kind <> 'passkey'), \
              made AS ( \
                INSERT INTO auth_private.challenges (id, kind, project_id, user_id, data, expires_at) \
                SELECT $5::uuid, 'factor', $1::uuid, a.user_id, $6::jsonb, now() + interval '{CHALLENGE_S} seconds' \
                  FROM account a, factor f \
                 WHERE a.live AND NOT a.banned AND f.kind = 'totp' AND (f.verified OR NOT $7::boolean) \
                RETURNING floor(extract(epoch FROM expires_at))::bigint AS at) \
         SELECT jsonb_build_object('banned', a.banned, 'live', a.live, 'kind', f.kind, 'verified', f.verified, \
                                   'expires_at', (SELECT at FROM made)) \
           FROM account a LEFT JOIN factor f ON true",
        asking = *ASKING,
    )
});

/// Adds the ticket `id` of the person `user`, who has passed the first step on the pages and is asked for a code now:
/// only that person's codes answer it, and `data` waits with it. Returns the place of its row. There is none when they
/// have no second step, or when the `attempt` of their password is over.
pub(crate) fn ticket(writes: &mut Writes, id: Uuid, user: Uuid, data: Value, attempt: Option<&Attempt>) -> usize {
    let mut values = params![id, user, data];
    values.extend(Attempt::params(attempt));
    let made = writes.add(TICKET.as_str(), values);
    writes.add(
        format!(
            "DELETE FROM auth_private.challenges WHERE id IN ( \
               SELECT id FROM auth_private.challenges WHERE user_id = $1 AND kind = 'second_step' \
                ORDER BY created_at DESC, id DESC OFFSET {CHALLENGES})"
        ),
        params![user],
    );
    made
}

static TICKET: LazyLock<String> = LazyLock::new(|| {
    format!(
        "INSERT INTO auth_private.challenges (id, kind, user_id, data, expires_at) \
         SELECT $1::uuid, 'second_step', $2::uuid, $3::jsonb, now() + interval '{TICKET_S} seconds' \
          WHERE {good} AND NOT {gate}",
        good = Attempt::good_sql("$2::uuid", 4),
        gate = pages_gate("$2::uuid", "NULL::uuid"),
    )
});

/// The key of the one mail a day to the person `id` whose right password somebody typed at a project's API, where it
/// opens nothing because of their second step.
pub(crate) fn typed_key(id: Uuid) -> String {
    format!("{}06", Owner::Person(id).key(false))
}

// ------------------------------------------------------------------ new factors

/// Whether mails and pages can show `name` as it is.
pub fn name_fits(name: &str) -> bool {
    name.chars().count() <= MAX_NAME && !name.chars().any(char::is_control)
}

/// An authenticator that is being added. The secret goes to whoever adds it, this once, and is stored sealed.
pub struct Enrolment {
    pub id: Uuid,
    secret: [u8; SECRET_LEN],
}

impl Enrolment {
    pub fn new() -> AppResult<Self> {
        Ok(Self { id: Uuid::now_v7(), secret: crypto::random_array()? })
    }

    /// The secret as people type it (base32).
    pub fn secret(&self) -> String {
        totp::encode_secret(&self.secret)
    }

    /// The address that an authenticator app reads: `issuer` is the name it shows, `account` whose it is.
    pub fn uri(&self, issuer: &str, account: &str) -> String {
        totp::otpauth_uri(&issuer.chars().take(QR_ISSUER).collect::<String>(), account, &self.secret)
    }

    /// Stores it for `owner`, whose [`look`] this is, and first removes those that nobody verified in time.
    pub fn store(
        &self,
        keyring: &Keyring,
        workspace_id: Uuid,
        owner: Owner,
        look: &Look,
        name: &str,
    ) -> AppResult<Writes> {
        let sealed = keyring.seal(&self.secret, Aad::EndUserFactor { workspace_id, factor_id: self.id })?;
        let mut writes = Writes::default();
        let stale: Vec<Uuid> = look.factors.iter().filter(|f| f.stale).map(|f| f.id).collect();
        if !stale.is_empty() {
            writes.add("DELETE FROM auth_private.factors WHERE id = ANY($1::uuid[])", params![array(&stale)]);
        }
        writes.add(
            "INSERT INTO auth_private.factors (id, user_id, project_id, kind, name, key_id, sealed) \
             VALUES ($1, $2, $3, 'totp', $4, $5, decode($6, 'hex'))",
            params![self.id, look.user, owner.ids().0, name, sealed.key_id, HEXLOWER.encode(&sealed.blob)],
        );
        Ok(writes)
    }
}

/// A new set of recovery codes, shown this once.
pub struct RecoveryCodes {
    /// The factor they belong to.
    pub factor: Uuid,
    pub codes: Vec<String>,
}

impl RecoveryCodes {
    /// A set for `owner`, whose [`look`] this is. The first gets the `name`; one that is there keeps its own and its
    /// id, and its old codes end.
    pub fn new(owner: Owner, look: &Look, name: &str) -> AppResult<(Self, Writes)> {
        let mut writes = Writes::default();
        let set = Self::add(&mut writes, owner, look, name)?;
        let first = look.recovery().is_none();
        writes.tell(owner, look, if first { Change::Added(Kind::RecoveryCode) } else { Change::NewCodes });
        Ok((set, writes))
    }

    /// [`Self::new`] among other `writes`, whose mail to the owner is enough.
    pub fn add(writes: &mut Writes, owner: Owner, look: &Look, name: &str) -> AppResult<Self> {
        let factor = match look.recovery() {
            Some(factor) => {
                writes.add("DELETE FROM auth_private.recovery_codes WHERE factor_id = $1", params![factor.id]);
                writes.add("UPDATE auth_private.factors SET updated_at = now() WHERE id = $1", params![factor.id]);
                factor.id
            }
            None => {
                let id = Uuid::now_v7();
                writes.add(
                    "INSERT INTO auth_private.factors (id, user_id, project_id, kind, name, verified_at) \
                     VALUES ($1, $2, $3, 'recovery_code', $4, now())",
                    params![id, look.user, owner.ids().0, name],
                );
                id
            }
        };
        let codes = (0..RECOVERY_CODES).map(|_| crypto::new_recovery_code()).collect::<AppResult<Vec<_>>>()?;
        let hashes: Vec<String> = codes.iter().filter_map(|code| recovery_hash(factor, code)).collect();
        writes.add(
            "INSERT INTO auth_private.recovery_codes (factor_id, hash) SELECT $1, unnest($2::text[])",
            params![factor, array(&hashes)],
        );
        Ok(Self { factor, codes })
    }
}

/// A passkey that a device has just made.
pub struct NewPasskey<'a> {
    pub id: Uuid,
    /// What it is called at first.
    pub name: &'a str,
    pub rp_id: &'a str,
    /// The question that the device answers with it.
    pub asked: Uuid,
    pub device: &'a Added,
}

/// Why a passkey is not added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unfit {
    /// Its question was answered before; `added`: with this very passkey.
    Used { added: bool },
    /// They have it.
    Known,
    /// They have as many as they may have.
    Full,
}

/// `passkeys` are as many as one account or person may have for `rp_id`. Those of a name from before do not count.
pub fn enough(passkeys: &[Passkey], rp_id: &str) -> bool {
    passkeys.iter().filter(|passkey| passkey.may_be_for(rp_id)).count() >= MAX_PASSKEYS
}

/// Adds a passkey for `owner`, whose [`look`] this is and says of [`Answers::Question`] whether it was answered
/// before. When somebody else has it, the change comes to [`Outcome::Taken`]. No session ends: it guards nothing.
/// Returns the place of the new [`Passkey`] in the results.
pub fn add_passkey(owner: Owner, look: &Look, new: &NewPasskey<'_>) -> Result<(usize, Writes), Unfit> {
    let device = new.device;
    let credential_id = HEXLOWER.encode(&device.credential_id);
    let known = look.passkeys.iter().any(|passkey| passkey.credential_id == credential_id);
    if look.challenge.is_some() {
        return Err(Unfit::Used { added: known });
    }
    if known {
        return Err(Unfit::Known);
    }
    if enough(&look.passkeys, new.rp_id) {
        return Err(Unfit::Full);
    }
    let mut writes = Writes::default();
    writes.add(answered_sql("$1::uuid"), params![new.asked]);
    let made = writes.add(
        format!(
            "INSERT INTO auth_private.factors AS f (id, user_id, project_id, kind, name, verified_at, credential_id, \
                                                    public_key, rp_id, sign_count, transports, aaguid, \
                                                    backup_eligible, backed_up, holder_checked) \
             VALUES ($1, $2, $3, 'passkey', $4, now(), decode($5, 'hex'), decode($6, 'hex'), $7, $8, $9, $10, $11, \
                     $12, $13) RETURNING {PASSKEY}"
        ),
        params![
            new.id,
            look.user,
            owner.ids().0,
            new.name,
            credential_id,
            HEXLOWER.encode(&device.public_key),
            new.rp_id,
            device.sign_count,
            json!(device.transports),
            device.aaguid,
            device.backup_eligible,
            device.backed_up,
            device.verified
        ],
    );
    writes.tell(owner, look, Change::Added(Kind::Passkey));
    Ok((made, writes))
}

/// What [`rename_passkey`] found.
#[derive(Debug, Deserialize)]
pub struct Renamed {
    pub banned: bool,
    /// The session lasts.
    pub live: bool,
    /// The passkey, when the account has it.
    pub passkey: Option<Passkey>,
}

/// Gives a passkey of the account another name, in one round trip. None when the account is gone.
pub async fn rename_passkey(conn: &mut Conn, ask: &Ask, passkey: Uuid, name: &str) -> DbResult<Option<Renamed>> {
    let (project, account) = ask.owner.ids();
    conn.query_opt(&RENAME, params![project, account, ask.session, passkey, name]).await
}

/// `$1` project, `$2` account, `$3` session, `$4` passkey, `$5` its new name.
static RENAME: LazyLock<String> = LazyLock::new(|| {
    format!(
        "WITH {asking}, \
              named AS ( \
                UPDATE auth_private.factors f SET name = $5, updated_at = now() FROM account a \
                 WHERE f.id = $4 AND f.user_id = a.user_id AND f.project_id = $1 AND f.kind = 'passkey' \
                   AND a.live AND NOT a.banned \
                RETURNING {PASSKEY} AS passkey) \
         SELECT jsonb_build_object('banned', a.banned, 'live', a.live, 'passkey', (SELECT passkey FROM named)) \
           FROM account a",
        asking = *ASKING,
    )
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyMaterial;

    fn factor(id: u128, kind: Kind, verified: bool) -> Factor {
        Factor {
            id: Uuid::from_u128(id),
            kind,
            name: String::new(),
            verified,
            stale: false,
            key_id: None,
            sealed: None,
            last_step: 0,
        }
    }

    fn look(factors: Vec<Factor>) -> Look {
        Look {
            user: Uuid::from_u128(1),
            banned: false,
            email: None,
            called: None,
            anonymous: false,
            pages_password: false,
            session: None,
            factors,
            passkeys: Vec::new(),
            codes: Vec::new(),
            codes_made: 0,
            owner_wait: 0,
            address_wait: 0,
            codes_wait: 0,
            slow_wait: 0,
            tried: None,
            challenge: None,
        }
    }

    #[test]
    fn a_factor_opens_only_as_itself_and_in_its_workspace() {
        let keyring = Keyring::new(&KeyMaterial { id: "k1".into(), key: [7; 32] }, &[]);
        let (Ok(added), workspace) = (Enrolment::new(), Uuid::from_u128(9)) else { panic!("random") };
        let seal = |id| keyring.seal(&added.secret, Aad::EndUserFactor { workspace_id: workspace, factor_id: id });
        let Ok(sealed) = seal(added.id) else { panic!("sealed") };
        let stored = |id, last_step| Factor {
            id,
            key_id: Some(sealed.key_id.clone()),
            sealed: Some(HEXLOWER.encode(&sealed.blob)),
            last_step,
            ..factor(0, Kind::Totp, true)
        };
        let now = totp::now_unix();
        let Ok(code) = totp::generate(added.secret, now) else { panic!("code") };
        let look = look(Vec::new());
        let step = i64::try_from(now / 30).unwrap_or_default();
        let check = |workspace, factor: &Factor, code: &str| look.check(&keyring, workspace, factor, code).ok();
        let right = Check::Right(Proof { factor: added.id, kind: Kind::Totp, spent: Spent::Step(step) });
        assert_eq!(check(workspace, &stored(added.id, step - 1), &code), Some(right));
        let (left, end) = code.split_at(3);
        assert!(matches!(check(workspace, &stored(added.id, 0), &format!(" {left} {end}\n")), Some(Check::Right(_))));
        assert_eq!(check(workspace, &stored(added.id, step), &code), Some(Check::Used));
        for no in ["", "12345", "1234567", "12345a", "٠١٢٣٤٥"] {
            assert_eq!(check(workspace, &stored(added.id, 0), no), Some(Check::Wrong), "{no}");
        }
        assert_eq!(check(workspace, &stored(Uuid::from_u128(5), 0), &code), None, "another factor's row");
        assert_eq!(check(Uuid::from_u128(8), &stored(added.id, 0), &code), None, "another workspace's");
        let codes = Factor { kind: Kind::RecoveryCode, ..stored(added.id, 0) };
        assert_eq!(check(workspace, &codes, &code), Some(Check::Wrong), "no authenticator");
    }

    #[test]
    fn a_recovery_code_is_taken_as_people_type_it() {
        let (id, code) = (Uuid::from_u128(4), "abcd-efgh-jkmn-pqrs");
        let Some(hash) = recovery_hash(id, code) else { panic!("a code") };
        let look = Look { codes: vec![hash], ..look(vec![factor(4, Kind::RecoveryCode, true)]) };
        for typed in [code, "ABCD-EFGH-JKMN-PQRS", " abcd efgh jkmn pqrs ", "abcdefghjkmnpqrs"] {
            assert!(matches!(look.check_recovery(typed), Check::Right(_)), "{typed}");
        }
        for typed in ["", "abcd-efgh-jkmn-pqrt", "abcd-efgh-jkmn", "123456"] {
            assert_eq!(look.check_recovery(typed), Check::Wrong, "{typed}");
        }
        assert_ne!(recovery_hash(id, code), recovery_hash(Uuid::from_u128(5), code), "bound to its factor");
        let look = Look { codes_wait: 7, ..look };
        assert_eq!(look.check_recovery(code), Check::Locked { limit: "mfa_user", wait: 7 });
        let look = Look { address_wait: 9, ..look };
        assert_eq!(look.check_recovery(code), Check::Locked { limit: "mfa_address", wait: 9 });
    }

    #[test]
    fn a_code_of_an_import_is_counted_before_it_is_looked_at() {
        let (ours, theirs) = ("abcd-efgh-jkmn-pqrs", "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaA");
        let Some(hash) = recovery_hash(Uuid::from_u128(4), ours) else { panic!("a code") };
        let of = |codes: &[&str]| Look {
            codes: codes.iter().map(|&hash| hash.to_owned()).collect(),
            ..look(vec![factor(4, Kind::RecoveryCode, true)])
        };
        let look = of(&[theirs]);
        // It may have an `l`, an `o` and an `i`, unlike ours.
        let slow = || Check::Slow(Slow { code: "abil2345opqrstuv".to_owned(), hashes: vec![theirs.to_owned()] });
        for typed in ["abil2345opqrstuv", " ABIL-2345-OPQR-STUV\n"] {
            assert_eq!(look.check_recovery(typed), slow(), "{typed}");
            assert!(like_recovery(typed));
        }
        for typed in ["", "123456", "abil2345opqr", "abil2345opqrstu8", "abil2345opqrstu\u{e9}", &"a".repeat(33)] {
            assert_eq!(look.check_recovery(typed), Check::Wrong, "{typed}");
            assert!(!like_recovery(typed));
        }
        assert_eq!(of(&[&hash]).check_recovery("abil2345opqrstuv"), Check::Wrong, "none of theirs is there");
        // One's own tries at them count together, whatever the session, and do not lock a code of ours.
        let mut look = Look { slow_wait: 7, ..of(&[theirs, &hash]) };
        assert_eq!(look.check_recovery("abil2345opqrstuv"), Check::Locked { limit: "mfa_user", wait: 7 });
        assert!(matches!(look.check_recovery(ours), Check::Right(_)));
        // The one that was the last to be looked at is not locked by itself.
        look.tried = Some(Tried(Some(theirs.to_owned())));
        let spent = Spent::Code(theirs.to_owned());
        let right = Proof { factor: Uuid::from_u128(4), kind: Kind::RecoveryCode, spent };
        assert_eq!(look.check_recovery("abil2345opqrstuv"), Check::Right(right));
        look.tried = Some(Tried(None));
        assert_eq!(look.check_recovery("abil2345opqrstuv"), Check::Used, "counted already");
        let used = Look { tried: Some(Tried(Some(theirs.to_owned()))), ..of(&[&hash]) };
        assert_eq!(used.check_recovery("abil2345opqrstuv"), Check::Used, "somebody was faster");
    }

    #[test]
    fn the_recovery_codes_go_with_the_last_other_factor() {
        let ids = |ids: &[u128]| ids.iter().map(|id| Uuid::from_u128(*id)).collect::<Vec<_>>();
        let all = look(vec![
            factor(2, Kind::Totp, true),
            factor(3, Kind::Totp, true),
            factor(4, Kind::RecoveryCode, true),
            factor(5, Kind::Totp, false),
        ]);
        assert_eq!(all.go_with(Uuid::from_u128(2)), ids(&[2]));
        assert_eq!(all.go_with(Uuid::from_u128(4)), ids(&[4]));
        let one =
            look(vec![factor(2, Kind::Totp, true), factor(4, Kind::RecoveryCode, true), factor(5, Kind::Totp, false)]);
        assert_eq!(one.go_with(Uuid::from_u128(2)), ids(&[2, 4]), "one that is not verified guards nothing");
        assert_eq!(one.go_with(Uuid::from_u128(4)), ids(&[4]));
        assert!(one.guarded() && !look(vec![factor(5, Kind::Totp, false)]).guarded());
    }

    #[test]
    fn the_wrong_codes_have_a_key_for_each_owner() {
        let (project, id) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let keys = [
            Owner::Account { project, id }.key(false),
            Owner::Account { project, id }.key(true),
            Owner::Account { project: id, id: project }.key(false),
            Owner::Person(id).key(false),
            Owner::Person(project).key(false),
        ];
        assert_eq!(keys[1], format!("{}01", keys[0]));
        let unlike: std::collections::BTreeSet<&String> = keys.iter().collect();
        assert_eq!(unlike.len(), keys.len());
    }

    #[test]
    fn the_longest_names_fit_into_the_picture() {
        let Ok(added) = Enrolment::new() else { panic!("random") };
        let address = format!("{}@{}.example.test", "+".repeat(64), "a".repeat(176));
        assert_eq!(address.len(), 254);
        let uri = added.uri(&"\u{1F600}".repeat(MAX_NAME), &address);
        assert!(crate::qr::svg(&uri, "QR code").is_some(), "{} bytes", uri.len());
    }
}
