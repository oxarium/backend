//! The sign-in flows' reads and writes in the Workspace DB (schemas `auth`
//! and `auth_private`), as `platform` over [`crate::wsdb`]. One round trip
//! per operation; every lookup goes through a primary key or an index of
//! `auth_0002_schema`. Secrets are looked up by their SHA-256 (hex here,
//! `bytea` there) and never stored in clear.

use std::sync::LazyLock;

use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::EnvironmentKind;
use crate::enduser::factors::{Owner, Passed, Proof, Writes, Written, pages_gate, project_gate};
use crate::enduser::not_me::Since;
use crate::enduser::passkeys::{PASSKEY, Used, answered_sql};
use crate::enduser::profile::{self, Metadata, Method, Profile, WayIn, account_of};
use crate::enduser::token::{AAL1, AAL2};
use crate::enduser::users::ACCOUNT_ID;
use crate::params;
use crate::wsdb::{Conn, DbResult, Json, affected, epoch, first, rows, statement};

/// `auth.users` columns the tokens and pages need.
#[derive(Clone, Debug, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub picture: Option<String>,
    pub status: String,
}

impl User {
    pub fn active(&self) -> bool {
        self.status == "active"
    }
}

/// A person's status (`u`, an `auth.users` row) as it holds now: a ban
/// whose end has passed reads `active`. Nothing lifts a ban in the
/// background, so every reader of the status uses this.
macro_rules! person_status {
    () => {
        "CASE WHEN u.status = 'banned' AND u.banned_until <= now() THEN 'active' ELSE u.status END"
    };
}

/// [`person_status!`] for `format!`.
pub(crate) const PERSON_STATUS: &str = person_status!();

/// Whether the project `project` (SQL of a uuid; null: none) bans the
/// person `u` now. Nothing lifts it in the background either.
pub(crate) fn project_banned(project: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM auth.consents pb \
                  WHERE pb.user_id = u.id AND pb.project_id = {project} AND pb.banned_until > now())"
    )
}

/// [`USER_JSON`] whose status is also `banned` while `project` bans them.
pub(crate) fn user_json_in(project: &str) -> String {
    // A holder has no address of its own: its account's in the project.
    format!(
        "jsonb_build_object('id', u.id, \
                            'email', coalesce(u.email, (SELECT c.email FROM auth.consents c \
                                                         WHERE c.user_id = u.id AND c.project_id = {project}), ''), \
                            'email_verified', u.email_verified, \
                            'name', u.name, 'picture', u.picture_url, \
                            'status', CASE WHEN {banned} THEN 'banned' ELSE {PERSON_STATUS} END)",
        banned = project_banned(project)
    )
}

pub(crate) const USER_JSON: &str = concat!(
    "jsonb_build_object('id', u.id, 'email', u.email, 'email_verified', u.email_verified, \
                        'name', u.name, 'picture', u.picture_url, 'status', ",
    person_status!(),
    ")"
);

/// What a password sign-in needs, in one query.
#[derive(Debug, Deserialize)]
pub struct PasswordCheck {
    pub user: Option<User>,
    pub hash: Option<String>,
    /// The project whose account password `hash` is; `None`: the person's.
    #[serde(default)]
    hash_project: Option<Uuid>,
    /// Since when it is this password ([`Attempt::set_at`]).
    #[serde(default)]
    pub set_at: Option<String>,
    pub user_failures: i64,
    pub address_failures: i64,
    /// At a project's API: the password of the newest sign-up that waits
    /// for the address there.
    #[serde(default)]
    pub waiting_hash: Option<String>,
    /// At a project's API: an account without a person waits there for the
    /// address, other than `user`'s (it joins them on a right password).
    #[serde(default)]
    pub waits: bool,
    /// At a project's API: it is the person's password, and they have a
    /// second step. So it counts as wrong, all the way
    /// (docs/auth-parity.md section 4, rule 4).
    #[serde(default)]
    pub guarded: bool,
}

impl PasswordCheck {
    /// Where the checked hash came from.
    pub fn source(&self) -> HashSource {
        HashSource { project: self.hash_project, old: self.hash.clone() }
    }
}

/// The row of a checked hash ([`PasswordCheck::source`]).
#[derive(Debug)]
pub struct HashSource {
    project: Option<Uuid>,
    old: Option<String>,
}

impl HashSource {
    /// A new hash of the checked password, to go back to the row it was
    /// read from and to no other: an account's password never becomes the
    /// person's (docs/auth-parity.md section 4, rule 1).
    pub fn rehash(self, new: String) -> Option<Rehash> {
        Some(Rehash { project: self.project, old: self.old?, new })
    }
}

/// A rehash of a checked password ([`PasswordCheck::rehash`]): its row
/// (the person's, or an account's of `project`) and the hash it replaces.
/// The write changes nothing when the password changed since the check, and
/// `updated_at` stays: it is still the same password.
#[derive(Debug)]
pub struct Rehash {
    project: Option<Uuid>,
    old: String,
    new: String,
}

impl Rehash {
    /// The update; with `opened`, only while session `$2` exists. `$1` user,
    /// `$3` new hash, `$4` old hash, `$5` project.
    pub fn statement(&self, user_id: Uuid, session: Option<Uuid>) -> (String, Vec<Option<String>>) {
        // Every parameter is used, so that each has a type.
        let opened = if session.is_some() { OPENED } else { "$2::uuid IS NULL" };
        let sql = match self.project {
            None => format!(
                "UPDATE auth_private.passwords SET hash = $3 \
                  WHERE user_id = $1 AND hash = $4 AND $5::uuid IS NULL AND {opened}"
            ),
            Some(_) => format!(
                "UPDATE auth_private.project_passwords SET hash = $3 \
                  WHERE user_id = $1 AND project_id = $5::uuid AND hash = $4 AND {opened}"
            ),
        };
        (sql, params![user_id, session, &self.new, &self.old, self.project])
    }
}

/// Where a password is typed (docs/auth-parity.md section 4, rule 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordWay {
    /// A project's API: the project's account with the address, else the
    /// person; the account's own password, else the person's.
    Api,
    /// The workspace's pages: the person and their password.
    Pages,
    /// A closed project's API: as [`Self::Api`], but the person only when
    /// an account with the address is here, joined or waiting; a person
    /// without one is an unknown address (auth.md `signup`, rule 5).
    ApiClosed,
}

/// SQL of the one password that opens something for the user `user`: at the
/// API of `project` the account's own, else the person's, and with a null
/// `project`, on the workspace's pages, the person's. The person's is
/// `guarded` at an API once they have a second step on the pages.
fn password_sql(user: &str, project: &str) -> String {
    format!(
        "(SELECT h.hash, h.project_id, h.updated_at, \
                 CASE WHEN h.project_id IS NULL AND {project} IS NOT NULL THEN NOT {gate} ELSE false END AS guarded \
            FROM (SELECT * FROM ( \
                    SELECT pp.hash, pp.project_id, pp.updated_at, 0 AS o FROM auth_private.project_passwords pp \
                     WHERE pp.project_id = {project} AND pp.user_id = {user} \
                    UNION ALL \
                    SELECT p.hash, NULL::uuid, p.updated_at, 1 FROM auth_private.passwords p \
                     WHERE p.user_id = {user}) b ORDER BY o LIMIT 1) h)",
        gate = pages_gate(user, "NULL::uuid"),
    )
}

/// With `project`, the user reads `banned` while that project bans them.
/// One hash is read: the one this attempt is checked against.
pub async fn password_check(
    conn: &mut Conn,
    email: &str,
    user_key: &str,
    address_key: &str,
    project: Option<Uuid>,
    way: PasswordWay,
) -> DbResult<PasswordCheck> {
    let window = super::limits::FAILURE_WINDOW_MIN;
    // `who`: at a project's API the account with the address in that
    // project (`consents_project_email_key`), else the person with it. An
    // account whose sign-up waits is not yet one: a stranger's sign-up
    // does not lock the person out (auth.md "Sign-up").
    let sql = format!(
        "WITH who AS (SELECT coalesce( \
                        (SELECT c.user_id FROM auth.consents c \
                          WHERE $5::boolean AND c.project_id = $4::uuid AND c.email = $1 \
                            AND NOT EXISTS (SELECT 1 FROM auth_private.challenges ch \
                                             WHERE ch.kind = 'signup' AND ch.project_id = $4::uuid \
                                               AND ch.user_id = c.user_id AND ch.consumed_at IS NULL)), \
                        (SELECT u.id FROM auth.users u \
                          WHERE u.email = $1 \
                            AND (NOT $6::boolean \
                                 OR EXISTS (SELECT 1 FROM auth.consents w \
                                             WHERE w.project_id = $4::uuid AND w.email = $1)))) AS id), \
              pw AS (SELECT * FROM {password} p) \
         SELECT jsonb_build_object( \
           'user', (SELECT {user} FROM auth.users u WHERE u.id = (SELECT id FROM who)), \
           'hash', (SELECT hash FROM pw), 'hash_project', (SELECT project_id FROM pw), \
           'set_at', (SELECT updated_at FROM pw), 'guarded', coalesce((SELECT guarded FROM pw), false), \
           'waits', $5::boolean AND EXISTS (SELECT 1 FROM auth.consents w JOIN auth.users h ON h.id = w.user_id \
                                             WHERE w.project_id = $4::uuid AND w.email = $1 AND h.email IS NULL \
                                               AND w.user_id IS DISTINCT FROM (SELECT id FROM who)), \
           'waiting_hash', (SELECT ch.password_hash FROM auth_private.challenges ch \
                             WHERE $5::boolean AND ch.kind = 'signup' AND ch.project_id = $4::uuid AND ch.email = $1 \
                               AND ch.consumed_at IS NULL AND ch.expires_at > now() \
                             ORDER BY ch.created_at DESC LIMIT 1), \
           'user_failures', (SELECT count(*) FROM auth_private.attempts \
                              WHERE kind = 'password_user' AND key = decode($2, 'hex') AND at > now() - interval '{window} minutes'), \
           'address_failures', (SELECT count(*) FROM auth_private.attempts \
                              WHERE kind = 'password_address' AND key = decode($3, 'hex') AND at > now() - interval '{window} minutes'))",
        user = user_json_in("$4::uuid"),
        password = password_sql("(SELECT id FROM who)", "CASE WHEN $5::boolean THEN $4::uuid END"),
    );
    let api = way != PasswordWay::Pages;
    let closed = way == PasswordWay::ApiClosed;
    conn.query_one(&sql, params![email, user_key, address_key, project, api, closed]).await
}

/// Counts a failed password attempt for the user (by email) and the
/// address. It was the right password of the person `typed`: they hear of it
/// by mail at most once a day, and it returns whether they do now and what
/// the button of that mail needs. Without one the same statements run, so the
/// time it takes tells nothing.
pub async fn password_failed(
    conn: &mut Conn,
    user_key: &str,
    address_key: &str,
    typed: Option<Uuid>,
) -> DbResult<(bool, Option<Since>)> {
    let mut writes = Writes::default();
    writes.add(
        "INSERT INTO auth_private.attempts (kind, key) VALUES ('password_user', decode($1, 'hex')), \
                                                             ('password_address', decode($2, 'hex'))",
        params![user_key, address_key],
    );
    let claimed = claim_notice(&mut writes, typed.map(super::factors::typed_key).as_deref());
    writes.since(Owner::Person(typed.unwrap_or_default()));
    let written = writes.run(conn).await?;
    Ok((written.wrote(claimed), written.since))
}

/// Claims the user's "was this you?" email of the day (auth.md "Limits"):
/// `true` when none was sent in the last 24 h.
pub async fn lockout_notice_claim(conn: &mut Conn, user_key: &str) -> DbResult<bool> {
    let mut writes = Writes::default();
    let claimed = claim_notice(&mut writes, Some(user_key));
    Ok(writes.run(conn).await?.wrote(claimed))
}

/// Adds the claim of the one mail a day under `key`, and returns its place:
/// it writes a row when none was sent in the last 24 h. Guesses sent together
/// may claim at once: a lock on the key, held to the end of the transaction,
/// lets the second see the first one's row.
fn claim_notice(writes: &mut Writes, key: Option<&str>) -> usize {
    writes.add("SELECT pg_advisory_xact_lock(hashtextextended('lockout_notice:' || $1, 0))", params![key]);
    writes.add(
        "INSERT INTO auth_private.attempts (kind, key) SELECT 'lockout_notice', decode($1, 'hex') \
          WHERE $1 IS NOT NULL \
            AND NOT EXISTS (SELECT 1 FROM auth_private.attempts WHERE kind = 'lockout_notice' \
                               AND key = decode($1, 'hex') AND at > now() - interval '1 day')",
        params![key],
    )
}

/// Gives a ban kept for `address` back (docs/auth-parity.md "A ban
/// outlives what its user deletes"): with `project` `None` the
/// workspace's to the person with the address, else that project's to
/// the account with the address there (`consents_project_email_key`: also
/// an account whose holder has no address). For the pipeline that made the person or the
/// account, after it was made; a row goes once it is given back, a longer
/// ban stays. The one place that reads `auth_private.kept_bans`.
pub(crate) fn give_back_bans(
    macs: &super::flow::Macs,
    address: &str,
    project: Option<Uuid>,
) -> (String, Vec<Option<String>>) {
    let gone = "DELETE FROM auth_private.kept_bans d USING given \
                 WHERE d.project_id IS NOT DISTINCT FROM given.project_id AND d.address_hash = given.address_hash";
    let Some(project) = project else {
        return (
            format!(
                "WITH given AS ( \
               UPDATE auth.users u SET status = 'banned', updated_at = now(), \
                      banned_until = CASE WHEN {PERSON_STATUS} = 'banned' \
                                           AND (u.banned_until IS NULL OR u.banned_until >= k.banned_until) \
                                          THEN u.banned_until \
                                          ELSE nullif(k.banned_until, 'infinity') END \
                 FROM auth_private.kept_bans k \
                WHERE u.email = $1 AND k.project_id IS NULL AND k.address_hash = decode($2, 'hex') \
                  AND k.banned_until > now() \
               RETURNING k.project_id, k.address_hash) \
             {gone}"
            ),
            params![address, macs.kept_ban(None, address)],
        );
    };
    (
        format!(
            "WITH given AS ( \
                   UPDATE auth.consents c SET banned_until = greatest(c.banned_until, k.banned_until), \
                          updated_at = now() \
                     FROM auth_private.kept_bans k \
                    WHERE c.project_id = $3 AND c.email = $1 \
                      AND k.project_id = $3 AND k.address_hash = decode($2, 'hex') AND k.banned_until > now() \
                   RETURNING k.project_id, k.address_hash) \
                 {gone}"
        ),
        params![address, macs.kept_ban(Some(project), address), project],
    )
}

/// Marks the address `$1` proven and, the first time, ends the person's
/// [`super::member::STRANGER_TABLES`] rows and the address's waiting codes,
/// in one statement.
fn first_proof_sql() -> String {
    let ends: String = super::member::STRANGER_TABLES
        .iter()
        .enumerate()
        .map(|(i, t)| format!("d{i} AS (DELETE FROM {t} x USING proven WHERE x.user_id = proven.id), "))
        .collect();
    format!(
        "WITH proven AS (UPDATE auth.users SET email_verified = true, updated_at = now() \
                          WHERE email = $1 AND NOT email_verified RETURNING id), \
              {ends}\
              codes AS (DELETE FROM auth_private.codes c USING proven \
                         WHERE c.email = $1 AND c.consumed_at IS NULL) \
         SELECT count(*) FROM proven"
    )
}

/// The user of a verified email: found, or created when `create` (sign-up
/// allowed). The email is verified from now on and the identity recorded,
/// and a ban kept for the address is given back.
pub async fn user_by_verified_email(
    conn: &mut Conn,
    macs: &super::flow::Macs,
    email: &str,
    create: bool,
    provider: &str,
    project: Option<Uuid>,
) -> DbResult<Option<User>> {
    let given = give_back_bans(macs, email, None);
    let first_proof = first_proof_sql();
    let mut statements = vec![
        // An account that waits for the address in `project` makes its
        // person even when sign-ups are closed: signing in to it is no
        // sign-up (docs/auth-parity.md rule 2; it joins afterwards).
        statement(
            "INSERT INTO auth.users (id, email, email_verified) SELECT $1::uuid, $2::text, true \
              WHERE $3::boolean \
                 OR EXISTS (SELECT 1 FROM auth.consents c JOIN auth.users h ON h.id = c.user_id \
                             WHERE c.project_id = $4::uuid AND c.email = $2::text AND h.email IS NULL) \
             ON CONFLICT (email) DO NOTHING",
            params![Uuid::now_v7(), email, create, project],
        ),
        // The first proof of the address ends what was set before it
        // (docs/auth-parity.md rule 3): whoever typed the address then may
        // not own it. The code in use is consumed already; an ordinary
        // sign-in (proven before) changes nothing here. The row is locked
        // first ([`USER_HELD`]).
        statement("SELECT 1 FROM auth.users WHERE email = $1 AND NOT email_verified FOR NO KEY UPDATE", params![email]),
        statement(&first_proof, params![email]),
        statement(
            "INSERT INTO auth.identities (user_id, provider, subject) SELECT id, $2::text, $1::text FROM auth.users \
             WHERE email = $1 ON CONFLICT DO NOTHING",
            params![email, provider],
        ),
    ];
    statements.push(statement(&given.0, given.1.clone()));
    // A sign-in with proof here ends the password that waits for the
    // address without an account (auth.md "Sign-up").
    statements.push(statement(
        "DELETE FROM auth_private.challenges WHERE kind = 'signup' AND project_id = $1::uuid AND email = $2 \
            AND user_id IS NULL",
        params![project, email],
    ));
    let select = format!("SELECT {USER_JSON} FROM auth.users u WHERE u.email = $1");
    statements.push(statement(&select, params![email]));
    let results = conn.run(&statements).await?;
    Ok(results.last().map(rows::<User>).transpose()?.and_then(|r| r.into_iter().next()))
}

/// Events that an account keeps, the newest ones.
pub(crate) const EVENTS_KEPT: i64 = 100;

/// Deletes all but the newest [`EVENTS_KEPT`] events of each account that the
/// CTE `ev` has just added one to (the index on the account serves it), so no
/// sweep reads the table. That one is not visible to it: 99 older ones stay.
fn old_events_go() -> String {
    format!(
        "DELETE FROM auth_private.account_events e \
          USING (SELECT DISTINCT project_id, user_id FROM ev) a \
          WHERE e.project_id = a.project_id AND e.user_id = a.user_id AND {goes} \
            AND e.id IN (SELECT x.id FROM auth_private.account_events x \
                          WHERE x.project_id = a.project_id AND x.user_id = a.user_id \
                          ORDER BY x.at DESC OFFSET {older})",
        goes = super::not_me::event_goes(),
        older = EVENTS_KEPT - 1,
    )
}

/// The one statement that records an event: kind `kind`
/// (`EndUserEvent.kind`) for each account `(project_id, user_id)` of
/// `accounts`, after the CTEs `with` (each ending in `, `). `by` and `way`
/// go into its data. Old ones go in the same statement
/// ([`old_events_go`]). `kind`, `by` and `way` are constants of the
/// code, never request text.
pub(crate) fn add_event(
    with: &str,
    accounts: &str,
    kind: &'static str,
    by: &'static str,
    way: Option<&'static str>,
) -> String {
    let way = way.map_or(String::new(), |w| format!(", 'way', '{w}'"));
    format!(
        "WITH {with}ev AS (INSERT INTO auth_private.account_events (id, project_id, user_id, kind, data) \
                     SELECT gen_random_uuid(), a.project_id, a.user_id, '{kind}', \
                            jsonb_build_object('by', '{by}'{way}) \
                       FROM ({accounts}) a RETURNING project_id, user_id) \
         {}",
        old_events_go()
    )
}

/// Whoever writes a password, or opens a session with one, holds the row of
/// its user `$1` first. So a sign-in that has begun to write is seen by the
/// new password, which ends its session, and one that comes later sees the
/// new password ([`Attempt`]).
pub(crate) const USER_HELD: &str = "SELECT 1 FROM auth.users WHERE id = $1 FOR NO KEY UPDATE";

/// Adds the new password `hash` of the person `user` with the address
/// `email`: every session of theirs ends (auth.md "Recovery": a new password
/// signs the user out everywhere else) but `session`, the one that asks for
/// it or opens with it. Without that one nothing is written: it did not open,
/// or whoever set a new password first signed it out. The person's row is
/// held before ([`USER_HELD`]).
pub(crate) fn new_password(writes: &mut Writes, user: Uuid, hash: &str, email: &str, session: Uuid) {
    let set = add_event(
        "pw AS (INSERT INTO auth_private.passwords (user_id, hash) \
                SELECT $1::uuid, $2::text \
                 WHERE EXISTS (SELECT 1 FROM auth_private.sessions \
                                WHERE id = $4::uuid AND user_id = $1::uuid AND expires_at > now()) \
                ON CONFLICT (user_id) DO UPDATE SET hash = EXCLUDED.hash, updated_at = now() RETURNING user_id), \
         way AS (INSERT INTO auth.identities (user_id, provider, subject, set_by) \
                 SELECT user_id, 'password', $3::text, 'user' FROM pw ON CONFLICT DO NOTHING), ",
        "SELECT c.project_id, c.user_id FROM auth.consents c JOIN pw ON pw.user_id = c.user_id",
        "password_set",
        "user",
        None,
    );
    writes.add(set, params![user, hash, email, session]);
    writes.since(Owner::Person(user));
    let others = format!("user_id = $1 AND id <> $3::uuid AND {PASSWORD_IS_SET}");
    writes.ends(super::ended::sessions_sql(&others), params![user, hash, session]);
}

/// `$2` is the hash of the person `$1`'s password.
const PASSWORD_IS_SET: &str = "EXISTS (SELECT 1 FROM auth_private.passwords WHERE user_id = $1 AND hash = $2)";

/// [`new_password`] for somebody who is signed in and, when they have a second
/// step, passed it lately (`/account`): so it sets their wrong codes back
/// ([`super::factors::forgive`]). Counts their passkeys for the pages of the name `passkeys`. `None` when `session` has
/// ended meanwhile.
pub async fn set_password(
    conn: &mut Conn,
    user: Uuid,
    hash: &str,
    email: &str,
    session: Uuid,
    passkeys: Option<&str>,
) -> DbResult<Option<Written>> {
    let mut writes = Writes::default();
    writes.add(USER_HELD, params![user]);
    new_password(&mut writes, user, hash, email, session);
    writes.add(super::factors::forgive_person_sql("$1", PASSWORD_IS_SET), params![user, hash]);
    let answer = writes.add(format!("SELECT to_jsonb({PASSWORD_IS_SET})"), params![user, hash]);
    if let Some(name) = passkeys {
        writes.count_passkeys(user, name);
    }
    let written = writes.run(conn).await?;
    let is_set = written.results.get(answer).map(rows::<bool>).transpose()?.is_some_and(|is_set| is_set == [true]);
    Ok(is_set.then_some(written))
}

// ------------------------------------------------------------------ sessions

/// How somebody came in, as their session keeps it ([`WayIn`] reads it).
#[derive(Clone, Copy)]
pub struct Way<'a> {
    /// `pwd`, `otp`, `recovery`, `admin_link`, `anonymous`, `passkey`, `fed` (a provider at the pages) or `oauth` (one
    /// that an app asked for).
    pub amr: &'a str,
    /// The login with that provider.
    pub login: Option<Login<'a>>,
    /// What that passkey has signed, which opens one session.
    pub passkey: Option<&'a Used>,
    /// When they proved their address, in seconds, where that waited for a new password: once somebody has said "that
    /// was not me" after it, it is good for nothing.
    pub proved_at: Option<i64>,
}

/// A provider's login, as `auth.identities` keeps it.
#[derive(Clone, Copy)]
pub struct Login<'a> {
    /// The key of the provider.
    pub provider: &'a str,
    /// `None` for a preset.
    pub issuer: Option<&'a str>,
    pub subject: &'a str,
}

impl<'a> Way<'a> {
    pub fn fed(login: Login<'a>) -> Self {
        Self { login: Some(login), ..Self::from("fed") }
    }

    pub fn oauth(login: Login<'a>) -> Self {
        Self { login: Some(login), ..Self::from("oauth") }
    }

    pub fn passkey(used: &'a Used) -> Self {
        Self { passkey: Some(used), ..Self::from(PASSKEY) }
    }
}

impl<'a> From<&'a str> for Way<'a> {
    fn from(amr: &'a str) -> Self {
        Self { amr, login: None, passkey: None, proved_at: None }
    }
}

/// One password sign-in between its check and the write that opens its
/// session. It hashes without a connection: meanwhile others may have failed
/// and somebody may have set a new password, so the write looks again.
#[derive(Debug, Clone)]
pub struct Attempt {
    /// The keys of its failures: the typed address and the client's address.
    /// The check counts under them, and so do the write and a failure after
    /// it; nothing builds them again from the user, whose address may not be
    /// the one that was typed.
    pub user_key: String,
    pub address_key: String,
    /// Since when the password that it was checked against is the password.
    pub set_at: Option<String>,
    /// The project at whose API it was typed, where the account's own
    /// password goes before the person's.
    pub project: Option<Uuid>,
}

impl Attempt {
    /// SQL: nothing has come between the attempt of the user `user` and this
    /// statement, which runs after [`USER_HELD`]: its failures are still
    /// under their limits (a burst cannot pass them), and the password that
    /// was typed still counts. Its four parameters ([`Self::params`]) begin
    /// with `$at`; all of them null: no password was typed.
    pub(crate) fn good_sql(user: &str, at: usize) -> String {
        let window = super::limits::FAILURE_WINDOW_MIN;
        let under = |kind: &str, at: usize, limit: i64| {
            format!(
                "(SELECT count(*) FROM auth_private.attempts \
                   WHERE kind = '{kind}' AND key = decode(${at}, 'hex') \
                     AND at > now() - interval '{window} minutes') < {limit}"
            )
        };
        format!(
            "{} AND {} AND (${at}::text IS NULL \
                           OR ${set_at}::timestamptz = (SELECT p.updated_at FROM {password} p WHERE NOT p.guarded))",
            under("password_user", at, super::limits::USER_FAILURES),
            under("password_address", at + 1, super::limits::ADDRESS_FAILURES),
            set_at = at + 2,
            password = password_sql(user, &format!("${}::uuid", at + 3)),
        )
    }

    /// What is left of one on the workspace's pages that was good, once its
    /// person has passed their second step: `set_at` still counts.
    pub(crate) fn waited(set_at: String) -> Self {
        Self { user_key: String::new(), address_key: String::new(), set_at: Some(set_at), project: None }
    }

    pub(crate) fn params(attempt: Option<&Self>) -> [Option<String>; 4] {
        attempt.map_or([None, None, None, None], |a| {
            [
                Some(a.user_key.clone()),
                Some(a.address_key.clone()),
                a.set_at.clone(),
                a.project.map(|project| project.to_string()),
            ]
        })
    }

    /// Adds the count of the attempt of the user `user` as a failure, if it
    /// is over by now. Returns the place.
    pub(crate) fn failed_if_over(&self, writes: &mut Writes, user: Uuid) -> usize {
        let mut values = params![user];
        values.extend(Self::params(Some(self)));
        writes.add(
            format!(
                "INSERT INTO auth_private.attempts (kind, key) \
                 SELECT v.kind, decode(v.key, 'hex') \
                   FROM (VALUES ('password_user', $2::text), ('password_address', $3::text)) v (kind, key) \
                  WHERE ({}) IS NOT TRUE",
                Self::good_sql("$1::uuid", 2)
            ),
            values,
        )
    }

    /// Counts the attempt as a failure: a wrong password, or a right one
    /// that is over, which is answered like a wrong one.
    pub(crate) async fn failed(&self, conn: &mut Conn) -> DbResult<()> {
        password_failed(conn, &self.user_key, &self.address_key, None).await.map(|_| ())
    }
}

pub struct NewSession<'a> {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: &'a str,
    pub way: Way<'a>,
    pub ip: Option<String>,
    pub user_agent: Option<&'a str>,
    /// The session this browser had before (replaced: a new token on every
    /// sign-in, never a fixed one).
    pub replaces: Option<&'a str>,
    /// A password sign-in: the session opens only while the attempt is good.
    pub attempt: Option<&'a Attempt>,
    /// The project of a session opened at its API: no cookie of the pages
    /// finds it. `None`: the person's single sign-on of the pages.
    pub project_id: Option<Uuid>,
    /// The person's second step, passed on the pages.
    pub step: Option<&'a Proof>,
}

/// Adds the statements that open session `s`, in this order: with a password,
/// a login or a passkey and on the pages the user's row held ([`USER_HELD`];
/// whoever removes a passkey holds it too, before the passkey), the session,
/// the replaced one ended (only when there is one: a statement whose key is
/// mostly NULL would never get a generic plan), the user's `last_seen_at`.
/// Returns the place of the session's own: it writes nothing when the
/// [`Attempt`] is over, the login is gone or the passkey's answer was used
/// before, nor on the pages for a person whose second step is not passed
/// ([`pages_gate`]), and then no later statement does anything.
pub(crate) fn enter(writes: &mut Writes, s: &NewSession<'_>) -> usize {
    let Way { amr, login, passkey, proved_at } = s.way;
    if s.attempt.is_some() || login.is_some() || passkey.is_some() || s.project_id.is_none() {
        writes.add(USER_HELD, params![s.user_id]);
    }
    let mut session = params![s.id, s.user_id, s.token_hash, amr, s.ip, s.user_agent, s.project_id];
    let opened = if let Some(used) = passkey {
        session.extend(used.params());
        writes.add(PASSKEY_SESSION_INSERT.as_str(), session)
    } else {
        session.extend(params![login.map(|login| login.provider)]);
        session.extend(Attempt::params(s.attempt));
        session.extend(params![s.step.map(|step| step.factor), s.step.map(|step| step.kind.method())]);
        session.extend(params![login.and_then(|login| login.issuer), login.map(|login| login.subject)]);
        if let Some(at) = proved_at {
            session.extend(params![at]);
            writes.add(WAITED_SESSION_INSERT.as_str(), session)
        } else {
            writes.add(SESSION_INSERT.as_str(), session)
        }
    };
    if let Some(replaces) = s.replaces {
        writes.ends(SESSION_REPLACED.as_str(), params![replaces, s.id]);
    }
    writes.add(SESSION_USER_SEEN.as_str(), params![s.user_id, s.id]);
    opened
}

/// The session of [`enter`], whose columns up to the project are `$1` to `$7`. The rest is SQL: its `methods`, the
/// second step's factor, method and time, and what all of it hangs on.
fn session_insert(methods: &str, step: &str, from: &str) -> String {
    let days = super::flow::SSO_MAX_AGE / 86_400;
    format!(
        "INSERT INTO auth_private.sessions (id, user_id, token_hash, amr, ip, user_agent, expires_at, project_id, \
                                            methods, step_factor, step_method, step_at) \
         SELECT $1::uuid, $2::uuid, decode($3, 'hex'), string_to_array($4, ','), $5::text, left($6, 300), \
                now() + interval '{days} days', $7::uuid, {methods}, {step} {from}"
    )
}

/// `$8`, `$15` and `$16` the [`Login`], which still has to be the user's, `$9` to `$12` the [`Attempt`], `$13` and
/// `$14` the second step's factor and method.
static SESSION_INSERT: LazyLock<String> = LazyLock::new(|| {
    session_insert(
        "CASE WHEN $8::text IS NULL THEN '[]'::jsonb \
              ELSE jsonb_build_array(jsonb_build_object('method', 'oauth', 'provider', $8::text, \
                                                        'timestamp', floor(extract(epoch FROM now()))::bigint)) END",
        "$13::uuid, $14::text, CASE WHEN $13::uuid IS NOT NULL THEN now() END",
        &format!(
            "WHERE {good} AND ($7::uuid IS NOT NULL OR {gate}) \
               AND ($16::text IS NULL \
                    OR EXISTS (SELECT 1 FROM auth.identities i \
                                WHERE i.provider = $8::text AND i.issuer IS NOT DISTINCT FROM $15::text \
                                  AND i.subject = $16::text AND i.user_id = $2::uuid \
                                  AND (i.project_id IS NULL OR i.project_id = $7::uuid)))",
            good = Attempt::good_sql("$2::uuid", 9),
            gate = pages_gate("$2::uuid", "$13::uuid"),
        ),
    )
});

/// [`SESSION_INSERT`] of a person who proved their address at `$17` and has not said since that they were not it.
static WAITED_SESSION_INSERT: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{} AND NOT EXISTS (SELECT 1 FROM auth_private.account_events e \
                             WHERE e.user_id = $2::uuid AND e.project_id IS NULL AND e.kind = 'not_me' \
                               AND e.at > to_timestamp($17::bigint))",
        SESSION_INSERT.as_str()
    )
});

/// The session that a passkey opens; `$8` to `$13` are [`Used::params`]. What its device has signed counts once: the
/// random part of the question is written down as the id of a row, and of two such calls, also at the same moment, the
/// second finds it there. The passkey has to be there still, under the name that was asked for, with a counter that
/// goes up where it has one. On the pages it is both steps, and only when the device has checked who holds it.
static PASSKEY_SESSION_INSERT: LazyLock<String> = LazyLock::new(|| {
    let insert = session_insert(
        "jsonb_build_array(jsonb_build_object('method', 'passkey', 'factor', used.id, \
                                              'timestamp', floor(extract(epoch FROM now()))::bigint))",
        "CASE WHEN $7::uuid IS NULL THEN used.id END, CASE WHEN $7::uuid IS NULL THEN 'passkey' END, \
         CASE WHEN $7::uuid IS NULL THEN now() END",
        &format!("FROM used WHERE $7::uuid IS NOT NULL OR ($13::boolean AND {})", pages_gate("$2::uuid", "$9::uuid")),
    );
    format!(
        "WITH asked AS ({answered} ON CONFLICT DO NOTHING RETURNING id), \
              used AS (UPDATE auth_private.factors f \
                          SET sign_count = $11::bigint, backed_up = $12::boolean, last_used_at = now(), \
                              rp_id = $10::text \
                         FROM asked \
                        WHERE f.id = $9::uuid AND f.user_id = $2::uuid AND f.kind = 'passkey' \
                          AND f.project_id IS NOT DISTINCT FROM $7::uuid \
                          AND (f.rp_id = $10::text OR f.rp_id IS NULL) \
                          AND (f.sign_count < $11::bigint OR (f.sign_count = 0 AND $11::bigint = 0)) \
                       RETURNING f.id) \
         {insert}",
        answered = answered_sql("$8::uuid"),
    )
});

static SESSION_REPLACED: LazyLock<String> =
    LazyLock::new(|| super::ended::sessions_sql(&format!("token_hash = decode($1, 'hex') AND {OPENED}")));

static SESSION_USER_SEEN: LazyLock<String> =
    LazyLock::new(|| format!("UPDATE auth.users SET last_seen_at = now() WHERE id = $1 AND {OPENED}"));

/// The assignment that marks an account seen on a preview environment the
/// first time a session opens there (`env`: SQL of the environment kind);
/// a project's preview login reads only such accounts.
fn preview_seen(env: &str) -> String {
    format!(
        "preview_seen_at = CASE WHEN {env}::text = 'preview' THEN coalesce(preview_seen_at, now()) \
                                ELSE preview_seen_at END"
    )
}

/// The session `$2` exists (it opened in this transaction).
const OPENED: &str = "EXISTS (SELECT 1 FROM auth_private.sessions WHERE id = $2::uuid)";

/// A sign-in that opens a session for a project's app (docs/auth-parity.md
/// rule 3.1): everything it writes, in one round trip and one transaction.
pub struct Opening<'a> {
    pub session: NewSession<'a>,
    pub refresh: NewRefresh<'a>,
    /// The session whose second step it takes over (`linkIdentity`).
    pub step_of: Option<Uuid>,
    /// A new hash of the checked password (made with older parameters).
    pub rehash: Option<&'a Rehash>,
    /// [`give_back_bans`] of the project, for an account made here.
    pub give_back: (String, Vec<Option<String>>),
    /// The project takes new accounts; else only an account it has opens.
    pub open: bool,
}

/// Opens a session ([`enter`]) with the user's consent to the
/// project (the first one queues `user.created`) and its first refresh
/// token, stores a rehash, and answers what the tokens need. `None`: its
/// [`Attempt`] is over and nothing was written.
pub async fn open_session(conn: &mut Conn, o: &Opening<'_>) -> DbResult<Option<Granted>> {
    let (s, r) = (&o.session, &o.refresh);
    let mut writes = Writes::default();
    enter(&mut writes, s);
    let consent = if o.open { OPENING_CONSENT_OPEN.as_str() } else { OPENING_CONSENT.as_str() };
    writes.add(consent, params![s.user_id, r.project_id, r.scope, Uuid::now_v7(), s.id]);
    writes.add(o.give_back.0.clone(), o.give_back.1.clone());
    writes.add(OPENING_SEEN.as_str(), params![s.user_id, s.id, r.project_id, r.env]);
    writes.add(REFRESH_INSERT.as_str(), insert_refresh(r, false));
    if let Some((sql, params)) = o.rehash.map(|rehash| rehash.statement(s.user_id, Some(s.id))) {
        writes.add(sql, params);
    }
    if let Some(asked) = o.step_of {
        writes.add(super::factors::STEP_TAKEN.as_str(), params![r.id, asked]);
    }
    writes.add(OPENING_ANSWER.as_str(), params![r.id]);
    first(writes.run(conn).await?.results.pop())
}

/// The consent of [`open_session`], for a project that takes new accounts
/// and for one that does not.
static OPENING_CONSENT_OPEN: LazyLock<String> =
    LazyLock::new(|| consent_sql("EXISTS (SELECT 1 FROM auth_private.sessions WHERE id = $5::uuid)", true));
static OPENING_CONSENT: LazyLock<String> =
    LazyLock::new(|| consent_sql("EXISTS (SELECT 1 FROM auth_private.sessions WHERE id = $5::uuid)", false));

/// The answer of [`open_session`].
pub(crate) static OPENING_ANSWER: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT {granted} FROM auth_private.refresh_tokens t JOIN auth.users u ON u.id = t.user_id \
           JOIN auth_private.sessions s ON s.id = t.session_id {account} WHERE t.id = $1",
        granted = Granted::select("t"),
        account = account_of("t.project_id"),
    )
});

/// The consent seen at [`open_session`].
static OPENING_SEEN: LazyLock<String> = LazyLock::new(|| {
    format!(
        "UPDATE auth.consents SET last_seen_at = now(), {preview} \
          WHERE user_id = $1 AND project_id = $3 AND {OPENED}",
        preview = preview_seen("$4"),
    )
});

/// A live SSO session with its user.
#[derive(Clone, Debug, Deserialize)]
pub struct Session {
    pub id: Uuid,
    pub user: User,
    #[serde(with = "time::serde::rfc3339")]
    pub auth_time: OffsetDateTime,
    /// When the person passed their second step here; none when they have
    /// none, also after a passkey: nobody could pass it again.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub step_at: Option<OffsetDateTime>,
    pub amr: Vec<String>,
    /// The id of the user's account in the project asked about, when they
    /// consented to it.
    #[serde(default)]
    pub account: Option<Uuid>,
    /// Whether the project asked about bans the user now.
    #[serde(default)]
    pub project_banned: bool,
}

/// The session of a cookie (and its user's account in `project`). One that
/// passed no second step, of a person who has one, is none ([`pages_gate`]).
/// A session seen again after an hour slides its 30 days forward.
pub async fn session(conn: &mut Conn, token_hash: &str, project: Option<Uuid>) -> DbResult<Option<Session>> {
    let days = super::flow::SSO_MAX_AGE / 86_400;
    let results = conn
        .run(&[
            statement(
                &format!(
                    "UPDATE auth_private.sessions SET last_seen_at = now(), expires_at = now() + interval '{days} days' \
                      WHERE token_hash = decode($1, 'hex') AND expires_at > now() AND project_id IS NULL \
                        AND last_seen_at < now() - interval '1 hour'"
                ),
                params![token_hash],
            ),
            statement(
                &format!(
                    "SELECT jsonb_build_object('id', s.id, 'user', {USER_JSON}, 'auth_time', s.auth_time, \
                            'step_at', CASE WHEN s.step_method = 'passkey' AND {no_step} THEN NULL \
                                            ELSE s.step_at END, 'amr', s.amr, \
                            'account', (SELECT {ACCOUNT_ID} FROM auth.consents c \
                                         WHERE c.user_id = u.id AND c.project_id = $2 AND {consented}), \
                            'project_banned', {banned}) \
                       FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
                      WHERE s.token_hash = decode($1, 'hex') AND s.expires_at > now() AND s.project_id IS NULL \
                        AND {gate}",
                    banned = project_banned("$2::uuid"),
                    consented = super::users::consented("c"),
                    gate = pages_gate("s.user_id", "s.step_factor"),
                    no_step = pages_gate("s.user_id", "NULL::uuid"),
                ),
                params![token_hash, project],
            ),
        ])
        .await?;
    Ok(results.last().map(rows::<Session>).transpose()?.and_then(|r| r.into_iter().next()))
}

/// Ends the session of a browser's cookie, with `only` just when it is that
/// one; its refresh tokens and unused codes go with it (foreign keys `ON
/// DELETE CASCADE`). Returns what ended, and whether the cookie has a session
/// left.
pub async fn end_session(
    conn: &mut Conn,
    token_hash: &str,
    only: Option<Uuid>,
) -> DbResult<(super::ended::Ended, bool)> {
    let ended = super::ended::sessions_sql("token_hash = decode($1, 'hex') AND ($2::uuid IS NULL OR id = $2::uuid)");
    let left = "SELECT to_jsonb(EXISTS (SELECT 1 FROM auth_private.sessions \
                                         WHERE token_hash = decode($1, 'hex') AND expires_at > now()))";
    let results =
        conn.run(&[statement(&ended, params![token_hash, only]), statement(left, params![token_hash])]).await?;
    let left = results.last().map(rows::<bool>).transpose()?.is_some_and(|rows| rows == [true]);
    Ok((super::ended::Ended::of(results.first())?, left))
}

// ------------------------------------------------------------------ consent

/// Records the user's consent to a project; the first one announces the
/// user to the project (`user.created`, auth.md "Webhooks") in the same
/// statement, so both or neither happen. A withdrawn consent is given
/// again: the mark goes, the account (id, ban, metadata) is the same, and
/// the project is told again with `user.created`, since it got nothing
/// about the person meanwhile. A ban kept for the address of this project
/// is given back ([`give_back_bans`]). A person whose own id is taken in
/// the project ([`super::users::id_taken`]: an account that left them, or
/// one that ended) gets an id of their own for the new account.
pub async fn consent(
    conn: &mut Conn,
    macs: &super::flow::Macs,
    user: &User,
    project_id: Uuid,
    scopes: &str,
    open: bool,
) -> DbResult<Consented> {
    let (give_back, params) = give_back_bans(macs, &user.email, Some(project_id));
    let results = conn
        .run(&[
            statement(&consent_sql("true", open), params![user.id, project_id, scopes, Uuid::now_v7()]),
            statement(&give_back, params),
            statement(
                "SELECT jsonb_build_object('here', EXISTS (SELECT 1 FROM auth.consents \
                                                            WHERE user_id = $1 AND project_id = $2 \
                                                              AND withdrawn_at IS NULL))",
                params![user.id, project_id],
            ),
        ])
        .await?;
    let affected = |i: usize| results.get(i).map_or(0, crate::wsdb::affected);
    let here = results.get(2).map(rows::<Value>).transpose()?.and_then(|r| r.into_iter().next());
    let here = here.and_then(|v| v["here"].as_bool()).unwrap_or(false);
    Ok(Consented { told: affected(0) == 1, banned: affected(1) > 0, here })
}

/// Whether `user` has an account in `project` (withdrawn or not).
pub async fn has_account(conn: &mut Conn, user: Uuid, project: Uuid) -> DbResult<bool> {
    let found: Option<Value> = conn
        .query_opt(
            "SELECT jsonb_build_object('here', true) FROM auth.consents WHERE user_id = $1 AND project_id = $2",
            params![user, project],
        )
        .await?;
    Ok(found.is_some())
}

/// What [`consent`] did.
#[derive(Debug, Clone, Copy)]
pub struct Consented {
    /// The project was told (`user.created`): the consent was new or given again.
    pub told: bool,
    /// A kept ban of the project came back to the account: it may not go on.
    pub banned: bool,
    /// The person has an account in the project now (a closed project makes
    /// none: auth.md `signup`).
    pub here: bool,
}

/// The statement of [`consent`] (`$1` user, `$2` project, `$3` scopes, `$4`
/// the event's id), recorded only when `only_if` holds. The one place that
/// makes an account for a person: without `open` (the project takes no new
/// accounts) only one the project has is given again.
fn consent_sql(only_if: &str, open: bool) -> String {
    format!(
        "WITH c AS (INSERT INTO auth.consents AS prior (user_id, project_id, scopes, subject) \
                    SELECT $1::uuid, $2::uuid, string_to_array($3, ' '), \
                           CASE WHEN {taken} THEN gen_random_uuid() END \
                     WHERE {only_if} \
                       AND ({open} OR EXISTS (SELECT 1 FROM auth.consents e \
                                               WHERE e.user_id = $1::uuid AND e.project_id = $2::uuid)) \
                    ON CONFLICT (user_id, project_id) DO UPDATE \
                       SET withdrawn_at = NULL, scopes = EXCLUDED.scopes, updated_at = now() \
                     WHERE prior.withdrawn_at IS NOT NULL RETURNING *) \
         INSERT INTO auth_private.outbox (id, type, project_id, user_id, payload) \
         SELECT $4::uuid, 'user.created', $2::uuid, u.id, \
                jsonb_build_object('subject', coalesce(c.email, u.email), 'data', jsonb_build_object('user', {user})) \
           FROM c JOIN auth.users u ON u.id = c.user_id",
        // The row as this statement wrote it: the account's id (an imported
        // or moved account has its own), its address, and no mark.
        user = super::users::user_object_from("c acc", "$2::uuid"),
        taken = super::users::id_taken("$2::uuid", "$1::uuid"),
    )
}

/// `jsonb` of the attribute values a project sees of a user (workspace
/// scope and its own); with `session_only` those marked
/// `include_in_session` (the token's `attrs`).
fn visible_attributes(user: &str, project: &str, session_only: bool) -> String {
    let only = if session_only { " AND a.include_in_session" } else { "" };
    format!(
        "COALESCE((SELECT jsonb_object_agg(a.name, ua.value) FROM auth.user_attributes ua \
                     JOIN auth.attributes a ON a.id = ua.attribute_id \
                    WHERE ua.user_id = {user} AND (a.scope = 'workspace' OR a.project_id = {project}){only}), '{{}}'::jsonb)"
    )
}

// ------------------------------------------------------------------ email codes

pub struct NewCode<'a> {
    pub id: Uuid,
    pub email: &'a str,
    /// `signin` or `password`.
    pub purpose: &'a str,
    pub code_hash: &'a str,
    pub link_hash: &'a str,
    pub browser_hash: &'a str,
    pub flow: &'a str,
    /// An address without a user may get a code (sign-up open).
    pub allow_new: bool,
    /// How long the link lives (`expires_at`): sign-up 24 h, recovery 1 h,
    /// a sign-in [`CODE_MINUTES`]. The typed code lives [`CODE_MINUTES`].
    pub link_minutes: i32,
    /// At a project's API: without `allow_new`, only an address with an
    /// account in this project (joined or waiting) gets a live code; none:
    /// any person of the workspace (the pages).
    pub project: Option<Uuid>,
}

/// The mail limits of an address (auth.md "Mails and their limits"): one
/// call per address and purpose per 60 s, five per hour and address in
/// all, for SQL expressions `email` and `kind` ([`mail_kind`]). They count
/// calls, not mails: a call that sends nothing writes a used row
/// ([`create_code`]).
fn mail_allowed(email: &str, kind: &str) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM auth_private.codes \
                      WHERE email = {email} AND {row} = {kind} AND created_at > now() - interval '60 seconds' \
                        AND NOT {GENERATED}) \
         AND (SELECT count(*) FROM auth_private.codes \
               WHERE email = {email} AND created_at > now() - interval '1 hour' AND NOT {GENERATED}) < 5",
        row = mail_kind("purpose", "flow"),
    )
}

/// A code row of `generateLink` (its flow has `a`): nothing was mailed, so
/// it counts in no mail limit.
const GENERATED: &str = "(CASE WHEN flow LIKE 'gotrue|{%' THEN substr(flow, 8)::jsonb ? 'a' ELSE false END)";

/// A code of `generateLink` ([`NewCode`] without `allow_new`): live at
/// once, mailed to nobody, so no mail limit holds it back or counts it.
pub async fn create_generated_code(conn: &mut Conn, c: &NewCode<'_>) -> DbResult<()> {
    conn.execute(
        "INSERT INTO auth_private.codes (id, email, purpose, code_hash, link_hash, browser_hash, flow, expires_at) \
         VALUES ($1, $2, $3, decode($4, 'hex'), decode($5, 'hex'), decode($6, 'hex'), $7, \
                 now() + make_interval(mins => $8::int))",
        params![c.id, c.email, c.purpose, c.code_hash, c.link_hash, c.browser_hash, c.flow, c.link_minutes],
    )
    .await
    .map(|_| ())
}

/// How long a typed code lives, whatever its link's lifetime (auth.md
/// "Mails and their limits").
pub const CODE_MINUTES: i32 = 10;

/// The purpose a code counts for in the 60 s limit, for SQL expressions of
/// its `purpose` and `flow`: a reauthentication (`gotrue-nonce|`) and an
/// address change (a `gotrue|` link flow of type `email_change`) are
/// purposes of their own, though their rows are `signin` ones. A person
/// who signs in with a code and goes straight on to the settings page is
/// not told to wait.
fn mail_kind(purpose: &str, flow: &str) -> String {
    format!(
        "(CASE WHEN {flow} LIKE 'gotrue-nonce|%' THEN 'reauthenticate' \
               WHEN {flow} LIKE 'gotrue|{{%' AND substr({flow}, 8)::jsonb ->> 't' = 'email_change' THEN 'email_change' \
               ELSE {purpose} END)"
    )
}

/// What [`create_code`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeWritten {
    /// A live code: mail it.
    Live,
    /// The call is counted, but the address may not get a code (unknown
    /// without sign-up, not active): the row is born used, nothing is sent.
    Used,
    /// Over the address's mail limits: no row.
    Limited,
}

impl CodeWritten {
    pub fn live(self) -> bool {
        self == Self::Live
    }
}

/// Stores a code unless the address had a call in the last 60 s or five in
/// the last hour. An address that may not get one gets a used row, so that
/// the limits answer the same for every address (rule 6).
pub async fn create_code(conn: &mut Conn, c: &NewCode<'_>) -> DbResult<CodeWritten> {
    #[derive(Deserialize)]
    struct Written {
        live: bool,
    }
    let sql = format!(
        "INSERT INTO auth_private.codes (id, email, purpose, code_hash, link_hash, browser_hash, flow, expires_at, \
                                         consumed_at) \
         SELECT $1::uuid, $2::text, $3::text, decode($4::text, 'hex'), decode($5::text, 'hex'), \
                decode($6::text, 'hex'), $7::text, now() + make_interval(mins => $9::int), \
                CASE WHEN NOT EXISTS (SELECT 1 FROM auth.users WHERE email = $2 AND status <> 'active') \
                      AND ($8::boolean \
                           OR ($10::uuid IS NULL AND EXISTS (SELECT 1 FROM auth.users WHERE email = $2)) \
                           OR EXISTS (SELECT 1 FROM auth.consents c WHERE c.project_id = $10::uuid AND c.email = $2)) \
                     THEN NULL ELSE now() END \
          WHERE {allowed} \
         RETURNING jsonb_build_object('live', consumed_at IS NULL)",
        allowed = mail_allowed("$2", &mail_kind("$3::text", "$7::text")),
    );
    let written: Option<Written> = conn
        .query_opt(
            &sql,
            params![
                c.id,
                c.email,
                c.purpose,
                c.code_hash,
                c.link_hash,
                c.browser_hash,
                c.flow,
                c.allow_new,
                c.link_minutes,
                c.project
            ],
        )
        .await?;
    Ok(match written {
        Some(Written { live: true }) => CodeWritten::Live,
        Some(_) => CodeWritten::Used,
        None => CodeWritten::Limited,
    })
}

/// A call that asks for a mail and has nothing to send (a `resend` without
/// a waiting sign-up): counted as [`create_code`] counts it, with a used
/// row nobody can redeem. `false`: over the limits.
pub async fn count_mail_call(conn: &mut Conn, email: &str) -> DbResult<bool> {
    let sql = format!(
        "INSERT INTO auth_private.codes (id, email, purpose, code_hash, link_hash, browser_hash, flow, expires_at, \
                                         consumed_at) \
         SELECT $1::uuid, $2::text, 'signin', h, h, h, 'none', now(), now() \
           FROM (SELECT sha256(convert_to($1::text || random()::text, 'UTF8')) AS h) n \
          WHERE {allowed}",
        allowed = mail_allowed("$2", "'signin'"),
    );
    Ok(conn.execute(&sql, params![Uuid::now_v7(), email]).await? == 1)
}

/// A code row as an attempt sees it.
#[derive(Debug, Deserialize)]
pub struct CodeRow {
    pub email: String,
    pub purpose: String,
    pub code_hash: String,
    pub link_hash: String,
    pub flow: String,
}

/// Counts an attempt on a live code of this browser and returns it; `None`
/// when there is no such code, it expired, was used or has no attempts left.
pub async fn code_attempt(conn: &mut Conn, id: Uuid, browser_hash: &str) -> DbResult<Option<CodeRow>> {
    let sql = format!(
        "UPDATE auth_private.codes SET attempts = attempts + 1 \
          WHERE id = $1 AND browser_hash = decode($2, 'hex') AND consumed_at IS NULL AND expires_at > now() \
            AND attempts < {} \
         RETURNING jsonb_build_object('email', email, 'purpose', purpose, 'code_hash', encode(code_hash, 'hex'), \
                                      'link_hash', encode(link_hash, 'hex'), 'flow', flow)",
        super::limits::CODE_ATTEMPTS
    );
    conn.query_opt(&sql, params![id, browser_hash]).await
}

/// The flow stored with a live code (read only, no attempt counted).
pub async fn code_flow(conn: &mut Conn, id: Uuid) -> DbResult<Option<String>> {
    let row: Option<serde_json::Value> = conn
        .query_opt(
            "SELECT jsonb_build_object('flow', flow) FROM auth_private.codes \
              WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()",
            params![id],
        )
        .await?;
    Ok(row.and_then(|r| r["flow"].as_str().map(str::to_owned)))
}

/// Uses the code up; `false` when another request was first.
pub async fn consume_code(conn: &mut Conn, id: Uuid) -> DbResult<bool> {
    Ok(conn
        .execute("UPDATE auth_private.codes SET consumed_at = now() WHERE id = $1 AND consumed_at IS NULL", params![id])
        .await?
        == 1)
}

/// [`consume_code`] for `session`, while that lasts.
pub async fn consume_code_of(conn: &mut Conn, id: Uuid, session: Uuid) -> DbResult<bool> {
    let used = "UPDATE auth_private.codes SET consumed_at = now() WHERE id = $1 AND consumed_at IS NULL \
                   AND EXISTS (SELECT 1 FROM auth_private.sessions WHERE id = $2 AND expires_at > now())";
    Ok(conn.execute(used, params![id, session]).await? == 1)
}

// ------------------------------------------------------------------ sign-up at a project's API

/// What a sign-up finds for an address in a project (auth.md "Phase A
/// client calls (A4)"). Only for the caller's decision; never in the
/// answer (rule 6).
#[derive(Debug, Deserialize)]
pub struct SignupLook {
    /// An account of the project has the address (also a waiting one).
    pub account: bool,
    /// The sign-up that waits for the address with an account, if any.
    pub waiting: Option<WaitingSignup>,
    /// The newest waiting password of the address here, with an account or
    /// without (the one hash of the attempt checks it).
    pub newest_hash: Option<String>,
    /// A person of the workspace has the address.
    pub person: bool,
    /// Over the address's mail limits (read before the rest, the same for
    /// every address).
    pub too_soon: bool,
}

/// A sign-up that waits for its confirmation.
#[derive(Debug, Deserialize)]
pub struct WaitingSignup {
    pub id: Uuid,
    /// The account's holder.
    pub holder: Uuid,
    pub hash: Option<String>,
    pub contested: bool,
}

pub async fn signup_look(conn: &mut Conn, project: Uuid, email: &str) -> DbResult<SignupLook> {
    let sql = format!(
        "SELECT jsonb_build_object('too_soon', NOT ({allowed}), \
           'waiting', (SELECT jsonb_build_object('id', ch.id, 'holder', ch.user_id, \
                                              'hash', ch.password_hash, 'contested', ch.contested) \
                         FROM auth_private.challenges ch \
                        WHERE ch.kind = 'signup' AND ch.project_id = $1 AND ch.email = $2 \
                          AND ch.user_id IS NOT NULL AND ch.consumed_at IS NULL AND ch.expires_at > now() \
                        ORDER BY ch.created_at DESC LIMIT 1), \
           'newest_hash', (SELECT ch.password_hash FROM auth_private.challenges ch \
                            WHERE ch.kind = 'signup' AND ch.project_id = $1 AND ch.email = $2 \
                              AND ch.consumed_at IS NULL AND ch.expires_at > now() \
                            ORDER BY ch.created_at DESC LIMIT 1), \
           'account', EXISTS (SELECT 1 FROM auth.consents c WHERE c.project_id = $1 AND c.email = $2), \
           'person', EXISTS (SELECT 1 FROM auth.users u WHERE u.email = $2))",
        allowed = mail_allowed("$2", "'signin'"),
    );
    conn.query_one(&sql, params![project, email]).await
}

/// Whether a call for a mail of `purpose` (`signin`, `password`) to
/// `email` is over its limits ([`mail_allowed`]), read before anything is
/// looked up.
/// `kind`: `signin`, `password`, `reauthenticate` or `email_change`.
pub async fn mail_too_soon(conn: &mut Conn, email: &str, kind: &str) -> DbResult<bool> {
    #[derive(Deserialize)]
    struct Soon {
        soon: bool,
    }
    let sql = format!("SELECT jsonb_build_object('soon', NOT ({}))", mail_allowed("$1::text", "$2::text"));
    let soon: Soon = conn.query_one(&sql, params![email, kind]).await?;
    Ok(soon.soon)
}

/// A new account of a project without a person (a holder): its address,
/// metadata and, when given, its own password.
pub struct NewAccount<'a> {
    pub project: Uuid,
    /// `None`: an anonymous account.
    pub email: Option<&'a str>,
    pub metadata: &'a Value,
    pub password_hash: Option<&'a str>,
    pub scopes: &'a str,
    /// Made at a preview's address: seen there (`preview_seen_at`).
    pub preview: bool,
    /// Made by a provider's word in an app's own flow (auth.md "Phase A
    /// provider calls (A6)", who signs in 4): confirmed outside, with this
    /// identity of the account's own.
    pub outside: Option<Login<'a>>,
    /// Made by the project's key (`createUser`).
    pub key: Option<KeyAccount<'a>>,
}

/// What the project's key gives a new account (auth.md "Phase A admin
/// calls (A5)").
#[derive(Clone, Copy)]
pub struct KeyAccount<'a> {
    /// Its id (`sub`), when the key names one; refused when taken.
    pub id: Option<Uuid>,
    /// `email_confirm`: the project vouches (`confirmed_by: key`).
    pub confirm: bool,
    pub app_metadata: &'a Value,
    pub banned_until: Option<time::OffsetDateTime>,
    /// The audit event of the key's call (its action and payload), in the
    /// account's transaction.
    pub audit: Option<(&'static str, &'a Value)>,
    /// Who made it: `key`, or `admin` (a person in the console). Its
    /// `made_by` and its password's `set_by`.
    pub by: &'static str,
}

/// What [`create_account`] made.
#[derive(Debug, Clone, Copy)]
pub struct CreatedAccount {
    /// The holder (`auth.users`) of the account.
    pub holder: Uuid,
    /// The account's id (`sub`).
    pub id: Uuid,
    /// A ban kept for the address in this project came back.
    pub banned: bool,
}

/// Makes an account in one transaction, announced with `user.created`; a
/// ban kept for its address comes back. `None`: the project has an account
/// for the address already, or the id the key named is taken (nothing is
/// left behind).
pub async fn create_account(
    conn: &mut Conn,
    macs: &super::flow::Macs,
    a: &NewAccount<'_>,
) -> DbResult<Option<CreatedAccount>> {
    #[derive(Deserialize)]
    struct Made {
        id: Option<Uuid>,
    }
    let holder = Uuid::now_v7();
    let account = format!(
        "WITH c AS (INSERT INTO auth.consents (user_id, project_id, scopes, email, user_metadata, subject, \
                                               preview_seen_at, is_anonymous, email_confirmed_at, confirmed_by, \
                                               app_metadata, banned_until, made_by) \
                    SELECT $1::uuid, $2::uuid, string_to_array($3, ' '), $4::text, $5::jsonb, \
                           CASE WHEN $8::uuid IS NOT NULL THEN $8::uuid WHEN {taken} THEN gen_random_uuid() END, \
                           CASE WHEN $7::boolean THEN now() END, $4::text IS NULL, \
                           CASE WHEN $9::boolean THEN now() END, CASE WHEN $9::boolean THEN 'key' END, \
                           $10::jsonb, $11::timestamptz, $12::text \
                     WHERE $8::uuid IS NULL OR NOT {named_taken} \
                    ON CONFLICT DO NOTHING RETURNING *) \
         INSERT INTO auth_private.outbox (id, type, project_id, user_id, payload) \
         SELECT $6::uuid, 'user.created', $2::uuid, u.id, \
                jsonb_build_object('subject', coalesce(c.email, coalesce(c.subject, c.user_id)::text), \
                                   'data', jsonb_build_object('user', {user})) \
           FROM c JOIN auth.users u ON u.id = c.user_id",
        taken = super::users::id_taken("$2::uuid", "$1::uuid"),
        named_taken = super::users::id_taken("$2::uuid", "$8::uuid"),
        user = super::users::user_object_from("c acc", "$2::uuid"),
    );
    let mine = "EXISTS (SELECT 1 FROM auth.consents WHERE user_id = $1 AND project_id = $2)";
    let password = format!(
        "INSERT INTO auth_private.project_passwords (project_id, user_id, hash, set_by) \
         SELECT $2::uuid, $1::uuid, $3::text, $4::text WHERE $3::text IS NOT NULL AND {mine}"
    );
    // A provider's word: confirmed outside, so it joins no person, and the
    // identity is the account's, in the same transaction.
    let outside = a.outside.map(|o| (o.provider, o.issuer, o.subject));
    let confirm = "WITH acc AS (UPDATE auth.consents SET email_confirmed_at = now(), confirmed_by = 'outside' \
                       WHERE user_id = $1 AND project_id = $2 AND $3::boolean RETURNING user_id, project_id, email) \
         INSERT INTO auth.identities (user_id, provider, issuer, subject, email, project_id, last_sign_in_at) \
         SELECT acc.user_id, $4::text, $5::text, $6::text, acc.email, acc.project_id, now() FROM acc \
         ON CONFLICT DO NOTHING";
    let (provider, issuer, subject) = outside.unwrap_or_default();
    let none = serde_json::json!({});
    let key = a.key.unwrap_or(KeyAccount {
        id: None,
        confirm: false,
        app_metadata: &none,
        banned_until: None,
        audit: None,
        by: "key",
    });
    // A ban is kept for an address: an anonymous account has none to get back.
    let (give_back, give_params) = match a.email {
        Some(email) => give_back_bans(macs, email, Some(a.project)),
        None => ("SELECT 1 WHERE false".to_owned(), Vec::new()),
    };
    let mut statements = vec![
        statement("INSERT INTO auth.users (id, email, email_verified) VALUES ($1, NULL, false)", params![holder]),
        statement(
            &account,
            params![
                holder,
                a.project,
                a.scopes,
                a.email,
                a.metadata.to_string(),
                Uuid::now_v7(),
                a.preview,
                key.id,
                key.confirm,
                key.app_metadata.to_string(),
                key.banned_until,
                a.key.map(|k| k.by)
            ],
        ),
        statement(&password, params![holder, a.project, a.password_hash, a.key.map(|k| k.by)]),
        statement(&give_back, give_params),
        statement(confirm, params![holder, a.project, outside.is_some(), provider, issuer, subject]),
        statement(
            "DELETE FROM auth.users u WHERE u.id = $1 \
                   AND NOT EXISTS (SELECT 1 FROM auth.consents c WHERE c.user_id = u.id)",
            params![holder],
        ),
    ];
    // An admin call's audit event, in the same transaction; an ordinary
    // sign-up keeps exactly its statements.
    if let Some((action, payload)) = key.audit {
        statements.push(statement(super::gotrue::admin::audit::BY_HOLDER, params![a.project, holder, action, payload]));
    }
    statements.push(statement(
        "SELECT jsonb_build_object('id', (SELECT coalesce(subject, user_id) FROM auth.consents \
                                                   WHERE user_id = $1 AND project_id = $2))",
        params![holder, a.project],
    ));
    let results = conn.run(&statements).await?;
    let banned = results.get(3).is_some_and(|r| affected(r) > 0);
    let made = results.last().map(rows::<Made>).transpose()?.and_then(|r| r.into_iter().next());
    Ok(made.and_then(|m| m.id).map(|id| CreatedAccount { holder, id, banned }))
}

/// The challenge of a sign-up that waits: its password and metadata wait in
/// it, seven days (auth.md "Sign-up").
pub struct NewSignup<'a> {
    pub id: Uuid,
    pub project: Uuid,
    pub holder: Uuid,
    pub email: &'a str,
    pub password_hash: &'a str,
    pub pkce: Option<&'a str>,
    pub metadata: &'a Value,
}

/// With `contest`, every waiting sign-up of the address in the project is
/// contested in the same transaction, the new one included.
pub async fn create_signup(conn: &mut Conn, s: &NewSignup<'_>, contest: bool) -> DbResult<()> {
    conn.run(&[
        statement(
            "INSERT INTO auth_private.challenges (id, kind, project_id, user_id, email, password_hash, pkce_challenge, \
                                                  data, expires_at) \
             VALUES ($1, 'signup', $2, $3, $4, $5, $6, jsonb_build_object('user_metadata', $7::jsonb), \
                     now() + interval '7 days')",
            params![s.id, s.project, s.holder, s.email, s.password_hash, s.pkce, s.metadata.to_string()],
        ),
        statement(
            "UPDATE auth_private.challenges SET contested = true \
              WHERE $3::boolean AND kind = 'signup' AND project_id = $1 AND email = $2 AND consumed_at IS NULL",
            params![s.project, s.email, contest],
        ),
    ])
    .await
    .map(|_| ())
}

/// A renewed sign-up ([`renew_signup`]).
#[derive(Debug, Deserialize)]
pub struct Renewed {
    pub id: Uuid,
    /// It has an account (else it waits without one: `resend` sends the
    /// sign-in mail again).
    pub bound: bool,
}

/// `resend` of a sign-up: the newest waiting one of the address in
/// `project` lives seven days from now, with the same password and
/// metadata. `None` when none waits.
pub async fn renew_signup(conn: &mut Conn, project: Uuid, email: &str) -> DbResult<Option<Renewed>> {
    conn.query_opt(
        "UPDATE auth_private.challenges SET expires_at = now() + interval '7 days' \
              WHERE id = (SELECT id FROM auth_private.challenges \
                           WHERE kind = 'signup' AND project_id = $1 AND email = $2 \
                             AND consumed_at IS NULL AND expires_at > now() \
                           ORDER BY created_at DESC LIMIT 1) \
             RETURNING jsonb_build_object('id', id, 'bound', user_id IS NOT NULL)",
        params![project, email],
    )
    .await
}

/// The password of a sign-up for an address that has an account here or a
/// person (auth.md "Sign-up": every sign-up leaves a password that waits),
/// so that trying it answers as for a new address: a challenge without an
/// account, which no code or link starts. One per project and address: a
/// new sign-up replaces it. It ends after seven days, or when the address
/// signs in here with proof ([`user_by_verified_email`]).
pub async fn park_signup(conn: &mut Conn, project: Uuid, email: &str, hash: &str) -> DbResult<()> {
    conn.run(&[
        statement(
            "DELETE FROM auth_private.challenges \
              WHERE kind = 'signup' AND project_id = $1 AND email = $2 AND user_id IS NULL",
            params![project, email],
        ),
        statement(
            "INSERT INTO auth_private.challenges (id, kind, project_id, email, password_hash, expires_at) \
             VALUES ($1, 'signup', $2, $3, $4, now() + interval '7 days')",
            params![Uuid::now_v7(), project, email, hash],
        ),
    ])
    .await
    .map(|_| ())
}

/// A mailed link exchanged with PKCE by the browser that asked is a
/// confirmation *inside* (auth.md "Sign-up"): the account of holder `holder`
/// in `project`, whose address a link confirmed, becomes vouched for
/// (`confirmed_by: inside`), so that it joins its person with its password.
/// Its address, or `None` when `holder` is no such account's.
///
/// Only the browser that chose the password counts: a used sign-up
/// challenge of this account must hold `challenge`, the S256 of the
/// exchange's verifier. `resend` needs an address only and never writes
/// it, so a link it mailed, exchanged anywhere, stays outside.
pub async fn confirmed_inside(
    conn: &mut Conn,
    project: Uuid,
    holder: Uuid,
    challenge: &str,
) -> DbResult<Option<String>> {
    #[derive(Deserialize)]
    struct Inside {
        email: String,
    }
    // A contested sign-up started neither password as it was confirmed;
    // inside, its own starts now and its metadata is taken (auth.md "What a
    // confirmation does").
    let inside: Option<Inside> = conn
        .query_opt(
            "WITH ch AS (SELECT password_hash, contested, data FROM auth_private.challenges \
                          WHERE kind = 'signup' AND project_id = $2 AND user_id = $1 \
                            AND consumed_at IS NOT NULL AND pkce_challenge = $3 \
                          ORDER BY consumed_at DESC LIMIT 1), \
                  acc AS (UPDATE auth.consents c \
                             SET confirmed_by = 'inside', updated_at = now(), \
                                 user_metadata = CASE WHEN ch.contested \
                                                      THEN coalesce(ch.data -> 'user_metadata', c.user_metadata) \
                                                      ELSE c.user_metadata END \
                            FROM auth.users h, ch \
                           WHERE c.user_id = $1 AND c.project_id = $2 AND h.id = c.user_id AND h.email IS NULL \
                             AND c.email IS NOT NULL AND c.email_confirmed_at IS NOT NULL \
                             AND c.confirmed_by = 'outside' \
                          RETURNING c.email, ch.contested, ch.password_hash), \
                  pw AS (INSERT INTO auth_private.project_passwords (project_id, user_id, hash) \
                         SELECT $2::uuid, $1::uuid, acc.password_hash FROM acc \
                          WHERE acc.contested AND acc.password_hash IS NOT NULL \
                         ON CONFLICT (project_id, user_id) DO NOTHING RETURNING 1) \
             SELECT jsonb_build_object('email', email) FROM acc",
            params![holder, project, challenge],
        )
        .await?;
    Ok(inside.map(|i| i.email))
}

/// `signUp` again with the same password: the same party, so its newest
/// browser counts for the exchange inside ([`confirmed_inside`]); `pkce`
/// none clears it. `resend` never calls this.
pub async fn set_signup_pkce(conn: &mut Conn, id: Uuid, pkce: Option<&str>) -> DbResult<()> {
    conn.execute(
        "UPDATE auth_private.challenges SET pkce_challenge = $2 \
          WHERE id = $1 AND kind = 'signup' AND consumed_at IS NULL",
        params![id, pkce],
    )
    .await
    .map(|_| ())
}

/// Confirms the sign-up `id` of `project` for `email` (a code or link that
/// came back, *outside*): the account's address is confirmed, its waiting
/// password starts and its metadata is taken, unless the sign-up was
/// contested. The account does not join a person. Its user, or `None`
/// when the sign-up is no longer waiting.
pub async fn confirm_signup(conn: &mut Conn, id: Uuid, project: Uuid, email: &str) -> DbResult<Option<User>> {
    let sql = format!(
        "WITH ch AS (UPDATE auth_private.challenges SET consumed_at = now() \
                      WHERE id = $1 AND kind = 'signup' AND project_id = $2 AND email = $3 \
                        AND consumed_at IS NULL AND expires_at > now() \
                     RETURNING user_id, password_hash, contested, data), \
              others AS (UPDATE auth_private.challenges o SET consumed_at = now() FROM ch \
                          WHERE o.kind = 'signup' AND o.project_id = $2 AND o.user_id = ch.user_id \
                            AND o.id <> $1 AND o.consumed_at IS NULL RETURNING 1), \
              acc AS (UPDATE auth.consents c \
                         SET email_confirmed_at = coalesce(c.email_confirmed_at, now()), \
                             confirmed_by = coalesce(c.confirmed_by, 'outside'), \
                             user_metadata = CASE WHEN ch.contested THEN c.user_metadata \
                                                  ELSE c.user_metadata \
                                                       || coalesce(ch.data->'user_metadata', '{{}}') END, \
                             updated_at = now() \
                        FROM ch WHERE c.user_id = ch.user_id AND c.project_id = $2 \
                         AND c.email_confirmed_at IS NULL RETURNING c.user_id), \
              pw AS (INSERT INTO auth_private.project_passwords (project_id, user_id, hash) \
                     SELECT $2::uuid, ch.user_id, ch.password_hash FROM ch JOIN acc ON acc.user_id = ch.user_id \
                      WHERE NOT ch.contested AND ch.password_hash IS NOT NULL \
                     ON CONFLICT (project_id, user_id) DO NOTHING RETURNING 1) \
         SELECT {user} FROM auth.users u JOIN acc ON acc.user_id = u.id",
        user = user_json_in("$2::uuid"),
    );
    conn.query_opt(&sql, params![id, project, email]).await
}

// ------------------------------------------------------------------ authorization codes

pub struct NewGrant<'a> {
    pub code_hash: &'a str,
    pub family_id: Uuid,
    pub client_id: &'a str,
    pub project_id: Uuid,
    pub redirect_uri: &'a str,
    pub code_challenge: &'a str,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub scope: &'a str,
    pub nonce: Option<&'a str>,
    pub env: &'a str,
    /// The account's own second step, passed on the pages.
    pub step: Option<&'a Proof>,
}

/// Stores an authorization code (60 s, single use); `false` when there is
/// none ([`grant`]).
pub async fn create_grant(conn: &mut Conn, g: &NewGrant<'_>) -> DbResult<bool> {
    let mut writes = Writes::default();
    let made = grant(&mut writes, g);
    Ok(writes.run(conn).await?.wrote(made))
}

/// Adds the authorization code `g` and returns the place of its row. None is
/// written when its session has ended, nor from the pages for an account with
/// a second step of its own in the project that `g.step` is not
/// ([`project_gate`]). The user's row is held first: whoever adds a second
/// step holds it too, so that one of the two sees what the other did. The
/// tokens of the code carry the account's step, else the person's.
pub(crate) fn grant(writes: &mut Writes, g: &NewGrant<'_>) -> usize {
    writes.add(USER_HELD, params![g.user_id]);
    let made = writes.add(
        GRANT_INSERT.as_str(),
        params![
            g.code_hash,
            g.family_id,
            g.client_id,
            g.project_id,
            g.redirect_uri,
            g.code_challenge,
            g.user_id,
            g.session_id,
            g.scope,
            g.nonce,
            g.env,
            g.step.map(|step| step.factor),
            g.step.map(|step| step.kind.method())
        ],
    );
    writes.add(GRANT_SEEN.as_str(), params![g.user_id, g.project_id, g.env, g.code_hash]);
    made
}

static GRANT_INSERT: LazyLock<String> = LazyLock::new(|| {
    format!(
        "INSERT INTO auth_private.grants (code_hash, family_id, client_id, project_id, redirect_uri, code_challenge, \
                                          user_id, session_id, scope, nonce, env, step_factor, step_method, step_at, \
                                          expires_at) \
         SELECT decode($1, 'hex'), $2::uuid, $3::text, $4::uuid, $5::text, $6::text, $7::uuid, s.id, $9::text, \
                $10::text, $11::text, coalesce($12::uuid, s.step_factor), coalesce($13::text, s.step_method), \
                CASE WHEN $12::uuid IS NULL THEN s.step_at ELSE now() END, now() + interval '60 seconds' \
           FROM auth_private.sessions s \
          WHERE s.id = $8::uuid AND s.user_id = $7::uuid AND s.expires_at > now() \
            AND (s.project_id IS NOT NULL OR ({pages} AND {project}))",
        pages = pages_gate("s.user_id", "s.step_factor"),
        project = project_gate("$7::uuid", "$4::uuid", "$12::uuid"),
    )
});

static GRANT_SEEN: LazyLock<String> = LazyLock::new(|| {
    format!(
        "UPDATE auth.consents SET last_seen_at = now(), {preview} WHERE user_id = $1 AND project_id = $2 \
            AND EXISTS (SELECT 1 FROM auth_private.grants WHERE code_hash = decode($4, 'hex'))",
        preview = preview_seen("$3"),
    )
});

crate::columns! {
    /// Everything the token endpoint needs about a grant or refresh token `t` of the user `u`, with its session `s`
    /// and its account `c` ([`account_of`]).
    pub struct Granted(t: &str) {
        pub family_id: Uuid = format!("{t}.family_id"),
        pub client_id: String = format!("{t}.client_id"),
        pub project_id: Uuid = format!("{t}.project_id"),
        pub session_id: Uuid = "s.id",
        pub scope: String = format!("{t}.scope"),
        pub env: String = format!("{t}.env"),
        pub expired: bool = format!("{t}.expires_at <= now() OR s.expires_at <= now()"),
        pub attrs: Json<Metadata> = visible_attributes("u.id", &format!("{t}.project_id"), true),
        /// Whether the token's project bans the account now; `profile.status` is the person's own.
        pub project_banned: bool = "coalesce(c.banned_until > now(), false)",
        pub way: WayIn = WayIn::select(),
        /// The second step of the chain, which decides the level of the tokens.
        pub step: Passed = Passed::select(t),
        pub profile: Profile = Profile::select(&format!("{t}.project_id"), &format!("{t}.env = 'preview'")),
    }
}

impl Granted {
    /// The `aal` claim.
    pub fn aal(&self) -> &'static str {
        if self.step.counts { AAL2 } else { AAL1 }
    }

    /// The `amr` claim of an access token: the second step first, then how the session was opened. A passkey is both.
    pub fn methods(&self) -> Vec<Method<'_>> {
        let mut methods = self.way.methods();
        if let (true, Some(method), Some(at)) = (self.step.counts, &self.step.method, self.step.at)
            && !self.way.amr().any(|opened| opened == method)
        {
            methods.insert(0, Method::new(method, at));
        }
        methods
    }

    /// The `amr` claim of an ID token (RFC 8176): a second step adds `otp`, and `mfa` for the two together. A passkey
    /// is `pop`, the proof that somebody has a key; where it is the second step too, there was no code.
    pub fn references(&self) -> Vec<&str> {
        let mut names: Vec<&str> =
            self.way.amr().map(|method| if method == PASSKEY { "pop" } else { method }).collect();
        let code = self.step.method.as_deref() != Some(PASSKEY);
        for (name, said) in [("otp", code), ("mfa", true)] {
            if self.step.counts && said && !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    /// GoTrue's user object, as this session sees it.
    pub fn user(&self) -> profile::User<'_> {
        self.profile.user(Some(&self.way))
    }
}

/// The provider's tokens of an app's flow, sealed (base64 of the blob).
#[derive(Clone, Debug, Deserialize)]
pub struct SealedTokens {
    pub key_id: String,
    pub sealed: String,
}

/// Keeps the provider's tokens of an app's flow (`app_tokens`, auth.md
/// "Scopes and tokens of the provider") with its code until the exchange,
/// sealed, in a row of the code's hash (kind `oauth_state`, as long as the
/// code lives). The exchange deletes it ([`redeem_grant`]); expired ones
/// go in the same statement as a new one.
pub async fn keep_provider_tokens(
    conn: &mut Conn,
    project: Uuid,
    code_hash: &str,
    key_id: &str,
    sealed: &[u8],
) -> DbResult<()> {
    let sealed = data_encoding::BASE64.encode(sealed);
    conn.execute(
        "WITH old AS (DELETE FROM auth_private.challenges WHERE kind = 'oauth_state' AND expires_at < now()) \
         INSERT INTO auth_private.challenges (id, kind, project_id, code_hash, key_id, sealed, expires_at) \
         VALUES ($1::uuid, 'oauth_state', $2::uuid, decode($3::text, 'hex'), $4::text, decode($5::text, 'base64'), \
                 now() + interval '60 seconds')",
        params![Uuid::now_v7(), project, code_hash, key_id, sealed],
    )
    .await
    .map(|_| ())
}

crate::columns! {
    /// An authorization code `g` that was just used up.
    pub struct Redeemed() {
        pub redirect_uri: String = "g.redirect_uri",
        pub code_challenge: String = "g.code_challenge",
        pub nonce: Option<String> = "g.nonce",
        /// The provider's tokens kept with the code ([`keep_provider_tokens`]), gone from the table with this answer.
        pub provider_tokens: Option<Json<SealedTokens>> =
            "(SELECT json_build_object('key_id', key_id, 'sealed', sealed) FROM pt LIMIT 1)",
        pub granted: Granted = Granted::select("g"),
    }
}

/// The code `$1` of the client `$2`, with `$3` only when it is of that environment.
const KNOWN_GRANT: &str = "g.code_hash = decode($1, 'hex') AND g.client_id = $2::text \
                           AND ($3::text IS NULL OR g.env = $3::text)";

/// The query of [`redeem_grant`]. The provider's tokens kept with the code go with any use of it, whatever follows.
static REDEEM_GRANT: LazyLock<String> = LazyLock::new(|| {
    format!(
        "WITH pt AS (DELETE FROM auth_private.challenges ch USING auth_private.grants g \
                      WHERE {KNOWN_GRANT} AND ch.kind = 'oauth_state' AND ch.code_hash = g.code_hash \
                     RETURNING ch.key_id, encode(ch.sealed, 'base64') AS sealed) \
         UPDATE auth_private.grants g SET consumed_at = now() \
           FROM auth_private.sessions s, auth.users u JOIN auth.consents c ON c.user_id = u.id \
          WHERE {KNOWN_GRANT} AND g.consumed_at IS NULL AND s.id = g.session_id AND u.id = g.user_id \
            AND c.project_id = g.project_id AND {consented} \
         RETURNING {redeemed}",
        consented = super::users::consented("c"),
        redeemed = Redeemed::select(),
    )
});

/// Uses an authorization code of `client` up and returns it, unless it was
/// used before (then every token issued from it is revoked: RFC 6749 4.1.2)
/// or does not exist. Another client's does not, nor with `env` one of
/// another environment: it is neither used up nor are its tokens revoked.
pub async fn redeem_grant(
    conn: &mut Conn,
    code_hash: &str,
    client: &str,
    env: Option<&str>,
) -> DbResult<Result<Box<Redeemed>, super::ended::Ended>> {
    if let Some(redeemed) = conn.row(&REDEEM_GRANT, params![code_hash, client, env]).await? {
        return Ok(Ok(Box::new(redeemed)));
    }
    let family = format!("(SELECT g.family_id FROM auth_private.grants g WHERE {KNOWN_GRANT})");
    Ok(Err(end_family(conn, &family, params![code_hash, client, env]).await?))
}

// ------------------------------------------------------------------ refresh tokens

pub struct NewRefresh<'a> {
    pub id: Uuid,
    pub family_id: Uuid,
    pub token_hash: &'a str,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub client_id: &'a str,
    pub project_id: Uuid,
    pub scope: &'a str,
    pub env: &'a str,
    pub confidential: bool,
    /// The second step of the code or token that it comes from.
    pub step: Option<&'a Passed>,
}

/// Days a refresh token lives (sliding: each rotation starts anew).
pub const REFRESH_DAYS: i64 = 30;

/// What [`REFRESH_INSERT`] takes; `code`: the token comes from a code.
fn insert_refresh(r: &NewRefresh<'_>, code: bool) -> Vec<Option<String>> {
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
        r.confidential,
        r.step.and_then(|step| step.factor),
        r.step.and_then(|step| step.method.as_deref()),
        r.step.and_then(|step| step.at),
        code
    ]
}

/// Inserts a refresh token while its session exists (a sign-in whose
/// session was not opened writes nothing: [`open_session`]). A code of the
/// pages that is used at the moment in which the account gets a second step
/// begins nothing without it ([`project_gate`]).
static REFRESH_INSERT: LazyLock<String> = LazyLock::new(|| {
    format!(
        "INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, user_id, session_id, client_id, \
                                                  project_id, \
                                                  scope, env, confidential, step_factor, step_method, step_at, \
                                                  expires_at) \
         SELECT $1::uuid, $2::uuid, decode($3, 'hex'), $4::uuid, $5::uuid, $6::text, $7::uuid, $8::text, $9::text, \
                $10::boolean, $11::uuid, $12::text, $13::timestamptz, now() + interval '{REFRESH_DAYS} days' \
          WHERE EXISTS (SELECT 1 FROM auth_private.sessions s \
                         WHERE s.id = $5::uuid AND (NOT $14::boolean OR s.project_id IS NOT NULL OR {gate}))",
        gate = project_gate("$4::uuid", "$7::uuid", "$11::uuid"),
    )
});

/// Stores the first refresh token of a code; `false` when its session has
/// ended meanwhile, or no longer gets in without another second step. The
/// user's row is held first, as in [`grant`].
pub async fn create_refresh(conn: &mut Conn, r: &NewRefresh<'_>) -> DbResult<bool> {
    let mut writes = Writes::default();
    writes.add(USER_HELD, params![r.user_id]);
    let stored = writes.add(REFRESH_INSERT.as_str(), insert_refresh(r, true));
    match writes.run(conn).await {
        // It ended while this statement ran.
        Err(err) if err.sqlstate() == Some("23503") => Ok(false),
        written => Ok(written?.wrote(stored)),
    }
}

crate::columns! {
    /// A refresh token `t` as presented, locked for the rest of the transaction.
    pub struct Presented() {
        pub id: Uuid = "t.id",
        pub confidential: bool = "t.confidential",
        /// Seconds since its rotation (`None`: not rotated yet).
        pub rotated_for: Option<f64> = epoch("now() - t.rotated_at"),
        pub reply_key_id: Option<String> = "t.reply_key_id",
        /// base64 of the sealed answer of its first use.
        pub reply: Option<String> = "encode(t.reply_sealed, 'base64')",
        pub granted: Granted = Granted::select("t"),
    }
}

/// Opens a transaction and locks the refresh token of `token_hash`, in one
/// round trip. The caller ends the transaction ([`rotate`], [`revoke_family`]
/// or [`Conn::commit`]). With `env`, a token of another environment is not
/// found. Its user and its session come first: the next token needs them
/// anyway, and whoever ends the session ([`super::ended`]) or moves the
/// account to another user takes them in this order too.
pub async fn lock_refresh(conn: &mut Conn, token_hash: &str, env: Option<&str>) -> DbResult<Option<Presented>> {
    let lock = statement(&REFRESH_LOCK, params![token_hash, env]);
    first(conn.run(&[statement("BEGIN", Vec::new()), lock]).await?.pop())
}

/// The query of [`lock_refresh`].
static REFRESH_LOCK: LazyLock<String> = LazyLock::new(|| {
    let presented = "t.token_hash = decode($1, 'hex') AND ($2::text IS NULL OR t.env = $2::text)";
    locked_refresh(&Presented::select(), presented)
});

/// The query that locks the refresh token `t` with `condition`, its user and its session, and reads `columns`.
fn locked_refresh(columns: &str, condition: &str) -> String {
    format!(
        "SELECT {columns} FROM auth_private.refresh_tokens t JOIN auth.users u ON u.id = t.user_id \
           JOIN auth_private.sessions s ON s.id = t.session_id {account} \
          WHERE {condition} FOR KEY SHARE OF u FOR NO KEY UPDATE OF s FOR UPDATE OF t",
        account = account_of("t.project_id"),
    )
}

crate::columns! {
    /// [`Presented`], of a token that another server gave out.
    pub struct PresentedMoved() {
        pub kept: Json<super::moved::Kept> = "t.moved",
        pub presented: Presented = Presented::select(),
    }
}

/// [`lock_refresh`] of the token of another server that `mac` finds ([`super::moved`]), or of the one after it.
pub async fn lock_moved(conn: &mut Conn, mac: &str) -> DbResult<Option<PresentedMoved>> {
    let lock = statement(&MOVED_LOCK, params![mac]);
    first(conn.run(&[statement("BEGIN", Vec::new()), lock]).await?.pop())
}

/// The query of [`lock_moved`].
static MOVED_LOCK: LazyLock<String> = LazyLock::new(|| {
    let presented = "(t.token_hash = decode($1, 'hex') OR t.parent_hash = decode($1, 'hex')) AND t.moved IS NOT NULL";
    locked_refresh(&PresentedMoved::select(), presented)
});

/// Ends the family `family` (SQL of its id) and returns its session.
async fn end_family(conn: &mut Conn, family: &str, params: Vec<Option<String>>) -> DbResult<super::ended::Ended> {
    let (held, end) = (super::ended::held_sql(&format!("family_id = {family}")), super::ended::family_sql(family));
    let results = conn.run(&[statement(&held, params.clone()), statement(&end, params)]).await?;
    super::ended::Ended::of(results.last())
}

/// Rotates the locked token: the new one is stored, the old one remembers
/// the sealed answer for the grace period, the session slides, and older
/// answers of the family are forgotten. Commits.
pub async fn rotate(
    conn: &mut Conn,
    old: Uuid,
    new: &NewRefresh<'_>,
    reply_key_id: &str,
    reply_sealed: &[u8],
) -> DbResult<()> {
    conn.run(&[
        statement(&REFRESH_INSERT, insert_refresh(new, false)),
        statement(
            "UPDATE auth_private.refresh_tokens SET rotated_at = now(), reply_key_id = $2, reply_sealed = decode($3, 'base64') \
              WHERE id = $1",
            params![old, reply_key_id, data_encoding::BASE64.encode(reply_sealed)],
        ),
        statement(
            "UPDATE auth_private.refresh_tokens SET reply_key_id = NULL, reply_sealed = NULL \
              WHERE family_id = $1 AND id <> $2 AND reply_sealed IS NOT NULL AND rotated_at < now() - interval '1 minute'",
            params![new.family_id, old],
        ),
        statement(&SESSION_SLIDE, params![new.session_id]),
        statement("COMMIT", Vec::new()),
    ])
    .await
    .map(|_| ())
}

/// A refreshed session slides its 30 days forward, but not past its own end.
static SESSION_SLIDE: LazyLock<String> = LazyLock::new(|| {
    let days = super::flow::SSO_MAX_AGE / 86_400;
    format!(
        "UPDATE auth_private.sessions \
            SET last_seen_at = now(), expires_at = least(now() + interval '{days} days', not_after) \
          WHERE id = $1"
    )
});

/// Theft (an old token used after the grace period), or a token of a
/// banned user: the token's family ends, and with `session` the session it
/// hangs on. Commits.
///
/// A preview's token takes no single sign-on with it, only a session of
/// this project that nothing else hangs on: the preview's code holds the
/// token and can use it twice whenever it likes, which must not sign its
/// visitors out of production.
///
/// Returns what ended: the family's session in its project, and the
/// session itself when it goes (all of its projects).
pub async fn revoke_family(conn: &mut Conn, granted: &Granted, session: bool) -> DbResult<super::ended::Ended> {
    let family = super::ended::family_sql("$1::uuid");
    let sessions = super::ended::sessions_sql(
        "id = $1::uuid AND ($2::uuid IS NULL \
                            OR (project_id = $2::uuid \
                                AND NOT EXISTS (SELECT 1 FROM auth_private.refresh_tokens t \
                                                 WHERE t.session_id = sessions.id)))",
    );
    let only_of = (granted.env == EnvironmentKind::Preview.as_str()).then_some(granted.project_id);
    let results = conn
        .run(&[
            statement(&family, params![granted.family_id]),
            statement(&sessions, params![session.then_some(granted.session_id), only_of]),
            statement("COMMIT", Vec::new()),
        ])
        .await?;
    let mut ended = super::ended::Ended::of(results.first())?;
    ended.add(super::ended::Ended::of(results.get(1))?);
    Ok(ended)
}

/// RFC 7009: revokes the family of a refresh token of `client_id`.
/// Returns what ended: the family's session in its project.
pub async fn revoke(
    conn: &mut Conn,
    token_hash: &str,
    client_id: &str,
    env: Option<&str>,
) -> DbResult<super::ended::Ended> {
    let family = "(SELECT family_id FROM auth_private.refresh_tokens \
                    WHERE token_hash = decode($1, 'hex') AND client_id = $2 AND ($3::text IS NULL OR env = $3::text))";
    end_family(conn, family, params![token_hash, client_id, env]).await
}

/// The account of an access token (`sub`, session) as `userinfo` shows it,
/// while the session lasts, the person may sign in and `project` keeps the
/// account and does not ban it. The person is the session's; the token's
/// `sub` must be the account's id.
pub async fn userinfo(conn: &mut Conn, sub: Uuid, session_id: Uuid, project: Uuid) -> DbResult<Option<User>> {
    conn.query_opt(
        &format!(
            "SELECT {USER_JSON} || jsonb_build_object('id', {ACCOUNT_ID}, 'email', coalesce(c.email, u.email), \
                                                      'email_verified', c.email_confirmed_at IS NOT NULL) \
               FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
               JOIN auth.consents c ON c.user_id = u.id AND c.project_id = $3 \
              WHERE s.id = $2 AND s.expires_at > now() AND {PERSON_STATUS} = 'active' AND {act}",
            act = super::users::may_act(Some("$1")),
        ),
        params![sub, session_id, project],
    )
    .await
}

/// What `updateUser`, `reauthenticate` and `unlinkIdentity` need of the
/// account `sub` of `project` while session `session` lasts, read once
/// without a lock ([`password_change_look`]).
#[derive(Debug, Deserialize)]
pub struct PasswordChangeLook {
    /// A ban (the person's or the project's) keeps it out.
    pub banned: bool,
    /// Its own `user_metadata`, at a preview its `preview_user_metadata`
    /// (`{}` when none), where the caller asked for them: what
    /// `updateUser({ data })` merges into. Text, because an account may
    /// store values that take a hundred times as much memory once parsed.
    pub metadata: Option<Box<RawValue>>,
    /// The `auth.users` row of the account (a person or a holder).
    pub holder: Uuid,
    /// Its address; none for an anonymous account.
    pub email: Option<String>,
    /// Its own password's hash, never the person's.
    pub hash: Option<String>,
    /// The session began with a sign-in within the last ten minutes (a
    /// refresh is no sign-in).
    pub recent: bool,
    /// Its address was confirmed (an anonymous account's was not).
    #[serde(default)]
    pub confirmed: bool,
    /// The session may change how the account signs in: there is no second
    /// step, or it passed it ([`super::factors::may_change`]).
    pub may_change: bool,
}

/// Reads [`PasswordChangeLook`]; `None` when the session or the account
/// is gone. `aal2`: the call's token says so. `metadata`: the column of
/// those that it is to have ([`metadata_column`]), if any.
pub async fn password_change_look(
    conn: &mut Conn,
    project: Uuid,
    sub: Uuid,
    (session, aal2): (Uuid, bool),
    metadata: Option<&'static str>,
) -> DbResult<Option<PasswordChangeLook>> {
    let sql = format!(
        "SELECT jsonb_build_object('holder', c.user_id, 'email', coalesce(c.email, u.email), 'hash', pp.hash, \
                                   'recent', s.auth_time > now() - interval '10 minutes', \
                                   'confirmed', c.email_confirmed_at IS NOT NULL, \
                                   'banned', {PERSON_STATUS} = 'banned' OR NOT ({act}), \
                                   'may_change', {may_change}, 'metadata', {metadata}) \
           FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
           JOIN auth.consents c ON c.user_id = u.id AND c.project_id = $1 AND {ACCOUNT_ID} = $2 \
           LEFT JOIN auth_private.project_passwords pp ON pp.project_id = $1 AND pp.user_id = c.user_id \
          WHERE s.id = $3 AND s.expires_at > now() AND {PERSON_STATUS} <> 'deleted' AND {consented}",
        act = super::users::may_act(Some("$2")),
        metadata = metadata.map_or("NULL::jsonb".to_owned(), |column| format!("coalesce(c.{column}, '{{}}'::jsonb)")),
        consented = super::users::consented("c"),
        may_change = super::factors::may_change("s", "c", "$4::boolean"),
    );
    conn.query_opt(&sql, params![project, sub, session, aal2]).await
}

/// SQL that holds while the session `s` of the account `sub` of project
/// `p` lasts, the account has not withdrawn, and, unless `read` is NULL,
/// its metadata `column` is still `read` (all SQL expressions). Every write
/// of a bearer call stands under it, after the session row was locked in
/// the same transaction ([`update_account`]). With `change`, how the account
/// signs in changes, and the session may do that.
pub fn session_guard(p: &str, sub: &str, s: &str, (read, column): (&str, &str), change: Changing) -> String {
    format!(
        "EXISTS (SELECT 1 FROM auth_private.sessions gs \
                   JOIN auth.consents gc ON gc.user_id = gs.user_id AND gc.project_id = {p} \
                                        AND coalesce(gc.subject, gc.user_id) = {sub} \
                  WHERE gs.id = {s} AND gs.expires_at > now() AND {consented} \
                    AND ({read} IS NULL OR coalesce(gc.{column}, '{{}}'::jsonb) = {read}) AND {may})",
        consented = super::users::consented("gc"),
        may = change.sql("gs", "gc"),
    )
}

/// What a bearer call is about to change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Changing {
    /// Its data only.
    Data,
    /// How the account signs in, by a token that says `aal2` or does not.
    WaysIn { aal2: bool },
}

impl Changing {
    fn sql(self, s: &str, c: &str) -> String {
        match self {
            Self::Data => "true".to_owned(),
            Self::WaysIn { aal2 } => super::factors::may_change(s, c, if aal2 { "true" } else { "false" }),
        }
    }
}

/// The lock that opens every write of a bearer call: the account's row and
/// the session's, `$1` project, `$2` sub, `$3` session, `$4` the metadata
/// read (or NULL); answers whether the metadata `column` is still that. The
/// account first, as a second step locks them ([`super::factors`]).
fn session_lock_sql(column: &str) -> String {
    format!(
        "SELECT jsonb_build_object('same', $4::jsonb IS NULL \
                                           OR coalesce(c.{column}, '{{}}'::jsonb) = $4::jsonb) \
           FROM auth_private.sessions s \
           JOIN auth.consents c ON c.user_id = s.user_id AND c.project_id = $1::uuid AND {ACCOUNT_ID} = $2::uuid \
          WHERE s.id = $3::uuid AND s.expires_at > now() AND {consented} \
            FOR UPDATE OF c, s",
        consented = super::users::consented("c"),
    )
}

/// Asks `guard` ([`session_guard`]) in a statement of its own, after the
/// lock: a second step that was added while the lock was waited for counts.
fn allowed_sql(guard: &str) -> String {
    format!("SELECT to_jsonb({guard})")
}

fn is_allowed(result: Option<&crate::db::pgwire::StatementResult>) -> DbResult<bool> {
    Ok(result.map(rows::<bool>).transpose()?.is_some_and(|answer| answer == [true]))
}

/// Why a bearer call wrote nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocked {
    /// The session is gone.
    Gone,
    /// The account has a second step that the session did not pass.
    NeedsStep,
}

/// What `updateUser` writes ([`update_account`]).
pub struct AccountUpdate<'a> {
    pub project: Uuid,
    /// The account's id (the token's `sub`) and the token's session.
    pub sub: Uuid,
    pub session: Uuid,
    /// The account's address and the client.
    pub email: &'a str,
    pub client: &'a str,
    /// The new password's hash, if any.
    pub hash: Option<&'a str>,
    /// The name that the project's passkeys are bound to: those of the account are counted after a new password.
    pub passkeys: Option<&'a str>,
    /// The metadata as it was read, and as it is to be written: JSON.
    pub read: Option<&'a str>,
    pub metadata: Option<&'a str>,
    /// At a preview: the metadata is `preview_user_metadata`, and nothing
    /// else is written (the caller sends no hash).
    pub preview: bool,
    /// The challenges of an address change asked in the same call: a new
    /// password ends every other waiting change, not these.
    pub keep: &'a [Uuid],
    pub changing: Changing,
}

/// What [`update_account`] did.
pub enum Updated {
    /// Written.
    Done {
        /// As it is now.
        user: Box<BearerUser>,
        /// The sessions that the sign-out ended.
        ended: crate::enduser::ended::Ended,
        /// How many of them sign in all the same.
        passkeys: i64,
        /// What the button of the mail about a new password needs.
        since: Option<Since>,
    },
    /// The session is gone: nothing was written.
    Gone,
    /// The metadata changed since it was read: nothing was written.
    Changed,
    /// The account has a second step now that the session did not pass:
    /// nothing was written.
    NeedsStep,
}

/// `updateUser` in one round trip and one transaction (auth.md
/// "`updateUser`"): the session and account rows are locked first (for a
/// new password the user's before them, [`USER_HELD`]), and every write
/// stands under [`session_guard`]. With a hash: the account's
/// own password (`set_by: user`), `sign_out` (the API's `signOut({ scope:
/// "others" })` with the guard, `$6` the metadata read), a waiting address
/// change and re-authentication, and this client's waiting recovery codes
/// of the address; and its passkeys are counted. With metadata:
/// `user_metadata`, last. Then the user.
pub async fn update_account(
    conn: &mut Conn,
    u: &AccountUpdate<'_>,
    sign_out: Option<[crate::db::pgwire::Statement<'_>; 2]>,
) -> DbResult<Updated> {
    let read = u.read;
    let column = metadata_column(u.preview);
    let guard = session_guard("$1::uuid", "$2::uuid", "$3::uuid", ("$4::jsonb", column), u.changing);
    let lock = session_lock_sql(column);
    // The account's row as it is now: an account that joined its person
    // inside after the read has no holder any more.
    let row =
        format!("(SELECT c.user_id FROM auth.consents c WHERE c.project_id = $1::uuid AND {ACCOUNT_ID} = $2::uuid)");
    let password = format!(
        "INSERT INTO auth_private.project_passwords (project_id, user_id, hash, set_by) \
         SELECT $1::uuid, {row}, $5::text, 'user' WHERE {guard} \
         ON CONFLICT (project_id, user_id) DO UPDATE SET hash = EXCLUDED.hash, set_by = 'user', updated_at = now()"
    );
    let waiting = format!(
        "DELETE FROM auth_private.challenges WHERE project_id = $1::uuid AND user_id = {row} \
            AND kind IN ('email_change_current', 'email_change_new', 'reauthentication') AND {guard} \
            AND NOT (id = ANY($5::uuid[]))"
    );
    let recovery = format!(
        "UPDATE auth_private.codes SET consumed_at = now() \
          WHERE email = $5::text AND purpose = 'password' AND flow LIKE 'gotrue|%' AND consumed_at IS NULL \
            AND (CASE WHEN flow LIKE 'gotrue|%' THEN substr(flow, 8)::jsonb ->> 'c' END) = $6::text AND {guard}"
    );
    let metadata = format!(
        "UPDATE auth.consents c SET {column} = $5::jsonb, updated_at = now() \
          WHERE c.project_id = $1::uuid AND {ACCOUNT_ID} = $2::uuid AND {guard}"
    );
    let answer = gotrue_user_sql();
    let allowed = allowed_sql(&guard);
    let forgive = super::factors::forgive_account_sql("$1::uuid", "$2::uuid", &guard);
    let count = super::factors::count_passkeys_sql(&format!("f.project_id = $1::uuid AND f.user_id = {row}"), "$3");
    // [`USER_HELD`], by the account.
    let held = format!("SELECT 1 FROM auth.users WHERE id = {row} FOR NO KEY UPDATE");
    let mut statements = Vec::with_capacity(11);
    if u.hash.is_some() {
        statements.push(statement(&held, params![u.project, u.sub]));
    }
    let lock_at = statements.len();
    statements.push(statement(&lock, params![u.project, u.sub, u.session, read]));
    let gated = u.changing != Changing::Data;
    if gated {
        statements.push(statement(&allowed, params![u.project, u.sub, u.session, read]));
    }
    let (mut sign_out_at, mut count_at, mut since_at) = (None, None, None);
    if let Some(hash) = u.hash {
        statements.push(statement(&password, params![u.project, u.sub, u.session, read, hash]));
        // Its own lock, then what it ends.
        sign_out_at = sign_out.is_some().then_some(statements.len() + 1);
        statements.extend(sign_out.into_iter().flatten());
        let keep = format!("{{{}}}", u.keep.iter().map(Uuid::to_string).collect::<Vec<_>>().join(","));
        statements.push(statement(&waiting, params![u.project, u.sub, u.session, read, keep]));
        statements.push(statement(&recovery, params![u.project, u.sub, u.session, read, u.email, u.client]));
        statements.push(statement(&forgive, params![u.project, u.sub, u.session, read]));
        if let Some(name) = u.passkeys {
            count_at = Some(statements.len());
            statements.push(statement(&count, params![u.project, u.sub, name]));
        }
        since_at = Some(statements.len());
        let (since, account) = Since::of(Owner::Account { project: u.project, id: u.sub });
        statements.push(statement(since, account));
    }
    if let Some(new) = u.metadata {
        statements.push(statement(&metadata, params![u.project, u.sub, u.session, read, new]));
    }
    statements.push(statement(answer, params![u.sub, u.session, u.project, u.preview]));
    let mut results = conn.run(&statements).await?;
    let same = results.get(lock_at).map(rows::<Value>).transpose()?.and_then(|r| r.into_iter().next());
    let Some(same) = same else { return Ok(Updated::Gone) };
    if same["same"] != Value::Bool(true) {
        return Ok(Updated::Changed);
    }
    if gated && !is_allowed(results.get(lock_at + 1))? {
        return Ok(Updated::NeedsStep);
    }
    let ended = crate::enduser::ended::Ended::of(sign_out_at.and_then(|i| results.get(i)))?;
    let passkeys = super::factors::counted(count_at.and_then(|i| results.get(i)))?;
    let since = Since::read(since_at.and_then(|i| results.get(i)))?;
    let done = |user| Updated::Done { user: Box::new(user), ended, passkeys, since };
    Ok(first(results.pop())?.map_or(Updated::Gone, done))
}

/// The two challenges of `updateUser({ email })` (auth.md "`updateUser`"):
/// `email_change_new` to `new` and, when the account has a confirmed
/// address, `email_change_current` to `current`; 24 h, each holding the
/// other's id (`other` in `data`). A request replaces the account's waiting
/// one. Written only while the caller's session lasts and may do it, as
/// every bearer write ([`session_guard`]). Their ids, the new one's first.
pub async fn request_email_change(
    conn: &mut Conn,
    project: Uuid,
    sub: Uuid,
    (session, aal2): (Uuid, bool),
    current: Option<&str>,
    new: &str,
) -> DbResult<Result<(Uuid, Option<Uuid>), Blocked>> {
    let new_id = Uuid::now_v7();
    let current_id = current.map(|_| Uuid::now_v7());
    let read = ("NULL::jsonb", "user_metadata");
    let guard = session_guard("$1::uuid", "$2::uuid", "$3::uuid", read, Changing::WaysIn { aal2 });
    // The account's row as it is now, by its id (`sub`).
    let row =
        format!("(SELECT c.user_id FROM auth.consents c WHERE c.project_id = $1::uuid AND {ACCOUNT_ID} = $2::uuid)");
    let lock = session_lock_sql("user_metadata");
    let delete = format!(
        "DELETE FROM auth_private.challenges WHERE project_id = $1::uuid AND user_id = {row} \
            AND kind IN ('email_change_current', 'email_change_new') AND {guard}"
    );
    let insert = format!(
        "INSERT INTO auth_private.challenges (id, kind, project_id, user_id, email, data, expires_at) \
         SELECT $4::uuid, $5::text, $1::uuid, {row}, $6::text, jsonb_build_object('other', $7::uuid), \
                now() + interval '24 hours' \
          WHERE {guard}"
    );
    let allowed = allowed_sql(&guard);
    let mut statements = vec![
        statement(&lock, params![project, sub, session, None::<String>]),
        statement(&allowed, params![project, sub, session]),
        statement(&delete, params![project, sub, session]),
        statement(&insert, params![project, sub, session, new_id, "email_change_new", new, current_id]),
    ];
    if let (Some(id), Some(current)) = (current_id, current) {
        statements
            .push(statement(&insert, params![project, sub, session, id, "email_change_current", current, new_id]));
    }
    let results = conn.run(&statements).await?;
    let held = results.first().map(rows::<Value>).transpose()?.is_some_and(|r| !r.is_empty());
    if !held {
        return Ok(Err(Blocked::Gone));
    }
    Ok(if is_allowed(results.get(1))? { Ok((new_id, current_id)) } else { Err(Blocked::NeedsStep) })
}

/// The halves of an address change of `generateLink` for the account of
/// `holder` in `project`, to `new` (and from `current`, when the account has
/// a confirmed address): those that wait for the same new address are kept,
/// so that a second call for the other side completes the same change;
/// another new address replaces them. `(new half, current half)`.
pub async fn admin_email_change(
    conn: &mut Conn,
    project: Uuid,
    holder: Uuid,
    current: Option<&str>,
    new: &str,
    new_side: bool,
) -> DbResult<(Uuid, Option<Uuid>)> {
    #[derive(Deserialize)]
    struct Halves {
        new: Uuid,
        current: Option<Uuid>,
    }
    let (new_id, current_id) = (Uuid::now_v7(), current.map(|_| Uuid::now_v7()));
    // Kept: a new half to the same address, from the same current address
    // (none when the account has no confirmed one), while the change is not
    // made; one of its halves may be confirmed already, not the one this
    // call is for.
    let current_of = "(SELECT o.email FROM auth_private.challenges o WHERE o.id = (n.data ->> 'other')::uuid)";
    let other_open = "NOT EXISTS (SELECT 1 FROM auth_private.challenges o \
                                   WHERE o.id = (n.data ->> 'other')::uuid AND o.consumed_at IS NOT NULL)";
    let keep = format!(
        "SELECT jsonb_build_object('new', n.id, 'current', (n.data ->> 'other')::uuid) \
           FROM auth_private.challenges n \
          WHERE n.project_id = $1 AND n.user_id = $2 AND n.kind = 'email_change_new' AND n.email = $3 \
            AND n.expires_at > now() AND {current_of} IS NOT DISTINCT FROM $4::text \
            AND (n.consumed_at IS NULL OR {other_open}) \
            AND CASE WHEN $5::boolean THEN n.consumed_at IS NULL ELSE {other_open} AND $4::text IS NOT NULL END \
          ORDER BY n.created_at DESC LIMIT 1"
    );
    let lock = "SELECT 1 FROM auth.consents WHERE project_id = $1 AND user_id = $2 FOR UPDATE";
    let results = conn.run(&[statement("BEGIN", Vec::new()), statement(lock, params![project, holder])]).await?;
    drop(results);
    let kept: Option<Halves> = conn.query_opt(&keep, params![project, holder, new, current, new_side]).await?;
    if let Some(kept) = kept {
        conn.commit().await?;
        return Ok((kept.new, kept.current));
    }
    let delete = "DELETE FROM auth_private.challenges WHERE project_id = $1 AND user_id = $2 \
                    AND kind IN ('email_change_current', 'email_change_new')";
    let insert = "INSERT INTO auth_private.challenges (id, kind, project_id, user_id, email, data, expires_at) \
                  SELECT $3::uuid, $4::text, $1::uuid, $2::uuid, $5::text, jsonb_build_object('other', $6::uuid), \
                         now() + interval '24 hours' \
                   WHERE $5::text IS NOT NULL";
    conn.run(&[
        statement(delete, params![project, holder]),
        statement(insert, params![project, holder, new_id, "email_change_new", new, current_id]),
        statement(insert, params![project, holder, current_id, "email_change_current", current, new_id]),
    ])
    .await?;
    conn.commit().await?;
    Ok((new_id, current_id))
}

/// A half of an address change that still waits: its id and the address
/// it goes to.
#[derive(Debug, Deserialize)]
pub struct WaitingHalf {
    pub id: Uuid,
    pub email: String,
}

/// The halves of the address change that wait for the account with the
/// address `email` in `project` (`resend` with `type: email_change`).
pub async fn waiting_change(conn: &mut Conn, project: Uuid, email: &str) -> DbResult<Vec<WaitingHalf>> {
    let found: Option<Vec<WaitingHalf>> = conn
        .query_opt(
            "SELECT jsonb_agg(jsonb_build_object('id', ch.id, 'email', ch.email) ORDER BY ch.kind DESC) \
               FROM auth_private.challenges ch \
               JOIN auth.consents c ON c.user_id = ch.user_id AND c.project_id = ch.project_id \
              WHERE ch.project_id = $1 AND c.email = $2 \
                AND ch.kind IN ('email_change_current', 'email_change_new') \
                AND ch.consumed_at IS NULL AND ch.expires_at > now() \
             HAVING count(*) > 0",
            params![project, email],
        )
        .await?;
    Ok(found.unwrap_or_default())
}

/// What confirming one half of an address change did.
#[derive(Debug, Deserialize)]
pub struct ChangeHalf {
    /// The account's `auth.users` row (a person or a holder).
    pub holder: Uuid,
    /// The address it changes to.
    pub new_email: String,
    /// Every half of the request is confirmed now.
    pub ready: bool,
    /// The person or the project bans the account (or it withdrew): no change.
    pub banned: bool,
    /// The account's address before the change, if it had one.
    #[serde(default)]
    pub old_email: Option<String>,
    /// The new address's half was confirmed by a code of `generateLink`,
    /// not by our mail: the key vouches for the address, nobody proved it.
    #[serde(default)]
    pub new_by_key: bool,
}

/// Uses up the challenge `id` of an address change, mailed to `email` for
/// `project`. Both halves are locked first, by id, so of two confirmations
/// at once the second sees the first. `None` when it is not live.
pub async fn confirm_change_half(
    conn: &mut Conn,
    id: Uuid,
    email: &str,
    project: Uuid,
    generated: bool,
) -> DbResult<Option<ChangeHalf>> {
    let lock = "SELECT 1 FROM auth_private.challenges \
                 WHERE id = $1 OR id = (SELECT (data ->> 'other')::uuid FROM auth_private.challenges WHERE id = $1) \
                 ORDER BY id FOR UPDATE";
    let done = format!(
        "WITH done AS ( \
                  UPDATE auth_private.challenges SET consumed_at = now(), \
                                                     data = data || jsonb_build_object('key', $4::boolean) \
                   WHERE id = $1 AND email = $2 AND project_id = $3 \
                     AND kind IN ('email_change_current', 'email_change_new') \
                     AND consumed_at IS NULL AND expires_at > now() \
                  RETURNING id, kind, user_id, email, (data ->> 'other')::uuid AS other) \
                SELECT jsonb_build_object( \
                         'holder', d.user_id, \
                         'new_email', CASE WHEN d.kind = 'email_change_new' THEN d.email \
                                           ELSE (SELECT o.email FROM auth_private.challenges o \
                                                  WHERE o.id = d.other) END, \
                         'new_by_key', CASE WHEN d.kind = 'email_change_new' THEN $4::boolean \
                                            ELSE coalesce((SELECT (o.data ->> 'key')::boolean \
                                                             FROM auth_private.challenges o WHERE o.id = d.other), \
                                                          false) END, \
                         'ready', d.other IS NULL \
                                  OR EXISTS (SELECT 1 FROM auth_private.challenges o \
                                              WHERE o.id = d.other AND o.consumed_at IS NOT NULL), \
                         'old_email', (SELECT c.email FROM auth.consents c \
                                        WHERE c.user_id = d.user_id AND c.project_id = $3), \
                         'banned', coalesce((SELECT {PERSON_STATUS} = 'banned' OR NOT ({act}) \
                                               FROM auth.users u \
                                               JOIN auth.consents c ON c.user_id = u.id AND c.project_id = $3 \
                                              WHERE u.id = d.user_id), true)) \
                  FROM done d",
        act = super::users::may_act(None),
    );
    let results =
        conn.run(&[statement(lock, params![id]), statement(&done, params![id, email, project, generated])]).await?;
    Ok(results.last().map(rows::<ChangeHalf>).transpose()?.and_then(|r| r.into_iter().next()))
}

/// Whether an account of `project` has `email` (a change by the key's
/// `generateLink`: whether a person has it is never told, docs/auth-parity.md
/// rule 6, so only this project's accounts count).
pub async fn address_taken_here(conn: &mut Conn, project: Uuid, email: &str) -> DbResult<bool> {
    let taken: Option<Value> = conn
        .query_opt(
            "SELECT to_jsonb(1) FROM auth.consents WHERE project_id = $1 AND email = $2",
            params![project, email],
        )
        .await?;
    Ok(taken.is_some())
}

/// Whether `email` is taken for an address change in `project`: a person
/// has it, or an account here (docs/auth-parity.md: nothing merges).
pub async fn address_taken(conn: &mut Conn, project: Uuid, email: &str) -> DbResult<bool> {
    #[derive(Deserialize)]
    struct Taken {
        taken: bool,
    }
    let taken: Taken = conn
        .query_one(
            "SELECT jsonb_build_object('taken', \
                      EXISTS (SELECT 1 FROM auth.users WHERE email = $2) \
                      OR EXISTS (SELECT 1 FROM auth.consents WHERE project_id = $1 AND email = $2))",
            params![project, email],
        )
        .await?;
    Ok(taken.taken)
}

/// The account of `holder` (now a holder, after it left its person) in
/// `project` takes `new`, confirmed outside: nobody vouches for it beyond
/// the mail (rule 3). The codes and links of this client that wait for the
/// old address end. An anonymous account is one no more.
/// `confirmed_by` is `outside` when our mail proved the new address,
/// `key` when only the key's `generateLink` vouches for it. `asked` is a
/// challenge of the change: once it is gone ([`super::not_me`]) nobody asks
/// for it any more.
pub async fn take_address(
    conn: &mut Conn,
    project: Uuid,
    holder: Uuid,
    (new, confirmed_by): (&str, &str),
    client: &str,
    asked: Uuid,
) -> DbResult<bool> {
    let results = conn
        .run(&[
            statement(
                "UPDATE auth_private.codes SET consumed_at = now() \
                  WHERE email = (SELECT email FROM auth.consents WHERE project_id = $1 AND user_id = $2) \
                    AND consumed_at IS NULL AND flow LIKE 'gotrue|%' \
                    AND (CASE WHEN flow LIKE 'gotrue|%' THEN substr(flow, 8)::jsonb ->> 'c' END) = $3::text",
                params![project, holder, client],
            ),
            statement(
                "UPDATE auth.consents SET email = $3, email_confirmed_at = now(), confirmed_by = $4::text, \
                                          is_anonymous = false, \
                                          updated_at = now() \
                  WHERE project_id = $1 AND user_id = $2 \
                    AND NOT EXISTS (SELECT 1 FROM auth.consents o WHERE o.project_id = $1 AND o.email = $3) \
                    AND EXISTS (SELECT 1 FROM auth_private.challenges WHERE id = $5)",
                params![project, holder, new, confirmed_by, asked],
            ),
        ])
        .await?;
    Ok(results.last().is_some_and(|r| affected(r) == 1))
}

/// The metadata `updateUser({ data })` writes: a preview's own, kept apart
/// (auth.md "At a preview's address"), or the account's.
pub fn metadata_column(preview: bool) -> &'static str {
    if preview { "preview_user_metadata" } else { "user_metadata" }
}

/// What [`unlink_identity`] did.
pub enum Unlinked {
    Removed,
    /// Not the account's own provider identity.
    Missing,
    /// It was the last way in.
    Last,
    Blocked(Blocked),
}

/// `unlinkIdentity` in one round trip and one transaction: the session and
/// account rows are locked first; the account's own provider identity `id`
/// goes only while another way in stays (another identity, the address, or
/// the account's password), counted after the lock, so two calls at once
/// cannot remove the last two.
pub async fn unlink_identity(
    conn: &mut Conn,
    project: Uuid,
    sub: Uuid,
    (session, aal2): (Uuid, bool),
    id: Uuid,
) -> DbResult<Unlinked> {
    #[derive(Deserialize)]
    struct Done {
        found: bool,
        removed: bool,
    }
    let lock = session_lock_sql("user_metadata");
    let read = ("NULL::jsonb", "user_metadata");
    let guard = session_guard("$1::uuid", "$2::uuid", "$3::uuid", read, Changing::WaysIn { aal2 });
    let allowed = allowed_sql(&guard);
    let delete = format!(
        "WITH target AS ( \
                SELECT i.id, i.user_id FROM auth.identities i \
                 WHERE i.id = $4::uuid AND i.project_id = $1::uuid AND i.provider NOT IN ('email', 'password') \
                   AND i.user_id = (SELECT c.user_id FROM auth.consents c \
                                     WHERE c.project_id = $1::uuid AND {ACCOUNT_ID} = $2::uuid) \
                   AND {guard}), \
              gone AS ( \
                DELETE FROM auth.identities i USING target t \
                 WHERE i.id = t.id \
                   AND (SELECT count(*) FROM auth.identities o \
                         WHERE o.user_id = t.user_id AND o.project_id = $1::uuid AND o.id <> t.id \
                           AND o.provider NOT IN ('email', 'password')) \
                     + (SELECT count(*) FROM auth.consents a \
                         WHERE a.user_id = t.user_id AND a.project_id = $1::uuid AND a.email IS NOT NULL) \
                     + (SELECT count(*) FROM auth_private.project_passwords pp \
                         WHERE pp.user_id = t.user_id AND pp.project_id = $1::uuid) >= 1 \
                RETURNING i.id) \
         SELECT jsonb_build_object('found', EXISTS (SELECT 1 FROM target), 'removed', EXISTS (SELECT 1 FROM gone))"
    );
    let results = conn
        .run(&[
            statement(&lock, params![project, sub, session, None::<String>]),
            statement(&allowed, params![project, sub, session]),
            statement(&delete, params![project, sub, session, id]),
        ])
        .await?;
    let held = results.first().map(rows::<Value>).transpose()?.is_some_and(|r| !r.is_empty());
    if !held {
        return Ok(Unlinked::Blocked(Blocked::Gone));
    }
    if !is_allowed(results.get(1))? {
        return Ok(Unlinked::Blocked(Blocked::NeedsStep));
    }
    let done = results.get(2).map(rows::<Done>).transpose()?.and_then(|r| r.into_iter().next());
    Ok(match done {
        Some(Done { removed: true, .. }) => Unlinked::Removed,
        Some(Done { found: true, .. }) => Unlinked::Last,
        _ => Unlinked::Missing,
    })
}

/// The live nonce of `reauthenticate` with `flow` (bound to its session)
/// for `email`, one attempt counted: its id and code hash (hex). `None`
/// when there is none or its attempts are used up.
pub async fn nonce_attempt(conn: &mut Conn, email: &str, flow: &str) -> DbResult<Option<(Uuid, String)>> {
    #[derive(Deserialize)]
    struct Live {
        id: Uuid,
        code_hash: String,
    }
    let sql = format!(
        "UPDATE auth_private.codes SET attempts = attempts + 1 \
          WHERE id = (SELECT id FROM auth_private.codes WHERE email = $1 AND flow = $2 AND consumed_at IS NULL \
                         AND expires_at > now() ORDER BY created_at DESC LIMIT 1) \
            AND attempts < {} \
         RETURNING jsonb_build_object('id', id, 'code_hash', encode(code_hash, 'hex'))",
        super::limits::CODE_ATTEMPTS
    );
    let live: Option<Live> = conn.query_opt(&sql, params![email, flow]).await?;
    Ok(live.map(|l| (l.id, l.code_hash)))
}

/// Whether confirming the sign-up challenge `id` should offer to choose a
/// password: it was contested (two sign-ups with different passwords), and
/// the link does not carry `pkce`, the PKCE challenge of a sign-up of this
/// account, whose exchange inside starts its own password.
pub async fn signup_offer(conn: &mut Conn, id: Uuid, pkce: Option<&str>) -> DbResult<bool> {
    #[derive(Deserialize)]
    struct Offer {
        offer: bool,
    }
    let found: Option<Offer> = conn
        .query_opt(
            "SELECT jsonb_build_object('offer', ch.contested AND NOT EXISTS ( \
                      SELECT 1 FROM auth_private.challenges o \
                       WHERE o.kind = 'signup' AND o.project_id = ch.project_id AND o.user_id = ch.user_id \
                         AND o.pkce_challenge = $2::text)) \
               FROM auth_private.challenges ch WHERE ch.id = $1 AND ch.kind = 'signup'",
            params![id, pkce],
        )
        .await?;
    Ok(found.is_some_and(|f| f.offer))
}

crate::columns! {
    /// The user of a GoTrue bearer token ([`gotrue_user`]).
    pub struct BearerUser() {
        /// A ban (the person's or the project's) keeps it out.
        pub banned: bool = format!("{PERSON_STATUS} = 'banned' OR NOT ({})", super::users::may_act(Some("$1"))),
        way: WayIn = WayIn::select(),
        pub profile: Profile = Profile::select("$3::uuid", "$4::boolean"),
    }
}

impl BearerUser {
    /// GoTrue's user object, as this session sees it.
    pub fn user(&self) -> profile::User<'_> {
        self.profile.user(Some(&self.way))
    }
}

/// GoTrue's user object of the account `sub` in project `project_id`,
/// while session `session_id` lasts, and whether a ban keeps them out; one
/// query. The person is the session's. A deleted person has none.
pub async fn gotrue_user(
    conn: &mut Conn,
    sub: Uuid,
    session_id: Uuid,
    project_id: Uuid,
    preview: bool,
) -> DbResult<Option<BearerUser>> {
    conn.row(gotrue_user_sql(), params![sub, session_id, project_id, preview]).await
}

/// The query of [`gotrue_user`]: `$1` sub, `$2` session, `$3` project,
/// `$4` at a preview. Built once.
pub fn gotrue_user_sql() -> &'static str {
    &GOTRUE_USER
}

static GOTRUE_USER: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT {bearer} FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id {account} \
          WHERE s.id = $2 AND s.expires_at > now() AND {PERSON_STATUS} <> 'deleted' AND {ACCOUNT_ID} = $1",
        bearer = BearerUser::select(),
        account = account_of("$3::uuid"),
    )
});

/// Makes `auth.project_roles` the control plane's list of the projects'
/// roles: what the views filter by. A role not in it sees no account. With
/// `previews` (the preview migration is applied), each project's preview
/// role `<role>_preview` is listed too, as a preview. With `production`
/// (`views_0003_production` is applied), each row carries its project's
/// production environment, which the billing views compare with. Writes
/// nothing when the list is unchanged.
pub async fn sync_project_roles(
    conn: &mut Conn,
    roles: &[(String, Uuid, Option<Uuid>)],
    previews: bool,
    production: bool,
) -> DbResult<()> {
    const LISTED: &str = "jsonb_to_recordset($1::jsonb) \
         AS r(role text, project_id uuid, preview boolean, production_environment_id uuid)";
    let mut list: Vec<Value> = Vec::with_capacity(roles.len() * 2);
    for (role, project, environment) in roles {
        let row = |role: String, preview: bool| {
            serde_json::json!({
                "role": role,
                "project_id": project,
                "preview": preview,
                "production_environment_id": environment,
            })
        };
        list.push(row(role.clone(), false));
        if previews {
            list.push(row(format!("{role}_preview"), true));
        }
    }
    let list = Value::Array(list);
    let (gone, new) = if previews {
        (
            format!(
                "DELETE FROM auth.project_roles pr WHERE NOT EXISTS (SELECT 1 FROM {LISTED} \
                  WHERE r.role = pr.role AND r.project_id = pr.project_id AND r.preview = pr.preview)"
            ),
            if production {
                format!(
                    "INSERT INTO auth.project_roles (role, project_id, preview, production_environment_id) \
                     SELECT r.role, r.project_id, r.preview, r.production_environment_id FROM {LISTED} \
                     ON CONFLICT DO NOTHING"
                )
            } else {
                format!(
                    "INSERT INTO auth.project_roles (role, project_id, preview) \
                     SELECT r.role, r.project_id, r.preview FROM {LISTED} ON CONFLICT DO NOTHING"
                )
            },
        )
    } else {
        (
            format!(
                "DELETE FROM auth.project_roles pr \
                  WHERE NOT EXISTS (SELECT 1 FROM {LISTED} WHERE r.role = pr.role AND r.project_id = pr.project_id)"
            ),
            format!(
                "INSERT INTO auth.project_roles (role, project_id) SELECT r.role, r.project_id FROM {LISTED} \
                  ON CONFLICT DO NOTHING"
            ),
        )
    };
    // A row listed before its environment was known gets it here.
    let changed = format!(
        "UPDATE auth.project_roles pr SET production_environment_id = r.production_environment_id FROM {LISTED} \
          WHERE r.role = pr.role AND pr.production_environment_id IS DISTINCT FROM r.production_environment_id"
    );
    let mut statements = vec![statement(&gone, params![list]), statement(&new, params![list])];
    if previews && production {
        statements.push(statement(&changed, params![list]));
    }
    conn.run(&statements).await.map(|_| ())
}

/// A sign-up waits seven days, then it goes with an account that has
/// nothing else (auth.md "Sign-up"): an account without a person or an
/// address of its own (a holder), never confirmed, not anonymous, without
/// a ban, a session, a password, an identity or another project, whose
/// sign-ups all ended, made over seven days ago and never signed in to (a
/// project that confirms no address has such accounts, and an admin can
/// take their password and sessions away). One that an import made stays:
/// rows of the project's database name its id. Its project is told
/// `user.deleted`, as it was told `user.created`. Its challenges go when
/// they expire, with the password and metadata they hold. Before the
/// challenges' own purge, so it sees their end.
fn waited_out_sql() -> String {
    format!(
        "WITH gone AS (SELECT u.id FROM auth.users u JOIN auth.consents c ON c.user_id = u.id \
                        WHERE u.email IS NULL AND c.email_confirmed_at IS NULL AND NOT c.is_anonymous \
                          AND c.made_by IS DISTINCT FROM 'import' \
                          AND c.banned_until IS NULL AND c.granted_at < now() - interval '7 days' \
                          AND c.last_seen_at <= c.granted_at \
                          AND NOT EXISTS (SELECT 1 FROM auth_private.challenges ch \
                                           WHERE ch.user_id = u.id AND ch.kind = 'signup' AND ch.expires_at > now()) \
                          AND NOT EXISTS (SELECT 1 FROM auth_private.sessions s WHERE s.user_id = u.id) \
                          AND NOT EXISTS (SELECT 1 FROM auth_private.project_passwords p WHERE p.user_id = u.id) \
                          AND NOT EXISTS (SELECT 1 FROM auth.identities i WHERE i.user_id = u.id) \
                          AND NOT EXISTS (SELECT 1 FROM auth.consents o \
                                           WHERE o.user_id = u.id AND o.project_id <> c.project_id) \
                        LIMIT 1000), \
              told AS ({told} RETURNING 1) \
         DELETE FROM auth.users WHERE id IN (SELECT id FROM gone)",
        told = super::users::events_sql("user.deleted", "c.user_id IN (SELECT id FROM gone)", true),
    )
}

/// Deletes what expired (codes, authorization codes, sessions with their
/// tokens, failure rows, kept bans that are over, factors that nobody
/// verified within a day, what a cutover noted that nobody can repeat any
/// more), a bounded number per table and call.
pub async fn purge_expired(conn: &mut Conn) -> DbResult<()> {
    let window = super::limits::FAILURE_WINDOW_MIN;
    let purge = |table: &str, column: &str, condition: &str| {
        format!(
            "DELETE FROM auth_private.{table} WHERE ctid = ANY(ARRAY(SELECT ctid FROM auth_private.{table} \
              WHERE {column} {condition} LIMIT 1000))"
        )
    };
    let codes = purge("codes", "expires_at", "< now() - interval '1 hour'");
    let challenges = purge("challenges", "expires_at", "< now() - interval '1 hour'");
    let grants = purge("grants", "expires_at", "< now() - interval '1 hour'");
    let refresh = purge("refresh_tokens", "expires_at", "< now()");
    let sessions = purge("sessions", "expires_at", "< now()");
    // A kept ban that is over gives nothing back any more.
    let kept_bans = purge("kept_bans", "banned_until", "<= now()");
    let factors = purge("factors", "created_at", "< now() - interval '1 day' AND verified_at IS NULL");
    let moved = purge("moved_accounts", "moved_at", "< now() - interval '8 days'");
    // A lockout notice's row (one email per user per day) stays its day, and
    // so do wrong codes of a second step.
    let attempts = purge(
        "attempts",
        "at",
        &format!(
            "< now() - interval '{window} minutes' \
               AND (kind NOT IN ('lockout_notice', 'mfa_user', 'mfa_mail') OR at < now() - interval '1 day')"
        ),
    );
    conn.run(&[
        statement(&waited_out_sql(), Vec::new()),
        statement(&codes, Vec::new()),
        statement(&grants, Vec::new()),
        statement(&refresh, Vec::new()),
        statement(&sessions, Vec::new()),
        statement(&attempts, Vec::new()),
        statement(&challenges, Vec::new()),
        statement(&kept_bans, Vec::new()),
        statement(&factors, Vec::new()),
        statement(&moved, Vec::new()),
    ])
    .await
    .map(|_| ())
}

// ------------------------------------------------------------------ linkIdentity

/// A provider's identity for the account of a `linkIdentity` flow (auth.md
/// "Phase A provider calls (A6)"), with the session that asked.
pub struct LinkIdentity<'a> {
    pub project: Uuid,
    /// The account's id (`sub`: its own subject, else its user's id).
    pub user: Uuid,
    pub session: Uuid,
    /// The token that asked says so.
    pub aal2: bool,
    pub provider: &'a str,
    pub issuer: Option<&'a str>,
    pub subject: &'a str,
    pub email: Option<&'a str>,
    /// An anonymous account takes this address with the identity: confirmed
    /// by the provider's word (`provider` where it owns the address, else
    /// `outside`), joined to nobody now.
    pub address: Option<&'a str>,
    pub owned: bool,
}

/// What [`link_identity`] found.
pub enum Linking {
    /// Written: the account's user (as it was before the statement), whether
    /// its address hears of it (the first new way in of the day), and what
    /// the button of that mail needs.
    Linked { user: User, tell: bool, since: Option<Since> },
    /// Free to link (only looked at): the account's address (empty for
    /// none), whether it is anonymous, and whether `address` has an account
    /// here. Read in the look itself, so nothing of it travels in a URL.
    Free { email: String, anonymous: bool, address_taken: bool },
    /// This account, another account here, or a person with an account
    /// here has the identity.
    Taken,
    /// The session that asked ended, or the account is banned.
    Gone,
    /// The address an anonymous account would take has an account here.
    AddressTaken,
    /// The account has a second step that the session did not pass.
    NeedsStep,
}

/// Looks at, and with `write` writes, the identity of `l` for its account,
/// in one statement: only while the session that asked lives and the
/// account is not banned, and only when nobody here has the identity. A
/// person's identity whose person has no account here is no obstacle
/// (docs/auth-parity.md rule 6). Written with `way_added`.
///
/// An anonymous account that takes `address` with it (only after the
/// identity is in: a conflict on the address undoes both) loses in the same
/// statement whatever anybody holds of it, by the one list of rule 3
/// ([`super::member::STRANGER_TABLES`]): every session, the one that asked too,
/// and everything that waits for it. The statement's snapshot keeps the
/// identity it writes; the caller opens the new session afterwards.
pub async fn link_identity(conn: &mut Conn, l: &LinkIdentity<'_>, write: bool) -> DbResult<Linking> {
    #[derive(Deserialize)]
    struct Found {
        ok: bool,
        may: bool,
        taken: bool,
        address_taken: bool,
        user: Option<User>,
        told: bool,
        #[serde(default)]
        email: Option<String>,
        #[serde(default)]
        anonymous: Option<bool>,
    }
    let ends: String = super::member::STRANGER_TABLES
        .iter()
        .enumerate()
        .map(|(n, table)| {
            format!("end{n} AS (DELETE FROM {table} WHERE user_id IN (SELECT user_id FROM addr) RETURNING 1), ")
        })
        .collect();
    // One statement: what it reads, the insert, its event (as `add_event`)
    // and the answer.
    let sql = format!(
        "WITH ok AS (SELECT c.user_id, coalesce(c.email, '') AS email, c.is_anonymous, {may} AS may \
                       FROM auth.consents c \
                       JOIN auth_private.sessions s ON s.user_id = c.user_id \
                       JOIN auth.users u ON u.id = c.user_id \
                      WHERE c.project_id = $5 AND {ACCOUNT_ID} = $7 AND c.withdrawn_at IS NULL \
                        AND s.id = $6 AND s.project_id = $5 AND s.expires_at > now() \
                        AND (s.not_after IS NULL OR s.not_after > now()) \
                        AND NOT coalesce(c.banned_until > now(), false) \
                        AND NOT coalesce(u.banned_until > now(), false) AND u.status = 'active'), \
              taken AS (SELECT 1 FROM auth.identities i \
                         WHERE i.provider = $1 AND i.issuer IS NOT DISTINCT FROM $2 AND i.subject = $3 \
                           AND (i.project_id = $5 \
                                OR (i.project_id IS NULL \
                                    AND (i.user_id IN (SELECT user_id FROM ok) \
                                         OR EXISTS (SELECT 1 FROM auth.consents c2 \
                                                                    WHERE c2.user_id = i.user_id \
                                                                      AND c2.project_id = $5))))), \
              address_taken AS (SELECT 1 FROM auth.consents o \
                                 WHERE $9::text IS NOT NULL AND o.project_id = $5 AND o.email = $9), \
              told AS (SELECT 1 FROM auth_private.account_events e \
                        WHERE e.project_id = $5 AND e.user_id IN (SELECT user_id FROM ok) AND e.kind = 'way_added' \
                          AND e.at > now() - interval '1 day'), \
              ins AS (INSERT INTO auth.identities (user_id, provider, issuer, subject, email, project_id, set_by, \
                                                   last_sign_in_at) \
                      SELECT ok.user_id, $1, $2, $3, $4, $5::uuid, 'user', now() FROM ok \
                       WHERE $8::boolean AND ok.may AND NOT EXISTS (SELECT 1 FROM taken) \
                         AND NOT EXISTS (SELECT 1 FROM address_taken) \
                         AND ($9::text IS NULL OR ok.is_anonymous) \
                      ON CONFLICT DO NOTHING RETURNING user_id), \
              addr AS (UPDATE auth.consents c \
                          SET email = $9, email_confirmed_at = now(), is_anonymous = false, updated_at = now(), \
                              confirmed_by = CASE WHEN $10::boolean THEN 'provider' ELSE 'outside' END \
                         FROM ins \
                        WHERE $9::text IS NOT NULL AND c.project_id = $5 AND c.user_id = ins.user_id \
                          AND c.is_anonymous \
                       RETURNING c.user_id), \
              {ends}\
              ev AS (INSERT INTO auth_private.account_events (id, project_id, user_id, kind, data) \
                     SELECT gen_random_uuid(), $5::uuid, ins.user_id, 'way_added', \
                            jsonb_build_object('by', 'user') \
                       FROM ins RETURNING project_id, user_id), \
              old AS ({old}) \
         SELECT jsonb_build_object('ok', EXISTS (SELECT 1 FROM ok), 'may', EXISTS (SELECT 1 FROM ok WHERE may), \
                'taken', EXISTS (SELECT 1 FROM taken), \
                'address_taken', EXISTS (SELECT 1 FROM address_taken), 'told', EXISTS (SELECT 1 FROM told), \
                'email', (SELECT email FROM ok LIMIT 1), 'anonymous', (SELECT is_anonymous FROM ok LIMIT 1), \
                'user', (SELECT {user} FROM ins JOIN auth.users u ON u.id = ins.user_id LIMIT 1))",
        user = user_json_in("$5::uuid"),
        may = super::factors::may_change("s", "c", "$11::boolean"),
        old = old_events_go(),
    );
    let values = params![
        l.provider, l.issuer, l.subject, l.email, l.project, l.session, l.user, write, l.address, l.owned, l.aal2
    ];
    // Held while it is written, so that a second step that is being added
    // comes before it or after it.
    let lock = format!(
        "SELECT 1 FROM auth.consents c WHERE $3::boolean AND c.project_id = $1 AND {ACCOUNT_ID} = $2 FOR NO KEY UPDATE"
    );
    let mut statements = vec![statement(&lock, params![l.project, l.user, write]), statement(&sql, values)];
    if write {
        let (since, account) = Since::of(Owner::Account { project: l.project, id: l.user });
        statements.push(statement(since, account));
    }
    let results = conn.run(&statements).await?;
    let since = Since::read(results.get(2))?;
    let found = results.get(1).map(rows::<Found>).transpose()?.and_then(|rows| rows.into_iter().next());
    let Some(found) = found else { return Ok(Linking::Gone) };
    Ok(match found.user {
        Some(user) => Linking::Linked { user, tell: !found.told, since },
        None if !found.ok => Linking::Gone,
        None if !found.may => Linking::NeedsStep,
        None if found.taken => Linking::Taken,
        None if write && found.address_taken => Linking::AddressTaken,
        None => Linking::Free {
            email: found.email.unwrap_or_default(),
            anonymous: found.anonymous.unwrap_or(false),
            address_taken: found.address_taken,
        },
    })
}

/// Spends an ID token that came without a nonce (`signInWithIdToken` of a
/// record with `id_token_without_nonce`): its hash in a unique row until
/// `exp` (seconds), so it works once also under two calls at the same
/// moment. Rows of expired tokens go in the same statement. Kept as kind
/// `oauth_state`, a provider's state of no other use. `false`: spent before.
pub async fn spend_id_token(conn: &mut Conn, project: Uuid, hash: &str, exp: i64) -> DbResult<bool> {
    let n = conn
        .execute(
            "WITH old AS (DELETE FROM auth_private.challenges WHERE kind = 'oauth_state' AND expires_at < now()) \
             INSERT INTO auth_private.challenges (id, kind, project_id, code_hash, expires_at) \
             VALUES ($1::uuid, 'oauth_state', $2::uuid, decode($3::text, 'hex'), to_timestamp($4::bigint)) \
             ON CONFLICT (code_hash) WHERE code_hash IS NOT NULL DO NOTHING",
            params![Uuid::now_v7(), project, hash, exp],
        )
        .await?;
    Ok(n == 1)
}

/// The user `user_id` as the account of `project` shows it now (after a
/// statement whose own answer was read before its writes).
pub async fn user_now(conn: &mut Conn, user_id: Uuid, project: Uuid) -> DbResult<Option<User>> {
    let sql = format!("SELECT {} FROM auth.users u WHERE u.id = $1", user_json_in("$2::uuid"));
    conn.query_opt(&sql, params![user_id, project]).await
}

/// A `linkIdentity` that waits for its answer (auth.md "Phase A provider
/// calls (A6)"): with PKCE for the exchange of its code (`code_hash` and
/// the app's challenge), without for the page's button. Ten minutes, kept
/// in `challenges` (kind `pkce`); `data` holds the identity and the
/// session that asked, nothing secret.
pub async fn wait_link(
    conn: &mut Conn,
    id: Uuid,
    l: &LinkIdentity<'_>,
    code_hash: Option<&str>,
    pkce_challenge: Option<&str>,
) -> DbResult<()> {
    let data = serde_json::json!({
        "session": l.session, "provider": l.provider, "issuer": l.issuer, "subject": l.subject, "email": l.email,
        "address": l.address, "owned": l.owned, "user_id": l.user, "aal2": l.aal2,
    });
    let sql = format!(
        "INSERT INTO auth_private.challenges (id, kind, project_id, user_id, code_hash, pkce_challenge, data, \
                                              expires_at) \
         SELECT $1::uuid, 'pkce', $2::uuid, c.user_id, decode($3::text, 'hex'), $4::text, $5::jsonb, \
                now() + interval '10 minutes' \
           FROM auth.consents c WHERE c.project_id = $2::uuid AND {ACCOUNT_ID} = $6::uuid"
    );
    conn.execute(&sql, params![id, l.project, code_hash, pkce_challenge, data.to_string(), l.user]).await.map(|_| ())
}

/// A waiting link, taken once ([`wait_link`]).
#[derive(Debug, Deserialize)]
pub struct WaitingLink {
    pub user_id: Uuid,
    pub pkce_challenge: Option<String>,
    pub session: Uuid,
    pub provider: String,
    pub issuer: Option<String>,
    pub subject: String,
    pub email: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub owned: bool,
    #[serde(default)]
    pub aal2: bool,
}

impl WaitingLink {
    pub fn login(&self) -> Login<'_> {
        Login { provider: &self.provider, issuer: self.issuer.as_deref(), subject: &self.subject }
    }

    pub fn identity(&self, project: Uuid) -> LinkIdentity<'_> {
        LinkIdentity {
            project,
            user: self.user_id,
            session: self.session,
            aal2: self.aal2,
            provider: &self.provider,
            issuer: self.issuer.as_deref(),
            subject: &self.subject,
            email: self.email.as_deref(),
            address: self.address.as_deref(),
            owned: self.owned,
        }
    }
}

/// Takes the waiting link of `project` by its code's hash (PKCE) or by its
/// id (the page, no PKCE): spent whatever comes after; `None` when there
/// is none, it was taken, or it expired.
pub async fn take_link(
    conn: &mut Conn,
    project: Uuid,
    code_hash: Option<&str>,
    id: Option<Uuid>,
) -> DbResult<Option<WaitingLink>> {
    conn.query_opt(
        "UPDATE auth_private.challenges SET consumed_at = now() \
          WHERE kind = 'pkce' AND project_id = $1 AND consumed_at IS NULL AND expires_at > now() \
            AND ((code_hash = decode($2, 'hex') AND pkce_challenge IS NOT NULL) \
                 OR (id = $3::uuid AND $2::text IS NULL AND pkce_challenge IS NULL)) \
         RETURNING jsonb_build_object('pkce_challenge', pkce_challenge) || data",
        params![project, code_hash, id],
    )
    .await
}
