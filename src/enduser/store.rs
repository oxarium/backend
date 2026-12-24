//! The sign-in flows' reads and writes in the Workspace DB (schemas `auth`
//! and `auth_private`), as `platform` over [`crate::wsdb`]. One round trip
//! per operation; every lookup goes through a primary key or an index of
//! `auth_0002_schema`. Secrets are looked up by their SHA-256 (hex here,
//! `bytea` there) and never stored in clear.

use std::sync::LazyLock;

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::enduser::users::ACCOUNT_ID;
use crate::params;
use crate::wsdb::{Conn, DbResult, affected, rows, statement};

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

/// The account fields of a token for project `project` (SQL of a uuid), of
/// the user `u` and session `s`, for `jsonb_build_object`: the account's
/// phone, metadata and anonymity, the session's level, and its methods with
/// their times, newest first (GoTrue's `amr`). `provider` and `providers`
/// in `app_metadata` are ours.
fn token_account(project: &str, preview: &str) -> String {
    format!(
        "'account', {account}, \
         'aal', s.aal, \
         'methods', CASE WHEN jsonb_array_length(s.methods) > 0 THEN s.methods \
                    ELSE COALESCE((SELECT jsonb_agg(jsonb_build_object( \
                                     'method', CASE m WHEN 'pwd' THEN 'password' WHEN 'fed' THEN 'oauth' ELSE m END, \
                                     'timestamp', floor(extract(epoch FROM s.auth_time))::bigint)) \
                                     FROM unnest(s.amr) m), '[]'::jsonb) END",
        account = account_fields(project, preview),
    )
}

/// What the account `u` of project `project` (SQL of a uuid) shows to its
/// app, the same in a token and in GoTrue's user object: its id (`sub`),
/// address, `phone` (`""` when none), `is_anonymous`, `user_metadata`,
/// `app_metadata`, and its own times: when it came to this project and
/// last signed in here, never the person's, which would tell one project
/// about another (docs/auth-parity.md rule 6). With a
/// session `s` (null where there is none) it is that session's view. Where
/// `preview` (SQL) holds, a preview's own `data` shows over the account's
/// (`preview_user_metadata`, auth.md "At a preview's address").
/// `user_metadata` starts with what GoTrue copies from the address's
/// identity (`sub`, `email`, `email_verified`, `phone_verified`), under
/// what the account stored: rendered here and never saved, so that
/// `updateUser({ data })` does not keep them and they follow the address.
/// While an address change waits: `new_email` and `email_change_sent_at`
/// (apps show "waiting for …" from it), from its row of this project.
/// An account a key made has not signed in while `last_seen_at` is still
/// the time it was made: no `last_sign_in_at`, as GoTrue leaves it out, so
/// apps can list who never came. Only there is the finished object taken
/// apart again (`-` copies all of it): everybody else's is used as it is,
/// and `OFFSET 0` keeps the planner from writing it out twice.
fn account_fields(project: &str, preview: &str) -> String {
    format!(
        "(SELECT CASE WHEN a.never_came THEN a.object - 'last_sign_in_at' ELSE a.object END \
            FROM (SELECT {object} AS object, \
                         c.made_by IN ('key', 'admin') AND c.last_seen_at = c.granted_at AS never_came \
                    FROM (SELECT 1) one LEFT JOIN auth.consents c ON c.user_id = u.id AND c.project_id = {project} \
                  OFFSET 0) a)",
        object = account_object(project, preview),
    )
}

/// What GoTrue keeps in `user_metadata` of an account a key made: only
/// `email_verified` (nothing for an invite not yet accepted), beside what
/// the caller gave; people copy it into their own tables.
const KEY_MADE_METADATA: &str = "CASE WHEN c.invited_at IS NOT NULL AND c.email_confirmed_at IS NULL THEN '{}'::jsonb \
          ELSE jsonb_build_object('email_verified', c.email_confirmed_at IS NOT NULL) END";

/// The object of [`account_fields`], over the user `u` and the account `c`.
fn account_object(project: &str, preview: &str) -> String {
    format!(
        "jsonb_build_object('id', coalesce(c.subject, u.id), \
                   'email', CASE WHEN {open} THEN coalesce(c.email, u.email) ELSE '' END, \
                   'email_confirmed_at', c.email_confirmed_at, 'confirmed_at', c.email_confirmed_at, \
                   'created_at', c.granted_at, 'last_sign_in_at', c.last_seen_at, 'updated_at', c.updated_at, \
                   'phone', coalesce(c.phone, ''), 'is_anonymous', coalesce(c.is_anonymous, false), \
                   'user_metadata', CASE WHEN c.made_by IN ('key', 'admin') THEN {key_made} \
                                         WHEN c.email IS NOT NULL AND {open} \
                                         THEN jsonb_build_object('sub', coalesce(c.subject, u.id)::text, \
                                                  'email', c.email, \
                                                  'email_verified', c.email_confirmed_at IS NOT NULL, \
                                                  'phone_verified', false) \
                                         ELSE '{{}}'::jsonb END \
                                    || jsonb_strip_nulls(jsonb_build_object( \
                                        'name', CASE WHEN {open} THEN u.name END, \
                                        'picture', CASE WHEN {open} THEN u.picture_url END)) \
                                    || coalesce(c.user_metadata, '{{}}'::jsonb) \
                                    || CASE WHEN {preview} THEN coalesce(c.preview_user_metadata, '{{}}'::jsonb) \
                                            ELSE '{{}}'::jsonb END, \
                   'app_metadata', coalesce(c.app_metadata, '{{}}'::jsonb) || {providers}) \
                 || coalesce((SELECT jsonb_build_object('new_email', ch.email, 'email_change_sent_at', ch.created_at) \
                                FROM auth_private.challenges ch \
                               WHERE ch.user_id = c.user_id AND ch.project_id = {project} \
                                 AND ch.kind = 'email_change_new' AND ch.consumed_at IS NULL AND ch.expires_at > now() \
                               ORDER BY ch.created_at DESC LIMIT 1), '{{}}'::jsonb)",
        providers = providers(project),
        key_made = KEY_MADE_METADATA,
        open = format_args!("(c.user_id IS NULL OR {})", super::users::consented("c")),
    )
}

/// `provider` and `providers` of `app_metadata` (docs/auth-parity.md
/// section 8, 2): the account's own identities in project `project` and
/// the way in of session `s`, oldest first; never the person's other ways
/// in, which tell about other projects.
fn providers(project: &str) -> String {
    format!(
        "(SELECT jsonb_build_object('provider', coalesce(w.ways -> 0, '\"email\"'::jsonb), \
                                    'providers', coalesce(w.ways, '[\"email\"]'::jsonb)) \
            FROM (SELECT jsonb_agg(p ORDER BY o) AS ways \
                    FROM (SELECT p, min(o) AS o \
                            FROM (SELECT CASE WHEN i.provider = 'password' THEN 'email' ELSE i.provider END, \
                                         i.created_at \
                                    FROM auth.identities i WHERE i.user_id = u.id AND i.project_id = {project} \
                                  UNION ALL \
                                  SELECT CASE WHEN 'fed' = ANY(s.amr) THEN 'google' ELSE 'email' END, s.auth_time \
                                   WHERE s.id IS NOT NULL) a(p, o) \
                           GROUP BY p) b) w)"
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

/// [`USER_JSON`] of a token's user in `project`: a holder has no address of
/// its own, so it reads its account's (`""` for an anonymous account).
fn token_user_json(project: &str) -> String {
    format!(
        "({USER_JSON} || jsonb_build_object('email', coalesce(u.email, \
             (SELECT ue.email FROM auth.consents ue WHERE ue.user_id = u.id AND ue.project_id = {project}), '')))"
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
/// The write changes nothing when the password changed since the check.
#[derive(Debug)]
pub struct Rehash {
    project: Option<Uuid>,
    old: String,
    new: String,
}

impl Rehash {
    /// The update; with `opened`, only while session `$2` exists. `$1` user,
    /// `$3` new hash, `$4` old hash, `$5` project.
    fn statement(&self, user_id: Uuid, session: Option<Uuid>) -> (String, Vec<Option<String>>) {
        // Every parameter is used, so that each has a type.
        let opened = if session.is_some() { OPENED } else { "$2::uuid IS NULL" };
        let sql = match self.project {
            None => format!(
                "UPDATE auth_private.passwords SET hash = $3, updated_at = now() \
                  WHERE user_id = $1 AND hash = $4 AND $5::uuid IS NULL AND {opened}"
            ),
            Some(_) => format!(
                "UPDATE auth_private.project_passwords SET hash = $3, updated_at = now() \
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
              pw AS (SELECT hash, project_id FROM ( \
                       SELECT pp.hash, pp.project_id, 0 AS o FROM auth_private.project_passwords pp \
                        WHERE $5::boolean AND pp.project_id = $4::uuid AND pp.user_id = (SELECT id FROM who) \
                       UNION ALL \
                       SELECT p.hash, NULL::uuid, 1 FROM auth_private.passwords p \
                        WHERE p.user_id = (SELECT id FROM who)) h ORDER BY o LIMIT 1) \
         SELECT jsonb_build_object( \
           'user', (SELECT {user} FROM auth.users u WHERE u.id = (SELECT id FROM who)), \
           'hash', (SELECT hash FROM pw), 'hash_project', (SELECT project_id FROM pw), \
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
    );
    let api = way != PasswordWay::Pages;
    let closed = way == PasswordWay::ApiClosed;
    conn.query_one(&sql, params![email, user_key, address_key, project, api, closed]).await
}

/// Counts a failed password attempt for the user (by email) and the address.
pub async fn password_failed(conn: &mut Conn, user_key: &str, address_key: &str) -> DbResult<()> {
    conn.execute(
        "INSERT INTO auth_private.attempts (kind, key) VALUES ('password_user', decode($1, 'hex')), \
                                                             ('password_address', decode($2, 'hex'))",
        params![user_key, address_key],
    )
    .await
    .map(|_| ())
}

/// Claims the user's "was this you?" email of the day (auth.md "Limits"):
/// `true` when none was sent in the last 24 h. Guesses sent together may
/// claim at once: a lock on the key, held to the end of this one round
/// trip's transaction, lets the second see the first one's row.
pub async fn lockout_notice_claim(conn: &mut Conn, user_key: &str) -> DbResult<bool> {
    let results = conn
        .run(&[
            statement("SELECT pg_advisory_xact_lock(hashtextextended('lockout_notice:' || $1, 0))", params![user_key]),
            statement(
                "INSERT INTO auth_private.attempts (kind, key) SELECT 'lockout_notice', decode($1, 'hex') \
                  WHERE NOT EXISTS (SELECT 1 FROM auth_private.attempts WHERE kind = 'lockout_notice' \
                                      AND key = decode($1, 'hex') AND at > now() - interval '1 day')",
                params![user_key],
            ),
        ])
        .await?;
    Ok(results.last().is_some_and(|r| affected(r) == 1))
}

/// Replaces a hash made with older parameters, in its own row, unless the
/// password changed since it was checked.
pub async fn rehash(conn: &mut Conn, user_id: Uuid, rehash: &Rehash) -> DbResult<()> {
    let (sql, params) = rehash.statement(user_id, None);
    conn.execute(&sql, params).await.map(|_| ())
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
        // sign-in (proven before) changes nothing here.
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

/// The one statement that records an event: kind `kind`
/// (`EndUserEvent.kind`) for each account `(project_id, user_id)` of
/// `accounts`, after the CTEs `with` (each ending in `, `). `by` and `way`
/// go into its data. Each account keeps its newest 100 events: older ones
/// go in the same statement (the index on the account serves it), so no
/// sweep reads the table. `kind`, `by` and `way` are constants of the
/// code, never request text.
pub(crate) fn add_event(
    with: &str,
    accounts: &str,
    kind: &'static str,
    by: &'static str,
    way: Option<&'static str>,
) -> String {
    let way = way.map_or(String::new(), |w| format!(", 'way', '{w}'"));
    // The new row is not visible to the DELETE: 99 old ones stay with it.
    format!(
        "WITH {with}ev AS (INSERT INTO auth_private.account_events (id, project_id, user_id, kind, data) \
                     SELECT gen_random_uuid(), a.project_id, a.user_id, '{kind}', \
                            jsonb_build_object('by', '{by}'{way}) \
                       FROM ({accounts}) a RETURNING project_id, user_id) \
         DELETE FROM auth_private.account_events e \
          USING (SELECT DISTINCT project_id, user_id FROM ev) a \
          WHERE e.project_id = a.project_id AND e.user_id = a.user_id \
            AND e.id IN (SELECT x.id FROM auth_private.account_events x \
                          WHERE x.project_id = a.project_id AND x.user_id = a.user_id \
                          ORDER BY x.at DESC OFFSET 99)"
    )
}

/// [`add_event`] for every account of the person `$1`.
pub(crate) fn person_event(kind: &'static str, by: &'static str, way: Option<&'static str>) -> String {
    add_event("", "SELECT c.project_id, c.user_id FROM auth.consents c WHERE c.user_id = $1::uuid", kind, by, way)
}

/// Sets the user's password; every session of the user ends (auth.md
/// "Recovery": a new password signs the user out everywhere else; the
/// caller opens the new session afterwards).
pub async fn set_password(conn: &mut Conn, user_id: Uuid, hash: &str, email: &str) -> DbResult<super::ended::Ended> {
    let sign_out = format!(
        "WITH ended AS (DELETE FROM auth_private.sessions WHERE user_id = $1 RETURNING id, project_id) \
         SELECT {} FROM ended",
        super::ended::ended_row("id", "project_id")
    );
    let results = conn
        .run(&[
            statement(
                "INSERT INTO auth_private.passwords (user_id, hash) VALUES ($1, $2) \
             ON CONFLICT (user_id) DO UPDATE SET hash = EXCLUDED.hash, updated_at = now()",
                params![user_id, hash],
            ),
            statement(
                "INSERT INTO auth.identities (user_id, provider, subject, set_by) VALUES ($1, 'password', $2, 'user') \
             ON CONFLICT DO NOTHING",
                params![user_id, email],
            ),
            statement(&person_event("password_set", "user", None), params![user_id]),
            statement(&sign_out, params![user_id]),
        ])
        .await?;
    super::ended::Ended::of(results.last())
}

// ------------------------------------------------------------------ sessions

pub struct NewSession<'a> {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: &'a str,
    pub amr: &'a str,
    pub ip: Option<String>,
    pub user_agent: Option<&'a str>,
    /// The session this browser had before (replaced: a new token on every
    /// sign-in, never a fixed one).
    pub replaces: Option<&'a str>,
    /// A password sign-in's failure keys (user, address): the session opens
    /// only while both are still under their limits. Checked again here
    /// because the hash ran without a connection, and parallel failures may
    /// have been written meanwhile (a burst cannot pass the limit).
    pub under_limits: Option<(&'a str, &'a str)>,
    /// The project of a session opened at its API: no cookie of the pages
    /// finds it. `None`: the person's single sign-on of the pages.
    pub project_id: Option<Uuid>,
}

/// The statements that open session `s`, in this order: the session (only
/// while under the failure limits), the replaced one ended (only when there
/// is one: a statement whose key is mostly NULL would never get a generic
/// plan), the user's `last_seen_at`. Each later statement does nothing when
/// the session did not open.
fn session_statements(s: &NewSession<'_>) -> Vec<(&'static str, Vec<Option<String>>)> {
    let (user_key, address_key) = s.under_limits.unzip();
    let mut statements = vec![(
        SESSION_INSERT.as_str(),
        params![s.id, s.user_id, s.token_hash, s.amr, s.ip, s.user_agent, user_key, address_key, s.project_id],
    )];
    if let Some(replaces) = s.replaces {
        statements.push((SESSION_REPLACED.as_str(), params![replaces, s.id]));
    }
    statements.push((SESSION_USER_SEEN.as_str(), params![s.user_id, s.id]));
    statements
}

/// The session of [`session_statements`]. `key = NULL` counts nothing:
/// without keys the session always opens.
static SESSION_INSERT: LazyLock<String> = LazyLock::new(|| {
    let days = super::flow::SSO_MAX_AGE / 86_400;
    let window = super::limits::FAILURE_WINDOW_MIN;
    let (user_failures, address_failures) = (super::limits::USER_FAILURES, super::limits::ADDRESS_FAILURES);
    format!(
        "INSERT INTO auth_private.sessions (id, user_id, token_hash, amr, ip, user_agent, expires_at, project_id) \
         SELECT $1::uuid, $2::uuid, decode($3, 'hex'), string_to_array($4, ','), $5::text, left($6, 300), \
                now() + interval '{days} days', $9::uuid \
          WHERE (SELECT count(*) FROM auth_private.attempts \
                  WHERE kind = 'password_user' AND key = decode($7, 'hex') \
                    AND at > now() - interval '{window} minutes') < {user_failures} \
            AND (SELECT count(*) FROM auth_private.attempts \
                  WHERE kind = 'password_address' AND key = decode($8, 'hex') \
                    AND at > now() - interval '{window} minutes') < {address_failures}"
    )
});

static SESSION_REPLACED: LazyLock<String> = LazyLock::new(|| {
    format!(
        "WITH ended AS (DELETE FROM auth_private.sessions WHERE token_hash = decode($1, 'hex') AND {OPENED} \
                        RETURNING id, project_id) \
         SELECT {} FROM ended",
        super::ended::ended_row("id", "project_id")
    )
});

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

/// Opens a browser's session; `false` when the failure limits were reached
/// meanwhile (nothing written). With the session it replaced, ended.
pub async fn create_session(conn: &mut Conn, s: &NewSession<'_>) -> DbResult<(bool, super::ended::Ended)> {
    let parts = session_statements(s);
    let statements: Vec<_> = parts.iter().map(|(sql, params)| statement(sql, params.clone())).collect();
    let results = conn.run(&statements).await?;
    let replaced = if s.replaces.is_some() { results.get(1) } else { None };
    Ok((results.first().is_some_and(|r| affected(r) == 1), super::ended::Ended::of(replaced)?))
}

/// A sign-in that opens a session for a project's app (docs/auth-parity.md
/// rule 3.1): everything it writes, in one round trip and one transaction.
pub struct Opening<'a> {
    pub session: NewSession<'a>,
    pub refresh: NewRefresh<'a>,
    /// A new hash of the checked password (made with older parameters).
    pub rehash: Option<&'a Rehash>,
    /// [`give_back_bans`] of the project, for an account made here.
    pub give_back: (String, Vec<Option<String>>),
    /// The project takes new accounts; else only an account it has opens.
    pub open: bool,
}

/// Opens a session ([`create_session`]) with the user's consent to the
/// project (the first one queues `user.created`) and its first refresh
/// token, stores a rehash, and answers what the tokens need, with GoTrue's
/// user object. `None`: the failure limits were reached meanwhile and
/// nothing was written.
pub async fn open_session(conn: &mut Conn, o: &Opening<'_>) -> DbResult<Option<Granted>> {
    let (s, r) = (&o.session, &o.refresh);
    let parts = session_statements(s);
    let consent: &str = if o.open { &OPENING_CONSENT_OPEN } else { &OPENING_CONSENT };
    let (refresh, refresh_params) = insert_refresh(r);
    let (answer, seen) = (OPENING_ANSWER.as_str(), OPENING_SEEN.as_str());
    let rehash = o.rehash.map(|rehash| rehash.statement(s.user_id, Some(s.id)));
    let mut statements: Vec<_> = parts.iter().map(|(sql, params)| statement(sql, params.clone())).collect();
    statements.extend([
        statement(consent, params![s.user_id, r.project_id, r.scope, Uuid::now_v7(), s.id]),
        statement(&o.give_back.0, o.give_back.1.clone()),
        statement(seen, params![s.user_id, s.id, r.project_id, r.env]),
        statement(refresh, refresh_params),
    ]);
    if let Some((sql, params)) = &rehash {
        statements.push(statement(sql, params.clone()));
    }
    statements.push(statement(answer, params![r.id]));
    let results = conn.run(&statements).await?;
    Ok(results.last().map(rows::<Granted>).transpose()?.and_then(|r| r.into_iter().next()))
}

/// The consent of [`open_session`], for a project that takes new accounts
/// and for one that does not.
static OPENING_CONSENT_OPEN: LazyLock<String> =
    LazyLock::new(|| consent_sql("EXISTS (SELECT 1 FROM auth_private.sessions WHERE id = $5::uuid)", true));
static OPENING_CONSENT: LazyLock<String> =
    LazyLock::new(|| consent_sql("EXISTS (SELECT 1 FROM auth_private.sessions WHERE id = $5::uuid)", false));

/// The answer of [`open_session`].
static OPENING_ANSWER: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT jsonb_build_object({granted}, 'profile', {profile}) \
           FROM auth_private.refresh_tokens t JOIN auth.users u ON u.id = t.user_id \
           JOIN auth_private.sessions s ON s.id = t.session_id \
          WHERE t.id = $1 \
            AND EXISTS (SELECT 1 FROM auth.consents ac WHERE ac.user_id = t.user_id AND ac.project_id = t.project_id)",
        granted = token_granted(),
        profile = gotrue_user_json("t.project_id", "t.env = 'preview'"),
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
    pub amr: Vec<String>,
    /// Whether the user consented to the project asked about.
    #[serde(default)]
    pub consented: bool,
    /// Whether the project asked about bans the user now.
    #[serde(default)]
    pub project_banned: bool,
}

/// The session of a cookie (and whether its user consented to `project`).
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
                    "SELECT jsonb_build_object('id', s.id, 'user', {USER_JSON}, 'auth_time', s.auth_time, 'amr', s.amr, \
                            'consented', EXISTS (SELECT 1 FROM auth.consents c \
                                                  WHERE c.user_id = u.id AND c.project_id = $2 AND {consented}), \
                            'project_banned', {banned}) \
                       FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
                      WHERE s.token_hash = decode($1, 'hex') AND s.expires_at > now() AND s.project_id IS NULL",
                    banned = project_banned("$2::uuid"),
                    consented = super::users::consented("c"),
                ),
                params![token_hash, project],
            ),
        ])
        .await?;
    Ok(results.last().map(rows::<Session>).transpose()?.and_then(|r| r.into_iter().next()))
}

/// Ends a session; its refresh tokens and unused codes go with it (foreign
/// keys `ON DELETE CASCADE`). Returns what ended.
pub async fn end_session(conn: &mut Conn, token_hash: &str) -> DbResult<super::ended::Ended> {
    let sql = format!(
        "WITH ended AS (DELETE FROM auth_private.sessions WHERE token_hash = decode($1, 'hex') \
                        RETURNING id, project_id) \
         SELECT {} FROM ended",
        super::ended::ended_row("id", "project_id")
    );
    let results = conn.run(&[statement(&sql, params![token_hash])]).await?;
    super::ended::Ended::of(results.first())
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
    pub outside: Option<Outside<'a>>,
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

/// The identity a provider's account is made with: key, issuer (`None`
/// for a preset), subject.
#[derive(Clone, Copy)]
pub struct Outside<'a> {
    pub provider: &'a str,
    pub issuer: Option<&'a str>,
    pub subject: &'a str,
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
}

/// Stores an authorization code (60 s, single use).
pub async fn create_grant(conn: &mut Conn, g: &NewGrant<'_>) -> DbResult<()> {
    conn.run(&[
        statement(
            "INSERT INTO auth_private.grants (code_hash, family_id, client_id, project_id, redirect_uri, code_challenge, \
                                              user_id, session_id, scope, nonce, env, expires_at) \
             VALUES (decode($1, 'hex'), $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now() + interval '60 seconds')",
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
                g.env
            ],
        ),
        statement(
            &format!(
                "UPDATE auth.consents SET last_seen_at = now(), {} WHERE user_id = $1 AND project_id = $2",
                preview_seen("$3")
            ),
            params![g.user_id, g.project_id, g.env],
        ),
    ])
    .await
    .map(|_| ())
}

/// Everything the token endpoint needs about a grant or refresh token.
#[derive(Debug, Deserialize)]
pub struct Granted {
    pub family_id: Uuid,
    pub client_id: String,
    pub project_id: Uuid,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub code_challenge: Option<String>,
    pub session_id: Uuid,
    pub scope: String,
    #[serde(default)]
    pub nonce: Option<String>,
    pub env: String,
    pub expired: bool,
    pub user: User,
    #[serde(with = "time::serde::rfc3339")]
    pub auth_time: OffsetDateTime,
    pub amr: Vec<String>,
    pub attrs: Value,
    /// GoTrue's user object ([`gotrue_user_json`]), where the query asked for it.
    #[serde(default)]
    pub profile: Option<Value>,
    /// Whether the token's project bans the user now; `user.status` is the
    /// person's own.
    #[serde(default)]
    pub project_banned: bool,
    /// The account in the token's project ([`Account`]); none before its
    /// first consent is written.
    #[serde(default)]
    pub account: Option<Account>,
    #[serde(default)]
    pub aal: Option<String>,
    /// `[{ method, timestamp }]`.
    #[serde(default)]
    pub methods: Value,
    /// The provider's tokens kept with the code ([`keep_provider_tokens`]),
    /// gone from the table with this answer.
    #[serde(default)]
    pub provider_tokens: Option<SealedTokens>,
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

/// What a token says about the account (docs/auth-parity.md section 6).
#[derive(Clone, Debug, Deserialize)]
pub struct Account {
    /// Its `sub`: the account's subject, the person's id when it has none.
    #[serde(default)]
    pub id: Option<Uuid>,
    #[serde(default)]
    pub email: Option<String>,
    /// When the account's address was confirmed (as the database writes it).
    #[serde(default)]
    pub email_confirmed_at: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub is_anonymous: bool,
    #[serde(default)]
    pub user_metadata: Value,
    #[serde(default)]
    pub app_metadata: Value,
}

/// Uses an authorization code up and returns it, unless it was used before
/// (then every token issued from it is revoked: RFC 6749 4.1.2) or does
/// not exist. With `env` a code of another environment does not exist, and
/// with `client` one of another client: it is neither used up nor are its
/// tokens revoked.
pub async fn redeem_grant(
    conn: &mut Conn,
    code_hash: &str,
    env: Option<&str>,
    client: Option<&str>,
) -> DbResult<Result<Granted, super::ended::Ended>> {
    let known = |g: &str| {
        format!(
            "{g}.code_hash = decode($1, 'hex') AND ($2::text IS NULL OR {g}.env = $2::text) \
             AND ($3::text IS NULL OR {g}.client_id = $3::text)"
        )
    };
    // The provider's tokens kept with the code go with any use of it,
    // whatever follows ([`keep_provider_tokens`]).
    let sql = format!(
        "WITH pt AS (DELETE FROM auth_private.challenges c USING auth_private.grants g \
                      WHERE {known} AND c.kind = 'oauth_state' AND c.code_hash = g.code_hash \
                     RETURNING c.key_id, encode(c.sealed, 'base64') AS sealed) \
         UPDATE auth_private.grants g SET consumed_at = now() FROM auth.users u, auth_private.sessions s \
          WHERE {known} AND g.consumed_at IS NULL AND u.id = g.user_id AND s.id = g.session_id \
         RETURNING jsonb_build_object('family_id', g.family_id, 'client_id', g.client_id, 'project_id', g.project_id, \
                     'redirect_uri', g.redirect_uri, 'code_challenge', g.code_challenge, 'session_id', g.session_id, \
                     'scope', g.scope, 'nonce', g.nonce, 'env', g.env, 'expired', g.expires_at <= now(), \
                     'user', {user}, 'auth_time', s.auth_time, 'amr', s.amr, 'attrs', {attrs}, \
                     'project_banned', {banned}, {account}, 'profile', {profile}, \
                     'provider_tokens', \
                       (SELECT jsonb_build_object('key_id', key_id, 'sealed', sealed) FROM pt LIMIT 1))",
        known = known("g"),
        user = token_user_json("g.project_id"),
        attrs = visible_attributes("u.id", "g.project_id", true),
        banned = project_banned("g.project_id"),
        account = token_account("g.project_id", "g.env = 'preview'"),
        profile = gotrue_user_json("g.project_id", "g.env = 'preview'"),
    );
    if let Some(granted) = conn.query_opt::<Granted>(&sql, params![code_hash, env, client]).await? {
        return Ok(Ok(granted));
    }
    let revoke = format!(
        "WITH gone AS (DELETE FROM auth_private.refresh_tokens \
                        WHERE family_id = (SELECT g.family_id FROM auth_private.grants g WHERE {}) \
                       RETURNING session_id, project_id) \
         SELECT DISTINCT {} FROM gone",
        known("g"),
        super::ended::ended_row("session_id", "project_id")
    );
    let results = conn.run(&[statement(&revoke, params![code_hash, env, client])]).await?;
    Ok(Err(super::ended::Ended::of(results.first())?))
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
}

/// Days a refresh token lives (sliding: each rotation starts anew).
pub const REFRESH_DAYS: i64 = 30;

/// Inserts a refresh token while its session exists (a sign-in whose
/// session was not opened writes nothing: [`open_session`]).
fn insert_refresh(r: &NewRefresh<'_>) -> (&'static str, Vec<Option<String>>) {
    (
        &REFRESH_INSERT,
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
            r.confidential
        ],
    )
}

static REFRESH_INSERT: LazyLock<String> = LazyLock::new(|| {
    format!(
        "INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, user_id, session_id, client_id, \
                                                  project_id, \
                                                  scope, env, confidential, expires_at) \
         SELECT $1::uuid, $2::uuid, decode($3, 'hex'), $4::uuid, $5::uuid, $6::text, $7::uuid, $8::text, $9::text, \
                $10::boolean, now() + interval '{REFRESH_DAYS} days' \
          WHERE EXISTS (SELECT 1 FROM auth_private.sessions WHERE id = $5::uuid)"
    )
});

pub async fn create_refresh(conn: &mut Conn, r: &NewRefresh<'_>) -> DbResult<()> {
    let (sql, params) = insert_refresh(r);
    conn.execute(sql, params).await.map(|_| ())
}

/// The [`Granted`] fields of refresh token `t`, its user `u` and session `s`,
/// for `jsonb_build_object`.
fn token_granted() -> String {
    format!(
        "'family_id', t.family_id, 'client_id', t.client_id, 'project_id', t.project_id, 'session_id', t.session_id, \
         'scope', t.scope, 'env', t.env, 'expired', t.expires_at <= now() OR s.expires_at <= now(), \
         'user', {user}, 'auth_time', s.auth_time, 'amr', s.amr, 'attrs', {attrs}, \
         'project_banned', {banned}, {account}",
        user = token_user_json("t.project_id"),
        attrs = visible_attributes("u.id", "t.project_id", true),
        banned = project_banned("t.project_id"),
        account = token_account("t.project_id", "t.env = 'preview'"),
    )
}

/// A refresh token as presented, locked for the rest of the transaction.
#[derive(Debug, Deserialize)]
pub struct Presented {
    pub id: Uuid,
    pub confidential: bool,
    /// Seconds since its rotation (`None`: not rotated yet).
    pub rotated_for: Option<f64>,
    pub reply_key_id: Option<String>,
    /// base64 of the sealed answer of its first use.
    pub reply: Option<String>,
    #[serde(flatten)]
    pub granted: Granted,
}

/// Opens a transaction and locks the refresh token of `token_hash`, in one
/// round trip; with `profile`, GoTrue's user object comes along. The caller
/// ends the transaction ([`rotate`], [`revoke_family`] or
/// [`Conn::commit`]). With `env`, a token of another environment is not
/// found.
pub async fn lock_refresh(
    conn: &mut Conn,
    token_hash: &str,
    env: Option<&str>,
    profile: bool,
) -> DbResult<Option<Presented>> {
    let results = conn
        .run(&[statement("BEGIN", Vec::new()), statement(&REFRESH_LOCK, params![token_hash, profile, env])])
        .await?;
    Ok(results.last().map(rows::<Presented>).transpose()?.and_then(|r| r.into_iter().next()))
}

/// The query of [`lock_refresh`].
static REFRESH_LOCK: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT jsonb_build_object('id', t.id, 'confidential', t.confidential, \
                  'rotated_for', EXTRACT(EPOCH FROM now() - t.rotated_at), 'reply_key_id', t.reply_key_id, \
                  'reply', encode(t.reply_sealed, 'base64'), {granted}, \
                  'profile', CASE WHEN $2::boolean THEN {profile} END) \
           FROM auth_private.refresh_tokens t JOIN auth.users u ON u.id = t.user_id \
           JOIN auth_private.sessions s ON s.id = t.session_id \
          WHERE t.token_hash = decode($1, 'hex') AND ($3::text IS NULL OR t.env = $3::text) FOR UPDATE OF t",
        granted = token_granted(),
        profile = gotrue_user_json("t.project_id", "t.env = 'preview'"),
    )
});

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
    let (insert, insert_params) = insert_refresh(new);
    conn.run(&[
        statement(insert, insert_params),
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

/// A refreshed session slides its 30 days forward.
static SESSION_SLIDE: LazyLock<String> = LazyLock::new(|| {
    let days = super::flow::SSO_MAX_AGE / 86_400;
    format!(
        "UPDATE auth_private.sessions SET last_seen_at = now(), expires_at = now() + interval '{days} days' \
          WHERE id = $1"
    )
});

/// Theft (an old token used after the grace period), or a token of a
/// banned user: the family and the SSO session end. Commits.
/// Returns what ended: the family's session in its project, and the
/// session itself when it goes (all of its projects).
pub async fn revoke_family(
    conn: &mut Conn,
    family_id: Uuid,
    session_id: Option<Uuid>,
) -> DbResult<super::ended::Ended> {
    let family = format!(
        "WITH gone AS (DELETE FROM auth_private.refresh_tokens WHERE family_id = $1 RETURNING session_id, project_id) \
         SELECT DISTINCT {} FROM gone",
        super::ended::ended_row("session_id", "project_id")
    );
    let session = format!(
        "WITH ended AS (DELETE FROM auth_private.sessions WHERE id = $1 RETURNING id, project_id) SELECT {} FROM ended",
        super::ended::ended_row("id", "project_id")
    );
    let results = conn
        .run(&[
            statement(&family, params![family_id]),
            statement(&session, params![session_id]),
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
    let sql = format!(
        "WITH gone AS (DELETE FROM auth_private.refresh_tokens WHERE family_id = \
                         (SELECT family_id FROM auth_private.refresh_tokens \
                           WHERE token_hash = decode($1, 'hex') AND client_id = $2 \
                             AND ($3::text IS NULL OR env = $3::text)) \
                       RETURNING session_id, project_id) \
         SELECT DISTINCT {} FROM gone",
        super::ended::ended_row("session_id", "project_id")
    );
    let results = conn.run(&[statement(&sql, params![token_hash, client_id, env])]).await?;
    super::ended::Ended::of(results.first())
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

/// GoTrue's user object of the user `u` (auth.md "`supabase-js` compatibility").
pub fn gotrue_user_json(project: &str, preview: &str) -> String {
    format!(
        "jsonb_build_object('aud', 'authenticated', 'role', 'authenticated', 'identities', {identities}) \
         || {account}",
        identities = identities_json(project),
        account = account_fields(project, preview),
    )
}

/// [`gotrue_user_json`] as GoTrue's `listUsers` gives it: `identities`
/// is `null` there (it does not load them), which also spares a subquery
/// per user of a page.
pub fn gotrue_listed_user_json(project: &str, preview: &str) -> String {
    format!(
        "jsonb_build_object('aud', 'authenticated', 'role', 'authenticated', 'identities', NULL) || {account}",
        account = account_fields(project, preview),
    )
}

/// `identities` of GoTrue's user object (auth.md "The user"): one per way
/// in of the account of `u` in `project`, `email` for its address first,
/// then its own providers; never the person's. `identity_data` is `sub`,
/// `email`, `email_verified`, `phone_verified` over the metadata, as
/// GoTrue. The `email` identity has no row: its `identity_id` is made from
/// the account's id, so it stays the same.
fn identities_json(project: &str) -> String {
    format!(
        "(SELECT coalesce(jsonb_agg(x ORDER BY x ->> 'provider' <> 'email', x ->> 'created_at'), '[]'::jsonb) \
            FROM (SELECT jsonb_build_object( \
                           'identity_id', md5('email:' || {ACCOUNT_ID}::text)::uuid, 'id', {ACCOUNT_ID}, \
                           'user_id', {ACCOUNT_ID}, 'provider', 'email', 'email', c.email, \
                           'identity_data', coalesce(c.user_metadata, '{{}}'::jsonb) \
                                            || jsonb_build_object('sub', {ACCOUNT_ID}::text, 'email', c.email, \
                                                                  'email_verified', c.email_confirmed_at IS NOT NULL, \
                                                                  'phone_verified', false), \
                           'last_sign_in_at', c.last_seen_at, 'created_at', c.granted_at, 'updated_at', c.updated_at) \
                    FROM auth.consents c \
                   WHERE c.user_id = u.id AND c.project_id = {project} AND c.email IS NOT NULL AND {consented} \
                  UNION ALL \
                  SELECT jsonb_build_object( \
                           'identity_id', i.id, 'id', i.subject, 'user_id', {ACCOUNT_ID}, 'provider', i.provider, \
                           'email', i.email, \
                           'identity_data', i.data || jsonb_build_object('sub', i.subject, 'email', i.email), \
                           'last_sign_in_at', i.last_sign_in_at, 'created_at', i.created_at, \
                           'updated_at', i.updated_at) \
                    FROM auth.identities i \
                    JOIN auth.consents c ON c.user_id = i.user_id AND c.project_id = {project} AND {consented} \
                   WHERE i.user_id = u.id AND i.project_id = {project} \
                     AND i.provider NOT IN ('email', 'password')) ids(x))",
        consented = super::users::consented("c"),
    )
}

/// What `updateUser`, `reauthenticate` and `unlinkIdentity` need of the
/// account `sub` of `project` while session `session` lasts, read once
/// without a lock ([`password_change_look`]).
#[derive(Debug, Deserialize)]
pub struct PasswordChangeLook {
    /// A ban (the person's or the project's) keeps it out.
    pub banned: bool,
    /// Its own `user_metadata`, at a preview its `preview_user_metadata`
    /// (`{}` when none): what `updateUser({ data })` merges into.
    pub metadata: Value,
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
}

/// Reads [`PasswordChangeLook`]; `None` when the session or the account
/// is gone.
pub async fn password_change_look(
    conn: &mut Conn,
    project: Uuid,
    sub: Uuid,
    session: Uuid,
    preview: bool,
) -> DbResult<Option<PasswordChangeLook>> {
    let sql = format!(
        "SELECT jsonb_build_object('holder', c.user_id, 'email', coalesce(c.email, u.email), 'hash', pp.hash, \
                                   'recent', s.auth_time > now() - interval '10 minutes', \
                                   'confirmed', c.email_confirmed_at IS NOT NULL, \
                                   'banned', {PERSON_STATUS} = 'banned' OR NOT ({act}), \
                                   'metadata', CASE WHEN $4::boolean THEN coalesce(c.preview_user_metadata, '{{}}') \
                                                    ELSE coalesce(c.user_metadata, '{{}}') END) \
           FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
           JOIN auth.consents c ON c.user_id = u.id AND c.project_id = $1 AND {ACCOUNT_ID} = $2 \
           LEFT JOIN auth_private.project_passwords pp ON pp.project_id = $1 AND pp.user_id = c.user_id \
          WHERE s.id = $3 AND s.expires_at > now() AND {PERSON_STATUS} <> 'deleted' AND {consented}",
        act = super::users::may_act(Some("$2")),
        consented = super::users::consented("c"),
    );
    conn.query_opt(&sql, params![project, sub, session, preview]).await
}

/// SQL that holds while the session `s` of the account `sub` of project
/// `p` lasts, the account has not withdrawn, and, unless `read` is NULL,
/// its metadata `column` is still `read` (all SQL expressions). Every write
/// of a bearer call stands under it, after the session row was locked in
/// the same transaction ([`update_account`]).
pub fn session_guard(p: &str, sub: &str, s: &str, read: &str, column: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM auth_private.sessions gs \
                   JOIN auth.consents gc ON gc.user_id = gs.user_id AND gc.project_id = {p} \
                                        AND coalesce(gc.subject, gc.user_id) = {sub} \
                  WHERE gs.id = {s} AND gs.expires_at > now() AND {consented} \
                    AND ({read} IS NULL OR coalesce(gc.{column}, '{{}}'::jsonb) = {read}))",
        consented = super::users::consented("gc"),
    )
}

/// The lock that opens every write of a bearer call: the session row and
/// the account's, `$1` project, `$2` sub, `$3` session, `$4` the metadata
/// read (or NULL); answers whether the metadata `column` is still that.
fn session_lock_sql(column: &str) -> String {
    format!(
        "SELECT jsonb_build_object('same', $4::jsonb IS NULL \
                                           OR coalesce(c.{column}, '{{}}'::jsonb) = $4::jsonb) \
           FROM auth_private.sessions s \
           JOIN auth.consents c ON c.user_id = s.user_id AND c.project_id = $1::uuid AND {ACCOUNT_ID} = $2::uuid \
          WHERE s.id = $3::uuid AND s.expires_at > now() AND {consented} \
            FOR UPDATE OF s, c",
        consented = super::users::consented("c"),
    )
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
    /// The metadata as it was read, and as it is to be written.
    pub read: Option<&'a Value>,
    pub metadata: Option<&'a Value>,
    /// At a preview: the metadata is `preview_user_metadata`, and nothing
    /// else is written (the caller sends no hash).
    pub preview: bool,
    /// The challenges of an address change asked in the same call: a new
    /// password ends every other waiting change, not these.
    pub keep: &'a [Uuid],
}

/// What [`update_account`] did.
pub enum Updated {
    /// Written; GoTrue's user object, and the sessions the sign-out ended.
    Done(Value, crate::enduser::ended::Ended),
    /// The session is gone: nothing was written.
    Gone,
    /// The metadata changed since it was read: nothing was written.
    Changed,
}

/// `updateUser` in one round trip and one transaction (auth.md
/// "`updateUser`"): the session and account rows are locked first, and
/// every write stands under [`session_guard`]. With a hash: the account's
/// own password (`set_by: user`), `sign_out` (the API's `signOut({ scope:
/// "others" })` with the guard, `$6` the metadata read), a waiting address
/// change and re-authentication, and this client's waiting recovery codes
/// of the address. With metadata: `user_metadata`, last. Then the user.
pub async fn update_account(
    conn: &mut Conn,
    u: &AccountUpdate<'_>,
    sign_out: Option<crate::db::pgwire::Statement<'_>>,
) -> DbResult<Updated> {
    let read = u.read.map(Value::to_string);
    let column = metadata_column(u.preview);
    let guard = session_guard("$1::uuid", "$2::uuid", "$3::uuid", "$4::jsonb", column);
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
    let mut statements = vec![statement(&lock, params![u.project, u.sub, u.session, read])];
    // The sign-out's place in the run, after the lock and the password.
    let sign_out_at = (u.hash.is_some() && sign_out.is_some()).then_some(2);
    if let Some(hash) = u.hash {
        statements.push(statement(&password, params![u.project, u.sub, u.session, read, hash]));
        statements.extend(sign_out);
        let keep = format!("{{{}}}", u.keep.iter().map(Uuid::to_string).collect::<Vec<_>>().join(","));
        statements.push(statement(&waiting, params![u.project, u.sub, u.session, read, keep]));
        statements.push(statement(&recovery, params![u.project, u.sub, u.session, read, u.email, u.client]));
    }
    if let Some(new) = u.metadata {
        statements.push(statement(&metadata, params![u.project, u.sub, u.session, read, new.to_string()]));
    }
    statements.push(statement(answer, params![u.sub, u.session, u.project, u.preview]));
    let results = conn.run(&statements).await?;
    let same = results.first().map(rows::<Value>).transpose()?.and_then(|r| r.into_iter().next());
    let Some(same) = same else { return Ok(Updated::Gone) };
    if same["same"] != Value::Bool(true) {
        return Ok(Updated::Changed);
    }
    let user = results.last().map(rows::<BearerUser>).transpose()?.and_then(|r| r.into_iter().next());
    match user {
        Some(found) => Ok(Updated::Done(
            serde_json::from_str(found.user.get()).map_err(|e| crate::wsdb::DbError::Decode(e.to_string()))?,
            crate::enduser::ended::Ended::of(sign_out_at.and_then(|i| results.get(i)))?,
        )),
        None => Ok(Updated::Gone),
    }
}

/// The two challenges of `updateUser({ email })` (auth.md "`updateUser`"):
/// `email_change_new` to `new` and, when the account has a confirmed
/// address, `email_change_current` to `current`; 24 h, each holding the
/// other's id (`other` in `data`). A request replaces the account's waiting
/// one. Written only while the caller's session lasts, as every bearer
/// write ([`session_guard`]): `None` when it is gone. Else their ids, the
/// new one's first.
pub async fn request_email_change(
    conn: &mut Conn,
    project: Uuid,
    sub: Uuid,
    session: Uuid,
    current: Option<&str>,
    new: &str,
) -> DbResult<Option<(Uuid, Option<Uuid>)>> {
    let new_id = Uuid::now_v7();
    let current_id = current.map(|_| Uuid::now_v7());
    let guard = session_guard("$1::uuid", "$2::uuid", "$3::uuid", "NULL::jsonb", "user_metadata");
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
    let mut statements = vec![
        statement(&lock, params![project, sub, session, None::<String>]),
        statement(&delete, params![project, sub, session]),
        statement(&insert, params![project, sub, session, new_id, "email_change_new", new, current_id]),
    ];
    if let (Some(id), Some(current)) = (current_id, current) {
        statements
            .push(statement(&insert, params![project, sub, session, id, "email_change_current", current, new_id]));
    }
    let results = conn.run(&statements).await?;
    let held = results.first().map(rows::<Value>).transpose()?.is_some_and(|r| !r.is_empty());
    Ok(held.then_some((new_id, current_id)))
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
/// `key` when only the key's `generateLink` vouches for it.
pub async fn take_address(
    conn: &mut Conn,
    project: Uuid,
    holder: Uuid,
    (new, confirmed_by): (&str, &str),
    client: &str,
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
                    AND NOT EXISTS (SELECT 1 FROM auth.consents o WHERE o.project_id = $1 AND o.email = $3)",
                params![project, holder, new, confirmed_by],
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
    /// The session is gone.
    Gone,
}

/// `unlinkIdentity` in one round trip and one transaction: the session and
/// account rows are locked first; the account's own provider identity `id`
/// goes only while another way in stays (another identity, the address, or
/// the account's password), counted after the lock, so two calls at once
/// cannot remove the last two.
pub async fn unlink_identity(conn: &mut Conn, project: Uuid, sub: Uuid, session: Uuid, id: Uuid) -> DbResult<Unlinked> {
    #[derive(Deserialize)]
    struct Done {
        found: bool,
        removed: bool,
    }
    let lock = session_lock_sql("user_metadata");
    let guard = session_guard("$1::uuid", "$2::uuid", "$3::uuid", "NULL::jsonb", "user_metadata");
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
            statement(&delete, params![project, sub, session, id]),
        ])
        .await?;
    let held = results.first().map(rows::<Value>).transpose()?.is_some_and(|r| !r.is_empty());
    if !held {
        return Ok(Unlinked::Gone);
    }
    let done = results.get(1).map(rows::<Done>).transpose()?.and_then(|r| r.into_iter().next());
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

/// The user of a GoTrue bearer token: its object, or that a ban (the
/// person's or the project's) keeps it out. The object stays the text the
/// database wrote: `getUser` answers it as it is, without decoding it and
/// writing it again.
#[derive(Debug, Deserialize)]
pub struct BearerUser {
    pub user: Box<serde_json::value::RawValue>,
    pub banned: bool,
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
    conn.query_opt(gotrue_user_sql(), params![sub, session_id, project_id, preview]).await
}

/// The query of [`gotrue_user`]: `$1` sub, `$2` session, `$3` project,
/// `$4` at a preview. Built once.
pub fn gotrue_user_sql() -> &'static str {
    &GOTRUE_USER
}

static GOTRUE_USER: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT jsonb_build_object('user', {user}, 'banned', {PERSON_STATUS} = 'banned' OR NOT ({act})) \
           FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
           JOIN auth.consents c ON c.user_id = u.id AND c.project_id = $3 AND {ACCOUNT_ID} = $1 \
          WHERE s.id = $2 AND s.expires_at > now() AND {PERSON_STATUS} <> 'deleted' AND {consented}",
        user = gotrue_user_json("$3::uuid", "$4::boolean"),
        act = super::users::may_act(Some("$1")),
        consented = super::users::consented("c"),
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
/// sign-ups all ended, made over seven days ago. Its project is told
/// `user.deleted`, as it was told `user.created`. Its challenges go when
/// they expire, with the password and metadata they hold. Before the
/// challenges' own purge, so it sees their end.
fn waited_out_sql() -> String {
    format!(
        "WITH gone AS (SELECT u.id FROM auth.users u JOIN auth.consents c ON c.user_id = u.id \
                        WHERE u.email IS NULL AND c.email_confirmed_at IS NULL AND NOT c.is_anonymous \
                          AND c.banned_until IS NULL AND c.granted_at < now() - interval '7 days' \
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
/// tokens, failure rows, kept bans that are over), a bounded number per
/// table and call.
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
    // A lockout notice's row (one email per user per day) stays its day.
    let attempts = purge(
        "attempts",
        "at",
        &format!(
            "< now() - interval '{window} minutes' AND (kind <> 'lockout_notice' OR at < now() - interval '1 day')"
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
    /// Written: the account's user (as it was before the statement), and
    /// whether its address hears of it (the first new way in of the day).
    Linked { user: User, tell: bool },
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
    // One statement: what it reads, the insert, its event (each account
    // keeps its newest 100, as `add_event`), and the answer.
    let sql = format!(
        "WITH ok AS (SELECT c.user_id, coalesce(c.email, '') AS email, c.is_anonymous FROM auth.consents c \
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
                       WHERE $8::boolean AND NOT EXISTS (SELECT 1 FROM taken) \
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
              old AS (DELETE FROM auth_private.account_events e USING (SELECT DISTINCT project_id, user_id FROM ev) a \
                       WHERE e.project_id = a.project_id AND e.user_id = a.user_id \
                         AND e.id IN (SELECT x.id FROM auth_private.account_events x \
                                       WHERE x.project_id = a.project_id AND x.user_id = a.user_id \
                                       ORDER BY x.at DESC OFFSET 99)) \
         SELECT jsonb_build_object('ok', EXISTS (SELECT 1 FROM ok), 'taken', EXISTS (SELECT 1 FROM taken), \
                'address_taken', EXISTS (SELECT 1 FROM address_taken), 'told', EXISTS (SELECT 1 FROM told), \
                'email', (SELECT email FROM ok LIMIT 1), 'anonymous', (SELECT is_anonymous FROM ok LIMIT 1), \
                'user', (SELECT {user} FROM ins JOIN auth.users u ON u.id = ins.user_id LIMIT 1))",
        user = user_json_in("$5::uuid"),
    );
    let values =
        params![l.provider, l.issuer, l.subject, l.email, l.project, l.session, l.user, write, l.address, l.owned];
    let found: Option<Found> = conn.query_opt(&sql, values).await?;
    let Some(found) = found else { return Ok(Linking::Gone) };
    Ok(match found.user {
        Some(user) => Linking::Linked { user, tell: !found.told },
        None if !found.ok => Linking::Gone,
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
        "address": l.address, "owned": l.owned, "user_id": l.user,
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
}

impl WaitingLink {
    pub fn identity(&self, project: Uuid) -> LinkIdentity<'_> {
        LinkIdentity {
            project,
            user: self.user_id,
            session: self.session,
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
