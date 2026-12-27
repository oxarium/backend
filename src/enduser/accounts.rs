//! The accounts of one project as the console sees them (openapi
//! `EndUserAccount`, `EndUserAccountDetail`): the list and the page of one
//! account, each in one round trip, the same as a key's `listUsers` and
//! `getUserById`.
//!
//! An account is found by its id in this project only (`ACCOUNT_ID`), live
//! (`deleted_at` null) and with the person's consent: another project's
//! account, a person's id and an unknown id give the same `None` from the
//! same one query. The person behind an account is named by its id and the
//! number of their accounts, never by what they have elsewhere.

use serde_json::value::{RawValue, to_raw_value};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::db::pgwire::Statement;
use crate::enduser::factors::{listed_sql, passkey_ways_sql, passkeys_export_sql};
use crate::enduser::store::{EVENTS_KEPT, PERSON_STATUS};
use crate::enduser::users::{ACCOUNT_ID, EXPORTED_MAX, Fields, consented, like_prefix};
use crate::params;
use crate::wsdb::{Conn, DbError, DbResult, rows, statement};

/// How long an invitation's link lives (the same as `inviteUserByEmail`'s).
pub const INVITE_DAYS: i64 = 7;
/// Open sessions on an account's page, the last active first.
const SESSIONS_MAX: i64 = 100;
/// A list's total is counted up to this; past it the answer says "more".
pub const TOTAL_MAX: i64 = 10_001;

/// The account `c` (of `u`) is live and the project may see it.
fn live() -> String {
    format!("c.deleted_at IS NULL AND {}", consented("c"))
}

/// Whether the project bans the account now, or the workspace its person.
const PROJECT_BAN: &str = "(c.banned_until IS NOT NULL AND c.banned_until > now())";

/// The status of the account `c` of `u` (SQL). Some that an import made have a phone number and no address, or neither.
fn status_sql() -> String {
    format!(
        "CASE WHEN {PROJECT_BAN} OR ({PERSON_STATUS}) = 'banned' THEN 'banned' WHEN c.is_anonymous THEN 'anonymous' \
              WHEN c.email IS NOT NULL AND c.email_confirmed_at IS NULL THEN 'unconfirmed' \
              WHEN c.email IS NULL AND c.phone IS NOT NULL AND c.phone_confirmed_at IS NULL THEN 'unconfirmed' \
              ELSE 'active' END"
    )
}

/// `EndUserAccount` of the account `c` of `u` in `project` (SQL).
fn account_object(project: &str) -> String {
    format!(
        "jsonb_build_object( \
           'id', {ACCOUNT_ID}, 'email', c.email, 'email_confirmed_at', c.email_confirmed_at, \
           'invitation', CASE WHEN c.invited_at IS NOT NULL AND c.email_confirmed_at IS NULL \
                              THEN jsonb_build_object('sent_at', c.invited_at, \
                                                      'expires_at', c.invited_at + interval '{INVITE_DAYS} days') END, \
           'phone', c.phone, 'name', u.name, 'picture_url', u.picture_url, \
           'status', {status}, \
           'ban', CASE WHEN ({PERSON_STATUS}) = 'banned' \
                       THEN jsonb_build_object('reason', u.banned_reason, 'until', u.banned_until, \
                                               'everywhere', true, 'at', u.updated_at) \
                       WHEN {PROJECT_BAN} \
                       THEN jsonb_build_object('reason', c.banned_reason, \
                                               'until', \
                                                   CASE WHEN c.banned_until <> 'infinity' THEN c.banned_until END, \
                                               'everywhere', false, \
                                               'at', coalesce((SELECT max(e.at) FROM auth_private.account_events e \
                                                                WHERE e.project_id = {project} \
                                                                  AND e.user_id = c.user_id AND e.kind = 'banned'), \
                                                              c.updated_at)) END, \
           'methods', (SELECT coalesce(jsonb_agg(DISTINCT w ->> 'kind'), '[]'::jsonb) FROM {ways} w), \
           'joined_at', c.granted_at, \
           'last_seen_at', CASE WHEN c.last_seen_at > c.granted_at THEN c.last_seen_at END)",
        status = status_sql(),
        ways = ways_in(project),
    )
}

/// The ways in of the account `c` of `u` in `project`, as a set of
/// `EndUserWayIn` objects (SQL of a `FROM` item): its own password, the
/// person's, a mailed code while it has an address, and its own identities
/// and passkeys and the person's, which open it over the sign-in pages.
fn ways_in(project: &str) -> String {
    format!(
        "jsonb_array_elements(( \
           SELECT coalesce(jsonb_agg(x ORDER BY x ->> 'created_at' NULLS FIRST, x ->> 'id'), '[]'::jsonb) FROM ( \
             SELECT jsonb_build_object('id', 'password', 'kind', 'password', 'detail', NULL, 'set_by', pp.set_by, \
                                       'created_at', pp.updated_at, 'last_used_at', NULL) \
               FROM auth_private.project_passwords pp \
              WHERE pp.project_id = {project} AND pp.user_id = c.user_id \
             UNION ALL \
             SELECT jsonb_build_object('id', 'person_password', 'kind', 'password', 'detail', NULL, 'set_by', NULL, \
                                       'created_at', p.updated_at, 'last_used_at', NULL) \
               FROM auth_private.passwords p WHERE p.user_id = c.user_id AND u.email IS NOT NULL \
             UNION ALL \
             SELECT jsonb_build_object('id', 'email_code', 'kind', 'email_code', 'detail', NULL, 'set_by', NULL, \
                                       'created_at', NULL, 'last_used_at', NULL) \
              WHERE c.email IS NOT NULL \
             UNION ALL \
             SELECT jsonb_build_object('id', i.id, 'kind', i.provider, 'detail', i.email, 'set_by', i.set_by, \
                                       'created_at', i.created_at, 'last_used_at', i.last_sign_in_at) \
               FROM auth.identities i WHERE {providers} \
             UNION ALL \
             {passkeys} \
           ) ways(x)))",
        providers = providers(project),
        passkeys = passkey_ways_sql(&format!(
            "f.user_id = c.user_id AND (f.project_id = {project} OR (f.project_id IS NULL AND u.email IS NOT NULL))"
        )),
    )
}

/// The identity `i` is a provider's and opens the account `c` of `u` in
/// `project` (SQL of a boolean): its own, or the person's.
fn providers(project: &str) -> String {
    format!(
        "i.user_id = c.user_id AND i.provider NOT IN ('email', 'password') \
         AND (i.project_id = {project} OR (i.project_id IS NULL AND u.email IS NOT NULL))"
    )
}

/// Somebody comes back into the account `c` of `u` in `project` without a
/// password and without a passkey (SQL of a boolean): with a mailed code at
/// an address that was proved, or with a provider.
fn recoverable(project: &str) -> String {
    format!(
        "((c.email IS NOT NULL AND c.email_confirmed_at IS NOT NULL) \
          OR EXISTS (SELECT 1 FROM auth.identities i WHERE {}))",
        providers(project)
    )
}

/// Whether the account of user `$2` in project `$1` opens without a
/// passkey: it is [`recoverable`], or has a password, its own or the
/// person's.
pub(crate) fn opens_sql() -> String {
    format!(
        "SELECT {} \
             OR EXISTS (SELECT 1 FROM auth_private.project_passwords pp \
                         WHERE pp.project_id = c.project_id AND pp.user_id = c.user_id) \
             OR (u.email IS NOT NULL AND EXISTS (SELECT 1 FROM auth_private.passwords p WHERE p.user_id = u.id)) \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id WHERE c.project_id = $1 AND c.user_id = $2",
        recoverable("c.project_id")
    )
}

/// `EndUserAccountDetail` of the account `c` of `u` in `project`. Sessions
/// carry their `user_agent`; [`finish_detail`] names the browser and the
/// system and drops it.
fn detail_object(project: &str) -> String {
    format!(
        "{account} || jsonb_build_object( \
           'ways_in', (SELECT coalesce(jsonb_agg(w), '[]'::jsonb) FROM {ways} w), \
           'factors', {factors}, \
           'recoverable', {recoverable}, \
           'sessions', coalesce((SELECT jsonb_agg(jsonb_build_object('id', s.id, 'user_agent', s.user_agent, \
                                                    'created_at', s.created_at, 'last_active_at', s.last_seen_at) \
                                  ORDER BY s.last_seen_at DESC) \
                                   FROM (SELECT * FROM auth_private.sessions s \
                                          WHERE s.user_id = c.user_id AND s.expires_at > now() \
                                            AND (s.project_id = {project} \
                                                 OR EXISTS (SELECT 1 FROM auth_private.refresh_tokens t \
                                                             WHERE t.session_id = s.id AND t.project_id = {project})) \
                                          ORDER BY s.last_seen_at DESC LIMIT {SESSIONS_MAX}) s), '[]'::jsonb), \
           'events', {events}, \
           'attributes', {attributes}, \
           'user_metadata', coalesce(c.user_metadata, '{{}}'::jsonb), \
           'app_metadata', coalesce(c.app_metadata, '{{}}'::jsonb), \
           'person', CASE WHEN u.email IS NOT NULL \
                          THEN jsonb_build_object('id', u.id, \
                                                  'accounts', (SELECT count(*) FROM auth.consents pc \
                                                                WHERE pc.user_id = u.id), \
                                                  'second_step', EXISTS ( \
                                                      SELECT 1 FROM auth_private.factors pf \
                                                       WHERE pf.user_id = u.id AND pf.project_id IS NULL \
                                                         AND pf.verified_at IS NOT NULL \
                                                         AND pf.kind <> 'passkey')) END)",
        account = account_object(project),
        ways = ways_in(project),
        factors = factors_of(project),
        recoverable = recoverable(project),
        events = events_shown(&format!("e.project_id = {project} AND e.user_id = c.user_id")),
        attributes = crate::enduser::users::attributes_sql("c.user_id", project),
    )
}

/// An event `e` (`EndUserEvent`), SQL of its JSON: a field that it does not have is left out.
const EVENT: &str = "jsonb_strip_nulls(jsonb_build_object( \
    'id', e.id, 'kind', e.kind, 'at', e.at, 'by', e.data ->> 'by', 'way', e.data ->> 'way', \
    'about', e.data ->> 'about', 'changed_at', e.data ->> 'changed_at'))";

/// The newest events that are `whose` (SQL of a condition on `e`), the newest first.
pub(super) fn events_shown(whose: &str) -> String {
    format!(
        "coalesce((SELECT jsonb_agg({EVENT} ORDER BY e.at DESC) \
                     FROM (SELECT * FROM auth_private.account_events e WHERE {whose} \
                            ORDER BY e.at DESC LIMIT {EVENTS_KEPT}) e), '[]'::jsonb)"
    )
}

/// The newest [`EXPORTED_MAX`] of them for an export, the oldest first, each with the fields `more`.
pub(super) fn events_exported(whose: &str, more: &str) -> String {
    format!(
        "coalesce((SELECT jsonb_agg(({EVENT} - 'id') || jsonb_build_object({more}) ORDER BY e.at) \
                     FROM (SELECT * FROM auth_private.account_events e WHERE {whose} \
                            ORDER BY e.at DESC LIMIT {EXPORTED_MAX}) e), '[]'::jsonb)"
    )
}

/// The second step of the account `c` in `project`, never the person's.
fn factors_of(project: &str) -> String {
    listed_sql(&format!("f.user_id = c.user_id AND f.project_id = {project}"), "")
}

/// Names the browser and the system of each session of a detail and drops
/// the `user_agent` it was read from. The rest stays as it is.
fn finish_detail(mut detail: Fields) -> DbResult<Fields> {
    let wrong = |err: serde_json::Error| DbError::Decode(err.to_string());
    if let Some(field) = detail.get_mut("sessions") {
        let mut sessions: Vec<Map<String, Value>> = serde_json::from_str(field.get()).map_err(wrong)?;
        for session in &mut sessions {
            let agent = session.remove("user_agent");
            let (browser, os) = crate::enduser::device::browser_and_os(agent.as_ref().and_then(Value::as_str));
            session.insert("browser".into(), browser.map_or(Value::Null, Value::from));
            session.insert("os".into(), os.map_or(Value::Null, Value::from));
        }
        *field = to_raw_value(&sessions).map_err(wrong)?;
    }
    Ok(detail)
}

/// The page of the account `id` of `project`, or `None`.
pub async fn detail(conn: &mut Conn, project: Uuid, id: Uuid) -> DbResult<Option<Fields>> {
    conn.query_opt::<Fields>(&detail_sql(), params![project, id]).await?.map(finish_detail).transpose()
}

/// The SQL of [`detail`] (`$1` the project, `$2` the account's id).
fn detail_sql() -> String {
    format!(
        "SELECT {} FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {}",
        detail_object("$1::uuid"),
        live()
    )
}

/// Writes checked attribute values of `person` (the account's holder or
/// its person) and answers the page of the account `id` of `project`, in
/// one round trip.
pub async fn write_attributes(
    conn: &mut Conn,
    project: Uuid,
    (id, person): (Uuid, Uuid),
    writes: &[crate::enduser::attributes::Write<'_>],
) -> DbResult<Option<Fields>> {
    let w = crate::enduser::users::AttributeWrites::new(writes)?;
    let [change, announce] = w.statements(person);
    let detail = detail_sql();
    let results = conn.run(&[change, announce, statement(&detail, params![project, id])]).await?;
    let page = results.last().map(rows::<Fields>).transpose()?.and_then(|r| r.into_iter().next());
    page.map(finish_detail).transpose()
}

/// The address of the live account `id` of `project`: `None` when there is
/// no such account, `Some(None)` when it has no address.
pub async fn address_of(conn: &mut Conn, project: Uuid, id: Uuid) -> DbResult<Option<Option<String>>> {
    #[derive(serde::Deserialize)]
    struct Found {
        email: Option<String>,
    }
    let sql = format!(
        "SELECT jsonb_build_object('email', c.email) FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {}",
        live()
    );
    Ok(conn.query_opt::<Found>(&sql, params![project, id]).await?.map(|f| f.email))
}

/// Everything stored about the account `id` in `project` (UU PDP): what
/// its page shows, with its consent, its own password's date, its own
/// identities, its second step and its passkeys, every session of this
/// project with its address and agent, and every event of this project.
/// Nothing of another project and nothing of the person's alone (their
/// password, their identities, their second step and passkeys, their other
/// accounts). Never a hash, key, secret, code or token. One round trip.
pub async fn export(conn: &mut Conn, project: Uuid, id: Uuid) -> DbResult<Option<Box<RawValue>>> {
    let sql = format!(
        "SELECT jsonb_build_object( \
           'exported_at', now(), 'project_id', c.project_id, \
           'account', {account} - 'methods', \
           'consent', jsonb_build_object('joined_at', c.granted_at, 'scopes', c.scopes, 'made_by', c.made_by, \
                                         'confirmed_by', c.confirmed_by, 'invited_at', c.invited_at, \
                                         'last_seen_at', c.last_seen_at), \
           'password', (SELECT jsonb_build_object('set_by', pp.set_by, 'updated_at', pp.updated_at) \
                          FROM auth_private.project_passwords pp \
                         WHERE pp.project_id = $1 AND pp.user_id = c.user_id), \
           'identities', coalesce((SELECT jsonb_agg(jsonb_build_object('provider', i.provider, 'subject', i.subject, \
                                                      'email', i.email, 'created_at', i.created_at, \
                                                      'last_sign_in_at', i.last_sign_in_at) ORDER BY i.created_at) \
                                     FROM auth.identities i \
                                    WHERE i.user_id = c.user_id AND i.project_id = $1), '[]'::jsonb), \
           'factors', {factors}, \
           'passkeys', {passkeys}, \
           'sessions', coalesce((SELECT jsonb_agg(jsonb_build_object('id', s.id, 'created_at', s.created_at, \
                                                    'last_active_at', s.last_seen_at, 'expires_at', s.expires_at, \
                                                    'ip', s.ip, 'user_agent', s.user_agent, 'methods', s.amr) \
                                  ORDER BY s.created_at) \
                                   FROM (SELECT * FROM auth_private.sessions s \
                                          WHERE s.user_id = c.user_id \
                                            AND (s.project_id = $1 \
                                                 OR EXISTS (SELECT 1 FROM auth_private.refresh_tokens t \
                                                             WHERE t.session_id = s.id AND t.project_id = $1)) \
                                          ORDER BY s.created_at DESC LIMIT {EXPORTED_MAX}) s), '[]'::jsonb), \
           'events', {events}, \
           'attributes', {attributes}, \
           'user_metadata', coalesce(c.user_metadata, '{{}}'::jsonb), \
           'app_metadata', coalesce(c.app_metadata, '{{}}'::jsonb)) \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {live}",
        account = account_object("$1::uuid"),
        factors = factors_of("$1::uuid"),
        passkeys = passkeys_export_sql("f.user_id = c.user_id AND f.project_id = $1", ""),
        events = events_exported("e.project_id = $1 AND e.user_id = c.user_id", ""),
        attributes = crate::enduser::users::attributes_sql("c.user_id", "$1::uuid"),
        live = live(),
    );
    conn.query_opt(&sql, params![project, id]).await
}

/// The filters of the list.
#[derive(Debug, Default)]
pub struct Filter {
    /// Prefix of the address or the name.
    pub search: Option<String>,
    /// `active`, `unconfirmed`, `anonymous` or `banned`.
    pub status: Option<String>,
    /// Attribute name and value as text: stored values only.
    pub attribute: Option<(String, String)>,
    /// Accounts before this (joined, id): the cursor.
    pub before: Option<(OffsetDateTime, Uuid)>,
    /// Rows to fetch.
    pub limit: i64,
}

/// A page of the list, with the total when it is the first page.
pub struct Listed {
    pub rows: Vec<Value>,
    pub total: Option<i64>,
}

/// The accounts of `project`, by when they joined, then by id, the newest
/// first. One round trip: the page, and on the first page the number that
/// match (counted up to [`TOTAL_MAX`]).
pub async fn list(conn: &mut Conn, project: Uuid, f: &Filter) -> DbResult<Listed> {
    let mut params = params![project];
    let mut add = |value: Option<String>| {
        params.push(value);
        format!("${}", params.len())
    };
    let mut matching = format!("c.project_id = $1::uuid AND {}", live());
    if let Some(search) = &f.search {
        let p = add(Some(like_prefix(&search.to_lowercase())));
        matching.push_str(&format!(" AND (c.email LIKE {p} OR (u.name IS NOT NULL AND lower(u.name) LIKE {p}))"));
    }
    if let Some(status) = &f.status {
        let s = add(Some(status.clone()));
        matching.push_str(&format!(" AND ({}) = {s}", status_sql()));
    }
    if let Some((name, value)) = &f.attribute {
        let (n, v) = (add(Some(name.clone())), add(Some(value.clone())));
        // The project's own attribute shadows a workspace one of that name.
        matching.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM auth.user_attributes ua WHERE ua.user_id = c.user_id \
                 AND ua.attribute_id = (SELECT a.id FROM auth.attributes a WHERE a.name = {n} \
                                          AND (a.scope = 'workspace' OR a.project_id = $1::uuid) \
                                        ORDER BY a.scope = 'project' DESC LIMIT 1) \
                 AND (ua.value #>> '{{}}') = {v})"
        ));
    }
    let count_params = params.clone();
    let mut page = matching.clone();
    if let Some((at, last)) = f.before {
        params.push(crate::wsdb::ToParam::to_param(&at));
        params.push(Some(last.to_string()));
        page.push_str(&format!(
            " AND (c.granted_at, {ACCOUNT_ID}) < (${}::timestamptz, ${}::uuid)",
            params.len() - 1,
            params.len()
        ));
    }
    params.push(Some(f.limit.to_string()));
    let page_sql = format!(
        "SELECT {} FROM auth.consents c JOIN auth.users u ON u.id = c.user_id WHERE {page} \
          ORDER BY c.granted_at DESC, {ACCOUNT_ID} DESC LIMIT ${}::bigint",
        account_object("$1::uuid"),
        params.len()
    );
    let count_sql = format!(
        "SELECT to_jsonb(count(*)) FROM (SELECT 1 FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE {matching} LIMIT {TOTAL_MAX}) n"
    );
    let mut statements: Vec<Statement<'_>> = vec![statement(&page_sql, params)];
    if f.before.is_none() {
        statements.push(statement(&count_sql, count_params));
    }
    let results = conn.run(&statements).await?;
    let mut results = results.iter();
    let page = results.next().map(rows::<Value>).transpose()?.unwrap_or_default();
    let total = results.next().map(rows::<i64>).transpose()?.and_then(|r| r.into_iter().next());
    Ok(Listed { rows: page, total })
}

/// The SQL of one account's `EndUserAccount` (`$1` the project, `$2` its
/// id), live: what a change answers.
pub fn account_sql() -> String {
    format!(
        "SELECT {} FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {}",
        account_object("$1::uuid"),
        live()
    )
}

/// The SQL of the holder and the address of a live account (`$1` the
/// project, `$2` its id).
pub fn holder_sql() -> String {
    format!(
        "SELECT jsonb_build_object('holder', c.user_id, 'email', c.email) \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {}",
        live()
    )
}

/// The SQL of what a ban or an unban reads first (`$1` the project, `$2`
/// the account's id): its holder, whether the project bans it now, and
/// whether the workspace bans its person.
pub fn ban_state_sql() -> String {
    format!(
        "SELECT jsonb_build_object('holder', c.user_id, 'project', {PROJECT_BAN}, \
                                   'person', ({PERSON_STATUS}) = 'banned') \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {}",
        live()
    )
}

/// What [`ban_state_sql`] reads.
#[derive(Debug, serde::Deserialize)]
pub struct BanState {
    pub holder: Uuid,
    /// The project bans the account now.
    pub project: bool,
    /// The workspace bans its person now.
    pub person: bool,
}

/// A ban of this project: `until` (`None`: until it is lifted) and why.
pub struct Ban<'a> {
    pub reason: &'a str,
    pub until: Option<OffsetDateTime>,
}

/// Bans the account `id` (holder `holder`) of `project` (`Some`) or lifts
/// the project's ban (`None`), in one run: the ban, at a ban its sessions
/// and refresh tokens of this project (a workspace session stays), the
/// account's event with `by`, the project's webhook event, and the
/// account's `EndUserAccount` as the answer.
pub async fn set_ban(
    conn: &mut Conn,
    project: Uuid,
    (id, holder): (Uuid, Uuid),
    ban: Option<&Ban<'_>>,
    by: &str,
) -> DbResult<Option<Value>> {
    let set = "UPDATE auth.consents \
                  SET banned_until = CASE WHEN $3::boolean THEN coalesce($4::timestamptz, 'infinity') END, \
                                        banned_reason = $5::text, updated_at = now() \
                WHERE project_id = $1 AND user_id = $2";
    let event = "INSERT INTO auth_private.account_events (id, project_id, user_id, kind, data) \
                 VALUES (uuidv7(), $1, $2, $3::text, jsonb_build_object('by', $4::text))";
    let (kind, hook) = if ban.is_some() { ("banned", "user.banned") } else { ("unbanned", "user.unbanned") };
    let hook = crate::enduser::users::events_sql(hook, "c.project_id = $1 AND c.user_id = $2", false);
    let (held, sign_out) =
        (crate::enduser::gotrue::sign_out_held_sql(), crate::enduser::gotrue::project_sign_out_sql());
    let answer = account_sql();
    let mut statements: Vec<Statement<'_>> =
        vec![statement(set, params![project, holder, ban.is_some(), ban.and_then(|b| b.until), ban.map(|b| b.reason)])];
    if ban.is_some() {
        statements.push(statement(&held, params![id, project, None::<&str>]));
        statements.push(statement(&sign_out, params![id, project, Uuid::nil(), "global", None::<&str>]));
    }
    statements.push(statement(event, params![project, holder, kind, by]));
    statements.push(statement(&hook, params![project, holder]));
    statements.push(statement(&answer, params![project, id]));
    let results = conn.run(&statements).await?;
    Ok(results.last().map(rows::<Value>).transpose()?.and_then(|r| r.into_iter().next()))
}

/// Ends the sessions of the account `id` of `project` in this project: all
/// of them (`session` `None`) or one. Its refresh tokens of this project
/// go, and the sessions of this project; a workspace session stays, without
/// this project's tokens. `None` when the account, or that session of it
/// in this project, is not there; else what ended. One round trip.
pub async fn end_sessions(
    conn: &mut Conn,
    project: Uuid,
    id: Uuid,
    session: Option<Uuid>,
) -> DbResult<Option<crate::enduser::ended::Ended>> {
    let found = format!(
        "SELECT jsonb_build_object('n', count(*)) FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {} \
            AND ($3::uuid IS NULL OR EXISTS (SELECT 1 FROM auth_private.sessions s \
                                              WHERE s.id = $3::uuid AND s.user_id = c.user_id \
                                                AND (s.project_id = $1 \
                                                     OR EXISTS (SELECT 1 FROM auth_private.refresh_tokens t \
                                                                 WHERE t.session_id = s.id AND t.project_id = $1))))",
        live()
    );
    #[derive(serde::Deserialize)]
    struct Found {
        n: i64,
    }
    let (held, sign_out) =
        (crate::enduser::gotrue::sign_out_held_sql(), crate::enduser::gotrue::project_sign_out_sql());
    let (scope, which) = match session {
        Some(session) => ("local", session),
        None => ("global", Uuid::nil()),
    };
    // Found first in the same run: the sign-out matches nothing when it
    // is not there.
    let results = conn
        .run(&[
            statement(&found, params![project, id, session]),
            statement(&held, params![id, project, None::<&str>]),
            statement(&sign_out, params![id, project, which, scope, None::<&str>]),
        ])
        .await?;
    let found = results.first().map(rows::<Found>).transpose()?.and_then(|r| r.into_iter().next());
    if !found.is_some_and(|f| f.n > 0) {
        return Ok(None);
    }
    Ok(Some(crate::enduser::ended::Ended::of(results.last())?))
}
