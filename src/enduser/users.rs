//! Users as the runtime API and the control plane read and change them
//! (auth.md "Server API for project backends", "Control-plane API"), in the
//! Workspace DB as `platform` over [`crate::wsdb`]. One round trip per
//! operation; every list walks an index of `auth_0002_schema` or
//! `auth_0004_users` in id order (keyset pagination, never `OFFSET`).
//!
//! The **user object** of the sign-in host and of the webhooks is
//! `{ id, email, email_verified, name, picture, status, attributes,
//! created_at }`, built by Postgres ([`user_object`]) so that every caller
//! gets the same shape.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::db::pgwire::Statement;
use crate::enduser::accounts::{events_exported, events_shown};
use crate::enduser::attributes::{Definition, Write};
use crate::enduser::factors::{listed_sql, passkey_ways_sql, passkeys_export_sql};
use crate::enduser::store::PERSON_STATUS;
use crate::params;
use crate::validation::LongRows;
use crate::wsdb::{Conn, DbError, DbResult, ToParam, epoch, rows, statement};

/// A JSON object of which some fields are read or changed. The others stay the text that Postgres has written: an
/// attribute may hold any JSON, a user may have a hundred of them, and values take many times the text they are read
/// from.
pub type Fields = BTreeMap<String, Box<RawValue>>;

/// The attributes a project sees of the user `user` (SQL expressions):
/// workspace scope and its own, the project's shadowing a workspace
/// attribute of the same name, each definition's default where no value is
/// stored. `project` may be `NULL` (workspace scope only).
pub fn attributes_sql(user: &str, project: &str) -> String {
    format!(
        "COALESCE((SELECT jsonb_object_agg(a.name, COALESCE(ua.value, a.default_value) ORDER BY a.scope = 'project') \
                     FROM auth.attributes a \
                     LEFT JOIN auth.user_attributes ua ON ua.attribute_id = a.id AND ua.user_id = {user} \
                    WHERE (a.scope = 'workspace' OR a.project_id = {project}) \
                      AND COALESCE(ua.value, a.default_value) IS NOT NULL), '{{}}'::jsonb)"
    )
}

/// The attributes of an account of `project` whose consent may have been
/// withdrawn (`open`: SQL that is true while it has not): its project's
/// own, and the workspace's only while `open`.
fn account_attributes_sql(user: &str, project: &str, open: &str) -> String {
    format!(
        "COALESCE((SELECT jsonb_object_agg(a.name, COALESCE(ua.value, a.default_value) ORDER BY a.scope = 'project') \
                     FROM auth.attributes a \
                     LEFT JOIN auth.user_attributes ua ON ua.attribute_id = a.id AND ua.user_id = {user} \
                    WHERE ((a.scope = 'workspace' AND {open}) OR a.project_id = {project}) \
                      AND COALESCE(ua.value, a.default_value) IS NOT NULL), '{{}}'::jsonb)"
    )
}

/// The account row `c` has the person's consent: it has not been
/// withdrawn (docs/auth-parity.md "Withdrawing is not deleting"). The one
/// place that says what consented means; `c` is the row's alias.
pub fn consented(c: &str) -> String {
    format!("{c}.withdrawn_at IS NULL")
}

/// The account `c` may act for itself in its project: the person has not
/// withdrawn the consent, the project does not ban it, it is not deleted
/// (`deleted_at`, a soft `deleteUser`: no way in), and its id is `id`
/// (SQL; `None`: any). The one fragment for every call made with a user's
/// token or session; a project's own lists do not ask it.
pub fn may_act(id: Option<&str>) -> String {
    let id = id.map_or(String::new(), |id| format!(" AND {ACCOUNT_ID} = {id}"));
    format!("{} AND (c.banned_until IS NULL OR c.banned_until <= now()) AND c.deleted_at IS NULL{id}", consented("c"))
}

/// The user object of `u` (an `auth.users` row) for `project`: the
/// account's id, address, confirmation, status and the time it came to
/// the project, never the person's (docs/auth-parity.md rule 6); the
/// person's only where the project has no account of them. Of an account
/// whose consent was withdrawn, no name, picture or shared attribute.
pub fn user_object(project: &str) -> String {
    user_object_from(
        &format!("(SELECT 1) one LEFT JOIN auth.consents acc ON acc.user_id = u.id AND acc.project_id = {project}"),
        project,
    )
}

/// [`user_object`] with the account row `acc` of `u` from `accounts` (a
/// `FROM` clause giving one row, `acc` null where the project has none):
/// a statement that has just written the row passes it from its own
/// `RETURNING`, which the snapshot does not show yet. While the consent is
/// withdrawn: no name, picture, address or shared attribute.
pub(crate) fn user_object_from(accounts: &str, project: &str) -> String {
    let open = format!("(acc.user_id IS NULL OR {})", consented("acc"));
    format!(
        "(SELECT jsonb_build_object('name', CASE WHEN {open} THEN u.name END, \
                    'picture', CASE WHEN {open} THEN u.picture_url END, 'attributes', {attrs}, \
                    'id', coalesce(acc.subject, u.id), \
                    'email', CASE WHEN {open} THEN coalesce(acc.email, u.email) END, \
                    'email_verified', CASE WHEN acc.user_id IS NULL THEN u.email_verified \
                                           ELSE acc.email_confirmed_at IS NOT NULL END, \
                    'status', CASE WHEN {PERSON_STATUS} = 'active' AND acc.banned_until > now() THEN 'banned' \
                                   ELSE {PERSON_STATUS} END, \
                    'created_at', coalesce(acc.granted_at, u.created_at)) \
            FROM {accounts})",
        attrs = account_attributes_sql("u.id", project, &open)
    )
}

/// Whether the account id `id` is taken in `project` (SQL expressions): an
/// account of the project has it, or an ended one had it
/// (docs/auth-parity.md "How ending is stored"). Whoever makes an account
/// asks it (entering a project, `createUser({ id })`, an import): a person
/// whose own id is taken gets a `subject` of their own; a given id that is
/// taken is refused.
pub fn id_taken(project: &str, id: &str) -> String {
    format!(
        "(EXISTS (SELECT 1 FROM auth.consents t \
                   WHERE t.project_id = {project} AND coalesce(t.subject, t.user_id) = {id}) \
          OR EXISTS (SELECT 1 FROM auth_private.ended_accounts e \
                      WHERE e.project_id = {project} AND e.account_id = {id}))"
    )
}

/// The id (`sub`) of the account `c`: its subject, or the person's id
/// where it has none. Every id a project sees or sends is this one.
pub const ACCOUNT_ID: &str = "coalesce(c.subject, c.user_id)";

/// The account `c` is one the request may see: all of them, except for a
/// preview environment's secret key, which sees only the accounts that
/// signed in at a preview (`preview_seen_at`; [`crate::wsdb::preview_accounts_only`]).
pub const IN_VIEW: &str = "(c.preview_seen_at IS NOT NULL \
     OR current_setting('oxarium.accounts', true) IS DISTINCT FROM 'preview')";

/// [`IN_VIEW`] of the consent row `ac` of the helpers below.
const AC_IN_VIEW: &str = "(ac.preview_seen_at IS NOT NULL \
     OR current_setting('oxarium.accounts', true) IS DISTINCT FROM 'preview')";

/// The person of the account `id` of `project` (SQL expressions), or null
/// when the project has no such account. Served by the index
/// `consents_project_subject_key`.
pub fn person_of(project: &str, id: &str) -> String {
    format!(
        "(SELECT ac.user_id FROM auth.consents ac \
           WHERE ac.project_id = {project} AND coalesce(ac.subject, ac.user_id) = {id} AND {AC_IN_VIEW})"
    )
}

/// The person an id names: the id itself when `project` is null (the
/// console's API, which names persons), else the person of that project's
/// account [`person_of`].
pub fn person_named(project: &str, id: &str) -> String {
    format!("CASE WHEN {project} IS NULL THEN {id} ELSE {} END", person_of(project, id))
}

/// The id of the person `person`'s account in `project`, or null when they
/// have none there.
pub fn account_id_of(project: &str, person: &str) -> String {
    format!(
        "(SELECT coalesce(ac.subject, ac.user_id) FROM auth.consents ac \
           WHERE ac.project_id = {project} AND ac.user_id = {person} AND {AC_IN_VIEW})"
    )
}

/// The id an answer names: the person's when `project` is null, else that
/// project's account's id [`account_id_of`].
pub fn id_for(project: &str, person: &str) -> String {
    format!("CASE WHEN {project} IS NULL THEN {person} ELSE {} END", account_id_of(project, person))
}

/// Escapes `%`, `_` and `\` for a `LIKE` prefix.
pub fn like_prefix(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 1);
    for c in prefix.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// The SQL that answers `what` of the user `u` of an access token (`$1` its
/// `sub`, `$2` its session, `$3` its project): while the token's session
/// lasts, the person may sign in, and the account is still in the token's
/// project and not banned there.
fn of_token_sql(what: &str) -> String {
    format!(
        "SELECT {what} FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
          WHERE s.id = $2 AND s.expires_at > now() AND {PERSON_STATUS} = 'active' \
            AND EXISTS (SELECT 1 FROM auth.consents c WHERE c.user_id = u.id AND c.project_id = $3 AND {act})",
        act = may_act(Some("$1")),
    )
}

/// The user of an access token (`sub`, session) for `GET /v1/me`
/// ([`of_token_sql`]).
pub async fn me(conn: &mut Conn, sub: Uuid, session_id: Uuid, project_id: Uuid) -> DbResult<Option<Box<RawValue>>> {
    static ME: LazyLock<String> = LazyLock::new(|| of_token_sql(&user_object("$3::uuid")));
    conn.query_opt(&ME, params![sub, session_id, project_id]).await
}

/// Whether [`me`] has an answer: what a change by the user asks first.
pub async fn is_there(conn: &mut Conn, sub: Uuid, session_id: Uuid, project_id: Uuid) -> DbResult<bool> {
    static THERE: LazyLock<String> = LazyLock::new(|| of_token_sql("'true'::jsonb"));
    Ok(conn.query_opt::<bool>(&THERE, params![sub, session_id, project_id]).await?.is_some())
}

/// The account `id` of the project, else `None`.
pub async fn of_project(conn: &mut Conn, id: Uuid, project_id: Uuid) -> DbResult<Option<Box<RawValue>>> {
    static OF_PROJECT: LazyLock<String> = LazyLock::new(|| {
        format!(
            "SELECT {} FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
              WHERE c.project_id = $2 AND {ACCOUNT_ID} = $1 AND {IN_VIEW}",
            user_object("$2::uuid")
        )
    });
    conn.query_opt(&OF_PROJECT, params![id, project_id]).await
}

/// Filters of a user list (AT-05: one attribute, exact value).
#[derive(Debug, Default)]
pub struct Filter {
    /// Exact, normalised email.
    pub email: Option<String>,
    /// Prefix of the email or the name (control plane).
    pub search: Option<String>,
    /// `active` or `banned` (control plane).
    pub status: Option<String>,
    /// Attribute name and the value as text. Stored values only: a user
    /// whose attribute holds the default is not matched.
    pub attribute: Option<(String, String)>,
    /// Users with an id below this one (the cursor of the workspace's list).
    pub before: Option<Uuid>,
    /// Accounts before this (consent time, id): the cursor of a project's
    /// lists, ordered by when the account joined, then by its id.
    pub before_joined: Option<(OffsetDateTime, Uuid)>,
    /// Rows to fetch.
    pub limit: i64,
}

/// The `WHERE` and parameters a [`Filter`] adds after `$1` = project (or
/// `NULL`), with `u` the user, `id` the column the list is ordered by,
/// `person` the person's id and `email_column` the address compared.
fn filter_sql(f: &Filter, id: &str, person: &str, email_column: &str, params: &mut Vec<Option<String>>) -> String {
    let mut sql = String::new();
    let mut add = |value: Option<String>| {
        params.push(value);
        format!("${}", params.len())
    };
    if let Some(before) = f.before {
        sql.push_str(&format!(" AND {id} < {}::uuid", add(Some(before.to_string()))));
    }
    if let Some(email) = &f.email {
        sql.push_str(&format!(" AND {address} = {}", add(Some(email.clone())), address = email_column));
    }
    if let Some(search) = &f.search {
        let p = add(Some(like_prefix(&search.to_lowercase())));
        sql.push_str(&format!(" AND (u.email LIKE {p} OR (u.name IS NOT NULL AND lower(u.name) LIKE {p}))"));
    }
    if let Some(status) = &f.status {
        sql.push_str(&format!(" AND {PERSON_STATUS} = {}", add(Some(status.clone()))));
    }
    if let Some((name, value)) = &f.attribute {
        let (n, v) = (add(Some(name.clone())), add(Some(value.clone())));
        // The project's own attribute shadows a workspace one of that name.
        sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM auth.user_attributes ua WHERE ua.user_id = {person} \
                 AND ua.attribute_id = (SELECT a.id FROM auth.attributes a WHERE a.name = {n} \
                                          AND (a.scope = 'workspace' OR a.project_id = $1::uuid) \
                                        ORDER BY a.scope = 'project' DESC LIMIT 1) \
                 AND (ua.value #>> '{{}}') = {v})"
        ));
    }
    sql
}

/// `AND (c.granted_at, id) < cursor`, when a project's list has one.
fn joined_before(f: &Filter, id: &str, params: &mut Vec<Option<String>>) -> String {
    let Some((at, last)) = f.before_joined else { return String::new() };
    params.push(at.to_param());
    params.push(Some(last.to_string()));
    format!(" AND (c.granted_at, {id}) < (${}::timestamptz, ${}::uuid)", params.len() - 1, params.len())
}

crate::columns! {
    /// An account in a project's list.
    pub struct Listed(project: &str) {
        pub id: Uuid = ACCOUNT_ID,
        pub joined_at: OffsetDateTime = epoch("c.granted_at"),
        /// Its user object as Postgres writes it. It stays text, because it is only passed on: an attribute may hold
        /// any JSON, and values take many times the text they are read from.
        pub user: Box<RawValue> = user_object(project),
    }
}

/// Accounts of a project, the newest first: by when they joined, then by
/// id (an imported account keeps its old id and its old time). Served by
/// `consents_project_idx (project_id, granted_at)`. An account may have a
/// hundred attributes of 8 KiB: a page of long ones ends early.
pub async fn list_of_project(conn: &mut Conn, project_id: Uuid, f: &Filter) -> DbResult<LongRows<Listed>> {
    let mut params = params![project_id];
    let mut filters = filter_sql(f, ACCOUNT_ID, "c.user_id", "c.email", &mut params);
    filters.push_str(&joined_before(f, ACCOUNT_ID, &mut params));
    params.push(Some(f.limit.to_string()));
    let sql = format!(
        "SELECT {} FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1::uuid AND {IN_VIEW}{filters} \
          ORDER BY c.granted_at DESC, {ACCOUNT_ID} DESC LIMIT ${}::bigint",
        Listed::select("$1::uuid"),
        params.len()
    );
    let mut listed = LongRows::default();
    let each = |account: Listed| {
        let bytes = account.user.get().len();
        listed.push(account, bytes);
        Ok(())
    };
    conn.run_each(&[statement(&sql, params)], each).await?;
    Ok(listed)
}

/// `POST /v1/sessions/verify`: the user of a live SSO session whose user
/// may sign in and consented to the project.
pub async fn session_user(conn: &mut Conn, session_id: Uuid, project_id: Uuid) -> DbResult<Option<Uuid>> {
    #[derive(serde::Deserialize)]
    struct Row {
        user_id: Uuid,
    }
    static SESSION_USER: LazyLock<String> = LazyLock::new(|| {
        format!(
            "SELECT jsonb_build_object('user_id', {ACCOUNT_ID}) \
               FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
               JOIN auth.consents c ON c.user_id = u.id AND c.project_id = $2 \
              WHERE s.id = $1 AND s.expires_at > now() AND {PERSON_STATUS} = 'active' \
                AND {act} AND {IN_VIEW}",
            act = may_act(None),
        )
    });
    let row: Option<Row> = conn.query_opt(&SESSION_USER, params![session_id, project_id]).await?;
    Ok(row.map(|r| r.user_id))
}

/// What an attribute write needs to know first.
#[derive(Debug, serde::Deserialize)]
pub struct Writable {
    /// The user exists (and, when asked, consented to the project).
    pub visible: bool,
    /// The person: `user_id` itself, or with the project's consent asked
    /// for, the person of the account whose id is `user_id`.
    #[serde(default)]
    pub person: Option<Uuid>,
    /// The definitions the request names, as the project (or, without one,
    /// the workspace) sees them.
    pub definitions: Vec<Definition>,
}

/// The definitions `requested` names and whether the user is visible.
/// Postgres evaluates each string value against its definition's
/// `pattern` (`^(?:pattern)$`).
pub async fn writable(
    conn: &mut Conn,
    user_id: Uuid,
    requested: &Map<String, Value>,
    project_id: Option<Uuid>,
    require_consent: bool,
) -> DbResult<Writable> {
    let person = person_of("$3::uuid", "$1");
    let sql = format!(
        "SELECT jsonb_build_object( \
           'person', CASE WHEN $4::boolean THEN {person} \
                          ELSE (SELECT u.id FROM auth.users u WHERE u.id = $1) END, \
           'visible', CASE WHEN $4::boolean THEN {person} IS NOT NULL \
                           ELSE EXISTS (SELECT 1 FROM auth.users u WHERE u.id = $1) END, \
           'definitions', COALESCE((SELECT jsonb_agg(d.def) FROM ( \
               SELECT DISTINCT ON (a.name) jsonb_build_object('id', a.id, 'name', a.name, 'type', a.type, \
                        'scope', a.scope, 'project_id', a.project_id, 'writable_by', a.writable_by, \
                        'validation', a.validation, \
                        'project_writes', a.scope = 'project' OR coalesce($3::uuid = ANY(a.writers), false), \
                        'pattern_ok', CASE WHEN a.validation ? 'pattern' AND jsonb_typeof(r.value) = 'string' \
                                           THEN (r.value #>> '{{}}') ~ ('^(?:' || (a.validation ->> 'pattern') || ')$') END) AS def \
                 FROM jsonb_each($2::jsonb) r \
                 JOIN auth.attributes a ON a.name = r.key \
                  AND ((a.scope = 'workspace' AND {shared}) OR a.project_id = $3::uuid) \
                ORDER BY a.name, a.scope = 'project' DESC) d), '[]'::jsonb))",
        // A project writes no shared value of a person who withdrew from it.
        shared = format_args!(
            "($3::uuid IS NULL OR NOT EXISTS (SELECT 1 FROM auth.consents c \
                                              WHERE c.project_id = $3::uuid AND {ACCOUNT_ID} = $1 AND NOT {}))",
            consented("c")
        ),
    );
    let requested = serde_json::to_string(requested).map_err(|err| DbError::Decode(err.to_string()))?;
    conn.query_one(&sql, params![user_id, requested, project_id, require_consent]).await
}

/// Writes checked values (in one transaction) and, when something changed,
/// tells every project that sees a changed attribute (`user.updated`).
/// Returns the user object for `view` when given.
pub async fn write_attributes(
    conn: &mut Conn,
    user_id: Uuid,
    writes: &[Write<'_>],
    view: Option<Uuid>,
) -> DbResult<Option<Box<RawValue>>> {
    let w = AttributeWrites::new(writes)?;
    let [change, announce] = w.statements(user_id);
    let Some(view) = view else {
        conn.run(&[change, announce]).await?;
        return Ok(None);
    };
    let view_sql = format!("SELECT {} FROM auth.users u WHERE u.id = $1", user_object("$2::uuid"));
    let results = conn.run(&[change, announce, statement(&view_sql, params![user_id, view])]).await?;
    Ok(results.last().map(rows::<Box<RawValue>>).transpose()?.and_then(|r| r.into_iter().next()))
}

// The user's `updated_at` moves only when a value changed; the outbox
// statement of the same transaction sees it equal to `now()`.
const ATTRIBUTE_CHANGE: &str = "WITH input AS (SELECT (e->>'attribute_id')::uuid AS attribute_id, \
                                        (e->>'project_id')::uuid AS project_id, \
                                e->'value' AS value FROM jsonb_array_elements($2::jsonb) e), \
               cleared AS (DELETE FROM auth.user_attributes ua USING input i \
                            WHERE ua.user_id = $1 AND ua.attribute_id = i.attribute_id AND i.value IS NULL \
                           RETURNING 1), \
               stored AS (INSERT INTO auth.user_attributes (user_id, attribute_id, project_id, value) \
                          SELECT $1, attribute_id, project_id, value FROM input WHERE value IS NOT NULL \
                          ON CONFLICT (user_id, attribute_id) DO UPDATE SET value = EXCLUDED.value, updated_at = now() \
                           WHERE auth.user_attributes.value IS DISTINCT FROM EXCLUDED.value RETURNING 1) \
          UPDATE auth.users SET updated_at = now() \
           WHERE id = $1 AND (EXISTS (SELECT 1 FROM cleared) OR EXISTS (SELECT 1 FROM stored))";

/// The two statements of [`write_attributes`] (the change, then
/// `user.updated` to every project that sees a changed value), for a caller
/// that pipelines its answer behind them.
pub struct AttributeWrites {
    input: String,
    workspace_scope: bool,
    projects: String,
    announce: String,
}

impl AttributeWrites {
    pub fn new(writes: &[Write<'_>]) -> DbResult<Self> {
        let input = serde_json::to_string(writes).map_err(|err| DbError::Decode(err.to_string()))?;
        let workspace_scope = writes.iter().any(|w| w.project_id.is_none());
        let projects: Vec<String> = writes.iter().filter_map(|w| w.project_id).map(|p| p.to_string()).collect();
        let projects = format!("{{{}}}", projects.join(","));
        let announce = updated_events("c.user_id = $1 AND ($2::boolean OR c.project_id = ANY($3::uuid[]))");
        Ok(Self { input, workspace_scope, projects, announce })
    }

    pub fn statements(&self, user_id: Uuid) -> [Statement<'_>; 2] {
        [
            statement(ATTRIBUTE_CHANGE, params![user_id, self.input.clone()]),
            statement(&self.announce, params![user_id, self.workspace_scope, self.projects.clone()]),
        ]
    }
}

/// An `INSERT` of `user.updated` for every consent `c` matching `condition`
/// of a user whose `updated_at` is `now()` (changed in this transaction).
pub fn updated_events(condition: &str) -> String {
    events_sql("user.updated", &format!("{condition} AND u.updated_at = now()"), false)
}

/// An `INSERT` of `event` into the outbox for every consent `c` (joined
/// with its user `u`) matching `condition`; `id_only` sends only the id
/// (`user.deleted`), else the user object as that project sees it, and
/// only to projects the user has not withdrawn from: those get nothing
/// new about the person but their deletion.
pub fn events_sql(event: &str, condition: &str, id_only: bool) -> String {
    let (subject, user, condition) = if id_only {
        (format!("({ACCOUNT_ID})::text"), format!("jsonb_build_object('id', {ACCOUNT_ID})"), condition.to_owned())
    } else {
        (
            "coalesce(c.email, u.email)".to_owned(),
            user_object("c.project_id"),
            format!("({condition}) AND {}", consented("c")),
        )
    };
    format!(
        "INSERT INTO auth_private.outbox (id, type, project_id, user_id, payload) \
         SELECT gen_random_uuid(), '{event}', c.project_id, u.id, \
                jsonb_build_object('subject', {subject}, 'data', jsonb_build_object('user', {user})) \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE {condition}"
    )
}

// ------------------------------------------------------------ control plane

/// A user as the control-plane API shows it (`EndUser` of `openapi.yaml`);
/// `joined` is the SQL of `joined_at`.
fn admin_object(joined: &str) -> String {
    format!(
        "jsonb_build_object('id', u.id, 'email', u.email, 'email_verified', u.email_verified, 'name', u.name, \
                            'picture_url', u.picture_url, 'status', {PERSON_STATUS}, 'banned_reason', u.banned_reason, \
                            'methods', COALESCE((SELECT jsonb_agg(DISTINCT m.kind) FROM ( \
                                SELECT CASE i.provider WHEN 'email' THEN 'email_code' ELSE i.provider END AS kind \
                                  FROM auth.identities i WHERE i.user_id = u.id \
                                UNION ALL \
                                SELECT f.kind FROM auth_private.factors f \
                                 WHERE f.user_id = u.id AND f.project_id IS NULL AND f.kind = 'passkey') m), \
                                '[]'::jsonb), \
                            'projects', (SELECT count(*) FROM auth.consents pc WHERE pc.user_id = u.id), \
                            'joined_at', {joined}, 'created_at', u.created_at, 'last_seen_at', u.last_seen_at)"
    )
}

/// Users of the workspace (`project` `None`) or of one project, newest
/// first, with the control plane's filters.
pub async fn admin_list(conn: &mut Conn, project: Option<Uuid>, f: &Filter) -> DbResult<Vec<Value>> {
    let mut params = params![project];
    let sql = match project {
        Some(_) => {
            let mut filters = filter_sql(f, "c.user_id", "c.user_id", "u.email", &mut params);
            filters.push_str(&joined_before(f, "c.user_id", &mut params));
            params.push(Some(f.limit.to_string()));
            // By `joined_at`, then `id` (openapi `EndUser` list).
            format!(
                "SELECT {} FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
                  WHERE c.project_id = $1::uuid{filters} \
                  ORDER BY c.granted_at DESC, c.user_id DESC LIMIT ${}::bigint",
                admin_object("c.granted_at"),
                params.len()
            )
        }
        None => {
            let filters = filter_sql(f, "u.id", "u.id", "u.email", &mut params);
            params.push(Some(f.limit.to_string()));
            format!(
                "SELECT {} FROM auth.users u WHERE $1::uuid IS NULL{filters} ORDER BY u.id DESC LIMIT ${}::bigint",
                admin_object("NULL::timestamptz"),
                params.len()
            )
        }
    };
    conn.query(&sql, params).await
}

/// What the person `u` set on the sign-in pages to come in with, which opens
/// every account of theirs: `EndUserWayIn` objects (SQL).
fn ways_in() -> String {
    format!(
        "(SELECT coalesce(jsonb_agg(x ORDER BY x ->> 'created_at' NULLS FIRST, x ->> 'id'), '[]'::jsonb) FROM ( \
             SELECT jsonb_build_object('id', 'password', 'kind', 'password', 'detail', NULL, 'set_by', NULL, \
                                       'created_at', p.updated_at, 'last_used_at', NULL) \
               FROM auth_private.passwords p WHERE p.user_id = u.id \
             UNION ALL \
             SELECT jsonb_build_object('id', 'email_code', 'kind', 'email_code', 'detail', NULL, 'set_by', NULL, \
                                       'created_at', NULL, 'last_used_at', NULL) \
              WHERE u.email IS NOT NULL \
             UNION ALL \
             SELECT jsonb_build_object('id', i.id, 'kind', i.provider, 'detail', i.email, 'set_by', i.set_by, \
                                       'created_at', i.created_at, 'last_used_at', i.last_sign_in_at) \
               FROM auth.identities i WHERE {PROVIDERS} \
             UNION ALL \
             {passkeys}) ways(x))",
        passkeys = passkey_ways_sql("f.user_id = u.id AND f.project_id IS NULL"),
    )
}

/// The identity `i` is a provider's with which the person `u` signs in to the
/// pages (SQL of a boolean).
const PROVIDERS: &str = "i.user_id = u.id AND i.project_id IS NULL AND i.provider NOT IN ('email', 'password')";

/// The person `u` comes back to the pages without a password and without a
/// passkey (SQL of a boolean): with a mailed code at an address that was
/// proved, or with a provider.
fn recoverable() -> String {
    format!("(u.email_verified OR EXISTS (SELECT 1 FROM auth.identities i WHERE {PROVIDERS}))")
}

/// Whether the sign-in pages open to the person `$1` without a passkey: they
/// are [`recoverable`], or have a password there.
pub(crate) fn opens_sql() -> String {
    format!(
        "SELECT {} OR EXISTS (SELECT 1 FROM auth_private.passwords p WHERE p.user_id = u.id) \
           FROM auth.users u WHERE u.id = $1",
        recoverable()
    )
}

/// A user with the projects they used (ids; the control plane adds the
/// names), their ways in and second step on the sign-in pages, the
/// attributes the workspace (and `project`) sees, the number of open
/// sessions, and the events that are the person's own and no account's.
pub async fn admin_detail(conn: &mut Conn, user_id: Uuid, project: Option<Uuid>) -> DbResult<Option<Fields>> {
    let sql = format!(
        "SELECT {} || jsonb_build_object( \
                'used_projects', COALESCE((SELECT jsonb_agg(jsonb_build_object('id', c.project_id, \
                                    'joined_at', c.granted_at, 'last_seen_at', c.last_seen_at) ORDER BY c.granted_at) \
                                    FROM auth.consents c WHERE c.user_id = u.id), '[]'::jsonb), \
                'ways_in', {}, \
                'factors', {}, \
                'recoverable', {}, \
                'attributes', {}, \
                'events', {}, \
                'sessions', (SELECT count(*) FROM auth_private.sessions s WHERE s.user_id = u.id AND s.expires_at > now())) \
           FROM auth.users u WHERE u.id = $1",
        admin_object("(SELECT c.granted_at FROM auth.consents c WHERE c.user_id = u.id AND c.project_id = $2::uuid)"),
        ways_in(),
        listed_sql("f.user_id = u.id AND f.project_id IS NULL", ""),
        recoverable(),
        attributes_sql("u.id", "$2::uuid"),
        events_shown("e.user_id = u.id AND e.project_id IS NULL"),
    );
    conn.query_opt(&sql, params![user_id, project]).await
}

/// Bans (`Some(reason)`) or lifts a ban (`None`). A ban ends every session
/// with its refresh tokens at once (auth.md "Revocation"); a change of
/// status is announced (`user.banned`, `user.unbanned`). Returns the user
/// (control-plane shape), `None` when there is no such user.
/// With what the ban ended ([`crate::enduser::ended`]).
pub async fn set_ban(
    conn: &mut Conn,
    user_id: Uuid,
    reason: Option<&str>,
) -> DbResult<Option<(Value, crate::enduser::ended::Ended)>> {
    let (status, event) = if reason.is_some() { ("banned", "user.banned") } else { ("active", "user.unbanned") };
    let update = format!(
        "UPDATE auth.users SET status = '{status}', banned_reason = $2, \
                updated_at = CASE WHEN status <> '{status}' THEN now() ELSE updated_at END WHERE id = $1"
    );
    let end_sessions = if reason.is_some() { ended_sessions_sql() } else { "SELECT 1 WHERE false".to_owned() };
    let announce = events_sql(event, "c.user_id = $1 AND u.updated_at = now()", false);
    let select = format!("SELECT {} FROM auth.users u WHERE u.id = $1", admin_object("NULL::timestamptz"));
    let results = conn
        .run(&[
            statement(&update, params![user_id, reason]),
            statement(&end_sessions, if reason.is_some() { params![user_id] } else { Vec::new() }),
            statement(&announce, params![user_id]),
            statement(&select, params![user_id]),
        ])
        .await?;
    let ended = if reason.is_some() { crate::enduser::ended::Ended::of(results.get(1))? } else { Default::default() };
    let user = results.last().map(rows::<Value>).transpose()?.and_then(|r| r.into_iter().next());
    Ok(user.map(|user| (user, ended)))
}

/// Ends every session of the person `$1` and returns them
/// ([`crate::enduser::ended`]).
fn ended_sessions_sql() -> String {
    crate::enduser::ended::sessions_sql("user_id = $1")
}

/// Signs the user out everywhere: every SSO session, with its refresh
/// tokens and unused authorization codes. `None` when there is no such
/// user; else what ended.
pub async fn revoke_sessions(conn: &mut Conn, user_id: Uuid) -> DbResult<Option<crate::enduser::ended::Ended>> {
    let end = ended_sessions_sql();
    let results = conn
        .run(&[
            statement(&end, params![user_id]),
            statement("SELECT jsonb_build_object('id', id) FROM auth.users WHERE id = $1", params![user_id]),
        ])
        .await?;
    if !results.last().map(rows::<Value>).transpose()?.is_some_and(|r| !r.is_empty()) {
        return Ok(None);
    }
    Ok(Some(crate::enduser::ended::Ended::of(results.first())?))
}

/// The email of a user (the erase confirmation compares it).
pub async fn email_of(conn: &mut Conn, user_id: Uuid) -> DbResult<Option<String>> {
    let row: Option<Value> = conn
        .query_opt("SELECT jsonb_build_object('email', email) FROM auth.users WHERE id = $1", params![user_id])
        .await?;
    Ok(row.and_then(|r| r.get("email").and_then(Value::as_str).map(str::to_owned)))
}

/// Erases a user (AU-06, UU PDP): every row in `auth` and `auth_private`
/// goes (foreign keys cascade from `auth.users`; codes are by email), and
/// every project the user consented to gets `user.deleted` with the id
/// only. Returns how many projects were told, `None` when there is no
/// such user.
pub async fn erase(conn: &mut Conn, macs: &crate::enduser::flow::Macs, user_id: Uuid) -> DbResult<Option<Erased>> {
    /// A ban that still lasts: the person's (`project` none) or an account's.
    #[derive(serde::Deserialize)]
    struct Lasting {
        project: Option<Uuid>,
        email: String,
        until: String,
    }
    let announce = events_sql("user.deleted", "c.user_id = $1", true);
    // The bans outlive the erasure (docs/auth-parity.md "A ban outlives what
    // its user deletes"): read under the lock, kept in the same transaction.
    let lasting = format!(
        "SELECT jsonb_build_object('project', NULL, 'email', u.email, \
                                   'until', coalesce(u.banned_until, 'infinity')::text) \
           FROM auth.users u WHERE u.id = $1 AND u.email IS NOT NULL AND {PERSON_STATUS} = 'banned' \
         UNION ALL \
         SELECT jsonb_build_object('project', c.project_id, 'email', c.email, 'until', c.banned_until::text) \
           FROM auth.consents c WHERE c.user_id = $1 AND c.email IS NOT NULL AND c.banned_until > now()"
    );
    let found = conn
        .run(&[
            statement("BEGIN", Vec::new()),
            statement("SELECT 1 FROM auth.users WHERE id = $1 FOR UPDATE", params![user_id]),
            statement(&lasting, params![user_id]),
        ])
        .await?;
    let lasting = found.last().map(rows::<Lasting>).transpose()?.unwrap_or_default();
    let keep = "INSERT INTO auth_private.kept_bans (project_id, address_hash, banned_until) \
                VALUES ($1::uuid, decode($2, 'hex'), $3::timestamptz) \
                ON CONFLICT ((coalesce(project_id, '00000000-0000-0000-0000-000000000000'::uuid)), address_hash) \
                DO UPDATE SET banned_until = greatest(kept_bans.banned_until, EXCLUDED.banned_until)";
    let mut statements: Vec<_> = lasting
        .iter()
        .map(|b| statement(keep, params![b.project, macs.kept_ban(b.project, &b.email), b.until]))
        .collect();
    statements.extend([
            statement(
                "SELECT jsonb_build_object('projects', (SELECT count(*) FROM auth.consents WHERE user_id = $1), \
                          'accounts', coalesce((SELECT jsonb_agg(jsonb_build_object('project_id', c.project_id, \
                                                                                      'id', coalesce(c.subject, c.user_id))) \
                                                  FROM auth.consents c WHERE c.user_id = $1), '[]'::jsonb)) \
                  FROM auth.users WHERE id = $1",
                params![user_id],
            ),
            statement(&announce, params![user_id]),
            statement(
                "DELETE FROM auth_private.codes WHERE email = (SELECT email FROM auth.users WHERE id = $1)",
                params![user_id],
            ),
            statement("DELETE FROM auth.users WHERE id = $1", params![user_id]),
    ]);
    let kept = lasting.len();
    let results = conn.run(&statements).await?;
    conn.commit().await?;
    Ok(results.get(kept).map(rows::<Erased>).transpose()?.and_then(|r| r.into_iter().next()))
}

/// What an erasure ended: how many projects were told, and each account
/// `(project, id)`, read in the transaction that deletes them.
#[derive(Debug, serde::Deserialize)]
pub struct Erased {
    pub projects: i64,
    pub accounts: Vec<ErasedAccount>,
}

#[derive(Debug, serde::Deserialize)]
pub struct ErasedAccount {
    pub project_id: Uuid,
    pub id: Uuid,
}

/// Everything stored about a user (UU PDP; the admin's export and the
/// user's own are the same): profile, sign-in methods, second steps and
/// passkeys (`project_id`: `null` for those of the sign-in pages),
/// attributes, consents, sessions, and what happened to all of it
/// (`project_id`: `null` for the person's own). Never a hash, key, secret,
/// code or token.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Export {
    attributes: Vec<Fields>,
    consents: Vec<Fields>,
    events: Vec<Fields>,
    factors: Vec<Fields>,
    identities: Vec<Fields>,
    passkeys: Vec<Fields>,
    password: Option<Fields>,
    sessions: Vec<Fields>,
    user: Fields,
}

/// Sessions and events in an export, the newest: a person may sign in as often as they like, and each of their sessions
/// is kept for its thirty days.
pub const EXPORTED_MAX: i64 = 1_000;

/// The [`Export`] of a user, else `None`. Nothing of the accounts in the
/// projects `without`.
pub async fn export(conn: &mut Conn, user_id: Uuid, without: &[Uuid]) -> DbResult<Option<Export>> {
    const PLACE: &str = ", 'project_id', f.project_id";
    let without = format!("{{{}}}", without.iter().map(Uuid::to_string).collect::<Vec<_>>().join(","));
    let shown = |project: &str| format!("NOT coalesce({project} = ANY($2::uuid[]), false)");
    let theirs = format!("f.user_id = u.id AND {}", shown("f.project_id"));
    let sql = format!(
        "SELECT jsonb_build_object( \
           'user', jsonb_build_object('id', u.id, 'email', u.email, 'email_verified', u.email_verified, 'name', u.name, \
                    'picture_url', u.picture_url, 'status', {PERSON_STATUS}, 'banned_reason', u.banned_reason, \
                    'banned_until', u.banned_until, \
                    'created_at', u.created_at, 'updated_at', u.updated_at, 'last_seen_at', u.last_seen_at), \
           'identities', COALESCE((SELECT jsonb_agg(jsonb_build_object('provider', i.provider, 'subject', i.subject, \
                                     'created_at', i.created_at) ORDER BY i.created_at) \
                                     FROM auth.identities i WHERE i.user_id = u.id AND {identities}), '[]'::jsonb), \
           'password', (SELECT jsonb_build_object('updated_at', p.updated_at) FROM auth_private.passwords p \
                         WHERE p.user_id = u.id), \
           'factors', {factors}, \
           'passkeys', {passkeys}, \
           'attributes', COALESCE((SELECT jsonb_agg(jsonb_build_object('name', a.name, 'scope', a.scope, \
                                     'project_id', a.project_id, 'value', ua.value, 'updated_at', ua.updated_at) \
                                     ORDER BY a.name) \
                                     FROM auth.user_attributes ua JOIN auth.attributes a ON a.id = ua.attribute_id \
                                    WHERE ua.user_id = u.id AND {attributes}), '[]'::jsonb), \
           'consents', COALESCE((SELECT jsonb_agg(jsonb_build_object('project_id', c.project_id, 'scopes', c.scopes, \
                                   'granted_at', c.granted_at, 'last_seen_at', c.last_seen_at) ORDER BY c.granted_at) \
                                   FROM auth.consents c WHERE c.user_id = u.id AND {consents}), '[]'::jsonb), \
           'sessions', COALESCE((SELECT jsonb_agg(jsonb_build_object('created_at', s.created_at, \
                                   'last_seen_at', s.last_seen_at, 'expires_at', s.expires_at, 'ip', s.ip, \
                                   'user_agent', s.user_agent, 'methods', s.amr) ORDER BY s.created_at) \
                                   FROM (SELECT * FROM auth_private.sessions s WHERE s.user_id = u.id AND {sessions} \
                                          ORDER BY s.created_at DESC LIMIT {EXPORTED_MAX}) s), '[]'::jsonb), \
           'events', {events}) \
      FROM auth.users u WHERE u.id = $1",
        identities = shown("i.project_id"),
        factors = listed_sql(&theirs, PLACE),
        passkeys = passkeys_export_sql(&theirs, PLACE),
        attributes = shown("a.project_id"),
        consents = shown("c.project_id"),
        sessions = shown("s.project_id"),
        events =
            events_exported(&format!("e.user_id = u.id AND {}", shown("e.project_id")), "'project_id', e.project_id"),
    );
    conn.query_opt(&sql, params![user_id, without]).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_prefixes_are_escaped() {
        assert_eq!(like_prefix("ana"), "ana%");
        assert_eq!(like_prefix("a_b%c\\"), "a\\_b\\%c\\\\%");
    }

    #[test]
    fn filters_are_parameters() {
        let mut params = params![Uuid::nil()];
        let f = Filter {
            email: Some("x@y.test".into()),
            search: Some("An".into()),
            attribute: Some(("plan".into(), "pro'; --".into())),
            before: Some(Uuid::nil()),
            ..Filter::default()
        };
        let sql = filter_sql(&f, "u.id", "u.id", "u.email", &mut params);
        assert!(!sql.contains("pro'") && !sql.contains("x@y"), "{sql}");
        assert_eq!(params.len(), 6);
        assert_eq!(params[2].as_deref(), Some("x@y.test"));
        assert_eq!(params[3].as_deref(), Some("an%"));
    }
}
