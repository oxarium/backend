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

use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::enduser::attributes::{Definition, Write};
use crate::params;
use crate::wsdb::{Conn, DbResult, rows, statement};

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

/// The user object of `u` (an `auth.users` row) for `project`.
pub fn user_object(project: &str) -> String {
    format!(
        "jsonb_build_object('id', u.id, 'email', u.email, 'email_verified', u.email_verified, 'name', u.name, \
                            'picture', u.picture_url, 'status', u.status, 'attributes', {attrs}, \
                            'created_at', u.created_at)",
        attrs = attributes_sql("u.id", project)
    )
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

/// The user of an access token for `GET /v1/me`: while the token's session
/// lasts, the user may sign in and still consents to the token's project.
pub async fn me(conn: &mut Conn, user_id: Uuid, session_id: Uuid, project_id: Uuid) -> DbResult<Option<Value>> {
    let sql = format!(
        "SELECT {} FROM auth.users u JOIN auth_private.sessions s ON s.user_id = u.id \
          WHERE u.id = $1 AND s.id = $2 AND s.expires_at > now() AND u.status = 'active' \
            AND EXISTS (SELECT 1 FROM auth.consents c WHERE c.user_id = u.id AND c.project_id = $3)",
        user_object("$3::uuid")
    );
    conn.query_opt(&sql, params![user_id, session_id, project_id]).await
}

/// A user of the project (one who consented to it), else `None`.
pub async fn of_project(conn: &mut Conn, user_id: Uuid, project_id: Uuid) -> DbResult<Option<Value>> {
    let sql = format!(
        "SELECT {} FROM auth.users u JOIN auth.consents c ON c.user_id = u.id AND c.project_id = $2 WHERE u.id = $1",
        user_object("$2::uuid")
    );
    conn.query_opt(&sql, params![user_id, project_id]).await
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
    /// Users with an id below this one (the cursor).
    pub before: Option<Uuid>,
    /// Rows to fetch.
    pub limit: i64,
}

/// The `WHERE` and parameters a [`Filter`] adds after `$1` = project (or
/// `NULL`), with `u` the user and `id` the column the list is ordered by.
fn filter_sql(f: &Filter, id: &str, params: &mut Vec<Option<String>>) -> String {
    let mut sql = String::new();
    let mut add = |value: Option<String>| {
        params.push(value);
        format!("${}", params.len())
    };
    if let Some(before) = f.before {
        sql.push_str(&format!(" AND {id} < {}::uuid", add(Some(before.to_string()))));
    }
    if let Some(email) = &f.email {
        sql.push_str(&format!(" AND u.email = {}", add(Some(email.clone()))));
    }
    if let Some(search) = &f.search {
        let p = add(Some(like_prefix(&search.to_lowercase())));
        sql.push_str(&format!(" AND (u.email LIKE {p} OR (u.name IS NOT NULL AND lower(u.name) LIKE {p}))"));
    }
    if let Some(status) = &f.status {
        sql.push_str(&format!(" AND u.status = {}", add(Some(status.clone()))));
    }
    if let Some((name, value)) = &f.attribute {
        let (n, v) = (add(Some(name.clone())), add(Some(value.clone())));
        // The project's own attribute shadows a workspace one of that name.
        sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM auth.user_attributes ua WHERE ua.user_id = {id} \
                 AND ua.attribute_id = (SELECT a.id FROM auth.attributes a WHERE a.name = {n} \
                                          AND (a.scope = 'workspace' OR a.project_id = $1::uuid) \
                                        ORDER BY a.scope = 'project' DESC LIMIT 1) \
                 AND (ua.value #>> '{{}}') = {v})"
        ));
    }
    sql
}

/// Users of a project, newest first: those who consented to it.
pub async fn list_of_project(conn: &mut Conn, project_id: Uuid, f: &Filter) -> DbResult<Vec<Value>> {
    let mut params = params![project_id];
    let filters = filter_sql(f, "c.user_id", &mut params);
    params.push(Some(f.limit.to_string()));
    let sql = format!(
        "SELECT {} FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1::uuid{filters} ORDER BY c.user_id DESC LIMIT ${}::bigint",
        user_object("$1::uuid"),
        params.len()
    );
    conn.query(&sql, params).await
}

/// `POST /v1/sessions/verify`: the user of a live SSO session whose user
/// may sign in and consented to the project.
pub async fn session_user(conn: &mut Conn, session_id: Uuid, project_id: Uuid) -> DbResult<Option<Uuid>> {
    #[derive(serde::Deserialize)]
    struct Row {
        user_id: Uuid,
    }
    let row: Option<Row> = conn
        .query_opt(
            "SELECT jsonb_build_object('user_id', u.id) FROM auth_private.sessions s JOIN auth.users u ON u.id = s.user_id \
              WHERE s.id = $1 AND s.expires_at > now() AND u.status = 'active' \
                AND EXISTS (SELECT 1 FROM auth.consents c WHERE c.user_id = u.id AND c.project_id = $2)",
            params![session_id, project_id],
        )
        .await?;
    Ok(row.map(|r| r.user_id))
}

/// What an attribute write needs to know first.
#[derive(Debug, serde::Deserialize)]
pub struct Writable {
    /// The user exists (and, when asked, consented to the project).
    pub visible: bool,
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
    let sql = "SELECT jsonb_build_object( \
           'visible', CASE WHEN $4::boolean \
                           THEN EXISTS (SELECT 1 FROM auth.consents c WHERE c.user_id = $1 AND c.project_id = $3::uuid) \
                           ELSE EXISTS (SELECT 1 FROM auth.users u WHERE u.id = $1) END, \
           'definitions', COALESCE((SELECT jsonb_agg(d.def) FROM ( \
               SELECT DISTINCT ON (a.name) jsonb_build_object('id', a.id, 'name', a.name, 'type', a.type, \
                        'scope', a.scope, 'project_id', a.project_id, 'writable_by', a.writable_by, \
                        'validation', a.validation, \
                        'pattern_ok', CASE WHEN a.validation ? 'pattern' AND jsonb_typeof(r.value) = 'string' \
                                           THEN (r.value #>> '{}') ~ ('^(?:' || (a.validation ->> 'pattern') || ')$') END) AS def \
                 FROM jsonb_each($2::jsonb) r \
                 JOIN auth.attributes a ON a.name = r.key AND (a.scope = 'workspace' OR a.project_id = $3::uuid) \
                ORDER BY a.name, a.scope = 'project' DESC) d), '[]'::jsonb))";
    let requested = Value::Object(requested.clone()).to_string();
    conn.query_one(sql, params![user_id, requested, project_id, require_consent]).await
}

/// Writes checked values (in one transaction) and, when something changed,
/// tells every project that sees a changed attribute (`user.updated`).
/// Returns the user object for `view` when given.
pub async fn write_attributes(
    conn: &mut Conn,
    user_id: Uuid,
    writes: &[Write],
    view: Option<Uuid>,
) -> DbResult<Option<Value>> {
    let input: Vec<Value> = writes
        .iter()
        .map(|w| {
            let mut e = json!({ "attribute_id": w.attribute_id, "project_id": w.project_id });
            if let Some(v) = &w.value {
                e["value"] = v.clone();
            }
            e
        })
        .collect();
    let workspace_scope = writes.iter().any(|w| w.project_id.is_none());
    let projects: Vec<String> = writes.iter().filter_map(|w| w.project_id).map(|p| p.to_string()).collect();
    let projects = format!("{{{}}}", projects.join(","));
    // The user's `updated_at` moves only when a value changed; the outbox
    // statement of the same transaction sees it equal to `now()`.
    let change = "WITH input AS (SELECT (e->>'attribute_id')::uuid AS attribute_id, (e->>'project_id')::uuid AS project_id, \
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
    let announce = updated_events("c.user_id = $1 AND ($2::boolean OR c.project_id = ANY($3::uuid[]))");
    let view_sql = format!("SELECT {} FROM auth.users u WHERE u.id = $1", user_object("$2::uuid"));
    let results = conn
        .run(&[
            statement(change, params![user_id, Value::Array(input).to_string()]),
            statement(&announce, params![user_id, workspace_scope, projects]),
            statement(&view_sql, params![user_id, view]),
        ])
        .await?;
    match view {
        Some(_) => Ok(results.last().map(rows::<Value>).transpose()?.and_then(|r| r.into_iter().next())),
        None => Ok(None),
    }
}

/// An `INSERT` of `user.updated` for every consent `c` matching `condition`
/// of a user whose `updated_at` is `now()` (changed in this transaction).
pub fn updated_events(condition: &str) -> String {
    events_sql("user.updated", &format!("{condition} AND u.updated_at = now()"), false)
}

/// An `INSERT` of `event` into the outbox for every consent `c` (joined
/// with its user `u`) matching `condition`; `id_only` sends only the id
/// (`user.deleted`), else the user object as that project sees it.
pub fn events_sql(event: &str, condition: &str, id_only: bool) -> String {
    let (subject, user) = if id_only {
        ("u.id::text".to_owned(), "jsonb_build_object('id', u.id)".to_owned())
    } else {
        ("u.email".to_owned(), user_object("c.project_id"))
    };
    format!(
        "INSERT INTO auth_private.outbox (id, type, project_id, user_id, payload) \
         SELECT gen_random_uuid(), '{event}', c.project_id, u.id, \
                jsonb_build_object('subject', {subject}, 'data', jsonb_build_object('user', {user})) \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE {condition}"
    )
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
        let sql = filter_sql(&f, "u.id", &mut params);
        assert!(!sql.contains("pro'") && !sql.contains("x@y"), "{sql}");
        assert_eq!(params.len(), 6);
        assert_eq!(params[2].as_deref(), Some("x@y.test"));
        assert_eq!(params[3].as_deref(), Some("an%"));
    }
}
