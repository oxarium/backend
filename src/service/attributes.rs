//! Attribute definitions in the control-plane API (auth.md "User
//! attributes", "Control-plane API", AT-01–AT-04): list, define, change what
//! may change, and delete (with every value).
//!
//! Definitions live in the Workspace DB (`auth.attributes`), where the
//! runtime, the token's `attrs` and the SQL views read them. The control
//! plane keeps only an index from a definition's id to its workspace and
//! project (`end_user_attributes`), so `/v1/attributes/{id}` finds the
//! Workspace DB without asking every one.

use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::enduser::attributes::{self, Definition, JSON_MAX, STRING_MAX};
use crate::enduser::connect_api;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::params;
use crate::policy::{Access, Action, workspace_access};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::state::AppState;
use crate::wsdb::Conn;

/// Definitions per workspace (workspace scope) and per project (auth.md).
pub const DEFINITIONS_MAX: i64 = 50;
/// The token's `attrs` hold at most this much JSON (auth.md "Tokens").
pub const SESSION_MAX: usize = 2048;
const OPTIONS_MAX: usize = 100;
const OPTION_MAX: usize = 100;
const PATTERN_MAX: usize = 200;
const TYPES: [&str; 6] = ["string", "number", "boolean", "enum", "date", "json"];
/// Projects a shared attribute names as writers (more than a workspace has).
pub const WRITERS_MAX: usize = 500;

const ATTRIBUTE_JSON: &str = "jsonb_build_object('id', a.id, 'name', a.name, 'type', a.type, 'scope', a.scope, \
     'project_id', a.project_id, 'writable_by', a.writable_by, \
     'writers', CASE WHEN a.scope = 'workspace' THEN to_jsonb(a.writers) END, \
     'include_in_session', a.include_in_session, \
     'default', a.default_value, 'validation', a.validation, 'created_at', a.created_at)";

/// Sign-in configured and enabled for the workspace; then its Workspace DB.
async fn open(state: &AppState, workspace_id: Uuid) -> AppResult<Conn> {
    if !state.config.auth_enabled() {
        return Err(AppError::auth_not_ready());
    }
    if !repo::enduser::is_enabled(&state.db, workspace_id).await? {
        return Err(AppError::auth_disabled());
    }
    connect_api(state, workspace_id).await
}

/// Where a definition belongs.
#[derive(Clone, Copy)]
enum Scope {
    Workspace,
    Project(Uuid),
}

impl Scope {
    fn name(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Project(_) => "project",
        }
    }

    fn project(self) -> Option<Uuid> {
        match self {
            Self::Workspace => None,
            Self::Project(id) => Some(id),
        }
    }
}

// ------------------------------------------------------------------ reading

/// Definitions as Postgres writes them: a default may be any JSON, which
/// takes many times its text as values.
#[derive(serde::Serialize)]
pub struct Definitions {
    pub data: Vec<Box<RawValue>>,
}

/// `GET /v1/workspaces/{id}/attributes`: the workspace-scope definitions.
pub async fn list_workspace(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<Definitions> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceAuthRead)?;
    let mut conn = open(state, workspace_id).await?;
    let sql = format!("SELECT {ATTRIBUTE_JSON} FROM auth.attributes a WHERE a.scope = 'workspace' ORDER BY a.name");
    Ok(Definitions { data: conn.query(&sql, Vec::new()).await? })
}

/// `GET /v1/projects/{id}/attributes`: what the project sees, the
/// workspace's definitions first.
pub async fn list_project(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<Definitions> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectAuthRead, project.id)?;
    let mut conn = open(state, project.workspace_id).await?;
    let sql = format!(
        "SELECT {ATTRIBUTE_JSON} FROM auth.attributes a \
          WHERE a.scope = 'workspace' OR a.project_id = $1::uuid ORDER BY a.scope DESC, a.name"
    );
    Ok(Definitions { data: conn.query(&sql, params![project.id]).await? })
}

// ------------------------------------------------------------------ checking

/// What a definition holds after checking.
struct Checked {
    writable_by: String,
    /// Workspace scope: the projects that may write it (rule 8).
    writers: Vec<Uuid>,
    include_in_session: bool,
    default: Option<Value>,
    validation: Value,
}

fn err(field: impl Into<String>, code: &'static str) -> FieldError {
    FieldError::new(field, code)
}

/// The rules a type allows (auth.md "Definition"); unknown keys are refused.
fn check_rules(kind: &str, raw: Option<&Value>, errors: &mut Vec<FieldError>) -> Value {
    let rules = match raw {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map.clone(),
        Some(_) => {
            errors.push(err("validation", "invalid_type"));
            return json!({});
        }
    };
    let allowed: &[&str] = match kind {
        "string" => &["max_length", "pattern"],
        "number" => &["min", "max"],
        "enum" => &["options"],
        _ => &[],
    };
    for key in rules.keys() {
        if !allowed.contains(&key.as_str()) {
            errors.push(err(format!("validation.{key}"), "not_allowed"));
        }
    }
    if let Some(max) = rules.get("max_length")
        && !max.as_u64().is_some_and(|m| (1..=STRING_MAX as u64).contains(&m))
    {
        errors.push(err("validation.max_length", "out_of_range"));
    }
    if let Some(pattern) = rules.get("pattern")
        && !pattern.as_str().is_some_and(|p| !p.is_empty() && p.chars().count() <= PATTERN_MAX)
    {
        errors.push(err("validation.pattern", "invalid_format"));
    }
    let finite = |name: &str| rules.get(name).map(|v| v.as_f64().filter(|n| n.is_finite()));
    match (finite("min"), finite("max")) {
        (Some(None), _) => errors.push(err("validation.min", "invalid_type")),
        (_, Some(None)) => errors.push(err("validation.max", "invalid_type")),
        (Some(Some(min)), Some(Some(max))) if min > max => errors.push(err("validation.min", "out_of_range")),
        _ => {}
    }
    if kind == "enum" {
        let options = rules.get("options").and_then(Value::as_array);
        let valid = options.is_some_and(|o| {
            let mut seen = std::collections::HashSet::new();
            (1..=OPTIONS_MAX).contains(&o.len())
                && o.iter().all(|v| {
                    v.as_str().is_some_and(|s| {
                        (1..=OPTION_MAX).contains(&s.chars().count())
                            && !s.chars().any(char::is_control)
                            && seen.insert(s.to_owned())
                    })
                })
        });
        if !valid {
            errors.push(err("validation.options", "invalid_format"));
        }
    }
    Value::Object(rules)
}

/// The largest the value can be in the token's `attrs`, with its name.
fn session_size(name: &str, kind: &str, rules: &Value) -> usize {
    let chars = |n: usize| n * 4 + 2;
    let value = match kind {
        "boolean" => 5,
        "number" => 24,
        "date" => 12,
        "enum" => rules.get("options").and_then(Value::as_array).map_or(JSON_MAX, |o| {
            o.iter().filter_map(Value::as_str).map(|s| chars(s.chars().count())).max().unwrap_or(2)
        }),
        "string" => chars(
            rules.get("max_length").and_then(Value::as_u64).and_then(|m| usize::try_from(m).ok()).unwrap_or(STRING_MAX),
        ),
        _ => JSON_MAX,
    };
    name.len() + 4 + value
}

#[derive(serde::Deserialize)]
struct SessionDef {
    id: Uuid,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    project_id: Option<Uuid>,
    validation: Value,
}

/// `422 session_attributes_too_large` when marking this definition
/// `include_in_session` could make some project's `attrs` pass 2 KiB.
async fn check_session_size(
    conn: &mut Conn,
    id: Uuid,
    name: &str,
    kind: &str,
    scope: Scope,
    rules: &Value,
) -> AppResult<()> {
    let others: Vec<SessionDef> = conn
        .query(
            "SELECT jsonb_build_object('id', id, 'name', name, 'type', type, 'project_id', project_id, \
                    'validation', validation) \
               FROM auth.attributes WHERE include_in_session AND id <> $1::uuid",
            params![id],
        )
        .await?;
    let size = |d: &SessionDef| session_size(&d.name, &d.kind, &d.validation);
    let own = session_size(name, kind, rules);
    let workspace: usize = others.iter().filter(|d| d.project_id.is_none()).map(size).sum();
    let mut per_project: std::collections::HashMap<Uuid, usize> = std::collections::HashMap::new();
    for d in others.iter().filter(|d| d.project_id.is_some() && d.id != id) {
        *per_project.entry(d.project_id.unwrap_or_default()).or_default() += size(d);
    }
    let worst = match scope {
        Scope::Workspace => workspace + own + per_project.values().copied().max().unwrap_or(0),
        Scope::Project(p) => workspace + own + per_project.get(&p).copied().unwrap_or(0),
    };
    if worst + 2 > SESSION_MAX {
        return Err(AppError::new(
            http::StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::SessionAttributesTooLarge,
            "The attributes in the session could pass 2 KiB: give strings a smaller max_length, or leave this one out of the session.",
        ));
    }
    Ok(())
}

/// Checks the changeable fields and the default against the rules; the
/// pattern is compiled by Postgres (its regular expressions are the ones
/// values are checked with).
async fn check_fields(
    conn: &mut Conn,
    scope: Scope,
    name: &str,
    kind: &str,
    body: &Map<String, Value>,
    current: Option<&Checked>,
) -> AppResult<Checked> {
    let mut errors = Vec::new();
    let writable_by = match body.get("writable_by") {
        None => current.map_or("backend".to_owned(), |c| c.writable_by.clone()),
        Some(Value::String(w)) if w == "backend" || w == "user" => w.clone(),
        Some(_) => {
            errors.push(err("writable_by", "invalid_value"));
            String::new()
        }
    };
    let writers = match (body.get("writers"), scope) {
        (None, _) => current.map(|c| c.writers.clone()).unwrap_or_default(),
        (Some(_), Scope::Project(_)) => {
            errors.push(err("writers", "not_allowed"));
            Vec::new()
        }
        (Some(raw), Scope::Workspace) => check_writers(raw, &mut errors),
    };
    let include_in_session = match body.get("include_in_session") {
        None => current.is_some_and(|c| c.include_in_session),
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            errors.push(err("include_in_session", "invalid_type"));
            false
        }
    };
    let validation = match body.get("validation") {
        None if current.is_some() => current.map(|c| c.validation.clone()).unwrap_or_default(),
        raw => check_rules(kind, raw, &mut errors),
    };
    let default = match body.get("default") {
        None => current.and_then(|c| c.default.clone()),
        Some(Value::Null) => None,
        Some(v) => Some(v.clone()),
    };
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let pattern = validation.get("pattern").and_then(Value::as_str);
    let mut pattern_ok = None;
    if let Some(pattern) = pattern {
        let probe = default.as_ref().and_then(Value::as_str).unwrap_or("");
        let row: Result<Value, _> =
            conn.query_one("SELECT jsonb_build_object('ok', $1::text ~ $2::text)", params![probe, pattern]).await;
        match row {
            Ok(row) => pattern_ok = row["ok"].as_bool(),
            Err(e) if e.sqlstate() == Some("2201B") => {
                return Err(AppError::field("validation.pattern", "invalid_format"));
            }
            Err(e) => return Err(e.into()),
        }
    }
    if let Some(value) = &default {
        let def = Definition {
            id: Uuid::nil(),
            name: name.to_owned(),
            kind: kind.to_owned(),
            scope: String::new(),
            project_id: None,
            writable_by: writable_by.clone(),
            validation: validation.clone(),
            pattern_ok,
            project_writes: false,
        };
        if let Err(code) = attributes::check(&def, value) {
            return Err(AppError::field("default", code));
        }
    }
    Ok(Checked { writable_by, writers, include_in_session, default, validation })
}

/// The writers a request names are projects of the workspace (`422`: one
/// is not). A list kept as it was is not asked again.
async fn check_projects(
    state: &AppState,
    workspace_id: Uuid,
    body: &Map<String, Value>,
    writers: &[Uuid],
) -> AppResult<()> {
    if !body.contains_key("writers") || writers.is_empty() {
        return Ok(());
    }
    let known = repo::projects::ids_in_workspace(&state.db, workspace_id, writers).await?;
    if known.len() != writers.len() {
        return Err(AppError::field("writers", "unknown_project"));
    }
    Ok(())
}

/// `writers`: distinct project ids, at most [`WRITERS_MAX`], sorted.
fn check_writers(raw: &Value, errors: &mut Vec<FieldError>) -> Vec<Uuid> {
    let Some(list) = raw.as_array() else {
        errors.push(err("writers", "invalid_type"));
        return Vec::new();
    };
    if list.len() > WRITERS_MAX {
        errors.push(err("writers", "too_many"));
        return Vec::new();
    }
    let mut ids = Vec::with_capacity(list.len());
    for (i, item) in list.iter().enumerate() {
        match item.as_str().and_then(|s| Uuid::parse_str(s).ok()) {
            Some(id) => ids.push(id),
            None => errors.push(err(format!("writers[{i}]"), "invalid_format")),
        }
    }
    ids.sort_unstable();
    let before = ids.len();
    ids.dedup();
    if ids.len() != before {
        errors.push(err("writers", "duplicate"));
    }
    ids
}

fn json_text(value: Option<&Value>) -> Option<String> {
    value.map(Value::to_string)
}

// ------------------------------------------------------------------ defining

/// `POST /v1/workspaces/{id}/attributes` (admin) and
/// `POST /v1/projects/{id}/attributes` (developer+).
async fn define(state: &AppState, caller: &Caller, workspace_id: Uuid, scope: Scope, body: Value) -> AppResult<Value> {
    let body = body.as_object().cloned().ok_or_else(|| AppError::bad_request("a JSON object is required"))?;
    let name = body.get("name").and_then(Value::as_str).unwrap_or("");
    let valid_name = name.len() <= 40
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    let kind = body.get("type").and_then(Value::as_str).unwrap_or("");
    let mut errors = Vec::new();
    if !valid_name {
        errors.push(err("name", "invalid_format"));
    }
    if !TYPES.contains(&kind) {
        errors.push(err("type", "invalid_value"));
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let mut conn = open(state, workspace_id).await?;
    let checked = check_fields(&mut conn, scope, name, kind, &body, None).await?;
    check_projects(state, workspace_id, &body, &checked.writers).await?;
    let id = Uuid::now_v7();
    if checked.include_in_session {
        check_session_size(&mut conn, id, name, kind, scope, &checked.validation).await?;
    }
    // The index first: a definition the control plane cannot find would be
    // out of reach of `/v1/attributes/{id}`.
    repo::enduser::index_attribute(&state.db, id, workspace_id, scope.project()).await?;
    let sql = format!(
        "WITH a AS (INSERT INTO auth.attributes (id, name, type, scope, project_id, writable_by, include_in_session, \
                                                default_value, validation, writers) \
                    SELECT $1::uuid, $2::text, $3::text, $4::text, $5::uuid, $6::text, $7::boolean, $8::jsonb, \
                           $9::jsonb, \
                           ARRAY(SELECT jsonb_array_elements_text($10::jsonb)::uuid) \
                     WHERE (SELECT count(*) FROM auth.attributes \
                             WHERE scope = $4::text AND project_id IS NOT DISTINCT FROM $5::uuid) < {DEFINITIONS_MAX} \
                       AND NOT EXISTS (SELECT 1 FROM auth.attributes \
                                        WHERE name = $2::text \
                                          AND (scope = 'workspace' OR $4::text = 'workspace' OR project_id = $5::uuid)) \
                    RETURNING *) \
         SELECT {ATTRIBUTE_JSON} FROM a"
    );
    let inserted: Result<Option<Value>, _> = conn
        .query_opt(
            &sql,
            params![
                id,
                name,
                kind,
                scope.name(),
                scope.project(),
                checked.writable_by,
                checked.include_in_session,
                json_text(checked.default.as_ref()),
                checked.validation.to_string(),
                json!(checked.writers)
            ],
        )
        .await;
    let created = match inserted {
        Ok(Some(row)) => row,
        other => {
            repo::enduser::unindex_attribute(&state.db, id).await?;
            match other {
                Err(e) if e.unique_violation().is_none() => return Err(e.into()),
                _ => {}
            }
            let counted: Value = conn
                .query_one(
                    "SELECT jsonb_build_object('n', count(*)) FROM auth.attributes \
                      WHERE scope = $1::text AND project_id IS NOT DISTINCT FROM $2::uuid",
                    params![scope.name(), scope.project()],
                )
                .await?;
            if counted["n"].as_i64().unwrap_or(0) >= DEFINITIONS_MAX {
                return Err(AppError::field("name", "limit_reached"));
            }
            return Err(AppError::conflict(
                ErrorCode::NameTaken,
                "An attribute with this name is already defined here.",
            ));
        }
    };
    drop(conn);
    audit(
        state,
        caller,
        workspace_id,
        "attribute.created",
        id,
        name,
        json!({ "scope": scope.name(), "project_id": scope.project(), "type": kind }),
    )
    .await?;
    Ok(created)
}

pub async fn define_workspace(state: &AppState, caller: &Caller, workspace_id: Uuid, body: Value) -> AppResult<Value> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceAttributeWrite)?;
    define(state, caller, workspace_id, Scope::Workspace, body).await
}

pub async fn define_project(state: &AppState, caller: &Caller, project_id: Uuid, body: Value) -> AppResult<Value> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectAuthWrite, project.id)?;
    define(state, caller, project.workspace_id, Scope::Project(project.id), body).await
}

// ------------------------------------------------------------------ changing and deleting

/// The definition of `/v1/attributes/{id}`, its access and its row.
struct Found {
    workspace_id: Uuid,
    scope: Scope,
    conn: Conn,
    row: Value,
}

async fn find(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    project_action: Action,
    workspace_action: Action,
) -> AppResult<Found> {
    let (workspace_id, project) =
        repo::enduser::attribute_home(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let access: Access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    let scope = match project {
        Some(p) => {
            access.require_in_project(project_action, p)?;
            Scope::Project(p)
        }
        None => {
            access.require(workspace_action)?;
            Scope::Workspace
        }
    };
    let mut conn = open(state, workspace_id).await?;
    let sql = format!("SELECT {ATTRIBUTE_JSON} FROM auth.attributes a WHERE a.id = $1::uuid");
    let row: Value = conn.query_opt(&sql, params![id]).await?.ok_or_else(AppError::not_found)?;
    Ok(Found { workspace_id, scope, conn, row })
}

/// `PATCH /v1/attributes/{id}`: `writable_by`, `include_in_session`,
/// `default`, `validation`; the name, type and scope never change.
pub async fn update(state: &AppState, caller: &Caller, id: Uuid, body: Value) -> AppResult<Value> {
    let body = body.as_object().cloned().ok_or_else(|| AppError::bad_request("a JSON object is required"))?;
    for fixed in ["name", "type", "scope", "project_id"] {
        if body.contains_key(fixed) {
            return Err(AppError::field(fixed, "immutable"));
        }
    }
    let Found { workspace_id, scope, mut conn, row } =
        find(state, caller, id, Action::ProjectAuthWrite, Action::WorkspaceAttributeWrite).await?;
    let name = row["name"].as_str().unwrap_or_default().to_owned();
    let kind = row["type"].as_str().unwrap_or_default().to_owned();
    let current = Checked {
        writable_by: row["writable_by"].as_str().unwrap_or("backend").to_owned(),
        writers: serde_json::from_value(row["writers"].clone()).unwrap_or_default(),
        include_in_session: row["include_in_session"].as_bool().unwrap_or(false),
        default: Some(row["default"].clone()).filter(|v| !v.is_null()),
        validation: row["validation"].clone(),
    };
    let checked = check_fields(&mut conn, scope, &name, &kind, &body, Some(&current)).await?;
    check_projects(state, workspace_id, &body, &checked.writers).await?;
    if checked.include_in_session {
        check_session_size(&mut conn, id, &name, &kind, scope, &checked.validation).await?;
    }
    let sql = format!(
        "WITH a AS (UPDATE auth.attributes SET writable_by = $2::text, include_in_session = $3::boolean, \
                           default_value = $4::jsonb, validation = $5::jsonb, \
                           writers = ARRAY(SELECT jsonb_array_elements_text($6::jsonb)::uuid), \
                           updated_at = now() \
                     WHERE id = $1::uuid RETURNING *) \
         SELECT {ATTRIBUTE_JSON} FROM a"
    );
    let updated: Value = conn
        .query_opt(
            &sql,
            params![
                id,
                checked.writable_by,
                checked.include_in_session,
                json_text(checked.default.as_ref()),
                checked.validation.to_string(),
                json!(checked.writers)
            ],
        )
        .await?
        .ok_or_else(AppError::not_found)?;
    drop(conn);
    let changed: Vec<&String> = body.keys().collect();
    audit(state, caller, workspace_id, "attribute.updated", id, &name, json!({ "changed": changed })).await?;
    Ok(updated)
}

/// `DELETE /v1/attributes/{id}` `{ confirm_name }`: the definition and every
/// value of it. Humans only.
pub async fn delete(state: &AppState, caller: &Caller, id: Uuid, body: Value) -> AppResult<()> {
    let Found { workspace_id, scope, mut conn, row } =
        find(state, caller, id, Action::AttributeDelete, Action::WorkspaceAttributeDelete).await?;
    let name = row["name"].as_str().unwrap_or_default().to_owned();
    if body.get("confirm_name").and_then(Value::as_str) != Some(name.as_str()) {
        return Err(AppError::field("confirm_name", "mismatch"));
    }
    // Values go with it (`ON DELETE CASCADE`).
    conn.execute("DELETE FROM auth.attributes WHERE id = $1::uuid", params![id]).await?;
    drop(conn);
    repo::enduser::unindex_attribute(&state.db, id).await?;
    audit(
        state,
        caller,
        workspace_id,
        "attribute.deleted",
        id,
        &name,
        json!({ "scope": scope.name(), "project_id": scope.project() }),
    )
    .await?;
    Ok(())
}

async fn audit(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    action: &'static str,
    id: Uuid,
    name: &str,
    meta: Value,
) -> AppResult<()> {
    let ctx = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &state.db,
        &ctx.event(Some(workspace_id), action).resource(Resource::new("attribute", id, name)).meta(meta),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(kind: &str, raw: Value) -> (Value, Vec<String>) {
        let mut errors = Vec::new();
        let out = check_rules(kind, Some(&raw), &mut errors);
        (out, errors.iter().map(|e| e.field.clone()).collect())
    }

    #[test]
    fn rules_follow_the_type() {
        assert!(rules("string", json!({ "max_length": 20, "pattern": "^[a-z]+$" })).1.is_empty());
        assert_eq!(rules("string", json!({ "max_length": 0 })).1, ["validation.max_length"]);
        assert_eq!(rules("string", json!({ "max_length": 2001 })).1, ["validation.max_length"]);
        assert_eq!(rules("number", json!({ "min": 5, "max": 1 })).1, ["validation.min"]);
        assert_eq!(rules("boolean", json!({ "min": 1 })).1, ["validation.min"]);
        assert!(rules("enum", json!({ "options": ["free", "pro"] })).1.is_empty());
        assert_eq!(rules("enum", json!({ "options": ["free", "free"] })).1, ["validation.options"]);
        assert_eq!(rules("enum", json!({})).1, ["validation.options"]);
        assert_eq!(rules("date", json!({ "pattern": "x" })).1, ["validation.pattern"]);
    }

    #[test]
    fn session_sizes_are_worst_cases() {
        assert_eq!(session_size("pro", "boolean", &json!({})), 3 + 4 + 5);
        assert_eq!(session_size("plan", "enum", &json!({ "options": ["free", "team"] })), 4 + 4 + 18);
        // An unbounded string or any json can never fit with others.
        assert!(session_size("bio", "string", &json!({})) > SESSION_MAX);
        assert!(session_size("prefs", "json", &json!({})) > SESSION_MAX);
        assert!(session_size("code", "string", &json!({ "max_length": 50 })) < 300);
    }
}
