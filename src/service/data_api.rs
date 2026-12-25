//! The Data API's setting (docs/data-api.md section 3, openapi.yaml tag `data-api`): one switch for
//! the project, every environment. The node agent brings it into each database
//! (fleet-protocol.md "Data API in a project's database").

use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::Actor;
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::data_api::{DataApiRow, EnvironmentState};
use crate::repo::{self, audit::Resource, projects::ProjectRow};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::state::AppState;

/// Schemas that are never exposed (docs/data-api.md section 2), as the agent refuses them.
const NEVER_EXPOSED: &[&str] =
    &["auth", "auth_private", "billing", "ledger", "extensions", "information_schema", "_platform"];
const SCHEMAS_MAX: usize = 8;
const ERROR_MAX_CHARS: usize = 300;
/// How long a statement may run, in milliseconds (docs/data-api.md section 4). The HTTP router waits
/// longer for an answer than the longest (`compute::routes`).
const TIMEOUT_MS: std::ops::RangeInclusive<i32> = 1000..=60_000;

#[derive(Debug, Serialize)]
pub struct DataApi {
    pub project_id: Uuid,
    pub enabled: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub enabled_at: Option<OffsetDateTime>,
    pub enabled_by: Option<Actor>,
    pub publishable_key: String,
    pub schemas: Vec<String>,
    pub auto_rls: bool,
    pub server_bypasses_rls: Option<bool>,
    pub max_rows: i32,
    pub anon_exact_count: bool,
    pub anon_timeout_ms: i32,
    pub user_timeout_ms: i32,
    pub server_timeout_ms: i32,
    pub environments: Vec<DataApiEnvironment>,
}

#[derive(Debug, Serialize)]
pub struct DataApiEnvironment {
    pub environment_id: Uuid,
    pub name: String,
    pub kind: String,
    pub database_id: Option<Uuid>,
    /// Null while the project's API host is not served.
    pub url: Option<String>,
    pub state: &'static str,
    pub state_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataApiUpdate {
    pub enabled: Option<bool>,
    pub schemas: Option<Vec<String>>,
    pub auto_rls: Option<bool>,
    pub server_bypasses_rls: Option<bool>,
    pub max_rows: Option<i64>,
    pub anon_exact_count: Option<bool>,
    pub anon_timeout_ms: Option<i64>,
    pub user_timeout_ms: Option<i64>,
    pub server_timeout_ms: Option<i64>,
}

impl DataApiUpdate {
    fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.schemas.is_none()
            && self.auto_rls.is_none()
            && self.server_bypasses_rls.is_none()
            && self.max_rows.is_none()
            && self.anon_exact_count.is_none()
            && self.anon_timeout_ms.is_none()
            && self.user_timeout_ms.is_none()
            && self.server_timeout_ms.is_none()
    }
}

/// A schema name the agent accepts: plain lower case, not Postgres's, not the platform's.
pub fn exposable_schema(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        && !name.starts_with("pg_")
        && !NEVER_EXPOSED.contains(&name)
}

/// One environment's state and its sentence (openapi.yaml `DataApi.environments`):
/// - `off` while the switch is off;
/// - `preparing` until its database reports the roles, functions and triggers, with a word when it
///   sleeps, while no server runs the service, with the reason, and while no running instance of it has
///   the database (`awaited`): the address answers 503 or 404 until then;
/// - `on`, with the agent's sentence when its last change is not applied yet (the API serves as
///   before);
/// - `failed`, with the agent's sentence; also while `on` and oxa-data reports that it cannot serve
///   the database as it is set up.
fn environment_state(
    enabled: bool,
    cloud: bool,
    awaited: bool,
    env: &EnvironmentState,
) -> (&'static str, Option<String>) {
    if env.database_id.is_none() {
        return ("no_database", None);
    }
    if !enabled {
        return ("off", None);
    }
    let error = env.error.as_deref().filter(|e| !e.is_empty()).map(|e| e.chars().take(ERROR_MAX_CHARS).collect());
    match env.state.as_deref() {
        Some("failed") => {
            ("failed", error.or_else(|| Some("The Data API could not be set up in this database.".to_owned())))
        }
        // The database may be ready: the address answers 503 all the same.
        _ if env.unplaced.is_some() => ("preparing", env.unplaced.as_deref().map(|r| unplaced_sentence(r, cloud))),
        Some("on") if env.serve_error.is_some() => ("failed", Some(serve_error_sentence(env.serve_error.as_deref()))),
        Some("on") if awaited => {
            ("preparing", Some("The database is ready; the Data API's service does not serve it yet.".to_owned()))
        }
        Some("on") => ("on", error),
        _ if env.asleep => ("preparing", Some("The database sleeps; it is set up when it wakes.".to_owned())),
        _ => ("preparing", None),
    }
}

/// What an environment says while no server runs the Data API's service (`reason`: the scheduler's).
/// In the cloud nobody who reads it can do anything about a server.
fn unplaced_sentence(reason: &str, cloud: bool) -> String {
    match reason {
        _ if cloud => "The Data API's service has no server yet; it starts by itself.",
        "agent_too_old" => {
            "The server's agent is older than the Data API needs; on the server, run: sudo sh install.sh upgrade"
        }
        "insufficient_memory" | "insufficient_cpu" => {
            "The server has no room for the Data API's service, which needs 64 MiB of memory; it starts when there is."
        }
        _ => "No server is ready to run the Data API's service; it starts when one is.",
    }
    .to_owned()
}

/// What an environment says while oxa-data cannot serve its database (`data_report::ERRORS`).
fn serve_error_sentence(code: Option<&str>) -> String {
    let what = match code {
        Some("schema_too_large") => {
            return "The exposed schemas hold more tables, columns and functions than the Data API can keep in memory \
                    (it has room for about 2,000 tables of 30 columns), so it answers 503. Expose fewer schemas, or move \
                    what the API does not need into a schema that is not exposed; it looks again every 30 seconds."
                .to_owned();
        }
        Some("embed_function_denied") => {
            "The API's roles can no longer run the function auth.data_api_embed_too_large()"
        }
        _ => "The function auth.data_api_embed_too_large() is missing",
    };
    format!(
        "{what} in this database, so the Data API answers 503. The platform sets it up again when the database \
         restarts or its agent is updated; do not drop it or revoke its grants."
    )
}

/// Where an environment's `createClient` points: the project's API host, a preview's below its
/// path. Null while the host is not served (the workspace's sign-in is off).
fn environment_url(state: &AppState, label: Option<&str>, env: &EnvironmentState) -> Option<String> {
    let origin = crate::enduser::api_url(&state.config, label?)?;
    Some(if env.kind == "preview" { format!("{origin}/preview/{}", env.name) } else { origin })
}

async fn view(state: &AppState, project: &ProjectRow, row: &DataApiRow) -> AppResult<DataApi> {
    let environments = repo::data_api::environments(&state.db, project.id).await?;
    let label = repo::data_api::api_label(&state.db, project.id).await?;
    // Without the service on this installation the agent's word is all there is.
    let service = state.config.databases.data_image.is_some();
    Ok(DataApi {
        project_id: project.id,
        enabled: row.enabled,
        enabled_at: row.enabled_at,
        enabled_by: row
            .enabled_by_type
            .as_deref()
            .map(|kind| Actor::from_columns(kind, row.enabled_by_id, row.enabled_by_name.clone().unwrap_or_default())),
        publishable_key: project.project_ref.clone(),
        schemas: row.schemas.clone(),
        auto_rls: row.auto_rls,
        server_bypasses_rls: row.server_bypasses_rls,
        max_rows: row.max_rows,
        anon_exact_count: row.anon_exact_count,
        anon_timeout_ms: row.anon_timeout_ms,
        user_timeout_ms: row.user_timeout_ms,
        server_timeout_ms: row.server_timeout_ms,
        environments: environments
            .iter()
            .map(|env| {
                let url = environment_url(state, label.as_deref(), env);
                // The service is given only what has an address: nothing else waits for it.
                let awaited = service && url.is_some() && !env.suspended && !env.held;
                let (env_state, state_reason) = environment_state(row.enabled, state.config.cloud(), awaited, env);
                DataApiEnvironment {
                    environment_id: env.environment_id,
                    name: env.name.clone(),
                    kind: env.kind.clone(),
                    database_id: env.database_id,
                    url,
                    state: env_state,
                    state_reason,
                }
            })
            .collect(),
    })
}

pub async fn get(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<DataApi> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::DataApiRead, project.id)?;
    let row = repo::data_api::get_or_default(&state.db, project.id).await?;
    view(state, &project, &row).await
}

#[derive(Debug, Default, Deserialize)]
pub struct ObjectsQuery {
    pub environment_id: Option<String>,
    /// Names with commas between them: these schemas and not the exposed ones.
    pub schemas: Option<String>,
}

/// What the Data API opens in one environment's database, read from its catalogue (in a schema that it
/// does not serve: what opening it would give), as `DataApiObjectList` JSON: the rows are passed on as
/// the text the database made, never parsed here.
pub async fn objects(state: &AppState, caller: &Caller, project_id: Uuid, query: ObjectsQuery) -> AppResult<String> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::DataApiRead, project.id)?;
    let (objects, _) = listed(state, project.id, &query, false).await?;
    Ok(objects.into_body())
}

/// The objects of one of the project's databases (`environment_id` of the query) in the exposed
/// schemas, or in those that the query names, and the project's setting.
async fn listed(
    state: &AppState,
    project_id: Uuid,
    query: &ObjectsQuery,
    advisor: bool,
) -> AppResult<(crate::db::data_api::Objects, DataApiRow)> {
    let environment_id = match query.environment_id.as_deref() {
        None | Some("") => return Err(AppError::field("environment_id", "required")),
        Some(raw) => raw.parse::<Uuid>().map_err(|_| AppError::field("environment_id", "invalid_format"))?,
    };
    let named = query.schemas.as_deref().map(|list| schema_list(list.split(','))).transpose();
    let named = named.map_err(AppError::validation)?;
    let environments = repo::data_api::environments(&state.db, project_id).await?;
    let env = environments.iter().find(|e| e.environment_id == environment_id).ok_or_else(AppError::not_found)?;
    let db_ref = env.db_ref.as_deref();
    let db_ref = db_ref.ok_or_else(|| AppError::database_not_ready("This environment has no database."))?;
    let setting = repo::data_api::get_or_default(&state.db, project_id).await?;
    let serving = setting.enabled && env.state.as_deref() == Some("on");
    let served = if serving { setting.schemas.as_slice() } else { &[] };
    let schemas = named.as_deref().unwrap_or(&setting.schemas);
    let objects = crate::db::data_api::objects(state, db_ref, schemas, served, advisor).await?;
    Ok((objects, setting))
}

/// Schemas that may be exposed, each once, or the field errors.
fn schema_list<'a>(names: impl Iterator<Item = &'a str>) -> Result<Vec<String>, Vec<FieldError>> {
    let mut errors = Vec::new();
    let mut list: Vec<String> = Vec::new();
    for (i, name) in names.enumerate() {
        if i == SCHEMAS_MAX {
            errors.push(FieldError::new("schemas", "too_many"));
            break;
        }
        if !exposable_schema(name) {
            errors.push(FieldError::new(format!("schemas[{i}]"), "not_allowed"));
        } else if list.iter().any(|n| n == name) {
            errors.push(FieldError::new(format!("schemas[{i}]"), "duplicate"));
        } else {
            list.push(name.to_owned());
        }
    }
    if list.is_empty() && errors.is_empty() {
        errors.push(FieldError::new("schemas", "required"));
    }
    if errors.is_empty() { Ok(list) } else { Err(errors) }
}

#[derive(Debug, Serialize, PartialEq)]
pub struct DataApiAdvice {
    pub rule: &'static str,
    pub level: &'static str,
    pub schema: String,
    pub object: String,
    pub policy: Option<String>,
    pub column: Option<String>,
    pub fix: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DataApiAdviceList {
    pub data: Vec<DataApiAdvice>,
}

const ADVICE_MAX: usize = 500;

/// Findings about the policies, views and functions of one environment (docs/data-api.md
/// section 6), errors first.
pub async fn advice(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    query: ObjectsQuery,
) -> AppResult<DataApiAdviceList> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::DataApiRead, project.id)?;
    let (found, setting) = listed(state, project.id, &query, true).await?;
    // Parsed one row at a time: at most one object's text beside the findings.
    let mut objects = Vec::new();
    let mut data = Vec::new();
    for row in &found.rows {
        objects.clear();
        objects.push(serde_json::from_str(row).map_err(|_| AppError::internal("data api: an object row is not JSON"))?);
        data.extend(advise(&objects, setting.server_bypasses_rls == Some(true)));
    }
    sort_advice(&mut data);
    Ok(DataApiAdviceList { data })
}

/// `"name"`, with inner quotes doubled.
fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Calls of the helpers that a policy runs for every row: those not inside `(SELECT …)`.
fn calls_per_row(expr: &str) -> bool {
    ["auth.uid()", "auth.jwt()", "auth.role()", "auth.email()"]
        .iter()
        .any(|call| expr.matches(call).count() > expr.matches(&format!("SELECT {call}")).count())
}

/// The advisor's rules over the catalogue rows of [`crate::db::data_api::objects`].
pub fn advise(objects: &[serde_json::Value], server_bypasses_rls: bool) -> Vec<DataApiAdvice> {
    let text = |v: &serde_json::Value, key: &str| v[key].as_str().map(str::to_owned);
    let mut out = Vec::new();
    for o in objects {
        let schema = text(o, "schema").unwrap_or_default();
        let name = text(o, "name").unwrap_or_default();
        let kind = o["kind"].as_str().unwrap_or_default();
        let qualified = format!("{}.{}", ident(&schema), ident(&name));
        let object = match o["signature"].as_str() {
            Some(signature) if kind == "function" => format!("{name}({signature})"),
            _ => name.clone(),
        };
        let mut push = |rule: &'static str, level: &'static str, policy: Option<String>, fix: Option<String>| {
            out.push(DataApiAdvice {
                rule,
                level,
                schema: schema.clone(),
                object: object.clone(),
                policy,
                column: None,
                fix,
            });
        };
        let open = o["state"] != "closed";
        let fix = |reason: &str| match reason {
            "rls_off" => Some(format!("ALTER TABLE {qualified} ENABLE ROW LEVEL SECURITY;")),
            "not_security_invoker" => Some(format!("ALTER VIEW {qualified} SET (security_invoker = true);")),
            // `pg_catalog` comes first anyway, only the owner creates in the function's own
            // schema, and `pg_temp` last closes the temporary-table trick; the body's unqualified
            // names keep working.
            "search_path_not_fixed" => Some(format!(
                "ALTER FUNCTION {qualified}({}) SET search_path = {}, pg_temp;",
                o["signature"].as_str().unwrap_or_default(),
                ident(&schema)
            )),
            // No row level security there: the grant goes.
            "kind_not_supported" => Some(format!("REVOKE ALL ON {qualified} FROM anon, authenticated, PUBLIC;")),
            _ => None,
        };
        match (o["reason"].as_str(), kind) {
            // Somebody can read or write now what section 2 keeps closed.
            (
                Some(reason @ ("rls_off" | "not_security_invoker" | "search_path_not_fixed" | "kind_not_supported")),
                _,
            ) if open => push("open_against_rules", "error", None, fix(reason)),
            (Some("rls_off"), _) => {
                let rule = if o["_partition"] == true { "partition_without_rls" } else { "table_without_rls" };
                push(rule, "info", None, fix("rls_off"));
            }
            (Some("not_security_invoker"), _) => push("view_skips_rls", "info", None, fix("not_security_invoker")),
            _ => {}
        }
        if kind == "function" && open && o["_definer"] == true {
            push("function_skips_rls", "warning", None, None);
        }
        let policies = o["policies"].as_array().cloned().unwrap_or_default();
        if o["rls"] == true && !server_bypasses_rls {
            let for_server = policies.iter().any(|p| {
                p["permissive"] == true
                    && p["roles"].as_array().is_some_and(|r| r.iter().any(|r| r == "app" || r == "public"))
            });
            if !for_server {
                push(
                    "no_policy_for_server",
                    "warning",
                    None,
                    Some(format!(
                        "CREATE POLICY app_server ON {qualified} AS PERMISSIVE FOR ALL TO app USING (true) WITH CHECK (true);"
                    )),
                );
            }
        }
        for p in &policies {
            let policy = text(p, "name");
            let using = text(p, "using").unwrap_or_default();
            let check = text(p, "check").unwrap_or_default();
            let roles: Vec<&str> =
                p["roles"].as_array().map(|r| r.iter().filter_map(|r| r.as_str()).collect()).unwrap_or_default();
            let visitors = roles.iter().any(|r| matches!(*r, "anon" | "authenticated" | "public"));
            // The claim as a key (`-> 'user_metadata'`, `#>> '{user_metadata,…}'`), not a column of
            // that name.
            let metadata = |e: &str| e.contains("'user_metadata'") || e.contains("{user_metadata");
            if metadata(&using) || metadata(&check) {
                push("policy_reads_user_metadata", "error", policy.clone(), None);
            }
            let command = p["command"].as_str().unwrap_or_default();
            let always = |e: &str| e.trim() == "true";
            if visitors && p["permissive"] == true {
                match command {
                    "update" | "delete" | "all" if always(&using) => {
                        push("policy_always_true", "error", policy.clone(), None)
                    }
                    "insert" if always(&check) => push("policy_always_true", "warning", policy.clone(), None),
                    // Rows it may reach get any values, an owner too. Without `WITH CHECK` it
                    // uses `USING`.
                    "update" | "all" if always(&check) => push("policy_always_true", "warning", policy.clone(), None),
                    _ => {}
                }
            }
            if calls_per_row(&using) || calls_per_row(&check) {
                push("policy_calls_auth_per_row", "warning", policy.clone(), None);
            }
            if roles == ["public"] {
                push("policy_without_role", "info", policy.clone(), None);
            }
        }
    }
    sort_advice(&mut out);
    out
}

/// Errors first, then by schema, object and rule; at most [`ADVICE_MAX`].
fn sort_advice(out: &mut Vec<DataApiAdvice>) {
    let rank = |level: &str| match level {
        "error" => 0,
        "warning" => 1,
        _ => 2,
    };
    out.sort_by(|a, b| {
        (rank(a.level), &a.schema, &a.object, a.rule).cmp(&(rank(b.level), &b.schema, &b.object, b.rule))
    });
    out.truncate(ADVICE_MAX);
}

/// The request applied to the setting, or the field errors.
fn apply(before: &DataApiRow, req: &DataApiUpdate) -> Result<DataApiRow, Vec<FieldError>> {
    let mut errors = Vec::new();
    let mut after = before.clone();
    if req.is_empty() {
        errors.push(FieldError::new("enabled", "required"));
    }
    if let Some(enabled) = req.enabled {
        after.enabled = enabled;
    }
    if let Some(schemas) = &req.schemas {
        match schema_list(schemas.iter().map(String::as_str)) {
            Ok(list) => after.schemas = list,
            Err(bad) => errors.extend(bad),
        }
    }
    if let Some(auto_rls) = req.auto_rls {
        after.auto_rls = auto_rls;
    }
    if let Some(bypass) = req.server_bypasses_rls {
        after.server_bypasses_rls = Some(bypass);
    }
    if let Some(max_rows) = req.max_rows {
        match i32::try_from(max_rows) {
            Ok(n) if (1..=10_000).contains(&n) => after.max_rows = n,
            _ => errors.push(FieldError::new("max_rows", "out_of_range")),
        }
    }
    if let Some(count) = req.anon_exact_count {
        after.anon_exact_count = count;
    }
    for (field, asked, limit) in [
        ("anon_timeout_ms", req.anon_timeout_ms, &mut after.anon_timeout_ms),
        ("user_timeout_ms", req.user_timeout_ms, &mut after.user_timeout_ms),
        ("server_timeout_ms", req.server_timeout_ms, &mut after.server_timeout_ms),
    ] {
        match asked.map(i32::try_from) {
            None => {}
            Some(Ok(ms)) if TIMEOUT_MS.contains(&ms) => *limit = ms,
            Some(_) => errors.push(FieldError::new(field, "out_of_range")),
        }
    }
    if errors.is_empty() { Ok(after) } else { Err(errors) }
}

/// What opens data and so needs a recent sign-in (openapi.yaml): switching on, a schema exposed
/// that was not, the app's server bypassing RLS. Everything that closes does not: switching off
/// has to be quick in an emergency.
fn opens(before: &DataApiRow, after: &DataApiRow) -> bool {
    (after.enabled && !before.enabled)
        || (after.enabled && after.schemas.iter().any(|s| !before.schemas.contains(s)))
        || (after.server_bypasses_rls == Some(true) && before.server_bypasses_rls != Some(true))
}

/// The first switch-on without `server_bypasses_rls`: production's tables decide.
fn first_switch_on(before: &DataApiRow, req: &DataApiUpdate) -> bool {
    req.enabled == Some(true)
        && !before.enabled
        && before.server_bypasses_rls.is_none()
        && req.server_bypasses_rls.is_none()
}

/// Production's tables with RLS: `None` when production's database cannot be read; 0 without a
/// database.
async fn production_rls_tables(state: &AppState, project_id: Uuid) -> AppResult<Option<i64>> {
    let environments = repo::data_api::environments(&state.db, project_id).await?;
    let Some(production) = environments.iter().find(|e| e.kind == "production") else {
        return Ok(Some(0));
    };
    let Some(db_ref) = production.db_ref.as_deref() else {
        return Ok(Some(0));
    };
    match crate::db::data_api::rls_tables(state, db_ref).await {
        Ok(n) => Ok(Some(n)),
        Err(err) => {
            tracing::info!(%project_id, error = %err, "data api: production's tables could not be read");
            Ok(None)
        }
    }
}

pub async fn patch(state: &AppState, caller: &Caller, project_id: Uuid, req: DataApiUpdate) -> AppResult<DataApi> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::DataApiWrite, project.id)?;
    let audit = AuditCtx::from_caller(caller);
    // The sign-in check and production's answer are read outside the transaction (a second pool
    // connection under the lock would be one too many). Valid only for the setting they were read
    // for: when it changed meanwhile, start over once.
    let mut recent_checked = false;
    let mut attempt = 0;
    let (mut tx, before, mut after, rls_tables) = loop {
        attempt += 1;
        let current = repo::data_api::get_or_default(&state.db, project.id).await?;
        let planned = apply(&current, &req).map_err(AppError::validation)?;
        if opens(&current, &planned) && !recent_checked {
            caller.recent(state).await?;
            recent_checked = true;
        }
        // Read before the lock: it may take seconds.
        let rls_tables =
            if first_switch_on(&current, &req) { production_rls_tables(state, project.id).await? } else { None };
        let mut tx = state.db.begin().await?;
        repo::projects::lock(&mut tx, project.id).await?.ok_or_else(AppError::not_found)?;
        let before = repo::data_api::get_or_default(&mut *tx, project.id).await?;
        if before == current {
            break (tx, before, planned, rls_tables);
        }
        drop(tx);
        if attempt >= 2 {
            return Err(AppError::overloaded());
        }
    };
    let opening = opens(&before, &after);
    if after.enabled && !before.enabled && state.config.fleet.data_addr.is_none() {
        // `oxa-data` would have no control plane to ask (switching off stays possible).
        return Err(AppError::conflict(
            ErrorCode::DataApiNotReady,
            "This installation has no data listener (DATA_ADDR); the Data API cannot be switched on.",
        ));
    }
    if after.enabled && after.server_bypasses_rls.is_none() {
        // Only production's own answer, read for this very switch-on, decides it without the caller.
        match rls_tables {
            Some(0) => after.server_bypasses_rls = Some(true),
            _ => return Err(AppError::validation(vec![FieldError::new("server_bypasses_rls", "required")])),
        }
    }
    if opening || (after.enabled && after.auto_rls != before.auto_rls) {
        let versions = repo::data_api::node_versions(&mut *tx, project.id).await?;
        if let Some((hostname, _)) = versions
            .iter()
            .find(|(_, version)| !crate::fleet::agent_knows(version.as_deref(), crate::fleet::DATA_API_SINCE))
        {
            return Err(AppError::conflict(
                ErrorCode::DataApiNotReady,
                format!("The server {hostname} needs an agent update before the Data API can change there."),
            ));
        }
    }
    let turning_on = after.enabled && !before.enabled;
    if turning_on {
        let actor = caller.actor();
        after.enabled_at = Some(OffsetDateTime::now_utc());
        after.enabled_by_type = Some(actor.kind.as_str().to_owned());
        after.enabled_by_id = actor.id;
        after.enabled_by_name = Some(actor.name);
    } else if !after.enabled {
        after.enabled_at = None;
        after.enabled_by_type = None;
        after.enabled_by_id = None;
        after.enabled_by_name = None;
    }
    if after == before {
        // Nothing changes: no row, no event, no spec.
        drop(tx);
        return view(state, &project, &after).await;
    }
    repo::data_api::put(&mut tx, &after).await?;
    if after.enabled != before.enabled {
        // Every replica reads again which projects have it on (their revocations), at the commit.
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(crate::service::data_revocations::PROJECTS_CHANNEL)
            .bind(project.id.to_string())
            .execute(&mut *tx)
            .await?;
    }

    // What the databases' specs carry: the switch, schemas, auto-RLS, the logins, `bypass_rls`.
    let respec = after.enabled != before.enabled
        || after.schemas != before.schemas
        || after.auto_rls != before.auto_rls
        || after.server_bypasses_rls != before.server_bypasses_rls;
    let mut bumped = Vec::new();
    if respec {
        for database_id in repo::data_api::project_databases(&mut *tx, project.id).await? {
            if repo::databases::lock_one(&mut tx, database_id).await?.is_none() {
                continue;
            }
            if turning_on {
                // `authenticator`'s password is new at every switch-on (docs/data-api.md section 3).
                repo::data_api::delete_logins(&mut tx, database_id).await?;
            }
            bumped.extend(crate::db::controller::respec(&mut tx, state, database_id).await?);
        }
    }

    let action = match (before.enabled, after.enabled) {
        (false, true) => "data_api.enabled",
        (true, false) => "data_api.disabled",
        _ => "data_api.updated",
    };
    let mut changed = Vec::new();
    for (name, differs) in [
        ("enabled", after.enabled != before.enabled),
        ("schemas", after.schemas != before.schemas),
        ("auto_rls", after.auto_rls != before.auto_rls),
        ("server_bypasses_rls", after.server_bypasses_rls != before.server_bypasses_rls),
        ("max_rows", after.max_rows != before.max_rows),
        ("anon_exact_count", after.anon_exact_count != before.anon_exact_count),
        ("anon_timeout_ms", after.anon_timeout_ms != before.anon_timeout_ms),
        ("user_timeout_ms", after.user_timeout_ms != before.user_timeout_ms),
        ("server_timeout_ms", after.server_timeout_ms != before.server_timeout_ms),
    ] {
        if differs {
            changed.push(name);
        }
    }
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), action)
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({
                "changed": changed,
                "enabled": after.enabled,
                "schemas": after.schemas,
                "auto_rls": after.auto_rls,
                "server_bypasses_rls": after.server_bypasses_rls,
                "max_rows": after.max_rows,
                "anon_exact_count": after.anon_exact_count,
                "anon_timeout_ms": after.anon_timeout_ms,
                "user_timeout_ms": after.user_timeout_ms,
                "server_timeout_ms": after.server_timeout_ms,
            })),
    )
    .await?;
    // The DB routers get the two logins with the switch-on and lose them with the switch-off.
    let routes_changed = after.enabled != before.enabled;
    Effects { bumped, routes_changed, ..Effects::default() }.commit(state, tx).await?;
    crate::service::data_revocations::switched(state, turning_on).await;
    // The `data` instances: created with the first project, kept 10 minutes after the last.
    crate::service::data_workload::maintenance(state).await;
    view(state, &project, &after).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> DataApiRow {
        DataApiRow::defaults(Uuid::nil())
    }

    #[test]
    fn schema_names_as_the_agent_takes_them() {
        for ok in ["public", "api", "_v2", "shop_1"] {
            assert!(exposable_schema(ok), "{ok}");
        }
        for bad in ["", "Public", "1api", "pg_temp", "auth", "_platform", "information_schema", "a-b", "a b"] {
            assert!(!exposable_schema(bad), "{bad}");
        }
    }

    #[test]
    fn what_opens_needs_a_recent_sign_in() {
        let off = row();
        let on = DataApiRow { enabled: true, server_bypasses_rls: Some(false), ..row() };
        assert!(opens(&off, &on));
        assert!(!opens(&on, &off), "switching off is quick");
        let more = DataApiRow { schemas: vec!["public".into(), "api".into()], ..on.clone() };
        assert!(opens(&on, &more));
        assert!(!opens(&more, &on), "a schema taken out closes");
        let bypass = DataApiRow { server_bypasses_rls: Some(true), ..on.clone() };
        assert!(opens(&on, &bypass));
        assert!(!opens(&bypass, &on));
    }

    #[test]
    fn updates_are_checked() {
        let base = row();
        assert!(apply(&base, &DataApiUpdate::default()).is_err(), "an empty body");
        let bad = DataApiUpdate {
            schemas: Some(vec!["public".into(), "public".into(), "pg_catalog".into()]),
            max_rows: Some(0),
            ..DataApiUpdate::default()
        };
        let errors = apply(&base, &bad).unwrap_err();
        let fields: Vec<&str> = errors.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(fields, ["schemas[1]", "schemas[2]", "max_rows"]);
        let codes = |names: &[&str]| -> Vec<&'static str> {
            schema_list(names.iter().copied()).unwrap_err().iter().map(|e| e.code).collect()
        };
        assert_eq!((codes(&[]), codes(&[""])), (vec!["required"], vec!["not_allowed"]));
        assert_eq!(codes(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]), ["too_many"]);
        assert_eq!(schema_list("public,api".split(',')).unwrap(), ["public", "api"]);
        let good = DataApiUpdate { enabled: Some(true), max_rows: Some(50), ..DataApiUpdate::default() };
        let after = apply(&base, &good).unwrap();
        assert!(after.enabled && after.max_rows == 50 && after.schemas == ["public"]);
        assert!(first_switch_on(&base, &good));
        let decided = DataApiUpdate { server_bypasses_rls: Some(false), ..good };
        assert!(!first_switch_on(&base, &decided));
        let limits = |anon, user, server| DataApiUpdate {
            anon_timeout_ms: Some(anon),
            user_timeout_ms: Some(user),
            server_timeout_ms: Some(server),
            ..DataApiUpdate::default()
        };
        let after = apply(&base, &limits(1000, 20_000, 60_000)).unwrap();
        assert_eq!((after.anon_timeout_ms, after.user_timeout_ms, after.server_timeout_ms), (1000, 20_000, 60_000));
        let errors = apply(&base, &limits(999, 60_001, i64::MAX)).unwrap_err();
        let fields: Vec<&str> = errors.iter().map(|e| e.field.as_str()).collect();
        assert_eq!(fields, ["anon_timeout_ms", "user_timeout_ms", "server_timeout_ms"]);
    }

    #[test]
    fn the_advisor_names_what_it_should() {
        let objects = vec![
            json!({ "schema": "public", "name": "open", "kind": "table", "signature": null, "reason": "rls_off",
                    "rls": false, "policies": [], "_partition": false, "_definer": false }),
            json!({ "schema": "public", "name": "part_1", "kind": "table", "signature": null, "reason": "rls_off",
                    "rls": false, "policies": [], "_partition": true, "_definer": false }),
            json!({ "schema": "public", "name": "v", "kind": "view", "signature": null, "reason": "not_security_invoker",
                    "rls": null, "policies": [], "_partition": false, "_definer": false }),
            json!({ "schema": "public", "name": "f", "kind": "function", "signature": "uuid", "reason": null,
                    "rls": null, "policies": [], "_partition": false, "_definer": true }),
            json!({ "schema": "public", "name": "notes", "kind": "table", "signature": null, "reason": null, "rls": true,
                    "_partition": false, "_definer": false, "policies": [
                { "name": "wide", "command": "update", "permissive": true, "roles": ["authenticated"], "using": "true", "check": null },
                { "name": "meta", "command": "select", "permissive": true, "roles": ["authenticated"],
                  "using": "((auth.jwt() -> 'user_metadata'::text) ->> 'role'::text) = 'admin'::text", "check": null },
                { "name": "own", "command": "select", "permissive": true, "roles": ["public"],
                  "using": "(owner = auth.uid())", "check": null },
                { "name": "fast", "command": "select", "permissive": true, "roles": ["authenticated"],
                  "using": "(owner = ( SELECT auth.uid() AS uid))", "check": null },
                { "name": "add", "command": "insert", "permissive": true, "roles": ["anon"], "using": null, "check": "true" },
                { "name": "read", "command": "select", "permissive": true, "roles": ["anon"], "using": "true", "check": null },
                { "name": "give", "command": "update", "permissive": true, "roles": ["authenticated"],
                  "using": "(owner = ( SELECT auth.uid() AS uid))", "check": "true" },
                { "name": "column", "command": "select", "permissive": true, "roles": ["authenticated"],
                  "using": "(user_metadata IS NULL)", "check": null },
            ] }),
        ];
        let objects: Vec<serde_json::Value> = objects
            .into_iter()
            .map(|mut o| {
                if o.get("state").is_none() {
                    o["state"] = json!(if o["reason"].is_null() { "open" } else { "closed" });
                }
                o
            })
            .collect();
        let found = advise(&objects, true);
        let names: Vec<(&str, &str, Option<&str>)> =
            found.iter().map(|a| (a.rule, a.object.as_str(), a.policy.as_deref())).collect();
        assert_eq!(
            names,
            [
                ("policy_always_true", "notes", Some("wide")),
                ("policy_reads_user_metadata", "notes", Some("meta")),
                ("function_skips_rls", "f(uuid)", None),
                ("policy_always_true", "notes", Some("add")),
                ("policy_always_true", "notes", Some("give")),
                ("policy_calls_auth_per_row", "notes", Some("meta")),
                ("policy_calls_auth_per_row", "notes", Some("own")),
                ("policy_without_role", "notes", Some("own")),
                ("table_without_rls", "open", None),
                ("partition_without_rls", "part_1", None),
                ("view_skips_rls", "v", None),
            ],
            "{found:#?}"
        );
        assert_eq!(found[8].fix.as_deref(), Some(r#"ALTER TABLE "public"."open" ENABLE ROW LEVEL SECURITY;"#));
        // The app's server obeys RLS: a table without a policy for it is named. "own" is for PUBLIC.
        assert!(!advise(&objects, false).iter().any(|a| a.rule == "no_policy_for_server"));
        // Open against the rules: an error with the fix, before everything else.
        let against = vec![
            json!({ "schema": "public", "name": "t", "kind": "table", "signature": null, "state": "open",
                    "reason": "rls_off", "rls": false, "policies": [], "_partition": false, "_definer": false }),
            json!({ "schema": "public", "name": "m", "kind": "materialized_view", "signature": null, "state": "open",
                    "reason": "kind_not_supported", "rls": null, "policies": [], "_partition": false, "_definer": false }),
            json!({ "schema": "public", "name": "g", "kind": "function", "signature": "integer", "state": "open",
                    "reason": "search_path_not_fixed", "rls": null, "policies": [], "_partition": false, "_definer": true }),
            json!({ "schema": "public", "name": "shut", "kind": "materialized_view", "signature": null, "state": "closed",
                    "reason": "kind_not_supported", "rls": null, "policies": [], "_partition": false, "_definer": false }),
        ];
        let found = advise(&against, true);
        let named: Vec<(&str, &str, &str, Option<&str>)> =
            found.iter().map(|a| (a.rule, a.level, a.object.as_str(), a.fix.as_deref())).collect();
        assert_eq!(
            named,
            [
                (
                    "open_against_rules",
                    "error",
                    "g(integer)",
                    Some(r#"ALTER FUNCTION "public"."g"(integer) SET search_path = "public", pg_temp;"#)
                ),
                (
                    "open_against_rules",
                    "error",
                    "m",
                    Some(r#"REVOKE ALL ON "public"."m" FROM anon, authenticated, PUBLIC;"#)
                ),
                ("open_against_rules", "error", "t", Some(r#"ALTER TABLE "public"."t" ENABLE ROW LEVEL SECURITY;"#)),
                ("function_skips_rls", "warning", "g(integer)", None),
            ],
            "{found:#?}"
        );
        let only_visitors = vec![
            json!({ "schema": "public", "name": "t", "kind": "table", "reason": null, "rls": true,
            "policies": [{ "name": "p", "command": "select", "permissive": true, "roles": ["authenticated"], "using": "true", "check": null }] }),
        ];
        let found = advise(&only_visitors, false);
        assert_eq!(found.iter().map(|a| a.rule).collect::<Vec<_>>(), ["no_policy_for_server"]);
    }

    #[test]
    fn environment_states() {
        let env = |db: bool, state: Option<&str>| EnvironmentState {
            environment_id: Uuid::nil(),
            name: "production".into(),
            kind: "production".into(),
            database_id: db.then(Uuid::nil),
            db_ref: None,
            state: state.map(str::to_owned),
            error: None,
            asleep: false,
            serve_error: None,
            unplaced: None,
            suspended: false,
            held: true,
        };
        let environment_state =
            |enabled: bool, env: &EnvironmentState| super::environment_state(enabled, false, false, env);
        assert_eq!(environment_state(true, &env(false, None)).0, "no_database");
        assert_eq!(environment_state(false, &env(true, Some("on"))).0, "off");
        assert_eq!(environment_state(true, &env(true, None)).0, "preparing");
        assert_eq!(environment_state(true, &env(true, Some("off"))).0, "preparing");
        assert_eq!(environment_state(true, &env(true, Some("on"))).0, "on");
        let (state, reason) = environment_state(true, &env(true, Some("failed")));
        assert_eq!(state, "failed");
        assert!(reason.is_some());
        // The API serves as before while its last change waits: the sentence says why.
        let behind = EnvironmentState { error: Some("A grant is in the way.".into()), ..env(true, Some("on")) };
        assert_eq!(environment_state(true, &behind), ("on", Some("A grant is in the way.".to_owned())));
        let asleep = EnvironmentState { asleep: true, ..env(true, None) };
        assert_eq!(environment_state(true, &asleep).0, "preparing");
        assert!(environment_state(true, &asleep).1.unwrap().contains("sleeps"));
        assert_eq!(environment_state(false, &asleep), ("off", None));
        // On, and oxa-data cannot serve it: failed, with what to do.
        let unset = EnvironmentState { serve_error: Some("embed_function_missing".into()), ..env(true, Some("on")) };
        let (state, reason) = environment_state(true, &unset);
        assert_eq!(state, "failed");
        assert!(reason.unwrap().contains("is missing"));
        assert_eq!(environment_state(false, &unset), ("off", None));
        let large = EnvironmentState { serve_error: Some("schema_too_large".into()), ..env(true, Some("on")) };
        let (state, reason) = environment_state(true, &large);
        assert_eq!(state, "failed");
        assert!(reason.unwrap().contains("Expose fewer schemas"));
        // The database is ready and no server runs the service: not on, with what to do about it.
        let unplaced = |reason: &str| EnvironmentState { unplaced: Some(reason.into()), ..env(true, Some("on")) };
        let (state, reason) = environment_state(true, &unplaced("agent_too_old"));
        assert_eq!(state, "preparing");
        assert!(reason.unwrap().ends_with("run: sudo sh install.sh upgrade"));
        let (state, reason) = environment_state(true, &unplaced("insufficient_memory"));
        assert_eq!(state, "preparing");
        assert!(reason.unwrap().contains("64 MiB"));
        assert_eq!(environment_state(true, &unplaced("no_ready_nodes")).0, "preparing");
        // A cloud customer has no server to update.
        let (state, reason) = super::environment_state(true, true, true, &unplaced("agent_too_old"));
        assert_eq!(state, "preparing");
        assert!(!reason.unwrap().contains("sudo"));
        assert_eq!(environment_state(false, &unplaced("agent_too_old")), ("off", None));
        let failed = EnvironmentState { unplaced: Some("agent_too_old".into()), ..env(true, Some("failed")) };
        assert_eq!(environment_state(true, &failed).0, "failed", "the database's own trouble comes first");
        // The database is ready and no running instance of the service has it: not on.
        let awaited = |enabled: bool, env: &EnvironmentState| super::environment_state(enabled, false, true, env);
        let (state, reason) = awaited(true, &env(true, Some("on")));
        assert_eq!(state, "preparing");
        assert!(reason.unwrap().contains("does not serve it yet"));
        assert_eq!(awaited(false, &env(true, Some("on"))), ("off", None));
        assert_eq!(awaited(true, &env(true, Some("off"))), ("preparing", None), "the database is not ready either");
        assert_eq!(awaited(true, &asleep).1, environment_state(true, &asleep).1);
        assert_eq!(awaited(true, &env(true, Some("failed"))).0, "failed");
    }
}
