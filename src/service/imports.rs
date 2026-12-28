//! Imports from Biome, Supabase and Vercel (migration.md): the API side. Starting an
//! import validates the sources, reads Vercel while the token is in the
//! request (it is never stored), creates the preview environment, its
//! database and the `web` service, and queues the job ([`crate::imports`]).
//! The cutover is always held for a `migration.cutover` approval.

use serde::{Deserialize, Serialize};
use serde_json::value::{RawValue, to_raw_value};
use serde_json::{Value, json};
use sqlx::PgConnection;
use sqlx::types::Json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::config::{self, ServiceConfig};
use crate::crypto::{Aad, random_array};
use crate::domain::{Actor, ApprovalAction, EnvironmentKind, ServiceKind, ServiceMaker};
use crate::error::{AppError, AppResult, ErrorCode, unique_violation};
use crate::imports::access::Api;
use crate::imports::report::{CutoverReport, DomainReport, Looks, Report, VariableReport, VercelReport, clip};
use crate::imports::source::{Sealed, Source};
use crate::imports::vercel::{self, Fetched, Target};
use crate::imports::{JobError, job};
use crate::models::Approval;
use crate::outbound::{self, FetchError};
use crate::policy::{Access, Action};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource, environments::EnvironmentRef, imports::ImportRow};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::state::AppState;
use crate::validation::{Page, PageRequest, VARIABLE_VALUE_MAX_BYTES, Validator, id_cursor, is_variable_key};

/// Days an import waits for its cutover after `ready`.
const EXPIRES_DAYS: i64 = 7;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupabaseRequest {
    pub database_url: Option<String>,
    pub ca_certificate: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VercelRequest {
    pub token: Option<String>,
    pub project: Option<String>,
    pub team_id: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BiomeRequest {
    pub database_url: Option<String>,
    pub ca_certificate: Option<String>,
    pub app: Option<String>,
    pub ledger: Option<String>,
}

/// Deliberately no `Debug`: it holds the secrets.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    pub biome: Option<BiomeRequest>,
    pub supabase: Option<SupabaseRequest>,
    pub vercel: Option<VercelRequest>,
    pub request_cutover: Option<bool>,
}

/// The optional body of a cutover.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutoverRequest {
    /// Whether the users' sessions come along; they do when nothing is said.
    pub sessions: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct ImportError {
    pub code: String,
    pub message: String,
}

/// `Import` of the contract.
#[derive(Debug, Serialize)]
pub struct Import {
    pub id: Uuid,
    pub project_id: Uuid,
    pub preview_environment_id: Option<Uuid>,
    pub sources: Vec<String>,
    pub state: String,
    pub request_cutover: bool,
    pub approval_id: Option<Uuid>,
    pub error: Option<ImportError>,
    pub report: Box<RawValue>,
    pub created_by: Actor,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

/// Changes the report of an import that has the key `key` somewhere. It is text, and may be long: it is parsed for
/// nothing else.
fn change_report(row: &mut ImportRow, key: &str, change: impl FnOnce(&mut Value)) {
    if !row.report.get().contains(key) {
        return;
    }
    // One that cannot be read shows nothing: `change` may be there to keep something back.
    let mut report = serde_json::from_str(row.report.get()).unwrap_or(Value::Null);
    change(&mut report);
    row.report.0 = to_raw_value(&report).unwrap_or_default();
}

/// `users`: the reader may read the project's users.
fn view(mut row: ImportRow, users: bool) -> Import {
    change_report(&mut row, "\"taken_addresses\"", |report| show_taken(report, users));
    let expires_at = match row.state.as_str() {
        "ready" | "awaiting_approval" => row.ready_at.map(|t| t + time::Duration::days(EXPIRES_DAYS)),
        _ => None,
    };
    let error = match (&row.error_code, &row.error_message) {
        (Some(code), message) => Some(ImportError { code: code.clone(), message: message.clone().unwrap_or_default() }),
        _ => None,
    };
    Import {
        id: row.id,
        project_id: row.project_id,
        preview_environment_id: row.preview_environment_id,
        created_by: row.created_by(),
        sources: row.sources,
        state: row.state,
        request_cutover: row.request_cutover,
        approval_id: row.approval_id,
        error,
        report: row.report.0,
        created_at: row.created_at,
        updated_at: row.updated_at,
        finished_at: row.finished_at,
        expires_at,
    }
}

/// The addresses for which users of the source do not come belong to users of the project: who may read those gets
/// them, in the check `users` too, and nobody else.
fn show_taken(report: &mut Value, users: bool) {
    let Some(auth) = report.get_mut("auth").and_then(Value::as_object_mut) else { return };
    let Some(Value::Array(taken)) = auth.get("taken_addresses").cloned() else { return };
    if !users {
        auth.remove("taken_addresses");
        return;
    }
    let all = auth.get("address_taken").and_then(Value::as_u64).unwrap_or(0);
    let names: Vec<&str> = taken.iter().filter_map(Value::as_str).collect();
    let more = all.saturating_sub(names.len() as u64);
    let more = if more > 0 { format!(" and {more} more") } else { String::new() };
    let checks = report.pointer_mut("/verification/checks").and_then(Value::as_array_mut);
    for check in checks.into_iter().flatten().filter(|check| check["name"] == "users") {
        let detail = format!("{} Taken already: {}{more}.", check["detail"].as_str().unwrap_or(""), names.join(", "));
        check["detail"] = Value::String(detail);
    }
}

/// Says in the reports of `rows` how it stands with the looks at their sources after the cutover. The looks that ended
/// are in the report itself.
async fn show_follows(state: &AppState, rows: &mut [ImportRow]) -> AppResult<()> {
    let done: Vec<Uuid> = rows.iter().filter(|row| row.state == "completed").map(|row| row.id).collect();
    if done.is_empty() {
        return Ok(());
    }
    for follow in repo::imports::follows(&state.db, &done).await? {
        let Some(row) = rows.iter_mut().find(|row| row.id == follow.import_id) else { continue };
        change_report(row, "\"cutover\"", |report| {
            if let Some(sessions) = report.pointer_mut("/cutover/sessions").and_then(Value::as_object_mut) {
                sessions.insert("looks".to_owned(), json!(Looks::new(&follow, None)));
            }
        });
    }
    Ok(())
}

fn in_progress() -> AppError {
    AppError::conflict(ErrorCode::ImportInProgress, "This project already has an open import.")
}

fn not_ready() -> AppError {
    AppError::conflict(ErrorCode::ImportNotReady, "Only a ready import can be cut over.")
}

/// `import-` and six random `[a-z0-9]`.
fn preview_name() -> AppResult<String> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let bytes = random_array::<6>()?;
    Ok(format!(
        "import-{}",
        bytes.iter().map(|b| ALPHABET[usize::from(*b) % ALPHABET.len()] as char).collect::<String>()
    ))
}

struct Parsed {
    /// The one sealed source: Supabase or Biome, and which.
    supabase: Option<(Source, Sealed)>,
    biome: bool,
    vercel: Option<Target>,
    request_cutover: bool,
}

fn parse(req: ImportRequest) -> AppResult<Parsed> {
    let mut v = Validator::new();
    if req.supabase.is_none() && req.vercel.is_none() && req.biome.is_none() {
        v.error("supabase", "required");
    }
    if req.supabase.is_some() && req.biome.is_some() {
        v.error("biome", "conflicts");
    }
    let biome = req.biome.and_then(|b| {
        let app = match b.app {
            Some(a) if crate::imports::biome::valid_app(&a) => Some(a),
            Some(_) => {
                v.error("biome.app", "invalid_format");
                None
            }
            None => {
                v.error("biome.app", "required");
                None
            }
        };
        let ledger = b.ledger.unwrap_or_else(|| "saldo".to_owned());
        if !crate::service::ledgers::is_ledger_name(&ledger) {
            v.error("biome.ledger", "invalid_format");
        }
        let Some(url) = b.database_url else {
            v.error("biome.database_url", "required");
            return None;
        };
        let ca = b.ca_certificate.filter(|c| !c.trim().is_empty());
        match Source::parse(&url, ca.as_deref()) {
            Ok(source) => Some((
                source,
                Sealed { database_url: url, ca_certificate: ca, biome_app: Some(app?), biome_ledger: Some(ledger) },
            )),
            Err((field, code)) => {
                v.error(&format!("biome.{field}"), code);
                None
            }
        }
    });
    let supabase = req.supabase.and_then(|s| {
        let Some(url) = s.database_url else {
            v.error("supabase.database_url", "required");
            return None;
        };
        let ca = s.ca_certificate.filter(|c| !c.trim().is_empty());
        match Source::parse(&url, ca.as_deref()) {
            Ok(source) => {
                Some((source, Sealed { database_url: url, ca_certificate: ca, biome_app: None, biome_ledger: None }))
            }
            Err((field, code)) => {
                v.error(&format!("supabase.{field}"), code);
                None
            }
        }
    });
    let vercel = req.vercel.and_then(|r| {
        let token = match r.token {
            None => {
                v.error("vercel.token", "required");
                None
            }
            Some(t) if !vercel::valid_token(&t) => {
                v.error("vercel.token", "invalid_format");
                None
            }
            Some(t) => Some(t),
        };
        let project = match r.project {
            None => {
                v.error("vercel.project", "required");
                None
            }
            Some(p) if !vercel::valid_name(&p) => {
                v.error("vercel.project", "invalid_format");
                None
            }
            Some(p) => Some(p),
        };
        if r.team_id.as_deref().is_some_and(|t| !vercel::valid_name(t)) {
            v.error("vercel.team_id", "invalid_format");
        }
        Some(Target { token: token?, project: project?, team_id: r.team_id })
    });
    v.finish()?;
    let is_biome = biome.is_some();
    Ok(Parsed {
        supabase: supabase.or(biome),
        biome: is_biome,
        vercel,
        request_cutover: req.request_cutover.unwrap_or(false),
    })
}

/// The host must resolve to public addresses; `sslmode=disable` only for
/// hosts the operator exempts.
async fn check_source(state: &AppState, source: &Source, biome: bool) -> AppResult<()> {
    let field = if biome { "biome.database_url" } else { "supabase.database_url" };
    match outbound::check_host(state, &source.host, source.port).await {
        Ok(exempt) if source.plain && !exempt => Err(AppError::field(field, "tls_required")),
        Ok(_) => Ok(()),
        Err(FetchError::Blocked) => Err(AppError::field(field, "blocked_address")),
        Err(_) => Err(AppError::field(field, "unresolvable")),
    }
}

pub async fn create(state: &AppState, caller: &Caller, project_id: Uuid, req: ImportRequest) -> AppResult<Import> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ImportWrite, project.id)?;
    access.require_in_project(Action::VariableWrite, project.id)?;
    access.require_in_project(Action::EnvironmentWrite, project.id)?;
    let parsed = parse(req)?;
    if let Some((source, _)) = &parsed.supabase {
        check_source(state, source, parsed.biome).await?;
    }
    if repo::imports::is_open(&state.db, project.id).await? {
        return Err(in_progress());
    }
    state.limits.import_workspace.check(&project.workspace_id)?;
    let fetched = match &parsed.vercel {
        Some(target) => Some(vercel::fetch(state, target).await),
        None => None,
    };
    drop(parsed.vercel);
    let audit = AuditCtx::from_caller(caller);
    let id = Uuid::now_v7();
    let mut sources = Vec::new();
    if parsed.supabase.is_some() {
        sources.push(if parsed.biome { "biome" } else { "supabase" }.to_owned());
    }
    if fetched.is_some() {
        sources.push("vercel".to_owned());
    }
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, project.id).await?.ok_or_else(AppError::not_found)?;
    let prod_id = repo::imports::production_environment(&mut *tx, project.id)
        .await?
        .ok_or_else(|| AppError::internal("project without a production environment"))?;

    // Vercel refused: the import is recorded as failed, nothing is created.
    if let Some(Err(err)) = &fetched {
        let report = json!({});
        let row = insert(
            &mut tx,
            id,
            &project,
            None,
            sources,
            "failed",
            parsed.request_cutover,
            Some(err),
            &report,
            None,
            &audit.actor,
        )
        .await?;
        started_audit(&mut tx, &audit, &row, None).await?;
        failed_effects(&mut tx, &AuditCtx::system(), &row, prod_id, err, "migration.import_failed").await?;
        tx.commit().await?;
        return Ok(view(row, false));
    }

    crate::service::previews::ensure_room(&mut tx, state, project.id).await?;
    let env = repo::environments::insert(
        &mut *tx,
        project.workspace_id,
        project.id,
        &preview_name()?,
        EnvironmentKind::Preview,
    )
    .await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "environment.created")
            .resource(Resource::new("environment", env.id, &env.name))
            .project(project.id)
            .meta(json!({ "kind": env.kind, "import_id": id })),
    )
    .await?;
    let created =
        crate::service::databases::on_environment_created(&mut tx, state, project.workspace_id, project.id, env.id)
            .await?;
    crate::service::enduser_auth::on_environment_created(&mut tx, state, project.workspace_id, project.id, env.id)
        .await?;
    let env_ref = repo::environments::get_ref(&mut *tx, env.id).await?.ok_or_else(AppError::not_found)?;
    let mut effects = created;
    if parsed.supabase.is_some() {
        effects.merge(crate::service::databases::create_for_preview(&mut tx, state, &audit, &env_ref).await?);
    }
    let sealed = match &parsed.supabase {
        Some((_, secret)) => {
            let plain = serde_json::to_vec(secret).map_err(|_| AppError::internal("sealing the source failed"))?;
            Some(state.keyring.seal(&plain, Aad::ImportSource { import_id: id })?)
        }
        None => None,
    };
    // The row first: staged variables reference it.
    let row = match insert(
        &mut tx,
        id,
        &project,
        Some(env.id),
        sources,
        "queued",
        parsed.request_cutover,
        None,
        &json!({}),
        sealed.as_ref(),
        &audit.actor,
    )
    .await
    {
        Ok(row) => row,
        Err(err) if unique_violation(&err).is_some() => return Err(in_progress()),
        Err(err) => return Err(err.into()),
    };
    let mut report = Report::default();
    if let Some(Ok(fetched)) = fetched {
        report.vercel = Some(apply_vercel(&mut tx, state, &audit, id, &env_ref, prod_id, fetched).await?);
    }
    let report = Json(to_raw_value(&report).map_err(|_| AppError::internal("report"))?);
    repo::imports::set_report(&mut *tx, id, &report).await?;
    let row = ImportRow { report, ..row };
    started_audit(&mut tx, &audit, &row, Some(&env_ref)).await?;
    effects.commit(state, tx).await?;
    state.imports.kick();
    Ok(view(row, false))
}

#[allow(clippy::too_many_arguments)]
async fn insert(
    conn: &mut PgConnection,
    id: Uuid,
    project: &repo::projects::ProjectRow,
    preview: Option<Uuid>,
    sources: Vec<String>,
    state: &str,
    request_cutover: bool,
    error: Option<&JobError>,
    report: &Value,
    source: Option<&crate::crypto::Sealed>,
    by: &Actor,
) -> Result<ImportRow, sqlx::Error> {
    repo::imports::insert(
        conn,
        &repo::imports::NewImport {
            id,
            workspace_id: project.workspace_id,
            project_id: project.id,
            preview_environment_id: preview,
            sources,
            state,
            request_cutover,
            error: error.map(|e| (e.code, e.message.as_str())),
            report,
            source,
            created_by: by,
        },
    )
    .await
}

async fn started_audit(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    row: &ImportRow,
    env: Option<&EnvironmentRef>,
) -> AppResult<()> {
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(row.workspace_id), "migration.import_started")
            .resource(Resource::new("import", row.id, "import"))
            .project(row.project_id)
            .meta(json!({
                "sources": row.sources,
                "preview_environment_id": env.map(|e| e.id),
                "preview_environment_name": env.map(|e| e.name.as_str()),
                "request_cutover": row.request_cutover,
            })),
    )
    .await?;
    Ok(())
}

/// Variables, the `web` service and the staged domains from Vercel.
#[allow(clippy::too_many_arguments)]
async fn apply_vercel(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    import_id: Uuid,
    preview: &EnvironmentRef,
    prod_id: Uuid,
    fetched: Fetched,
) -> AppResult<VercelReport> {
    let mut out = VercelReport { project: fetched.project.summary(), ..VercelReport::default() };
    let mut written = 0usize;
    for (n, env) in fetched.envs.into_iter().enumerate() {
        let key = clip(&env.key);
        if n >= vercel::VARIABLES_MAX {
            out.truncated = true;
            break;
        }
        let targets = env.target.list();
        let mut status = Vec::new();
        let preview_target = targets.iter().any(|t| t == "preview");
        let prod_target = targets.iter().any(|t| t == "production");
        if !is_variable_key(&env.key) {
            status.push("invalid_key");
        } else if env.key.starts_with("VERCEL_") || env.kind.as_deref() == Some("system") {
            status.push("platform");
        } else if env.git_branch.as_deref().is_some_and(|b| !b.is_empty()) {
            status.push("branch_specific");
        } else if !preview_target && !prod_target {
            status.push("development_only");
        } else {
            match env.value.as_deref() {
                None => status.push("unreadable"),
                Some(v) if v.len() > VARIABLE_VALUE_MAX_BYTES => status.push("too_large"),
                Some(value) => {
                    if preview_target {
                        let sealed = state
                            .keyring
                            .seal(value.as_bytes(), Aad::Variable { environment_id: preview.id, key: &env.key })?;
                        match repo::variables::upsert(&mut *conn, preview.id, &env.key, &sealed, &audit.actor, None)
                            .await?
                        {
                            Some(_) => {
                                written += 1;
                                status.push("preview");
                            }
                            None => status.push("managed"),
                        }
                    }
                    if prod_target {
                        if repo::variables::is_managed(&mut *conn, prod_id, &env.key).await? {
                            if !status.contains(&"managed") {
                                status.push("managed");
                            }
                        } else {
                            let sealed = state
                                .keyring
                                .seal(value.as_bytes(), Aad::ImportVariable { import_id, key: &env.key })?;
                            repo::imports::stage_variable(&mut *conn, import_id, &env.key, &sealed).await?;
                            status.push("staged");
                        }
                    }
                }
            }
        }
        out.variables.push(VariableReport {
            key,
            targets: targets.into_iter().map(|t| clip(&t)).collect(),
            status: status.into_iter().map(str::to_owned).collect(),
        });
    }
    if written > 0 {
        repo::audit::insert(
            &mut *conn,
            &audit
                .event(Some(preview.workspace_id), "variable.set")
                .resource(Resource { kind: "variable", id: None, name: "imported" })
                .project(preview.project_id)
                .meta(json!({
                    "environment_id": preview.id,
                    "environment_name": preview.name,
                    "keys": out.variables.iter().filter(|v| v.status.iter().any(|s| s == "preview")).map(|v| &v.key).collect::<Vec<_>>(),
                    "import_id": import_id,
                })),
        )
        .await?;
    }
    out.service = web_service(conn, state, audit, import_id, preview, &fetched.project).await?;
    let mut staged = 0usize;
    for domain in fetched.domains {
        let name = domain.name.to_ascii_lowercase();
        let status = if !crate::compute::domains::is_hostname(&name) {
            "invalid"
        } else if name.ends_with(".vercel.app") {
            "platform"
        } else if domain.git_branch.as_deref().is_some_and(|b| !b.is_empty()) {
            "branch_specific"
        } else if staged >= job::DOMAINS_MAX {
            "limit"
        } else {
            staged += 1;
            "staged"
        };
        let redirect =
            domain.redirect.map(|r| r.to_ascii_lowercase()).filter(|r| crate::compute::domains::is_hostname(r));
        out.domains.push(DomainReport { name: clip(&name), redirect, status: status.to_owned() });
    }
    Ok(out)
}

/// The project's service `web` from the Vercel project configuration.
async fn web_service(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    import_id: Uuid,
    preview: &EnvironmentRef,
    project: &vercel::Project,
) -> AppResult<Value> {
    if crate::compute::ensure_enabled(state).is_err() {
        return Ok(json!({ "status": "compute_disabled" }));
    }
    if let Some(id) = repo::imports::service_id(&mut *conn, preview.project_id, "web").await? {
        return Ok(json!({ "status": "exists", "id": id }));
    }
    if repo::compute::service_count(&mut *conn, preview.project_id).await? >= repo::compute::MAX_SERVICES {
        return Ok(json!({ "status": "limit" }));
    }
    let builder = vercel::builder(project.framework.as_deref());
    let mut patch = serde_json::Map::new();
    patch.insert("builder".to_owned(), json!(builder));
    if let Some(build) = project.build_command.as_deref().filter(|b| !b.trim().is_empty()) {
        patch.insert("build".to_owned(), json!(build));
    }
    if let Some(output) = project.output_directory.as_deref().filter(|o| !o.trim().is_empty()) {
        patch.insert("output".to_owned(), json!(output));
    }
    let mut cfg = ServiceConfig::default();
    let mut errors = Vec::new();
    let mut left_out: Vec<String> = Vec::new();
    for (key, value) in patch {
        let mut one = serde_json::Map::new();
        one.insert(key.clone(), value);
        let before = errors.len();
        cfg.apply(&one, ServiceKind::Web, "", &mut errors);
        if errors.len() > before {
            left_out.push(key);
        }
    }
    let root = match project.root_directory.as_deref().filter(|r| !r.is_empty()) {
        None => ".".to_owned(),
        Some(r) if config::is_root(r) => r.to_owned(),
        Some(_) => {
            left_out.push("root".to_owned());
            ".".to_owned()
        }
    };
    let stored = cfg.to_stored();
    let id = Uuid::now_v7();
    repo::compute::insert_service(
        &mut *conn,
        &repo::compute::NewService {
            id,
            project_id: preview.project_id,
            workspace_id: preview.workspace_id,
            name: "web",
            kind: ServiceKind::Web,
            root: &root,
            config: &stored,
            keys_from_file: &[],
            made_by: ServiceMaker::Person,
        },
    )
    .await?;
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(preview.workspace_id), "service.created")
            .resource(Resource::new("service", id, "web"))
            .project(preview.project_id)
            .meta(json!({ "kind": ServiceKind::Web, "import_id": import_id })),
    )
    .await?;
    Ok(json!({ "status": "created", "id": id, "root": root, "config": stored, "left_out": left_out }))
}

async fn import_access(state: &AppState, caller: &Caller, id: Uuid, action: Action) -> AppResult<(ImportRow, Access)> {
    let row = repo::imports::get(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let (_, access) = project_access(state, caller, row.project_id).await?;
    access.require_in_project(action, row.project_id)?;
    Ok((row, access))
}

fn reads_users(access: &Access, project_id: Uuid) -> bool {
    access.require_in_project(Action::EndUserRead, project_id).is_ok()
}

pub async fn list(state: &AppState, caller: &Caller, project_id: Uuid, page: PageRequest) -> AppResult<Page<Import>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ImportRead, project.id)?;
    let rows = repo::imports::list(&state.db, project.id, page.before, page.fetch_limit()).await?;
    let mut page = rows.page(page.limit, |r| id_cursor(r.id));
    show_follows(state, &mut page.data).await?;
    let users = reads_users(&access, project.id);
    let data = page.data.into_iter().map(|row| view(row, users)).collect();
    Ok(Page { data, next_cursor: page.next_cursor })
}

pub async fn get(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Import> {
    let (mut row, access) = import_access(state, caller, id, Action::ImportRead).await?;
    show_follows(state, std::slice::from_mut(&mut row)).await?;
    let users = reads_users(&access, row.project_id);
    Ok(view(row, users))
}

/// Ends an open import that is not writing production; the preview stays.
pub async fn cancel(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Import> {
    import_access(state, caller, id, Action::ImportWrite).await?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let row = repo::imports::lock(&mut tx, id).await?.ok_or_else(AppError::not_found)?;
    match row.state.as_str() {
        "queued" | "importing" | "verifying" | "ready" | "awaiting_approval" => {}
        "cutover_queued" | "cutting_over" => {
            return Err(AppError::conflict(ErrorCode::Conflict, "The cutover is running and cannot be canceled."));
        }
        _ => return Err(AppError::conflict(ErrorCode::Conflict, "This import has already ended.")),
    }
    if let Some(approval_id) = row.approval_id.filter(|_| row.state == "awaiting_approval") {
        repo::approvals::decide(
            &mut *tx,
            approval_id,
            crate::domain::ApprovalStatus::Rejected,
            &audit.actor,
            Some("import canceled"),
        )
        .await?;
    }
    end(&mut tx, &audit, &row, "canceled", "migration.canceled", json!({})).await?;
    tx.commit().await?;
    Ok(view(repo::imports::get(&state.db, id).await?.ok_or_else(AppError::not_found)?, false))
}

/// `DELETE /v1/imports/{id}/source`: ends the looks at the source after a cutover, and with them what is left of the
/// connection to it. One that is open needs it still.
pub async fn erase_source(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<()> {
    let (row, _) = import_access(state, caller, id, Action::ImportWrite).await?;
    if !row.ended() {
        return Err(AppError::conflict(ErrorCode::Conflict, "This import still reads its source. Cancel it instead."));
    }
    end_follow(state, id, "admin", &AuditCtx::from_caller(caller)).await
}

/// Ends the looks at the source of an import, if there are any, and erases the connection to it. The report keeps what
/// they came to.
pub async fn end_follow(state: &AppState, id: Uuid, by: &'static str, audit: &AuditCtx) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let Some(row) = repo::imports::lock(&mut tx, id).await? else { return Ok(()) };
    let Some(last) = repo::imports::end_follow(&mut *tx, id).await? else { return Ok(()) };
    let told = Looks::new(&last, Some((OffsetDateTime::now_utc(), by)));
    repo::imports::set_looks(&mut *tx, id, &json!(told)).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(row.workspace_id), "migration.source_erased")
            .resource(Resource::new("import", row.id, "import"))
            .project(row.project_id)
            .meta(json!({ "ended_by": by, "renewed": last.renewed, "ended": last.ended })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn end(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    row: &ImportRow,
    to: &str,
    action: &'static str,
    meta: Value,
) -> AppResult<()> {
    // Secrets first: an ended import may not hold one (table check).
    repo::imports::erase_secrets(conn, row.id).await?;
    repo::imports::set_state(&mut *conn, row.id, to).await?;
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(row.workspace_id), action)
            .resource(Resource::new("import", row.id, "import"))
            .project(row.project_id)
            .meta(meta),
    )
    .await?;
    Ok(())
}

/// What the approval says will be written, with the users' sessions or without.
fn cutover_detail(report: &Report, with_sessions: bool) -> String {
    let mut parts = Vec::new();
    if let Some(auth) = &report.auth {
        let less =
            [(auth.not_imported, "do not come"), (auth.app_metadata_left, "come closed (app_metadata over 1 KiB)")];
        let less: Vec<String> = less.iter().filter(|(n, _)| *n > 0).map(|(n, what)| format!("{n} {what}")).collect();
        let less = if less.is_empty() { String::new() } else { format!(" ({})", less.join(", ")) };
        let sessions = if with_sessions {
            format!("with {} sessions", auth.sessions.as_ref().map_or(0, |sessions| sessions.importable))
        } else {
            "without their sessions".to_owned()
        };
        parts.push(format!("import {} users {sessions}{less}", auth.importable));
        if with_sessions && auth.sessions.as_ref().is_some_and(|sessions| sessions.importable > 0) {
            parts.push("keep the sealed connection to the source for up to 24 hours for these sessions".to_owned());
        }
    }
    if let Some(db) = &report.database {
        let rows: u64 = db.tables.iter().filter_map(|t| t.rows_written).sum();
        let tables = db.tables.len();
        parts.push(format!("restore {tables} tables ({rows} rows) into production ({})", db.rls.told()));
    }
    if let Some(b) = &report.biome {
        parts.push(format!(
            "import {} Biome accounts, {} balances (Rp{}), {} plans, {} payments into the history",
            b.users.importable, b.wallet.accounts, b.wallet.total, b.plans, b.payments
        ));
    }
    if let Some(v) = &report.vercel {
        let vars = v.variables.iter().filter(|x| x.status.iter().any(|s| s == "staged")).count();
        let domains = v.domains.iter().filter(|d| d.status == "staged").count();
        parts.push(format!("{vars} variables, {domains} domains"));
    }
    clip(&format!("Import cutover: {}", parts.join(", ")))
}

/// `POST /v1/imports/{id}/cutover`: always `202 Approval`.
pub async fn cutover(state: &AppState, caller: &Caller, id: Uuid, req: &CutoverRequest) -> AppResult<Approval> {
    let (row, _) = import_access(state, caller, id, Action::ImportWrite).await?;
    if row.state != "ready" {
        return Err(not_ready());
    }
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    let approval = request_cutover(&mut tx, state, &audit, id, req.sessions.unwrap_or(true)).await?;
    tx.commit().await?;
    Ok(approval)
}

/// Files the approval (the import must be `ready`; locked here). `sessions`: the users' sessions come along.
async fn request_cutover(
    conn: &mut PgConnection,
    state: &AppState,
    audit: &AuditCtx,
    id: Uuid,
    sessions: bool,
) -> AppResult<Approval> {
    let row = repo::imports::lock(conn, id).await?.ok_or_else(AppError::not_found)?;
    if row.state != "ready" {
        return Err(not_ready());
    }
    let report: Report = serde_json::from_str(row.report.get()).unwrap_or_default();
    let users = report.auth.as_ref().is_some_and(|a| a.importable > 0)
        || report.biome.as_ref().is_some_and(|b| b.users.importable > 0);
    if users && !auth_enabled(&mut *conn, row.workspace_id).await? {
        return Err(AppError::conflict(
            ErrorCode::AuthDisabled,
            "Turn on end-user sign-in for the workspace before the users can be imported.",
        ));
    }
    let restored = report.cutover.as_ref().is_some_and(CutoverReport::database_done);
    if let Some(db) = report.database.as_ref().filter(|_| !restored) {
        let api = Api::from(repo::data_api::get_or_default(&mut *conn, row.project_id).await?);
        if !api.is_that_of(&db.rls) {
            return Err(AppError::conflict(
                ErrorCode::DataApiChanged,
                "The project's Data API has changed since the preview was restored, so its report no longer says what \
                 visitors will reach. Set it back, or import again.",
            ));
        }
    }
    let prod_id = repo::imports::production_environment(&mut *conn, row.project_id)
        .await?
        .ok_or_else(|| AppError::internal("project without a production environment"))?;
    let prod = repo::environments::get_ref(&mut *conn, prod_id).await?.ok_or_else(AppError::not_found)?;
    let approval = repo::approvals::insert(
        conn,
        &repo::approvals::NewApproval {
            id: Uuid::now_v7(),
            workspace_id: row.workspace_id,
            project_id: Some(row.project_id),
            environment_id: Some(prod.id),
            action: ApprovalAction::MigrationCutover,
            key: None,
            replaces_existing: false,
            value: None,
            requested_by: &audit.actor,
            reason: audit.reason.as_deref(),
            database: None,
            compute: Some(repo::approvals::ComputeTarget {
                deployment_id: None,
                service_id: None,
                detail: cutover_detail(&report, sessions),
                params: json!({ "import_id": row.id, "sessions": sessions }),
                fingerprint: None,
            }),
            billing: None,
            end_user: None,
        },
    )
    .await?;
    repo::imports::set_approval(&mut *conn, row.id, Some(approval.id)).await?;
    repo::imports::set_state(&mut *conn, row.id, "awaiting_approval").await?;
    for (action, resource) in [
        ("approval.requested", Resource::new("approval", approval.id, ApprovalAction::MigrationCutover.as_str())),
        ("migration.cutover_requested", Resource::new("import", row.id, "import")),
    ] {
        repo::audit::insert(
            &mut *conn,
            &audit.event(Some(row.workspace_id), action).resource(resource).project(row.project_id).meta(json!({
                "approval_action": ApprovalAction::MigrationCutover,
                "approval_id": approval.id,
                "environment_id": prod.id,
                "environment_name": prod.name,
                "import_id": row.id,
                "sessions": sessions,
            })),
        )
        .await?;
    }
    let _ = state;
    Ok(approval)
}

async fn auth_enabled(conn: &mut PgConnection, workspace_id: Uuid) -> AppResult<bool> {
    Ok(repo::enduser::settings(&mut *conn, workspace_id).await?.is_some_and(|s| s.enabled))
}

fn import_id_of(locked: &repo::approvals::Locked) -> AppResult<Uuid> {
    locked
        .params
        .as_ref()
        .and_then(|p| p.get("import_id"))
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| AppError::internal("migration.cutover approval without its import"))
}

/// Approval granted (inside the approval's transaction): queues the cutover.
pub async fn apply_approved(conn: &mut PgConnection, locked: &repo::approvals::Locked) -> AppResult<Value> {
    let id = import_id_of(locked)?;
    let row = repo::imports::lock(conn, id).await?.ok_or_else(AppError::not_found)?;
    if row.state != "awaiting_approval" || row.approval_id != Some(locked.id) {
        return Err(not_ready());
    }
    repo::imports::requeue(&mut *conn, id, "cutover_queued").await?;
    repo::imports::set_error(&mut *conn, id, None).await?;
    Ok(json!({ "import_id": id, "state": "cutover_queued" }))
}

/// Approval rejected (inside its transaction): back to `ready`.
pub async fn on_rejected(conn: &mut PgConnection, locked: &repo::approvals::Locked) -> AppResult<()> {
    let id = import_id_of(locked)?;
    if let Some(row) = repo::imports::lock(conn, id).await?
        && row.state == "awaiting_approval"
        && row.approval_id == Some(locked.id)
    {
        repo::imports::set_state(&mut *conn, id, "ready").await?;
    }
    Ok(())
}

// ------------------------------------------------------------------ job outcomes

async fn event(
    conn: &mut PgConnection,
    row: &ImportRow,
    prod_id: Uuid,
    event_type: &str,
    state: &str,
    extra: Value,
) -> AppResult<()> {
    let mut data = json!({
        "import_id": row.id,
        "state": state,
        "preview_environment_id": row.preview_environment_id,
    });
    if let (Some(map), Value::Object(extra)) = (data.as_object_mut(), extra) {
        map.extend(extra);
    }
    crate::webhooks::enqueue(
        conn,
        &crate::webhooks::NewEvent {
            id: None,
            event_type,
            environment_id: prod_id,
            subject: Some("import"),
            data: &data,
        },
    )
    .await?;
    Ok(())
}

async fn failed_effects(
    conn: &mut PgConnection,
    audit: &AuditCtx,
    row: &ImportRow,
    prod_id: Uuid,
    err: &JobError,
    action: &'static str,
) -> AppResult<()> {
    repo::audit::insert(
        &mut *conn,
        &audit
            .event(Some(row.workspace_id), action)
            .resource(Resource::new("import", row.id, "import"))
            .project(row.project_id)
            .meta(json!({ "error_code": err.code })),
    )
    .await?;
    let (state, stage) = if action == "migration.cutover_failed" { ("ready", "cutover") } else { ("failed", "import") };
    event(conn, row, prod_id, "migration.failed", state, json!({ "error_code": err.code, "stage": stage })).await
}

fn counts(report: &Report) -> Value {
    json!({
        "tables": report.database.as_ref().map(|d| d.tables.len()),
        "rows": report.database.as_ref().map(|d| d.tables.iter().filter_map(|t| t.rows_written).sum::<u64>()),
        "failed_statements": report.database.as_ref().map(|d| d.failed.len()),
        "users": report.auth.as_ref().map(|a| a.importable),
        "variables": report.vercel.as_ref().map(|v| v.variables.iter().filter(|x| !x.status.iter().any(|s| s == "preview" || s == "staged")).count()),
        "verification_passed": report.verification.as_ref().map(|v| v.passed),
    })
}

/// The import job failed: `failed`, secrets erased.
pub async fn job_failed(state: &AppState, row: &ImportRow, err: &JobError) -> AppResult<()> {
    let audit = AuditCtx::system();
    let mut tx = state.db.begin().await?;
    let Some(locked) = repo::imports::lock(&mut tx, row.id).await? else { return Ok(()) };
    if locked.ended() || locked.attempts != row.attempts {
        return Ok(());
    }
    repo::imports::set_error(&mut *tx, row.id, Some((err.code, &err.message))).await?;
    repo::imports::erase_secrets(&mut tx, row.id).await?;
    repo::imports::set_state(&mut *tx, row.id, "failed").await?;
    if let Some(prod_id) = repo::imports::production_environment(&mut *tx, row.project_id).await? {
        failed_effects(&mut tx, &audit, &locked, prod_id, err, "migration.import_failed").await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The preview is built and verified: `ready`, and in agent mode the
/// cutover approval is filed when the verification passed.
pub async fn job_ready(state: &AppState, row: &ImportRow, report: &Report) -> AppResult<()> {
    let audit = AuditCtx::system();
    let mut tx = state.db.begin().await?;
    let Some(locked) = repo::imports::lock(&mut tx, row.id).await? else { return Ok(()) };
    if locked.state != "verifying" || locked.attempts != row.attempts {
        return Ok(());
    }
    repo::imports::set_report(&mut *tx, row.id, report).await?;
    repo::imports::set_state(&mut *tx, row.id, "ready").await?;
    let passed = report.verification.as_ref().is_some_and(|v| v.passed);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(row.workspace_id), "migration.preview_ready")
            .resource(Resource::new("import", row.id, "import"))
            .project(row.project_id)
            .meta(json!({ "verification_passed": passed, "counts": counts(report) })),
    )
    .await?;
    if let Some(prod_id) = repo::imports::production_environment(&mut *tx, row.project_id).await? {
        event(&mut tx, &locked, prod_id, "migration.preview_ready", "ready", json!({ "counts": counts(report) }))
            .await?;
    }
    if row.request_cutover && passed {
        // The requester asks, so the approval shows who started the import.
        let requester = AuditCtx::new(row.created_by(), None);
        let mut sp = sqlx::Acquire::begin(&mut *tx).await?;
        match request_cutover(&mut sp, state, &requester, row.id, true).await {
            Ok(_) => sp.commit().await?,
            Err(err) => {
                tracing::info!(import = %row.id, error = %err, "agent-mode cutover not requested");
                sp.rollback().await?;
                // The import stays `ready`; `error` says why nobody was asked.
                let (code, message) = agent_mode_refused(&err);
                repo::imports::set_error(&mut *tx, row.id, Some((code, message))).await?;
            }
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Why agent mode filed no cutover approval although the verification
/// passed, in the words of migration.md's error table.
fn agent_mode_refused(err: &AppError) -> (&'static str, &'static str) {
    match err.code() {
        ErrorCode::AuthDisabled => (
            "auth_disabled",
            "No cutover was requested: turn on end-user sign-in for the workspace, then request the cutover.",
        ),
        ErrorCode::DataApiChanged => (
            "data_api_changed",
            "No cutover was requested: the project's Data API has changed since the preview was restored. Set it back, \
             then request the cutover, or import again.",
        ),
        _ => ("internal", "No cutover was requested because of an internal error; request the cutover again."),
    }
}

pub async fn cutover_started(state: &AppState, row: &ImportRow) -> AppResult<()> {
    if row.attempts > 1 {
        return Ok(());
    }
    repo::audit::insert(
        &state.db,
        &AuditCtx::system()
            .event(Some(row.workspace_id), "migration.cutover_started")
            .resource(Resource::new("import", row.id, "import"))
            .project(row.project_id)
            .meta(json!({ "approval_id": row.approval_id })),
    )
    .await?;
    Ok(())
}

/// A failed cutover returns the import to `ready` with the error set; the
/// finished steps stay recorded (migration.md "Cutover").
pub async fn cutover_failed(state: &AppState, row: &ImportRow, err: &JobError) -> AppResult<()> {
    let audit = AuditCtx::system();
    let mut tx = state.db.begin().await?;
    let Some(locked) = repo::imports::lock(&mut tx, row.id).await? else { return Ok(()) };
    if locked.state != "cutting_over" || locked.attempts != row.attempts {
        return Ok(());
    }
    repo::imports::set_error(&mut *tx, row.id, Some((err.code, &err.message))).await?;
    repo::imports::set_state(&mut *tx, row.id, "ready").await?;
    if let Some(prod_id) = repo::imports::production_environment(&mut *tx, row.project_id).await? {
        failed_effects(&mut tx, &audit, &locked, prod_id, err, "migration.cutover_failed").await?;
    }
    tx.commit().await?;
    Ok(())
}

/// The connection to the source of an import that ends, sealed for the looks at it ([`crate::imports::follow`]).
fn followed_source(state: &AppState, row: &ImportRow) -> AppResult<Option<crate::crypto::Sealed>> {
    let (Some(key_id), Some(blob)) = (row.source_key_id.as_deref(), row.source_sealed.as_deref()) else {
        return Ok(None);
    };
    let plain = state.keyring.open(key_id, blob, Aad::ImportSource { import_id: row.id })?;
    let aad = Aad::FollowedSource { workspace_id: row.workspace_id, import_id: row.id };
    state.keyring.seal(&plain, aad).map(Some)
}

pub async fn cutover_done(state: &AppState, row: &ImportRow, mut report: Report) -> AppResult<()> {
    let audit = AuditCtx::system();
    let mut tx = state.db.begin().await?;
    let Some(locked) = repo::imports::lock(&mut tx, row.id).await? else { return Ok(()) };
    if locked.state != "cutting_over" || locked.attempts != row.attempts {
        return Ok(());
    }
    if let Some(cut) = &mut report.cutover
        && let Some(after) = cut.follow_after.take()
        && let Some(sessions) = cut.sessions.as_mut().and_then(Value::as_object_mut)
        && let Some(source) = followed_source(state, &locked)?
    {
        let follow = repo::imports::follow(&mut *tx, row.id, &source, after).await?;
        // Said from the beginning: a backup of this server holds the report and not the connection.
        sessions.insert("looks".to_owned(), json!(Looks::new(&follow, None)));
    }
    repo::imports::set_report(&mut *tx, row.id, &report).await?;
    repo::imports::set_error(&mut *tx, row.id, None).await?;
    let summary = serde_json::to_value(&report.cutover).unwrap_or(Value::Null);
    end(&mut tx, &audit, &locked, "completed", "migration.cutover_completed", json!({ "cutover": summary })).await?;
    if let Some(prod_id) = repo::imports::production_environment(&mut *tx, row.project_id).await? {
        event(&mut tx, &locked, prod_id, "migration.cutover_completed", "completed", json!({ "cutover": summary }))
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Maintenance: an import not cut over within 7 days of `ready`.
pub async fn expire(state: &AppState, id: Uuid) -> AppResult<()> {
    let audit = AuditCtx::system();
    let mut tx = state.db.begin().await?;
    let Some(row) = repo::imports::lock(&mut tx, id).await? else { return Ok(()) };
    if !matches!(row.state.as_str(), "ready" | "awaiting_approval") {
        return Ok(());
    }
    // A pending cutover approval ends with the import: approving it later
    // would have nothing to run.
    if let Some(approval_id) = row.approval_id.filter(|_| row.state == "awaiting_approval") {
        repo::approvals::decide(
            &mut *tx,
            approval_id,
            crate::domain::ApprovalStatus::Expired,
            &audit.actor,
            Some("import expired"),
        )
        .await?;
    }
    end(&mut tx, &audit, &row, "expired", "migration.expired", json!({})).await?;
    tx.commit().await?;
    Ok(())
}
