//! Managed databases (`contract/database.md`): the database API, the SQL
//! console, temporary logins, the CLI tunnel, the Workspace DB and the
//! operator endpoints.

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{OptionalFromRequestParts, Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use http::header::ORIGIN;
use http::request::Parts;
use http::{HeaderMap, StatusCode};
use serde_json::json;
use uuid::Uuid;

use crate::db::model::{
    AdminListQuery, AdminUpdateDatabaseRequest, CreateDbSessionRequest, MaintenanceRequest, MoveDatabaseRequest,
    PutAccessRequest, QueryRequest, RestoreNewRequest, RestoreRequest, RevealCredentialsRequest,
    RotateCredentialsRequest, RotatePreviewLoginRequest, UpdateDatabaseRequest,
};
use crate::db::{control, tunnel};
use crate::error::{AppError, AppResult};
use crate::http::extract::{ApiJson, Auth, OperatorAuth, OptionalJson};
use crate::http::handlers::path_id;
use crate::models::DataList;
use crate::principal::Principal;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::databases::{self as service, Outcome};
use crate::service::workspaces::ConfirmNameRequest;
use crate::state::AppState;

/// Largest tunnel frame (and message) accepted from clients.
pub const TUNNEL_FRAME_MAX: usize = 4 << 20;
/// The bytes that wait for a client of the tunnel in this process: a piece of data, and answers to its pings. When it
/// takes none, only the newest of those counts.
const TUNNEL_WAITING_MAX: usize = 256 << 10;

/// `X-Approval-Id`: the retry of an approved request.
pub struct ApprovalId(pub Uuid);

impl OptionalFromRequestParts<AppState> for ApprovalId {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &AppState) -> Result<Option<Self>, Self::Rejection> {
        let Some(value) = parts.headers.get("x-approval-id") else { return Ok(None) };
        let id = value.to_str().ok().and_then(|v| Uuid::try_parse(v.trim()).ok());
        id.map(|id| Some(ApprovalId(id))).ok_or_else(AppError::approval_invalid)
    }
}

fn held<T: serde::Serialize>(outcome: Outcome<T>, applied: StatusCode) -> Response {
    match outcome {
        Outcome::Applied(value) => (applied, Json(value)).into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    }
}

fn held_empty(outcome: Outcome<()>) -> Response {
    match outcome {
        Outcome::Applied(()) => StatusCode::NO_CONTENT.into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    }
}

pub async fn list_for_project(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: service::list_for_project(&state, &caller, path_id(&project_id)?).await? }))
}

pub async fn get_for_environment(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::for_environment(&state, &caller, path_id(&environment_id)?).await?))
}

pub async fn create(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<Response> {
    Ok(held(service::create(&state, &caller, path_id(&environment_id)?).await?, StatusCode::CREATED))
}

pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::get(&state, &caller, path_id(&database_id)?).await?))
}

pub async fn update(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<UpdateDatabaseRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::update(&state, &caller, path_id(&database_id)?, req).await?))
}

pub async fn delete(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<StatusCode> {
    caller.recent(&state).await?;
    service::delete(&state, &caller, path_id(&database_id)?, req.confirm_name.as_deref()).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn backups(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::backups(&state, &caller, path_id(&database_id)?).await?))
}

/// `POST /v1/databases/{id}/backups/{backup}/download` (database.md "Retention by plan").
pub async fn request_download(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((database_id, backup)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    let download = service::request_download(&state, &caller, path_id(&database_id)?, &backup).await?;
    Ok((http::StatusCode::ACCEPTED, Json(download)))
}

pub async fn downloads(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: service::downloads(&state, &caller, path_id(&database_id)?).await? }))
}

pub async fn download(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((database_id, download_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::download(&state, &caller, path_id(&database_id)?, path_id(&download_id)?).await?))
}

#[derive(Debug, Default, serde::Deserialize)]
pub struct AnnotationQuery {
    pub range: Option<String>,
}

/// Metrics series (OB-01).
pub async fn metrics(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
    Query(q): Query<AnnotationQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::metrics(&state, &caller, path_id(&database_id)?, q.range.as_deref()).await?))
}

/// Graph annotations (#34).
pub async fn annotations(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
    Query(q): Query<AnnotationQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::annotations(&state, &caller, path_id(&database_id)?, q.range.as_deref()).await?))
}

pub async fn backup_now(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
) -> AppResult<Response> {
    Ok(held_empty(service::backup_now(&state, &caller, path_id(&database_id)?).await?))
}

/// Restore into a new database (the default, #30).
pub async fn restore_new(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<RestoreNewRequest>,
) -> AppResult<Response> {
    Ok(held(service::restore_new(&state, &caller, path_id(&database_id)?, req).await?, StatusCode::CREATED))
}

/// Restore in place: writes after the target are lost.
pub async fn restore(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<RestoreRequest>,
) -> AppResult<Response> {
    Ok(held(service::restore(&state, &caller, path_id(&database_id)?, req).await?, StatusCode::OK))
}

/// An archived database comes back from its latest backup (#44).
/// `POST /v1/databases/{id}/archive`: the owner pauses a project database.
pub async fn archive(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::archive(&state, &caller, path_id(&database_id)?).await?))
}

pub async fn unarchive(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::unarchive(&state, &caller, path_id(&database_id)?).await?))
}

pub async fn rotate(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<RotateCredentialsRequest>,
) -> AppResult<Response> {
    caller.recent(&state).await?;
    Ok(held_empty(service::rotate(&state, &caller, path_id(&database_id)?, req).await?))
}

/// `POST /v1/projects/{id}/workspace-database/rotate-preview`: a new password for the project's
/// preview login (a credential: it needs a recent sign-in).
pub async fn rotate_preview(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    OptionalJson(req): OptionalJson<RotatePreviewLoginRequest>,
) -> AppResult<StatusCode> {
    caller.recent(&state).await?;
    service::rotate_preview_login(&state, &caller, path_id(&project_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// One user's password and URL; never cached (database.md "Revealing a password").
pub async fn reveal(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<RevealCredentialsRequest>,
) -> AppResult<Response> {
    caller.recent(&state).await?;
    let revealed = service::reveal(&state, &caller, path_id(&database_id)?, req).await?;
    Ok(([(http::header::CACHE_CONTROL, "no-store"), (http::header::PRAGMA, "no-cache")], Json(revealed))
        .into_response())
}

pub async fn extensions(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: service::extensions(&state, &caller, path_id(&database_id)?).await? }))
}

pub async fn add_extension(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((database_id, extension)): Path<(String, String)>,
) -> AppResult<Response> {
    Ok(held(service::add_extension(&state, &caller, path_id(&database_id)?, &extension).await?, StatusCode::OK))
}

pub async fn remove_extension(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((database_id, extension)): Path<(String, String)>,
) -> AppResult<Response> {
    Ok(held_empty(service::remove_extension(&state, &caller, path_id(&database_id)?, &extension).await?))
}

pub async fn schema(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let place = state.answers.begin(Some(caller.principal.person()));
    let schema = service::schema(&state, &caller, path_id(&database_id)?, &place).await?;
    Ok((Extension(place), schema))
}

pub async fn query(
    State(state): State<AppState>,
    Auth(caller): Auth,
    approval: Option<ApprovalId>,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<QueryRequest>,
) -> AppResult<Response> {
    let approval = approval.map(|a| a.0);
    let place = state.answers.begin(Some(caller.principal.person()));
    let answer = match service::query(&state, &caller, path_id(&database_id)?, approval, req, &place).await? {
        Outcome::Applied(answer) => answer.into_response(),
        Outcome::HeldForApproval(approval) => (StatusCode::ACCEPTED, Json(approval)).into_response(),
    };
    Ok((Extension(place), answer).into_response())
}

pub async fn list_migrations(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: service::migrations_list(&state, &caller, path_id(&database_id)?).await? }))
}

pub async fn plan_migrations(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<crate::db::model::MigrationFilesRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::migrations_plan(&state, &caller, path_id(&database_id)?, req).await?))
}

/// `200` with the applied names, `202` with an approval when held.
pub async fn apply_migrations(
    State(state): State<AppState>,
    Auth(caller): Auth,
    approval: Option<ApprovalId>,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<crate::db::model::MigrationFilesRequest>,
) -> AppResult<Response> {
    let approval = approval.map(|a| a.0);
    let outcome = service::migrations_apply(&state, &caller, path_id(&database_id)?, approval, req).await?;
    Ok(held(outcome, StatusCode::OK))
}

pub async fn list_sessions(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: service::list_sessions(&state, &caller, path_id(&database_id)?).await? }))
}

pub async fn create_session(
    State(state): State<AppState>,
    Auth(caller): Auth,
    approval: Option<ApprovalId>,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<CreateDbSessionRequest>,
) -> AppResult<Response> {
    let approval = approval.map(|a| a.0);
    let outcome = service::create_session(&state, &caller, path_id(&database_id)?, approval, req).await?;
    Ok(held(outcome, StatusCode::CREATED))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((database_id, session_id)): Path<(String, String)>,
) -> AppResult<StatusCode> {
    service::revoke_session(&state, &caller, path_id(&database_id)?, path_id(&session_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) fn origin_allowed(headers: &HeaderMap, state: &AppState) -> bool {
    headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .and_then(crate::config::normalize_origin)
        .is_some_and(|origin| state.csrf_origins.contains(&origin))
}

/// `GET /v1/databases/{id}/tunnel`: admission (rights, Origin for cookie
/// sessions, per-actor limit, a router reachable), then the relay.
pub async fn tunnel(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(database_id): Path<String>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> AppResult<Response> {
    let database_id = path_id(&database_id)?;
    // Cookie sessions: a cross-site page must not open a tunnel (CSWSH).
    if matches!(caller.principal, Principal::Account(_)) && !origin_allowed(&headers, &state) {
        return Err(AppError::forbidden());
    }
    let row = service::tunnel_target(&state, &caller, database_id).await?;
    let actor = caller.actor();
    let actor_key = actor.id.unwrap_or_default();
    let slot = state.databases.tunnels.acquire(actor_key).ok_or_else(|| {
        AppError::rate_limited(60).with_detail(format!("At most {} tunnels may be open at once.", tunnel::PER_ACTOR))
    })?;
    let upgrade = upgrade.protocols([tunnel::SUBPROTOCOL]);
    if upgrade.selected_protocol().is_none() {
        return Err(AppError::field("Sec-WebSocket-Protocol", "invalid_value"));
    }
    let upstream = control::connect_any(&state, &control::relay_preamble(&row.db_ref)).await?.stream;
    let audit = AuditCtx::from_caller(&caller);
    let mut conn = state.db.acquire().await?;
    let mut event = audit
        .event(row.workspace_id, "database.tunnel_opened")
        .resource(Resource::new("database", row.id, &row.db_ref))
        .meta(json!({ "environment_id": row.environment_id, "kind": row.kind }));
    if let Some(project) = row.project_id {
        event = event.project(project);
    }
    repo::audit::insert(&mut *conn, &event).await?;
    conn.done();
    let upgrade = upgrade
        .max_message_size(TUNNEL_FRAME_MAX)
        .max_frame_size(TUNNEL_FRAME_MAX)
        .max_write_buffer_size(TUNNEL_WAITING_MAX);
    Ok(upgrade.on_upgrade(move |socket| async move {
        let started = std::time::Instant::now();
        let totals = tunnel::relay(socket, upstream, tunnel::IDLE).await;
        drop(slot);
        let mut event = audit
            .event(row.workspace_id, "database.tunnel_closed")
            .resource(Resource::new("database", row.id, &row.db_ref))
            .meta(json!({
                "environment_id": row.environment_id,
                "kind": row.kind,
                "bytes_in": totals.bytes_in,
                "bytes_out": totals.bytes_out,
                "close_code": totals.close_code,
                "duration_s": started.elapsed().as_secs(),
            }));
        if let Some(project) = row.project_id {
            event = event.project(project);
        }
        if let Err(err) = repo::audit::insert(&state.db, &event).await {
            tracing::warn!(error = %err, database_id = %row.id, "tunnel close audit failed");
        }
    }))
}

// ------------------------------------------------------------------ Workspace DB

pub async fn workspace_database(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::workspace_database(&state, &caller, path_id(&workspace_id)?).await?))
}

/// The Postgres that the workspace's apps share (apps.md).
pub async fn apps_database(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::service::app_databases::shared(&state, &caller, path_id(&workspace_id)?).await?))
}

pub async fn create_workspace_database(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let created = service::create_workspace_database(&state, &caller, path_id(&workspace_id)?).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn list_access(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(workspace_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: service::list_access(&state, &caller, path_id(&workspace_id)?).await? }))
}

pub async fn put_access(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((workspace_id, project_id)): Path<(String, String)>,
    ApiJson(req): ApiJson<PutAccessRequest>,
) -> AppResult<impl IntoResponse> {
    let (workspace_id, project_id) = (path_id(&workspace_id)?, path_id(&project_id)?);
    Ok(Json(service::put_access(&state, &caller, workspace_id, project_id, req).await?))
}

// ------------------------------------------------------------------ operators

pub async fn admin_list(
    State(state): State<AppState>,
    _operator: OperatorAuth,
    Query(query): Query<AdminListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_list(&state, query).await?))
}

pub async fn admin_get(
    State(state): State<AppState>,
    _operator: OperatorAuth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_get(&state, path_id(&database_id)?).await?))
}

pub async fn admin_update(
    State(state): State<AppState>,
    operator: OperatorAuth,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<AdminUpdateDatabaseRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_update(&state, &operator.caller, path_id(&database_id)?, req).await?))
}

/// Planned work in the database's window (#35).
pub async fn admin_maintenance(
    State(state): State<AppState>,
    operator: OperatorAuth,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<MaintenanceRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_maintenance(&state, &operator.caller, path_id(&database_id)?, req).await?))
}

/// Verify the latest backup now (iteration 8).
pub async fn admin_verify(
    State(state): State<AppState>,
    operator: OperatorAuth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let started = service::admin_verify(&state, &operator.caller, path_id(&database_id)?).await?;
    Ok((StatusCode::ACCEPTED, Json(started)))
}

/// Restore every database of a lost node elsewhere (#43).
pub async fn admin_restore_elsewhere(
    State(state): State<AppState>,
    operator: OperatorAuth,
    Path(node_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_restore_elsewhere(&state, &operator.caller, path_id(&node_id)?).await?))
}

pub async fn admin_cancel_maintenance(
    State(state): State<AppState>,
    operator: OperatorAuth,
    Path(database_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_cancel_maintenance(&state, &operator.caller, path_id(&database_id)?).await?))
}

pub async fn admin_move(
    State(state): State<AppState>,
    operator: OperatorAuth,
    Path(database_id): Path<String>,
    ApiJson(req): ApiJson<MoveDatabaseRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::admin_move(&state, &operator.caller, path_id(&database_id)?, req).await?))
}
