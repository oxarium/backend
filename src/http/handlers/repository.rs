//! The repository of a project (`contract/compute.md` "GitHub", "Any other Git").

use axum::Json;
use axum::extract::{Path, Request, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::header::CONTENT_TYPE;
use serde_json::json;

use crate::enduser::limits::address_key;
use crate::error::AppResult;
use crate::git::push::{Event, Proof};
use crate::http::bodies;
use crate::http::extract::{ApiJson, Auth, client_ip};
use crate::http::handlers::path_id;
use crate::service::{git, repository};
use crate::state::AppState;

pub async fn get_link(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(repository::get_link(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn put_link(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<repository::LinkRepositoryRequest>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(repository::put_link(&state, &caller, path_id(&project_id)?, req).await?))
}

pub async fn delete_link(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<StatusCode> {
    repository::delete_link(&state, &caller, path_id(&project_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn new_webhook_secret(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let made = git::new_webhook_secret(&state, &caller, path_id(&project_id)?).await?;
    Ok((StatusCode::CREATED, Json(made)))
}

pub async fn forget_host_key(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<StatusCode> {
    git::forget_host_key(&state, &caller, path_id(&project_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The longest of the header lines that a message is read by.
const HEADER_MAX: usize = 256;

/// `POST /webhooks/git/{link_id}`: no session, no token; the secret of the link is the proof. Anybody can send something
/// here: what can be refused without its body is, and the bytes of the others are counted for as long as they are held.
pub async fn webhook(
    State(state): State<AppState>,
    Path(link_id): Path<String>,
    req: Request,
) -> Result<Response, Response> {
    let link_id = path_id(&link_id).map_err(IntoResponse::into_response)?;
    let (parts, body) = req.into_parts();
    let message = {
        let header = |name: &str| {
            let value = parts.headers.get(name)?.to_str().ok()?;
            (value.len() <= HEADER_MAX).then(|| value.to_owned())
        };
        let is_form = header(CONTENT_TYPE.as_str())
            .is_some_and(|kind| kind.to_ascii_lowercase().starts_with("application/x-www-form-urlencoded"));
        git::Message { proof: Proof::read(&header), event: Event::read(&header), is_form }
    };
    let to = git::listening(&state, link_id, &message).await.map_err(IntoResponse::into_response)?;
    let from = address_key(client_ip(&parts, &state));
    // The rest of the head is not kept while the body arrives.
    drop(parts);
    let read = state.bodies.read(body, git::WEBHOOK_BODY_MAX, from, bodies::DEADLINE).await;
    let (body, _held) = read.map_err(IntoResponse::into_response)?;
    let deployment = match git::webhook(&state, to, &message, &body).await.map_err(IntoResponse::into_response)? {
        git::Started::Nothing => return Ok(StatusCode::NO_CONTENT.into_response()),
        git::Started::Deployment(id) => Some(id),
        git::Started::Later => None,
    };
    Ok((StatusCode::ACCEPTED, Json(json!({ "deployment_id": deployment }))).into_response())
}
