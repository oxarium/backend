//! Sandboxes for a project's own code (contract sandboxes.md "From an app"), at the project's address. The calls are the
//! console's. Who makes them is different: whoever has the secret key of one of the project's environments, and it sees
//! no other sandboxes than those that were made with one of them.
//!
//! They come from programs and may last. So they have places and room of their own, and nobody who signs in at that
//! address waits for them.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use http::HeaderMap;
use http::header::{HOST, ORIGIN};
use http::request::Parts;
use tower_http::catch_panic::CatchPanicLayer;

use crate::domain::EnvironmentKind;
use crate::enduser::api::{SentKey, secret_key};
use crate::enduser::browser_key;
use crate::error::{AppError, AppResult};
use crate::http::answers::Answers;
use crate::http::inflight::{self, InFlight, Slot};
use crate::http::{hold, middleware, sandboxes_of_apps};
use crate::repo;
use crate::repo::compute::EnvRow;
use crate::service::sandboxes::{App, allowed};
use crate::state::AppState;

/// So many of them are worked on at once. One that waits for something is none of them.
const AT_ONCE: usize = 256;
/// For their large answers and bodies together.
const ROOM: usize = 24 * 1024 * 1024;

/// Where a request has come in: the label of its host, and the preview that its path names.
#[derive(Clone, Debug)]
pub struct Address {
    pub label: String,
    pub preview: Option<String>,
}

impl Address {
    /// Whether it is that of this environment, whose project may have a label beside its ref.
    fn is_of(&self, env: &EnvRow, api_label: Option<&str>) -> bool {
        let preview = (env.kind == EnvironmentKind::Preview).then_some(env.name.as_str());
        let label = self.label == env.project_ref || Some(self.label.as_str()) == api_label;
        label && self.preview.as_deref() == preview
    }
}

/// Whether what a path names below an environment's address is one of these calls.
pub fn is_one(path: &str) -> bool {
    path.strip_prefix("/v1/sandboxes").is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// All of them, for requests that have an [`Address`].
pub fn router(state: AppState) -> Router {
    let places = InFlight::new("sandboxes of apps", "/v1/", AT_ONCE).with_answers(Answers::of(ROOM));
    sandboxes_of_apps()
        .fallback(|| async { AppError::not_found().into_response() })
        .layer(from_fn_with_state(state.clone(), admit))
        .layer(from_fn_with_state(places, inflight::limit))
        .layer(from_fn_with_state(state.hold.clone(), hold::gate))
        .layer(CatchPanicLayer::custom(|_| AppError::internal("handler panicked").into_response()))
        .layer(from_fn_with_state(state.clone(), middleware::envelope))
        .with_state(state)
}

/// Nothing of a request is read before it is clear who it is from.
async fn admit(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let app = match app_of(&state, &parts).await {
        Ok(app) => app,
        Err(err) => return err.into_response(),
    };
    if let Some(slot) = parts.extensions.get::<Slot>() {
        slot.note_person(app.env.project_id);
    }
    parts.extensions.insert(Arc::new(app));
    next.run(Request::from_parts(parts, body)).await
}

/// The code that has sent the secret key of the environment whose address this is, if its project has sandboxes for it.
async fn app_of(state: &AppState, parts: &Parts) -> AppResult<App> {
    let address = parts.extensions.get::<Address>().ok_or_else(AppError::not_found)?;
    let page = from_page(&parts.headers);
    if page && secret_key(&parts.headers).is_none() {
        // It guesses nothing.
        return Err(AppError::unauthenticated());
    }
    let sent = SentKey::of(state, parts).await?;
    let Some(owner) = &sent.owner else { return Err(sent.refused(state)) };
    let of = repo::sandboxes::rules_of_key(&state.db, owner.key_id).await?;
    let env = repo::compute::environment(&state.db, owner.environment_id).await?;
    let (Some(of), Some(env)) = (of, env) else { return Err(sent.refused(state)) };
    if !address.is_of(&env, of.api_label.as_deref()) {
        return Err(sent.refused(state));
    }
    if page {
        browser_key::tell_of(state, owner.clone());
        return Err(AppError::unauthenticated());
    }
    allowed(Some(of.rules), true)?;
    Ok(App { env, key_id: owner.key_id })
}

/// Whether a page in a browser has sent it. Some programs name as the `Origin` of a WebSocket the address that they
/// call. There is no page at that address, so this is none.
fn from_page(headers: &HeaderMap) -> bool {
    let of = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let own = of(ORIGIN).and_then(|origin| origin.split_once("://")).is_some_and(|(_, host)| of(HOST) == Some(host));
    browser_key::from_browser(headers) && (!own || headers.contains_key("sec-fetch-site"))
}
