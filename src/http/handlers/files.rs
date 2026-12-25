//! `/v1/files/{token}`: a file for whoever holds its link (`files.rs`). No session is read.

use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::response::Response;
use http::header::HOST;
use http::{HeaderMap, Method};

use crate::error::{AppError, AppResult};
use crate::state::AppState;

pub async fn file(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    token: Result<Path<String>, PathRejection>,
) -> AppResult<Response> {
    let Path(token) = token.map_err(|_| AppError::not_found())?;
    let host = headers.get(HOST).and_then(|host| host.to_str().ok()).unwrap_or_default();
    crate::files::answer(&state, host, &token, method == Method::HEAD).await
}
