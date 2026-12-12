//! GitHub (compute.md "GitHub"): filled in by the GitHub App feature.

use serde_json::Value;
use uuid::Uuid;

use crate::compute::model::SourceInput;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::state::AppState;

fn not_linked() -> AppError {
    AppError::conflict(ErrorCode::RepositoryNotLinked, "The project has no linked repository.")
}

/// The stored source of a `git` build: the linked repository and a commit.
pub async fn git_source(
    _state: &AppState,
    _project_id: Uuid,
    _source: &SourceInput,
    _errors: &mut Vec<FieldError>,
) -> AppResult<Value> {
    Err(not_linked())
}

/// `source` of a build spec for a git build: clone URL, commit and a
/// short-lived read-only token.
pub async fn clone_source(_state: &AppState, _source: &Value) -> AppResult<Value> {
    Err(not_linked())
}
