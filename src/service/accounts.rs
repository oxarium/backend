//! The accounts of one project in the control-plane API (openapi
//! `/v1/projects/{project_id}/users…`): the list and the page of one
//! account. The work is the auth runtime's ([`crate::enduser::accounts`]);
//! an account is found by its id in this project only.

use serde_json::{Value, json};
use uuid::Uuid;

use crate::enduser::accounts::{self, Filter};
use crate::error::{AppError, AppResult};
use crate::policy::Action;
use crate::principal::Caller;
use crate::service::projects::project_access;
use crate::service::users::{ListQuery, open};
use crate::state::AppState;
use crate::validation::{Page, TimePageRequest, Validator};

const SEARCH_MAX: usize = 100;

fn filter(v: &mut Validator, q: ListQuery, page: &TimePageRequest) -> Filter {
    let search = q.search.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
    if search.as_ref().is_some_and(|s| s.chars().count() > SEARCH_MAX || s.chars().any(char::is_control)) {
        v.error("search", "invalid_format");
    }
    let status = match q.status.as_deref() {
        None => None,
        Some(s @ ("active" | "unconfirmed" | "anonymous" | "banned")) => Some(s.to_owned()),
        Some(_) => {
            v.error("status", "invalid_value");
            None
        }
    };
    let attribute = crate::enduser::api::attribute_filter(v, q.attribute, q.value);
    Filter { search, status, attribute, before: page.before, limit: page.fetch_limit() }
}

/// `GET /v1/projects/{id}/users`: the project's accounts, by when they
/// joined, then by id, the newest first; the total on the first page.
pub async fn list(state: &AppState, caller: &Caller, project_id: Uuid, q: ListQuery) -> AppResult<Value> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::EndUserRead, project.id)?;
    let mut v = Validator::new();
    let page = TimePageRequest::parse(&mut v, q.limit.as_deref(), q.cursor.as_deref());
    let f = filter(&mut v, q, &page);
    v.finish()?;
    let mut conn = open(state, project.workspace_id).await?;
    let listed = accounts::list(&mut conn, project.id, &f).await?;
    drop(conn);
    let first = f.before.is_none();
    let page = Page::from_rows_by_time(listed.rows, page, |row| Page::<Value>::json_key(row, "joined_at"));
    let mut answer = json!({ "data": page.data, "next_cursor": page.next_cursor });
    if let (true, Some(total)) = (first, listed.total) {
        answer["total"] = json!(total);
    }
    Ok(answer)
}

/// `GET /v1/projects/{id}/users/{user_id}`: one account by its id in this
/// project; another project's, a person's id and an unknown one: `404`.
pub async fn detail(state: &AppState, caller: &Caller, project_id: Uuid, id: Uuid) -> AppResult<Value> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::EndUserRead, project.id)?;
    let mut conn = open(state, project.workspace_id).await?;
    accounts::detail(&mut conn, project.id, id).await?.ok_or_else(AppError::not_found)
}
