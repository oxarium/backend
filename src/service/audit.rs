use uuid::Uuid;

use crate::error::AppResult;
use crate::models::AuditEvent;
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::repo::{self, audit::Filter};
use crate::state::AppState;
use crate::validation::{Page, PageRequest};

pub async fn list(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    mut filter: Filter,
    page: PageRequest,
) -> AppResult<Page<AuditEvent>> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::AuditRead)?;
    // Project-restricted tokens only see their project's events.
    if let Some(pinned) = access.project_filter() {
        if filter.project_id.is_some_and(|requested| requested != pinned) {
            return Ok(Page { data: Vec::new(), next_cursor: None });
        }
        filter.project_id = Some(pinned);
    }
    state.audit_queue.flushed_within(crate::audit_queue::READ_WAIT).await;
    let rows = repo::audit::list(&state.db, workspace_id, &filter, page.before, page.fetch_limit()).await?;
    Ok(Page::from_rows(rows, page, |e| e.id))
}
