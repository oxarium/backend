use serde_json::Value;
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
    let mut rows = repo::audit::list(&state.db, workspace_id, &filter, page.before, page.fetch_limit()).await?;
    for event in &mut rows {
        tenant_metadata(&event.action, &mut event.metadata);
    }
    Ok(Page::from_rows(rows, page, |e| e.id))
}

/// Users never see servers (README "Operators and fleet", prd.md "Cloud plans"):
/// what a workspace's audit (and its database annotations) shows of an event's
/// metadata. Node ids, the nodes of a move and the agent's free-text `detail`
/// stay in the stored event for operators. Done on read, so events written
/// before the rule are covered too.
pub fn tenant_metadata(action: &str, metadata: &mut Value) {
    let Value::Object(map) = metadata else { return };
    if !action.starts_with("database.") {
        return;
    }
    map.remove("node_id");
    if matches!(action, "database.move_started" | "database.moved") {
        map.remove("from");
        map.remove("to");
    }
    if matches!(action, "database.failed" | "database.unarchive_failed") {
        map.remove("detail");
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::tenant_metadata;

    #[test]
    fn database_events_lose_their_nodes() {
        let node = "0190d5f0-0000-7000-8000-000000000001";
        let mut moved = json!({ "from": node, "to": node, "reason": "drain" });
        tenant_metadata("database.moved", &mut moved);
        assert_eq!(moved, json!({ "reason": "drain" }));
        let mut failed = json!({ "node_id": node, "status_message": "crash_loop", "detail": "/var/lib/x" });
        tenant_metadata("database.failed", &mut failed);
        assert_eq!(failed, json!({ "status_message": "crash_loop" }));
        let mut oom = json!({ "node_id": node, "instance_id": node });
        tenant_metadata("database.oom_killed", &mut oom);
        assert_eq!(oom, json!({ "instance_id": node }));
        // Other events keep from/to (a role change, say) and their detail.
        let mut role = json!({ "from": "viewer", "to": "admin" });
        tenant_metadata("member.role_changed", &mut role);
        assert_eq!(role, json!({ "from": "viewer", "to": "admin" }));
    }
}
