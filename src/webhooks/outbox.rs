//! Moves events from a Workspace DB outbox into the control plane's queue
//! (auth.md "Delivery": "written to `auth_private.outbox` in the same
//! transaction as the change, moved to the control plane within seconds
//! and deleted there").
//!
//! An outbox table has the columns `id uuid`, `type text`,
//! `project_id uuid`, `payload jsonb`, `created_at timestamptz` (other
//! columns are ignored). `payload` is
//! `{ "data": {…}, "subject": "…"?, "environment_id": "…"? }`: without an
//! environment the event goes to every environment of the project. Billing
//! can use the same shape in its own schema.

use serde_json::Value;
use sqlx::{Connection, FromRow, PgConnection};
use uuid::Uuid;

use crate::error::AppResult;
use crate::state::AppState;
use crate::webhooks::{NewEvent, enqueue, is_event_type};

/// Outbox tables this relay reads (a closed list: the name is put into SQL).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboxTable {
    Auth,
}

impl OutboxTable {
    fn name(self) -> &'static str {
        match self {
            Self::Auth => "auth_private.outbox",
        }
    }
}

#[derive(FromRow)]
struct Row {
    id: Uuid,
    created_at: time::OffsetDateTime,
    #[sqlx(rename = "type")]
    event_type: String,
    project_id: Option<Uuid>,
    payload: Value,
}

/// Rows moved per call.
pub const BATCH: i64 = 200;

/// Moves up to [`BATCH`] rows of `table` from the Workspace DB connection
/// `ws` into the control plane, oldest first. The control-plane transaction
/// commits before the rows are deleted; after a crash in between the rows
/// are moved again, and because an event's id is derived from the outbox
/// row and the environment ([`event_id_for`]) the second copy is dropped.
/// Returns how many rows were moved. `workspace` is the one whose database
/// `ws` is: a row that names a project of another workspace is dropped.
pub async fn relay(state: &AppState, workspace: Uuid, ws: &mut PgConnection, table: OutboxTable) -> AppResult<usize> {
    let mut ws_tx = ws.begin().await?;
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT id, created_at, type, project_id, payload FROM {} \
          ORDER BY created_at, id LIMIT $1 FOR UPDATE SKIP LOCKED",
        table.name()
    )))
    .bind(BATCH)
    .fetch_all(&mut *ws_tx)
    .await?;
    if rows.is_empty() {
        return Ok(0);
    }
    enqueue_rows(state, workspace, &rows).await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {} WHERE id = ANY($1)", table.name())))
        .bind(&ids)
        .execute(&mut *ws_tx)
        .await?;
    ws_tx.commit().await?;
    Ok(rows.len())
}

#[derive(serde::Deserialize)]
struct JsonRow {
    id: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    created_at: time::OffsetDateTime,
    #[serde(rename = "type")]
    event_type: String,
    project_id: Option<Uuid>,
    payload: Value,
}

/// [`relay`] over a Workspace DB connection of [`crate::wsdb`] (the way the
/// control plane reaches a Workspace DB in production: as `platform`
/// through a DB router). Same rules: the control-plane commit comes first,
/// then the rows are deleted.
pub async fn relay_wsdb(
    state: &AppState,
    workspace: Uuid,
    ws: &mut crate::wsdb::Conn,
    table: OutboxTable,
) -> AppResult<usize> {
    ws.begin().await?;
    let rows: Vec<JsonRow> = ws
        .query(
            &format!(
                "SELECT jsonb_build_object('id', o.id, 'created_at', o.created_at, 'type', o.type, \
                                          'project_id', o.project_id, 'payload', o.payload) \
                   FROM {} o ORDER BY o.created_at, o.id LIMIT $1::bigint FOR UPDATE SKIP LOCKED",
                table.name()
            ),
            crate::params![BATCH],
        )
        .await?;
    if rows.is_empty() {
        ws.rollback().await?;
        return Ok(0);
    }
    let rows: Vec<Row> = rows
        .into_iter()
        .map(|r| Row {
            id: r.id,
            created_at: r.created_at,
            event_type: r.event_type,
            project_id: r.project_id,
            payload: r.payload,
        })
        .collect();
    enqueue_rows(state, workspace, &rows).await?;
    let ids: Vec<String> = rows.iter().map(|r| r.id.to_string()).collect();
    ws.execute(
        &format!("DELETE FROM {} WHERE id = ANY(string_to_array($1, ',')::uuid[])", table.name()),
        crate::params![ids.join(",")],
    )
    .await?;
    ws.commit().await?;
    Ok(rows.len())
}

/// Queues the events of outbox rows in one control-plane transaction.
/// Only projects of `workspace` count, whose database the rows came from:
/// a row naming another workspace's project is dropped, for audit and
/// webhooks alike.
async fn enqueue_rows(state: &AppState, workspace: Uuid, rows: &[Row]) -> AppResult<()> {
    use crate::enduser::gotrue::admin::audit;
    let projects: Vec<Uuid> = rows.iter().filter_map(|r| r.project_id).collect();
    let mut cp = state.db.begin().await?;
    // What is for the audit log goes there, under the workspace the control
    // plane knows for its project. Without one it is about a person of this.
    if rows.iter().any(|r| audit::is_audit(&r.event_type)) {
        let owners: Vec<(Uuid, Uuid)> =
            sqlx::query_as("SELECT id, workspace_id FROM projects WHERE id = ANY($1) AND workspace_id = $2")
                .bind(&projects)
                .bind(workspace)
                .fetch_all(&mut *cp)
                .await?;
        let audited: Vec<_> = rows
            .iter()
            .filter(|r| audit::is_audit(&r.event_type))
            .filter_map(|r| {
                let workspace = match r.project_id {
                    Some(project_id) => owners.iter().find(|(p, _)| *p == project_id)?.1,
                    None => workspace,
                };
                let row = audit::Row {
                    id: r.id,
                    created_at: r.created_at,
                    project_id: r.project_id,
                    event_type: &r.event_type,
                    payload: &r.payload,
                };
                Some((row, workspace))
            })
            .collect();
        audit::record_rows(&mut cp, &audited).await?;
    }
    // Every environment of the projects concerned, in one query.
    let environments: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT e.id, e.project_id FROM environments e JOIN projects p ON p.id = e.project_id \
              WHERE e.project_id = ANY($1) AND p.workspace_id = $2",
    )
    .bind(&projects)
    .bind(workspace)
    .fetch_all(&mut *cp)
    .await?;
    let empty = Value::Object(serde_json::Map::new());
    for row in rows {
        if audit::is_audit(&row.event_type) {
            continue;
        }
        let Some(project_id) = row.project_id else {
            tracing::warn!(outbox_id = %row.id, "outbox row without a project dropped");
            continue;
        };
        if !is_event_type(&row.event_type) {
            tracing::warn!(outbox_id = %row.id, "outbox row with an invalid type dropped");
            continue;
        }
        let data = row.payload.get("data").unwrap_or(&empty);
        let subject = row.payload.get("subject").and_then(Value::as_str);
        let only = row.payload.get("environment_id").and_then(Value::as_str).and_then(|s| s.parse::<Uuid>().ok());
        for (environment_id, owner) in &environments {
            if *owner != project_id || only.is_some_and(|e| e != *environment_id) {
                continue;
            }
            let event = NewEvent {
                id: Some(event_id_for(row.id, *environment_id)),
                event_type: &row.event_type,
                environment_id: *environment_id,
                subject,
                data,
            };
            enqueue(&mut cp, &event).await?;
        }
    }
    cp.commit().await?;
    Ok(())
}

/// The event id of an outbox row for one environment: the same on every
/// relay of that row (SHA-256 of both ids, as a version-8 UUID).
pub fn event_id_for(outbox_id: Uuid, environment_id: Uuid) -> Uuid {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(outbox_id.as_bytes());
    hasher.update(environment_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ids_are_stable_per_row_and_environment() {
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        assert_eq!(event_id_for(a, b), event_id_for(a, b));
        assert_ne!(event_id_for(a, b), event_id_for(b, a));
        assert_eq!(event_id_for(a, b).get_version_num(), 8);
    }
}
