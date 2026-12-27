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
//!
//! A payload holds what an account's own user has written, and stays text
//! here: parsed, it may take a hundred times as much memory.

use serde::Deserialize;
use serde_json::Value;
use sqlx::{Connection, PgConnection};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::enduser::profile::Metadata;
use crate::error::AppResult;
use crate::state::AppState;
use crate::webhooks::{BODY_MAX, NewEvent, enqueue, is_event_type};
use crate::wsdb::{epoch, statement};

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

crate::columns! {
    struct Row() {
        id: Uuid = "id",
        created_at: OffsetDateTime = epoch("created_at"),
        event_type: String = "type",
        project_id: Option<Uuid> = "project_id",
        /// JSON; `None` when it is longer than [`PAYLOAD_MAX`].
        payload: Option<String> = "payload",
    }
}

/// The columns of a [`Row`], in its order.
type Columns = (Uuid, OffsetDateTime, String, Option<Uuid>, Option<String>);

/// Rows moved per call.
pub const BATCH: i64 = 200;
/// And bytes of their payloads.
const BATCH_BYTES: i64 = 1024 * 1024;
/// A longer payload is not read: no body that may be sent comes of it, even without the spaces that Postgres writes.
const PAYLOAD_MAX: i64 = 2 * BODY_MAX as i64;
// The oldest row alone always fits.
const _: () = assert!(PAYLOAD_MAX <= BATCH_BYTES);

/// The next rows of `table`, locked, oldest first, with these `columns`: [`BATCH`] (`$1`) at most, and no more than
/// [`BATCH_BYTES`] (`$2`) of payloads; [`PAYLOAD_MAX`] is `$3`.
fn batch_sql(table: OutboxTable, columns: &str) -> String {
    format!(
        "WITH waiting AS MATERIALIZED (SELECT id, created_at, type, project_id, payload FROM {table} \
                                     ORDER BY created_at, id LIMIT $1::bigint FOR UPDATE SKIP LOCKED), \
              texts AS MATERIALIZED (SELECT id, created_at, type, project_id, payload::text AS payload FROM waiting), \
              kept AS (SELECT id, created_at, type, project_id, \
                               CASE WHEN octet_length(payload) <= $3::bigint THEN payload END AS payload FROM texts), \
              sums AS (SELECT *, coalesce(sum(octet_length(payload)) OVER (ORDER BY created_at, id), 0) AS bytes \
                         FROM kept) \
         SELECT {columns} FROM sums WHERE bytes <= $2::bigint ORDER BY created_at, id",
        table = table.name()
    )
}

/// What a payload says.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Payload {
    data: Metadata,
    subject: Value,
    environment_id: Value,
}

/// Moves the next rows of `table` ([`batch_sql`]) from the Workspace DB connection
/// `ws` into the control plane, oldest first. The control-plane transaction
/// commits before the rows are deleted; after a crash in between the rows
/// are moved again, and because an event's id is derived from the outbox
/// row and the environment ([`event_id_for`]) the second copy is dropped.
/// Returns how many rows were moved. `workspace` is the one whose database
/// `ws` is: a row that names a project of another workspace is dropped.
pub async fn relay(state: &AppState, workspace: Uuid, ws: &mut PgConnection, table: OutboxTable) -> AppResult<usize> {
    let mut ws_tx = ws.begin().await?;
    let sql = batch_sql(table, "id, created_at, type, project_id, payload");
    let rows: Vec<Columns> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(BATCH)
        .bind(BATCH_BYTES)
        .bind(PAYLOAD_MAX)
        .fetch_all(&mut *ws_tx)
        .await?;
    if rows.is_empty() {
        return Ok(0);
    }
    let rows: Vec<Row> = rows
        .into_iter()
        .map(|(id, created_at, event_type, project_id, payload)| Row {
            id,
            created_at,
            event_type,
            project_id,
            payload,
        })
        .collect();
    enqueue_rows(state, workspace, &rows).await?;
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {} WHERE id = ANY($1)", table.name())))
        .bind(&ids)
        .execute(&mut *ws_tx)
        .await?;
    ws_tx.commit().await?;
    Ok(rows.len())
}

/// What one call moved.
pub struct Moved {
    pub rows: usize,
    /// Its batch was full: more rows may wait.
    pub more: bool,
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
) -> AppResult<Moved> {
    ws.begin().await?;
    let mut rows = Vec::new();
    let sql = batch_sql(table, &Row::select());
    ws.run_each(&[statement(&sql, crate::params![BATCH, BATCH_BYTES, PAYLOAD_MAX])], |row: Row| {
        rows.push(row);
        Ok(())
    })
    .await?;
    if rows.is_empty() {
        ws.rollback().await?;
        return Ok(Moved { rows: 0, more: false });
    }
    let bytes: usize = rows.iter().filter_map(|r| r.payload.as_ref()).map(String::len).sum();
    let more = rows.len() as i64 == BATCH || bytes as i64 > BATCH_BYTES - PAYLOAD_MAX;
    enqueue_rows(state, workspace, &rows).await?;
    let ids: Vec<String> = rows.iter().map(|r| r.id.to_string()).collect();
    ws.execute(
        &format!("DELETE FROM {} WHERE id = ANY(string_to_array($1, ',')::uuid[])", table.name()),
        crate::params![ids.join(",")],
    )
    .await?;
    ws.commit().await?;
    Ok(Moved { rows: rows.len(), more })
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
                    payload: r.payload.as_deref().unwrap_or_default(),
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
        let payload = row.payload.as_deref().and_then(|payload| serde_json::from_str::<Payload>(payload).ok());
        let Some(payload) = payload else {
            tracing::warn!(outbox_id = %row.id, event_type = %row.event_type, "outbox row without data for an event dropped");
            continue;
        };
        let only = payload.environment_id.as_str().and_then(|s| s.parse::<Uuid>().ok());
        for (environment_id, owner) in &environments {
            if *owner != project_id || only.is_some_and(|e| e != *environment_id) {
                continue;
            }
            let event = NewEvent {
                id: Some(event_id_for(row.id, *environment_id)),
                event_type: &row.event_type,
                environment_id: *environment_id,
                subject: payload.subject.as_str(),
                data: &payload.data,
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
