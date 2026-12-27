//! Append-only audit log (UPDATE/DELETE/TRUNCATE are rejected by a trigger).
//! Metadata must never contain secrets: callers only pass ids, names, keys,
//! roles and flags.

use serde_json::Value;
use sqlx::{FromRow, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{Actor, ActorType};
use crate::models::{AuditEvent, AuditResource};

pub struct Resource<'a> {
    pub kind: &'static str,
    pub id: Option<String>,
    pub name: &'a str,
}

impl<'a> Resource<'a> {
    pub fn new(kind: &'static str, id: Uuid, name: &'a str) -> Self {
        Self { kind, id: Some(id.to_string()), name }
    }
}

pub struct NewEvent<'a> {
    pub workspace_id: Option<Uuid>,
    pub actor: &'a Actor,
    pub action: &'static str,
    pub resource: Option<Resource<'a>>,
    pub project_id: Option<Uuid>,
    pub ip: Option<&'a str>,
    pub metadata: Value,
    /// `X-Change-Reason`, merged into `metadata.reason`.
    pub reason: Option<&'a str>,
}

impl NewEvent<'_> {
    /// `metadata` with the request's reason and agent note (AG-05) merged in.
    fn metadata_with_reason(&self) -> std::borrow::Cow<'_, Value> {
        let note = crate::service::agent_note();
        match &self.metadata {
            Value::Object(map) if self.reason.is_some() || note.is_some() => {
                let mut map = map.clone();
                if let Some(reason) = self.reason {
                    map.insert("reason".into(), Value::String(reason.to_owned()));
                }
                if let Some(note) = note {
                    for (key, value) in [("agent", &note.agent), ("prompt", &note.prompt)] {
                        if let Some(value) = value {
                            map.insert(key.into(), Value::String(value.clone()));
                        }
                    }
                }
                std::borrow::Cow::Owned(Value::Object(map))
            }
            _ => std::borrow::Cow::Borrowed(&self.metadata),
        }
    }
}

pub async fn insert(db: impl PgExecutor<'_>, e: &NewEvent<'_>) -> Result<(), sqlx::Error> {
    // Events that may fire or resolve an alert, or that are news (OB-02): look soon.
    if matches!(
        e.action,
        "deployment.failed"
            | "deployment.ready"
            | "database.failed"
            | "database.ready"
            | "webhook.disabled"
            | "ledger.integrity_failed"
            | "approval.requested"
            | "app.backup_damaged"
    ) {
        crate::alerts::poke();
    }
    // What an add-on does happened in the project and the environment that it was added to: whoever writes the event
    // names the ones that it is inside, which nobody else knows, and here they become the others and its `addon_id`.
    let result = sqlx::query(
        "INSERT INTO audit_events (workspace_id, actor_type, actor_id, actor_name, action, resource_type, \
                                   resource_id, resource_name, project_id, ip, metadata) \
         SELECT $1, $2, $3, $4, $5, CASE WHEN a.id::text = $7 THEN 'addon' ELSE $6 END, \
                CASE WHEN a.inside_id::text = $7 THEN a.environment_id::text ELSE $7 END, $8, \
                COALESCE(e.project_id, $9), $10, \
                CASE WHEN a.id IS NULL THEN $11 \
                     WHEN $11 ? 'environment_id' \
                     THEN $11 || jsonb_build_object('addon_id', a.id, 'environment_id', a.environment_id) \
                     ELSE $11 || jsonb_build_object('addon_id', a.id) END \
         FROM (VALUES ($9::uuid)) AS named (project_id) \
         LEFT JOIN addons a ON a.id = named.project_id LEFT JOIN environments e ON e.id = a.environment_id",
    )
    .bind(e.workspace_id)
    .bind(e.actor.kind.as_str())
    .bind(e.actor.id)
    .bind(&e.actor.name)
    .bind(e.action)
    .bind(e.resource.as_ref().map(|r| r.kind))
    .bind(e.resource.as_ref().and_then(|r| r.id.as_deref()))
    .bind(e.resource.as_ref().map(|r| r.name))
    .bind(e.project_id)
    .bind(e.ip)
    .bind(e.metadata_with_reason().as_ref())
    .execute(db)
    .await;
    noted(result)
}

/// An event moved from a Workspace DB's outbox (an admin call's): written
/// with the outbox row's id (a uuidv7) and the time of the change, once:
/// a relay that dies between its two commits sends the row again, and the
/// second insert does nothing.
pub async fn insert_relayed(
    db: impl PgExecutor<'_>,
    id: Uuid,
    occurred_at: OffsetDateTime,
    e: &NewEvent<'_>,
) -> Result<(), sqlx::Error> {
    let result = sqlx::query(
        "INSERT INTO audit_events (id, occurred_at, workspace_id, actor_type, actor_id, actor_name, action, \
                                   resource_type, resource_id, resource_name, project_id, ip, metadata) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(occurred_at)
    .bind(e.workspace_id)
    .bind(e.actor.kind.as_str())
    .bind(e.actor.id)
    .bind(&e.actor.name)
    .bind(e.action)
    .bind(e.resource.as_ref().map(|r| r.kind))
    .bind(e.resource.as_ref().and_then(|r| r.id.as_deref()))
    .bind(e.resource.as_ref().map(|r| r.name))
    .bind(e.project_id)
    .bind(e.ip)
    .bind(e.metadata_with_reason().as_ref())
    .execute(db)
    .await;
    noted(result)
}

/// Marks the request as one that may commit a change (a pool timeout after
/// it then stays `500`, http::inflight), unless the statement never reached
/// the database: a pool timeout here sent nothing, so the request recorded
/// nothing and is safe to send again (`503 overloaded`).
pub(crate) fn noted<T>(result: Result<T, sqlx::Error>) -> Result<(), sqlx::Error> {
    if !matches!(result, Err(sqlx::Error::PoolTimedOut)) {
        crate::http::inflight::note_change_recorded();
    }
    result.map(|_| ())
}

/// Account-level events (login, MFA, password) are written once into every
/// workspace the account belongs to, so each workspace's admins see their
/// members' security events; an account without workspaces gets one
/// instance-level row (`workspace_id` NULL).
pub async fn insert_for_account(
    db: impl PgExecutor<'_>,
    account_id: Uuid,
    e: &NewEvent<'_>,
) -> Result<(), sqlx::Error> {
    let result = sqlx::query(
        "INSERT INTO audit_events (workspace_id, actor_type, actor_id, actor_name, action, resource_type, \
                                   resource_id, resource_name, project_id, ip, metadata) \
         SELECT t.workspace_id, $2, $3, $4, $5, $6, $7, $8, NULL, $9, $10 \
         FROM (SELECT workspace_id FROM memberships WHERE account_id = $1 \
               UNION ALL \
               SELECT NULL::uuid WHERE NOT EXISTS (SELECT 1 FROM memberships WHERE account_id = $1)) t",
    )
    .bind(account_id)
    .bind(e.actor.kind.as_str())
    .bind(e.actor.id)
    .bind(&e.actor.name)
    .bind(e.action)
    .bind(e.resource.as_ref().map(|r| r.kind))
    .bind(e.resource.as_ref().and_then(|r| r.id.as_deref()))
    .bind(e.resource.as_ref().map(|r| r.name))
    .bind(e.ip)
    .bind(e.metadata_with_reason().as_ref())
    .execute(db)
    .await;
    noted(result)
}

#[derive(FromRow)]
struct AuditRow {
    id: Uuid,
    occurred_at: OffsetDateTime,
    actor_type: String,
    actor_id: Option<Uuid>,
    actor_name: String,
    action: String,
    resource_type: Option<String>,
    resource_id: Option<String>,
    resource_name: Option<String>,
    project_id: Option<Uuid>,
    ip: Option<String>,
    metadata: Value,
}

impl From<AuditRow> for AuditEvent {
    fn from(r: AuditRow) -> Self {
        let resource = r.resource_type.map(|kind| AuditResource {
            kind,
            id: r.resource_id,
            name: r.resource_name.unwrap_or_default(),
        });
        AuditEvent {
            id: r.id,
            occurred_at: r.occurred_at,
            actor: Actor::from_columns(&r.actor_type, r.actor_id, r.actor_name),
            action: r.action,
            resource,
            project_id: r.project_id,
            ip: r.ip,
            metadata: r.metadata,
        }
    }
}

pub struct Filter {
    pub action_prefix: Option<String>,
    pub actor_type: Option<ActorType>,
    pub project_id: Option<Uuid>,
}

/// Escapes LIKE metacharacters so the filter is a literal prefix.
fn like_prefix(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 1);
    for c in prefix.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

pub async fn list(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    filter: &Filter,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<AuditEvent>, sqlx::Error> {
    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT id, occurred_at, actor_type, actor_id, actor_name, action, resource_type, resource_id, \
                resource_name, project_id, ip, metadata \
         FROM audit_events \
         WHERE workspace_id = $1 \
           AND ($2::uuid IS NULL OR id < $2) \
           AND ($3::text IS NULL OR action LIKE $3) \
           AND ($4::text IS NULL OR actor_type = $4) \
           AND ($5::uuid IS NULL OR project_id = $5) \
         ORDER BY id DESC LIMIT $6",
    )
    .bind(workspace_id)
    .bind(before)
    .bind(filter.action_prefix.as_deref().map(like_prefix))
    .bind(filter.actor_type.map(|t| t.as_str()))
    .bind(filter.project_id)
    .bind(limit)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(AuditEvent::from).collect())
}

/// Instance-level events (no workspace): fleet and operators.
pub async fn list_instance(
    db: impl PgExecutor<'_>,
    action_prefix: Option<&str>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Vec<AuditEvent>, sqlx::Error> {
    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT id, occurred_at, actor_type, actor_id, actor_name, action, resource_type, resource_id, \
                resource_name, project_id, ip, metadata \
         FROM audit_events \
         WHERE workspace_id IS NULL \
           AND ($1::uuid IS NULL OR id < $1) \
           AND ($2::text IS NULL OR action LIKE $2) \
         ORDER BY id DESC LIMIT $3",
    )
    .bind(before)
    .bind(action_prefix.map(like_prefix))
    .bind(limit)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(AuditEvent::from).collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn like_prefix_escapes() {
        assert_eq!(super::like_prefix("variable."), "variable.%");
        assert_eq!(super::like_prefix("a%b_c\\"), "a\\%b\\_c\\\\%");
    }
}
