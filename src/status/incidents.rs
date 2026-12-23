//! Incidents on the status page: written by instance operators, never by
//! the automatic checks.

use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::COMPONENTS;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;
use crate::validation::Validator;

const STATES: [&str; 4] = ["investigating", "identified", "monitoring", "resolved"];

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    title: String,
    components: Vec<String>,
    status: String,
    started_at: OffsetDateTime,
    resolved_at: Option<OffsetDateTime>,
}

async fn views(db: &crate::pool::Db, rows: Vec<Row>) -> Result<Vec<Value>, sqlx::Error> {
    let ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let updates: Vec<(Uuid, OffsetDateTime, String, String)> = sqlx::query_as(
        "SELECT incident_id, at, status, message FROM status_incident_updates WHERE incident_id = ANY($1) \
          ORDER BY at, id",
    )
    .bind(&ids)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let updates: Vec<Value> = updates
                .iter()
                .filter(|(id, ..)| *id == r.id)
                .map(|(_, at, status, message)| json!({ "at": rfc3339(*at), "status": status, "message": message }))
                .collect();
            json!({
                "id": r.id, "title": r.title, "components": r.components, "status": r.status,
                "started_at": rfc3339(r.started_at), "resolved_at": r.resolved_at.map(rfc3339), "updates": updates,
            })
        })
        .collect())
}

/// Open incidents, newest first.
pub async fn open(state: &AppState) -> Result<Vec<Value>, sqlx::Error> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, title, components, status, started_at, resolved_at FROM status_incidents \
          WHERE resolved_at IS NULL ORDER BY started_at DESC, id DESC LIMIT 20",
    )
    .fetch_all(&state.db)
    .await?;
    views(&state.db, rows).await
}

async fn one(state: &AppState, id: Uuid) -> AppResult<Value> {
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, title, components, status, started_at, resolved_at FROM status_incidents WHERE id = $1",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    views(&state.db, rows).await?.pop().ok_or_else(AppError::not_found)
}

fn state_of(v: &mut Validator, raw: Option<&str>) -> String {
    let Some(raw) = v.required("status", raw) else { return String::new() };
    if !STATES.contains(&raw) {
        v.error("status", "invalid_format");
    }
    raw.to_owned()
}

fn message_of(v: &mut Validator, raw: Option<&str>) -> String {
    v.name("message", raw, 1000)
}

#[derive(Debug, Deserialize)]
pub struct NewIncident {
    pub title: Option<String>,
    pub components: Option<Vec<String>>,
    pub status: Option<String>,
    pub message: Option<String>,
}

pub async fn create(state: &AppState, caller: &Caller, req: NewIncident) -> AppResult<Value> {
    let mut v = Validator::new();
    let title = v.name("title", req.title.as_deref(), 120);
    let mut components: Vec<String> = Vec::new();
    match &req.components {
        None => v.error("components", "required"),
        Some(list) if list.is_empty() => v.error("components", "too_short"),
        Some(list) => {
            for (i, c) in list.iter().enumerate() {
                if !COMPONENTS.contains(&c.as_str()) {
                    v.error(&format!("components[{i}]"), "invalid_format");
                } else if !components.contains(c) {
                    components.push(c.clone());
                }
            }
        }
    }
    let status = state_of(&mut v, req.status.as_deref());
    let message = message_of(&mut v, req.message.as_deref());
    v.finish()?;
    let id = Uuid::now_v7();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO status_incidents (id, title, components, status, resolved_at) \
         VALUES ($1, $2, $3, $4, CASE WHEN $4 = 'resolved' THEN now() END)",
    )
    .bind(id)
    .bind(&title)
    .bind(&components)
    .bind(&status)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO status_incident_updates (id, incident_id, status, message) VALUES ($1, $2, $3, $4)")
        .bind(Uuid::now_v7())
        .bind(id)
        .bind(&status)
        .bind(&message)
        .execute(&mut *tx)
        .await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "status.incident_opened")
            .resource(Resource::new("status_incident", id, &title))
            .meta(json!({ "components": components, "status": status })),
    )
    .await?;
    tx.commit().await?;
    super::poke();
    one(state, id).await
}

#[derive(Debug, Deserialize)]
pub struct IncidentUpdate {
    pub status: Option<String>,
    pub message: Option<String>,
}

pub async fn add_update(state: &AppState, caller: &Caller, id: Uuid, req: IncidentUpdate) -> AppResult<Value> {
    let mut v = Validator::new();
    let status = state_of(&mut v, req.status.as_deref());
    let message = message_of(&mut v, req.message.as_deref());
    v.finish()?;
    let mut tx = state.db.begin().await?;
    let current: Option<(String, Option<OffsetDateTime>)> =
        sqlx::query_as("SELECT title, resolved_at FROM status_incidents WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    let (title, resolved_at) = current.ok_or_else(AppError::not_found)?;
    if resolved_at.is_some() {
        return Err(AppError::conflict(ErrorCode::Conflict, "The incident is resolved; open a new one."));
    }
    sqlx::query(
        "UPDATE status_incidents SET status = $2, resolved_at = CASE WHEN $2 = 'resolved' THEN now() END WHERE id = $1",
    )
    .bind(id)
    .bind(&status)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO status_incident_updates (id, incident_id, status, message) VALUES ($1, $2, $3, $4)")
        .bind(Uuid::now_v7())
        .bind(id)
        .bind(&status)
        .bind(&message)
        .execute(&mut *tx)
        .await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "status.incident_updated")
            .resource(Resource::new("status_incident", id, &title))
            .meta(json!({ "status": status })),
    )
    .await?;
    tx.commit().await?;
    super::poke();
    one(state, id).await
}
