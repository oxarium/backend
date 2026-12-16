//! Analytics annotations (contract insights.md "Answers"): notes on a date,
//! and the project's deployments to production, which appear by themselves.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{Date, Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::{AppError, AppResult, FieldError};
use crate::models::DataList;
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::analytics_annotations::{AnnotationRow, DeployRow, NewAnnotation};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::analytics::ensure_enabled;
use crate::service::projects::project_access;
use crate::state::AppState;

/// Notes a project keeps.
pub const MAX_NOTES: i64 = 1000;
/// Characters in a note.
pub const MAX_TEXT: usize = 280;
/// Days a listing spans at most.
const MAX_SPAN_DAYS: i64 = 400;

#[derive(Debug, Serialize)]
pub struct Annotation {
    /// The note's id, or the deployment's.
    pub id: Uuid,
    /// `note` or `deployment`.
    pub kind: &'static str,
    /// The local date in the project's time zone.
    pub date: String,
    pub text: String,
    /// When the deployment went live, or when the note was written.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub created_by: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment: Option<Value>,
}

fn day(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

fn parse_day(field: &'static str, text: &str) -> AppResult<Date> {
    let format = time::macros::format_description!("[year]-[month]-[day]");
    Date::parse(text, &format).map_err(|_| AppError::field(field, "invalid_format"))
}

fn note(row: AnnotationRow) -> Annotation {
    Annotation {
        id: row.id,
        kind: "note",
        date: day(row.on_date),
        text: row.body,
        at: row.created_at,
        created_by: json!({ "type": row.created_by_type, "name": row.created_by_name }),
        deployment: None,
    }
}

fn deployment(row: DeployRow) -> Annotation {
    let git = row.git.unwrap_or(Value::Null);
    let message = git["message"].as_str().and_then(|m| m.lines().next()).map(str::to_owned);
    let what = match row.source_kind.as_deref() {
        Some("rollback") => "Rollback",
        Some("promote") => "Promotion",
        Some("restart") => "Restart",
        _ => "Deployment",
    };
    let text = match message {
        Some(m) if !m.is_empty() => format!("{what} #{}: {}", row.number, m.chars().take(120).collect::<String>()),
        _ => format!("{what} #{}", row.number),
    };
    let sha = git["sha"].as_str().map(|s| s.chars().take(12).collect::<String>());
    Annotation {
        id: row.id,
        kind: "deployment",
        date: day(row.on_date),
        text,
        at: row.switched_at,
        created_by: json!({ "name": row.created_by_name }),
        deployment: Some(json!({ "id": row.id, "number": row.number, "sha": sha })),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    pub from: Option<String>,
    pub to: Option<String>,
}

/// Notes and production deployments from `from` to `to` (local dates,
/// both included; default: the last 90 days), oldest first.
pub async fn list(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    q: ListQuery,
) -> AppResult<DataList<Annotation>> {
    ensure_enabled(state)?;
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AnalyticsRead, project.id)?;
    let today = OffsetDateTime::now_utc().date();
    let to = q.to.as_deref().map(|t| parse_day("to", t)).transpose()?.unwrap_or(today);
    let from = q.from.as_deref().map(|f| parse_day("from", f)).transpose()?.unwrap_or(to - Duration::days(89));
    if from > to {
        return Err(AppError::field("from", "invalid_value"));
    }
    if (to - from).whole_days() >= MAX_SPAN_DAYS {
        return Err(AppError::field("to", "out_of_range"));
    }
    let settings = repo::analytics::settings(&state.db, project.id).await?;
    let notes = repo::analytics_annotations::list(&state.db, project.id, from, to).await?;
    let deploys =
        repo::analytics_annotations::deployments(&state.db, project.id, &settings.time_zone, from, to).await?;
    let mut data: Vec<Annotation> = notes.into_iter().map(note).chain(deploys.into_iter().map(deployment)).collect();
    data.sort_by(|a, b| a.date.cmp(&b.date).then(a.at.cmp(&b.at)));
    Ok(DataList { data })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewNote {
    pub date: String,
    pub text: String,
}

pub async fn create(state: &AppState, caller: &Caller, project_id: Uuid, req: NewNote) -> AppResult<Annotation> {
    ensure_enabled(state)?;
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AnalyticsSettingsWrite, project.id)?;
    let mut errors = Vec::new();
    let on_date = parse_day("date", &req.date).ok();
    if on_date.is_none() {
        errors.push(FieldError::new("date", "invalid_format"));
    }
    let text = req.text.trim();
    if text.is_empty() || text.chars().count() > MAX_TEXT || text.chars().any(|c| c.is_control() && c != '\n') {
        errors.push(FieldError::new("text", "invalid_value"));
    }
    let (Some(on_date), true) = (on_date, errors.is_empty()) else {
        return Err(AppError::validation(errors));
    };
    let mut tx = state.db.begin().await?;
    // One writer at a time per project, so the cap holds.
    sqlx::query("SELECT 1 FROM projects WHERE id = $1 FOR UPDATE").bind(project.id).execute(&mut *tx).await?;
    if repo::analytics_annotations::count(&mut *tx, project.id).await? >= MAX_NOTES {
        return Err(AppError::field("text", "too_many"));
    }
    let actor = caller.actor();
    let row = repo::analytics_annotations::insert(
        &mut *tx,
        &NewAnnotation {
            id: Uuid::now_v7(),
            project_id: project.id,
            on_date,
            body: text,
            created_by_type: actor.kind.as_str(),
            created_by_id: actor.id,
            created_by_name: &actor.name,
        },
    )
    .await?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::from_caller(caller)
            .event(Some(project.workspace_id), "analytics.annotation_created")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({ "annotation_id": row.id, "date": day(row.on_date) })),
    )
    .await?;
    tx.commit().await?;
    Ok(note(row))
}

pub async fn delete(state: &AppState, caller: &Caller, project_id: Uuid, id: Uuid) -> AppResult<()> {
    ensure_enabled(state)?;
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AnalyticsSettingsWrite, project.id)?;
    let mut tx = state.db.begin().await?;
    let Some(row) = repo::analytics_annotations::delete(&mut *tx, project.id, id).await? else {
        return Err(AppError::not_found());
    };
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::from_caller(caller)
            .event(Some(project.workspace_id), "analytics.annotation_deleted")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({ "annotation_id": row.id, "date": day(row.on_date) })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn deployments_read_as_notes() {
        let row = |kind: Option<&str>, git: Option<Value>| DeployRow {
            id: Uuid::nil(),
            number: 7,
            on_date: time::macros::date!(2026 - 12 - 01),
            switched_at: time::macros::datetime!(2026-12-01 10:00 UTC),
            git,
            source_kind: kind.map(str::to_owned),
            created_by_name: "ci".into(),
        };
        let a = deployment(row(
            None,
            Some(json!({ "sha": "0123456789abcdef0123456789abcdef01234567", "message": "Faster checkout\n\nbody" })),
        ));
        assert_eq!(
            (a.kind, a.date.as_str(), a.text.as_str()),
            ("deployment", "2026-12-01", "Deployment #7: Faster checkout")
        );
        assert_eq!(a.deployment.unwrap()["sha"], "0123456789ab");
        assert_eq!(deployment(row(Some("rollback"), None)).text, "Rollback #7");
        assert!(parse_day("date", "2026-02-30").is_err() && parse_day("date", "2026-12-01").is_ok());
    }
}
