//! Analytics v2 settings and exports (contract insights.md "Settings route", "Exports"). The
//! digest job lives in `analytics::digest`.
//!
//! - `GET`/`PUT /v1/projects/{id}/analytics/v2/settings`: digests and the export destination
//!   (admins, humans only, to change), plus each environment's retention. Secrets are sealed
//!   and come back as `{ "set": true }`.
//! - `POST`/`GET /v1/environments/{id}/analytics/v2/exports`: one export a day per
//!   environment; the minute job copies the shard's day files to the workspace's bucket, or to
//!   Oxarium's backup storage with 7-day signed links.

use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use crate::analytics::forward;
use crate::config::BackupStorage;
use crate::crypto::Aad;
use crate::db::s3::S3Client;
use crate::error::{AppError, AppResult};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::projects::project_access;
use crate::state::AppState;

const SIGNED_FOR: Duration = Duration::from_secs(7 * 24 * 3600);
const MAX_DAYS: i64 = 400;
const TRIES: i32 = 5;

/// `null` and absent apart: `Some(None)` clears.
fn some<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsUpdate {
    pub digest: Option<DigestUpdate>,
    pub export: Option<ExportUpdate>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestUpdate {
    pub schedule: Option<String>,
    pub email_member_ids: Option<Vec<Uuid>>,
    #[serde(default, deserialize_with = "some")]
    pub telegram: Option<Option<TelegramUpdate>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramUpdate {
    /// Kept when absent and one is set.
    pub bot_token: Option<String>,
    pub chat_id: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportUpdate {
    #[serde(default, deserialize_with = "some")]
    pub destination: Option<Option<DestinationUpdate>>,
    pub monthly: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationUpdate {
    pub endpoint: String,
    #[serde(default)]
    pub region: Option<String>,
    pub bucket: String,
    #[serde(default)]
    pub prefix: Option<String>,
    pub access_key_id: String,
    /// Kept when absent and one is set.
    pub secret_access_key: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Row {
    digest_schedule: String,
    digest_member_ids: Vec<Uuid>,
    digest_telegram_chat_id: Option<String>,
    digest_telegram_key_id: Option<String>,
    digest_telegram_sealed: Option<Vec<u8>>,
    export_destination: Option<Value>,
    export_secret_key_id: Option<String>,
    export_secret_sealed: Option<Vec<u8>>,
    export_monthly: bool,
}

impl Default for Row {
    fn default() -> Self {
        Self {
            digest_schedule: "off".into(),
            digest_member_ids: Vec::new(),
            digest_telegram_chat_id: None,
            digest_telegram_key_id: None,
            digest_telegram_sealed: None,
            export_destination: None,
            export_secret_key_id: None,
            export_secret_sealed: None,
            export_monthly: false,
        }
    }
}

async fn row(db: impl sqlx::PgExecutor<'_>, project_id: Uuid) -> AppResult<Row> {
    let row: Option<Row> = sqlx::query_as(
        "SELECT digest_schedule, digest_member_ids, digest_telegram_chat_id, digest_telegram_key_id, \
                digest_telegram_sealed, export_destination, export_secret_key_id, export_secret_sealed, export_monthly \
           FROM analytics_settings WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(db)
    .await?;
    Ok(row.unwrap_or_default())
}

/// The workspace's export bucket, opened (the secret never leaves this function's caller).
pub(crate) fn destination_of(
    state: &AppState,
    project_id: Uuid,
    dest: &Value,
    key_id: &str,
    sealed: &[u8],
) -> AppResult<BackupStorage> {
    let secret = state.keyring.open(key_id, sealed, Aad::AnalyticsSecret { project_id, name: "export_secret" })?;
    let text = |k: &str| dest[k].as_str().unwrap_or_default().to_owned();
    Ok(BackupStorage {
        endpoint: text("endpoint"),
        region: text("region"),
        bucket: text("bucket"),
        access_key_id: text("access_key_id"),
        secret_access_key: String::from_utf8(secret).map_err(AppError::internal)?,
        force_path_style: true,
        prefix: text("prefix"),
    })
}

/// The project's Telegram bot token and chat, opened.
pub(crate) fn telegram_of(state: &AppState, project_id: Uuid) -> impl Fn(&str, &[u8]) -> AppResult<String> + '_ {
    move |key_id, sealed| {
        let plain = state.keyring.open(key_id, sealed, Aad::AnalyticsSecret { project_id, name: "telegram_token" })?;
        String::from_utf8(plain).map_err(AppError::internal)
    }
}

async fn environments_of(state: &AppState, project_id: Uuid, workspace_id: Uuid) -> AppResult<Vec<Value>> {
    let envs: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, name FROM environments WHERE project_id = $1 ORDER BY created_at, id")
            .bind(project_id)
            .fetch_all(&state.db)
            .await?;
    let days = crate::analytics::retention::days_of_workspace(state, workspace_id).await?;
    let today = OffsetDateTime::now_utc().date();
    Ok(envs
        .into_iter()
        .map(|(id, name)| {
            let first = days.map(|d| (today - time::Duration::days(i64::from(d))).to_string());
            json!({ "id": id, "name": name, "retention_days": days, "first_day": first })
        })
        .collect())
}

fn shape(row: &Row, environments: Vec<Value>) -> Value {
    let destination = row.export_destination.as_ref().map(|d| {
        let mut d = d.clone();
        d["secret_access_key"] = json!({ "set": row.export_secret_sealed.is_some() });
        d
    });
    json!({
        "digest": {
            "schedule": row.digest_schedule,
            "email_member_ids": row.digest_member_ids,
            "telegram": row.digest_telegram_chat_id.as_ref().map(|chat| json!({ "chat_id": chat, "bot_token": { "set": true } })),
        },
        "export": { "destination": destination, "monthly": row.export_monthly },
        "environments": environments,
    })
}

/// `GET /v1/projects/{id}/analytics/v2/settings` (viewer+).
pub async fn settings(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<Value> {
    crate::service::analytics::ensure_enabled(state)?;
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AnalyticsRead, project.id)?;
    let v1 = repo::analytics::settings(&state.db, project.id).await?;
    let row = row(&state.db, project.id).await?;
    let mut out = shape(&row, environments_of(state, project.id, project.workspace_id).await?);
    out["enabled"] = json!(v1.enabled);
    out["time_zone"] = json!(v1.time_zone);
    Ok(out)
}

fn valid_bot_token(t: &str) -> bool {
    t.split_once(':').is_some_and(|(id, rest)| {
        !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_digit())
            && (30..=100).contains(&rest.len())
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

fn valid_bucket(b: &str) -> bool {
    (3..=63).contains(&b.len())
        && b.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-')
}

/// `PUT /v1/projects/{id}/analytics/v2/settings` (admins, humans only).
pub async fn update_settings(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    req: SettingsUpdate,
) -> AppResult<Value> {
    crate::service::analytics::ensure_enabled(state)?;
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AnalyticsDelivery, project.id)?;
    let mut row = row(&state.db, project.id).await?;
    let mut changed = Vec::new();
    if let Some(d) = req.digest {
        if let Some(s) = d.schedule {
            if !["off", "daily", "weekly"].contains(&s.as_str()) {
                return Err(AppError::field("digest.schedule", "invalid_value"));
            }
            row.digest_schedule = s;
            changed.push("digest.schedule");
        }
        if let Some(ids) = d.email_member_ids {
            if ids.len() > 20 {
                return Err(AppError::field("digest.email_member_ids", "too_many"));
            }
            let members: i64 = sqlx::query_scalar(
                "SELECT count(DISTINCT account_id) FROM memberships WHERE workspace_id = $1 AND account_id = ANY($2)",
            )
            .bind(project.workspace_id)
            .bind(&ids)
            .fetch_one(&state.db)
            .await?;
            let mut unique = ids.clone();
            unique.sort();
            unique.dedup();
            if usize::try_from(members).unwrap_or(0) != unique.len() {
                return Err(AppError::field("digest.email_member_ids", "not_a_member"));
            }
            row.digest_member_ids = unique;
            changed.push("digest.email_member_ids");
        }
        match d.telegram {
            None => {}
            Some(None) => {
                row.digest_telegram_chat_id = None;
                row.digest_telegram_key_id = None;
                row.digest_telegram_sealed = None;
                changed.push("digest.telegram");
            }
            Some(Some(t)) => {
                if t.chat_id.parse::<i64>().is_err() {
                    return Err(AppError::field("digest.telegram.chat_id", "invalid_format"));
                }
                match t.bot_token {
                    Some(token) if valid_bot_token(&token) => {
                        let sealed = state.keyring.seal(
                            token.as_bytes(),
                            Aad::AnalyticsSecret { project_id: project.id, name: "telegram_token" },
                        )?;
                        row.digest_telegram_key_id = Some(sealed.key_id);
                        row.digest_telegram_sealed = Some(sealed.blob);
                    }
                    Some(_) => return Err(AppError::field("digest.telegram.bot_token", "invalid_format")),
                    None if row.digest_telegram_sealed.is_some() => {}
                    None => return Err(AppError::field("digest.telegram.bot_token", "required")),
                }
                row.digest_telegram_chat_id = Some(t.chat_id);
                changed.push("digest.telegram");
            }
        }
    }
    if let Some(e) = req.export {
        match e.destination {
            None => {}
            Some(None) => {
                row.export_destination = None;
                row.export_secret_key_id = None;
                row.export_secret_sealed = None;
                row.export_monthly = false;
                changed.push("export.destination");
            }
            Some(Some(d)) => {
                if crate::outbound::check(state, &d.endpoint).await.is_err() {
                    return Err(AppError::field("export.destination.endpoint", "blocked"));
                }
                if !valid_bucket(&d.bucket) {
                    return Err(AppError::field("export.destination.bucket", "invalid_format"));
                }
                let region = d.region.unwrap_or_else(|| "auto".into());
                let mut prefix = d.prefix.unwrap_or_default();
                if prefix.len() > 200 || prefix.split('/').any(|p| p == "..") || prefix.starts_with('/') {
                    return Err(AppError::field("export.destination.prefix", "invalid_format"));
                }
                if !prefix.is_empty() && !prefix.ends_with('/') {
                    prefix.push('/');
                }
                if d.access_key_id.is_empty() || d.access_key_id.len() > 128 || region.len() > 64 {
                    return Err(AppError::field("export.destination.access_key_id", "invalid_format"));
                }
                match d.secret_access_key {
                    Some(secret) if !secret.is_empty() && secret.len() <= 256 => {
                        let sealed = state.keyring.seal(
                            secret.as_bytes(),
                            Aad::AnalyticsSecret { project_id: project.id, name: "export_secret" },
                        )?;
                        row.export_secret_key_id = Some(sealed.key_id);
                        row.export_secret_sealed = Some(sealed.blob);
                    }
                    Some(_) => return Err(AppError::field("export.destination.secret_access_key", "invalid_format")),
                    None if row.export_secret_sealed.is_some() => {}
                    None => return Err(AppError::field("export.destination.secret_access_key", "required")),
                }
                row.export_destination = Some(json!({
                    "endpoint": d.endpoint, "region": region, "bucket": d.bucket, "prefix": prefix,
                    "access_key_id": d.access_key_id,
                }));
                changed.push("export.destination");
            }
        }
        if let Some(m) = e.monthly {
            if m && row.export_destination.is_none() {
                return Err(AppError::field("export.monthly", "needs_destination"));
            }
            row.export_monthly = m;
            changed.push("export.monthly");
        }
    }
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO analytics_settings (project_id, digest_schedule, digest_member_ids, digest_telegram_chat_id, \
                digest_telegram_key_id, digest_telegram_sealed, export_destination, export_secret_key_id, \
                export_secret_sealed, export_monthly) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         ON CONFLICT (project_id) DO UPDATE SET digest_schedule = $2, digest_member_ids = $3, \
                digest_telegram_chat_id = $4, digest_telegram_key_id = $5, digest_telegram_sealed = $6, \
                export_destination = $7, export_secret_key_id = $8, export_secret_sealed = $9, export_monthly = $10, \
                updated_at = now()",
    )
    .bind(project.id)
    .bind(&row.digest_schedule)
    .bind(&row.digest_member_ids)
    .bind(&row.digest_telegram_chat_id)
    .bind(&row.digest_telegram_key_id)
    .bind(&row.digest_telegram_sealed)
    .bind(&row.export_destination)
    .bind(&row.export_secret_key_id)
    .bind(&row.export_secret_sealed)
    .bind(row.export_monthly)
    .execute(&mut *tx)
    .await?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::from_caller(caller)
            .event(Some(project.workspace_id), "analytics.delivery_updated")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({ "changed": changed })),
    )
    .await?;
    tx.commit().await?;
    settings(state, caller, project.id).await
}

// ------------------------------------------------------------------ exports

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportRequest {
    /// `YYYY-MM-DD`, UTC.
    pub from: String,
    pub to: String,
    /// `"bucket"`: the settings' destination; absent: Oxarium's backup storage.
    pub destination: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ExportRow {
    id: Uuid,
    environment_id: Uuid,
    from_day: Date,
    to_day: Date,
    destination: String,
    monthly: bool,
    status: String,
    files: Value,
    error: Option<String>,
    requested_by: Option<Uuid>,
    requested_at: OffsetDateTime,
    ready_at: Option<OffsetDateTime>,
    expires_at: Option<OffsetDateTime>,
}

macro_rules! export_columns {
    () => {
        "id, environment_id, from_day, to_day, destination, monthly, status, files, error, requested_by, \
         requested_at, ready_at, expires_at"
    };
}

fn rfc(at: Option<OffsetDateTime>) -> Value {
    at.and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok()).map_or(Value::Null, Value::String)
}

fn export_json(r: &ExportRow) -> Value {
    json!({
        "id": r.id, "environment_id": r.environment_id, "from": r.from_day.to_string(), "to": r.to_day.to_string(),
        "destination": if r.destination == "bucket" { json!("bucket") } else { Value::Null },
        "monthly": r.monthly, "status": r.status, "files": r.files, "error": r.error,
        "requested_at": rfc(Some(r.requested_at)), "ready_at": rfc(r.ready_at), "expires_at": rfc(r.expires_at),
    })
}

async fn environment_project(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    action: Action,
) -> AppResult<(crate::repo::projects::ProjectRow, Uuid)> {
    let environment = repo::environments::get_ref(&state.db, environment_id).await?.ok_or_else(AppError::not_found)?;
    let (project, access) = project_access(state, caller, environment.project_id).await?;
    access.require_in_project(action, project.id)?;
    Ok((project, environment.id))
}

/// `POST /v1/environments/{id}/analytics/v2/exports` (admins, humans only) → `202`.
pub async fn request_export(
    state: &AppState,
    caller: &Caller,
    environment_id: Uuid,
    req: ExportRequest,
) -> AppResult<Value> {
    crate::service::analytics::ensure_enabled(state)?;
    let (project, env) = environment_project(state, caller, environment_id, Action::AnalyticsDelivery).await?;
    let day = |field: &'static str, text: &str| {
        Date::parse(text, time::macros::format_description!("[year]-[month]-[day]"))
            .map_err(|_| AppError::field(field, "invalid_format"))
    };
    let (from, to) = (day("from", &req.from)?, day("to", &req.to)?);
    let today = OffsetDateTime::now_utc().date();
    if to < from || (to - from).whole_days() >= MAX_DAYS || to > today {
        return Err(AppError::field("to", "invalid_range"));
    }
    if let Some(days) = crate::analytics::retention::days_of_workspace(state, project.workspace_id).await?
        && from < today - time::Duration::days(i64::from(days))
    {
        return Err(AppError::field("from", "past_retention"));
    }
    let destination = match req.destination.as_deref() {
        Some("bucket") => {
            if row(&state.db, project.id).await?.export_destination.is_none() {
                return Err(AppError::field("destination", "not_configured"));
            }
            "bucket"
        }
        Some(_) => return Err(AppError::field("destination", "invalid_value")),
        None if state.config.databases.backup.is_none() => return Err(AppError::not_supported("analytics exports")),
        None => "storage",
    };
    let last: Option<OffsetDateTime> = sqlx::query_scalar(
        "SELECT max(requested_at) FROM analytics_exports WHERE environment_id = $1 AND NOT monthly \
          AND requested_at > now() - interval '1 day'",
    )
    .bind(env)
    .fetch_one(&state.db)
    .await?;
    if let Some(at) = last {
        let wait = (at + time::Duration::days(1) - OffsetDateTime::now_utc()).whole_seconds().max(1);
        return Err(AppError::rate_limited(u64::try_from(wait).unwrap_or(1)));
    }
    let id = Uuid::now_v7();
    let mut tx = state.db.begin().await?;
    let row: ExportRow = sqlx::query_as(concat!(
        "INSERT INTO analytics_exports (id, environment_id, requested_by, from_day, to_day, destination) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING ",
        export_columns!()
    ))
    .bind(id)
    .bind(env)
    .bind(match &caller.principal {
        crate::principal::Principal::Account(a) => Some(a.account_id),
        crate::principal::Principal::Token(_) => None,
    })
    .bind(from)
    .bind(to)
    .bind(destination)
    .fetch_one(&mut *tx)
    .await?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::from_caller(caller)
            .event(Some(project.workspace_id), "analytics.export_requested")
            .resource(Resource::new("analytics_export", id, &id.to_string()))
            .project(project.id)
            .meta(json!({ "environment_id": env, "from": req.from, "to": req.to, "destination": destination })),
    )
    .await?;
    tx.commit().await?;
    Ok(export_json(&row))
}

/// `GET /v1/environments/{id}/analytics/v2/exports`: the last 20.
pub async fn exports(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<Value> {
    crate::service::analytics::ensure_enabled(state)?;
    let (_, env) = environment_project(state, caller, environment_id, Action::AnalyticsDelivery).await?;
    let rows: Vec<ExportRow> = sqlx::query_as(concat!(
        "SELECT ",
        export_columns!(),
        " FROM analytics_exports WHERE environment_id = $1 ORDER BY requested_at DESC LIMIT 20"
    ))
    .bind(env)
    .fetch_all(&state.db)
    .await?;
    Ok(json!({ "data": rows.iter().map(export_json).collect::<Vec<_>>() }))
}

/// The minute job: prepares exports, expires old links, and queues the monthly ones.
pub async fn tick(state: &AppState) {
    if let Err(err) = monthly(state).await {
        tracing::warn!(error = %err, "monthly analytics exports not queued");
    }
    let due: Vec<ExportRow> = match sqlx::query_as(concat!(
        "SELECT ",
        export_columns!(),
        " FROM analytics_exports WHERE status = 'preparing' ORDER BY requested_at LIMIT 3"
    ))
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(err) => return tracing::warn!(error = %err, "analytics exports not read"),
    };
    for export in due {
        if let Err(err) = prepare(state, &export).await {
            let text = err.to_string();
            tracing::warn!(export = %export.id, error = %text, "analytics export failed; retried");
            let _ = sqlx::query(
                "UPDATE analytics_exports SET tries = tries + 1, error = left($2, 500), \
                        status = CASE WHEN tries + 1 >= $3 THEN 'failed' ELSE status END WHERE id = $1",
            )
            .bind(export.id)
            .bind(text)
            .bind(TRIES)
            .execute(&state.db)
            .await;
        }
    }
    expire(state).await;
}

/// The project and workspace of an environment.
async fn owner_of(state: &AppState, env: Uuid) -> AppResult<(Uuid, Uuid)> {
    sqlx::query_as(
        "SELECT p.id, p.workspace_id FROM environments e JOIN projects p ON p.id = e.project_id WHERE e.id = $1",
    )
    .bind(env)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(AppError::not_found)
}

async fn prepare(state: &AppState, export: &ExportRow) -> AppResult<()> {
    let forward = state
        .analytics
        .forwarder(state.config.analytics_v2.as_ref())
        .ok_or_else(|| AppError::not_supported("analytics v2"))?;
    let shard = forward
        .map
        .resolve(&state.db, &state.keyring, export.environment_id)
        .await?
        .ok_or_else(|| AppError::analytics_unavailable(60))?;
    let (project_id, workspace_id) = owner_of(state, export.environment_id).await?;
    let (client, base) = if export.destination == "bucket" {
        let r = row(&state.db, project_id).await?;
        let (Some(dest), Some(key_id), Some(sealed)) =
            (&r.export_destination, &r.export_secret_key_id, &r.export_secret_sealed)
        else {
            return Err(AppError::bad_request("the export destination was removed"));
        };
        let storage = destination_of(state, project_id, dest, key_id, sealed)?;
        crate::outbound::check(state, &storage.endpoint).await.map_err(|e| AppError::bad_request(e.to_string()))?;
        (S3Client::new(&storage, state.fleet.provider.clone()).map_err(AppError::internal)?, String::new())
    } else {
        let storage =
            state.config.databases.backup.as_ref().ok_or_else(|| AppError::not_supported("analytics exports"))?;
        let client = S3Client::new(storage, state.fleet.provider.clone()).map_err(AppError::internal)?;
        (client, format!("exports/{workspace_id}/analytics/{}/", export.id))
    };
    let path = format!(
        "/internal/v1/environments/{}/files?from={}&to={}",
        export.environment_id, export.from_day, export.to_day
    );
    let listed = forward::call(&shard, &path, "application/json", None, None, Duration::from_secs(300))
        .await
        .map_err(AppError::internal)?;
    if !listed.status.is_success() {
        return Err(AppError::internal(format!("listing the files: {}", listed.status)));
    }
    let listed: Value = serde_json::from_slice(&listed.body).map_err(AppError::internal)?;
    let links = if export.destination == "storage" { crate::files::Links::of(state).await? } else { None };
    let mut files = Vec::new();
    for f in listed["files"].as_array().into_iter().flatten() {
        let key = f["path"].as_str().unwrap_or_default();
        let got = forward::call(&shard, &format!("/internal/v1/files/{key}"), "", None, None, Duration::from_secs(300))
            .await
            .map_err(AppError::internal)?;
        if !got.status.is_success() {
            return Err(AppError::internal(format!("{key}: {}", got.status)));
        }
        let size = got.body.len();
        let full = format!("{base}{key}");
        client.put(&full, got.body).await.map_err(AppError::internal)?;
        let name = key.rsplit('/').next().unwrap_or(key);
        let mut entry = json!({ "day": f["day"], "name": name, "size_bytes": size });
        if let Some(links) = &links {
            entry["url"] = json!(links.to(&full, name, SIGNED_FOR));
        }
        files.push(entry);
    }
    let expires = (export.destination == "storage").then(|| OffsetDateTime::now_utc() + time::Duration::days(7));
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE analytics_exports SET status = 'ready', files = $2, ready_at = now(), expires_at = $3, error = NULL WHERE id = $1",
    )
    .bind(export.id)
    .bind(Value::Array(files.clone()))
    .bind(expires)
    .execute(&mut *tx)
    .await?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::system()
            .event(Some(workspace_id), "analytics.export_ready")
            .resource(Resource::new("analytics_export", export.id, &export.id.to_string()))
            .project(project_id)
            .meta(json!({ "files": files.len(), "destination": export.destination })),
    )
    .await?;
    tx.commit().await?;
    if let Some(account) = export.requested_by {
        let email: Option<String> =
            sqlx::query_scalar("SELECT email FROM accounts WHERE id = $1 AND deleted_at IS NULL")
                .bind(account)
                .fetch_optional(&state.db)
                .await?;
        if let Some(to) = email {
            let place = if export.destination == "bucket" {
                "They are in your workspace's bucket.".to_owned()
            } else {
                "The links in the dashboard are valid for 7 days.".to_owned()
            };
            let lines = vec![
                format!(
                    "Your analytics export ({} to {}) is ready: {} files.",
                    export.from_day,
                    export.to_day,
                    files.len()
                ),
                place,
            ];
            crate::service::leaving::mail(state, &to, "Your analytics export is ready", &lines);
        }
    }
    Ok(())
}

async fn expire(state: &AppState) {
    let gone: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "UPDATE analytics_exports x SET status = 'expired', files = '[]' FROM environments e JOIN projects p ON p.id = e.project_id \
          WHERE e.id = x.environment_id AND x.status = 'ready' AND x.expires_at < now() RETURNING x.id, p.workspace_id",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let Some(storage) = state.config.databases.backup.as_ref() else { return };
    let Ok(client) = S3Client::new(storage, state.fleet.provider.clone()) else { return };
    for (id, workspace_id) in gone {
        if let Err(err) = client.delete_prefix(&format!("exports/{workspace_id}/analytics/{id}/")).await {
            tracing::warn!(error = %err, export = %id, "expired analytics export not deleted");
        }
    }
}

/// On the 2nd of a month (UTC), the month before of each production environment whose
/// project asked for it goes to its bucket.
async fn monthly(state: &AppState) -> AppResult<()> {
    let today = OffsetDateTime::now_utc().date();
    if today.day() != 2 {
        return Ok(());
    }
    let last = today.replace_day(1).map_err(AppError::internal)? - time::Duration::days(1);
    let first = last.replace_day(1).map_err(AppError::internal)?;
    sqlx::query(
        "INSERT INTO analytics_exports (id, environment_id, from_day, to_day, destination, monthly) \
         SELECT uuidv7(), e.id, $1, $2, 'bucket', true FROM analytics_settings s \
           JOIN environments e ON e.project_id = s.project_id AND e.kind = 'production' \
          WHERE s.export_monthly AND s.export_destination IS NOT NULL \
            AND NOT EXISTS (SELECT 1 FROM analytics_exports x WHERE x.environment_id = e.id AND x.monthly AND x.from_day = $1)",
    )
    .bind(first)
    .bind(last)
    .execute(&state.db)
    .await?;
    Ok(())
}
