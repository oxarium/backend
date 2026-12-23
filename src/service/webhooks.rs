//! Control-plane API of webhooks (`openapi.yaml` tag `webhooks`, auth.md
//! "Webhooks" and "Permissions"): endpoints per environment, the project's
//! signing keys, the delivery log, redelivery and test events.

use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::EnvironmentKind;
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::policy::{Access, Action};
use crate::principal::Caller;
use crate::repo::environments::EnvironmentRef;
use crate::repo::webhooks::{DeliveryRow, EndpointRow};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::environments::environment_access;
use crate::service::projects::project_access;
use crate::state::AppState;
use crate::validation::{Page, PageRequest};
use crate::webhooks::keys::{self, PublicKey};
use crate::webhooks::{self, MAX_PER_ENVIRONMENT, send};

/// Event names an endpoint may subscribe to in this iteration (billing adds
/// its own in iteration 6).
pub const EVENTS: [&str; 23] = [
    "*",
    "user.created",
    "user.updated",
    "user.deleted",
    "user.banned",
    "user.unbanned",
    "user.disconnected",
    // Billing and ledgers (billing.md "Events").
    "payment.pending",
    "payment.awaiting_review",
    "payment.paid",
    "payment.failed",
    "payment.expired",
    "payment.refunded",
    "subscription.started",
    "subscription.renewed",
    "subscription.ending",
    "subscription.expired",
    "subscription.canceled",
    "ledger.credited",
    "ledger.debited",
    // Planned database work (database.md "Maintenance window and notice").
    "database.maintenance_imminent",
    "database.maintenance_done",
    "database.backup_verification_failed",
];
const EVENTS_MAX: usize = 32;

#[derive(Debug, Serialize)]
pub struct LastDelivery {
    pub status: String,
    #[serde(with = "crate::domain::rfc3339")]
    pub at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
pub struct Webhook {
    pub id: Uuid,
    pub environment_id: Uuid,
    pub url: String,
    pub events: Vec<String>,
    pub enabled: bool,
    pub disabled_reason: Option<String>,
    pub last_delivery: Option<LastDelivery>,
    #[serde(with = "crate::domain::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl Webhook {
    fn of(row: EndpointRow) -> Self {
        let last_delivery = row.last_status.zip(row.last_at).map(|(status, at)| LastDelivery { status, at });
        Self {
            id: row.id,
            environment_id: row.environment_id,
            url: row.url,
            events: row.events,
            enabled: row.enabled,
            disabled_reason: row.disabled_reason,
            last_delivery,
            created_at: row.created_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Limits {
    pub webhooks_per_environment: i64,
}

#[derive(Debug, Serialize)]
pub struct WebhookList {
    pub data: Vec<Webhook>,
    pub limits: Limits,
    pub signing_keys: Vec<PublicKey>,
}

#[derive(Debug, Serialize)]
pub struct SigningKeys {
    pub signing_keys: Vec<PublicKey>,
}

#[derive(Debug, Serialize)]
pub struct Delivery {
    pub id: Uuid,
    pub webhook_id: Uuid,
    pub event_id: String,
    pub event: String,
    pub subject: Option<String>,
    pub status: String,
    pub attempts: i32,
    pub response_status: Option<i32>,
    pub duration_ms: Option<i32>,
    pub error: Option<String>,
    #[serde(with = "crate::domain::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "crate::domain::rfc3339::option")]
    pub last_attempt_at: Option<OffsetDateTime>,
    #[serde(with = "crate::domain::rfc3339::option")]
    pub next_attempt_at: Option<OffsetDateTime>,
}

impl Delivery {
    pub(crate) fn of(row: DeliveryRow) -> Self {
        Self {
            id: row.id,
            webhook_id: row.endpoint_id,
            event_id: webhooks::event_id(row.event_id),
            event: row.event_type,
            subject: row.subject,
            // While an attempt runs its lease is not a due time.
            next_attempt_at: if row.status == "retrying" { row.next_attempt_at } else { None },
            status: row.status,
            attempts: row.attempts,
            response_status: row.response_status,
            duration_ms: row.duration_ms,
            error: row.error,
            created_at: row.created_at,
            last_attempt_at: row.last_attempt_at,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewWebhook {
    pub url: String,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookUpdate {
    pub url: Option<String>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DeliveryQuery {
    pub limit: Option<String>,
    pub cursor: Option<String>,
    pub status: Option<String>,
    pub event: Option<String>,
}

/// Endpoint writes: admin+ on production (humans only), developer+ or
/// `auth:write` on preview.
fn write_action(env: &EnvironmentRef) -> Action {
    if env.kind == EnvironmentKind::Production { Action::WebhookWriteProduction } else { Action::WebhookWrite }
}

fn events_of(events: Option<&[String]>, errors: &mut Vec<FieldError>) -> Vec<String> {
    let Some(events) = events else {
        return vec!["*".to_owned()];
    };
    if events.is_empty() || events.len() > EVENTS_MAX {
        errors.push(FieldError::new("events", "invalid_value"));
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::with_capacity(events.len());
    for (i, event) in events.iter().enumerate() {
        if !EVENTS.contains(&event.as_str()) {
            errors.push(FieldError::new(format!("events[{i}]"), "invalid_value"));
        } else if !out.contains(event) {
            out.push(event.clone());
        }
    }
    if out.iter().any(|e| e == "*") {
        return vec!["*".to_owned()];
    }
    out
}

async fn url_of(state: &AppState, url: &str, errors: &mut Vec<FieldError>) {
    if let Err(code) = send::check_url(state, url).await {
        errors.push(FieldError::new("url", code));
    }
}

/// Audit metadata: the URL without its query (it may carry a token).
fn url_for_audit(url: &str) -> String {
    url.split(['?', '#']).next().unwrap_or_default().chars().take(200).collect()
}

async fn endpoint_access(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
) -> AppResult<(EndpointRow, EnvironmentRef, Access)> {
    let row = repo::webhooks::get_endpoint(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let (env, access) = environment_access(state, caller, row.environment_id).await?;
    Ok((row, env, access))
}

pub async fn list(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<WebhookList> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::WebhookRead, env.project_id)?;
    let rows = repo::webhooks::list_endpoints(&state.db, env.id).await?;
    let keys = repo::webhooks::listed_keys(&state.db, env.project_id, env.kind != EnvironmentKind::Production).await?;
    Ok(WebhookList {
        data: rows.into_iter().map(Webhook::of).collect(),
        limits: Limits { webhooks_per_environment: MAX_PER_ENVIRONMENT },
        signing_keys: keys.iter().map(PublicKey::of).collect(),
    })
}

pub async fn create(state: &AppState, caller: &Caller, environment_id: Uuid, req: NewWebhook) -> AppResult<Webhook> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(write_action(&env), env.project_id)?;
    let mut errors = Vec::new();
    let events = events_of(req.events.as_deref(), &mut errors);
    url_of(state, &req.url, &mut errors).await;
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let audit = AuditCtx::from_caller(caller);
    let id = Uuid::now_v7();
    let mut tx = state.db.begin().await?;
    if !repo::webhooks::lock_environment(&mut tx, env.id).await? {
        return Err(AppError::not_found());
    }
    if repo::webhooks::count_endpoints(&mut *tx, env.id).await? >= MAX_PER_ENVIRONMENT {
        return Err(AppError::conflict(
            ErrorCode::WebhookLimitReached,
            format!("An environment has at most {MAX_PER_ENVIRONMENT} webhook endpoints."),
        ));
    }
    let enabled = req.enabled.unwrap_or(true);
    repo::webhooks::insert_endpoint(&mut *tx, id, env.id, &req.url, &events, enabled).await?;
    keys::ensure(&mut tx, state, env.project_id, env.kind != EnvironmentKind::Production).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "webhook.created")
            .resource(Resource::new("webhook", id, &url_for_audit(&req.url)))
            .project(env.project_id)
            .meta(json!({ "environment_id": env.id, "events": events, "enabled": enabled })),
    )
    .await?;
    tx.commit().await?;
    let row = repo::webhooks::get_endpoint(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    Ok(Webhook::of(row))
}

pub async fn update(state: &AppState, caller: &Caller, id: Uuid, req: WebhookUpdate) -> AppResult<Webhook> {
    let (row, env, access) = endpoint_access(state, caller, id).await?;
    access.require_in_project(write_action(&env), env.project_id)?;
    let mut errors = Vec::new();
    let events = match &req.events {
        Some(events) => events_of(Some(events), &mut errors),
        None => row.events.clone(),
    };
    if let Some(url) = &req.url {
        url_of(state, url, &mut errors).await;
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let url = req.url.clone().unwrap_or_else(|| row.url.clone());
    let enabled = req.enabled.unwrap_or(row.enabled);
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    repo::webhooks::update_endpoint(&mut *tx, id, &url, &events, enabled).await?;
    let changed: Vec<&str> =
        [("url", req.url.is_some()), ("events", req.events.is_some()), ("enabled", req.enabled.is_some())]
            .into_iter()
            .filter_map(|(name, set)| set.then_some(name))
            .collect();
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "webhook.updated")
            .resource(Resource::new("webhook", id, &url_for_audit(&url)))
            .project(env.project_id)
            .meta(json!({ "environment_id": env.id, "changed": changed, "events": events, "enabled": enabled })),
    )
    .await?;
    tx.commit().await?;
    if enabled && !row.enabled {
        state.webhooks.kick();
    }
    let row = repo::webhooks::get_endpoint(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    Ok(Webhook::of(row))
}

pub async fn delete(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<()> {
    let (row, env, access) = endpoint_access(state, caller, id).await?;
    access.require_in_project(write_action(&env), env.project_id)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    if !repo::webhooks::delete_endpoint(&mut *tx, id).await? {
        return Err(AppError::not_found());
    }
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "webhook.deleted")
            .resource(Resource::new("webhook", id, &url_for_audit(&row.url)))
            .project(env.project_id)
            .meta(json!({ "environment_id": env.id })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// `POST /v1/projects/{id}/webhook-signing-key/rotate`: whose key.
#[derive(Debug, Default, Deserialize)]
pub struct RotateKey {
    pub environment: Option<String>,
}

pub async fn rotate_key(state: &AppState, caller: &Caller, project_id: Uuid, req: RotateKey) -> AppResult<SigningKeys> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::WebhookKeyRotate, project.id)?;
    let preview = match req.environment.as_deref() {
        None | Some("production") => false,
        Some("preview") => true,
        Some(_) => return Err(AppError::validation(vec![FieldError::new("environment", "invalid_value")])),
    };
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, project.id).await?.ok_or_else(AppError::not_found)?;
    keys::rotate(&mut tx, state, project.id, preview).await?;
    let listed = repo::webhooks::listed_keys(&mut *tx, project.id, preview).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "webhook.signing_key_rotated")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(json!({
                "key_id": listed.first().map(|k| k.key_id.clone()),
                "environment": if preview { "preview" } else { "production" },
            })),
    )
    .await?;
    tx.commit().await?;
    Ok(SigningKeys { signing_keys: listed.iter().map(PublicKey::of).collect() })
}

pub async fn deliveries(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    query: DeliveryQuery,
) -> AppResult<Page<Delivery>> {
    let (row, env, access) = endpoint_access(state, caller, id).await?;
    access.require_in_project(Action::WebhookRead, env.project_id)?;
    let mut v = crate::validation::Validator::new();
    let page = PageRequest::parse(&mut v, query.limit.as_deref(), query.cursor.as_deref());
    if query.status.as_deref().is_some_and(|s| !matches!(s, "delivered" | "retrying" | "failed")) {
        v.error("status", "invalid_value");
    }
    if query.event.as_deref().is_some_and(|e| e.len() > 64) {
        v.error("event", "invalid_value");
    }
    v.finish()?;
    let rows = repo::webhooks::list_deliveries(
        &state.db,
        row.id,
        query.status.as_deref(),
        query.event.as_deref(),
        page.before,
        page.fetch_limit(),
    )
    .await?;
    let page = Page::from_rows(rows, page, |r| r.id);
    Ok(Page { data: page.data.into_iter().map(Delivery::of).collect(), next_cursor: page.next_cursor })
}

pub async fn redeliver(state: &AppState, caller: &Caller, delivery_id: Uuid) -> AppResult<Delivery> {
    let original = repo::webhooks::get_delivery(&state.db, delivery_id).await?.ok_or_else(AppError::not_found)?;
    let (row, env, access) = endpoint_access(state, caller, original.endpoint_id).await?;
    access.require_in_project(Action::WebhookDeliver, env.project_id)?;
    state.limits.webhook_send_endpoint.check(&row.id)?;
    if !row.enabled {
        return Err(AppError::conflict(ErrorCode::Conflict, "The webhook endpoint is disabled."));
    }
    let audit = AuditCtx::from_caller(caller);
    let id = Uuid::now_v7();
    let mut tx = state.db.begin().await?;
    repo::webhooks::insert_delivery(&mut *tx, id, row.id, original.event_id, Some(OffsetDateTime::now_utc())).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "webhook.redelivered")
            .resource(Resource::new("webhook", row.id, &url_for_audit(&row.url)))
            .project(env.project_id)
            .meta(json!({ "delivery_id": id, "event_id": webhooks::event_id(original.event_id) })),
    )
    .await?;
    repo::webhooks::notify(&mut *tx).await?;
    tx.commit().await?;
    state.webhooks.kick();
    let row = repo::webhooks::get_delivery(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    Ok(Delivery::of(row))
}

/// Sends a signed `webhook.test` event now and answers the attempt.
pub async fn test(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<Delivery> {
    let (row, env, access) = endpoint_access(state, caller, id).await?;
    access.require_in_project(Action::WebhookDeliver, env.project_id)?;
    state.limits.webhook_send_endpoint.check(&row.id)?;
    let mut tx = state.db.begin().await?;
    let delivery = webhooks::queue_test(&mut tx, row.id, env.id).await?;
    tx.commit().await?;
    webhooks::attempt_now(state, delivery).await?;
    let row = repo::webhooks::get_delivery(&state.db, delivery).await?.ok_or_else(AppError::not_found)?;
    Ok(Delivery::of(row))
}
